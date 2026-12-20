// Package agent is the main control loop: read shared config from DNS TXT,
// probe all candidates, acquire the lease if possible, and reconcile A records.
//
// It is deliberately stateless apart from in-memory probe/lease state: any
// node can take over after the current lease expires (see plan §4.4).
package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"gslb/internal/config"
	"gslb/internal/dnscli"
	"gslb/internal/lease"
	"gslb/internal/probe"
	"gslb/internal/updater"
)

// Agent owns one cycle of decision making.
type Agent struct {
	cfg     *config.Config
	dns     *dnscli.Client
	probe   *probe.Checker
	lease   *lease.Manager
	updater *updater.Updater
	log     *slog.Logger

	// Shared TXT may change probe.interval at runtime; Run reads these under mu.
	mu              sync.Mutex
	currentInterval time.Duration
	// lastClampWarn is the oversized requested interval we last warned about,
	// so the same bad TXT value does not re-warn on every cycle.
	lastClampWarn time.Duration

	// configWatch only reports local YAML drift. Local config is intentionally
	// not hot-reloaded: identity fields (key, site, node_ip, zone) must be
	// switched atomically via a graceful restart.
	configWatch *configWatch
}

// configWatch records the on-disk signature of the local YAML at startup.
type configWatch struct {
	path   string
	sig    string
	warned bool
}

func newConfigWatch(path string) *configWatch {
	return &configWatch{path: path, sig: configSignature(path)}
}

// check warns once when the local YAML changed on disk. It never applies the
// new config: an operator must validate and restart to get an atomic switch.
func (w *configWatch) check(log *slog.Logger) {
	if w == nil || w.warned || w.path == "" || log == nil {
		return
	}
	cur := configSignature(w.path)
	if cur == "" || cur == w.sig { // unreadable or unchanged: nothing to report
		return
	}
	w.warned = true
	log.Warn("agent: local config changed on disk; restart gslb to apply",
		"path", w.path)
}

func configSignature(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d/%d", fi.ModTime().UnixNano(), fi.Size())
}

// New wires the agent from a validated local config.
func New(cfg *config.Config, log *slog.Logger) (*Agent, error) {
	dnsClient, err := dnscli.NewWithOptions(
		cfg.DNS.Server, cfg.DNS.KeyName, cfg.DNS.KeyFile, cfg.DNS.Key,
		cfg.DNS.Algorithm, 2*time.Second,
	)
	if err != nil {
		return nil, err
	}
	chk := probe.New(cfg.Site, cfg.Probe.FailThreshold, cfg.Probe.OKThreshold,
		cfg.Probe.Timeout, log)
	chk.ConfigureHTTP(cfg.Probe.HTTPMethod, cfg.Probe.TLSInsecure, cfg.Probe.AcceptAnyStatus)
	leaseMgr := lease.New(dnsClient, cfg.DNS.Zone, cfg.DNS.OwnerTxt, cfg.NodeIP,
		cfg.Lease.TTL, cfg.Lease.RenewInterval, log)
	up := updater.New(dnsClient, cfg.DNS.Zone, cfg.DNS.ServiceName, cfg.DNS.OwnerTxt,
		cfg.DNS.RecordTTL, log)

	return &Agent{
		cfg:             cfg,
		dns:             dnsClient,
		probe:           chk,
		lease:           leaseMgr,
		updater:         up,
		log:             log,
		currentInterval: cfg.Probe.Interval,
	}, nil
}

// NewWithClient builds an Agent with an injected DNS client (used by tests).
func NewWithClient(cfg *config.Config, dnsClient *dnscli.Client, log *slog.Logger) *Agent {
	chk := probe.New(cfg.Site, cfg.Probe.FailThreshold, cfg.Probe.OKThreshold,
		cfg.Probe.Timeout, log)
	chk.ConfigureHTTP(cfg.Probe.HTTPMethod, cfg.Probe.TLSInsecure, cfg.Probe.AcceptAnyStatus)
	leaseMgr := lease.New(dnsClient, cfg.DNS.Zone, cfg.DNS.OwnerTxt, cfg.NodeIP,
		cfg.Lease.TTL, cfg.Lease.RenewInterval, log)
	up := updater.New(dnsClient, cfg.DNS.Zone, cfg.DNS.ServiceName, cfg.DNS.OwnerTxt,
		cfg.DNS.RecordTTL, log)
	return &Agent{cfg: cfg, dns: dnsClient, probe: chk, lease: leaseMgr, updater: up,
		log: log, currentInterval: cfg.Probe.Interval}
}

// WatchConfig enables the "changed on disk, restart required" warning. It is
// opt-in so injected test agents keep their current behaviour.
func (a *Agent) WatchConfig(path string) {
	if path != "" {
		a.configWatch = newConfigWatch(path)
	}
}

// readSharedConfig loads the shared config from DNS TXT. Each node ensures it
// is registered in it: the shared settings record and this node's own
// backends=<node_ip>@<site> entry are added if absent (self-registration), so
// a fresh zone works from the very first run without any manual TXT setup.
func (a *Agent) readSharedConfig(ctx context.Context) (*updater.SharedConfig, error) {
	txt, err := a.dns.QueryTXT(ctx, a.cfg.DNS.ConfigTxt)
	if err != nil {
		if !dnscli.IsNXDomain(err) {
			return nil, fmt.Errorf("agent: read config TXT: %w", err)
		}
		txt = &dnscli.QueryResult{}
	}
	raw := txt.Strings

	var shared *updater.SharedConfig
	if len(raw) > 0 {
		if s, perr := updater.ParseSharedConfig(raw); perr == nil {
			shared = s
		}
	}
	needSettings := !hasConfigToken(raw, "ttl=")
	// managed=1 is written by `gslb set-config`: from then on backends are
	// operator-owned. Nodes must not re-add themselves after being removed.
	// Before that (fresh zone) every node self-registers so first run works.
	needSelf := !hasConfigToken(raw, "managed=") &&
		(shared == nil || !containsBackend(shared.Backends, a.cfg.NodeIP))
	if needSettings || needSelf {
		up := dnscli.Update{Zone: a.cfg.DNS.Zone}
		if needSettings {
			up.Adds = append(up.Adds, a.settingsTXT())
		}
		if needSelf {
			up.Adds = append(up.Adds, a.selfBackendsTXT())
		}
		if err := a.dns.Apply(ctx, up); err != nil {
			return nil, fmt.Errorf("agent: bootstrap config TXT: %w", err)
		}
		a.log.Info("agent: registered in shared config TXT",
			"node_ip", a.cfg.NodeIP, "site", a.cfg.Site, "settings", needSettings)
		txt, err = a.dns.QueryTXT(ctx, a.cfg.DNS.ConfigTxt)
		if err != nil {
			return nil, fmt.Errorf("agent: read config TXT: %w", err)
		}
		raw = txt.Strings
	}

	shared, perr := updater.ParseSharedConfig(raw)
	if perr != nil {
		return nil, fmt.Errorf("agent: parse shared config: %w", perr)
	}
	// Tuning keys are optional in the TXT: apply only the ones actually
	// published, otherwise keep (or restore) the local YAML fallback.
	a.applySharedTuning(shared)
	return shared, nil
}

// applySharedTuning merges the optional TXT tuning keys onto the local
// config. An explicitly published key wins cluster-wide; an absent key keeps
// (or, if it was previously shared-managed and then removed, restores) the
// local YAML value. ParseSharedConfig always synthesizes defaults, so the
// Has* presence markers decide whether an override happened.
func (a *Agent) applySharedTuning(s *updater.SharedConfig) {
	if s.HasFailN {
		a.probe.SetFailThreshold(s.FailN)
	} else {
		a.probe.SetFailThreshold(a.cfg.Probe.FailThreshold)
	}
	if s.HasOKN {
		a.probe.SetOKThreshold(s.OKN)
	} else {
		a.probe.SetOKThreshold(a.cfg.Probe.OKThreshold)
	}
	if s.HasInterval {
		a.setInterval(s.Interval)
	} else {
		a.useLocalInterval()
	}
}

func (a *Agent) useLocalInterval() {
	a.mu.Lock()
	a.currentInterval = a.cfg.Probe.Interval
	a.lastClampWarn = 0
	a.mu.Unlock()
}

func (a *Agent) setInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	requested := d
	capped := d
	clamped := false
	// Defensive clamp for TXT writes that bypass `gslb set-config` (e.g.
	// raw nsupdate): the cycle loop drives lease renewal, so its period
	// must stay within the lease safety bound.
	if max := a.cfg.MaxSharedInterval(); max > 0 && d > max {
		capped = max
		clamped = true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// The same oversized value is re-read every cycle; log only when the
	// offending value first appears or changes, otherwise a raw nsupdate
	// would emit one warning per cycle.
	if clamped && a.lastClampWarn != requested {
		a.log.Warn("agent: shared interval exceeds lease safety bound; clamping",
			"requested", requested, "cap", capped, "lease_ttl", a.cfg.Lease.TTL)
		a.lastClampWarn = requested
	}
	if !clamped {
		a.lastClampWarn = 0
	}
	a.currentInterval = capped
}

func (a *Agent) interval() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.currentInterval <= 0 {
		return a.cfg.Probe.Interval
	}
	return a.currentInterval
}

func hasConfigToken(raw []string, prefix string) bool {
	for _, s := range raw {
		for _, f := range strings.Fields(s) {
			if strings.HasPrefix(f, prefix) {
				return true
			}
		}
	}
	return false
}

func containsBackend(list []updater.Candidate, ip string) bool {
	for _, c := range list {
		if c.IP == ip {
			return true
		}
	}
	return false
}

// selfBackendsTXT is this node's registration record in the shared config TXT.
func (a *Agent) selfBackendsTXT() string {
	self := fmt.Sprintf("backends=%s@%s", a.cfg.NodeIP, a.cfg.Site)
	return fmt.Sprintf(`%s 300 IN TXT "%s"`, a.cfg.DNS.ConfigTxt, self)
}

// settingsTXT is the shared probe/TTL settings record derived from local config.
func (a *Agent) settingsTXT() string {
	p := a.cfg.Probe
	interval := int(p.Interval.Seconds())
	if interval < 1 {
		interval = 1
	}
	probeSpec := fmt.Sprintf("%s:%s:%d", p.Mode, p.HTTPPath, p.Port)
	if p.Mode == "tcp" {
		probeSpec = fmt.Sprintf("tcp::%d", p.Port)
	}
	settings := fmt.Sprintf("ttl=%d interval=%d fail=%d ok=%d probe=%s",
		a.cfg.DNS.RecordTTL, interval, p.FailThreshold, p.OKThreshold, probeSpec)
	return fmt.Sprintf(`%s 300 IN TXT "%s"`, a.cfg.DNS.ConfigTxt, settings)
}

// Cycle performs one full decision round. The optional heartbeat is called
// after each bounded step so the watchdog measures real progress instead of
// the whole (possibly slow) cycle.
func (a *Agent) Cycle(ctx context.Context, heartbeat ...func()) error {
	ping := func() {
		for _, hb := range heartbeat {
			if hb != nil {
				hb()
			}
		}
	}
	ping()

	// Report (but do not apply) changes to the local YAML on disk.
	a.configWatch.check(a.log)

	// 1. Read shared config from DNS TXT (single source of truth for backends).
	shared, err := a.readSharedConfig(ctx)
	if err != nil {
		return err
	}
	ping()
	// Shared TXT ttl= is authoritative so one edit applies to all nodes.
	a.updater.SetRecordTTL(shared.RecordTTL)

	// 2. Probe all candidates concurrently (hysteresis + link-failure guard).
	pr := a.probe.CheckWithConfig(ctx, shared, a.cfg.Probe.Mode, a.cfg.Probe.HTTPPath, a.cfg.Probe.Port)
	a.log.Debug("agent: probe result",
		"healthy", pr.Healthy, "down", pr.Down, "linkFailure", pr.LinkFailure)
	ping()

	// 3. Try to become / remain the lease owner. Only the owner writes.
	st, err := a.lease.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("agent: acquire lease: %w", err)
	}
	ping()
	if !st.Owner {
		a.log.Debug("agent: not lease owner, skipping write", "reason", st.Reason)
		return nil
	}
	leaseText := a.lease.Held()
	if leaseText == "" {
		return fmt.Errorf("agent: owner but no lease text (inconsistent state)")
	}

	// 4. Reconcile A records; updater handles idempotency and read-back.
	res, err := a.updater.Apply(ctx, pr.Healthy, leaseText)
	if err != nil {
		return fmt.Errorf("agent: apply: %w", err)
	}
	ping()
	if res.Changed {
		a.log.Info("agent: A record updated", "target", res.Target)
	}
	return nil
}

// Run starts the loop until ctx is cancelled. sd_notify READY/WATCHDOG are
// sent by the caller (cmd/gslb) via the heartbeat callback.
func (a *Agent) Run(ctx context.Context, heartbeat func()) error {
	for {
		if heartbeat != nil {
			heartbeat()
		}
		cycleCtx, cancel := context.WithTimeout(ctx, a.cfg.CycleTimeout())
		err := a.Cycle(cycleCtx, heartbeat)
		cancel()
		if err != nil {
			// One failed cycle must not kill the agent: the next tick retries.
			a.log.Error("agent: cycle failed", "err", err)
		}
		if !waitNextCycle(ctx, a.interval(), heartbeat) {
			a.log.Info("agent: stopping")
			return nil
		}
	}
}

// waitNextCycle waits for the (possibly shared-configured) interval while
// still feeding the watchdog, so a long interval cannot look like a hang.
func waitNextCycle(ctx context.Context, d time.Duration, heartbeat func()) bool {
	if d <= 0 {
		d = 2 * time.Second
	}
	deadline := time.NewTimer(d)
	defer deadline.Stop()
	hb := time.NewTicker(2 * time.Second)
	defer hb.Stop()
	if heartbeat != nil {
		heartbeat()
	}
	for {
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return true
		case <-hb.C:
			if heartbeat != nil {
				heartbeat()
			}
		}
	}
}

// GracefulRelease releases the lease on shutdown (best effort).
func (a *Agent) GracefulRelease(ctx context.Context) {
	if err := a.lease.Release(ctx); err != nil {
		a.log.Warn("agent: lease release failed", "err", err)
	}
}
