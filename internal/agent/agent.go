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
		cfg:     cfg,
		dns:     dnsClient,
		probe:   chk,
		lease:   leaseMgr,
		updater: up,
		log:     log,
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
	return &Agent{cfg: cfg, dns: dnsClient, probe: chk, lease: leaseMgr, updater: up, log: log}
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
	needSelf := shared == nil || !containsBackend(shared.Backends, a.cfg.NodeIP)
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
	return shared, nil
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
	pr := a.probe.CheckWithConfig(ctx, shared, a.cfg.Probe.Mode, a.cfg.Probe.HTTPPath)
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
	interval := a.cfg.Probe.Interval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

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
		select {
		case <-ctx.Done():
			a.log.Info("agent: stopping")
			return nil
		case <-ticker.C:
		}
	}
}

// GracefulRelease releases the lease on shutdown (best effort).
func (a *Agent) GracefulRelease(ctx context.Context) {
	if err := a.lease.Release(ctx); err != nil {
		a.log.Warn("agent: lease release failed", "err", err)
	}
}
