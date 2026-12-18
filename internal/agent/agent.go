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

	// configTTLSeconds is the last seen TXT TTL, used to decide how often to
	// re-read shared config (we simply re-read every cycle; cheap).
	lastConfig []string
}

// New wires the agent from a validated local config.
func New(cfg *config.Config, log *slog.Logger) (*Agent, error) {
	dnsClient, err := dnscli.New(
		cfg.DNS.Server, cfg.DNS.KeyName, cfg.DNS.KeyFile, 2*time.Second,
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

// readSharedConfig loads the shared config from DNS TXT. On first run (TXT
// missing or empty) it bootstraps the record with this node's own backend
// entry and the local probe/TTL settings, then re-reads.
func (a *Agent) readSharedConfig(ctx context.Context) (*updater.SharedConfig, error) {
	txt, err := a.dns.QueryTXT(ctx, a.cfg.DNS.ConfigTxt)
	if err == nil {
		if len(txt.Strings) > 0 {
			shared, perr := updater.ParseSharedConfig(txt.Strings)
			if perr != nil {
				return nil, fmt.Errorf("agent: parse shared config: %w", perr)
			}
			return shared, nil
		}
	} else if !dnscli.IsNXDomain(err) {
		return nil, fmt.Errorf("agent: read config TXT: %w", err)
	}

	if berr := a.bootstrapSharedConfig(ctx); berr != nil {
		return nil, fmt.Errorf("agent: bootstrap config TXT: %w", berr)
	}
	txt, err = a.dns.QueryTXT(ctx, a.cfg.DNS.ConfigTxt)
	if err != nil {
		return nil, fmt.Errorf("agent: read config TXT: %w", err)
	}
	shared, perr := updater.ParseSharedConfig(txt.Strings)
	if perr != nil {
		return nil, fmt.Errorf("agent: parse shared config: %w", perr)
	}
	return shared, nil
}

// bootstrapSharedConfig registers this node in the shared config TXT on first
// run: a settings record derived from the local config plus backends=<ip>@<site>.
// Other nodes register the same way; identical records collapse in DNS and
// backends= entries are merged by ParseSharedConfig.
func (a *Agent) bootstrapSharedConfig(ctx context.Context) error {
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
	self := fmt.Sprintf("backends=%s@%s", a.cfg.NodeIP, a.cfg.Site)
	up := dnscli.Update{
		Zone: a.cfg.DNS.Zone,
		Adds: []string{
			fmt.Sprintf(`%s 300 IN TXT "%s"`, a.cfg.DNS.ConfigTxt, settings),
			fmt.Sprintf(`%s 300 IN TXT "%s"`, a.cfg.DNS.ConfigTxt, self),
		},
	}
	if err := a.dns.Apply(ctx, up); err != nil {
		return err
	}
	a.log.Info("agent: bootstrapped shared config TXT", "settings", settings, "self", self)
	return nil
}

// Cycle performs one full decision round.
func (a *Agent) Cycle(ctx context.Context) error {
	// 1. Read shared config from DNS TXT (single source of truth for backends).
	shared, err := a.readSharedConfig(ctx)
	if err != nil {
		return err
	}
	// Shared TXT ttl= is authoritative so one edit applies to all nodes.
	a.updater.SetRecordTTL(shared.RecordTTL)

	// 2. Probe all candidates concurrently (hysteresis + link-failure guard).
	pr := a.probe.CheckWithConfig(ctx, shared, a.cfg.Probe.Mode, a.cfg.Probe.HTTPPath)
	a.log.Debug("agent: probe result",
		"healthy", pr.Healthy, "down", pr.Down, "linkFailure", pr.LinkFailure)

	// 3. Try to become / remain the lease owner. Only the owner writes.
	st, err := a.lease.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("agent: acquire lease: %w", err)
	}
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
		if err := a.Cycle(ctx); err != nil {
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
