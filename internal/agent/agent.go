// Package agent is the main control loop: read shared config from DNS TXT,
// probe all candidates, acquire the lease if possible, and reconcile A records.
//
// It is deliberately stateless apart from in-memory probe/lease state: any
// node can take over after the current lease expires (see plan §4.4).
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"gslb/internal/alert"
	"gslb/internal/config"
	"gslb/internal/dnscli"
	"gslb/internal/lease"
	"gslb/internal/metrics"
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

	// Structured event state (event= field) so log pipelines can filter and
	// alert without parsing prose messages.
	wasOwner      bool
	consecutiveEr int
	lastLinkFail  string
	lastUntagged  string

	// _health TXT lifecycle: this node keeps exactly one RR. healthReconciled
	// means leftover RRs from a previous process run were queried and scheduled
	// for deletion; healthLastRec is the exact RDATA written last round, so it
	// can be deleted atomically together with the replacement ADD.
	healthReconciled bool
	healthLastRec    string

	// Deduplicated Warn state for the all-down guard: probe_blind repeats
	// while the same peer set keeps this node judged blind, and
	// healthErrActive collapses a persistent _health read failure to one Warn
	// until a read succeeds again.
	lastBlindKey    string
	healthErrActive bool

	// cycleEvents captures event= log records during one Cycle for the
	// structured `gslb once --json` result. lastCycle is the most recent
	// completed round (also read by that command after Cycle returns).
	cycleEvents *cycleEventSink
	lastCycle   *CycleResult

	// lastHealthGC throttles leader-side deletion of stale _health RRs (any node).
	lastHealthGC time.Time

	// metrics collects per-cycle gauges/counters exposed on /metrics.
	metrics *metrics.Collector

	// events is the single outbound path for event counters and webhooks.
	// It decouples delivery from the Cycle context/lifetime so Run-level
	// events (cycle_failing/cycle_recovered) are dispatched too and a slow
	// webhook can never block the control loop.
	events *eventBus
}

// eventBusQueueSize bounds pending webhook payloads. Events are infrequent and
// deduped per round, so 128 gives ample burst headroom; overflow drops the
// webhook copy (the structured log and metrics counter are still emitted).
const eventBusQueueSize = 128

// eventBus owns one background worker that POSTs webhooks. Metrics counting
// happens synchronously in publish so it is never lost to queue overflow.
type eventBus struct {
	notifier *alert.Notifier
	metrics  *metrics.Collector
	log      *slog.Logger

	queue chan alert.Payload
	done  chan struct{}
	once  sync.Once

	// closeMu guards send-vs-close: publish holds RLock across the enqueue so
	// Close can never close the channel while a send is in flight.
	closeMu sync.RWMutex
	closed  bool
}

func newEventBus(n *alert.Notifier, m *metrics.Collector, log *slog.Logger) *eventBus {
	b := &eventBus{
		notifier: n,
		metrics:  m,
		log:      log,
		queue:    make(chan alert.Payload, eventBusQueueSize),
		done:     make(chan struct{}),
	}
	if n != nil {
		go b.worker()
	} else {
		close(b.done)
	}
	return b
}

func (b *eventBus) worker() {
	defer close(b.done)
	for p := range b.queue {
		// Deliberately detached from the Cycle/Run context: an event emitted
		// as the cycle deadline expires must still get its own timeout budget.
		b.notifier.Notify(context.Background(), p)
	}
}

// publish counts the event and best-effort enqueues its webhook. It never
// blocks the caller: a full queue drops only the webhook delivery. Publishing
// after Close is a safe no-op.
func (b *eventBus) publish(p alert.Payload) {
	if b == nil {
		return
	}
	if b.metrics != nil && p.Event != "" {
		b.metrics.ObserveEvent(p.Event)
	}
	if b.notifier == nil || p.Event == "" {
		return
	}
	b.closeMu.RLock()
	defer b.closeMu.RUnlock()
	if b.closed {
		return
	}
	select {
	case b.queue <- p:
	default:
		b.log.Warn("alert queue full; dropping webhook event", "event", p.Event)
	}
}

// Close flushes queued webhooks until the queue drains or timeout elapses.
// Safe to call more than once; concurrent publish calls are safe.
func (b *eventBus) Close(timeout time.Duration) {
	if b == nil || b.notifier == nil {
		return
	}
	b.once.Do(func() {
		b.closeMu.Lock()
		b.closed = true
		close(b.queue)
		b.closeMu.Unlock()
	})
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-b.done:
	case <-t.C:
		b.log.Warn("alert dispatcher close timed out; queued webhooks may be lost",
			"timeout", timeout)
	}
}

// CloseEvents flushes pending webhooks on process/one-shot exit.
func (a *Agent) CloseEvents(timeout time.Duration) { a.events.Close(timeout) }

// CycleResult is the structured outcome of one Cycle, consumed by
// `gslb once --json`. It deliberately contains only decision data (no TSIG
// secrets); Events holds the event= log records emitted during the round.
type CycleResult struct {
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt time.Time    `json:"finished_at"`
	Node       string       `json:"node"`
	Leader     bool         `json:"leader"`
	Action     string       `json:"action"` // applied | unchanged | kept | skipped
	SkipReason string       `json:"skip_reason,omitempty"`
	Changed    bool         `json:"changed"`
	Target     []string     `json:"target"`
	Reason     string       `json:"reason,omitempty"`
	Events     []CycleEvent `json:"events"`
	Error      string       `json:"error,omitempty"`
}

// CycleEvent is one event= log record captured during a Cycle.
type CycleEvent struct {
	Time    time.Time      `json:"time"`
	Level   string         `json:"level"`
	Event   string         `json:"event"`
	Message string         `json:"message"`
	Attrs   map[string]any `json:"attrs,omitempty"`
}

// LastCycleResult returns the structured result of the most recent Cycle, or
// nil before the first one. Safe for the single agent loop / one-shot caller.
func (a *Agent) LastCycleResult() *CycleResult { return a.lastCycle }

// Metrics returns the collector served on /metrics (never nil).
func (a *Agent) Metrics() *metrics.Collector { return a.metrics }

// cycleEventSink is the per-Cycle swap point for captured events. The slog
// handler stays installed for the Agent's lifetime; only the sink pointer is
// switched on each Cycle so logs outside a round are not retained.
type cycleEventSink struct {
	mu     sync.Mutex
	events *[]CycleEvent
}

func (s *cycleEventSink) begin() *[]CycleEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev := make([]CycleEvent, 0, 16)
	s.events = &ev
	return &ev
}

func (s *cycleEventSink) end() {
	s.mu.Lock()
	s.events = nil
	s.mu.Unlock()
}

func (s *cycleEventSink) record(r slog.Record) {
	s.mu.Lock()
	evs := s.events
	s.mu.Unlock()
	if evs == nil {
		return
	}
	var eventName string
	attrs := make(map[string]any, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		v := a.Value.Resolve()
		if a.Key == "event" && v.Kind() == slog.KindString {
			eventName = v.String()
		}
		attrs[a.Key] = slogAttrValue(v)
		return true
	})
	if eventName == "" {
		return
	}
	ce := CycleEvent{
		Time:    r.Time,
		Level:   r.Level.String(),
		Event:   eventName,
		Message: r.Message,
		Attrs:   attrs,
	}
	s.mu.Lock()
	if s.events != nil {
		*s.events = append(*s.events, ce)
	}
	s.mu.Unlock()
}

// slogAttrValue converts a slog attribute to a JSON-friendly Go value. In
// particular error values are reduced to their string form, because an
// error interface does not marshal predictably.
func slogAttrValue(v slog.Value) any {
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time()
	case slog.KindGroup:
		gs := v.Group()
		m := make(map[string]any, len(gs))
		for _, a := range gs {
			m[a.Key] = slogAttrValue(a.Value)
		}
		return m
	default:
		if err, ok := v.Any().(error); ok {
			return err.Error()
		}
		return v.Any()
	}
}

// capturingHandler fans every record out to the wrapped real handler and to
// the cycle sink. WithAttrs/WithGroup preserve the same sink.
type capturingHandler struct {
	inner slog.Handler
	sink  *cycleEventSink
}

func (h *capturingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *capturingHandler) Handle(ctx context.Context, r slog.Record) error {
	err := h.inner.Handle(ctx, r)
	h.sink.record(r)
	return err
}

func (h *capturingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &capturingHandler{inner: h.inner.WithAttrs(attrs), sink: h.sink}
}

func (h *capturingHandler) WithGroup(name string) slog.Handler {
	return &capturingHandler{inner: h.inner.WithGroup(name), sink: h.sink}
}

// withEventCapture wraps log so event= records are captured per Cycle.
func withEventCapture(log *slog.Logger) (*slog.Logger, *cycleEventSink) {
	sink := &cycleEventSink{}
	return slog.New(&capturingHandler{inner: log.Handler(), sink: sink}), sink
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
	dnsClient, err := dnscli.NewWithOptionsServers(
		cfg.DNS.ServerList(), cfg.DNS.KeyName, cfg.DNS.KeyFile, cfg.DNS.Key,
		cfg.DNS.Algorithm, cfg.DNS.TimeoutOrDefault(),
	)
	if err != nil {
		return nil, err
	}
	log, eventSink := withEventCapture(log)
	chk := probe.New(cfg.Site, cfg.Probe.FailThreshold, cfg.Probe.OKThreshold,
		cfg.Probe.Timeout, log)
	chk.ConfigureHTTP(cfg.Probe.HTTPMethod, cfg.Probe.TLSInsecure, cfg.Probe.AcceptAnyStatus)
	leaseMgr := lease.New(dnsClient, cfg.DNS.Zone, cfg.DNS.OwnerTxt, cfg.NodeIP,
		cfg.Lease.TTL, cfg.Lease.RenewInterval, log)
	up := updater.New(dnsClient, cfg.DNS.Zone, cfg.DNS.ServiceName, cfg.DNS.OwnerTxt,
		cfg.DNS.RecordTTL, log)

	mc := metrics.New()
	notifier := alert.New(cfg.Alert.URL, cfg.Alert.Events, cfg.Alert.Timeout, log)
	return &Agent{
		cfg:             cfg,
		dns:             dnsClient,
		probe:           chk,
		lease:           leaseMgr,
		updater:         up,
		log:             log,
		currentInterval: cfg.Probe.Interval,
		cycleEvents:     eventSink,
		metrics:         mc,
		events:          newEventBus(notifier, mc, log),
	}, nil
}

// NewWithClient builds an Agent with an injected DNS client (used by tests).
func NewWithClient(cfg *config.Config, dnsClient *dnscli.Client, log *slog.Logger) *Agent {
	log, eventSink := withEventCapture(log)
	chk := probe.New(cfg.Site, cfg.Probe.FailThreshold, cfg.Probe.OKThreshold,
		cfg.Probe.Timeout, log)
	chk.ConfigureHTTP(cfg.Probe.HTTPMethod, cfg.Probe.TLSInsecure, cfg.Probe.AcceptAnyStatus)
	leaseMgr := lease.New(dnsClient, cfg.DNS.Zone, cfg.DNS.OwnerTxt, cfg.NodeIP,
		cfg.Lease.TTL, cfg.Lease.RenewInterval, log)
	up := updater.New(dnsClient, cfg.DNS.Zone, cfg.DNS.ServiceName, cfg.DNS.OwnerTxt,
		cfg.DNS.RecordTTL, log)
	mc := metrics.New()
	notifier := alert.New(cfg.Alert.URL, cfg.Alert.Events, cfg.Alert.Timeout, log)
	return &Agent{cfg: cfg, dns: dnsClient, probe: chk, lease: leaseMgr, updater: up,
		log: log, currentInterval: cfg.Probe.Interval, cycleEvents: eventSink,
		metrics: mc, events: newEventBus(notifier, mc, log)}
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
	// D: when backends are operator-owned (managed=1) a node may still sync
	// its own entry's @site to the local site. It never adds/removes IPs.
	if a.syncOwnSite(ctx, raw, shared) {
		if txt, err := a.dns.QueryTXT(ctx, a.cfg.DNS.ConfigTxt); err == nil {
			if s2, perr2 := updater.ParseSharedConfig(txt.Strings); perr2 == nil {
				shared = s2
			}
		}
	}
	// Tuning keys are optional in the TXT: apply only the ones actually
	// published, otherwise keep (or restore) the local YAML fallback.
	a.applySharedTuning(shared)
	return shared, nil
}

// syncOwnSite updates the @site of this node's own backends entry when it
// differs from the local YAML site, without touching any other entry or the
// IP set. Only used while backends are operator-managed (managed=1); in the
// self-registration phase the entry is rewritten anyway. Returns true when a
// write was applied.
func (a *Agent) syncOwnSite(ctx context.Context, raw []string, shared *updater.SharedConfig) bool {
	if shared == nil || !hasConfigToken(raw, "managed=") || a.cfg.Site == "" {
		return false
	}
	wantSite, found := "", false
	for _, c := range shared.Backends {
		if c.IP == a.cfg.NodeIP {
			wantSite, found = c.Site, true
			break
		}
	}
	if !found {
		// The node was removed from the operator list; do not re-add it.
		return false
	}
	// Shared parsing upper-cases site tags; compare case-insensitively.
	if strings.EqualFold(wantSite, a.cfg.Site) {
		return false
	}
	// Find the one record holding our IP and rewrite only our token inside
	// it: the first whitespace field is the backends= list, later fields
	// (ttl=..., managed=1) stay as written. Peer tokens are untouched.
	oldRec, newRec, changed := "", "", false
	for _, s := range raw {
		fields := strings.Fields(s)
		if len(fields) == 0 {
			continue
		}
		list, ok := strings.CutPrefix(fields[0], "backends=")
		if !ok {
			continue
		}
		tokens := strings.Split(list, ",")
		tokenChanged := false
		for j, t := range tokens {
			jt := strings.TrimSpace(t)
			ip, _, hasAt := strings.Cut(jt, "@")
			if (hasAt && ip == a.cfg.NodeIP) || (!hasAt && jt == a.cfg.NodeIP) {
				tokens[j] = a.cfg.NodeIP + "@" + a.cfg.Site
				tokenChanged = true
			}
		}
		if !tokenChanged {
			continue
		}
		fields[0] = "backends=" + strings.Join(tokens, ",")
		oldRec = s
		newRec = strings.Join(fields, " ")
		changed = true
		break
	}
	if !changed {
		return false
	}
	// Replace only that record: exact-RDATA delete (ClassNONE) of the old
	// record + ADD the new one, so peer records and unrelated TXT are safe.
	up := dnscli.Update{
		Zone:      a.cfg.DNS.Zone,
		DeleteRRs: []string{fmt.Sprintf(`%s 300 IN TXT "%s"`, a.cfg.DNS.ConfigTxt, oldRec)},
		Adds:      []string{fmt.Sprintf(`%s 300 IN TXT "%s"`, a.cfg.DNS.ConfigTxt, newRec)},
	}
	if err := a.dns.Apply(ctx, up); err != nil {
		a.log.Warn("agent: sync own site in shared config TXT failed", "err", err)
		return false
	}
	a.log.Info("agent: synced own site in shared config TXT",
		"event", "site_synced", "node_ip", a.cfg.NodeIP, "site", a.cfg.Site,
		"old_site", wantSite)
	return true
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

// healthRR renders one _health TXT RR for the given record body. The body is
// built only from IPs, commas, '=' and spaces, so one quoted character-string
// is sufficient and needs no escaping.
func (a *Agent) healthRR(rec string) string {
	return HealthRR(a.cfg.DNS.HealthTxt, rec)
}

// ownHealthRRs queries _health and returns full RR strings for records owned
// by this node (node=<NodeIP>), so they can be deleted by exact RDATA match.
func (a *Agent) ownHealthRRs(ctx context.Context) ([]string, error) {
	res, err := a.dns.QueryTXT(ctx, a.cfg.DNS.HealthTxt)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range res.Strings {
		fields := strings.Fields(s)
		if len(fields) < 1 {
			continue
		}
		if strings.TrimPrefix(fields[0], "node=") != a.cfg.NodeIP {
			continue // never touch peers' records
		}
		out = append(out, a.healthRR(s))
	}
	return out, nil
}

// writeHealthTXT publishes this node's health view to _health.<zone> so a
// later round (and the leader's all-down decision) can tell a real outage
// from this node's broken probe path. Format per node:
//
//	"node=<ip> <unix_ms> healthy=<ip>,<ip> down=<ip>,<ip>"
//
// Exactly one RR per node is kept: each round atomically deletes the RR
// written last round (and, on the first round after start, any leftovers
// queried from a previous process run) together with ADDing the new RR in a
// single UPDATE. TTL expiry alone is not enough because authoritative servers
// (e.g. BIND) do not delete authoritative TXT records when their TTL elapses.
// Best-effort: failures are logged at Debug and never fail the cycle.
func (a *Agent) writeHealthTXT(ctx context.Context, pr probe.Result) {
	if a.cfg.DNS.HealthTxt == "" {
		return
	}
	// One record per node: "node=<ip> <unix_ms> healthy=a,b down=c,d".
	rec := fmt.Sprintf("node=%s %d healthy=%s down=%s", a.cfg.NodeIP,
		time.Now().UnixMilli(), strings.Join(pr.Healthy, ","), strings.Join(pr.Down, ","))

	var deleteRRs []string
	reconciledThisRound := false
	if !a.healthReconciled {
		// First round after (re)start: remove leftovers from earlier runs.
		// NXDOMAIN simply means there is nothing to clean. Any other read
		// error is retried next round while normal replacement still proceeds.
		own, err := a.ownHealthRRs(ctx)
		switch {
		case err == nil:
			deleteRRs = append(deleteRRs, own...)
			a.healthReconciled = true
			reconciledThisRound = true
		case dnscli.IsNXDomain(err):
			a.healthReconciled = true
			reconciledThisRound = true
		default:
			a.log.Debug("agent: reconcile health TXT failed; will retry", "err", err)
		}
	}
	// Exact delete of the RR this process wrote last round. On a successful
	// reconcile the queried leftover list already contains it (same RDATA),
	// so skip it there to avoid a duplicate delete in the UPDATE message.
	if a.healthLastRec != "" && !reconciledThisRound {
		deleteRRs = append(deleteRRs, a.healthRR(a.healthLastRec))
	}

	up := dnscli.Update{
		Zone:      a.cfg.DNS.Zone,
		DeleteRRs: deleteRRs,
		Adds:      []string{a.healthRR(rec)},
	}
	if err := a.dns.Apply(ctx, up); err != nil {
		a.log.Debug("agent: write health TXT failed", "err", err)
		// The outcome is unknown: the UPDATE may have reached the server
		// (so a new RR exists that healthLastRec does not track) even though
		// the response was lost. Ask for a full own-RR reconcile on the next
		// successful round so an orphaned record cannot linger until restart.
		a.healthReconciled = false
		return // keep healthLastRec: next round retries deleting the old RR
	}
	a.healthLastRec = rec
}

// HealthRecord is one parsed _health TXT RR.
type HealthRecord struct {
	Node    string
	At      time.Time
	Age     time.Duration
	Fresh   bool // |now-ts| <= fresh; future timestamps beyond the skew bound are stale
	Healthy []string
	Down    []string
}

// ClockSkewWarnThreshold is the |now - peer timestamp| above which a peer's
// _health record indicates unsynchronized clocks (lease expiry is an absolute
// Unix timestamp, so a skewed node is a correctness risk, not just noise).
const ClockSkewWarnThreshold = 30 * time.Second

// ClockSkew describes a peer _health record whose timestamp differs from
// local time by more than ClockSkewWarnThreshold.
type ClockSkew struct {
	Node string
	Age  time.Duration // signed: positive = peer stamp is in the past
}

// ClockSkewPeers returns peers whose _health timestamps are further than
// threshold from now. The local node's own record is ignored; malformed
// records are skipped by ParseHealthRecords. A positive Age means the peer
// stamped in the past (peer clock behind or record stale); a negative Age
// means the peer clock is ahead of ours. Informational: never affects
// freshness or the decision itself.
func ClockSkewPeers(records []HealthRecord, localNode string, now time.Time, threshold time.Duration) []ClockSkew {
	var out []ClockSkew
	for _, r := range records {
		if r.Node == "" || r.Node == localNode {
			continue
		}
		age := now.Sub(r.At)
		if age > threshold || age < -threshold {
			out = append(out, ClockSkew{Node: r.Node, Age: age})
		}
	}
	return out
}

// ParseHealthRecords parses _health TXT bodies of the form
// "node=<ip> <unixMs> healthy=<ip,...> down=<ip,...>". Malformed records are
// skipped. Freshness is a symmetric window: a record older than fresh is
// stale, and one stamped too far in the future is stale as well so a peer with
// a jumped clock cannot look fresh forever.
func ParseHealthRecords(values []string, now time.Time, fresh time.Duration) []HealthRecord {
	var out []HealthRecord
	for _, s := range values {
		fields := strings.Fields(s)
		if len(fields) < 2 {
			continue
		}
		var ts int64
		if _, err := fmt.Sscanf(fields[1], "%d", &ts); err != nil {
			continue
		}
		r := HealthRecord{
			Node: strings.TrimPrefix(fields[0], "node="),
			At:   time.UnixMilli(ts),
		}
		for _, f := range fields[2:] {
			switch {
			case strings.HasPrefix(f, "healthy="):
				r.Healthy = append(r.Healthy, splitNonEmpty(strings.TrimPrefix(f, "healthy="), ",")...)
			case strings.HasPrefix(f, "down="):
				r.Down = append(r.Down, splitNonEmpty(strings.TrimPrefix(f, "down="), ",")...)
			}
		}
		age := now.Sub(r.At)
		r.Age = age
		r.Fresh = age <= fresh && age >= -fresh
		out = append(out, r)
	}
	return out
}

func splitNonEmpty(s, sep string) []string {
	var out []string
	for _, v := range strings.Split(s, sep) {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// healthFreshWindow is the max age (in both time directions) at which a peer
// health record is trusted: a worst-case local cycle (CycleTimeout) plus two
// probe intervals for clock/scheduling slack, with a 4s floor.
func (a *Agent) healthFreshWindow() time.Duration {
	fresh := a.cfg.CycleTimeout() + 2*a.interval()
	if fresh < 4*time.Second {
		fresh = 4 * time.Second
	}
	return fresh
}

// peersHealthy reports whether another node's health record still claims a
// healthy backend. Used only when this node sees zero healthy backends, to
// avoid deleting the whole A set on a local probe-path failure. A missing
// _health RRset (NXDOMAIN) is a valid empty answer; other query errors are
// returned so the caller can fail safe instead of interpreting them as "no
// peers".
func (a *Agent) peersHealthy(ctx context.Context) ([]string, error) {
	if a.cfg.DNS.HealthTxt == "" {
		return nil, nil
	}
	res, err := a.dns.QueryTXT(ctx, a.cfg.DNS.HealthTxt)
	if err != nil {
		if dnscli.IsNXDomain(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, r := range ParseHealthRecords(res.Strings, time.Now(), a.healthFreshWindow()) {
		if r.Node == a.cfg.NodeIP || !r.Fresh {
			continue
		}
		out = append(out, r.Healthy...)
	}
	return out, nil
}

// healthGCInterval throttles leader-side scans/deletes of stale _health RRs.
const healthGCInterval = 10 * time.Minute

// gcHealthRecords deletes _health RRs older than dns.health_gc_retention
// (symmetric window). It is best-effort and throttled to one scan per
// healthGCInterval. Stale RRs of EVERY node (including this leader's own
// earlier records) are eligible: a record which is the leader's current one
// is always fresh and is skipped by the Fresh check.
func (a *Agent) gcHealthRecords(ctx context.Context) {
	retention := a.cfg.DNS.HealthGCRetention
	if retention <= 0 || a.cfg.DNS.HealthTxt == "" {
		return
	}
	now := time.Now()
	if !a.lastHealthGC.IsZero() && now.Sub(a.lastHealthGC) < healthGCInterval {
		return
	}
	a.lastHealthGC = now

	res, err := a.dns.QueryTXT(ctx, a.cfg.DNS.HealthTxt)
	if err != nil {
		if !dnscli.IsNXDomain(err) {
			a.log.Debug("agent: health GC read failed; retried at next GC scan", "err", err)
		}
		return
	}
	var deleteRRs []string
	var nodes []string
	for _, raw := range res.Strings {
		recs := ParseHealthRecords([]string{raw}, now, retention)
		if len(recs) != 1 {
			continue // never delete a line we cannot parse
		}
		r := recs[0]
		if r.Fresh {
			continue // fresh includes this node's current record
		}
		deleteRRs = append(deleteRRs, a.healthRR(raw))
		nodes = append(nodes, r.Node)
	}
	if len(deleteRRs) == 0 {
		return
	}
	up := dnscli.Update{Zone: a.cfg.DNS.Zone, DeleteRRs: deleteRRs}
	if err := a.dns.Apply(ctx, up); err != nil {
		a.log.Debug("agent: health GC delete failed; retried at next GC scan", "err", err)
		return
	}
	a.log.Info("agent: purged stale health records",
		"event", "health_gc", "nodes", nodes, "count", len(nodes),
		"retention", retention.String())
}

// HealthRR renders one _health TXT RR for the given record body. The body is
// built only from IPs, commas, '=' and spaces, so one quoted character-string
// is sufficient and needs no escaping. name must be an FQDN (as config
// validation guarantees for dns.health_txt).
func HealthRR(name, body string) string {
	return fmt.Sprintf(`%s 60 IN TXT "%s"`, name, body)
}

// SelectStaleHealthBodies returns the raw TXT bodies selected for purge. When
// all is true every parseable record is selected; otherwise only records
// outside the symmetric maxAge window (too old OR too far in the future) are.
// Malformed lines are never selected, so they cannot be deleted by mistake.
func SelectStaleHealthBodies(values []string, now time.Time, maxAge time.Duration, all bool) []string {
	var out []string
	for _, raw := range values {
		recs := ParseHealthRecords([]string{raw}, now, maxAge)
		if len(recs) != 1 {
			continue
		}
		if all || !recs[0].Fresh {
			out = append(out, raw)
		}
	}
	return out
}

// DeleteHealthRecords removes the given raw _health bodies via exact-RDATA
// RFC 2136 deletes (ClassNONE + TTL 0), leaving sibling RRs in the RRset
// untouched.
func DeleteHealthRecords(ctx context.Context, c *dnscli.Client, healthTxt, zone string, bodies []string) error {
	if len(bodies) == 0 {
		return nil
	}
	rrs := make([]string, len(bodies))
	for i, b := range bodies {
		rrs[i] = HealthRR(healthTxt, b)
	}
	return c.Apply(ctx, dnscli.Update{Zone: zone, DeleteRRs: rrs})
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
//
// The round's structured outcome is also stored on the Agent and readable via
// LastCycleResult (used by `gslb once --json`); the returned error preserves
// the existing control flow for Run and tests.
func (a *Agent) Cycle(ctx context.Context, heartbeat ...func()) (retErr error) {
	result := &CycleResult{
		StartedAt: time.Now(),
		Node:      a.cfg.NodeIP,
		Target:    []string{},
		Events:    []CycleEvent{},
	}
	var eventPtr *[]CycleEvent
	if a.cycleEvents != nil {
		eventPtr = a.cycleEvents.begin()
	}
	// Snapshot values for the metrics collector (set as the cycle progresses).
	var (
		sampleHealthy, sampleDown, sampleLinkFail, sampleBackends int
		sampleLease                                               time.Duration
	)
	defer func() {
		result.FinishedAt = time.Now()
		if retErr != nil {
			result.Error = retErr.Error()
			if result.Action == "" {
				result.Action = "failed"
			}
		}
		if eventPtr != nil {
			result.Events = append([]CycleEvent{}, (*eventPtr)...)
			a.cycleEvents.end()
		}
		a.lastCycle = result
		// Dispatch each unique event once. The bus counts it in metrics and
		// enqueues the webhook asynchronously with a detached context, so a
		// slow/dead endpoint can never stall this defer (and the watchdog).
		seen := make(map[string]bool, len(result.Events))
		for _, e := range result.Events {
			if e.Event == "" || seen[e.Event] {
				continue
			}
			seen[e.Event] = true
			a.events.publish(alert.Payload{
				Event:   e.Event,
				Node:    a.cfg.NodeIP,
				Message: e.Message,
				Time:    e.Time,
				Attrs:   e.Attrs,
			})
		}
		if a.metrics != nil {
			a.metrics.Observe(metrics.CycleSample{
				Owner:          result.Leader,
				LeaseRemaining: sampleLease,
				Healthy:        sampleHealthy,
				Down:           sampleDown,
				LinkFail:       sampleLinkFail,
				Backends:       sampleBackends,
				TargetSet:      len(result.Target),
				Success:        retErr == nil,
			})
		}
	}()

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
	sampleHealthy, sampleDown, sampleLinkFail = len(pr.Healthy), len(pr.Down), len(pr.LinkFailure)
	sampleBackends = len(shared.Backends)
	a.log.Debug("agent: probe result",
		"healthy", pr.Healthy, "down", pr.Down, "linkFailure", pr.LinkFailure)
	a.logLinkFailure(pr)
	a.logUntaggedBackends(pr)
	a.writeHealthTXT(ctx, pr)
	ping()

	// 3. Try to become / remain the lease owner. Only the owner writes.
	st, err := a.lease.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("agent: acquire lease: %w", err)
	}
	ping()
	if !st.Owner {
		if a.wasOwner {
			a.wasOwner = false
			a.log.Warn("agent: leader lost", "event", "leader_lost", "reason", st.Reason)
		}
		a.log.Debug("agent: not lease owner, skipping write", "reason", st.Reason)
		result.Leader = false
		result.Action = "skipped"
		result.SkipReason = st.Reason
		return nil
	}
	result.Leader = true
	if st.Lease != nil {
		sampleLease = time.Until(time.Unix(st.Lease.Expiry, 0))
		if sampleLease < 0 {
			sampleLease = 0
		}
	}
	if !a.wasOwner {
		a.wasOwner = true
		a.log.Info("agent: leader acquired", "event", "leader_acquired",
			"generation", leaseGeneration(st.Lease))
	}
	leaseText := a.lease.Held()
	if leaseText == "" {
		return fmt.Errorf("agent: owner but no lease text (inconsistent state)")
	}

	// Leader-side GC of stale _health RRs (any node, incl. own orphans). Best-effort and
	// throttled; never blocks or fails the reconciliation round.
	a.gcHealthRecords(ctx)

	// 3b. Second observation point: before deleting the whole A set because
	// this node sees zero healthy backends, check peers' health records. If a
	// peer still sees healthy IPs, this node's probe path is the problem, not
	// the service: keep the published set and warn (do not treat as all down).
	if len(pr.Healthy) == 0 {
		peers, err := a.peersHealthy(ctx)
		if err != nil {
			// Cannot distinguish a real all-down from an observability/DNS
			// failure: fail safe and keep the published A set for this round.
			// Collapse a persistent failure to one Warn until reads recover.
			if a.healthErrActive {
				a.log.Debug("agent: peer health still unreadable; keeping A set", "err", err)
			} else {
				a.healthErrActive = true
				a.log.Warn("agent: cannot read peer health; keeping A set",
					"event", "health_read_error", "err", err)
			}
			result.Action = "kept"
			result.SkipReason = "health_read_error"
			return nil
		}
		if len(peers) > 0 {
			// Same peer set as the previous blind round: stay quiet at Warn
			// level so a sustained probe outage does not flood the journal.
			key := strings.Join(peers, ",")
			if key == a.lastBlindKey {
				a.log.Debug("agent: local probe still blind; keeping A set",
					"peers_healthy", peers)
			} else {
				a.lastBlindKey = key
				a.log.Warn("agent: local probe sees no healthy backend but peers do; keeping A set",
					"event", "probe_blind", "peers_healthy", peers,
					"down", pr.Down, "down_errors", pr.DownErrors)
			}
			result.Action = "kept"
			result.SkipReason = "probe_blind"
			return nil
		}
	}
	// Reached on local-healthy rounds and on confirmed all-down rounds (no
	// fresh peers): re-arm the dedupe state for the next incident.
	a.lastBlindKey = ""
	a.healthErrActive = false

	// 4. Reconcile A records; updater handles idempotency and read-back.
	res, err := a.updater.Apply(ctx, pr.Healthy, leaseText)
	if err != nil {
		// Only an acknowledged write whose read-back diverges is a
		// readback_mismatch; transport/CAS/query failures stay generic so
		// alerting on the event does not mislabel DNS outages.
		var rb *updater.ReadbackError
		if errors.As(err, &rb) {
			a.log.Error("agent: A record read-back mismatch",
				"event", "readback_mismatch", "detail", rb.Detail,
				"got", rb.Got, "want", rb.Want, "err", err)
		} else {
			a.log.Error("agent: A apply failed", "event", "a_apply_failed", "err", err)
		}
		return fmt.Errorf("agent: apply: %w", err)
	}
	ping()
	result.Changed = res.Changed
	result.Target = append([]string{}, res.Target...)
	result.Reason = res.Reason
	if res.Changed {
		result.Action = "applied"
		a.log.Info("agent: A record updated", "event", "a_set_changed",
			"target", res.Target, "reason", res.Reason)
	} else {
		result.Action = "unchanged"
	}
	// all_down must not fire when the only site is this node's own site and
	// the link guard (which requires localOK) filled Healthy: use SiteDown.
	if len(res.Target) == 0 && a.probe.SiteDown(pr, a.cfg.Site) {
		a.log.Warn("agent: no healthy backend remained; A set is empty",
			"event", "all_down", "down", pr.Down, "down_errors", pr.DownErrors,
			"linkFailure", pr.LinkFailure)
	}
	return nil
}

func leaseGeneration(l *lease.Lease) uint64 {
	if l == nil {
		return 0
	}
	return l.Generation
}

// logLinkFailure emits event=link_failure when a site is treated as a link
// outage (remote IPs kept published). Deduplicated on the site list so a
// persistent outage logs once, not every cycle.
func (a *Agent) logLinkFailure(pr probe.Result) {
	key := strings.Join(pr.LinkFailure, ",")
	if key == a.lastLinkFail {
		return
	}
	if key == "" {
		if a.lastLinkFail != "" {
			a.log.Info("agent: link failure guard cleared", "event", "link_failure_cleared")
			a.lastLinkFail = ""
		}
		return
	}
	a.lastLinkFail = key
	a.log.Warn("agent: link failure guard active; remote IPs kept published",
		"event", "link_failure", "sites", pr.LinkFailure, "healthy", pr.Healthy)
}

// logUntaggedBackends logs once per distinct IP set when _config.backends
// entries omit the @SITE tag. Untagged candidates are not guessed from their
// IP network, so everything keeps working (probe, lease, A update, all-down
// delete); only the cross-site link-failure guard cannot cover them — a site
// link cut would drop those IPs like a service outage. Info level: optional
// feature, not an error. Event: backends_untagged.
func (a *Agent) logUntaggedBackends(pr probe.Result) {
	key := strings.Join(pr.Untagged, ",")
	if key == a.lastUntagged {
		return
	}
	if key != "" {
		a.log.Info("agent: backends without @site tag work normally; only cross-site link-failure guard is skipped for them",
			"event", "backends_untagged", "ips", pr.Untagged, "hint", "backends=ip@SITE,... to enable the guard")
	}
	a.lastUntagged = key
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
		a.reportCycleOutcome(err)
		if !waitNextCycle(ctx, a.interval(), heartbeat) {
			a.log.Info("agent: stopping")
			return nil
		}
	}
}

// reportCycleOutcome tracks consecutive cycle failures and emits the
// one-shot cycle_failing (after 3 consecutive failures) / cycle_recovered
// events through the shared event bus. These transitions live outside Cycle,
// so the per-Cycle sink has already been closed; without an explicit bus
// dispatch they would never reach webhooks or gslb_events_total.
func (a *Agent) reportCycleOutcome(err error) {
	if err != nil {
		// One failed cycle must not kill the agent: the next tick retries.
		// Log one line per failure, then distinguish sustained failure only
		// once so a flapping DNS server does not flood the same message.
		a.consecutiveEr++
		a.log.Error("agent: cycle failed", "err", err,
			"consecutive", a.consecutiveEr)
		if a.consecutiveEr == 3 {
			a.log.Warn("agent: cycle is failing repeatedly", "event", "cycle_failing",
				"consecutive", a.consecutiveEr)
			a.events.publish(alert.Payload{
				Event: "cycle_failing",
				Node:  a.cfg.NodeIP,
				Time:  time.Now(),
				Attrs: map[string]any{"consecutive": a.consecutiveEr},
			})
		}
		return
	}
	if a.consecutiveEr > 0 {
		a.consecutiveEr = 0
		a.log.Info("agent: cycle recovered", "event", "cycle_recovered")
		a.events.publish(alert.Payload{
			Event: "cycle_recovered",
			Node:  a.cfg.NodeIP,
			Time:  time.Now(),
		})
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
