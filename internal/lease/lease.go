// Package lease implements single-writer selection using a DNS TXT record
// with a TTL, via RFC 2136 prerequisite CAS. No cluster / consensus needed.
//
// Lease text format: "<owner-ip> <unix-expiry> <generation>"
//   - owner-ip: this node's IP (for observability)
//   - unix-expiry: Unix seconds when the lease expires; this embedded
//     timestamp (compared against the local clock) drives takeover together
//     with the CAS below. The DNS TTL is cache-only: BIND does not delete
//     the authoritative TXT when it elapses, so NTP-synced clocks matter.
//   - generation: monotonic counter, incremented on each renew
package lease

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"gslb/internal/dnscli"
)

// Lease is the current owner's record.
type Lease struct {
	OwnerIP    string
	Expiry     int64
	Generation uint64
	Raw        string // exact TXT text, used as prerequisite value
}

// Manager acquires/renews the lease for one node.
type Manager struct {
	dns        *dnscli.Client
	ownerTxt   string // FQDN with trailing dot
	zone       string
	nodeIP     string
	ttl        time.Duration
	renewEvery time.Duration
	log        *slog.Logger

	held      *Lease // non-nil only while we own it
	gen       uint64
	lastRenew time.Time
}

func New(dns *dnscli.Client, zone, ownerTxt, nodeIP string, ttl, renewEvery time.Duration, log *slog.Logger) *Manager {
	return &Manager{
		dns:        dns,
		ownerTxt:   ensureDot(ownerTxt),
		zone:       ensureDot(zone),
		nodeIP:     nodeIP,
		ttl:        ttl,
		renewEvery: renewEvery,
		log:        log,
	}
}

func ensureDot(s string) string {
	if s == "" {
		return s
	}
	return strings.TrimSuffix(s, ".") + "."
}

// State describes what Acquire decided.
type State struct {
	Owner  bool
	Lease  *Lease
	Reason string
}

// Acquire tries to become (or remain) the lease owner. It must be called
// once per cycle by every agent.
func (m *Manager) Acquire(ctx context.Context) (State, error) {
	current, err := m.read(ctx)
	if err != nil {
		return State{}, err
	}

	// We hold it and it is still ours: renew only when due. Ownership is
	// confirmed on every read, so skipping the UPDATE is safe.
	if m.held != nil && current != nil && current.OwnerIP == m.nodeIP {
		if m.renewEvery > 0 && time.Since(m.lastRenew) < m.renewEvery {
			m.held = current
			return State{Owner: true, Lease: current, Reason: "renew not due"}, nil
		}
		return m.renew(ctx, current)
	}
	// Someone else holds a live lease: we are not owner.
	if current != nil && !expired(current) && current.OwnerIP != m.nodeIP {
		return State{Owner: false, Reason: "held by " + current.OwnerIP}, nil
	}
	// No lease, or expired: try to take it with nxrrset / yxrrset CAS.
	return m.claim(ctx, current)
}

// RenewInterval returns how often the holder should refresh the lease.
func (m *Manager) RenewInterval() time.Duration { return m.renewEvery }

// Held returns the current lease text if we own it (for updater's prerequisite).
func (m *Manager) Held() string {
	if m.held == nil {
		return ""
	}
	return m.held.Raw
}

// Release voluntarily deletes the lease (used on graceful shutdown so a new
// leader can take over without waiting for TTL). Best-effort.
func (m *Manager) Release(ctx context.Context) error {
	if m.held == nil {
		return nil
	}
	up := dnscli.Update{
		Zone:    m.zone,
		Prereqs: []string{m.prereqRR(m.held.Raw)},
		Deletes: []string{m.ownerTxt + " TXT"},
	}
	if err := m.dns.Apply(ctx, up); err != nil {
		if dnscli.IsPreconditionFailure(err) {
			m.held = nil
			return nil // someone else already took it
		}
		return fmt.Errorf("lease: release: %w", err)
	}
	m.held = nil
	m.lastRenew = time.Time{}
	m.log.Info("lease: released")
	return nil
}

func (m *Manager) read(ctx context.Context) (*Lease, error) {
	res, err := m.dns.QueryTXT(ctx, m.ownerTxt)
	if err != nil {
		if dnscli.IsNXDomain(err) {
			return nil, nil // NXDOMAIN = no lease
		}
		return nil, fmt.Errorf("lease: read: %w", err)
	}
	if len(res.Strings) == 0 {
		return nil, nil
	}
	return parse(res.Strings[0])
}

func (m *Manager) claim(ctx context.Context, current *Lease) (State, error) {
	m.gen++
	raw := format(m.nodeIP, time.Now().Add(m.ttl).Unix(), m.gen)
	up := dnscli.Update{Zone: m.zone}
	if current == nil {
		up.Prereqs = []string{dnscli.PrereqNotExist(m.ownerTxt)}
	} else {
		// Expired lease: CAS on its exact text so two contenders cannot both win.
		up.Prereqs = []string{m.prereqRR(current.Raw)}
		up.Deletes = []string{m.ownerTxt + " TXT"}
	}
	up.Adds = []string{m.addRR(raw)}

	if err := m.dns.Apply(ctx, up); err != nil {
		if dnscli.IsPreconditionFailure(err) {
			return State{Owner: false, Reason: "lost claim race"}, nil
		}
		return State{}, fmt.Errorf("lease: claim: %w", err)
	}
	l := &Lease{OwnerIP: m.nodeIP, Expiry: time.Now().Add(m.ttl).Unix(), Generation: m.gen, Raw: raw}
	m.held = l
	m.lastRenew = time.Now()
	m.log.Info("lease: acquired", "node", m.nodeIP, "generation", m.gen)
	return State{Owner: true, Lease: l, Reason: "claimed"}, nil
}

func (m *Manager) renew(ctx context.Context, current *Lease) (State, error) {
	m.gen++
	raw := format(m.nodeIP, time.Now().Add(m.ttl).Unix(), m.gen)
	up := dnscli.Update{
		Zone:    m.zone,
		Prereqs: []string{m.prereqRR(current.Raw)},
		Deletes: []string{m.ownerTxt + " TXT"},
		Adds:    []string{m.addRR(raw)},
	}
	if err := m.dns.Apply(ctx, up); err != nil {
		if dnscli.IsPreconditionFailure(err) {
			m.held = nil
			return State{Owner: false, Reason: "renew lost lease"}, nil
		}
		return State{}, fmt.Errorf("lease: renew: %w", err)
	}
	l := &Lease{OwnerIP: m.nodeIP, Expiry: time.Now().Add(m.ttl).Unix(), Generation: m.gen, Raw: raw}
	m.held = l
	m.lastRenew = time.Now()
	return State{Owner: true, Lease: l, Reason: "renewed"}, nil
}

// prereqRR is the value-dependent prerequisite (RFC 2136 §2.4.3): TTL must be 0.
func (m *Manager) prereqRR(raw string) string {
	return fmt.Sprintf(`%s 0 IN TXT "%s"`, m.ownerTxt, raw)
}

// addRR is the lease value record written in the update section.
func (m *Manager) addRR(raw string) string {
	ttl := int(m.ttl.Seconds())
	if ttl <= 0 {
		ttl = 30
	}
	return fmt.Sprintf(`%s %d IN TXT "%s"`, m.ownerTxt, ttl, raw)
}

func format(ip string, expiry int64, gen uint64) string {
	return fmt.Sprintf("%s %d %d", ip, expiry, gen)
}

func parse(raw string) (*Lease, error) {
	p := strings.Fields(strings.TrimSpace(raw))
	if len(p) != 3 {
		return nil, fmt.Errorf("lease: malformed text %q", raw)
	}
	exp, err := strconv.ParseInt(p[1], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("lease: bad expiry in %q: %w", raw, err)
	}
	gen, err := strconv.ParseUint(p[2], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("lease: bad generation in %q: %w", raw, err)
	}
	return &Lease{OwnerIP: p[0], Expiry: exp, Generation: gen, Raw: raw}, nil
}

func expired(l *Lease) bool {
	return time.Now().Unix() >= l.Expiry
}
