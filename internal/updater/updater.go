// Package updater turns a set of healthy backend IPs into an authoritative A
// RRset, idempotently and with a lease prerequisite guarding the write.
package updater

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"gslb/internal/dnscli"
)

// Updater writes the A record for one service name.
type Updater struct {
	dns       *dnscli.Client
	zone      string
	service   string // FQDN with trailing dot
	ownerTxt  string // FQDN of the lease TXT record
	recordTTL uint32
	log       *slog.Logger
}

func New(dns *dnscli.Client, zone, service, ownerTxt string, recordTTL uint32, log *slog.Logger) *Updater {
	return &Updater{dns: dns, zone: zone, service: ensureDot(service), ownerTxt: ensureDot(ownerTxt), recordTTL: recordTTL, log: log}
}

// SetRecordTTL overrides the TTL used for subsequent A writes (e.g. from the
// shared TXT ttl= field, so one edit applies to all nodes).
func (u *Updater) SetRecordTTL(ttl uint32) {
	if ttl > 0 {
		u.recordTTL = ttl
	}
}

func ensureDot(s string) string {
	if s == "" {
		return s
	}
	return strings.TrimSuffix(s, ".") + "."
}

// Result describes what an Apply decided to do.
type Result struct {
	Changed bool
	Target  []string
	Reason  string
}

// ReadbackError means the UPDATE was acknowledged but the authoritative
// read-back does not match the intended state. It is deliberately a distinct
// type from transport, parsing or prerequisite errors so the agent emits
// event=readback_mismatch only for a genuine write/read divergence.
type ReadbackError struct {
	Detail string
	Got    []string
	Want   []string
}

func (e *ReadbackError) Error() string {
	return fmt.Sprintf("updater: readback mismatch: %s (got %v want %v)", e.Detail, e.Got, e.Want)
}

// Apply reconciles the A record to healthyIPs.
//
// leaseText is the exact TXT value of the lease this node currently owns; it
// is placed as a prerequisite so a stale leader cannot overwrite a newer
// leader's A record. Callers must pass a currently-held lease.
//
// When healthyIPs is empty (all backends down) the A RRset is deleted so
// clients fail fast instead of hitting stale addresses; a later cycle writes
// the set again once backends recover.
func (u *Updater) Apply(ctx context.Context, healthyIPs []string, leaseText string) (Result, error) {
	target := normalize(healthyIPs)
	res := Result{Target: target}

	current, err := u.dns.QueryA(ctx, u.service)
	if err != nil {
		// A missing record (NXDOMAIN) is fine: treat current as empty.
		if !dnscli.IsNXDomain(err) {
			return res, fmt.Errorf("updater: read current A: %w", err)
		}
		current = nil
	}
	curNorm := normalize(current)

	if len(target) == 0 {
		if len(curNorm) == 0 {
			res.Reason = "no healthy backends; A set already empty"
			return res, nil
		}
		u.log.Warn("updater: all backends down, deleting A set", "event", "all_down_delete", "from", curNorm)
		up := dnscli.Update{
			Zone:    u.zone,
			Prereqs: []string{fmt.Sprintf(`%s 0 IN TXT "%s"`, u.ownerTxt, escapeTXT(leaseText))},
			Deletes: []string{u.service + " A"},
		}
		if err := u.dns.Apply(ctx, up); err != nil {
			if dnscli.IsPreconditionFailure(err) {
				res.Reason = "lost lease before delete; will retry next cycle"
				u.log.Warn("updater: lease prerequisite failed", "err", err)
				return res, nil
			}
			return res, fmt.Errorf("updater: delete A: %w", err)
		}
		got, err := u.dns.QueryA(ctx, u.service)
		if err != nil {
			if !dnscli.IsNXDomain(err) {
				return res, fmt.Errorf("updater: verify delete: %w", err)
			}
			got = nil
		}
		if gotNorm := normalize(got); len(gotNorm) != 0 {
			return res, &ReadbackError{
				Detail: "A RRset still present after delete",
				Got:    gotNorm,
			}
		}
		res.Changed = true
		res.Reason = "all backends down; A set deleted"
		return res, nil
	}

	if equalSet(curNorm, target) {
		res.Reason = "A set already matches; no write"
		return res, nil
	}

	u.log.Info("updater: writing A set", "from", current, "to", target)
	up := dnscli.Update{
		Zone: u.zone,
		// Second lock: only the current lease owner may write (plan §5.4).
		Prereqs: []string{
			fmt.Sprintf(`%s 0 IN TXT "%s"`, u.ownerTxt, escapeTXT(leaseText)),
		},
		Deletes: []string{u.service + " A"},
	}
	for _, ip := range target {
		up.Adds = append(up.Adds, fmt.Sprintf("%s %d IN A %s", u.service, u.recordTTL, ip))
	}
	if err := u.dns.Apply(ctx, up); err != nil {
		if dnscli.IsPreconditionFailure(err) {
			res.Reason = "lost lease before write; will retry next cycle"
			u.log.Warn("updater: lease prerequisite failed", "err", err)
			return res, nil
		}
		return res, fmt.Errorf("updater: apply A: %w", err)
	}

	// Read-back verification against the master.
	got, err := u.dns.QueryA(ctx, u.service)
	if err != nil {
		return res, fmt.Errorf("updater: verify A: %w", err)
	}
	if gotNorm := normalize(got); !equalSet(gotNorm, target) {
		return res, &ReadbackError{
			Detail: "A set differs after write",
			Got:    gotNorm,
			Want:   target,
		}
	}
	res.Changed = true
	res.Reason = "A set updated and verified"
	return res, nil
}

func escapeTXT(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func normalize(ips []string) []string {
	out := make([]string, 0, len(ips))
	seen := make(map[string]bool)
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip != "" && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

func equalSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
