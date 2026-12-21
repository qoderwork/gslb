package dnscli

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestRealBindUpdate is an optional integration test against a real BIND9.
// It is skipped unless GSLB_BIND_ADDR is set (e.g. "127.0.0.1:53") together
// with the TSIG identity configured on that server:
//
//	GSLB_BIND_ADDR=127.0.0.1:53
//	GSLB_BIND_KEY=<path to key file>
//	GSLB_BIND_ZONE=realbind.test.      (zone must allow updates with the key)
//
// It exercises the RFC 2136 encodings that an in-process fake server cannot
// catch: prerequisite nxrrset (ClassNONE), RRset delete (ClassANY) and the
// TSIG-signed UPDATE round-trip against the real BIND.
func TestRealBindUpdate(t *testing.T) {
	addr := os.Getenv("GSLB_BIND_ADDR")
	if addr == "" {
		t.Skip("GSLB_BIND_ADDR not set; real BIND integration test skipped")
	}
	keyFile := os.Getenv("GSLB_BIND_KEY")
	zone := os.Getenv("GSLB_BIND_ZONE")
	if keyFile == "" || zone == "" {
		t.Fatal("GSLB_BIND_ADDR set but GSLB_BIND_KEY / GSLB_BIND_ZONE missing")
	}
	if !strings.HasSuffix(zone, ".") {
		zone += "."
	}
	svc := "svc." + zone
	owner := "_owner." + zone
	cfgTxt := "_config." + zone

	c, err := New(addr, "", keyFile, 3*time.Second)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	// 0. Clean slate: a previous run (or retry) may have left records behind.
	// Exact-RDATA delete of anything we created is best-effort.
	_ = c.Apply(ctx, Update{Zone: zone, Deletes: []string{svc + " A", owner + " TXT", cfgTxt + " TXT"}})

	// 1. Bootstrap-style add: prerequisite "config TXT does not exist" must
	// be encoded as ClassNONE + empty rdata (RFC 2136 §2.4.5); real BIND
	// answers NXRRSET/YXRRSET instead of FORMERR when this is wrong.
	err = c.Apply(ctx, Update{
		Zone:    zone,
		Prereqs: []string{PrereqNotExist(cfgTxt)},
		Adds: []string{
			cfgTxt + ` 300 IN TXT "backends=192.0.2.10@A"`,
		},
	})
	if err != nil && !IsPreconditionFailure(err) {
		t.Fatalf("bootstrap apply (nxrrset prereq) failed: %v", err)
	}

	// 2. Lease-style add + value CAS (yxrrset prereq with full rdata).
	lease := "192.0.2.10 4102444800 1"
	err = c.Apply(ctx, Update{
		Zone:    zone,
		Prereqs: []string{PrereqNotExist(owner)},
		Adds:    []string{owner + ` 30 IN TXT "` + lease + `"`},
	})
	if err != nil && !IsPreconditionFailure(err) {
		t.Fatalf("lease claim (nxrrset prereq) failed: %v", err)
	}

	// 3. RRset delete + add in one UPDATE (A record reconciliation). The
	// delete must be ClassANY + empty rdata (RFC 2136 §2.5.2); with the old
	// ClassNONE + 0.0.0.0 encoding BIND keeps the old A record.
	err = c.Apply(ctx, Update{
		Zone:    zone,
		Prereqs: []string{owner + ` 0 IN TXT "` + lease + `"`},
		Deletes: []string{svc + " A"},
		Adds:    []string{svc + " 30 IN A 198.51.100.7"},
	})
	if err != nil {
		t.Fatalf("A replace apply failed: %v", err)
	}
	ips, err := c.QueryA(ctx, svc)
	if err != nil {
		t.Fatalf("QueryA: %v", err)
	}
	if len(ips) != 1 || ips[0] != "198.51.100.7" {
		t.Errorf("A after replace = %v, want [198.51.100.7]", ips)
	}

	// 4. Delete the A RRset (all-down path) and read back empty.
	err = c.Apply(ctx, Update{
		Zone:    zone,
		Prereqs: []string{owner + ` 0 IN TXT "` + lease + `"`},
		Deletes: []string{svc + " A"},
	})
	if err != nil {
		t.Fatalf("A delete apply failed: %v", err)
	}
	ips, err = c.QueryA(ctx, svc)
	if err != nil && !IsNXDomain(err) {
		t.Fatalf("QueryA after delete: %v", err)
	}
	if len(ips) != 0 {
		t.Errorf("A after delete = %v, want empty", ips)
	}
}
