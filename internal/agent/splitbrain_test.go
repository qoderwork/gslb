package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"gslb/internal/dnscli"
)

// TestStaleLeaderCannotOverwrite verifies the second lock from plan §5.4:
// a leader that lost its lease must not be able to overwrite the A record
// written by its successor.
func TestStaleLeaderCannotOverwrite(t *testing.T) {
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	srv.SeedA("svc.ha.harman.com.", "192.168.1.88")

	// After a handover, the lease belongs to the new leader (generation 7).
	newLease := fmt.Sprintf("192.168.21.88 %d 7", time.Now().Add(30*time.Second).Unix())
	srv.SeedTXT("_owner.ha.harman.com.", newLease)

	// The stale leader tries to write using its OLD lease (generation 3).
	staleLease := fmt.Sprintf("192.168.1.88 %d 3", time.Now().Add(-10).Unix())
	up := dnscli.Update{
		Zone:    "ha.harman.com.",
		Prereqs: []string{`_owner.ha.harman.com. 30 IN TXT "` + escapeTXT(staleLease) + `"`},
		Deletes: []string{"svc.ha.harman.com. 0 IN A 0.0.0.0"},
		Adds:    []string{"svc.ha.harman.com. 30 IN A 10.0.0.99"},
	}
	if err := cli.Apply(ctx, up); err == nil {
		t.Fatal("stale leader's write should be rejected by prerequisite")
	} else if !dnscli.IsPreconditionFailure(err) {
		t.Errorf("expected precondition failure, got %v", err)
	}

	ips, err := cli.QueryA(ctx, "svc.ha.harman.com.")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "192.168.1.88" {
		t.Errorf("A record modified by stale leader: %v", ips)
	}

	// The CURRENT leader, with the matching lease text, succeeds.
	up2 := dnscli.Update{
		Zone:    "ha.harman.com.",
		Prereqs: []string{`_owner.ha.harman.com. 30 IN TXT "` + escapeTXT(newLease) + `"`},
		Deletes: []string{"svc.ha.harman.com. 0 IN A 0.0.0.0"},
		Adds:    []string{"svc.ha.harman.com. 30 IN A 192.168.21.88"},
	}
	if err := cli.Apply(ctx, up2); err != nil {
		t.Fatalf("current leader write failed: %v", err)
	}
	ips, _ = cli.QueryA(ctx, "svc.ha.harman.com.")
	if len(ips) != 1 || ips[0] != "192.168.21.88" {
		t.Errorf("current leader write not reflected: %v", ips)
	}
}

func escapeTXT(s string) string {
	return strings.ReplaceAll(s, `"`, `\"`)
}
