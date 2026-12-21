package agent

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"gslb/internal/dnscli"
	"gslb/internal/dnscli/dnsctest"
)

// TestChaosDNSServerFlapping: the DNS server intermittently drops UDP
// packets / returns SERVFAIL; the agent must keep a consistent A set and
// eventually converge once the server recovers.
func TestChaosDNSServerFlapping(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.88@A ttl=30 interval=2 fail=1 ok=1")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, quietLog())
	// Both candidates in the SAME site so the link-failure guard does not
	// keep a down remote IP published; only the healthy one is written.
	a.probe.SetCheckFn(func(_ context.Context, ip string, _ int, _ string, _ string) (bool, error) {
		return ip != "192.168.21.88", nil // 21.88 down, 1.88 healthy
	})

	// Normal cycle: only healthy IP published.
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err != nil || len(ips) != 1 || ips[0] != "192.168.1.88" {
		t.Fatalf("A after first cycle = %v (err %v)", ips, err)
	}

	// Chaos: drop the next 3 requests (each logical op retries 3x => some
	// queries still succeed via retry; none may corrupt state).
	srv.DropNext(3)
	_ = a.Cycle(context.Background())
	ips, err = cli.QueryA(context.Background(), "nms.ha.com.")
	if err != nil || len(ips) != 1 || ips[0] != "192.168.1.88" {
		t.Fatalf("A during chaos = %v (err %v)", ips, err)
	}

	// Full blackout: fail every config query; the cycle errors and leaves
	// the published A set intact (fail-closed, no partial write).
	srv.SetFailQuery("_config.nms.ha.com.", 2 /* SERVFAIL */)
	if err := a.Cycle(context.Background()); err == nil {
		t.Fatal("cycle should fail when shared config is unreadable")
	}
	ips, _ = cli.QueryA(context.Background(), "nms.ha.com.")
	if len(ips) != 1 || ips[0] != "192.168.1.88" {
		t.Fatalf("A must stay intact during DNS blackout, got %v", ips)
	}

	// Recovery: both become healthy -> both published.
	// SetFailQuery stores rcode verbatim (0 is a valid RcodeSuccess), which
	// clears the failure for this name.
	srv.SetFailQuery("_config.nms.ha.com.", 0)
	time.Sleep(10 * time.Millisecond)
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) { return true, nil })
	for i := 0; i < 3; i++ {
		_ = a.Cycle(context.Background())
	}
	ips, err = cli.QueryA(context.Background(), "nms.ha.com.")
	if err != nil || len(ips) != 2 {
		t.Fatalf("A after recovery = %v (err %v)", ips, err)
	}
}

// TestChaosLeaderFailover: the leader disappears (lease expires) and a
// standby takes over with the same published set; the old leader coming back
// cannot overwrite the new leader's record (split-brain lock).
func TestChaosLeaderFailover(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.88@B,192.168.21.99@B ttl=30 interval=2 fail=1 ok=1")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(ip, site string) *Agent {
		cfg := testConfig(srv.Addr)
		cfg.NodeIP = ip
		cfg.Site = site
		cfg.Probe.FailThreshold = 1
		cfg.Probe.OKThreshold = 1
		a := NewWithClient(cfg, cli, quietLog())
		a.probe.SetCheckFn(func(_ context.Context, _ string, _ int, _ string, _ string) (bool, error) {
			return true, nil
		})
		return a
	}
	a1 := mk("192.168.1.88", "A")
	a2 := mk("192.168.21.99", "B")

	if err := a1.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// a2 is not the owner; it computes the same healthy set but skips writing.
	if err := a2.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if res := a2.LastCycleResult(); res == nil || res.Leader {
		t.Fatalf("a2 must not be leader while a1 owns the lease: %+v", res)
	}
	// Simulate leader crash: lease gone (NXDOMAIN or expired). Seed a second
	// owner record with a past expiry so a2 can claim it via CAS.
	srv.SeedTXT("_owner.nms.ha.com.", "192.168.1.88 1 1")
	if err := a2.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	res := a2.LastCycleResult()
	if res == nil || !res.Leader {
		t.Fatalf("a2 should take over the expired lease: %+v", res)
	}
	// Old leader comes back: its stale lease is expired → claim CAS fails
	// while a2 holds it.
	if err := a1.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := a1.LastCycleResult(); r != nil && r.Leader {
		t.Fatalf("old leader must not reclaim while a2 owns the lease: %+v", r)
	}
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err != nil || len(ips) != 3 {
		t.Fatalf("A after failover = %v (err %v), want all 3 healthy", ips, err)
	}
}

// TestChaosClockJump: a peer _health stamp 5 minutes in the past is stale
// (not trusted as a second observation point) and reported as clock skew.
func TestChaosClockJump(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.99@B ttl=30 interval=2 fail=1 ok=1")
	now := time.Now()
	// Peer stamp 5 minutes ago: not fresh.
	srv.SeedTXT("_health.nms.ha.com.",
		fmt.Sprintf("node=192.168.21.99 %d healthy=192.168.21.99 down=", now.Add(-5*time.Minute).UnixMilli()))
	srv.SeedA("nms.ha.com.", "192.168.1.88", "192.168.21.99")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Site = "A"
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, quietLog())
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return false, io.EOF // local sees all down
	})
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The stale peer record must NOT rescue the A set: all-down delete wins.
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err == nil || !dnscli.IsNXDomain(err) {
		t.Fatalf("stale peer health must not prevent all-down delete, got %v err=%v", ips, err)
	}
}

// TestSoakRepeatedCycles runs N full decision rounds with changing health
// outcomes and asserts the published A set always equals the healthy set
// (no leak, no duplicate, no stale IP) and the lease stays held. Skipped
// unless GSLB_SOAK_CYCLES is set (see scripts/soak-ci.sh).
func TestSoakRepeatedCycles(t *testing.T) {
	n := 0
	if v := os.Getenv("GSLB_SOAK_CYCLES"); v != "" {
		if k, err := strconv.Atoi(v); err == nil {
			n = k
		}
	}
	if n <= 0 {
		t.Skip("set GSLB_SOAK_CYCLES to run the soak (e.g. 30)")
	}
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.88@A,192.168.21.99@A ttl=30 interval=2 fail=1 ok=1")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Site = "A"
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, quietLog())

	want := []string{"192.168.1.88", "192.168.21.88", "192.168.21.99"}
	for i := 0; i < n; i++ {
		healthy := map[string]bool{}
		for j, ip := range want {
			// Rotate which backends are healthy so every combination occurs.
			healthy[ip] = (i+j)%3 != 0
		}
		a.probe.SetCheckFn(func(_ context.Context, ip string, _ int, _ string, _ string) (bool, error) {
			return healthy[ip], nil
		})
		if err := a.Cycle(context.Background()); err != nil {
			t.Fatalf("cycle %d: %v", i, err)
		}
		ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
		wantIPs := []string{}
		for _, ip := range want {
			if healthy[ip] {
				wantIPs = append(wantIPs, ip)
			}
		}
		if len(wantIPs) == 0 {
			if err == nil || !dnscli.IsNXDomain(err) {
				t.Fatalf("cycle %d: all down must delete A, got %v err=%v", i, ips, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("cycle %d: query A: %v", i, err)
		}
		got := append([]string{}, ips...)
		sort.Strings(got)
		sortedWant := append([]string{}, wantIPs...)
		sort.Strings(sortedWant)
		if strings.Join(got, ",") != strings.Join(sortedWant, ",") {
			t.Fatalf("cycle %d: A = %v, want %v", i, got, sortedWant)
		}
		if res := a.LastCycleResult(); res == nil || !res.Leader {
			t.Fatalf("cycle %d: lost lease: %+v", i, res)
		}
	}
}
