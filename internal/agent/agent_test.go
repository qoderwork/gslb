package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"gslb/internal/config"
	"gslb/internal/dnscli"
	"gslb/internal/dnscli/dnsctest"
	"gslb/internal/updater"
)

const testSecret = "dGVzdC1zZWNyZXQ="

func quietLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testConfig(serverAddr string) *config.Config {
	cfg := config.Default()
	cfg.DNS.Server = serverAddr
	cfg.DNS.KeyName = "ha-dns-key."
	cfg.DNS.KeyFile = "/nonexistent" // we use NewWithClient
	cfg.Site = "A"
	cfg.NodeIP = "192.168.1.88"
	cfg.DNS.RecordTTL = 30
	return cfg
}

// TestCycleEndToEnd exercises the full decision path against an in-process
// authoritative DNS server: shared config -> probe -> lease CAS -> A write.
func TestCycleEndToEnd(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.",
		"backends=192.168.1.88@A,192.168.21.88@B,192.168.21.99@B ttl=45")

	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	log := quietLog()
	a := NewWithClient(cfg, cli, log)

	// Inject probe: all backends healthy.
	a.probe.SetCheckFn(func(_ context.Context, ip string, _ int, _ string, _ string) (bool, error) {
		return true, nil
	})

	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle 1: %v", err)
	}
	if got := srv.UpdateCount(); got == 0 {
		t.Error("no UPDATE was applied")
	}
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err != nil {
		t.Fatalf("QueryA: %v", err)
	}
	if len(ips) != 3 {
		t.Errorf("A set = %v, want 3 IPs", ips)
	}
	if got := srv.ATTL("nms.ha.com."); got != 45 {
		t.Errorf("A TTL = %d, want 45 from shared TXT ttl=", got)
	}

	// Second cycle: idempotent. The A set is unchanged so no new A write;
	// only the lease renewal may occur. Capture count before/after.
	before := srv.UpdateCount()
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle 2: %v", err)
	}
	after := srv.UpdateCount()
	// Lease renew counts as one UPDATE; A write would add another. Allow 1.
	if after-before > 1 {
		t.Errorf("cycle 2 applied %d updates, expected at most 1 (lease renew only)", after-before)
	}
}

// TestSingleWriterAcrossNodes verifies two agents contending for the same
// lease: only one owns it and writes A.
func TestSingleWriterAcrossNodes(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.88@B")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	cfgA := testConfig(srv.Addr)
	cfgA.NodeIP = "192.168.1.88"
	a1 := NewWithClient(cfgA, cli, quietLog())
	a1.probe.SetCheckFn(func(_ context.Context, _ string, _ int, _ string, _ string) (bool, error) {
		return true, nil
	})

	cfgB := testConfig(srv.Addr)
	cfgB.NodeIP = "192.168.21.88"
	a2 := NewWithClient(cfgB, cli, quietLog())
	a2.probe.SetCheckFn(func(_ context.Context, _ string, _ int, _ string, _ string) (bool, error) {
		return true, nil
	})

	// Both run one cycle; exactly one should acquire the lease.
	_ = a1.Cycle(context.Background())
	_ = a2.Cycle(context.Background())

	owner, err := cli.QueryTXT(context.Background(), "_owner.nms.ha.com.")
	if err != nil {
		t.Fatalf("owner TXT: %v", err)
	}
	if len(owner.Strings) == 0 {
		t.Fatal("no lease owner recorded")
	}
	fields := strings.Fields(owner.Strings[0])
	if len(fields) == 0 {
		t.Fatalf("malformed lease: %q", owner.Strings[0])
	}
	ownerIP := fields[0]
	t.Logf("lease owner: %s", ownerIP)
	if ownerIP != "192.168.1.88" && ownerIP != "192.168.21.88" {
		t.Errorf("unexpected lease owner: %q", ownerIP)
	}
}

// TestAllDownDeletesARecord verifies that when every backend is unhealthy the
// A RRset is removed (clients fail fast) rather than left stale.
func TestAllDownDeletesARecord(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.88@B,192.168.21.99@B")
	srv.SeedA("nms.ha.com.", "192.168.1.88", "192.168.21.88", "192.168.21.99")

	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, quietLog())
	a.probe.SetCheckFn(func(_ context.Context, _ string, _ int, _ string, _ string) (bool, error) {
		return false, io.ErrUnexpectedEOF
	})

	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err == nil {
		t.Fatalf("expected A record to be deleted, got %v", ips)
	}
	if !dnscli.IsNXDomain(err) {
		t.Fatalf("expected NXDOMAIN after cleanup, got %v", err)
	}
}

// TestBootstrapOnFirstRun: with an empty zone the agent writes its own
// settings + backend entry into _config.<zone> and proceeds to write A.
func TestBootstrapOnFirstRun(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, quietLog())
	a.probe.SetCheckFn(func(_ context.Context, _ string, _ int, _ string, _ string) (bool, error) {
		return true, nil
	})

	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("first cycle: %v", err)
	}
	txt, err := cli.QueryTXT(context.Background(), cfg.DNS.ConfigTxt)
	if err != nil {
		t.Fatalf("config TXT not created: %v", err)
	}
	joined := strings.Join(txt.Strings, " ")
	if !strings.Contains(joined, "backends=192.168.1.88@A") {
		t.Errorf("bootstrap TXT missing self backend: %q", joined)
	}
	if !strings.Contains(joined, "probe=") || !strings.Contains(joined, "ttl=") {
		t.Errorf("bootstrap TXT missing settings: %q", joined)
	}
	ips, err := cli.QueryA(context.Background(), cfg.DNS.ServiceName)
	if err != nil || len(ips) != 1 || ips[0] != "192.168.1.88" {
		t.Errorf("A after bootstrap: ips=%v err=%v", ips, err)
	}
	// second cycle must not add duplicate TXT records
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("second cycle: %v", err)
	}
	txt2, _ := cli.QueryTXT(context.Background(), cfg.DNS.ConfigTxt)
	if len(txt2.Strings) != len(txt.Strings) {
		t.Errorf("second cycle duplicated TXT records: %v -> %v", txt.Strings, txt2.Strings)
	}
}

// TestSelfRegisterMultiNode: on a fresh zone every node adds its own backends
// entry (even if another node already created the TXT), so all nodes appear.
func TestSelfRegisterMultiNode(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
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
	a2 := mk("192.168.21.88", "B")
	if err := a1.Cycle(context.Background()); err != nil {
		t.Fatalf("node1 cycle: %v", err)
	}
	if err := a2.Cycle(context.Background()); err != nil {
		t.Fatalf("node2 cycle: %v", err)
	}
	txt, err := cli.QueryTXT(context.Background(), a1.cfg.DNS.ConfigTxt)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(txt.Strings, " ")
	for _, want := range []string{"backends=192.168.1.88@A", "backends=192.168.21.88@B", "probe="} {
		if !strings.Contains(joined, want) {
			t.Errorf("config TXT missing %q: %q", want, joined)
		}
	}
	// second cycle of node1 must not duplicate its entry
	if err := a1.Cycle(context.Background()); err != nil {
		t.Fatalf("node1 second cycle: %v", err)
	}
	txt2, _ := cli.QueryTXT(context.Background(), a1.cfg.DNS.ConfigTxt)
	if len(txt2.Strings) != len(txt.Strings) {
		t.Errorf("duplicate entries: %v -> %v", txt.Strings, txt2.Strings)
	}
}

func TestConfigWatchWarnsOnceOnDrift(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gslb.yaml")
	if err := os.WriteFile(path, []byte("site: A\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := newConfigWatch(path)
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	w.check(log)
	if strings.Contains(buf.String(), "config changed") {
		t.Fatalf("unexpected warning for unchanged file: %s", buf.String())
	}

	future := time.Now().Add(2 * time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	w.check(log)
	w.check(log)
	if got := strings.Count(buf.String(), "local config changed on disk"); got != 1 {
		t.Errorf("warning count = %d, want 1: %s", got, buf.String())
	}
}

func TestCycleHeartbeatsAtEveryStep(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := NewWithClient(testConfig(srv.Addr), cli, quietLog())
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return true, nil
	})
	pings := 0
	if err := a.Cycle(context.Background(), func() { pings++ }); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	// start, after config, after probe, after lease, after A apply.
	if pings != 5 {
		t.Errorf("heartbeat calls = %d, want 5", pings)
	}
}

func TestManagedBackendsNotOverriddenByRunningNode(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.",
		"backends=192.168.21.88@B ttl=30 interval=2 fail=3 ok=2 probe=https:/nginxHealth:1443 managed=1")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Site = "A"
	a := NewWithClient(cfg, cli, quietLog())
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return true, nil
	})
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	txt, err := cli.QueryTXT(context.Background(), cfg.DNS.ConfigTxt)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(txt.Strings, " ")
	if strings.Contains(joined, "192.168.1.88") {
		t.Errorf("running node re-added itself to managed backends: %q", joined)
	}
	if !strings.Contains(joined, "managed=1") {
		t.Errorf("managed marker lost: %q", joined)
	}
}

func TestSharedIntervalApplied(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.",
		"backends=192.168.1.88@A ttl=30 interval=5 fail=3 ok=2 probe=https:/nginxHealth:1443")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := NewWithClient(testConfig(srv.Addr), cli, quietLog())
	if _, err := a.readSharedConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := a.interval(); got != 5*time.Second {
		t.Errorf("interval = %s, want 5s from shared TXT", got)
	}
}

func TestSharedIntervalClampedToLeaseTTL(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.",
		"backends=192.168.1.88@A ttl=30 interval=60 fail=3 ok=2 probe=https:/nginxHealth:1443")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := NewWithClient(testConfig(srv.Addr), cli, quietLog())
	if _, err := a.readSharedConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Defaults: lease.ttl=30s, cycle budget=13s (watchdog 15s-2s), so the
	// cap is (30-13)/2 = 8s; the shared 60s must be clamped to that.
	if got := a.interval(); got != 8*time.Second {
		t.Errorf("interval = %s, want clamp to 8s", got)
	}
}

// TestMissingSharedTuningKeepsLocalValues verifies the fallback contract:
// fail/ok/interval absent from the TXT must not be replaced by the parser's
// built-in defaults (3/2/2s); the local YAML values stay in effect.
func TestMissingSharedTuningKeepsLocalValues(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.Probe.Interval = 5 * time.Second
	cfg.Probe.FailThreshold = 7
	cfg.Probe.OKThreshold = 4
	a := NewWithClient(cfg, cli, quietLog())
	if _, err := a.readSharedConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := a.interval(); got != 5*time.Second {
		t.Errorf("interval = %s, want local 5s when TXT omits interval=", got)
	}
	if failN, okN := a.probe.Thresholds(); failN != 7 || okN != 4 {
		t.Errorf("thresholds = %d/%d, want local 7/4 when TXT omits fail=/ok=", failN, okN)
	}
}

func TestClampWarningLoggedOncePerValue(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	a := NewWithClient(testConfig("127.0.0.1:0"), nil, log)
	for i := 0; i < 3; i++ {
		a.setInterval(60 * time.Second)
	}
	if n := strings.Count(buf.String(), "exceeds lease safety bound"); n != 1 {
		t.Fatalf("clamp warnings for repeated 60s = %d, want 1; log:\n%s", n, buf.String())
	}
	// A valid interval rearms the warning, so a later fresh oversized edit
	// is reported again.
	a.setInterval(2 * time.Second)
	a.setInterval(60 * time.Second)
	if n := strings.Count(buf.String(), "exceeds lease safety bound"); n != 2 {
		t.Fatalf("clamp warnings after re-arm = %d, want 2; log:\n%s", n, buf.String())
	}
}

// TestStructuredEventsEmitted checks the event= field contract used for
// log-based alerting: leader_acquired on becoming owner, all_down when no
// backend survives, and leader_lost when ownership drops.
func TestStructuredEventsEmitted(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, log)
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return false, io.EOF
	})
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, `event=leader_acquired`) {
		t.Errorf("missing event=leader_acquired: %s", out)
	}
	if !strings.Contains(out, `event=all_down`) {
		t.Errorf("missing event=all_down: %s", out)
	}
	// Lose ownership: another node takes the lease.
	srv.SeedTXT("_owner.nms.ha.com.", "192.168.21.99 9999999999 9")
	buf.Reset()
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle 2: %v", err)
	}
	if !strings.Contains(buf.String(), `event=leader_lost`) {
		t.Errorf("missing event=leader_lost: %s", buf.String())
	}
}

// TestPeersHealthyPreventsBlindDelete: leader's local probe sees no healthy
// backend, but a peer's fresh health record still reports healthy IPs; the
// A set must be kept (probe path blind, not a real outage).
func TestPeersHealthyPreventsBlindDelete(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.",
		"backends=192.168.1.88@A,192.168.21.99@B ttl=30")
	srv.SeedA("nms.ha.com.", "192.168.1.88", "192.168.21.99")
	now := time.Now().UnixMilli()
	peerRec := fmt.Sprintf(`node=192.168.21.99 %d healthy=192.168.21.99 down=`, now)
	srv.SeedTXT("_health.nms.ha.com.", peerRec)
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, log)
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return false, io.EOF
	})
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 {
		t.Errorf("A set = %v, want kept [192.168.1.88 192.168.21.99]", ips)
	}
	if !strings.Contains(buf.String(), `event=probe_blind`) {
		t.Errorf("missing event=probe_blind: %s", buf.String())
	}
}

// TestNoPeerHealthyStillDeletes: no fresh peer record -> real all-down ->
// delete A as before.
func TestNoPeerHealthyStillDeletes(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.",
		"backends=192.168.1.88@A,192.168.21.99@B ttl=30")
	srv.SeedA("nms.ha.com.", "192.168.1.88", "192.168.21.99")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, quietLog())
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return false, io.EOF
	})
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err != nil && !dnscli.IsNXDomain(err) {
		t.Fatalf("QueryA: %v", err)
	}
	if len(ips) != 0 {
		t.Errorf("A set = %v, want deleted", ips)
	}
}

// TestWriteHealthTXT: every Cycle publishes this node's view to _health.<zone>.
func TestWriteHealthTXT(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := NewWithClient(testConfig(srv.Addr), cli, quietLog())
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return true, nil
	})
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	res, err := cli.QueryTXT(context.Background(), "_health.nms.ha.com.")
	if err != nil {
		t.Fatalf("query health TXT: %v", err)
	}
	if len(res.Strings) == 0 || !strings.Contains(res.Strings[0], "node=192.168.1.88") ||
		!strings.Contains(res.Strings[0], "healthy=192.168.1.88") {
		t.Errorf("health TXT = %v", res.Strings)
	}
}

// TestHealthTXTReplacedNotAccumulated guards the _health RRset against
// unbounded growth: a stale record left by a previous run of the SAME node is
// reconciled on the first cycle, and every later cycle atomically deletes the
// previous RR before adding the new one. Peer records must never be touched.
func TestHealthTXTReplacedNotAccumulated(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")
	srv.SeedTXT("_health.nms.ha.com.",
		"node=192.168.1.88 1 healthy=stale down=",
		"node=192.168.21.99 2 healthy=192.168.21.99 down=")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := NewWithClient(testConfig(srv.Addr), cli, quietLog())
	// This case asserts own-RR reconciliation only; disable the separate
	// leader GC so its ancient (timestamp=2) peer fixture is not purged here.
	a.cfg.DNS.HealthGCRetention = 0
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return true, nil
	})

	for i := 0; i < 4; i++ {
		if err := a.Cycle(context.Background()); err != nil {
			t.Fatalf("cycle %d: %v", i+1, err)
		}
	}

	res, err := cli.QueryTXT(context.Background(), "_health.nms.ha.com.")
	if err != nil {
		t.Fatalf("query health TXT: %v", err)
	}
	var own, peer int
	for _, s := range res.Strings {
		switch {
		case strings.HasPrefix(s, "node=192.168.1.88 "):
			own++
		case strings.HasPrefix(s, "node=192.168.21.99 "):
			peer++
		}
	}
	if own != 1 {
		t.Errorf("own health records = %d (%v), want exactly 1", own, res.Strings)
	}
	if peer != 1 {
		t.Errorf("peer health records = %d (%v), want exactly 1 untouched", peer, res.Strings)
	}
	if len(res.Strings) != 2 {
		t.Errorf("health RRset size = %d (%v), want 2 (one own + one peer)", len(res.Strings), res.Strings)
	}
}

// TestHealthReadErrorKeepsAOnAllDown verifies the fail-safe direction: when
// the local probe sees zero healthy backends but the peer-health read fails
// with a non-NXDOMAIN DNS error, the leader must keep the published A set and
// emit event=health_read_error instead of deleting everything on unknown state.
func TestHealthReadErrorKeepsAOnAllDown(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.",
		"backends=192.168.1.88@A,192.168.21.99@B ttl=30")
	srv.SeedA("nms.ha.com.", "192.168.1.88", "192.168.21.99")
	srv.SetFailQuery("_health.nms.ha.com.", dns.RcodeServerFailure)
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, log)
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return false, io.EOF
	})

	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err != nil {
		t.Fatalf("QueryA after failed health read: %v", err)
	}
	if len(ips) != 2 {
		t.Errorf("A set = %v, want kept [192.168.1.88 192.168.21.99] on health read error", ips)
	}
	if !strings.Contains(buf.String(), `event=health_read_error`) {
		t.Errorf("missing event=health_read_error: %s", buf.String())
	}
}

// TestParseHealthRecords covers the shared _health parser: field parsing and
// the symmetric freshness window (age too old OR timestamp too far in the
// future must both be Fresh=false), plus skipping malformed lines.
func TestParseHealthRecords(t *testing.T) {
	now := time.UnixMilli(1_700_000_000_000)
	fresh := 30 * time.Second
	ms := func(d time.Duration) string { return fmt.Sprintf("%d", now.Add(d).UnixMilli()) }

	values := []string{
		"node=10.0.0.1 " + ms(0) + " healthy=10.0.0.1,10.0.0.2 down=10.0.0.3",
		"node=10.0.0.2 " + ms(-time.Hour) + " healthy=10.0.0.2 down=",
		"node=10.0.0.3 " + ms(time.Hour) + " healthy=10.0.0.3 down=",
		"garbage-line",
		"node=10.0.0.4 not-a-millis healthy= down=",
	}
	recs := ParseHealthRecords(values, now, fresh)
	if len(recs) != 3 {
		t.Fatalf("parsed %d records, want 3 (malformed lines skipped): %+v", len(recs), recs)
	}
	byNode := map[string]HealthRecord{}
	for _, r := range recs {
		byNode[r.Node] = r
	}

	current := byNode["10.0.0.1"]
	if !current.Fresh || current.Age != 0 {
		t.Errorf("current record: Fresh=%v Age=%v, want fresh/0", current.Fresh, current.Age)
	}
	if got := strings.Join(current.Healthy, ","); got != "10.0.0.1,10.0.0.2" {
		t.Errorf("healthy=%v", current.Healthy)
	}
	if got := strings.Join(current.Down, ","); got != "10.0.0.3" {
		t.Errorf("down=%v", current.Down)
	}
	if old := byNode["10.0.0.2"]; old.Fresh {
		t.Errorf("1h-old record must be stale, age=%v", old.Age)
	}
	if future := byNode["10.0.0.3"]; future.Fresh {
		t.Errorf("1h-in-the-future record must fail symmetric freshness, age=%v", future.Age)
	}
}

// TestProbeBlindEventDedup ensures the probe_blind warning fires once while
// the blind state persists, not once per cycle.
func TestProbeBlindEventDedup(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")
	srv.SeedTXT("_health.nms.ha.com.",
		"node=192.168.21.99 "+fmt.Sprintf("%d", time.Now().UnixMilli())+" healthy=192.168.21.99 down=")
	srv.SeedA("nms.ha.com.", "192.168.1.88", "192.168.21.99")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	a := NewWithClient(testConfig(srv.Addr), cli, slog.New(slog.NewTextHandler(&buf, nil)))
	a.cfg.NodeIP = "192.168.1.88"
	a.cfg.Probe.FailThreshold = 1
	a.cfg.Probe.OKThreshold = 1
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return false, io.EOF
	})

	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle 1: %v", err)
	}
	first := a.LastCycleResult()
	if first == nil {
		t.Fatal("LastCycleResult is nil after first Cycle")
	}
	if first.Action != "kept" || first.SkipReason != "probe_blind" || !first.Leader {
		t.Errorf("first result = action=%q skip=%q leader=%v, want kept/probe_blind/true",
			first.Action, first.SkipReason, first.Leader)
	}
	if !cycleHasEvent(first, "probe_blind") {
		t.Errorf("first structured result events missing probe_blind: %+v", first.Events)
	}

	for i := 1; i < 3; i++ {
		if err := a.Cycle(context.Background()); err != nil {
			t.Fatalf("cycle %d: %v", i+1, err)
		}
	}
	if n := strings.Count(buf.String(), "event=probe_blind"); n != 1 {
		t.Errorf("probe_blind count = %d, want exactly 1 across 3 blind cycles:\n%s", n, buf.String())
	}
	res := a.LastCycleResult()
	if res == nil {
		t.Fatal("LastCycleResult is nil after Cycle")
	}
	if res.Action != "kept" || res.SkipReason != "probe_blind" || !res.Leader {
		t.Errorf("last result = action=%q skip=%q leader=%v, want kept/probe_blind/true",
			res.Action, res.SkipReason, res.Leader)
	}
}

// TestUntaggedBackendsWorkWithInfoHint: a _config backends entry without
// @SITE works normally (base function: probe -> A update / all-down delete)
// and the agent logs one Info-level hint (event=backends_untagged), never a
// warning, because the link guard is an optional feature.
func TestUntaggedBackendsWorkWithInfoHint(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,172.16.9.20 ttl=30")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	cfg := testConfig(srv.Addr)
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, slog.New(slog.NewTextHandler(&buf, nil)))
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return true, nil
	})
	for i := 0; i < 3; i++ {
		if err := a.Cycle(context.Background()); err != nil {
			t.Fatalf("cycle %d: %v", i+1, err)
		}
	}
	// Base function unaffected: both backends (tagged and untagged) published.
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err != nil || len(ips) != 2 {
		t.Fatalf("A = %v (err=%v), want both tagged and untagged healthy: %v",
			ips, err, buf.String())
	}
	if n := strings.Count(buf.String(), "event=backends_untagged"); n != 1 {
		t.Errorf("backends_untagged count = %d, want exactly 1 across 3 cycles:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "172.16.9.20") || !strings.Contains(buf.String(), "level=INFO") {
		t.Errorf("hint must be INFO and name the untagged IP:\n%s", buf.String())
	}
}

// TestUntaggedBackendsAllDownStillDeletes: without @SITE the base all-down
// path still deletes the A set (only the link guard is skipped).
func TestUntaggedBackendsAllDownStillDeletes(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,172.16.9.20 ttl=30")
	srv.SeedA("nms.ha.com.", "192.168.1.88", "172.16.9.20")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, quietLog())
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return false, io.EOF
	})
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	ips, err := cli.QueryA(context.Background(), "nms.ha.com.")
	if err == nil || !dnscli.IsNXDomain(err) {
		t.Fatalf("expected A set deleted on all-down, got ips=%v err=%v", ips, err)
	}
}

// TestClockSkewPeers: peers whose _health timestamp is off by more than the
// threshold are reported; own record and within-threshold peers are not.
func TestClockSkewPeers(t *testing.T) {
	now := time.Now()
	records := []HealthRecord{
		{Node: "192.168.1.88", At: now},                         // local node: ignored
		{Node: "192.168.21.99", At: now.Add(-10 * time.Second)}, // within threshold
		{Node: "192.168.21.88", At: now.Add(-2 * time.Minute)},  // behind (old stamp)
		{Node: "192.168.1.99", At: now.Add(5 * time.Minute)},    // ahead (peer clock fast)
	}
	skew := ClockSkewPeers(records, "192.168.1.88", now, ClockSkewWarnThreshold)
	if len(skew) != 2 {
		t.Fatalf("skew = %+v, want 2", skew)
	}
	byNode := map[string]time.Duration{}
	for _, s := range skew {
		byNode[s.Node] = s.Age
	}
	if byNode["192.168.21.88"] <= 0 {
		t.Errorf("192.168.21.88 age = %v, want positive (stamp in the past)", byNode["192.168.21.88"])
	}
	if byNode["192.168.1.99"] >= 0 {
		t.Errorf("192.168.1.99 age = %v, want negative (stamp in the future)", byNode["192.168.1.99"])
	}
}

func cycleHasEvent(res *CycleResult, name string) bool {
	if res == nil {
		return false
	}
	for _, e := range res.Events {
		if e.Event == name {
			return true
		}
	}
	return false
}

// TestHealthReadErrorEventDedup ensures health_read_error warns once while
// the _health read keeps failing.
func TestHealthReadErrorEventDedup(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.99@B ttl=30")
	srv.SeedA("nms.ha.com.", "192.168.1.88", "192.168.21.99")
	srv.SetFailQuery("_health.nms.ha.com.", dns.RcodeServerFailure)
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, slog.New(slog.NewTextHandler(&buf, nil)))
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return false, io.EOF
	})

	for i := 0; i < 3; i++ {
		if err := a.Cycle(context.Background()); err != nil {
			t.Fatalf("cycle %d: %v", i+1, err)
		}
	}
	if n := strings.Count(buf.String(), "event=health_read_error"); n != 1 {
		t.Errorf("health_read_error count = %d, want exactly 1 across 3 failing cycles:\n%s", n, buf.String())
	}
}

// TestReadbackMismatchClassified verifies A2: when the UPDATE succeeds but
// the authoritative answer still disagrees, the agent logs
// event=readback_mismatch with a typed *updater.ReadbackError, not the generic
// a_apply_failed event.
func TestReadbackMismatchClassified(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")
	srv.SeedA("nms.ha.com.", "10.0.0.9")
	// Pin every A read (initial set AND post-write read-back) to a wrong value.
	srv.SetQueryAPin("nms.ha.com.", "10.9.9.9")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, slog.New(slog.NewTextHandler(&buf, nil)))
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return true, nil
	})

	err = a.Cycle(context.Background())
	if err == nil {
		t.Fatal("Cycle must fail when read-back stays mismatched")
	}
	var rb *updater.ReadbackError
	if !errors.As(err, &rb) {
		t.Fatalf("Cycle error %v does not wrap *updater.ReadbackError", err)
	}
	if !strings.Contains(buf.String(), "event=readback_mismatch") {
		t.Errorf("missing event=readback_mismatch:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "event=a_apply_failed") {
		t.Errorf("generic a_apply_failed must not be used for readback mismatch:\n%s", buf.String())
	}
}

// TestCycleResultApplied verifies the structured result of a successful
// write cycle carries leader/action/target/changed plus captured events.
func TestCycleResultApplied(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")
	srv.SeedA("nms.ha.com.", "10.0.0.9")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Probe.FailThreshold = 1
	cfg.Probe.OKThreshold = 1
	a := NewWithClient(cfg, cli, slog.New(slog.NewTextHandler(&buf, nil)))
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) {
		return true, nil
	})

	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("Cycle: %v", err)
	}
	res := a.LastCycleResult()
	if res == nil {
		t.Fatal("nil CycleResult")
	}
	if !res.Leader || res.Action != "applied" || !res.Changed {
		t.Errorf("leader=%v action=%q changed=%v, want true/applied/true",
			res.Leader, res.Action, res.Changed)
	}
	if len(res.Target) != 1 || res.Target[0] != "192.168.1.88" {
		t.Errorf("target=%v, want [192.168.1.88]", res.Target)
	}
	if res.Error != "" {
		t.Errorf("unexpected error field: %q", res.Error)
	}
	if !cycleHasEvent(res, "a_set_changed") {
		t.Errorf("events must include a_set_changed: %+v", res.Events)
	}
	if res.FinishedAt.Before(res.StartedAt) {
		t.Errorf("finished %v before started %v", res.FinishedAt, res.StartedAt)
	}
}

func TestSelectStaleHealthBodies(t *testing.T) {
	now := time.Now()
	oldBody := "node=10.0.0.9 " + fmt.Sprintf("%d", now.Add(-2*time.Hour).UnixMilli()) + " healthy=10.0.0.9 down="
	futureBody := "node=10.0.0.10 " + fmt.Sprintf("%d", now.Add(2*time.Hour).UnixMilli()) + " healthy=10.0.0.10 down="
	freshBody := "node=10.0.0.11 " + fmt.Sprintf("%d", now.UnixMilli()) + " healthy=10.0.0.11 down="
	garbage := "not-a-health-record"
	values := []string{oldBody, futureBody, freshBody, garbage}

	stale := SelectStaleHealthBodies(values, now, time.Hour, false)
	if len(stale) != 2 {
		t.Fatalf("stale selection = %v, want old+future only", stale)
	}
	all := SelectStaleHealthBodies(values, now, time.Hour, true)
	if len(all) != 3 {
		t.Fatalf("all selection = %d bodies, want 3 parseable (garbage excluded)", len(all))
	}
}

// TestDeleteHealthRecordsDoesExactRdataDelete verifies the shared purge
// helper removes selected RRs while keeping fresh and malformed siblings.
func TestDeleteHealthRecords(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	now := time.Now()
	oldBody := "node=10.0.0.9 " + fmt.Sprintf("%d", now.Add(-2*time.Hour).UnixMilli()) + " healthy=10.0.0.9 down="
	freshBody := "node=10.0.0.11 " + fmt.Sprintf("%d", now.UnixMilli()) + " healthy=10.0.0.11 down="
	garbage := "not-a-health-record"
	srv.SeedTXT("_health.nms.ha.com.", oldBody, freshBody, garbage)

	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := DeleteHealthRecords(context.Background(), cli,
		"_health.nms.ha.com.", "nms.ha.com.", []string{oldBody}); err != nil {
		t.Fatalf("DeleteHealthRecords: %v", err)
	}
	res, err := cli.QueryTXT(context.Background(), "_health.nms.ha.com.")
	if err != nil {
		t.Fatalf("post-delete query: %v", err)
	}
	joined := strings.Join(res.Strings, "\n")
	if strings.Contains(joined, "node=10.0.0.9") {
		t.Errorf("stale RR still present: %v", res.Strings)
	}
	if !strings.Contains(joined, "node=10.0.0.11") || !strings.Contains(joined, garbage) {
		t.Errorf("fresh/malformed siblings must remain: %v", res.Strings)
	}
}

// TestLeaderGCDeletesOnlyStalePeers exercises the automatic leader GC path:
// it must remove stale peer RRs but never this node's own fresh RR, fresh
// peers, or unparseable lines, and must emit event=health_gc.
// TestLeaderGCDeletesOnlyStalePeers exercises the automatic leader GC path:
// it must remove stale RRs (peer AND this node's own orphaned old record),
// preserve fresh records and unparseable lines, and emit event=health_gc.
func TestLeaderGCDeletesOnlyStalePeers(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	now := time.Now()
	ownFresh := "node=192.168.1.88 " + fmt.Sprintf("%d", now.UnixMilli()) + " healthy=192.168.1.88 down="
	ownStale := "node=192.168.1.88 " + fmt.Sprintf("%d", now.Add(-2*time.Hour).UnixMilli()) + " healthy=192.168.1.88 down="
	stalePeer := "node=10.0.0.9 " + fmt.Sprintf("%d", now.Add(-2*time.Hour).UnixMilli()) + " healthy=10.0.0.9 down="
	freshPeer := "node=10.0.0.10 " + fmt.Sprintf("%d", now.UnixMilli()) + " healthy=10.0.0.10 down="
	garbage := "not-a-health-record"
	srv.SeedTXT("_health.nms.ha.com.", ownFresh, ownStale, stalePeer, freshPeer, garbage)

	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.DNS.HealthGCRetention = time.Hour
	a := NewWithClient(cfg, cli, slog.New(slog.NewTextHandler(&buf, nil)))

	a.gcHealthRecords(context.Background())

	res, err := cli.QueryTXT(context.Background(), "_health.nms.ha.com.")
	if err != nil {
		t.Fatalf("query after GC: %v", err)
	}
	joined := strings.Join(res.Strings, "\n")
	if strings.Contains(joined, "node=10.0.0.9") {
		t.Errorf("stale peer RR was not GC'd: %v", res.Strings)
	}
	if strings.Contains(joined, ownStale) {
		t.Errorf("stale own orphan RR was not GC'd: %v", res.Strings)
	}
	for _, want := range []string{ownFresh, "node=10.0.0.10", garbage} {
		if !strings.Contains(joined, want) {
			t.Errorf("GC must preserve %q; remaining=%v", want, res.Strings)
		}
	}
	if !strings.Contains(buf.String(), "event=health_gc") {
		t.Errorf("missing event=health_gc:\n%s", buf.String())
	}

	// Throttle: a second immediate scan must not issue another delete even
	// if a stale RR somehow appeared; lastHealthGC gates it.
	if a.lastHealthGC.IsZero() {
		t.Error("lastHealthGC not stamped after GC scan")
	}
}

// D: with managed=1 a node syncs only its own @site to the local YAML site
// without adding/removing IPs or touching peer entries.
func TestSyncOwnSiteWhenManaged(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.",
		"backends=192.168.1.88@A,192.168.21.88@B,192.168.21.99@B ttl=30 interval=2 fail=3 ok=2 probe=https:/nginxHealth:1443 managed=1")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(srv.Addr)
	cfg.NodeIP = "192.168.1.88"
	cfg.Site = "local"
	a := NewWithClient(cfg, cli, quietLog())
	if _, err := a.readSharedConfig(context.Background()); err != nil {
		t.Fatalf("readSharedConfig: %v", err)
	}
	txt, err := cli.QueryTXT(context.Background(), "_config.nms.ha.com.")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(txt.Strings, " ")
	if !strings.Contains(joined, "192.168.1.88@LOCAL") && !strings.Contains(joined, "192.168.1.88@local") {
		t.Errorf("own site not synced: %q", joined)
	}
	if !strings.Contains(joined, "192.168.21.88@B") || !strings.Contains(joined, "192.168.21.99@B") {
		t.Errorf("peer entries must be untouched: %q", joined)
	}
	if strings.Count(joined, "backends=") != 1 {
		t.Errorf("backends record count changed: %q", joined)
	}
	// Second call must be a no-op (no rewrite).
	before := srv.UpdateCount()
	if _, err := a.readSharedConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := srv.UpdateCount() - before; got != 0 {
		t.Errorf("second sync applied %d updates, want 0", got)
	}
}

// TestMetricsObservedAfterCycle: one Cycle pushes gauges (owner/healthy/down/
// backends/target) and events into the collector exposed on /metrics.
func TestMetricsObservedAfterCycle(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.88@B ttl=30")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Shared fail=1 so the down backend is reflected after one round
	// (SetFailThreshold from a shared TXT would override a local value).
	// Both backends in the SAME site (A) so the link-failure guard cannot
	// keep the failed one published: healthy=1, down=1.
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.1.99@A ttl=30 interval=2 fail=1 ok=1 probe=https:/nginxHealth:1443")
	a := NewWithClient(testConfig(srv.Addr), cli, quietLog())
	a.probe.SetCheckFn(func(_ context.Context, ip string, _ int, _ string, _ string) (bool, error) {
		return ip == "192.168.1.88", nil
	})
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	a.Metrics().Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{
		"gslb_is_owner 1",
		"gslb_healthy_backends 1",
		"gslb_down_backends 1",
		"gslb_backends_configured 2",
		`gslb_cycles_total 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q://n%s", want, body)
		}
	}
}

// TestAlertWebhookReceivesCriticalEvent: a critical event emitted during a
// Cycle is POSTed to the configured alert webhook.
func TestAlertWebhookReceivesCriticalEvent(t *testing.T) {
	var got atomic.Int32
	var event string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Add(1)
		var p struct {
			Event string `json:"event"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		event = p.Event
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// A cycle that fails produces no events; force a critical one by making
	// this node owner then removing the lease from under it (leader_lost).
	dnsSrv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	dnsSrv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")
	cli, err := dnscli.NewWithSecret(dnsSrv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(dnsSrv.Addr)
	cfg.Alert.URL = srv.URL
	a := NewWithClient(cfg, cli, quietLog())
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) { return true, nil })
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Another node takes over -> leader_lost is a critical event.
	dnsSrv.SeedTXT("_owner.nms.ha.com.", "192.168.21.99 9999999999 9")
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The webhook worker is asynchronous; flush the queue before asserting.
	a.CloseEvents(2 * time.Second)
	if got.Load() == 0 || event != "leader_lost" {
		t.Errorf("webhook calls=%d event=%q, want leader_lost", got.Load(), event)
	}
}

// TestRunLevelFailureEventsDispatched locks the P1 fix: cycle_failing and
// cycle_recovered are produced by the Run loop outside Cycle, so they must
// still reach the webhook and the gslb_events_total counter via the event bus.
// The threshold event must fire exactly once even if failures continue.
func TestRunLevelFailureEventsDispatched(t *testing.T) {
	gotEvents := make(chan string, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Event string `json:"event"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		select {
		case gotEvents <- p.Event:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// No DNS client is needed: reportCycleOutcome only touches the event bus.
	// The default critical allow-list contains both cycle_failing and
	// cycle_recovered, so no explicit Alert.Events override is needed.
	cfg := testConfig("127.0.0.1:0")
	cfg.Alert.URL = srv.URL
	a := NewWithClient(cfg, nil, quietLog())

	a.reportCycleOutcome(errors.New("dns down 1"))
	a.reportCycleOutcome(errors.New("dns down 2"))
	a.reportCycleOutcome(errors.New("dns down 3")) // reaches threshold -> cycle_failing
	a.reportCycleOutcome(errors.New("dns down 4")) // must not emit a second one
	a.reportCycleOutcome(nil)                      // recovery -> cycle_recovered

	a.CloseEvents(2 * time.Second) // deterministic flush + happens-before for assertions

	var webhook []string
drain:
	for {
		select {
		case e := <-gotEvents:
			webhook = append(webhook, e)
		default:
			break drain
		}
	}
	if len(webhook) != 2 || webhook[0] != "cycle_failing" || webhook[1] != "cycle_recovered" {
		t.Fatalf("webhook events = %v, want [cycle_failing cycle_recovered]", webhook)
	}

	body := a.Metrics().Text()
	for _, want := range []string{
		`gslb_events_total{event="cycle_failing"} 1`,
		`gslb_events_total{event="cycle_recovered"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q:\n%s", want, body)
		}
	}

	// Late events after Close must be safe no-ops for the webhook path, and
	// Close itself must be idempotent (no send-on-closed-channel panic).
	a.reportCycleOutcome(errors.New("late 1"))
	a.reportCycleOutcome(errors.New("late 2"))
	a.reportCycleOutcome(errors.New("late 3")) // threshold event, bus already closed
	a.CloseEvents(time.Second)
}

// TestHealthTXTWriteFailureThenReconciles: when the _health UPDATE lands but
// its response is lost, the node cannot know a new RR was written and that
// RR becomes an untracked orphan (healthLastRec still points to the previous
// one). The next successful round must run a full own-RR reconcile so exactly
// one record for this node remains.
func TestHealthTXTWriteFailureThenReconciles(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")
	cfg := testConfig(srv.Addr)
	cfg.DNS.HealthGCRetention = 0 // isolate own-RR reconcile from leader GC
	log := quietLog()

	// 1) One normal round: own record #1 is written and tracked.
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := NewWithClient(cfg, cli, log)
	a.probe.SetCheckFn(func(context.Context, string, int, string, string) (bool, error) { return true, nil })
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle 1: %v", err)
	}
	countOwn := func(cli *dnscli.Client) []string {
		t.Helper()
		res, err := cli.QueryTXT(context.Background(), "_health.nms.ha.com.")
		if err != nil {
			t.Fatalf("query health: %v", err)
		}
		var own []string
		for _, s := range res.Strings {
			if strings.HasPrefix(s, "node=192.168.1.88 ") {
				own = append(own, s)
			}
		}
		return own
	}
	if got := countOwn(cli); len(got) != 1 {
		t.Fatalf("after cycle 1 own records = %d (%v), want 1", len(got), got)
	}

	// 2) Next UPDATE applies server-side but the reply is lost (all retries
	// time out): the write landed, healthLastRec still points to the old
	// record, and writeHealthTXT is best-effort so the cycle itself succeeds.
	// What matters: the agent re-arms own-RR reconciliation for the next round.
	srv.ApplyUpdateThenDrop(100)
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle 2: %v", err)
	}
	if a.healthReconciled {
		t.Fatal("healthReconciled must be reset after an uncertain _health write")
	}
	// Stop dropping replies: the following round should reconcile.
	srv.ApplyUpdateThenDrop(0)

	// 3) Next successful round reconciles all own leftovers (deletes every
	// own RR it finds, then adds exactly one): the orphan cannot survive.
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle 3: %v", err)
	}
	if got := countOwn(cli); len(got) != 1 {
		t.Fatalf("after reconcile own records = %d (%v), want exactly 1", len(got), got)
	}
	if !a.healthReconciled {
		t.Fatal("healthReconciled must be true again after a successful reconcile")
	}
}
