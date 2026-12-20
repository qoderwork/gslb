package agent

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gslb/internal/config"
	"gslb/internal/dnscli"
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnscli.StartTestServer(t, "ha-dns-key.", testSecret)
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
