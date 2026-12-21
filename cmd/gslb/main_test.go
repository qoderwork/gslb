package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gslb/internal/config"
	"gslb/internal/dnscli"
	"gslb/internal/dnscli/dnsctest"
	"gslb/internal/updater"
)

// captureStdout runs fn with os.Stdout redirected and returns what it wrote.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	runErr := fn()
	os.Stdout = old
	_ = w.Close()
	out, _ := io.ReadAll(r)
	_ = r.Close()
	return string(out), runErr
}

func TestLoadConfigForInstallMissingFileUsesDefault(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent", "gslb.yaml")
	cfg, err := loadConfigForInstall(missing)
	if err != nil {
		t.Fatalf("missing config must fall back to defaults, got %v", err)
	}
	if cfg == nil || cfg.DNS.Zone != "nms.ha.com." {
		t.Fatalf("fallback config = %+v, want derived default zone", cfg)
	}
}

func TestLoadConfigForInstallRejectsInvalidExistingConfig(t *testing.T) {
	dir := t.TempDir()

	// Existing file that fails Validate (node_ip missing): install must not
	// silently substitute the default template.
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("site: A\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfigForInstall(bad); err == nil ||
		!strings.Contains(err.Error(), "refusing to install") {
		t.Fatalf("invalid existing config must be refused, got %v", err)
	}

	// A syntactically broken file is refused the same way.
	broken := filepath.Join(dir, "broken.yaml")
	if err := os.WriteFile(broken, []byte("site: [unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfigForInstall(broken); err == nil {
		t.Fatal("malformed YAML must be refused")
	}
}

func TestLoadConfigForInstallLoadsValidConfig(t *testing.T) {
	good := filepath.Join(t.TempDir(), "gslb.yaml")
	if err := os.WriteFile(good, []byte("site: B\nnode_ip: 192.168.21.99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfigForInstall(good)
	if err != nil {
		t.Fatalf("valid config must load: %v", err)
	}
	if cfg.Site != "B" || cfg.NodeIP != "192.168.21.99" {
		t.Fatalf("loaded identity = %s/%s, want B/192.168.21.99", cfg.Site, cfg.NodeIP)
	}
}

func TestLeaseIsOwner(t *testing.T) {
	cases := []struct {
		name      string
		owner     string
		nodeIP    string
		remaining int64
		want      bool
	}{
		{"live own lease", "192.168.1.88", "192.168.1.88", 42, true},
		{"expired own lease", "192.168.1.88", "192.168.1.88", 0, false},
		{"stale negative clamp", "192.168.1.88", "192.168.1.88", -1, false},
		{"other owner", "192.168.1.99", "192.168.1.88", 42, false},
		{"empty owner", "", "192.168.1.88", 42, false},
		{"empty node identity", "192.168.1.88", "", 42, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := leaseIsOwner(tc.owner, tc.nodeIP, tc.remaining); got != tc.want {
				t.Errorf("leaseIsOwner(%q,%q,%d) = %v, want %v",
					tc.owner, tc.nodeIP, tc.remaining, got, tc.want)
			}
		})
	}
}

// TestHealthPurgeCommand runs the real subcommand against an in-process
// authoritative server: default invocation purges only stale RRs, --all then
// removes the rest.
func TestHealthPurgeCommand(t *testing.T) {
	const secret = "dGVzdC1zZWNyZXQ="
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", secret)
	now := time.Now()
	staleBody := "node=10.0.0.9 " + fmt.Sprintf("%d", now.Add(-2*time.Hour).UnixMilli()) + " healthy=10.0.0.9 down="
	freshBody := "node=192.168.1.88 " + fmt.Sprintf("%d", now.UnixMilli()) + " healthy=192.168.1.88 down="
	srv.SeedTXT("_health.nms.ha.com.", staleBody, freshBody)

	cfgPath := filepath.Join(t.TempDir(), "gslb.yaml")
	yaml := fmt.Sprintf(`site: A
node_ip: 192.168.1.88
dns:
  server: %s
  zone: nms.ha.com.
  key_name: ha-dns-key.
  key: %s
`, srv.Addr, secret)
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default purge: only the 2h-old record is removed.
	if err := cmdHealthPurge([]string{"--config", cfgPath, "--max-age", "1h"}); err != nil {
		t.Fatalf("cmdHealthPurge stale: %v", err)
	}
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", secret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cli.QueryTXT(context.Background(), "_health.nms.ha.com.")
	if err != nil {
		t.Fatalf("query after stale purge: %v", err)
	}
	joined := strings.Join(res.Strings, "\n")
	if strings.Contains(joined, "node=10.0.0.9") {
		t.Errorf("stale record survived purge: %v", res.Strings)
	}
	if !strings.Contains(joined, "node=192.168.1.88") {
		t.Errorf("fresh record must survive default purge: %v", res.Strings)
	}

	// --all removes the remaining fresh record too.
	if err := cmdHealthPurge([]string{"--config", cfgPath, "--all"}); err != nil {
		t.Fatalf("cmdHealthPurge --all: %v", err)
	}
	_, err = cli.QueryTXT(context.Background(), "_health.nms.ha.com.")
	if !dnscli.IsNXDomain(err) {
		t.Errorf("after --all the RRset should be gone (NXDOMAIN), got err=%v", err)
	}

	// An invalid --max-age is rejected without touching DNS.
	if err := cmdHealthPurge([]string{"--config", cfgPath, "--max-age", "0"}); err == nil ||
		!strings.Contains(err.Error(), "--max-age") {
		t.Errorf("zero --max-age must be rejected, got %v", err)
	}
}

func TestMetricsCommand(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gslb.yaml")
	cfg := "site: A\nnode_ip: 192.168.1.88\ndns://n  zone: nms.ha.com.\nmetrics://n  listen: 127.0.0.1:1\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	// Point the command at a stub /metrics server (no real listener needed).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte("gslb_cycles_total 7\n"))
	}))
	defer srv.Close()
	t.Setenv("GSLB_METRICS_URL", srv.URL+"/metrics")

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := cmdMetrics([]string{"--config", cfgPath})
	_ = w.Close()
	os.Stdout = old
	out := make([]byte, 4096)
	n, _ := r.Read(out)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("cmdMetrics: %v", runErr)
	}
	if body := string(out[:n]); !strings.Contains(body, "gslb_cycles_total 7") {
		t.Errorf("metrics output unexpected: %s", body)
	}
}

func TestMetricsCommandRejectsEmptyListen(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gslb.yaml")
	cfg := "site: A\nnode_ip: 192.168.1.88\ndns://n  zone: nms.ha.com.\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GSLB_METRICS_URL", "")
	if err := cmdMetrics([]string{"--config", cfgPath}); err == nil ||
		!strings.Contains(err.Error(), "metrics.listen") {
		t.Fatalf("empty metrics.listen should error, got %v", err)
	}
}

func TestPreflightInstallKey(t *testing.T) {
	const validSecret = "dGVzdC1zZWNyZXQ="

	t.Run("valid inline key passes offline", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "gslb.yaml")
		yaml := fmt.Sprintf(`site: A
node_ip: 192.168.1.88
dns:
  server: 127.0.0.1:53
  zone: nms.ha.com.
  key_name: ha-dns-key.
  key: %s
`, validSecret)
		if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfigForInstall(p)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		var out bytes.Buffer
		if err := preflightInstallKey(p, cfg, false, &out); err != nil {
			t.Fatalf("preflight with valid key: %v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), "TSIG preflight OK") {
			t.Fatalf("output missing success line: %s", out.String())
		}
	})

	t.Run("invalid secret fails with remediation hint", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "gslb.yaml")
		yaml := `site: A
node_ip: 192.168.1.88
dns:
  server: 127.0.0.1:53
  zone: nms.ha.com.
  key_name: ha-dns-key.
  key: "!!!not-base64!!!"
`
		if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfigForInstall(p)
		if err != nil {
			t.Fatalf("undecodable secret is not a Validate() error: %v", err)
		}
		var out bytes.Buffer
		err = preflightInstallKey(p, cfg, false, &out)
		if err == nil || !strings.Contains(err.Error(), "pre-install TSIG preflight failed") {
			t.Fatalf("want wrapped preflight error, got %v", err)
		}
		if !strings.Contains(err.Error(), "--skip-key-check") {
			t.Fatalf("error must mention the escape hatch, got %v", err)
		}
	})

	t.Run("skip flag bypasses even broken key", func(t *testing.T) {
		cfg := config.Default()
		var out bytes.Buffer
		if err := preflightInstallKey(filepath.Join(t.TempDir(), "gslb.yaml"), cfg, true, &out); err != nil {
			t.Fatalf("skip must bypass preflight: %v", err)
		}
		if !strings.Contains(out.String(), "skipped") {
			t.Fatalf("skip notice missing: %s", out.String())
		}
	})

	t.Run("missing source config is a template install", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "absent", "gslb.yaml")
		cfg, err := loadConfigForInstall(p)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := preflightInstallKey(p, cfg, false, &out); err != nil {
			t.Fatalf("template install must pass preflight: %v", err)
		}
		if !strings.Contains(out.String(), "default template") {
			t.Fatalf("template notice missing: %s", out.String())
		}
	})
}

// TestBackendViewJSONContract fixes the --json shape of backends:
// [{"ip":"...","site":"..."}] with lowercase keys (not Go field names).
func TestBackendViewJSONContract(t *testing.T) {
	views := backendViews([]updater.Candidate{
		{IP: "192.168.1.88", Site: "LOCAL"},
		{IP: "172.16.9.20", Site: ""},
	})
	b, err := json.Marshal(views)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"ip":"192.168.1.88","site":"LOCAL"},{"ip":"172.16.9.20","site":""}]`
	if string(b) != want {
		t.Fatalf("backends JSON = %s, want %s", b, want)
	}
	if strings.Contains(string(b), `"IP"`) || strings.Contains(string(b), `"Site"`) {
		t.Fatalf("Go field names leaked into JSON: %s", b)
	}
	// Empty list must marshal as [] not null (same as before).
	if b, _ := json.Marshal(backendViews(nil)); string(b) != "[]" {
		t.Fatalf("empty backends JSON = %s, want []", b)
	}
}

// TestStatusAndConfigShowJSONUseBackendDTO runs status/config-show --json
// against the in-process authoritative server and checks the contract.
func TestStatusAndConfigShowJSONUseBackendDTO(t *testing.T) {
	const secret = "dGVzdC1zZWNyZXQ="
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", secret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@LOCAL,172.16.9.20@REMOTE ttl=30 interval=2 fail=3 ok=2 probe=https:/nginxHealth:1443 managed=1")
	now := time.Now()
	srv.SeedTXT("_health.nms.ha.com.",
		"node=192.168.21.99 "+fmt.Sprintf("%d", now.UnixMilli())+" healthy=192.168.21.99 down=")
	cfgPath := filepath.Join(t.TempDir(), "gslb.yaml")
	yaml := fmt.Sprintf(`site: LOCAL
node_ip: 192.168.1.88
dns:
  server: %s
  zone: nms.ha.com.
  key_name: ha-dns-key.
  key: %s
`, srv.Addr, secret)
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, cmd := range []struct {
		name string
		args []string
		fn   func([]string) error
	}{
		{"status", []string{"--config", cfgPath, "--json"}, cmdStatus},
		{"config-show", []string{"--config", cfgPath}, cmdConfigShow}, // always JSON
	} {
		out, err := captureStdout(t, func() error { return cmd.fn(cmd.args) })
		if err != nil {
			t.Fatalf("%s: %v", cmd.name, err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("%s output not JSON: %v\n%s", cmd.name, err, out)
		}
		var backends []struct {
			IP   string `json:"ip"`
			Site string `json:"site"`
		}
		if err := json.Unmarshal(doc["backends"], &backends); err != nil {
			t.Fatalf("%s backends: %v\n%s", cmd.name, err, out)
		}
		if len(backends) != 2 || backends[0].IP != "192.168.1.88" || backends[0].Site != "LOCAL" ||
			backends[1].IP != "172.16.9.20" || backends[1].Site != "REMOTE" {
			t.Fatalf("%s backends = %+v\n%s", cmd.name, backends, out)
		}
		if strings.Contains(out, `"IP"`) || strings.Contains(out, `"Site"`) {
			t.Fatalf("%s leaks Go field names:\n%s", cmd.name, out)
		}
	}
}

// TestStatusClockSkewWarn: a peer _health stamp 2 minutes in the past is
// reported in the JSON view and as a WARN line in text output.
func TestStatusClockSkewWarn(t *testing.T) {
	const secret = "dGVzdC1zZWNyZXQ="
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", secret)
	now := time.Now()
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@LOCAL ttl=30")
	srv.SeedTXT("_health.nms.ha.com.",
		"node=192.168.21.99 "+fmt.Sprintf("%d", now.Add(-2*time.Minute).UnixMilli())+" healthy=192.168.21.99 down=")
	cfgPath := filepath.Join(t.TempDir(), "gslb.yaml")
	yaml := fmt.Sprintf(`site: LOCAL
node_ip: 192.168.1.88
dns:
  server: %s
  zone: nms.ha.com.
  key_name: ha-dns-key.
  key: %s
`, srv.Addr, secret)
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	jsonOut, err := captureStdout(t, func() error { return cmdStatus([]string{"--config", cfgPath, "--json"}) })
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Health struct {
			ClockSkew []clockSkewView `json:"clock_skew"`
		} `json:"health"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &doc); err != nil {
		t.Fatalf("json: %v\n%s", err, jsonOut)
	}
	if len(doc.Health.ClockSkew) != 1 || doc.Health.ClockSkew[0].Node != "192.168.21.99" ||
		doc.Health.ClockSkew[0].SkewMilliseconds < 60000 {
		t.Fatalf("clock_skew = %+v, want one entry for 192.168.21.99\n%s", doc.Health.ClockSkew, jsonOut)
	}
	textOut, err := captureStdout(t, func() error { return cmdStatus([]string{"--config", cfgPath}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textOut, "WARN: clock skew with 192.168.21.99") {
		t.Fatalf("text status missing clock skew warning:/n%s", textOut)
	}
}

// TestCheckKeyReadableBy: install preflight must reject a key the service
// user cannot read (root can read it, the unit's User= cannot).
func TestCheckKeyReadableBy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("non-root fallback test; root uses the runuser probe")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Windows ignores chmod bits; the assertion only makes sense where the
	// mode is really applied (Linux/macOS CI).
	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		if os.Chmod(key, 0o600) == nil {
			if fi, _ := os.Stat(key); fi.Mode().Perm() == 0o600 {
				if err := checkKeyReadableBy("gslb-no-such-user-xyz", key); err == nil {
					t.Fatal("mode 0600 key must be reported unreadable by a non-owner service user")
				}
			}
		}
	}
	if err := os.Chmod(key, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := checkKeyReadableBy("gslb-no-such-user-xyz", key); err != nil {
		t.Fatalf("mode 0640 key should pass the fallback check: %v", err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkKeyReadableBy("gslb-no-such-user-xyz", key); err != nil {
		t.Fatalf("world-readable key must pass: %v", err)
	}
	if err := checkKeyReadableBy("nobody", filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing key must be reported")
	}
}

// TestSetConfigAndConfigShowContract: set-config writes backends/ttl/probe
// with managed=1; config-show reads back the same values (shared config is
// the single source of truth).
func TestSetConfigAndConfigShowContract(t *testing.T) {
	const secret = "dGVzdC1zZWNyZXQ="
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", secret)
	cfgPath := filepath.Join(t.TempDir(), "gslb.yaml")
	yaml := fmt.Sprintf(`site: LOCAL
node_ip: 192.168.1.88
dns:
  server: %s
  zone: nms.ha.com.
  key_name: ha-dns-key.
  key: %s
`, srv.Addr, secret)
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error {
		return cmdSetConfig([]string{"--config", cfgPath,
			"--backends", "192.168.1.88@LOCAL,172.16.9.20@REMOTE",
			"--ttl", "45", "--interval", "3", "--fail", "4", "--ok", "2",
			"--probe", "https:/nginxHealth:1443"})
	})
	if err != nil {
		t.Fatalf("set-config: %v\n%s", err, out)
	}
	if !strings.Contains(out, "config written") {
		t.Fatalf("set-config output = %q", out)
	}
	show, err := captureStdout(t, func() error { return cmdConfigShow([]string{"--config", cfgPath}) })
	if err != nil {
		t.Fatalf("config-show: %v", err)
	}
	var doc struct {
		SharedConfig []string      `json:"shared_config"`
		Backends     []backendView `json:"backends"`
		CurrentA     []string      `json:"current_a"`
	}
	if err := json.Unmarshal([]byte(show), &doc); err != nil {
		t.Fatalf("config-show JSON: %v\n%s", err, show)
	}
	joined := strings.Join(doc.SharedConfig, " ")
	for _, want := range []string{"ttl=45", "interval=3", "fail=4", "ok=2", "managed=1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("shared config missing %q: %q", want, joined)
		}
	}
	if len(doc.Backends) != 2 || doc.Backends[0].Site != "LOCAL" || doc.Backends[1].Site != "REMOTE" {
		t.Errorf("backends = %+v", doc.Backends)
	}

	// Invalid backends must be refused before any DNS write.
	if err := cmdSetConfig([]string{"--config", cfgPath, "--backends", "not-an-ip@A"}); err == nil ||
		!strings.Contains(err.Error(), "invalid") {
		t.Errorf("bad backends should be refused, got %v", err)
	}
}

// TestCheckCommandOK: `gslb check` succeeds against a seeded shared config.
func TestCheckCommandOK(t *testing.T) {
	const secret = "dGVzdC1zZWNyZXQ="
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", secret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@LOCAL ttl=30 interval=2 fail=3 ok=2 managed=1")
	cfgPath := filepath.Join(t.TempDir(), "gslb.yaml")
	yaml := fmt.Sprintf(`site: LOCAL
node_ip: 192.168.1.88
dns:
  server: %s
  zone: nms.ha.com.
  key_name: ha-dns-key.
  key: %s
`, srv.Addr, secret)
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error { return cmdCheck([]string{"--config", cfgPath}) })
	if err != nil {
		t.Fatalf("check: %v\n%s", err, out)
	}
	if !strings.Contains(out, "check OK") || !strings.Contains(out, "node=192.168.1.88@LOCAL") {
		t.Errorf("check output = %q", out)
	}
}
