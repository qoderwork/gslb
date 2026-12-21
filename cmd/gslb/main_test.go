package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gslb/internal/dnscli"
	"gslb/internal/dnscli/dnsctest"
)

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
