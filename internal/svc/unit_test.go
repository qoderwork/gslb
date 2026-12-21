package svc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gslb/internal/config"
)

func TestRenderUnit(t *testing.T) {
	cfg := config.Default()
	cfg.Service.User = "gslb"
	cfg.DNS.KeyFile = "/etc/gslb/ha-dns-key.key"
	b, err := RenderUnit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"Description=DNS Failover Agent (gslb)",
		"After=network-online.target",
		"User=gslb",
		"ExecStart=/usr/local/bin/gslb run --config /etc/gslb/gslb.yaml",
		"Restart=always",
		"RestartSec=5s",
		"WatchdogSec=15",
		"NotifyAccess=main",
		"MemoryMax=128M",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ReadOnlyPaths=/etc/gslb/ha-dns-key.key",
		"ReadWritePaths=/var/lib/gslb /var/log/gslb",
		"Environment=GOMEMLIMIT=96MiB",
		"SystemCallFilter=@system-service",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
		"CapabilityBoundingSet=",
		"StartLimitIntervalSec=60",
		"StartLimitBurst=5",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("unit missing %q\n---\n%s", want, s)
		}
	}
	// ismad needs sudo/VRTS notes; gslb must NOT carry those exceptions.
	if strings.Contains(s, "sudo") || strings.Contains(s, "VRTS") {
		t.Errorf("unit unexpectedly contains sudo/VRTS notes:\n%s", s)
	}
}

func TestRenderUnitNoWatchdog(t *testing.T) {
	cfg := config.Default()
	cfg.Watchdog.Enabled = false
	b, err := RenderUnit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "WatchdogSec") || strings.Contains(s, "NotifyAccess") {
		t.Errorf("watchdog disabled but unit has watchdog lines:\n%s", s)
	}
}

func TestBackupName(t *testing.T) {
	name := BackupName("/etc/systemd/system/gslb.service", time.Unix(1765700000, 0))
	if !strings.HasPrefix(name, "/etc/systemd/system/gslb.service.bak.1765700000") {
		t.Errorf("backup name=%q", name)
	}
}

func TestNewConfigDataUsesSourceConfig(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.yaml")
	want := "site: A\nnode_ip: 192.168.1.88\n"
	if err := os.WriteFile(src, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	got, err := newConfigData(cfg, Options{ConfigPath: src})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("newConfigData = %q, want source %q", got, want)
	}
}
