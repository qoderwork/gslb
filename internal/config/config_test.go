package config

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestParseMinimalFillsDefaults(t *testing.T) {
	cfg, err := Parse([]byte("site: A\nnode_ip: 192.168.1.88\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.DNS.Server != "10.0.0.72:53" {
		t.Errorf("dns.server = %q, want default", cfg.DNS.Server)
	}
	if cfg.Probe.Interval != 2*time.Second {
		t.Errorf("probe.interval = %s, want 2s", cfg.Probe.Interval)
	}
	if cfg.Probe.HTTPPath != "/nginxHealth" || cfg.Probe.HTTPMethod != "GET" || cfg.Probe.AcceptAnyStatus {
		t.Errorf("probe defaults = %s/%s accept_any=%v", cfg.Probe.HTTPPath, cfg.Probe.HTTPMethod, cfg.Probe.AcceptAnyStatus)
	}
	if cfg.Service.User != DefaultUser {
		t.Errorf("service.user = %q, want %q", cfg.Service.User, DefaultUser)
	}
}

func TestParseRejectsBadValues(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{"bad server", "site: A\nnode_ip: 192.168.1.88\ndns:\n  server: noport\n", "dns.server"},
		{"zero ttl", "site: A\nnode_ip: 192.168.1.88\ndns:\n  record_ttl: 0\n", "record_ttl"},
		{"bad mode", "site: A\nnode_ip: 192.168.1.88\nprobe:\n  mode: ping\n", "probe.mode"},
		{"bad node ip", "site: A\nnode_ip: not-an-ip\n", "node_ip"},
		{"renew >= ttl", "site: A\nnode_ip: 192.168.1.88\nlease:\n  ttl: 10s\n  renew_interval: 10s\n", "renew_interval"},
		{"timeout >= interval", "site: A\nnode_ip: 192.168.1.88\nprobe:\n  interval: 1s\n  timeout: 1s\n", "probe.timeout"},
		{"watchdog too short", "site: A\nnode_ip: 192.168.1.88\nwatchdog:\n  seconds: 2\n", "watchdog.seconds"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml))
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestWriteTemplateIsValidYAML(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTemplate(&buf); err != nil {
		t.Fatal(err)
	}
	// Template is intentionally missing site/node_ip (operator must fill them),
	// so it must decode but NOT pass full Validate. Check decode + all other fields.
	cfg := Default()
	if err := yaml.Unmarshal(buf.Bytes(), cfg); err != nil {
		t.Fatalf("template not decodable: %v\n%s", err, buf.String())
	}
	if cfg.Site != "" || cfg.NodeIP != "" {
		t.Errorf("template site/node_ip = %q/%q, want empty so operator must fill", cfg.Site, cfg.NodeIP)
	}
	if cfg.DNS.Server != "10.0.0.72:53" || cfg.Probe.Mode != "https" {
		t.Errorf("template lost defaults: server=%q mode=%q", cfg.DNS.Server, cfg.Probe.Mode)
	}
}

func TestWatchdogSec(t *testing.T) {
	cfg := Default()
	if got := cfg.WatchdogSec(); got != 15 {
		t.Errorf("WatchdogSec = %d, want 15", got)
	}
	if got := cfg.CycleTimeout(); got != 13*time.Second {
		t.Errorf("CycleTimeout = %s, want 13s", got)
	}
	cfg.Watchdog.Seconds = 20
	if got := cfg.WatchdogSec(); got != 20 {
		t.Errorf("explicit WatchdogSec = %d, want 20", got)
	}
	if got := cfg.CycleTimeout(); got != 18*time.Second {
		t.Errorf("explicit CycleTimeout = %s, want 18s", got)
	}
	cfg.Watchdog.Seconds = 0
	cfg.Probe.Interval = 100 * time.Millisecond
	if got := cfg.WatchdogSec(); got != 15 {
		t.Errorf("auto WatchdogSec floor = %d, want 15", got)
	}
	cfg.Probe.Interval = 4 * time.Second
	if got := cfg.WatchdogSec(); got != 20 {
		t.Errorf("auto WatchdogSec = %d, want 20 (interval * 5)", got)
	}
}

func TestParseDerivesNamesFromZone(t *testing.T) {
	cfg, err := Parse([]byte(`site: A
node_ip: 192.168.1.88
dns:
  server: 10.0.0.72:53
  zone: test.ha.com
  key_file: /etc/gslb/x.key
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.Zone != "test.ha.com." {
		t.Errorf("zone = %q", cfg.DNS.Zone)
	}
	if cfg.DNS.ServiceName != "test.ha.com." {
		t.Errorf("service_name = %q, want zone apex", cfg.DNS.ServiceName)
	}
	if cfg.DNS.ConfigTxt != "_config.test.ha.com." {
		t.Errorf("config_txt = %q", cfg.DNS.ConfigTxt)
	}
	if cfg.DNS.OwnerTxt != "_owner.test.ha.com." {
		t.Errorf("owner_txt = %q", cfg.DNS.OwnerTxt)
	}
	if cfg.DNS.KeyName != "" {
		t.Errorf("key_name = %q, want empty (derive from key file)", cfg.DNS.KeyName)
	}
}

func TestParseInlineKeyReplacesDefaultKeyFile(t *testing.T) {
	cfg, err := Parse([]byte(`site: A
node_ip: 192.168.1.88
dns:
  zone: test.ha.com.
  key: hmac-sha512:ha-dns-key.:dGVzdC1zZWNyZXQ=
  algorithm: hmac-sha512
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.KeyFile != "" || cfg.DNS.Key == "" || cfg.DNS.Algorithm != "hmac-sha512" {
		t.Errorf("inline key not applied: file=%q key=%q alg=%q", cfg.DNS.KeyFile, cfg.DNS.Key, cfg.DNS.Algorithm)
	}
}

func TestParseRejectsBothKeySources(t *testing.T) {
	_, err := Parse([]byte(`site: A
node_ip: 192.168.1.88
dns:
  zone: test.ha.com.
  key_file: /etc/gslb/x.key
  key: hmac-sha256:ha-dns-key.:dGVzdC1zZWNyZXQ=
`))
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("expected mutual exclusion error, got %v", err)
	}
}

func TestParseExplicitNamesOverride(t *testing.T) {
	cfg, err := Parse([]byte(`site: A
node_ip: 192.168.1.88
dns:
  zone: test.ha.com.
  service_name: svc.test.ha.com
  config_txt: _c.test.ha.com
  owner_txt: _o.test.ha.com
  key_name: mykey.
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.ServiceName != "svc.test.ha.com." || cfg.DNS.ConfigTxt != "_c.test.ha.com." ||
		cfg.DNS.OwnerTxt != "_o.test.ha.com." || cfg.DNS.KeyName != "mykey." {
		t.Errorf("explicit names not kept: %+v", cfg.DNS)
	}
}

func TestValidateSharedIntervalBound(t *testing.T) {
	cfg := Default() // ttl=30s, watchdog=15s -> cycle=13s -> cap=(30-13)/2=8s
	if got := cfg.MaxSharedInterval(); got != 8*time.Second {
		t.Fatalf("MaxSharedInterval = %s, want 8s", got)
	}
	if err := cfg.ValidateSharedInterval(8 * time.Second); err != nil {
		t.Errorf("interval equal to cap should be allowed: %v", err)
	}
	if err := cfg.ValidateSharedInterval(9 * time.Second); err == nil {
		t.Error("interval 9s (> lease-safe cap) must be rejected")
	}
	if err := cfg.ValidateSharedInterval(0); err == nil {
		t.Error("zero interval must be rejected")
	}
}

func TestValidateSharedIntervalFailsClosedWhenBoundUnavailable(t *testing.T) {
	// lease.ttl shorter than the worst-case cycle budget makes
	// MaxSharedInterval() return 0; publishing any positive cluster interval
	// must be rejected instead of skipping the bound check.
	cfg := Default() // watchdog=15s -> cycle=13s
	cfg.Lease.TTL = 10 * time.Second
	if got := cfg.MaxSharedInterval(); got != 0 {
		t.Fatalf("MaxSharedInterval = %s, want 0 for unsafe lease/cycle combination", got)
	}
	if err := cfg.ValidateSharedInterval(2 * time.Second); err == nil {
		t.Error("any shared interval must be rejected when the safety bound is <= 0")
	}

	// A non-positive lease TTL is the other way to lose the bound.
	cfg.Lease.TTL = 0
	if err := cfg.ValidateSharedInterval(2 * time.Second); err == nil {
		t.Error("shared interval must be rejected when lease.ttl is unset")
	}
}

func TestValidateLeaseCycleBudget(t *testing.T) {
	base := func() *Config {
		c, err := Parse([]byte("site: A\nnode_ip: 192.168.1.88\n"))
		if err != nil {
			t.Fatalf("default-ish config must parse/validate: %v", err)
		}
		return c
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
	// ttl=15s with the default 13s cycle budget leaves a 1s interval cap;
	// the default 2s probe.interval must be rejected by the combined check.
	small := base()
	small.Lease.TTL = 15 * time.Second
	if err := small.Validate(); err == nil ||
		!strings.Contains(err.Error(), "lease-safe interval bound") {
		t.Fatalf("expected lease-safe interval error, got %v", err)
	}
	// A cycle budget >= lease TTL is rejected outright, even with a tiny
	// interval and probe timeout.
	tight := base()
	tight.Lease.TTL = 12 * time.Second
	tight.Probe.Interval = 1 * time.Second
	tight.Probe.Timeout = 200 * time.Millisecond
	if err := tight.Validate(); err == nil ||
		!strings.Contains(err.Error(), "worst-case cycle budget") {
		t.Fatalf("expected cycle-budget error, got %v", err)
	}
}

func TestDNSTimeoutAndServerList(t *testing.T) {
	d := Default().DNS
	if d.TimeoutOrDefault() != DefaultDNSTimeout {
		t.Errorf("zero/default timeout = %s, want %s", d.TimeoutOrDefault(), DefaultDNSTimeout)
	}
	d.Timeout = 750 * time.Millisecond
	if d.TimeoutOrDefault() != 750*time.Millisecond {
		t.Errorf("configured timeout not honored: %s", d.TimeoutOrDefault())
	}

	d.Server = "10.0.0.1:53"
	d.FallbackServers = []string{"10.0.0.2:53", "10.0.0.1:53", "  ", "10.0.0.3:53"}
	got := d.ServerList()
	want := []string{"10.0.0.1:53", "10.0.0.2:53", "10.0.0.3:53"}
	if len(got) != len(want) {
		t.Fatalf("ServerList = %v, want %v (dedupe/empty)", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ServerList = %v, want order %v", got, want)
		}
	}
}

func TestValidateDNSFailoverAndGC(t *testing.T) {
	base := func() *Config {
		c, err := Parse([]byte("site: A\nnode_ip: 192.168.1.88\n"))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return c
	}
	badFallback := base()
	badFallback.DNS.FallbackServers = []string{"no-port"}
	if err := badFallback.Validate(); err == nil ||
		!strings.Contains(err.Error(), "fallback_servers[0]") {
		t.Errorf("expected fallback host:port error, got %v", err)
	}

	negTimeout := base()
	negTimeout.DNS.Timeout = -time.Second
	if err := negTimeout.Validate(); err == nil ||
		!strings.Contains(err.Error(), "dns.timeout") {
		t.Errorf("expected dns.timeout error, got %v", err)
	}

	negGC := base()
	negGC.DNS.HealthGCRetention = -time.Minute
	if err := negGC.Validate(); err == nil ||
		!strings.Contains(err.Error(), "health_gc_retention") {
		t.Errorf("expected health_gc_retention error, got %v", err)
	}

	// Zero retention disables leader GC and must validate.
	gcOff := base()
	gcOff.DNS.HealthGCRetention = 0
	if err := gcOff.Validate(); err != nil {
		t.Errorf("zero health_gc_retention should be allowed (disabled), got %v", err)
	}
}

func TestHealthTxtMustBeInsideZone(t *testing.T) {
	cfg := Default()
	cfg.DNS.Zone = "nms.ha.com."
	cfg.Site = "A"
	cfg.NodeIP = "192.168.1.88"
	cfg.DNS.HealthTxt = "_health.other.com."
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "health_txt") {
		t.Errorf("out-of-zone health_txt should be rejected, got %v", err)
	}
	cfg.DNS.HealthTxt = "_health.nms.ha.com."
	if err := cfg.Validate(); err != nil {
		t.Errorf("in-zone health_txt should be accepted: %v", err)
	}
}

func TestDNSTimeoutMustFitCycleBudget(t *testing.T) {
	ok := Default()
	ok.Site = "A"
	ok.NodeIP = "192.168.1.88"
	ok.DNS.Timeout = 2 * time.Second // 2s x 5 = 10s <= 13s
	if err := ok.Validate(); err != nil && strings.Contains(err.Error(), "dns.timeout") {
		t.Fatalf("default 2s timeout must be accepted: %v", err)
	}
	bad := Default()
	bad.Site = "A"
	bad.NodeIP = "192.168.1.88"
	bad.DNS.Timeout = 5 * time.Second
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "dns.timeout") {
		t.Fatalf("5s timeout should be rejected against 13s cycle budget, got %v", err)
	}
}

func TestMetricsAndAlertValidation(t *testing.T) {
	cfg := Default()
	cfg.Site = "A"
	cfg.NodeIP = "192.168.1.88"
	cfg.Metrics.Listen = "127.0.0.1:9298"
	cfg.Alert.URL = "https://hooks.example.com/gslb"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid metrics/alert config rejected: %v", err)
	}
	cfg.Metrics.Listen = "not-an-addr"
	cfg.Alert.URL = "ftp://x"
	if err := cfg.Validate(); err == nil ||
		!strings.Contains(err.Error(), "metrics.listen") ||
		!strings.Contains(err.Error(), "alert.url") {
		t.Fatalf("bad metrics/alert config should be rejected, got %v", err)
	}
}

func TestMetricsListenMustBeLoopback(t *testing.T) {
	for _, good := range []string{"127.0.0.1:9298", "127.1.2.3:9298", "[::1]:9298", "localhost:9298"} {
		if !IsLoopbackListen(good) {
			t.Errorf("IsLoopbackListen(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{":9298", "0.0.0.0:9298", "[::]:9298", "192.168.1.88:9298", "not-an-addr"} {
		if IsLoopbackListen(bad) {
			t.Errorf("IsLoopbackListen(%q) = true, want false", bad)
		}
	}
	cfg := Default()
	cfg.Site = "A"
	cfg.NodeIP = "192.168.1.88"
	cfg.Metrics.Listen = "0.0.0.0:9298"
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("non-loopback metrics.listen must be rejected, got %v", err)
	}
}

func TestSiteTagValidation(t *testing.T) {
	cfg := Default()
	cfg.NodeIP = "192.168.1.88"
	for _, good := range []string{"A", "B", "LOCAL", "site-1", "a.b", "x"} {
		cfg.Site = good
		if err := cfg.Validate(); err != nil {
			t.Errorf("site %q should be valid: %v", good, err)
		}
	}
	bad := []string{"a b", "a;b", "12345678901234567"}
	for _, s := range bad {
		cfg.Site = s
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "site") {
			t.Errorf("site %q should be rejected, got %v", s, err)
		}
	}
}
