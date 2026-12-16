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
		{"no trailing dot", "site: A\nnode_ip: 192.168.1.88\ndns:\n  zone: ha.harman.com\n", "trailing dot"},
		{"zero ttl", "site: A\nnode_ip: 192.168.1.88\ndns:\n  record_ttl: 0\n", "record_ttl"},
		{"bad mode", "site: A\nnode_ip: 192.168.1.88\nprobe:\n  mode: ping\n", "probe.mode"},
		{"bad node ip", "site: A\nnode_ip: not-an-ip\n", "node_ip"},
		{"renew >= ttl", "site: A\nnode_ip: 192.168.1.88\nlease:\n  ttl: 10s\n  renew_interval: 10s\n", "renew_interval"},
		{"timeout >= interval", "site: A\nnode_ip: 192.168.1.88\nprobe:\n  interval: 1s\n  timeout: 1s\n", "probe.timeout"},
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
	if cfg.DNS.Server != "10.0.0.72:53" || cfg.Probe.Mode != "http" {
		t.Errorf("template lost defaults: server=%q mode=%q", cfg.DNS.Server, cfg.Probe.Mode)
	}
}

func TestWatchdogSec(t *testing.T) {
	cfg := Default()
	if got := cfg.WatchdogSec(); got != 6 {
		t.Errorf("WatchdogSec = %d, want 6 (2s * 3)", got)
	}
	cfg.Probe.Interval = 100 * time.Millisecond
	if got := cfg.WatchdogSec(); got != 3 {
		t.Errorf("WatchdogSec floor = %d, want 3", got)
	}
}
