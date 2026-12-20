package updater

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseSharedConfig(t *testing.T) {
	cfg, err := ParseSharedConfig([]string{
		`backends=192.168.1.88@A,192.168.21.88@B,192.168.21.99@B`,
		`ttl=30 interval=2 fail=3 ok=2 probe=http:/healthz:8080`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Backends) != 3 {
		t.Fatalf("backends=%v", cfg.Backends)
	}
	if cfg.Backends[0].IP != "192.168.1.88" || cfg.Backends[0].Site != "A" {
		t.Errorf("backend[0]=%+v", cfg.Backends[0])
	}
	if cfg.Backends[2].Site != "B" {
		t.Errorf("backend[2]=%+v", cfg.Backends[2])
	}
	if cfg.RecordTTL != 30 || cfg.Interval != 2*time.Second || cfg.FailN != 3 || cfg.OKN != 2 {
		t.Errorf("params: ttl=%d interval=%s fail=%d ok=%d", cfg.RecordTTL, cfg.Interval, cfg.FailN, cfg.OKN)
	}
	if cfg.ProbeMode != "http" || cfg.ProbePath != "/healthz" || cfg.Port != 8080 {
		t.Errorf("probe: %s %s %d", cfg.ProbeMode, cfg.ProbePath, cfg.Port)
	}
}

func TestParseSharedConfigTCP(t *testing.T) {
	cfg, err := ParseSharedConfig([]string{
		"backends=192.168.21.88",
		"probe=tcp::443",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProbeMode != "tcp" || cfg.Port != 443 {
		t.Errorf("probe=%s:%d", cfg.ProbeMode, cfg.Port)
	}
	if cfg.Backends[0].Site != "" {
		t.Errorf("site should be empty when untagged, got %q", cfg.Backends[0].Site)
	}
}

func TestParseSharedConfigPresenceMarkers(t *testing.T) {
	// Only backends + ttl: tuning keys are absent, so markers stay false
	// even though the value fields carry synthesized built-in defaults.
	absent, err := ParseSharedConfig([]string{"backends=192.168.1.88", "ttl=30"})
	if err != nil {
		t.Fatal(err)
	}
	if absent.HasInterval || absent.HasFailN || absent.HasOKN || absent.HasProbe {
		t.Errorf("markers must be false without tuning keys: %+v", absent)
	}
	present, err := ParseSharedConfig([]string{
		"backends=192.168.1.88",
		"ttl=30 interval=5 fail=4 ok=3 probe=https:/custom:9443",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !present.HasInterval || !present.HasFailN || !present.HasOKN || !present.HasProbe {
		t.Errorf("markers must be true after explicit keys: %+v", present)
	}
	if present.Interval != 5*time.Second || present.FailN != 4 || present.OKN != 3 {
		t.Errorf("explicit tuning not parsed: %s %d %d", present.Interval, present.FailN, present.OKN)
	}
	if present.ProbeMode != "https" || present.ProbePath != "/custom" || present.Port != 9443 {
		t.Errorf("explicit probe not parsed: %s %s %d", present.ProbeMode, present.ProbePath, present.Port)
	}
}

func TestParseSharedConfigRejectsBad(t *testing.T) {
	tests := []struct {
		name string
		txts []string
		want string
	}{
		{"no backends", []string{"ttl=30"}, "no backends"},
		{"bad ip", []string{"backends=999.1.1.1"}, "invalid backend"},
		{"duplicate", []string{"backends=192.168.1.88,192.168.1.88"}, "duplicate"},
		{"bad ttl", []string{"backends=192.168.1.88", "ttl=abc"}, "invalid ttl"},
		{"bad probe", []string{"backends=192.168.1.88", "probe=icmp::80"}, "unknown probe mode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseSharedConfig(tt.txts)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err=%v want containing %q", err, tt.want)
			}
		})
	}
}

func TestSiteOf(t *testing.T) {
	for ip, want := range map[string]string{
		"192.168.1.88":  "A",
		"192.168.21.88": "B",
		"10.0.0.1":      "",
	} {
		if got := SiteOf(ip); got != want {
			t.Errorf("SiteOf(%s)=%q want %q", ip, got, want)
		}
	}
}

func TestNormalizeAndEqual(t *testing.T) {
	a := normalize([]string{"192.168.21.99", "192.168.1.88", "192.168.21.99", ""})
	b := normalize([]string{"192.168.1.88", "192.168.21.99"})
	if !reflect.DeepEqual(a, b) {
		t.Errorf("normalize: %v vs %v", a, b)
	}
	if !equalSet(a, b) {
		t.Error("equalSet should be true")
	}
	if equalSet(a, normalize([]string{"192.168.1.88"})) {
		t.Error("equalSet should be false")
	}
}

func TestEscapeTXT(t *testing.T) {
	if got := escapeTXT(`a "b" \c`); got != `a \"b\" \\c` {
		t.Errorf("escapeTXT=%q", got)
	}
}

func TestParseSharedConfigMergesBackends(t *testing.T) {
	cfg, err := ParseSharedConfig([]string{
		"backends=192.168.1.88@A",
		"backends=192.168.21.88@B,192.168.21.99@B",
		"backends=192.168.1.88@A", // duplicate
		"ttl=30 interval=2 fail=3 ok=2 probe=https:/nginxHealth:1443",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Backends) != 3 {
		t.Fatalf("backends = %+v, want 3 merged", cfg.Backends)
	}
	if cfg.ProbeMode != "https" || cfg.Port != 1443 {
		t.Errorf("probe = %s:%d", cfg.ProbeMode, cfg.Port)
	}
}
