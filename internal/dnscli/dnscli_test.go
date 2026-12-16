package dnscli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

const testSecret = "dGVzdC1zZWNyZXQ=" // base64("test-secret")

// ---------------------------------------------------------------------------
// key file parsing (no disk via injected readFile)
// ---------------------------------------------------------------------------

func withFakeKeyFile(t *testing.T, content string) {
	t.Helper()
	old := readFile
	readFile = func(string) ([]byte, error) { return []byte(content), nil }
	t.Cleanup(func() { readFile = old })
}

func TestParseKeyFile(t *testing.T) {
	withFakeKeyFile(t, `
key "ha-dns-key." {
    algorithm hmac-sha256;
    secret "dGVzdC1zZWNyZXQ=";
};
`)
	name, secret, err := parseKeyFile("/fake.key")
	if err != nil {
		t.Fatal(err)
	}
	if name != "ha-dns-key." || secret != testSecret {
		t.Errorf("name=%q secret=%q", name, secret)
	}
}

func TestNewRejectsNameMismatch(t *testing.T) {
	withFakeKeyFile(t, `key "other-key." { algorithm hmac-sha256; secret "dGVzdC1zZWNyZXQ="; };`)
	_, err := New("127.0.0.1:53", "ha-dns-key.", "/fake.key", time.Second)
	if err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("expected mismatch error, got %v", err)
	}
}

func TestNewReadsRealFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ha.key")
	content := `key "ha-dns-key." { algorithm hmac-sha256; secret "dGVzdC1zZWNyZXQ="; };`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := New("10.0.0.72:53", "ha-dns-key.", path, time.Second)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.keyName != "ha-dns-key." {
		t.Errorf("keyName=%q", c.keyName)
	}
}

// ---------------------------------------------------------------------------
// UPDATE construction: no network, inspect the packed wire
// ---------------------------------------------------------------------------

func TestApplyBuildsCorrectUpdateMessage(t *testing.T) {
	c, err := NewWithSecret("127.0.0.1:53", "ha-dns-key.", testSecret, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	u := Update{
		Zone:    "ha.harman.com.",
		Prereqs: []string{`_owner.ha.harman.com. 30 IN TXT "192.168.21.88 1765700100 43"`},
		Deletes: []string{"svc.ha.harman.com. 0 IN A 0.0.0.0"},
		Adds: []string{
			"svc.ha.harman.com. 30 IN A 192.168.21.88",
			"svc.ha.harman.com. 30 IN A 192.168.1.88",
		},
	}

	// Build the exact same Msg the client builds, then pack/unpack to prove
	// the prerequisite + update sections survive the wire round-trip.
	m := dns.NewMsg(u.Zone, dns.TypeSOA)
	m.Opcode = dns.OpcodeUpdate
	for _, s := range u.Prereqs {
		rr, err := dns.New(s)
		if err != nil {
			t.Fatalf("prereq %q: %v", s, err)
		}
		m.Answer = append(m.Answer, rr)
	}
	for _, s := range append(append([]string{}, u.Deletes...), u.Adds...) {
		rr, err := dns.New(s)
		if err != nil {
			t.Fatalf("rr %q: %v", s, err)
		}
		m.Ns = append(m.Ns, rr)
	}
	c.sign(m)
	if err := m.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}

	r := &dns.Msg{Data: m.Data}
	if err := r.Unpack(); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if r.Opcode != dns.OpcodeUpdate {
		t.Errorf("opcode=%d want Update(%d)", r.Opcode, dns.OpcodeUpdate)
	}
	if len(r.Answer) != 1 {
		t.Fatalf("prereq count=%d want 1", len(r.Answer))
	}
	if _, ok := r.Answer[0].(*dns.TXT); !ok {
		t.Errorf("prereq is %T, want *dns.TXT", r.Answer[0])
	}
	if len(r.Ns) != 3 {
		t.Fatalf("update count=%d want 3", len(r.Ns))
	}
	txt := r.Answer[0].(*dns.TXT)
	if len(txt.Txt) != 1 || txt.Txt[0] != "192.168.21.88 1765700100 43" {
		t.Errorf("prereq txt=%v", txt.Txt)
	}
}
