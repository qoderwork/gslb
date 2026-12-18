package dnscli

import (
	"context"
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
		Zone:    "nms.ha.com.",
		Prereqs: []string{`_owner.nms.ha.com. 0 IN TXT "192.168.21.88 1765700100 43"`},
		Deletes: []string{"svc.nms.ha.com. A"},
		Adds: []string{
			"svc.nms.ha.com. 30 IN A 192.168.21.88",
			"svc.nms.ha.com. 30 IN A 192.168.1.88",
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
	for _, s := range u.Deletes {
		rr, err := newDeleteRRset(s)
		if err != nil {
			t.Fatalf("delete %q: %v", s, err)
		}
		m.Ns = append(m.Ns, rr)
	}
	for _, s := range u.Adds {
		rr, err := dns.New(s)
		if err != nil {
			t.Fatalf("add %q: %v", s, err)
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

// ---------------------------------------------------------------------------
// UDP retry (nsupdate-style): lost datagram is re-sent; responses are not
// ---------------------------------------------------------------------------

func TestQueryTXTRecoversFromDroppedPacket(t *testing.T) {
	srv := StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.88@B")
	srv.DropNext(1) // simulate one lost UDP datagram

	c, err := NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 1500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.QueryTXT(context.Background(), "_config.nms.ha.com.")
	if err != nil {
		t.Fatalf("QueryTXT should succeed after retry: %v", err)
	}
	if len(res.Strings) != 1 || !strings.Contains(res.Strings[0], "backends=") {
		t.Errorf("unexpected TXT: %v", res.Strings)
	}
	if got := srv.Requests(); got != 2 {
		t.Errorf("server requests = %d, want 2 (1 dropped + 1 ok)", got)
	}
}

func TestApplyRecoversFromDroppedPacket(t *testing.T) {
	srv := StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_owner.nms.ha.com.", "192.168.1.88 1 1")
	srv.DropNext(1)

	c, err := NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 1500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Apply(context.Background(), Update{
		Zone:    "nms.ha.com.",
		Prereqs: []string{`_owner.nms.ha.com. 0 IN TXT "192.168.1.88 1 1"`},
		Deletes: []string{"svc.nms.ha.com. A"},
		Adds:    []string{"svc.nms.ha.com. 30 IN A 192.168.1.88"},
	})
	if err != nil {
		t.Fatalf("Apply should succeed after retry: %v", err)
	}
	if got := srv.Requests(); got != 2 {
		t.Errorf("server requests = %d, want 2", got)
	}
	ips, err := c.QueryA(context.Background(), "svc.nms.ha.com.")
	if err != nil || len(ips) != 1 || ips[0] != "192.168.1.88" {
		t.Errorf("A after Apply: ips=%v err=%v", ips, err)
	}
}

func TestNoRetryOnRcode(t *testing.T) {
	srv := StartTestServer(t, "ha-dns-key.", testSecret)
	c, err := NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 1500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.QueryTXT(context.Background(), "_missing.nms.ha.com.")
	if err == nil {
		t.Fatal("expected NXDOMAIN error")
	}
	if !IsNXDomain(err) {
		t.Errorf("expected NXDOMAIN, got %v", err)
	}
	if got := srv.Requests(); got != 1 {
		t.Errorf("NXDOMAIN response must not be retried: requests = %d", got)
	}
}
