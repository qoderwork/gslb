package dnscli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"gslb/internal/dnscli/dnsctest"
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
	name, secret, alg, err := parseKeyFile("/fake.key")
	if err != nil {
		t.Fatal(err)
	}
	if name != "ha-dns-key." || secret != testSecret || alg != "hmac-sha256" {
		t.Errorf("name=%q secret=%q algorithm=%q", name, secret, alg)
	}
}

func TestNormalizeAlgorithm(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", dns.HmacSHA256},
		{"hmac-sha256", dns.HmacSHA256},
		{"HMAC-SHA512.", dns.HmacSHA512},
		{" hmac-sha384 ", dns.HmacSHA384},
		{"hmac-sha1", dns.HmacSHA1},
		{"hmac-sha224", dns.HmacSHA224},
	}
	for _, tc := range cases {
		got, err := NormalizeAlgorithm(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeAlgorithm(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"hmac-md5", "md5", "rsa-sha256", "hmac-sha3-256"} {
		if got, err := NormalizeAlgorithm(bad); err == nil {
			t.Errorf("NormalizeAlgorithm(%q) = %q, want error", bad, got)
		}
	}
}

func TestResolveKeyFormats(t *testing.T) {
	const name = "ha-dns-key."
	cases := []struct {
		name, keyName, file, inline, algorithm string
		wantAlg                                string
	}{
		{"bind file", name, `key "ha-dns-key." { algorithm hmac-sha512; secret "dGVzdC1zZWNyZXQ="; };`, "", "", dns.HmacSHA512},
		{"secret only file + name + algorithm", name, `secret "dGVzdC1zZWNyZXQ=";`, "", "hmac-sha384", dns.HmacSHA384},
		{"nsupdate -y", name, "", "hmac-sha256:ha-dns-key.:dGVzdC1zZWNyZXQ=", "", dns.HmacSHA256},
		{"inline name only", name, "", "ha-dns-key.:dGVzdC1zZWNyZXQ=", "hmac-sha224", dns.HmacSHA224},
		{"bare secret", name, "", testSecret, "hmac-sha1", dns.HmacSHA1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.file != "" {
				withFakeKeyFile(t, tc.file)
			}
			key, err := ResolveKey(tc.keyName, tc.file, tc.inline, tc.algorithm)
			if err != nil {
				t.Fatalf("ResolveKey: %v", err)
			}
			if key.Name != name || key.Algorithm != tc.wantAlg || string(key.Secret) != "test-secret" {
				t.Errorf("key = %q/%q/%q", key.Name, key.Algorithm, key.Secret)
			}
		})
	}
}

func TestResolveKeyRejectsConflict(t *testing.T) {
	withFakeKeyFile(t, `key "ha-dns-key." { algorithm hmac-sha256; secret "dGVzdC1zZWNyZXQ="; };`)
	if _, err := ResolveKey("ha-dns-key.", "/fake.key", "", "hmac-sha512"); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("expected algorithm mismatch, got %v", err)
	}
	if _, err := ResolveKey("ha-dns-key.", "/fake.key", testSecret, ""); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("expected mutually exclusive error, got %v", err)
	}
}

// Each HMAC the library supports must actually round-trip through a signed
// query; the fake authoritative server mirrors the request algorithm.
func TestAllSupportedAlgorithmsSignAndVerify(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A")
	for _, alg := range SupportedAlgorithms {
		t.Run(strings.TrimSuffix(alg, "."), func(t *testing.T) {
			c, err := NewWithSecretAlgorithm(srv.Addr, "ha-dns-key.", testSecret, alg, 1500*time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			gotName, gotAlg := c.KeyInfo()
			if gotName != "ha-dns-key." || gotAlg != alg {
				t.Fatalf("KeyInfo = %q/%q", gotName, gotAlg)
			}
			res, err := c.QueryTXT(context.Background(), "_config.nms.ha.com.")
			if err != nil {
				t.Fatalf("QueryTXT with %s: %v", alg, err)
			}
			if len(res.Strings) != 1 || !strings.Contains(res.Strings[0], "backends=") {
				t.Errorf("unexpected TXT: %v", res.Strings)
			}
		})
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
	name, alg := c.KeyInfo()
	if name != "ha-dns-key." || alg != dns.HmacSHA256 {
		t.Errorf("key = %q/%q", name, alg)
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
		Deletes: []string{"nms.ha.com. A"},
		Adds: []string{
			"nms.ha.com. 30 IN A 192.168.21.88",
			"nms.ha.com. 30 IN A 192.168.1.88",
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
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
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
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_owner.nms.ha.com.", "192.168.1.88 1 1")
	srv.DropNext(1)

	c, err := NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 1500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Apply(context.Background(), Update{
		Zone:    "nms.ha.com.",
		Prereqs: []string{`_owner.nms.ha.com. 0 IN TXT "192.168.1.88 1 1"`},
		Deletes: []string{"nms.ha.com. A"},
		Adds:    []string{"nms.ha.com. 30 IN A 192.168.1.88"},
	})
	if err != nil {
		t.Fatalf("Apply should succeed after retry: %v", err)
	}
	if got := srv.Requests(); got != 2 {
		t.Errorf("server requests = %d, want 2", got)
	}
	ips, err := c.QueryA(context.Background(), "nms.ha.com.")
	if err != nil || len(ips) != 1 || ips[0] != "192.168.1.88" {
		t.Errorf("A after Apply: ips=%v err=%v", ips, err)
	}
}

func TestNoRetryOnRcode(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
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

func TestVerifyRejectsUnsignedResponse(t *testing.T) {
	c, err := NewWithSecret("127.0.0.1:53", "ha-dns-key.", testSecret, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	m := dns.NewMsg("nms.ha.com.", dns.TypeTXT)
	err = c.verify(m, "")
	if !errors.Is(err, dns.ErrNoTSIG) {
		t.Errorf("unsigned response error = %v, want ErrNoTSIG", err)
	}
}

// UDP gets TC when the answer does not fit (e.g. a large _config TXT); the
// client must retry the same request over TCP and return the full body.
func TestTruncatedUDPFallsBackToTCP(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	srv.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A,192.168.21.88@B,192.168.21.99@B ttl=30")
	srv.SetTruncateUDP(true)
	if srv.TCPAddr() == "" {
		t.Fatal("test server has no TCP listener")
	}
	c, err := NewWithSecret(srv.Addr, "ha-dns-key.", testSecret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.QueryTXT(context.Background(), "_config.nms.ha.com.")
	if err != nil {
		t.Fatalf("QueryTXT should fall back to TCP: %v", err)
	}
	if len(res.Strings) != 1 || !strings.Contains(res.Strings[0], "backends=") {
		t.Errorf("unexpected TXT after TCP fallback: %v", res.Strings)
	}
	if got := srv.Requests(); got < 2 {
		t.Errorf("requests = %d, want at least 2 (udp + tcp)", got)
	}
}

func newFailoverTestClient(t *testing.T, servers []string, timeout time.Duration) *Client {
	t.Helper()
	key, err := ResolveKey("ha-dns-key.", "", testSecret, "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewFromKeyServers(servers, key, timeout)
	if err != nil {
		t.Fatal(err)
	}
	// One attempt per server keeps failover tests fast and deterministic.
	c.attempts = 1
	return c
}

// A transport-level black-hole on the primary must fail over to the next
// configured server and return its answer.
func TestFailoverOnTransportTimeout(t *testing.T) {
	dead := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	dead.DropNext(1_000_000) // ignore every request -> client timeout
	good := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	good.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")

	c := newFailoverTestClient(t, []string{dead.Addr, good.Addr}, 500*time.Millisecond)
	res, err := c.QueryTXT(context.Background(), "_config.nms.ha.com.")
	if err != nil {
		t.Fatalf("QueryTXT should succeed via fallback server: %v", err)
	}
	if len(res.Strings) != 1 || !strings.Contains(res.Strings[0], "backends=") {
		t.Fatalf("unexpected TXT from fallback: %v", res.Strings)
	}
}

// A received DNS RCODE (SERVFAIL here) is an authoritative answer, not a
// transport failure: the client must surface it and must NOT contact a
// fallback server, avoiding ambiguous duplicate UPDATEs.
func TestNoFailoverOnRcodeResponse(t *testing.T) {
	bad := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	bad.SetFailQuery("_config.nms.ha.com.", dns.RcodeServerFailure)
	good := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	good.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")

	c := newFailoverTestClient(t, []string{bad.Addr, good.Addr}, 2*time.Second)
	_, err := c.QueryTXT(context.Background(), "_config.nms.ha.com.")
	var re *RcodeError
	if !errors.As(err, &re) {
		t.Fatalf("error = %v, want *RcodeError", err)
	}
	if re.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode = %d, want SERVFAIL(%d)", re.Rcode, dns.RcodeServerFailure)
	}
	if got := good.Requests(); got != 0 {
		t.Errorf("fallback server must not be contacted after an RCODE response; requests=%d", got)
	}
}

func TestIsNetworkFailoverError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"deadline", context.DeadlineExceeded, true},
		{"rcode", &RcodeError{Name: "x.", Rcode: dns.RcodeServerFailure}, false},
		{"plain error", errors.New("tsig: bad signature"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isNetworkFailoverError(tc.err); got != tc.want {
				t.Errorf("isNetworkFailoverError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestFailoverSharesTotalBudget: c.timeout bounds the whole operation, not
// each server. A black-holed primary must not add a second full timeout on
// top of the fallback attempt.
func TestFailoverSharesTotalBudget(t *testing.T) {
	dead := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	dead.DropNext(1_000_000)
	good := dnsctest.StartTestServer(t, "ha-dns-key.", testSecret)
	good.SeedTXT("_config.nms.ha.com.", "backends=192.168.1.88@A ttl=30")

	c := newFailoverTestClient(t, []string{dead.Addr, good.Addr}, 600*time.Millisecond)
	start := time.Now()
	res, err := c.QueryTXT(context.Background(), "_config.nms.ha.com.")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("QueryTXT: %v", err)
	}
	if len(res.Strings) != 1 {
		t.Fatalf("unexpected TXT: %v", res.Strings)
	}
	// Allow scheduling slack; two full 600ms budgets would be ~1.2s.
	if elapsed > 900*time.Millisecond {
		t.Errorf("elapsed = %s, want <= ~600ms (shared total budget)", elapsed)
	}
}
