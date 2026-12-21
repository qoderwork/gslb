// Package dnscli wraps codeberg.org/miekg/dns v2 for the operations gslb needs:
//   - read TXT (shared config + lease) with +norecurse against the authoritative server
//   - RFC 2136 UPDATE with prerequisite CAS (nxrrset / yxrrset)
//   - TSIG signing and response verification (HMAC-SHA1/224/256/384/512,
//     algorithm taken from the key)
//
// v2 differs from v1 in three important ways we handle here:
//   - Client.Exchange(ctx, ...) does NOT sign automatically; we call TSIGSign explicitly
//   - a TSIG RR must be pre-placed in Msg.Pseudo before TSIGSign
//   - there is no ReadKeyFile/KeyRing/Client.Update convenience API
package dnscli

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
)

// Key is a resolved TSIG identity: name, algorithm and decoded secret.
// The algorithm is the one the underlying library can actually sign with;
// see SupportedAlgorithms.
type Key struct {
	Name      string // FQDN with trailing dot
	Algorithm string // e.g. "hmac-sha256." (library canonical form)
	Secret    []byte
}

// SupportedAlgorithms is the hard ceiling imposed by codeberg.org/miekg/dns
// v2's HmacTSIG signer. It switches on the TSIG RR algorithm and only knows
// these five hashes. hmac-md5 is deliberately absent: the library deprecated
// it and modern BIND disables it by default.
var SupportedAlgorithms = []string{
	dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512,
}

// NormalizeAlgorithm accepts BIND spellings (with/without trailing dot,
// any case) and returns the library's canonical value. An empty value means
// the historical default, hmac-sha256.
func NormalizeAlgorithm(raw string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(raw))
	a = strings.TrimSuffix(a, ".")
	if a == "" {
		return dns.HmacSHA256, nil
	}
	if a == "hmac-md5" || a == "hmac-md5.sig-alg.reg.int" {
		return "", fmt.Errorf("dnscli: TSIG algorithm %q is deprecated and not supported by the DNS library (supported: %s)", raw, strings.Join(SupportedAlgorithms, ", "))
	}
	for _, alg := range SupportedAlgorithms {
		if a == strings.TrimSuffix(alg, ".") {
			return alg, nil
		}
	}
	return "", fmt.Errorf("dnscli: unsupported TSIG algorithm %q (supported: %s)", raw, strings.Join(SupportedAlgorithms, ", "))
}

// Client talks to the authoritative DNS servers with a TSIG identity.
// servers[0] is the primary; the rest are failover targets tried only after a
// transport-level (network/timeout) failure against an earlier server.
type Client struct {
	server    string // primary host:port (servers[0])
	servers   []string
	keyName   string // FQDN with trailing dot
	algorithm string // canonical TSIG algorithm name
	signer    dns.TSIGSigner
	timeout   time.Duration
	attempts  int
}

// defaultAttempts is the total number of UDP sends per operation (initial +
// 2 retries), mirroring nsupdate's default UDP retry behaviour.
const defaultAttempts = 3

// New builds a Client from a BIND-format key file:
//
//	key "ha-dns-key." {
//	    algorithm hmac-sha256;
//	    secret "BASE64==";
//	};
//
// algorithm is optional in the file and defaults to hmac-sha256.
func New(server, keyName, keyFile string, timeout time.Duration) (*Client, error) {
	return NewWithAlgorithm(server, keyName, keyFile, "", timeout)
}

// NewWithAlgorithm is New plus an explicit algorithm. The explicit value is
// needed for secret-only key files and must agree with the file when both
// specify one (a silent override would only produce BADSIG at runtime).
func NewWithAlgorithm(server, keyName, keyFile, algorithm string, timeout time.Duration) (*Client, error) {
	key, err := ResolveKey(keyName, keyFile, "", algorithm)
	if err != nil {
		return nil, err
	}
	return NewFromKey(server, key, timeout)
}

// NewWithOptions is the single entry point for config-driven construction:
// exactly one of keyFile and inline should be set.
func NewWithOptions(server, keyName, keyFile, inline, algorithm string, timeout time.Duration) (*Client, error) {
	return NewWithOptionsServers([]string{server}, keyName, keyFile, inline, algorithm, timeout)
}

// NewWithOptionsServers is NewWithOptions with an ordered server list
// (primary first, failover servers after it).
func NewWithOptionsServers(servers []string, keyName, keyFile, inline, algorithm string, timeout time.Duration) (*Client, error) {
	key, err := ResolveKey(keyName, keyFile, inline, algorithm)
	if err != nil {
		return nil, err
	}
	return NewFromKeyServers(servers, key, timeout)
}

// NewInline builds a Client from an nsupdate -y style key:
// "hmac-sha256:keyname:BASE64==". "keyname:BASE64==" and a bare base64
// secret (name from keyName, algorithm from the override) are also accepted.
func NewInline(server, inline, algorithm string, timeout time.Duration) (*Client, error) {
	key, err := ResolveKey("", "", inline, algorithm)
	if err != nil {
		return nil, err
	}
	return NewFromKey(server, key, timeout)
}

// NewFromKey builds a Client from an already resolved key.
func NewFromKey(server string, key *Key, timeout time.Duration) (*Client, error) {
	return NewFromKeyServers([]string{server}, key, timeout)
}

// NewFromKeyServers builds a Client from an ordered server list and an
// already resolved key. The first non-empty entry is the primary.
func NewFromKeyServers(servers []string, key *Key, timeout time.Duration) (*Client, error) {
	clean := make([]string, 0, len(servers))
	seen := make(map[string]bool, len(servers))
	for _, s := range servers {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		clean = append(clean, s)
	}
	if len(clean) == 0 || key == nil {
		return nil, errors.New("dnscli: at least one server and a key are required")
	}
	if key.Name == "" || len(key.Secret) == 0 {
		return nil, errors.New("dnscli: key name and secret are required")
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Client{
		server:    clean[0],
		servers:   clean,
		keyName:   ensureDot(key.Name),
		algorithm: key.Algorithm,
		signer:    dns.HmacTSIG{Secret: key.Secret},
		timeout:   timeout,
		attempts:  defaultAttempts,
	}, nil
}

// NewWithSecret builds a Client from an in-memory base64 secret, using the
// historical default algorithm hmac-sha256. Used by tests and by callers
// that obtain the key from another source.
func NewWithSecret(server, keyName, secret string, timeout time.Duration) (*Client, error) {
	return NewWithSecretAlgorithm(server, keyName, secret, "", timeout)
}

// NewWithSecretAlgorithm is NewWithSecret with an explicit algorithm.
func NewWithSecretAlgorithm(server, keyName, secret, algorithm string, timeout time.Duration) (*Client, error) {
	key, err := ResolveKey(keyName, "", secret, algorithm)
	if err != nil {
		return nil, err
	}
	return NewFromKey(server, key, timeout)
}

// KeyInfo returns the resolved TSIG identity for diagnostics. It never
// exposes the secret.
func (c *Client) KeyInfo() (name, algorithm string) {
	return c.keyName, c.algorithm
}

// ResolveKey turns any supported key representation into a Key. Exactly one
// of keyFile and inline may be set. keyName fills in a missing name; when a
// name is present in both places they must agree, otherwise the server would
// reject the signature.
func ResolveKey(keyName, keyFile, inline, algorithm string) (*Key, error) {
	var name, secret, fileAlg string
	var err error
	switch {
	case keyFile != "" && inline != "":
		return nil, errors.New("dnscli: key_file and key are mutually exclusive")
	case keyFile != "":
		name, secret, fileAlg, err = parseKeyFile(keyFile)
		if err != nil {
			return nil, err
		}
	case inline != "":
		name, secret, fileAlg, err = parseInlineKey(inline)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("dnscli: key_file or key is required")
	}
	if name == "" {
		name = keyName
	}
	if name == "" {
		return nil, errors.New("dnscli: TSIG key name is required (file/inline/key_name)")
	}
	if keyName != "" && !strings.EqualFold(ensureDot(name), ensureDot(keyName)) {
		return nil, fmt.Errorf("dnscli: key name mismatch: config=%q key=%q", keyName, name)
	}
	if algorithm != "" && fileAlg != "" {
		a, errA := NormalizeAlgorithm(algorithm)
		f, errF := NormalizeAlgorithm(fileAlg)
		if errA != nil {
			return nil, errA
		}
		if errF != nil {
			return nil, errF
		}
		if a != f {
			return nil, fmt.Errorf("dnscli: TSIG algorithm mismatch: config=%q key=%q", algorithm, fileAlg)
		}
	}
	chosen := algorithm
	if chosen == "" {
		chosen = fileAlg
	}
	alg, err := NormalizeAlgorithm(chosen)
	if err != nil {
		return nil, err
	}
	raw, err := decodeSecret(secret)
	if err != nil {
		return nil, err
	}
	return &Key{Name: ensureDot(name), Algorithm: alg, Secret: raw}, nil
}

// parseInlineKey accepts the nsupdate -y form "alg:name:base64" plus the
// shorter "name:base64" / bare base64 forms.
func parseInlineKey(inline string) (name, secret, algorithm string, err error) {
	parts := strings.SplitN(strings.TrimSpace(inline), ":", 3)
	switch len(parts) {
	case 3:
		algorithm, name, secret = parts[0], parts[1], parts[2]
	case 2:
		// "alg:base64" (name comes from key_name) vs "name:base64".
		if _, aerr := NormalizeAlgorithm(parts[0]); aerr == nil {
			algorithm, secret = parts[0], parts[1]
		} else {
			name, secret = parts[0], parts[1]
		}
	case 1:
		secret = parts[0]
	}
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return "", "", "", errors.New("dnscli: inline key has no secret")
	}
	return name, secret, algorithm, nil
}

// decodeSecret tolerates whitespace and both padded/unpadded base64, which
// covers secrets copied out of web forms as well as BIND key files.
func decodeSecret(secret string) ([]byte, error) {
	s := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, secret)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) > 0 {
			return raw, nil
		}
	}
	return nil, errors.New("dnscli: key secret is not valid base64 or is empty")
}

func ensureDot(s string) string {
	if s == "" {
		return s
	}
	return strings.TrimSuffix(s, ".") + "."
}

// udpPayload is the EDNS0 UDP buffer size advertised on every request. Without
// an OPT record responses are limited to 512 bytes; BIND then sets TC and our
// strict TSIG verification of a truncated answer fails hard. 1232 is the
// DNS Flag Day safe MTU.
const udpPayload = 1232

// roundTrip sends one logically-identical request, rebuilding and re-signing
// the message for every attempt. A lost datagram (timeout) is retried up to
// attempts times within one server's timeout budget, like nsupdate's default
// UDP retries. Any DNS response (any RCODE) and a TSIG verification failure
// end the loop immediately for that server.
//
// c.timeout bounds the WHOLE logical operation, not each server: with N
// servers configured the budget is shared evenly (remaining time / remaining
// servers), so a black-holed primary cannot multiply the worst-case latency
// by N and blow past the caller's CycleTimeout. A response carrying an RCODE
// (e.g. SERVFAIL, prerequisite failure) or a TSIG error is NOT failed over:
// that would risk re-sending an acknowledged-but-lost UPDATE elsewhere.
func (c *Client) roundTrip(ctx context.Context, build func() (*dns.Msg, string, error)) (*dns.Msg, error) {
	total, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var lastErr error
	for idx, srv := range c.servers {
		if total.Err() != nil {
			return nil, total.Err()
		}
		remain := time.Until(deadlineOf(total))
		left := len(c.servers) - idx
		budget := remain / time.Duration(left)
		if budget <= 0 {
			return nil, context.DeadlineExceeded
		}
		r, err := c.roundTripOne(total, srv, budget, build)
		if err == nil {
			return r, nil
		}
		lastErr = err
		if idx == len(c.servers)-1 || !isNetworkFailoverError(err) {
			return nil, err
		}
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, lastErr
}

func deadlineOf(ctx context.Context) time.Time {
	d, ok := ctx.Deadline()
	if !ok {
		return time.Now().Add(time.Hour)
	}
	return d
}

// isNetworkFailoverError reports whether err represents a transport-level
// failure (timeout, refused/reset/unreachable connection) that may be specific
// to one server path. DNS RCODE errors and TSIG verification errors are
// deliberately not in this class.
func isNetworkFailoverError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne)
}

// roundTripOne runs the UDP-retry/TCP-fallback exchange against one server
// within the caller-supplied budget (total is the operation-wide context).
func (c *Client) roundTripOne(parent context.Context, server string, budget time.Duration, build func() (*dns.Msg, string, error)) (*dns.Msg, error) {
	total, cancel := context.WithTimeout(parent, budget)
	defer cancel()

	attempts := c.attempts
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		deadline, ok := total.Deadline()
		if !ok || total.Err() != nil {
			break
		}
		remain := time.Until(deadline)
		left := attempts - i
		perAttempt := remain / time.Duration(left)
		if perAttempt <= 0 {
			break
		}
		m, reqMAC, err := build()
		if err != nil {
			return nil, err
		}
		m.UDPSize = udpPayload
		actx, acancel := context.WithTimeout(total, perAttempt)
		r, _, err := exchangeWith(actx, m, "udp", server, perAttempt)
		acancel()
		if err == nil && r.Truncated {
			// TC bit: answer cut at the transport limit. Retry the same
			// request over TCP (rebuilt and re-signed) instead of accepting
			// a truncated body that would fail verification.
			tcpRemain := time.Until(deadline)
			if tcpRemain <= 0 {
				return nil, context.DeadlineExceeded
			}
			tm, tmac, berr := build()
			if berr != nil {
				return nil, berr
			}
			tm.UDPSize = udpPayload
			tcpCtx, tcpCancel := context.WithTimeout(total, tcpRemain)
			r, _, err = exchangeWith(tcpCtx, tm, "tcp", server, tcpRemain)
			tcpCancel()
			reqMAC = tmac
		}
		if err == nil {
			if verr := c.verify(r, reqMAC); verr != nil {
				return nil, verr
			}
			return r, nil
		}
		lastErr = err
		if i == attempts-1 {
			break
		}
		// Small pause before re-sending, bounded by the remaining budget.
		select {
		case <-time.After(50 * time.Millisecond):
		case <-total.Done():
		}
	}
	if lastErr == nil {
		lastErr = total.Err()
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, lastErr
}

// exchangeWith sends m over network (udp or tcp) with its own bounded client.
// v2 reads with Transport.ReadTimeout (not the ctx deadline), so each attempt
// gets a fresh client whose socket timeouts match its budget.
func exchangeWith(ctx context.Context, m *dns.Msg, network, server string, timeout time.Duration) (*dns.Msg, time.Duration, error) {
	cli := &dns.Client{Transport: dns.NewTransport()}
	cli.ReadTimeout = timeout
	cli.WriteTimeout = timeout
	if cli.Dialer != nil {
		cli.Dialer.Timeout = timeout
	}
	return cli.Exchange(ctx, m, network, server)
}

// parseKeyFile extracts the key name, algorithm and base64 secret from a
// BIND key file. Tolerates whitespace, single/double quotes and comments.
// A secret-only file (no key/algorithm clause) is accepted: name comes from
// key_name and algorithm from the explicit override or the sha256 default.
func parseKeyFile(path string) (name, secret, algorithm string, err error) {
	b, err := readFile(path)
	if err != nil {
		return "", "", "", fmt.Errorf("dnscli: read key file %s: %w", path, err)
	}
	s := string(b)
	// Strip # comments. Base64 never contains '#', so this is safe.
	if i := strings.Index(s, "#"); i >= 0 {
		s = s[:i]
	}
	// Field patterns tolerate single/double quotes and whitespace.
	field := func(label string) string {
		re := regexp.MustCompile(`(?i)(?:^|[;{\s])` + label + `\s+["']?([^"'\s;]+)`)
		if m := re.FindStringSubmatch(s); len(m) == 2 {
			return m[1]
		}
		return ""
	}
	name = field("key")
	algorithm = field("algorithm")
	secret = field("secret")
	if secret == "" {
		return "", "", "", fmt.Errorf("dnscli: key file %s missing secret", path)
	}
	return name, secret, algorithm, nil
}

// readFile is a var so tests can inject a fake key file without touching disk.
var readFile = func(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// QueryResult is the parsed text of a TXT query.
type QueryResult struct {
	Strings []string // one entry per DNS TXT character-string
}

// QueryTXT performs a +norecurse TXT query against the authoritative server.
func (c *Client) QueryTXT(ctx context.Context, name string) (*QueryResult, error) {
	r, err := c.roundTrip(ctx, func() (*dns.Msg, string, error) {
		m := dns.NewMsg(ensureDot(name), dns.TypeTXT)
		m.RecursionDesired = false
		return m, c.sign(m), nil
	})
	if err != nil {
		return nil, fmt.Errorf("dnscli: query %s: %w", name, err)
	}
	if r.Rcode != dns.RcodeSuccess {
		return nil, &RcodeError{Name: name, Rcode: r.Rcode}
	}
	out := &QueryResult{}
	for _, rr := range r.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			out.Strings = append(out.Strings, t.Txt...)
		}
	}
	return out, nil
}

// QueryA performs a +norecurse A query and returns the sorted set of IPs.
func (c *Client) QueryA(ctx context.Context, name string) ([]string, error) {
	r, err := c.roundTrip(ctx, func() (*dns.Msg, string, error) {
		m := dns.NewMsg(ensureDot(name), dns.TypeA)
		m.RecursionDesired = false
		return m, c.sign(m), nil
	})
	if err != nil {
		return nil, fmt.Errorf("dnscli: query %s: %w", name, err)
	}
	if r.Rcode != dns.RcodeSuccess {
		return nil, &RcodeError{Name: name, Rcode: r.Rcode}
	}
	var ips []string
	seen := make(map[string]bool)
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			ip := a.A.String()
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	return ips, nil
}

// Update is one atomic RFC 2136 UPDATE: prerequisites plus changes.
type Update struct {
	Zone    string   // zone name, for the UPDATE envelope
	Prereqs []string // RR strings placed in the Answer (prerequisite) section
	Deletes []string // "<name> <TYPE>" entries whose whole RRset is deleted (ClassANY + empty rdata)
	// DeleteRRs are full RR strings (same syntax as Adds) identifying one
	// specific RR to remove, e.g. `_h.x. 60 IN TXT "node=a ..."`. Encoded with
	// ClassNONE + TTL 0 per RFC 2136 §2.5.2 ("delete an RR from an RRset"),
	// so sibling RRs in the same RRset are left untouched.
	DeleteRRs []string
	Adds      []string // full RR strings, e.g. "svc... 30 IN A 192.168.1.88"
}

// Apply sends the UPDATE with TSIG and returns:
//
//   - nil on success
//   - *RcodeError when the server rejected it (including prerequisite failure)
func (c *Client) Apply(ctx context.Context, u Update) error {
	r, err := c.roundTrip(ctx, func() (*dns.Msg, string, error) {
		m := dns.NewMsg(ensureDot(u.Zone), dns.TypeSOA)
		m.Opcode = dns.OpcodeUpdate

		for _, s := range u.Prereqs {
			rr, err := parsePrereq(s)
			if err != nil {
				return nil, "", fmt.Errorf("dnscli: bad prerequisite %q: %w", s, err)
			}
			m.Answer = append(m.Answer, rr)
		}
		for _, spec := range u.Deletes {
			rr, err := newDeleteRRset(spec)
			if err != nil {
				return nil, "", err
			}
			m.Ns = append(m.Ns, rr)
		}
		for _, s := range u.DeleteRRs {
			rr, err := newDeleteRR(s)
			if err != nil {
				return nil, "", err
			}
			m.Ns = append(m.Ns, rr)
		}
		for _, s := range u.Adds {
			rr, err := dns.New(s)
			if err != nil {
				return nil, "", fmt.Errorf("dnscli: bad add %q: %w", s, err)
			}
			m.Ns = append(m.Ns, rr)
		}
		return m, c.sign(m), nil
	})
	if err != nil {
		return fmt.Errorf("dnscli: update: %w", err)
	}
	if r.Rcode != dns.RcodeSuccess {
		return &RcodeError{Name: u.Zone, Rcode: r.Rcode}
	}
	return nil
}

// sign TSIG-signs m and returns the request MAC (needed for response MAC
// chaining per RFC 8945). V2 requires a TSIG RR pre-placed in Msg.Pseudo.
func (c *Client) sign(m *dns.Msg) string {
	m.Pseudo = []dns.RR{dns.NewTSIG(c.keyName, c.algorithm, 0)}
	opt := &dns.TSIGOption{}
	if err := dns.TSIGSign(m, c.signer, opt); err != nil {
		// All inputs are constructed here; failure implies a programming error.
		panic(fmt.Sprintf("dnscli: TSIGSign: %v", err))
	}
	return opt.RequestMAC
}

// verify checks the response TSIG, chaining to the request MAC.
func (c *Client) verify(response *dns.Msg, reqMAC string) error {
	opt := &dns.TSIGOption{RequestMAC: reqMAC}
	// Requests are always signed, so a response must be signed too. Accepting
	// an unsigned response would allow injected TXT/A data to bypass the
	// read-back checks (spoofing still requires winning the UDP transaction).
	if err := dns.TSIGVerify(response, c.signer, opt); err != nil {
		return fmt.Errorf("dnscli: TSIG verify: %w", err)
	}
	return nil
}

// PrereqNotExist builds a prerequisite token meaning "this RRset does not
// exist" (RFC 2136 §2.4.2). v2's dns.New cannot parse "IN ANY" text, so we
// use a sentinel and construct the ClassANY RR structurally in parsePrereq.
func PrereqNotExist(name string) string {
	return "!nonexist:" + ensureDot(name)
}

func parsePrereq(s string) (dns.RR, error) {
	if strings.HasPrefix(s, "!nonexist:") {
		name := ensureDot(strings.TrimPrefix(s, "!nonexist:"))
		// RFC 2136 §2.4.5 "RRset does not exist": ClassNONE, TTL 0, empty RDATA.
		rr := dns.TypeToRR[dns.TypeTXT]()
		*rr.Header() = dns.Header{Name: name, Class: dns.ClassNONE}
		return rr, nil
	}
	return dns.New(s)
}

// newDeleteRRset builds the RFC 2136 §2.5.2 "delete an RRset" record from a
// "<name> <TYPE>" spec: owner name + type, ClassANY, TTL 0, empty RDATA.
func newDeleteRRset(spec string) (dns.RR, error) {
	f := strings.Fields(spec)
	if len(f) != 2 {
		return nil, fmt.Errorf("dnscli: bad delete %q (want \"<name> <TYPE>\")", spec)
	}
	code, ok := dns.StringToType[strings.ToUpper(f[1])]
	if !ok {
		return nil, fmt.Errorf("dnscli: bad delete type %q in %q", f[1], spec)
	}
	rr := dns.TypeToRR[code]()
	*rr.Header() = dns.Header{Name: ensureDot(f[0]), Class: dns.ClassANY}
	return rr, nil
}

// newDeleteRR builds the RFC 2136 §2.5.2 "delete an RR from an RRset" record
// from a full RR string: the parsed TYPE/RDATA identify the RR, while the
// class is forced to NONE and TTL to 0 as required for deletion.
func newDeleteRR(s string) (dns.RR, error) {
	rr, err := dns.New(s)
	if err != nil {
		return nil, fmt.Errorf("dnscli: bad delete-rr %q: %w", s, err)
	}
	h := rr.Header()
	h.Class = dns.ClassNONE
	h.TTL = 0
	return rr, nil
}

// RcodeError reports a DNS response with a non-success rcode.
type RcodeError struct {
	Name  string
	Rcode uint16
}

func (e *RcodeError) Error() string {
	return fmt.Sprintf("dnscli: %s: DNS rcode %d (%s)", e.Name, e.Rcode, dns.RcodeToString[e.Rcode])
}

// IsNXDomain reports whether err is a DNS NXDOMAIN response.
func IsNXDomain(err error) bool {
	var re *RcodeError
	if !errors.As(err, &re) {
		return false
	}
	return re.Rcode == dns.RcodeNameError
}

// IsPreconditionFailure reports whether err is a CAS/prerequisite rejection
// (YXRRSET / NXRRSET / YXDOMAIN / NXDOMAIN), i.e. "someone else changed it".
func IsPreconditionFailure(err error) bool {
	var re *RcodeError
	if !errors.As(err, &re) {
		return false
	}
	switch re.Rcode {
	case dns.RcodeYXRrset, dns.RcodeNXRrset, dns.RcodeYXDomain, dns.RcodeNameError:
		return true
	}
	return false
}
