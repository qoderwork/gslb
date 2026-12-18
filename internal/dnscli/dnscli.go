// Package dnscli wraps codeberg.org/miekg/dns v2 for the operations gslb needs:
//   - read TXT (shared config + lease) with +norecurse against the authoritative server
//   - RFC 2136 UPDATE with prerequisite CAS (nxrrset / yxrrset)
//   - TSIG (HMAC-SHA256) signing and response verification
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
	"os"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
)

// Client talks to one authoritative DNS server with a TSIG identity.
type Client struct {
	server   string // host:port
	keyName  string // FQDN with trailing dot
	signer   dns.TSIGSigner
	timeout  time.Duration
	attempts int
}

// defaultAttempts is the total number of UDP sends per operation (initial +
// 2 retries), mirroring nsupdate's default UDP retry behaviour.
const defaultAttempts = 3

// New builds a Client. keyFile is a BIND-format key file:
//
//	key "ha-dns-key." {
//	    algorithm hmac-sha256;
//	    secret "BASE64==";
//	};
//
// We only need the key name and the base64 secret.
func New(server, keyName, keyFile string, timeout time.Duration) (*Client, error) {
	if server == "" || keyFile == "" {
		return nil, errors.New("dnscli: server and keyFile are required")
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	name, secret, err := parseKeyFile(keyFile)
	if err != nil {
		return nil, err
	}
	// keyName may be omitted: then the name inside the key file is used.
	// When set it must match the key file, otherwise the server rejects the
	// signature (TSIG name is part of the MAC).
	effective := name
	if keyName != "" {
		if !strings.EqualFold(ensureDot(name), ensureDot(keyName)) {
			return nil, fmt.Errorf("dnscli: key name mismatch: config=%q file=%q", keyName, name)
		}
		effective = keyName
	}
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("dnscli: decode key secret: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("dnscli: empty key secret")
	}
	return &Client{
		server:   server,
		keyName:  ensureDot(effective),
		signer:   dns.HmacTSIG{Secret: raw},
		timeout:  timeout,
		attempts: defaultAttempts,
	}, nil
}

// NewWithSecret builds a Client from an in-memory secret. Used by tests and
// by callers that obtain the key from another source.
func NewWithSecret(server, keyName, secret string, timeout time.Duration) (*Client, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("dnscli: decode secret: %w", err)
	}
	return &Client{
		server:   server,
		keyName:  ensureDot(keyName),
		signer:   dns.HmacTSIG{Secret: raw},
		timeout:  timeout,
		attempts: defaultAttempts,
	}, nil
}

func ensureDot(s string) string {
	if s == "" {
		return s
	}
	return strings.TrimSuffix(s, ".") + "."
}

// roundTrip sends one logically-identical UDP request, rebuilding and
// re-signing the message for every attempt. A lost datagram (timeout) is
// retried up to attempts times inside the operation's timeout budget, like
// nsupdate's default UDP retries. Any DNS response (any RCODE) and a TSIG
// verification failure end the loop immediately.
func (c *Client) roundTrip(ctx context.Context, build func() (*dns.Msg, string, error)) (*dns.Msg, error) {
	total, cancel := context.WithTimeout(ctx, c.timeout)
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
		// v2 reads with Transport.ReadTimeout (not the ctx deadline), so
		// build a per-attempt client whose socket timeouts match the
		// per-attempt budget.
		actx, acancel := context.WithTimeout(total, perAttempt)
		cli := &dns.Client{Transport: dns.NewTransport()}
		cli.Transport.ReadTimeout = perAttempt
		cli.Transport.WriteTimeout = perAttempt
		if cli.Transport.Dialer != nil {
			cli.Transport.Dialer.Timeout = perAttempt
		}
		r, _, err := cli.Exchange(actx, m, "udp", c.server)
		acancel()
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

// parseKeyFile extracts the key name and base64 secret from a BIND key file.
// Tolerates whitespace, single/double quotes and commented lines.
func parseKeyFile(path string) (name, secret string, err error) {
	b, err := readFile(path)
	if err != nil {
		return "", "", fmt.Errorf("dnscli: read key file %s: %w", path, err)
	}
	s := string(b)
	// Strip line comments (naive but sufficient: BIND key files have no # in secret).
	if i := strings.Index(s, "#"); i >= 0 {
		s = s[:i]
	}
	// key "name." { ... };
	if i := strings.Index(s, "key"); i >= 0 {
		rest := strings.TrimSpace(s[i+3:])
		rest = strings.TrimPrefix(rest, `"`)
		if j := strings.Index(rest, `"`); j >= 0 {
			name = rest[:j]
		}
	}
	// secret "BASE64==";
	if i := strings.Index(s, "secret"); i >= 0 {
		rest := strings.TrimSpace(s[i+6:])
		rest = strings.TrimPrefix(rest, `"`)
		if j := strings.Index(rest, `"`); j >= 0 {
			secret = rest[:j]
		}
	}
	if name == "" || secret == "" {
		return "", "", fmt.Errorf("dnscli: key file %s missing name or secret", path)
	}
	return name, secret, nil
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
	Adds    []string // full RR strings, e.g. "svc... 30 IN A 192.168.1.88"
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
	m.Pseudo = []dns.RR{dns.NewTSIG(c.keyName, dns.HmacSHA256, 0)}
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
	if err := dns.TSIGVerify(response, c.signer, opt); err != nil && !errors.Is(err, dns.ErrNoTSIG) {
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
