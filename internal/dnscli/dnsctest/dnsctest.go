// This file provides a minimal in-process authoritative DNS server for
// end-to-end tests. It implements just enough RFC 2136 + TSIG behaviour to
// validate dnscli without Docker/BIND:
//   - TXT/A queries (+norecurse)
//   - UPDATE with prerequisite CAS (nxrrset / yxrrset)
//   - TSIG sign/verify on request and response
//
// NOTE: this is test infrastructure, not a production DNS server. It lives
// in its own importable package (instead of a non-test file in package
// dnscli) so it is never compiled into the shipped gslb binary, while tests
// in other packages (agent, lease, ...) can reuse the same fake server.
package dnsctest

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

// ensureDot normalizes an owner name to an FQDN. It is a local copy of the
// dnscli helper so this package does not import gslb/internal/dnscli (which
// would create an import cycle for dnscli's own white-box tests).
func ensureDot(s string) string {
	if s == "" {
		return s
	}
	return strings.TrimSuffix(s, ".") + "."
}

// TestServer is a tiny authoritative server used by tests.
type TestServer struct {
	Addr   string
	secret []byte

	mu       sync.Mutex
	txt      map[string][]string // name -> character strings
	a        map[string][]string // name -> IPs
	aTTL     map[string]uint32   // name -> TTL of last A store
	updates  int
	requests int // all syntactically valid requests received
	dropNext int // ask the server to ignore the next N requests

	// truncateUDP makes UDP answers set TC and return an empty body (as a
	// real server does when the answer does not fit the advertised buffer).
	// TCP answers are always full.
	truncateUDP bool
	tcpAddr     string

	// applyThenDrop makes the next n UPDATEs be applied but the response be
	// thrown away (simulates "server processed the write, reply lost").
	applyThenDrop int
	// failQuery maps an FQDN to the RCODE returned for its read queries
	// (TXT/A), so tests can exercise DNS read-error fail-safe paths.
	failQuery map[string]uint16

	// aOverride pins A query answers for a name regardless of UPDATE-applied
	// state, simulating a write whose read-back set does not match.
	aOverride map[string][]string
}

// StartTestServer starts a UDP DNS server on an ephemeral localhost port.
func StartTestServer(t *testing.T, keyName, secret string) *TestServer {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	// Windows/Hyper-V may reserve selected ephemeral ports per protocol
	// (WSAEACCES on the matching TCP bind even though UDP succeeded); retry
	// with a fresh port pair instead of making whole test runs flaky.
	var pc net.PacketConn
	var ln net.Listener
	for attempt := 0; attempt < 10; attempt++ {
		pc, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		ln, err = net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			break
		}
		_ = pc.Close()
	}
	if err != nil {
		t.Fatalf("dnsctest: bind UDP/TCP test server after retries: %v", err)
	}
	s := &TestServer{
		Addr:      pc.LocalAddr().String(),
		secret:    raw,
		txt:       make(map[string][]string),
		a:         make(map[string][]string),
		aTTL:      make(map[string]uint32),
		tcpAddr:   ln.Addr().String(),
		failQuery: make(map[string]uint16),
		aOverride: make(map[string][]string),
	}
	go s.serve(pc)
	go s.serveTCP(ln)
	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })
	return s
}

// SetTruncateUDP makes UDP responses set TC with an empty body while TCP
// answers stay complete. Used to exercise the TC -> TCP fallback.
func (s *TestServer) SetTruncateUDP(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.truncateUDP = on
}

// SetFailQuery makes read queries (TXT/A) for name return the given RCODE
// (e.g. dns.RcodeServerFailure). name is normalized to an FQDN.
func (s *TestServer) SetFailQuery(name string, rcode uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rcode == 0 {
		// 0 (RcodeSuccess) clears a previously injected failure.
		delete(s.failQuery, ensureDot(name))
		return
	}
	s.failQuery[ensureDot(name)] = rcode
}

// SeedTXT prepopulates a TXT RRset, one character-string per value.
func (s *TestServer) SeedTXT(name string, values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.txt[ensureDot(name)] = append([]string{}, values...)
}

// SeedA prepopulates an A RRset.
func (s *TestServer) SeedA(name string, ips ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.a[ensureDot(name)] = append([]string{}, ips...)
}

// SetQueryAPin forces A queries for name to answer with ips (TTL 30),
// bypassing the UPDATE-applied store. Pass no IPs to remove the pin and
// restore normal store-backed answers.
func (s *TestServer) SetQueryAPin(name string, ips ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := ensureDot(name)
	if len(ips) == 0 {
		delete(s.aOverride, n)
		return
	}
	s.aOverride[n] = append([]string{}, ips...)
}

// UpdateCount returns how many UPDATE messages were applied.
func (s *TestServer) UpdateCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updates
}

// ATTL returns the TTL used by the last A store for name (0 if unknown).
func (s *TestServer) ATTL(name string) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.aTTL[ensureDot(name)]
}

// Requests returns how many requests were received so far.
func (s *TestServer) Requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// TCPAddr returns the TCP listener address (empty when unavailable).
func (s *TestServer) TCPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tcpAddr
}

// DropNext makes the server silently ignore the next n requests (simulates
// UDP datagram loss).
func (s *TestServer) DropNext(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropNext = n
}

// ApplyUpdateThenDrop applies the next n UPDATE requests but sends no reply
// (the write lands, the response is lost). Used to reproduce an orphaned
// _health RR from an uncertain UPDATE outcome.
func (s *TestServer) ApplyUpdateThenDrop(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applyThenDrop = n
}

func (s *TestServer) serve(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		msg := &dns.Msg{Data: append([]byte{0, 0}, buf[:n]...)}
		if err := msg.Unpack(); err != nil {
			continue
		}
		s.mu.Lock()
		s.requests++
		if s.dropNext > 0 {
			s.dropNext--
			s.mu.Unlock()
			continue // dropped on purpose
		}
		applyDrop := false
		if s.applyThenDrop > 0 && msg.Opcode == dns.OpcodeUpdate {
			s.applyThenDrop--
			applyDrop = true
		}
		s.mu.Unlock()
		resp := s.handle(msg)
		if applyDrop {
			continue // write applied, reply lost
		}
		s.mu.Lock()
		trunc := s.truncateUDP
		s.mu.Unlock()
		if trunc {
			// Like a real server: TC set, question echoed, no answers (the
			// real BIND would not include the full RRset, so no response
			// TSIG can be valid for it). Clients must see TC and go TCP.
			rr := &dns.Msg{}
			rr.ID = resp.ID
			rr.Response = true
			rr.Truncated = true
			rr.Rcode = resp.Rcode
			rr.Question = resp.Question
			resp = rr
		}
		if err := resp.Pack(); err != nil {
			continue
		}
		data := resp.Data
		_, _ = pc.WriteTo(data[2:], addr) // strip TCP framing prefix for UDP
	}
}

// serveTCP answers length-prefixed DNS messages over TCP (no TC, full body).
func (s *TestServer) serveTCP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			hdr := make([]byte, 2)
			if _, err := io.ReadFull(c, hdr); err != nil {
				return
			}
			n := int(hdr[0])<<8 | int(hdr[1])
			body := make([]byte, n)
			if _, err := io.ReadFull(c, body); err != nil {
				return
			}
			msg := &dns.Msg{Data: append([]byte{0, 0}, body...)}
			if err := msg.Unpack(); err != nil {
				return
			}
			s.mu.Lock()
			s.requests++
			applyDrop := false
			if s.applyThenDrop > 0 && msg.Opcode == dns.OpcodeUpdate {
				s.applyThenDrop--
				applyDrop = true
			}
			s.mu.Unlock()
			resp := s.handle(msg)
			if applyDrop {
				// write applied, reply withheld; close the connection
				return
			}
			if err := resp.Pack(); err != nil {
				return
			}
			data := resp.Data[2:]
			var fl [2]byte
			binary.BigEndian.PutUint16(fl[:], uint16(len(data))) //nolint:gosec // test payload < 64KiB
			_, _ = c.Write(append(fl[:], data...))
		}(conn)
	}
}

func (s *TestServer) handle(req *dns.Msg) *dns.Msg {
	resp := &dns.Msg{}
	resp.ID = req.ID
	resp.Response = true
	resp.Opcode = req.Opcode
	if len(req.Question) > 0 {
		resp.Question = req.Question
	}

	// Authenticate via TSIG when present (all our messages are signed).
	var reqMAC string
	var tsigName, tsigAlg string
	if t := isTSIG(req); t != nil {
		tsigName = t.Hdr.Name
		tsigAlg = t.Algorithm
		opt := &dns.TSIGOption{}
		if err := dns.TSIGVerify(req, dns.HmacTSIG{Secret: s.secret}, opt); err != nil {
			fmt.Printf("[testserver] TSIGVerify failed: %v\n", err)
			resp.Rcode = dns.RcodeNotAuth
			return resp
		}
		reqMAC = opt.RequestMAC
	}

	if req.Opcode == dns.OpcodeUpdate {
		s.handleUpdate(req, resp)
	} else {
		s.handleQuery(req, resp)
	}

	// Sign the response with the same key (TSIG chain).
	if tsigName != "" {
		resp.Pseudo = []dns.RR{dns.NewTSIG(tsigName, tsigAlg, 0)}
		_ = dns.TSIGSign(resp, dns.HmacTSIG{Secret: s.secret}, &dns.TSIGOption{RequestMAC: reqMAC})
	}
	return resp
}

func (s *TestServer) handleQuery(req *dns.Msg, resp *dns.Msg) {
	if len(req.Question) == 0 {
		resp.Rcode = dns.RcodeFormatError
		return
	}
	q := req.Question[0]
	name := ensureDot(q.Header().Name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if rcode, ok := s.failQuery[name]; ok {
		resp.Rcode = rcode
		return
	}
	switch dns.RRToType(q) {
	case dns.TypeTXT:
		vals, ok := s.txt[name]
		if !ok {
			resp.Rcode = dns.RcodeNameError
			return
		}
		for _, v := range vals {
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30},
				TXT: rdata.TXT{Txt: []string{v}},
			})
		}
	case dns.TypeA:
		ips, ok := s.a[name]
		if pinned, pinnedOK := s.aOverride[name]; pinnedOK {
			ips, ok = pinned, true
		}
		if !ok {
			resp.Rcode = dns.RcodeNameError
			return
		}
		for _, ip := range ips {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30},
				A:   rdata.A{Addr: netip.MustParseAddr(ip)},
			})
		}
	default:
		resp.Rcode = dns.RcodeNotImplemented
	}
}

func (s *TestServer) handleUpdate(req, resp *dns.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Evaluate prerequisites (req.Answer), RFC 2136 §2.4:
	//   - ClassNONE TXT, empty rdata: RRset must NOT exist (nxrrset)
	//   - ClassANY TXT, empty rdata:  RRset must exist (value independent)
	//   - ClassINET TXT with value:   RRset must exist with exactly that value
	for _, rr := range req.Answer {
		h := rr.Header()
		name := ensureDot(h.Name)
		switch h.Class {
		case dns.ClassNONE:
			if _, exists := s.txt[name]; exists {
				resp.Rcode = dns.RcodeYXRrset
				return
			}
		case dns.ClassANY:
			if _, exists := s.txt[name]; !exists {
				resp.Rcode = dns.RcodeNXRrset
				return
			}
		case dns.ClassINET:
			if tx, ok := rr.(*dns.TXT); ok {
				vals, exists := s.txt[name]
				if !exists || len(tx.Txt) == 0 || len(vals) == 0 || tx.Txt[0] != vals[0] {
					resp.Rcode = dns.RcodeNXRrset
					return
				}
			}
		}
	}

	// Apply updates (req.Ns).
	for _, rr := range req.Ns {
		h := rr.Header()
		name := ensureDot(h.Name)
		switch h.Class {
		case dns.ClassANY: // delete RRset (RFC 2136 2.5.2: ClassANY + empty rdata)
			switch dns.RRToType(rr) {
			case dns.TypeA:
				delete(s.a, name)
			case dns.TypeTXT:
				delete(s.txt, name)
			}
		case dns.ClassNONE: // delete the single RR matching NAME/TYPE/RDATA
			if v, ok := rr.(*dns.TXT); ok {
				want := strings.Join(v.Txt, "")
				kept := make([]string, 0, len(s.txt[name]))
				for _, got := range s.txt[name] {
					if got != want {
						kept = append(kept, got)
					}
				}
				if len(kept) == 0 {
					delete(s.txt, name)
				} else {
					s.txt[name] = kept
				}
			}
		case dns.ClassINET:
			switch v := rr.(type) {
			case *dns.TXT:
				// TXT RRset: add records, keep identical values once.
				for _, val := range v.Txt {
					dup := false
					for _, ex := range s.txt[name] {
						if ex == val {
							dup = true
							break
						}
					}
					if !dup {
						s.txt[name] = append(s.txt[name], val)
					}
				}
			case *dns.A:
				if v.Addr.IsValid() {
					s.a[name] = append(s.a[name], v.Addr.String())
					s.aTTL[name] = h.TTL
				}
			}
		}
	}
	s.updates++
	resp.Rcode = dns.RcodeSuccess
}

func isTSIG(m *dns.Msg) *dns.TSIG {
	for _, rr := range m.Pseudo {
		if t, ok := rr.(*dns.TSIG); ok {
			return t
		}
	}
	return nil
}
