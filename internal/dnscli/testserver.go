// This file provides a minimal in-process authoritative DNS server for
// end-to-end tests. It implements just enough RFC 2136 + TSIG behaviour to
// validate dnscli without Docker/BIND:
//   - TXT/A queries (+norecurse)
//   - UPDATE with prerequisite CAS (nxrrset / yxrrset)
//   - TSIG sign/verify on request and response
//
// NOTE: this is test infrastructure, not a production DNS server.
package dnscli

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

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
}

// StartTestServer starts a UDP DNS server on an ephemeral localhost port.
func StartTestServer(t *testing.T, keyName, secret string) *TestServer {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &TestServer{
		Addr:   pc.LocalAddr().String(),
		secret: raw,
		txt:    make(map[string][]string),
		a:      make(map[string][]string),
		aTTL:   make(map[string]uint32),
	}
	go s.serve(pc)
	t.Cleanup(func() { _ = pc.Close() })
	return s
}

// SeedTXT prepopulates a TXT RRset (one character-string).
func (s *TestServer) SeedTXT(name, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.txt[ensureDot(name)] = []string{value}
}

// SeedA prepopulates an A RRset.
func (s *TestServer) SeedA(name string, ips ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.a[ensureDot(name)] = append([]string{}, ips...)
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

// DropNext makes the server silently ignore the next n requests (simulates
// UDP datagram loss).
func (s *TestServer) DropNext(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropNext = n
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
		s.mu.Unlock()
		resp := s.handle(msg)
		if err := resp.Pack(); err != nil {
			continue
		}
		data := resp.Data
		_, _ = pc.WriteTo(data[2:], addr) // strip TCP framing prefix for UDP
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
