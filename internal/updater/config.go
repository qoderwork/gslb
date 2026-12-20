package updater

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Candidate is one backend IP with an optional site tag (@A / @B).
type Candidate struct {
	IP   string
	Site string
}

// SharedConfig is the business configuration read from DNS TXT. It is
// intentionally small: one edit reaches all agents through the DNS zone.
type SharedConfig struct {
	Backends  []Candidate
	RecordTTL uint32
	Interval  time.Duration
	FailN     int
	OKN       int
	ProbeMode string
	ProbePath string
	Port      int

	// Presence markers: the parser fills built-in defaults into the value
	// fields above even when the TXT omits the key. Callers must use these
	// to tell an explicitly published value from a synthesized default, and
	// only override local configuration when the marker is true.
	HasInterval bool
	HasFailN    bool
	HasOKN      bool
	// HasProbe marks an explicit probe=<mode>:/<path>:<port> triple. When
	// false the Synthesized ProbeMode/ProbePath/Port defaults must not
	// override the local YAML probe settings.
	HasProbe bool
}

// ParseSharedConfig parses the TXT character-strings published at
// _config.<zone>. Two strings are expected:
//
//	backends=1.2.3.4@A,5.6.7.8@B
//	ttl=30 interval=2 fail=3 ok=2 probe=https:/nginxHealth:1443
//
// Unknown keys are ignored (forward compatible). Site tags default to an
// empty string and are inferred from the IP network when used.
func ParseSharedConfig(stringsIn []string) (*SharedConfig, error) {
	cfg := &SharedConfig{
		RecordTTL: 30,
		Interval:  2 * time.Second,
		FailN:     3,
		OKN:       2,
		ProbeMode: "https",
		ProbePath: "/nginxHealth",
		Port:      1443,
	}
	seenBackends := false
	for _, s := range stringsIn {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		for _, field := range strings.Fields(s) {
			kv := strings.SplitN(field, "=", 2)
			if len(kv) != 2 {
				continue // ignore malformed tokens rather than fail the whole config
			}
			key, val := strings.ToLower(kv[0]), kv[1]
			switch key {
			case "backends":
				list, err := parseBackends(val)
				if err != nil {
					return nil, err
				}
				// Multiple backends= records (one per self-registered node)
				// are merged; a later entry for the same IP updates its site.
				for _, cand := range list {
					found := false
					for i := range cfg.Backends {
						if cfg.Backends[i].IP == cand.IP {
							cfg.Backends[i].Site = cand.Site
							found = true
							break
						}
					}
					if !found {
						cfg.Backends = append(cfg.Backends, cand)
					}
				}
				seenBackends = true
			case "ttl":
				n, err := strconv.ParseUint(val, 10, 32)
				if err != nil || n == 0 {
					return nil, fmt.Errorf("invalid ttl %q", val)
				}
				cfg.RecordTTL = uint32(n) //nolint:gosec // ParseUint bitSize=32 guarantees the range
			case "interval":
				n, err := strconv.Atoi(val)
				if err != nil || n <= 0 {
					return nil, fmt.Errorf("invalid interval %q", val)
				}
				cfg.Interval = time.Duration(n) * time.Second
				cfg.HasInterval = true
			case "fail":
				n, err := strconv.Atoi(val)
				if err != nil || n < 1 {
					return nil, fmt.Errorf("invalid fail %q", val)
				}
				cfg.FailN = n
				cfg.HasFailN = true
			case "ok":
				n, err := strconv.Atoi(val)
				if err != nil || n < 1 {
					return nil, fmt.Errorf("invalid ok %q", val)
				}
				cfg.OKN = n
				cfg.HasOKN = true
			case "probe":
				mode, path, port, err := parseProbe(val)
				if err != nil {
					return nil, err
				}
				cfg.ProbeMode, cfg.ProbePath, cfg.Port = mode, path, port
				cfg.HasProbe = true
			}
		}
	}
	if !seenBackends || len(cfg.Backends) == 0 {
		return nil, fmt.Errorf("shared config has no backends")
	}
	return cfg, nil
}

func parseBackends(val string) ([]Candidate, error) {
	parts := strings.Split(val, ",")
	out := make([]Candidate, 0, len(parts))
	seen := make(map[string]bool)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		site := ""
		ip := p
		if i := strings.LastIndex(p, "@"); i >= 0 {
			ip = p[:i]
			site = strings.ToUpper(p[i+1:])
		}
		if net.ParseIP(ip) == nil {
			return nil, fmt.Errorf("invalid backend IP %q", ip)
		}
		if seen[ip] {
			return nil, fmt.Errorf("duplicate backend IP %q", ip)
		}
		seen[ip] = true
		out = append(out, Candidate{IP: ip, Site: site})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty backend list")
	}
	return out, nil
}

// parseProbe accepts "http:/healthz:8080", "https:/nginxHealth:1443"
// or "tcp::8080".
func parseProbe(val string) (mode, path string, port int, err error) {
	parts := strings.Split(val, ":")
	if len(parts) < 2 {
		return "", "", 0, fmt.Errorf("invalid probe spec %q", val)
	}
	mode = strings.ToLower(parts[0])
	switch mode {
	case "http", "https":
		if len(parts) < 3 || parts[1] == "" {
			return "", "", 0, fmt.Errorf("%s probe needs path:port, got %q", mode, val)
		}
		path = parts[1]
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		// port may be in parts[2] or later (path itself has no colons here)
		port, err = strconv.Atoi(parts[2])
	case "tcp":
		if len(parts) < 3 || parts[1] != "" {
			return "", "", 0, fmt.Errorf("tcp probe spec is tcp::PORT, got %q", val)
		}
		port, err = strconv.Atoi(parts[2])
	default:
		return "", "", 0, fmt.Errorf("unknown probe mode %q", mode)
	}
	if err != nil || port < 1 || port > 65535 {
		return "", "", 0, fmt.Errorf("invalid probe port in %q", val)
	}
	return mode, path, port, nil
}

// SiteOf infers a site tag from an IP when the config did not provide one.
// 192.168.1.x -> A, 192.168.21.x -> B, otherwise empty.
func SiteOf(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) >= 3 && parts[0] == "192" && parts[1] == "168" {
		switch parts[2] {
		case "1":
			return "A"
		case "21":
			return "B"
		}
	}
	return ""
}
