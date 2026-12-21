// Package probe checks all backends concurrently and applies hysteresis so a
// flapping endpoint does not churn the DNS record.
//
// Cross-site guard: when every candidate of a site fails while this node's
// own site is healthy, we treat it as a site-to-site link outage rather than
// a service outage, and keep those IPs published (plan §5.2).
package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"gslb/internal/updater"
)

// Endpoint is one backend to check.
type Endpoint struct {
	IP   string
	Site string
	Port int
	Mode string // http | tcp
	Path string // http only
}

// Result is the health decision for one round.
type Result struct {
	Healthy     []string // IPs to publish
	Down        []string
	LinkFailure []string // sites suspected of link outage (kept published)
	SiteSummary map[string]siteState
	// DownErrors maps a down IP to the failure reason seen in this round
	// (e.g. "connection refused", "context deadline exceeded", "HTTP 502").
	// Lets all_down logs show why each backend failed.
	DownErrors map[string]string
	// Untagged lists candidate IPs that arrived without a @SITE tag. They
	// work normally (probe, down/healthy split); only the cross-site
	// link-failure guard does not cover them (no site can be assumed), so the
	// caller can log a hint. Event: backends_untagged.
	Untagged []string
}

type siteState struct {
	Total   int
	Healthy int
}

// SiteDown marks a site whose candidates were all unhealthy before the
// link-failure guard, so callers can tell a real site outage from one that
// was masked by the guard (e.g. single-site deployments).
func (c *Checker) SiteDown(res Result, site string) bool {
	st, ok := res.SiteSummary[site]
	return ok && st.Total > 0 && st.Healthy == 0
}

// Checker holds per-endpoint consecutive-failure/success counters.
type Checker struct {
	mu        sync.Mutex
	streak    map[string]*streak
	client    *http.Client
	localSite string
	failN     int
	okN       int
	log       *slog.Logger

	method      string // HTTP method: GET or HEAD
	tlsInsecure bool   // skip TLS cert verification (like curl -k)
	acceptAny   bool   // any HTTP response means reachable (network_ok semantics)

	// checkFn is injectable for tests; default is checkOne (real HTTP/TCP).
	checkFn func(ctx context.Context, ip string, port int, mode, path string) (bool, error)
}

type streak struct {
	fails int
	oks   int
	up    bool // last decided state; starts true (optimistic: publish on first sight)
}

// New builds a Checker. localSite is this node's site tag; it makes the
// local site the authority for detecting cross-site link failures.
func New(localSite string, failN, okN int, timeout time.Duration, log *slog.Logger) *Checker {
	if failN < 1 {
		failN = 3
	}
	if okN < 1 {
		okN = 2
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	return &Checker{
		streak: make(map[string]*streak),
		// Dedicated transport (not http.DefaultTransport): bounds idle sockets
		// held per agent and lets tests close idle connections deterministically.
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     30 * time.Second,
			},
			// Do not follow redirects: the status itself is the probe basis
			// (e.g. HTTP 8080 on nms-web answers 301 on every path).
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		localSite: strings.ToUpper(localSite),
		failN:     failN,
		okN:       okN,
		log:       log,
	}
}

// Check runs one probe round over all endpoints concurrently.
func (c *Checker) Check(ctx context.Context, eps []updater.Candidate, port int, mode, path string) Result {
	type one struct {
		ep   updater.Candidate
		site string
		ok   bool
		err  error
	}
	results := make([]one, len(eps))
	var wg sync.WaitGroup
	for i, ep := range eps {
		wg.Add(1)
		go func(i int, ep updater.Candidate) {
			defer wg.Done()
			// Never guess the site from the IP: the same deployment runs on
			// 192.168.x and customer 172.x nets. An untagged candidate stays
			// site-less: it gets no cross-site link guard (see below) and
			// the caller logs a warning.
			site := strings.ToUpper(strings.TrimSpace(ep.Site))
			fn := c.checkFn
			if fn == nil {
				fn = c.checkOne
			}
			ok, err := fn(ctx, ep.IP, port, mode, path)
			results[i] = one{ep: ep, site: site, ok: ok, err: err}
		}(i, ep)
	}
	wg.Wait()

	c.mu.Lock()
	defer c.mu.Unlock()
	res := Result{SiteSummary: make(map[string]siteState)}

	// Track per-site totals first so the link-failure guard can be evaluated.
	// Untagged candidates are counted in SiteSummary[""] as before (the guard
	// skips ""), and reported separately so the caller can warn.
	for _, r := range results {
		if r.site == "" {
			res.Untagged = append(res.Untagged, r.ep.IP)
		}
		s := res.SiteSummary[r.site]
		s.Total++
		res.SiteSummary[r.site] = s
	}
	sort.Strings(res.Untagged)

	// Decide each endpoint with hysteresis, then apply the link guard.
	siteHealthy := make(map[string]bool)
	for _, r := range results {
		st := c.streak[r.ep.IP]
		if st == nil {
			st = &streak{up: true}
			c.streak[r.ep.IP] = st
		}
		if r.ok {
			st.fails = 0
			st.oks++
			if !st.up && st.oks >= c.okN {
				st.up = true
				c.log.Info("probe: endpoint recovered", "ip", r.ep.IP)
			}
		} else {
			st.oks = 0
			st.fails++
			if st.up && st.fails >= c.failN {
				st.up = false
				c.log.Warn("probe: endpoint down", "ip", r.ep.IP, "err", r.err)
			}
		}
		if st.up {
			s := res.SiteSummary[r.site]
			s.Healthy++
			res.SiteSummary[r.site] = s
		}
		siteHealthy[r.ep.IP] = st.up
	}

	// Link-failure guard: a non-local site whose candidates ALL appear down
	// while our own site has at least one healthy candidate is treated as a
	// link outage. Those IPs stay published and are reported for告警.
	localOK := false
	for _, r := range results {
		if r.site == c.localSite && siteHealthy[r.ep.IP] {
			localOK = true
		}
	}
	for site, st := range res.SiteSummary {
		if site == "" || site == c.localSite {
			continue
		}
		if st.Healthy == 0 && st.Total > 0 && localOK {
			res.LinkFailure = append(res.LinkFailure, site)
			c.log.Warn("probe: site looks down but local site is healthy; treating as link failure",
				"site", site)
		}
	}

	for _, r := range results {
		ip := r.ep.IP
		if siteHealthy[ip] {
			res.Healthy = append(res.Healthy, ip)
			continue
		}
		site := r.site
		linked := false
		for _, s := range res.LinkFailure {
			if s == site {
				linked = true
				break
			}
		}
		if linked {
			// Link outage, not a service failure: keep the IPs published so
			// updater does not drop remote backends on a transient line cut.
			res.Healthy = append(res.Healthy, ip)
			continue
		}
		res.Down = append(res.Down, ip)
		if errMsg := r.err; errMsg != nil {
			if res.DownErrors == nil {
				res.DownErrors = make(map[string]string)
			}
			res.DownErrors[ip] = errMsg.Error()
		}
	}
	return res
}

// SetFailThreshold hot-updates only the consecutive-failure threshold
// (shared TXT fail=). Values < 1 are ignored.
func (c *Checker) SetFailThreshold(n int) {
	if n < 1 {
		return
	}
	c.mu.Lock()
	c.failN = n
	c.mu.Unlock()
}

// SetOKThreshold hot-updates only the recovery threshold (shared TXT ok=).
// Values < 1 are ignored.
func (c *Checker) SetOKThreshold(n int) {
	if n < 1 {
		return
	}
	c.mu.Lock()
	c.okN = n
	c.mu.Unlock()
}

// Thresholds returns the current failure/recovery thresholds.
func (c *Checker) Thresholds() (failN, okN int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failN, c.okN
}

// ConfigureHTTP sets HTTP probe options: method ("GET"/"HEAD"), whether to
// skip TLS certificate verification (like curl -k) and whether any HTTP
// response counts as reachable (network_ok semantics). Call before Check.
func (c *Checker) ConfigureHTTP(method string, tlsInsecure, acceptAnyStatus bool) {
	c.method = strings.ToUpper(method)
	c.tlsInsecure = tlsInsecure
	c.acceptAny = acceptAnyStatus
	tr := &http.Transport{
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	if tlsInsecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // internal ALARM_URL uses a private/self-signed cert (curl -k)
	}
	c.client.Transport = tr
}

// CheckWithConfig is a convenience wrapper that derives endpoint parameters
// from the shared config. An explicit probe= triple in the TXT wins; when
// absent, the local YAML mode/path/port remain in effect (the parser's
// built-in defaults must not silently override them).
func (c *Checker) CheckWithConfig(ctx context.Context, cfg *updater.SharedConfig, mode, path string, port int) Result {
	if cfg.HasProbe {
		if cfg.ProbeMode != "" {
			mode = cfg.ProbeMode
		}
		if mode == "http" || mode == "https" {
			path = cfg.ProbePath
		}
		if cfg.Port > 0 {
			port = cfg.Port
		}
	}
	return c.Check(ctx, cfg.Backends, port, mode, path)
}

// checkOne performs one HTTP/TCP probe with its own bounded context.
func (c *Checker) checkOne(ctx context.Context, ip string, port int, mode, path string) (bool, error) {
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	switch mode {
	case "tcp":
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return false, err
		}
		_ = conn.Close()
		return true, nil
	case "http", "https", "":
		scheme := "http"
		if mode == "https" {
			scheme = "https"
		}
		url := fmt.Sprintf("%s://%s%s", scheme, addr, path)
		method := c.method
		if method == "" {
			method = http.MethodGet
		}
		req, err := http.NewRequestWithContext(ctx, method, url, nil)
		if err != nil {
			return false, err
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return false, err
		}
		defer func() { _ = resp.Body.Close() }()
		if c.acceptAny {
			// network_ok() semantics: any HTTP response (not a transport error)
			// proves the endpoint is reachable, regardless of status code.
			return true, nil
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return true, nil
		}
		return false, fmt.Errorf("HTTP %d", resp.StatusCode)
	default:
		return false, fmt.Errorf("unknown probe mode %q", mode)
	}
}

// SetCheckFn overrides the probe function (used by tests to inject outcomes).
func (c *Checker) SetCheckFn(fn func(ctx context.Context, ip string, port int, mode, path string) (bool, error)) {
	c.checkFn = fn
}

// Reset clears all hysteresis counters (used after config changes or tests).
func (c *Checker) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.streak = make(map[string]*streak)
}
