package probe

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"gslb/internal/updater"
)

func quietLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestHysteresisDownAndRecover(t *testing.T) {
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	c := New("A", 2, 2, 2*time.Second, quietLog())
	t.Cleanup(c.client.CloseIdleConnections)
	eps := []updater.Candidate{{IP: "127.0.0.1", Site: "A"}}
	run := func() Result { return c.Check(context.Background(), eps, port, "http", "/") }

	if r := run(); len(r.Healthy) != 1 {
		t.Fatalf("first round: healthy=%v down=%v", r.Healthy, r.Down)
	}
	status = 500
	if r := run(); len(r.Healthy) != 1 {
		t.Errorf("after 1 failure should still be healthy: %+v", r)
	}
	if r := run(); len(r.Down) != 1 {
		t.Errorf("after 2 failures should be down: %+v", r)
	}
	status = 200
	if r := run(); len(r.Down) != 1 {
		t.Errorf("after 1 success should still be down: %+v", r)
	}
	if r := run(); len(r.Healthy) != 1 {
		t.Errorf("after 2 successes should be healthy: %+v", r)
	}
}

func TestTCPProbe(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	c := New("B", 2, 2, 2*time.Second, quietLog())
	eps := []updater.Candidate{{IP: "127.0.0.1", Site: "B"}}
	r := c.Check(context.Background(), eps, port, "tcp", "")
	if len(r.Healthy) != 1 {
		t.Errorf("tcp probe healthy=%v down=%v", r.Healthy, r.Down)
	}
}

func TestLinkFailureGuard(t *testing.T) {
	// Inject probe: A-site healthy, B-site down (simulated cross-site link cut).
	c := New("A", 1, 1, 100*time.Millisecond, quietLog())
	c.checkFn = func(_ context.Context, ip string, _ int, _ string, _ string) (bool, error) {
		if ip == "192.168.1.88" {
			return true, nil
		}
		return false, io.EOF
	}
	eps := []updater.Candidate{
		{IP: "192.168.1.88", Site: "A"},
		{IP: "192.168.21.88", Site: "B"},
		{IP: "192.168.21.99", Site: "B"},
	}
	r := c.Check(context.Background(), eps, 8080, "tcp", "")
	if len(r.LinkFailure) != 1 || r.LinkFailure[0] != "B" {
		t.Errorf("B site should be flagged link failure: %+v", r)
	}
	if len(r.Down) != 0 {
		t.Errorf("B IPs must NOT be marked down during link failure: %+v", r)
	}
	if len(r.Healthy) != 3 {
		t.Errorf("all 3 IPs should stay published (A healthy + B kept): %+v", r)
	}
}

func TestAllDownNoGuard(t *testing.T) {
	c := New("A", 1, 1, 100*time.Millisecond, quietLog())
	c.checkFn = func(_ context.Context, _ string, _ int, _ string, _ string) (bool, error) {
		return false, io.EOF
	}
	eps := []updater.Candidate{
		{IP: "192.168.1.88", Site: "A"},
		{IP: "192.168.21.88", Site: "B"},
	}
	r := c.Check(context.Background(), eps, 8080, "tcp", "")
	if len(r.LinkFailure) != 0 {
		t.Errorf("no guard should fire when all sites down: %+v", r)
	}
	if len(r.Down) != 2 {
		t.Errorf("all should be down: %+v", r)
	}
}

// TestLinkFailureGuardDoesNotGuessSite: a candidate without @SITE must never
// be assigned a site from its IP network (lab 192.168.x vs customer 172.x),
// so the guard does not fire and the caller is told the IP is untagged.
func TestLinkFailureGuardDoesNotGuessSite(t *testing.T) {
	c := New("A", 1, 1, 100*time.Millisecond, quietLog())
	c.checkFn = func(_ context.Context, ip string, _ int, _ string, _ string) (bool, error) {
		return ip == "192.168.1.88", nil
	}
	eps := []updater.Candidate{
		{IP: "192.168.1.88", Site: "A"},
		{IP: "192.168.21.88"}, // no site tag
	}
	r := c.Check(context.Background(), eps, 8080, "tcp", "")
	if len(r.LinkFailure) != 0 {
		t.Errorf("guard must not fire for untagged candidates (no IP-based guessing): %+v", r)
	}
	if len(r.Down) != 1 || r.Down[0] != "192.168.21.88" {
		t.Errorf("untagged down candidate should be treated as down: %+v", r)
	}
	if len(r.Untagged) != 1 || r.Untagged[0] != "192.168.21.88" {
		t.Errorf("Untagged = %v, want [192.168.21.88]", r.Untagged)
	}
}

// TestLinkFailureGuardWithCustomerNet: tagged candidates on an arbitrary
// customer network (172.x) still get the guard; only the tag matters.
func TestLinkFailureGuardWithCustomerNet(t *testing.T) {
	c := New("SITE1", 1, 1, 100*time.Millisecond, quietLog())
	c.checkFn = func(_ context.Context, ip string, _ int, _ string, _ string) (bool, error) {
		return ip == "172.16.5.10", nil
	}
	eps := []updater.Candidate{
		{IP: "172.16.5.10", Site: "SITE1"},
		{IP: "172.16.9.20", Site: "SITE2"},
	}
	r := c.Check(context.Background(), eps, 8080, "tcp", "")
	if len(r.LinkFailure) != 1 || r.LinkFailure[0] != "SITE2" {
		t.Errorf("SITE2 should be flagged link failure on any subnet: %+v", r)
	}
	if len(r.Untagged) != 0 {
		t.Errorf("no untagged candidates expected: %v", r.Untagged)
	}
	if len(r.Healthy) != 2 {
		t.Errorf("both IPs stay published during link failure: %+v", r)
	}
}

func TestHTTPSProbeAcceptAnyStatus(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed) // e.g. HEAD on reportHAStatus
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(portStr)
	eps := []updater.Candidate{{IP: "127.0.0.1", Site: "A"}}

	// network_ok semantics: any HTTP response counts as reachable (HEAD -> 405).
	c := New("A", 1, 1, 2*time.Second, quietLog())
	c.ConfigureHTTP("HEAD", true, true)
	t.Cleanup(c.client.CloseIdleConnections)
	if r := c.Check(context.Background(), eps, port, "https", "/api/reportHAStatus"); len(r.Healthy) != 1 {
		t.Errorf("accept_any_status should treat 405 as reachable: %+v", r)
	}

	// Strict health mode: 405 is not healthy.
	c2 := New("A", 1, 1, 2*time.Second, quietLog())
	c2.ConfigureHTTP("HEAD", true, false)
	t.Cleanup(c2.client.CloseIdleConnections)
	if r := c2.Check(context.Background(), eps, port, "https", "/api/reportHAStatus"); len(r.Down) != 1 {
		t.Errorf("strict mode should treat 405 as down: %+v", r)
	}
}

func TestSetThresholdsChangeDecision(t *testing.T) {
	ok := true
	c := New("A", 3, 1, 100*time.Millisecond, quietLog())
	c.checkFn = func(context.Context, string, int, string, string) (bool, error) {
		return ok, nil
	}
	eps := []updater.Candidate{{IP: "192.168.1.88", Site: "A"}}
	ok = false
	if r := c.Check(context.Background(), eps, 8080, "tcp", ""); len(r.Down) != 0 {
		t.Fatalf("failN=3 should tolerate one failure: %+v", r)
	}
	c.SetFailThreshold(1)
	c.SetOKThreshold(1)
	if r := c.Check(context.Background(), eps, 8080, "tcp", ""); len(r.Down) != 1 {
		t.Errorf("failN=1 should mark IP down: %+v", r)
	}
	if failN, okN := c.Thresholds(); failN != 1 || okN != 1 {
		t.Errorf("Thresholds = %d/%d, want 1/1", failN, okN)
	}
}

func TestCheckWithConfigUsesSharedPathForHTTPS(t *testing.T) {
	gotPath := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(portStr)
	c := New("A", 1, 1, 2*time.Second, quietLog())
	c.ConfigureHTTP("GET", true, false)
	t.Cleanup(c.client.CloseIdleConnections)
	shared := &updater.SharedConfig{
		Backends:  []updater.Candidate{{IP: "127.0.0.1", Site: "A"}},
		Port:      port,
		ProbeMode: "https",
		ProbePath: "/shared-health",
		HasProbe:  true,
	}
	r := c.CheckWithConfig(context.Background(), shared, "https", "/local-health", 1)
	if len(r.Healthy) != 1 {
		t.Fatalf("expected healthy, got %+v", r)
	}
	if gotPath != "/shared-health" {
		t.Errorf("path = %q, want shared /shared-health", gotPath)
	}
}

func TestCheckWithConfigProbeFallbackWhenAbsent(t *testing.T) {
	var gotMode, gotPath string
	var gotPort int
	c := New("A", 1, 1, time.Second, quietLog())
	c.checkFn = func(_ context.Context, _ string, port int, mode, path string) (bool, error) {
		gotMode, gotPath, gotPort = mode, path, port
		return true, nil
	}
	shared := &updater.SharedConfig{
		Backends:  []updater.Candidate{{IP: "192.168.1.88", Site: "A"}},
		Port:      1443,
		ProbeMode: "https",
		ProbePath: "/nginxHealth",
		// HasProbe false: parser defaults must not override local settings.
	}
	c.CheckWithConfig(context.Background(), shared, "tcp", "", 5300)
	if gotMode != "tcp" || gotPort != 5300 || gotPath != "" {
		t.Errorf("fallback = %s/%d/%q, want tcp/5300/empty", gotMode, gotPort, gotPath)
	}
	shared.HasProbe = true
	shared.ProbeMode = "https"
	shared.ProbePath = "/shared"
	shared.Port = 9443
	c.CheckWithConfig(context.Background(), shared, "tcp", "", 5300)
	if gotMode != "https" || gotPort != 9443 || gotPath != "/shared" {
		t.Errorf("shared = %s/%d/%q, want https/9443//shared", gotMode, gotPort, gotPath)
	}
}
