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
