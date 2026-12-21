package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWritePromExposesGaugesAndCounters(t *testing.T) {
	c := New()
	c.Observe(CycleSample{
		Owner:          true,
		LeaseRemaining: 25 * time.Second,
		Healthy:        2,
		Down:           1,
		LinkFail:       0,
		Backends:       3,
		TargetSet:      2,
		Success:        true,
	})
	c.Observe(CycleSample{Owner: false, Success: false})
	c.ObserveEvent("leader_acquired")
	c.ObserveEvent("a_set_changed")
	c.ObserveEvent("") // must be ignored rather than emitted

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	c.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{
		"gslb_is_owner 0",
		"gslb_cycles_total 2",
		"gslb_cycles_failed_total 1",
		`gslb_events_total{event="leader_acquired"} 1`,
		`gslb_events_total{event="a_set_changed"} 1`,
		"gslb_healthy_backends 0",
		"gslb_process_start_timestamp_seconds ",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q:/n%s", want, body)
		}
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("content type = %q", ct)
	}
}

func TestServeAndShutdown(t *testing.T) {
	c := New()
	c.Observe(CycleSample{Owner: true, LeaseRemaining: 10 * time.Second, Healthy: 1, TargetSet: 1, Success: true})
	stop, err := c.Serve("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	// We cannot know the port from Serve (uses :0); just exercise shutdown.
}
