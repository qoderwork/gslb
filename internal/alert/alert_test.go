package alert

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestNotifyPostsAllowedEventsOnly(t *testing.T) {
	var got atomic.Int32
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Add(1)
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := New(srv.URL, nil, time.Second, quietLog())
	n.Notify(context.Background(), Payload{Event: "leader_acquired", Node: "192.168.1.88"})
	n.Notify(context.Background(), Payload{Event: "all_down", Node: "192.168.1.88", Message: "boom"})
	if got.Load() != 1 {
		t.Fatalf("webhook called %d times, want 1 (only critical allowed)", got.Load())
	}
	var p Payload
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("body: %v (%s)", err, body)
	}
	if p.Event != "all_down" || p.Node != "192.168.1.88" {
		t.Errorf("payload = %+v", p)
	}
}

func TestNotifyCustomAllowListAndDisabled(t *testing.T) {
	var got atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := New(srv.URL, []string{"a_set_changed"}, time.Second, quietLog())
	n.Notify(context.Background(), Payload{Event: "all_down"})
	n.Notify(context.Background(), Payload{Event: "a_set_changed"})
	if got.Load() != 1 {
		t.Fatalf("webhook called %d times, want 1", got.Load())
	}
	// Disabled notifier is a no-op and never panics.
	if New("", nil, 0, nil).Enabled() {
		t.Error("empty url must disable notifier")
	}
	var nilN *Notifier
	nilN.Notify(context.Background(), Payload{Event: "all_down"})
}

func TestNotifySwallowsErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	n := New(srv.URL, nil, time.Second, quietLog())
	n.Notify(context.Background(), Payload{Event: "all_down"}) // must not panic/return
}
