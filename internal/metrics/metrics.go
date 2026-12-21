// Package metrics exposes a small, dependency-free Prometheus text-format
// endpoint (/metrics) for a single gslb agent. It is deliberately minimal:
// atomics only, no registry library, so the binary stays static-friendly.
//
// Gauges reflect the most recent decision cycle; counters accumulate since
// process start. Labels are limited to the fixed set of event names.
package metrics

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Collector is one agent's metrics state. All methods are safe for concurrent
// use (HTTP handler reads while the agent loop writes).
type Collector struct {
	// Gauges (latest cycle).
	isOwner        atomic.Int64
	leaseRemaining atomic.Int64
	healthyCount   atomic.Int64
	downCount      atomic.Int64
	linkFailSites  atomic.Int64
	backendsCount  atomic.Int64
	targetSize     atomic.Int64
	lastSuccess    atomic.Int64 // unix seconds of last successful cycle
	poolBoot       atomic.Int64 // unix seconds of process start

	// Counters.
	cyclesTotal   atomic.Int64
	cyclesFailed  atomic.Int64
	eventsTotalMu sync.Mutex
	eventsTotal   map[string]int64
}

// New builds a Collector stamped with the process start time.
func New() *Collector {
	c := &Collector{eventsTotal: make(map[string]int64)}
	c.poolBoot.Store(time.Now().Unix())
	return c
}

// CycleSample is the per-cycle data snapshot the agent pushes after each
// decision round. Event counters are intentionally separate (ObserveEvent):
// Run-level events such as cycle_failing happen outside a Cycle and share the
// single event dispatch path.
type CycleSample struct {
	Owner          bool
	LeaseRemaining time.Duration
	Healthy        int
	Down           int
	LinkFail       int
	Backends       int
	TargetSet      int
	Success        bool
}

// ObserveEvent increments the named gslb_events_total counter once. It is
// safe for concurrent use and is the single counting entry point for both
// per-Cycle and Run-level events.
func (c *Collector) ObserveEvent(name string) {
	if name == "" {
		return
	}
	c.eventsTotalMu.Lock()
	defer c.eventsTotalMu.Unlock()
	c.eventsTotal[name]++
}

// Observe records one finished cycle.
func (c *Collector) Observe(s CycleSample) {
	c.cyclesTotal.Add(1)
	if s.Owner {
		c.isOwner.Store(1)
	} else {
		c.isOwner.Store(0)
	}
	c.leaseRemaining.Store(int64(s.LeaseRemaining / time.Second))
	if s.Healthy < 0 {
		s.Healthy = 0
	}
	c.healthyCount.Store(int64(s.Healthy))
	c.downCount.Store(int64(s.Down))
	c.linkFailSites.Store(int64(s.LinkFail))
	c.backendsCount.Store(int64(s.Backends))
	c.targetSize.Store(int64(s.TargetSet))
	if s.Success {
		c.lastSuccess.Store(time.Now().Unix())
	} else {
		c.cyclesFailed.Add(1)
	}
}

// Text returns the Prometheus text exposition body (used by `gslb metrics`
// and by tests without an HTTP round-trip).
func (c *Collector) Text() string {
	rec := &textSink{}
	c.WriteProm(rec)
	return rec.b.String()
}

// WriteProm renders the Prometheus text exposition format.
func (c *Collector) WriteProm(w http.ResponseWriter) {
	var b strings.Builder
	b.WriteString("# HELP gslb_is_owner 1 if this node currently holds the lease.\n")
	b.WriteString("# TYPE gslb_is_owner gauge\n")
	fmt.Fprintf(&b, "gslb_is_owner %d\n", c.isOwner.Load())

	b.WriteString("# HELP gslb_lease_remaining_seconds Seconds until the held lease expires (0 if not owner).\n")
	b.WriteString("# TYPE gslb_lease_remaining_seconds gauge\n")
	fmt.Fprintf(&b, "gslb_lease_remaining_seconds %d\n", c.leaseRemaining.Load())

	b.WriteString("# HELP gslb_healthy_backends Healthy backends in the latest round.\n")
	b.WriteString("# TYPE gslb_healthy_backends gauge\n")
	fmt.Fprintf(&b, "gslb_healthy_backends %d\n", c.healthyCount.Load())

	b.WriteString("# HELP gslb_down_backends Down backends in the latest round.\n")
	b.WriteString("# TYPE gslb_down_backends gauge\n")
	fmt.Fprintf(&b, "gslb_down_backends %d\n", c.downCount.Load())

	b.WriteString("# HELP gslb_link_failure_sites Sites treated as link outage in the latest round.\n")
	b.WriteString("# TYPE gslb_link_failure_sites gauge\n")
	fmt.Fprintf(&b, "gslb_link_failure_sites %d\n", c.linkFailSites.Load())

	b.WriteString("# HELP gslb_backends_configured Configured candidate backends.\n")
	b.WriteString("# TYPE gslb_backends_configured gauge\n")
	fmt.Fprintf(&b, "gslb_backends_configured %d\n", c.backendsCount.Load())

	b.WriteString("# HELP gslb_target_a_size Size of the A set this node wants published.\n")
	b.WriteString("# TYPE gslb_target_a_size gauge\n")
	fmt.Fprintf(&b, "gslb_target_a_size %d\n", c.targetSize.Load())

	b.WriteString("# HELP gslb_last_success_cycle_timestamp_seconds Unix time of the last successful cycle.\n")
	b.WriteString("# TYPE gslb_last_success_cycle_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "gslb_last_success_cycle_timestamp_seconds %d\n", c.lastSuccess.Load())

	b.WriteString("# HELP gslb_process_start_timestamp_seconds Unix time of process start.\n")
	b.WriteString("# TYPE gslb_process_start_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "gslb_process_start_timestamp_seconds %d\n", c.poolBoot.Load())

	b.WriteString("# HELP gslb_cycles_total Decision cycles executed.\n")
	b.WriteString("# TYPE gslb_cycles_total counter\n")
	fmt.Fprintf(&b, "gslb_cycles_total %d\n", c.cyclesTotal.Load())

	b.WriteString("# HELP gslb_cycles_failed_total Decision cycles that returned an error.\n")
	b.WriteString("# TYPE gslb_cycles_failed_total counter\n")
	fmt.Fprintf(&b, "gslb_cycles_failed_total %d\n", c.cyclesFailed.Load())

	b.WriteString("# HELP gslb_events_total Structured events emitted, by event name.\n")
	b.WriteString("# TYPE gslb_events_total counter\n")
	c.eventsTotalMu.Lock()
	names := make([]string, 0, len(c.eventsTotal))
	for k := range c.eventsTotal {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "gslb_events_total{event=%q} %d\n", n, c.eventsTotal[n])
	}
	c.eventsTotalMu.Unlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

// Handler serves /metrics (and 404 elsewhere). A nil Collector is never
// created by New; callers pass a real one.
func (c *Collector) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		c.WriteProm(w)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		http.NotFound(w, nil)
	})
	return mux
}

type textSink struct {
	h http.Header
	b strings.Builder
}

func (s *textSink) Header() http.Header {
	if s.h == nil {
		s.h = make(http.Header)
	}
	return s.h
}
func (s *textSink) Write(p []byte) (int, error) { return s.b.Write(p) }
func (s *textSink) WriteHeader(int)             {}

// Serve starts an HTTP server on addr (e.g. "127.0.0.1:9298") and returns a
// shutdown func. The server never exposes anything but /metrics.
func (c *Collector) Serve(addr string) (func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	// Every timeout is bounded: /metrics writes a few KiB from memory, so a
	// slow or stalled scraper must never pin a goroutine/connection.
	srv := &http.Server{
		Addr:              addr,
		Handler:           c.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() { _ = srv.Serve(ln) }()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}, nil
}
