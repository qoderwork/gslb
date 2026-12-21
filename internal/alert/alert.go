// Package alert implements a tiny outbound webhook for critical gslb events.
//
// It deliberately does not buffer or retry aggressively: the journal/file log
// stays the source of truth, and a webhook outage must never block the control
// loop. One POST per matching event, bounded by a short timeout.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// CriticalEvents is the built-in allow-list used when alert.events is empty.
var CriticalEvents = []string{
	"leader_lost",
	"all_down",
	"all_down_delete",
	"readback_mismatch",
	"cycle_failing",
	"cycle_recovered",
	"probe_blind",
	"link_failure",
	"health_read_error",
}

// Notifier posts matching events to a webhook URL. A nil Notifier is a no-op.
type Notifier struct {
	url     string
	events  map[string]bool
	client  *http.Client
	timeout time.Duration
	log     *slog.Logger
}

// New builds a Notifier. url=="" returns nil (disabled). events empty means
// CriticalEvents. timeout<=0 means 3s.
func New(url string, events []string, timeout time.Duration, log *slog.Logger) *Notifier {
	if url == "" {
		return nil
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	allow := make(map[string]bool, len(events))
	if len(events) == 0 {
		for _, e := range CriticalEvents {
			allow[e] = true
		}
	} else {
		for _, e := range events {
			if e = strings.TrimSpace(e); e != "" {
				allow[e] = true
			}
		}
	}
	return &Notifier{
		url:     url,
		events:  allow,
		client:  &http.Client{Timeout: timeout},
		timeout: timeout,
		log:     log,
	}
}

// Payload is the JSON body POSTed to the webhook.
type Payload struct {
	Event   string         `json:"event"`
	Node    string         `json:"node,omitempty"`
	Message string         `json:"message,omitempty"`
	Time    time.Time      `json:"time"`
	Attrs   map[string]any `json:"attrs,omitempty"`
}

// Notify sends payload if event is on the allow-list. Best-effort: errors are
// logged at Warn and never returned to callers.
func (n *Notifier) Notify(ctx context.Context, p Payload) {
	if n == nil || !n.events[p.Event] {
		return
	}
	if p.Time.IsZero() {
		p.Time = time.Now()
	}
	body, err := json.Marshal(p)
	if err != nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, n.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		n.logWarn("alert: build request failed", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		n.logWarn("alert: webhook post failed", err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		n.logWarn("alert: webhook returned non-2xx", errStatus(resp.Status))
	}
}

func errStatus(status string) error { return errors.New(status) }

func (n *Notifier) logWarn(msg string, err error) {
	if n.log != nil {
		n.log.Warn(msg, "err", err.Error(), "event", "alert_failed")
	}
}

// Enabled reports whether any event can ever be sent.
func (n *Notifier) Enabled() bool { return n != nil }
