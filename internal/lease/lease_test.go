package lease

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"gslb/internal/dnscli"
	"gslb/internal/dnscli/dnsctest"
)

func TestParseAndFormat(t *testing.T) {
	raw := format("192.168.21.88", 1765700000, 42)
	l, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if l.OwnerIP != "192.168.21.88" || l.Expiry != 1765700000 || l.Generation != 42 {
		t.Errorf("parsed=%+v", l)
	}
	if l.Raw != raw {
		t.Errorf("raw=%q want %q", l.Raw, raw)
	}
}

func TestParseMalformed(t *testing.T) {
	for _, raw := range []string{"", "onlyip", "ip abc 1", "ip 123 xyz"} {
		if _, err := parse(raw); err == nil {
			t.Errorf("parse(%q) should fail", raw)
		}
	}
}

func TestExpired(t *testing.T) {
	past := &Lease{Expiry: time.Now().Add(-time.Minute).Unix()}
	future := &Lease{Expiry: time.Now().Add(time.Minute).Unix()}
	if !expired(past) {
		t.Error("past lease should be expired")
	}
	if expired(future) {
		t.Error("future lease should be live")
	}
}

func TestPrereqNotExist(t *testing.T) {
	s := dnscli.PrereqNotExist("_owner.nms.ha.com")
	if s != "!nonexist:_owner.nms.ha.com." {
		t.Errorf("token=%q", s)
	}
}

func TestManagerHeldEmptyInitially(t *testing.T) {
	m := New(nil, "nms.ha.com.", "_owner.nms.ha.com.", "192.168.1.88",
		30*time.Second, 10*time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if m.Held() != "" {
		t.Errorf("Held should be empty, got %q", m.Held())
	}
	if m.RenewInterval() != 10*time.Second {
		t.Errorf("RenewInterval=%s", m.RenewInterval())
	}
	if !strings.HasSuffix(m.ownerTxt, ".") {
		t.Errorf("ownerTxt=%q", m.ownerTxt)
	}
}

func TestRenewIsThrottledByRenewInterval(t *testing.T) {
	srv := dnsctest.StartTestServer(t, "ha-dns-key.", "dGVzdC1zZWNyZXQ=")
	cli, err := dnscli.NewWithSecret(srv.Addr, "ha-dns-key.", "dGVzdC1zZWNyZXQ=", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := New(cli, "nms.ha.com.", "_owner.nms.ha.com.", "192.168.1.88",
		30*time.Second, 10*time.Second, log)
	st, err := m.Acquire(context.Background())
	if err != nil || !st.Owner {
		t.Fatalf("claim: st=%+v err=%v", st, err)
	}
	before := srv.UpdateCount()
	st, err = m.Acquire(context.Background())
	if err != nil || !st.Owner {
		t.Fatalf("second acquire: st=%+v err=%v", st, err)
	}
	if got := srv.UpdateCount() - before; got != 0 {
		t.Errorf("renew_before_due applied %d updates, want 0", got)
	}
	if st.Reason != "renew not due" {
		t.Errorf("reason = %q, want renew not due", st.Reason)
	}
}
