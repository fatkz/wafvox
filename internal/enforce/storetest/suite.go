package storetest

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/enforce"
)

type Harness struct {
	Store  enforce.Store
	Unique func(prefix string) string
	Reopen func() enforce.Store
}

const (
	address = "192.0.2.25"
	host    = "shop.example.com"
	method  = "GET"
	route   = "/search"
	signal  = 5 * time.Second
)

var epoch = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Set(now time.Time) {
	c.mu.Lock()
	c.now = now
	c.mu.Unlock()
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func Run(t *testing.T, h Harness) {
	sp := loadSpec(t)
	for _, sc := range sp.Scenarios {
		t.Run(sc.ID, func(t *testing.T) { runScenario(t, h, sp, sc, false, false) })
	}
	t.Run("parallel", func(t *testing.T) {
		for _, sc := range sp.Scenarios {
			t.Run(sc.ID, func(t *testing.T) { runScenario(t, h, sp, sc, true, false) })
		}
	})
	t.Run("with a manual restriction", func(t *testing.T) {
		for _, sc := range sp.Scenarios {
			t.Run(sc.ID, func(t *testing.T) { runScenario(t, h, sp, sc, false, true) })
		}
	})
	t.Run("manual restriction", func(t *testing.T) { imposeCase(t, h) })
	t.Run("two engine race", func(t *testing.T) { raceCase(t, h) })
	t.Run("single restriction and immutable expiry", func(t *testing.T) { immutableCase(t, h) })
	t.Run("boundary instants", func(t *testing.T) { boundaryCase(t, h) })
	t.Run("multiple signals", func(t *testing.T) { multiSignalCase(t, h) })
	t.Run("eligibility table", func(t *testing.T) { eligibilityCase(t, h) })
	t.Run("restart", func(t *testing.T) { restartCase(t, h) })
	t.Run("revoke", func(t *testing.T) { revokeCase(t, h) })
	t.Run("scope isolation", func(t *testing.T) { isolationCase(t, h) })
	t.Run("safeguard matrix", func(t *testing.T) { guardsCase(t, h) })
	t.Run("input validation", func(t *testing.T) { validationCase(t, h) })
}

type kit struct {
	t           *testing.T
	h           Harness
	clock       *clock
	engines     [2]*enforce.Engine
	tenant      string
	environment string
	serial      atomic.Int64
}

func newKit(t *testing.T, h Harness, rules map[string]enforce.Limits) *kit {
	t.Helper()
	c := &clock{now: epoch}
	cfg := enforce.Config{Rules: rules, Now: c.Now}
	k := &kit{t: t, h: h, clock: c, tenant: h.Unique("tenant"), environment: h.Unique("env")}
	k.engines = [2]*enforce.Engine{enforce.New(h.Store, cfg), enforce.New(h.Store, cfg)}
	return k
}

func (k *kit) scope() enforce.Scope {
	return enforce.Scope{Tenant: k.tenant, Environment: k.environment, Host: host, Method: method, Route: route, Family: "xss", Severity: "HIGH"}
}

func (k *kit) event(session, ip string) enforce.Event {
	return k.eventIn(k.scope(), session, ip)
}

func (k *kit) eventIn(scope enforce.Scope, session, ip string) enforce.Event {
	n := k.serial.Add(1)
	return enforce.Event{
		Scope: scope, EventID: fmt.Sprintf("evt_%06d", n), RequestID: fmt.Sprintf("req_%06d", n), At: k.clock.Now(),
		Session: session, IP: ip, IPVerified: ip != "", Mode: "enforce", Origin: "security", Action: "block", Applied: "block", ApprovedRule: true,
	}
}

func (k *kit) observe(event enforce.Event, guards enforce.Guards) enforce.Verdict {
	k.t.Helper()
	verdict, err := k.engines[0].Observe(context.Background(), event, guards)
	if err != nil {
		k.t.Fatalf("observe error: %v", err)
	}
	return verdict
}

func (k *kit) counted(event enforce.Event, guards enforce.Guards) enforce.Verdict {
	k.t.Helper()
	verdict := k.observe(event, guards)
	if !verdict.Counted || verdict.Excluded != "" {
		k.t.Fatalf("event was not counted: %+v", verdict)
	}
	return verdict
}

func (k *kit) burst(n int, session, ip string, guards enforce.Guards) []enforce.Verdict {
	k.t.Helper()
	out := make([]enforce.Verdict, n)
	for i := range n {
		out[i] = k.counted(k.event(session, ip), guards)
	}
	return out
}

func (k *kit) active() []enforce.Restriction {
	k.t.Helper()
	return k.activeIn(k.tenant, k.environment)
}

func (k *kit) activeIn(tenant, environment string) []enforce.Restriction {
	k.t.Helper()
	items, err := k.engines[1].Active(context.Background(), tenant, environment)
	if err != nil {
		k.t.Fatalf("active restrictions could not be read: %v", err)
	}
	return items
}

func (k *kit) restrictions() []enforce.Restriction {
	k.t.Helper()
	items, err := k.engines[1].Restrictions(context.Background(), k.tenant, k.environment, 1000)
	if err != nil {
		k.t.Fatalf("restriction list could not be read: %v", err)
	}
	return items
}

func (k *kit) jobs() []enforce.Job {
	k.t.Helper()
	items, err := k.engines[1].Jobs(context.Background(), k.tenant, k.environment, 1000)
	if err != nil {
		k.t.Fatalf("job list could not be read: %v", err)
	}
	return items
}

func (k *kit) counts(scope enforce.Scope, session, ip string) (int, int) {
	k.t.Helper()
	ipCount, sessionCount, err := k.engines[1].Counts(context.Background(), scope, session, ip)
	if err != nil {
		k.t.Fatalf("counter could not be read: %v", err)
	}
	return ipCount, sessionCount
}

func (k *kit) wantCounts(scope enforce.Scope, session, ip string, wantIP, wantSession int) {
	k.t.Helper()
	ipCount, sessionCount := k.counts(scope, session, ip)
	if ipCount != wantIP || sessionCount != wantSession {
		k.t.Fatalf("counter ip=%d session=%d, want ip=%d session=%d", ipCount, sessionCount, wantIP, wantSession)
	}
}

func open(targets ...string) enforce.Guards {
	return enforce.Guards{DedicatedIP: true, IndependentEvidence: true, ScopeSupported: true, AutomationEnabled: true, Targets: targets}
}

func pick(items []enforce.Restriction, kind, subject string) []enforce.Restriction {
	var out []enforce.Restriction
	for _, item := range items {
		if item.Kind == kind && item.Subject == subject {
			out = append(out, item)
		}
	}
	return out
}

func one(t *testing.T, items []enforce.Restriction, kind, subject string) enforce.Restriction {
	t.Helper()
	found := pick(items, kind, subject)
	if len(found) != 1 {
		t.Fatalf("%s/%s has %d restrictions, want 1: %+v", kind, subject, len(found), items)
	}
	return found[0]
}

func same(t *testing.T, got, want enforce.Restriction) {
	t.Helper()
	if got.ID != want.ID || !got.ExpiresAt.Equal(want.ExpiresAt) || !got.StartsAt.Equal(want.StartsAt) || got.Kind != want.Kind || got.Subject != want.Subject {
		t.Fatalf("restriction changed: %+v, want %+v", got, want)
	}
}

func await(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case _, ok := <-ch:
		if !ok {
			t.Fatalf("change channel was closed: %s", what)
		}
	case <-time.After(signal):
		t.Fatalf("change signal did not arrive: %s", what)
	}
}
