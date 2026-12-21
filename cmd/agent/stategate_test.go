package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/enforce"
	"wafcore/internal/guard"
	"wafcore/internal/offence"
)

type fakeState struct {
	mu    sync.Mutex
	down  bool
	loads int
}

func (f *fakeState) load(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loads++
	if f.down {
		return errors.New("state store is unreachable")
	}
	return nil
}

func (f *fakeState) set(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

type gateWorld struct {
	gate  *stateGate
	store *fakeState
	log   *bytes.Buffer
	at    time.Time
}

func gateSetup(configured bool, wait time.Duration, down bool) *gateWorld {
	w := &gateWorld{store: &fakeState{down: down}, log: &bytes.Buffer{}, at: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)}
	w.gate = newStateGate(configured, wait, func() time.Time { return w.at }, w.log)
	w.gate.load = w.store.load
	return w
}

func (w *gateWorld) advance(d time.Duration) {
	w.at = w.at.Add(d)
	w.gate.step(context.Background())
}

func (w *gateWorld) open() bool {
	select {
	case <-w.gate.Opened():
		return true
	default:
		return false
	}
}

func (w *gateWorld) metrics() string {
	var out bytes.Buffer
	w.gate.WriteMetrics(&out)
	return out.String()
}

func TestStartingAgentIsNeverReadyBeforeTheFirstLoad(t *testing.T) {
	w := gateSetup(true, 0, true)
	if w.gate.Ready() == nil || w.open() {
		t.Fatal("ready before any load was attempted")
	}
	for range 40 {
		w.advance(6 * time.Hour)
		if w.gate.Ready() == nil || w.open() {
			t.Fatalf("ready without a successful load after %s", w.at)
		}
	}
	if w.store.loads != 40 {
		t.Fatalf("load attempts: %d", w.store.loads)
	}
	if got := strings.Count(w.log.String(), "stays not ready"); got != 1 {
		t.Fatalf("the wait must be logged once, got %d lines: %s", got, w.log.String())
	}
	if !strings.Contains(w.log.String(), "without limit") || strings.Contains(w.log.String(), "degraded mode") {
		t.Fatalf("unexpected log: %s", w.log.String())
	}
	text := w.metrics()
	for _, line := range []string{"waf_state_store_loaded 0\n", "waf_state_store_up 0\n", "waf_state_store_degraded 0\n", "waf_state_store_wait_seconds 864000\n", "waf_state_store_load_failures_total 40\n"} {
		if !strings.Contains(text, line) {
			t.Fatalf("metric %q missing in: %s", line, text)
		}
	}
	if w.gate.Health() != "degraded" {
		t.Fatalf("health while waiting: %s", w.gate.Health())
	}
}

func TestAgentBecomesReadyAfterTheFirstLoad(t *testing.T) {
	w := gateSetup(true, 0, true)
	w.advance(time.Second)
	w.advance(time.Second)
	w.store.set(false)
	if w.gate.Ready() == nil {
		t.Fatal("ready before the load ran")
	}
	w.advance(time.Second)
	if err := w.gate.Ready(); err != nil || !w.open() {
		t.Fatalf("not ready after a successful load: %v", err)
	}
	if !w.gate.Counting() || w.gate.Health() != "ok" {
		t.Fatalf("counting %v, health %s", w.gate.Counting(), w.gate.Health())
	}
	if !strings.Contains(w.log.String(), "state store read after 3s") {
		t.Fatalf("the end of the wait is not logged: %s", w.log.String())
	}
	text := w.metrics()
	for _, line := range []string{"waf_state_store_loaded 1\n", "waf_state_store_up 1\n", "waf_state_store_degraded 0\n", "waf_state_store_wait_seconds 3\n", "waf_state_store_load_failures_total 2\n"} {
		if !strings.Contains(text, line) {
			t.Fatalf("metric %q missing in: %s", line, text)
		}
	}
	healthy := gateSetup(true, 0, false)
	healthy.gate.step(context.Background())
	if healthy.gate.Ready() != nil || healthy.log.Len() != 0 {
		t.Fatalf("a reachable store must open the gate silently: %v %q", healthy.gate.Ready(), healthy.log.String())
	}
}

func TestServingContinuesWhenTheStoreFailsLater(t *testing.T) {
	w := gateSetup(true, 0, false)
	w.advance(time.Second)
	if w.gate.Ready() != nil {
		t.Fatal("not ready after the first load")
	}
	w.store.set(true)
	for range 10 {
		w.advance(5 * time.Second)
		if err := w.gate.Ready(); err != nil || !w.open() {
			t.Fatalf("an agent that was serving became not ready: %v", err)
		}
	}
	if !w.gate.Counting() {
		t.Fatal("counting must stay with the store itself after the first load")
	}
	if w.gate.Health() != "degraded" || !strings.Contains(w.metrics(), "waf_state_store_up 0\n") || !strings.Contains(w.metrics(), "waf_state_store_loaded 1\n") {
		t.Fatalf("outage is not visible: health %s, metrics %s", w.gate.Health(), w.metrics())
	}
	if got := strings.Count(w.log.String(), "serving continues"); got != 1 {
		t.Fatalf("the outage must be logged once, got %d: %s", got, w.log.String())
	}
	w.store.set(false)
	w.advance(5 * time.Second)
	if w.gate.Health() != "ok" || !strings.Contains(w.metrics(), "waf_state_store_up 1\n") || strings.Count(w.log.String(), "reachable again") != 1 {
		t.Fatalf("recovery is not visible: health %s, log %s", w.gate.Health(), w.log.String())
	}
	if strings.Contains(w.log.String(), "stays not ready") || strings.Contains(w.log.String(), "degraded mode") {
		t.Fatalf("a later outage was reported as a start-up wait: %s", w.log.String())
	}
}

type countingStore struct {
	enforce.Store
	observed int
}

func (c *countingStore) Observe(ctx context.Context, in enforce.Observation) (enforce.Outcome, error) {
	c.observed++
	return c.Store.Observe(ctx, in)
}

func TestDegradedModeAfterTheConfiguredWaitCreatesNoRestriction(t *testing.T) {
	w := gateSetup(true, 30*time.Second, true)
	w.advance(10 * time.Second)
	w.advance(19 * time.Second)
	if w.gate.Ready() == nil || w.open() || strings.Contains(w.log.String(), "degraded mode") {
		t.Fatalf("ready before the configured wait elapsed: %s", w.log.String())
	}
	if !strings.Contains(w.log.String(), "AGENT_STATE_WAIT") || !strings.Contains(w.log.String(), "30s") {
		t.Fatalf("the configured wait is not named in the log: %s", w.log.String())
	}
	w.advance(time.Second)
	if err := w.gate.Ready(); err != nil || !w.open() {
		t.Fatalf("not ready after the configured wait: %v", err)
	}
	if w.gate.Counting() || w.gate.Health() != "degraded" || !strings.Contains(w.metrics(), "waf_state_store_degraded 1\n") || !strings.Contains(w.metrics(), "waf_state_store_loaded 0\n") {
		t.Fatalf("degraded mode is not visible: counting %v, health %s, metrics %s", w.gate.Counting(), w.gate.Health(), w.metrics())
	}
	w.advance(time.Minute)
	if got := strings.Count(w.log.String(), "degraded mode"); got != 1 {
		t.Fatalf("degraded mode must be logged once, got %d: %s", got, w.log.String())
	}
	inner := &countingStore{Store: enforce.NewMemoryStore()}
	clock := func() time.Time { return w.at }
	engine := enforce.New(gatedCounters{Store: inner, gate: w.gate}, enforce.Config{Now: clock})
	cache := enforce.NewCache()
	watcher, err := guard.New(guard.Config{Tenant: "demo", Environment: "test", Engine: engine, Cache: cache, Evidence: guard.NewMemoryEvidence(), Automation: true, Targets: []string{"edge"}, Protected: nil, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	session := strings.Repeat("a1", 32)
	serial := 0
	block := func() string {
		serial++
		w.at = w.at.Add(time.Second)
		label := fmt.Sprintf("%04d", serial)
		return watcher.Report(context.Background(), offence.Event{EventID: "evt_" + label, RequestID: "req_" + label, DecisionID: "dec_" + label, At: w.at,
			Host: "shop.example.com", Method: "GET", Route: "/search", Family: "xss", Severity: "HIGH", Session: session, IP: "203.0.113.7", IPVerified: true,
			Mode: "enforce", Origin: "security", Action: "block", Applied: "block"})
	}
	for range 12 {
		if got := block(); got != offence.StoreUnavailable {
			t.Fatalf("a rejection was counted in degraded mode: %s", got)
		}
	}
	if inner.observed != 0 {
		t.Fatalf("the store was asked to count %d rejections in degraded mode", inner.observed)
	}
	active, err := engine.Active(context.Background(), "demo", "test")
	if err != nil || len(active) != 0 {
		t.Fatalf("restrictions in degraded mode: %v %v", active, err)
	}
	if _, _, hit := watcher.Restricted("shop.example.com", "GET", "/search", session, "203.0.113.7", w.at); hit {
		t.Fatal("a restriction is enforced that was created in degraded mode")
	}
	w.store.set(false)
	w.advance(time.Second)
	if !w.gate.Counting() || w.gate.Health() != "ok" || !strings.Contains(w.metrics(), "waf_state_store_degraded 0\n") || !strings.Contains(w.log.String(), "leaving degraded mode") {
		t.Fatalf("degraded mode did not end with the first load: counting %v, log %s", w.gate.Counting(), w.log.String())
	}
	for range 5 {
		if got := block(); got != offence.Counted {
			t.Fatalf("a rejection was not counted after the first load: %s", got)
		}
	}
	if inner.observed != 5 {
		t.Fatalf("rejections counted after the first load: %d", inner.observed)
	}
	if _, kind, hit := watcher.Restricted("shop.example.com", "GET", "/search", session, "", w.at); !hit || kind != "session" {
		t.Fatalf("normal counting did not resume: %q %v", kind, hit)
	}
}

func TestAgentWithoutAStateStoreDoesNotWait(t *testing.T) {
	w := gateSetup(false, 0, true)
	if w.gate.Ready() != nil || !w.open() || !w.gate.Counting() || w.gate.Health() != "ok" {
		t.Fatalf("an agent without a state store waits: %v", w.gate.Ready())
	}
	w.advance(time.Hour)
	if w.store.loads != 0 || w.log.Len() != 0 {
		t.Fatalf("loads %d, log %q", w.store.loads, w.log.String())
	}
	if !strings.Contains(w.metrics(), "waf_state_store_configured 0\n") {
		t.Fatalf("metrics: %s", w.metrics())
	}
}

func TestStateWaitSetting(t *testing.T) {
	for text, want := range map[string]time.Duration{"": 0, "0": 0, "0s": 0, "45s": 45 * time.Second, "10m": 10 * time.Minute, "24h": 24 * time.Hour, " 5s ": 5 * time.Second} {
		if got, err := parseStateWait(text); err != nil || got != want {
			t.Errorf("%q: %v %v", text, got, err)
		}
	}
	for _, text := range []string{"-1s", "soon", "30", "25h", "999ms", "1e3s"} {
		if _, err := parseStateWait(text); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestStateGateLoopOpensOnceTheStoreAnswers(t *testing.T) {
	store := &fakeState{down: true}
	var log bytes.Buffer
	var mu sync.Mutex
	gate := newStateGate(true, 0, time.Now, writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return log.Write(p)
	}))
	gate.load = store.load
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		gate.Run(ctx, 5*time.Millisecond, 5*time.Millisecond)
	}()
	select {
	case <-gate.Opened():
		t.Fatal("the gate opened while the store was unreachable")
	case <-time.After(60 * time.Millisecond):
	}
	store.set(false)
	select {
	case <-gate.Opened():
	case <-time.After(5 * time.Second):
		t.Fatal("the gate did not open after the store answered")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop with its context")
	}
	if gate.Ready() != nil {
		t.Fatal("not ready after the loop loaded the state")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
