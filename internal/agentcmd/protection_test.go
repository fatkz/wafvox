package agentcmd

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/agentlink"
)

type fakeRunner struct {
	mu         sync.Mutex
	state      ProtectionState
	ready      bool
	items      []ProtectionItem
	forwarding []bool
	deadlines  []time.Duration
	gaps       []time.Duration
	last       time.Time
	running    int
	most       int
	hold       chan struct{}
	entered    chan struct{}
	slow       time.Duration
}

func (f *fakeRunner) Begin() (ProtectionState, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, f.ready
}

func (f *fakeRunner) Item(ctx context.Context, item ProtectionItem, forwarding bool) ProtectionOutcome {
	f.mu.Lock()
	f.items, f.forwarding = append(f.items, item), append(f.forwarding, forwarding)
	if deadline, ok := ctx.Deadline(); ok {
		f.deadlines = append(f.deadlines, time.Until(deadline))
	} else {
		f.deadlines = append(f.deadlines, -1)
	}
	if !f.last.IsZero() {
		f.gaps = append(f.gaps, time.Since(f.last))
	}
	f.running++
	f.most = max(f.most, f.running)
	hold, entered, slow := f.hold, f.entered, f.slow
	f.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
		}
	}
	if slow > 0 {
		select {
		case <-time.After(slow):
		case <-ctx.Done():
		}
	}
	f.mu.Lock()
	f.running--
	f.last = time.Now()
	f.mu.Unlock()
	out := ProtectionOutcome{N: item.N, Status: 200, Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "POLICY_OK", Route: "search-v1", Mode: "enforce", MS: 0.25}
	if item.Forward && forwarding {
		out.Forwarded, out.OriginStatus = true, 200
	}
	if item.Method == "POST" {
		out = ProtectionOutcome{N: item.N, Status: 403, Action: "block", WouldAction: "block", Origin: "security", Reason: "SECURITY_XSS", Route: "orders-create-v1", Mode: "enforce", MS: 1.5}
	}
	return out
}

func (f *fakeRunner) seen() ([]ProtectionItem, []bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ProtectionItem(nil), f.items...), append([]bool(nil), f.forwarding...)
}

func protecting(t *testing.T, limits ProtectionLimits) (*bench, *fakeRunner) {
	t.Helper()
	b := newBench(t, false)
	runner := &fakeRunner{ready: true, state: ProtectionState{PolicyVersion: "rev-9", Forwarding: true}}
	b.exec.Protect(runner, limits)
	return b, runner
}

func order(items ...ProtectionItem) ProtectionOrder {
	return ProtectionOrder{Run: "5d0c3c0e-6a53-4c0e-9d5e-2f1f6a7b8c9d", Items: items}
}

func get(n int, forward bool) ProtectionItem {
	return ProtectionItem{N: n, Method: "GET", Path: "/search", Query: "q=kettle&page=2", Forward: forward}
}

func TestProtectionProbeRunsEveryItemInOrderAndReportsTheContract(t *testing.T) {
	b, runner := protecting(t, ProtectionLimits{Pause: 20 * time.Millisecond})
	body := `{"sku":"ABC-1234","quantity":2}`
	sent := order(get(0, true), ProtectionItem{N: 7, Method: "POST", Path: "/orders", ContentType: "application/json", Body: body}, get(3, false), ProtectionItem{N: 1, Method: "HEAD", Path: "/search", Query: "q=pen", Forward: true})
	out, code := b.run(KindProtection, sent)
	if code != "" {
		t.Fatalf("a valid order was refused: %s", code)
	}
	items, forwarding := runner.seen()
	if !reflect.DeepEqual(items, sent.Items) || !reflect.DeepEqual(forwarding, []bool{true, true, true, true}) {
		t.Fatalf("the runner saw %+v with forwarding %v", items, forwarding)
	}
	if out["run"] != sent.Run || out["policy_version"] != "rev-9" || out["forwarding"] != true {
		t.Fatalf("report head: %v", out)
	}
	if _, present := out["model_decision"]; present {
		t.Fatalf("a field that does not apply must be absent: %v", out)
	}
	listed, _ := out["items"].([]any)
	if len(listed) != 4 {
		t.Fatalf("want four outcomes, got %v", out["items"])
	}
	first, _ := listed[0].(map[string]any)
	want := map[string]any{"n": 0.0, "status": 200.0, "action": "allow", "origin": "policy", "reason": "POLICY_OK", "route": "search-v1", "mode": "enforce", "would_action": "allow", "forwarded": true, "origin_status": 200.0, "ms": 0.25, "error": ""}
	if !reflect.DeepEqual(first, want) {
		t.Fatalf("outcome shape\n got %v\nwant %v", first, want)
	}
	second, _ := listed[1].(map[string]any)
	if second["n"] != 7.0 || second["status"] != 403.0 || second["action"] != "block" || second["forwarded"] != false || second["origin_status"] != 0.0 || second["reason"] != "SECURITY_XSS" {
		t.Fatalf("second outcome: %v", second)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.most != 1 || len(runner.gaps) != 3 {
		t.Fatalf("items must run one after another, at most %d ran at once, gaps %v", runner.most, runner.gaps)
	}
	for _, gap := range runner.gaps {
		if gap < 15*time.Millisecond {
			t.Fatalf("items must be separated by a pause, gaps %v", runner.gaps)
		}
	}
	for _, left := range runner.deadlines {
		if left <= 0 || left > protectionTimeout {
			t.Fatalf("every item needs a short deadline of its own, got %v", runner.deadlines)
		}
	}
}

func TestProtectionProbeRefusesAMalformedOrderAsAWhole(t *testing.T) {
	b, runner := protecting(t, ProtectionLimits{Pause: time.Millisecond})
	many := order()
	for n := range MaxProtectionItems {
		many.Items = append(many.Items, get(n, false))
	}
	if _, code := b.run(KindProtection, many); code != "" {
		t.Fatalf("an order of %d items was refused: %s", MaxProtectionItems, code)
	}
	runner.mu.Lock()
	runner.items, runner.forwarding = nil, nil
	runner.mu.Unlock()
	tooMany := order(append(append([]ProtectionItem{}, many.Items...), get(80, false))...)
	spoil := func(change func(*ProtectionItem)) ProtectionOrder {
		item := get(0, false)
		change(&item)
		return order(item, get(1, false))
	}
	cases := map[string]any{
		"no items":            order(),
		"too many items":      tooMany,
		"no run":              ProtectionOrder{Items: []ProtectionItem{get(0, false)}},
		"run with a space":    ProtectionOrder{Run: "run one", Items: []ProtectionItem{get(0, false)}},
		"long run":            ProtectionOrder{Run: strings.Repeat("r", 65), Items: []ProtectionItem{get(0, false)}},
		"duplicate n":         order(get(4, false), get(4, false)),
		"negative n":          spoil(func(i *ProtectionItem) { i.N = -1 }),
		"n out of range":      spoil(func(i *ProtectionItem) { i.N = 80 }),
		"method OPTIONS":      spoil(func(i *ProtectionItem) { i.Method = "OPTIONS" }),
		"method in lowercase": spoil(func(i *ProtectionItem) { i.Method = "get" }),
		"method CONNECT":      spoil(func(i *ProtectionItem) { i.Method = "CONNECT" }),
		"no method":           spoil(func(i *ProtectionItem) { i.Method = "" }),
		"relative path":       spoil(func(i *ProtectionItem) { i.Path = "search" }),
		"absolute address":    spoil(func(i *ProtectionItem) { i.Path = "https://other.example.net/search" }),
		"path with a query":   spoil(func(i *ProtectionItem) { i.Path = "/search?q=1" }),
		"path with a space":   spoil(func(i *ProtectionItem) { i.Path = "/sea rch" }),
		"path with a break":   spoil(func(i *ProtectionItem) { i.Path = "/search\r\nX-Injected: 1" }),
		"long path":           spoil(func(i *ProtectionItem) { i.Path = "/" + strings.Repeat("p", MaxProtectionPath) }),
		"query with a mark":   spoil(func(i *ProtectionItem) { i.Query = "?q=1" }),
		"query with a hash":   spoil(func(i *ProtectionItem) { i.Query = "q=1#top" }),
		"query with a break":  spoil(func(i *ProtectionItem) { i.Query = "q=1\nHost: other" }),
		"long query":          spoil(func(i *ProtectionItem) { i.Query = "q=" + strings.Repeat("v", MaxProtectionQuery) }),
		"long body": spoil(func(i *ProtectionItem) {
			i.Method, i.ContentType, i.Body = "POST", "text/plain", strings.Repeat("b", MaxProtectionBody+1)
		}),
		"long content type":   spoil(func(i *ProtectionItem) { i.Method, i.ContentType, i.Body = "POST", strings.Repeat("t", 256), "x" }),
		"content type break":  spoil(func(i *ProtectionItem) { i.Method, i.ContentType, i.Body = "POST", "text/plain\r\nX-Injected: 1", "x" }),
		"forward with POST":   spoil(func(i *ProtectionItem) { i.Method, i.Forward = "POST", true }),
		"forward with DELETE": spoil(func(i *ProtectionItem) { i.Method, i.Forward = "DELETE", true }),
		"not an object":       []string{"run"},
		"items not a list":    map[string]any{"run": "r1", "items": "all"},
	}
	for name, payload := range cases {
		if _, code := b.run(KindProtection, payload); code != "PAYLOAD_INVALID" {
			t.Errorf("%s: want PAYLOAD_INVALID, got %q", name, code)
		}
	}
	if items, _ := runner.seen(); len(items) != 0 {
		t.Fatalf("a refused order must not run any item, the runner saw %d", len(items))
	}
	edge := order(ProtectionItem{N: 79, Method: "DELETE", Path: "/" + strings.Repeat("p", MaxProtectionPath-1), Query: strings.Repeat("q", MaxProtectionQuery), ContentType: strings.Repeat("t", 255), Body: strings.Repeat("b", MaxProtectionBody)})
	if _, code := b.run(KindProtection, edge); code != "" {
		t.Fatalf("an order at the limits was refused: %s", code)
	}
}

func TestProtectionProbeNeedsARunnerAndAPolicy(t *testing.T) {
	b := newBench(t, false)
	if _, code := b.run(KindProtection, order(get(0, false))); code != "PROBE_UNAVAILABLE" {
		t.Fatalf("an executor without a runner answered %q", code)
	}
	runner := &fakeRunner{}
	b.exec.Protect(runner, ProtectionLimits{})
	if _, code := b.run(KindProtection, order(get(0, false))); code != "PROBE_UNAVAILABLE" {
		t.Fatalf("an agent without a policy answered %q", code)
	}
	if items, _ := runner.seen(); len(items) != 0 {
		t.Fatal("items ran without a policy")
	}
	expired := agentlink.Command{ID: "cmd_2", Kind: KindProtection, Payload: json.RawMessage(`{"run":"r1","items":[]}`), ExpiresAt: b.clock().Add(-time.Second)}
	if out := b.exec.Run(context.Background(), expired); out.OK || out.Code != "COMMAND_EXPIRED" {
		t.Fatalf("an expired command: %+v", out)
	}
}

func TestProtectionProbeRunsOneAtATime(t *testing.T) {
	b, runner := protecting(t, ProtectionLimits{Pause: time.Millisecond})
	runner.hold, runner.entered = make(chan struct{}), make(chan struct{}, 8)
	first := make(chan string, 1)
	go func() {
		_, code := b.run(KindProtection, order(get(0, false), get(1, false)))
		first <- code
	}()
	select {
	case <-runner.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("the first run never started")
	}
	begin := time.Now()
	for range 3 {
		data, _ := json.Marshal(order(get(0, false)))
		out := b.exec.Run(context.Background(), agentlink.Command{ID: "cmd_busy", Kind: KindProtection, Payload: data})
		if out.OK || out.Code != "PROBE_BUSY" {
			t.Fatalf("a second run while one is running: %+v", out)
		}
	}
	if waited := time.Since(begin); waited > time.Second {
		t.Fatalf("the refusal took %s", waited)
	}
	if items, _ := runner.seen(); len(items) != 1 {
		t.Fatalf("the refused runs reached the runner: %d items", len(items))
	}
	close(runner.hold)
	if code := <-first; code != "" {
		t.Fatalf("the first run: %s", code)
	}
	runner.mu.Lock()
	runner.hold = nil
	runner.mu.Unlock()
	if _, code := b.run(KindProtection, order(get(0, false))); code != "" {
		t.Fatalf("a run after the first one finished was refused: %s", code)
	}
	if _, code := b.run(KindProtection, order()); code != "PAYLOAD_INVALID" {
		t.Fatalf("a malformed order must not be reported as busy: %s", code)
	}
	if _, code := b.run(KindProtection, order(get(0, false))); code != "" {
		t.Fatalf("a refused order left the executor busy: %s", code)
	}
}

func outcomes(t *testing.T, out map[string]any) (ran []int, skipped []int) {
	t.Helper()
	listed, _ := out["items"].([]any)
	for _, entry := range listed {
		item, _ := entry.(map[string]any)
		n := int(item["n"].(float64))
		if item["error"] == ProtectionNotRun {
			if item["status"] != 0.0 || item["action"] != "" || item["forwarded"] != false || item["origin_status"] != 0.0 {
				t.Fatalf("an item that did not run carries a decision: %v", item)
			}
			skipped = append(skipped, n)
			continue
		}
		ran = append(ran, n)
	}
	sort.Ints(ran)
	sort.Ints(skipped)
	return ran, skipped
}

func TestProtectionProbeStopsAtItsTimeBudget(t *testing.T) {
	b, runner := protecting(t, ProtectionLimits{Budget: 200 * time.Millisecond, Pause: 5 * time.Millisecond, Timeout: 60 * time.Millisecond})
	runner.slow = 10 * time.Second
	sent := order()
	for n := range 12 {
		sent.Items = append(sent.Items, get(n, false))
	}
	begin := time.Now()
	out, code := b.run(KindProtection, sent)
	if waited := time.Since(begin); code != "" || waited > 2*time.Second {
		t.Fatalf("code %q after %s", code, waited)
	}
	ran, skipped := outcomes(t, out)
	if len(ran) < 2 || len(ran) > 5 || len(ran)+len(skipped) != 12 || ran[0] != 0 || skipped[len(skipped)-1] != 11 {
		t.Fatalf("items run %v, items not run %v", ran, skipped)
	}
	runner.mu.Lock()
	for _, left := range runner.deadlines {
		if left <= 0 || left > 60*time.Millisecond {
			t.Fatalf("item deadlines: %v", runner.deadlines)
		}
	}
	runner.mu.Unlock()
	if _, code := b.run(KindProtection, order(get(0, false))); code != "" {
		t.Fatalf("a run after a cut one was refused: %s", code)
	}
}

func TestProtectionProbeStopsWhenTheCommandIsCancelled(t *testing.T) {
	b, runner := protecting(t, ProtectionLimits{Pause: 30 * time.Millisecond})
	runner.entered = make(chan struct{}, 8)
	sent := order(get(0, false), get(1, false), get(2, false), get(3, false))
	data, _ := json.Marshal(sent)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan agentlink.CommandResult, 1)
	go func() { done <- b.exec.Run(ctx, agentlink.Command{ID: "cmd_1", Kind: KindProtection, Payload: data}) }()
	select {
	case <-runner.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("the run never started")
	}
	cancel()
	select {
	case out := <-done:
		encoded, _ := json.Marshal(out.Result)
		var report map[string]any
		json.Unmarshal(encoded, &report)
		ran, skipped := outcomes(t, report)
		if !out.OK || len(ran) < 1 || len(ran) > 2 || len(ran)+len(skipped) != 4 {
			t.Fatalf("a cancelled run must report what it finished: %+v, run %v, not run %v", out, ran, skipped)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a cancelled run did not return")
	}
}

func TestProtectionProbePassesOnWhatTheAgentCannotDo(t *testing.T) {
	b, runner := protecting(t, ProtectionLimits{Pause: time.Millisecond})
	runner.state = ProtectionState{PolicyVersion: "rev-10", Forwarding: false, ModelDecision: "skipped"}
	out, code := b.run(KindProtection, order(get(0, true), get(1, false)))
	if code != "" || out["forwarding"] != false || out["model_decision"] != "skipped" || out["policy_version"] != "rev-10" {
		t.Fatalf("report head: %v %s", out, code)
	}
	if _, forwarding := runner.seen(); !reflect.DeepEqual(forwarding, []bool{false, false}) {
		t.Fatalf("an agent that cannot forward asked its runner to forward: %v", forwarding)
	}
}
