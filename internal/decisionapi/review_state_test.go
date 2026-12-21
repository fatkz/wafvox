package decisionapi_test

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/decisionapi"
	"wafcore/internal/engine"
	"wafcore/internal/sampler"
)

type reviewSink struct {
	mu      sync.Mutex
	batches [][]aisample.Sample
}

func (s *reviewSink) send(_ context.Context, batch []aisample.Sample) (aisample.Sampling, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches = append(s.batches, append([]aisample.Sample(nil), batch...))
	return aisample.Sampling{}, nil
}

func (s *reviewSink) all() []aisample.Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []aisample.Sample
	for _, batch := range s.batches {
		out = append(out, batch...)
	}
	return out
}

type reviewWorld struct {
	*fixture
	sampler *sampler.Sampler
	sink    *reviewSink
	watcher *watcher
}

func reviewLimits(random, uncertain int) aisample.Sampling {
	return aisample.Sampling{Enabled: true, RandomPerMillion: random, UncertainPerMillion: uncertain, PerMinute: aisample.MaxPerMinute, Queue: 256}
}

func reviewService(t *testing.T, limits aisample.Sampling) *reviewWorld {
	t.Helper()
	w := &reviewWorld{fixture: &fixture{clock: newClock()}, sink: &reviewSink{}, watcher: &watcher{restricted: map[string][2]string{}}}
	w.store = decisionapi.NewMemoryStore(w.clock.Now)
	w.snap = compile(t)
	w.live = w.snap
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: w.snap.ReviewFields(), MaxRunes: aisample.MaxExcerptRunes})
	if err != nil {
		t.Fatal(err)
	}
	w.sampler, err = sampler.New(sampler.Config{Masker: masker, Send: w.sink.send, Interval: 5 * time.Millisecond, Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	w.sampler.Configure(limits)
	service, err := decisionapi.New(decisionapi.Config{
		Scope: decisionapi.Scope{Tenant: "demo", Environment: "test"}, Snapshot: func() *engine.Snapshot { return w.live }, Store: w.store,
		Deciders: []string{"adapter"}, Managers: []string{"operator"}, Rate: 1000, Now: w.clock.Now, Enforcer: w.watcher, Sampler: w.sampler,
	})
	if err != nil {
		t.Fatal(err)
	}
	w.service = service
	return w
}

func (w *reviewWorld) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.sampler.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func TestDecisionReportsDisabledWhileReviewIsOff(t *testing.T) {
	w := reviewService(t, aisample.Sampling{})
	d := decide(t, w.fixture, check(unique("req"), "GET", "/search", [][2]string{{"q", "garden chairs"}}, ""))
	if d.Action != "allow" || d.ModelState != "disabled" {
		t.Fatalf("decision with review switched off: %+v", d)
	}
	if stats := w.sampler.Stats(); stats != (sampler.Stats{}) {
		t.Fatalf("a sampler that is off counted something: %+v", stats)
	}
}

func TestSampledDecisionIsQueuedAndLeavesOnlyAMaskedView(t *testing.T) {
	w := reviewService(t, reviewLimits(1_000_000, 1_000_000))
	w.run(t)
	id := unique("req")
	body := check(id, "GET", "/search", [][2]string{{"q", "garden chairs"}}, "")
	d := decide(t, w.fixture, body)
	if d.Action != "allow" || d.ModelState != "queued" {
		t.Fatalf("sampled decision: %+v", d)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(w.sink.all()) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the sample was not sent: %+v", w.sampler.Stats())
		}
		time.Sleep(5 * time.Millisecond)
	}
	sample := w.sink.all()[0]
	if err := sample.Validate(); err != nil {
		t.Fatalf("the sample does not satisfy the wire contract: %v", err)
	}
	if sample.Trigger != aisample.TriggerRandom || sample.RouteID != "search-v1" || sample.Outline.Method != "GET" || sample.Outline.Route != "/search" || sample.Field.Name != "q" || sample.Excerpt != "garden chairs" {
		t.Fatalf("sample: %+v", sample)
	}
	encoded, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"192.0.2.25", "shop.example.com", id, d.DecisionID} {
		if strings.Contains(string(encoded), private) {
			t.Fatalf("%q left the agent inside a sample: %s", private, encoded)
		}
	}
}

func TestReplayedDecisionKeepsItsStateAndIsNotSampledAgain(t *testing.T) {
	w := reviewService(t, reviewLimits(1_000_000, 1_000_000))
	body := check(unique("req"), "GET", "/search", [][2]string{{"q", "garden chairs"}}, "")
	first := call(w.service, "adapter", "POST", "/v1/decide", body)
	second := call(w.service, "adapter", "POST", "/v1/decide", body)
	if first.status != 200 || second.status != 200 || string(first.body) != string(second.body) {
		t.Fatalf("replay differs: %d %s / %d %s", first.status, first.body, second.status, second.body)
	}
	if state := first.fields(t)["model_state"]; state != "queued" {
		t.Fatalf("model_state %v, want queued", state)
	}
	if stats := w.sampler.Stats(); stats.Offered != 1 || stats.Accepted != 1 {
		t.Fatalf("a replay was sampled again: %+v", stats)
	}
}

func TestUnsampledDecisionsReportNotSelected(t *testing.T) {
	w := reviewService(t, reviewLimits(1_000_000, 1_000_000))
	w.watcher.restricted["GET /search 198.51.100.7"] = [2]string{"rst_01KCA0010001", "ip"}
	restricted := decide(t, w.fixture, `{"request_id":"`+unique("req")+`","host":"shop.example.com","method":"GET","path":"/search","query":[{"name":"q","value":"pen"}],"client":{"source":"socket","address":"198.51.100.7"},"coverage":"no_body"}`)
	if restricted.Origin != "active_restriction" || restricted.ModelState != "not_selected" {
		t.Fatalf("restricted request: %+v", restricted)
	}
	unknown := decide(t, w.fixture, check(unique("req"), "GET", "/nowhere", nil, ""))
	if unknown.Action != "block" || unknown.ModelState != "not_selected" {
		t.Fatalf("unknown route: %+v", unknown)
	}
	unoffered := decide(t, w.fixture, check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}, {"page", "0"}}, ""))
	if unoffered.Action != "block" || unoffered.Field != "query.page" || unoffered.ModelState != "not_selected" {
		t.Fatalf("refusal on a field that is not offered: %+v", unoffered)
	}
	if stats := w.sampler.Stats(); stats.Accepted != 0 || stats.Offered != 1 || stats.Unusable != 1 {
		t.Fatalf("counters: %+v", stats)
	}
	none := reviewService(t, reviewLimits(0, 0))
	if none.sampler.Active() {
		t.Fatal("sampling with both shares at zero is active")
	}
	low := reviewService(t, reviewLimits(0, 1_000_000))
	outside := decide(t, low.fixture, check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}}, ""))
	if outside.Action != "allow" || outside.ModelState != "not_selected" {
		t.Fatalf("request outside the share: %+v", outside)
	}
	if stats := low.sampler.Stats(); stats.Offered != 0 {
		t.Fatalf("a request outside the share was offered: %+v", stats)
	}
}

func TestSampleBudgetLimitsQueuedDecisions(t *testing.T) {
	limits := reviewLimits(1_000_000, 1_000_000)
	limits.Queue = 2
	w := reviewService(t, limits)
	states := map[string]int{}
	for range 5 {
		d := decide(t, w.fixture, check(unique("req"), "GET", "/search", [][2]string{{"q", "garden chairs"}}, ""))
		if d.Action != "allow" {
			t.Fatalf("decision changed under sampling pressure: %+v", d)
		}
		states[d.ModelState]++
	}
	if states["queued"] != 2 || states["not_selected"] != 3 || len(states) != 2 {
		t.Fatalf("states with a queue of two: %v", states)
	}
}

func TestSamplingNeverChangesTheDecision(t *testing.T) {
	plain := build(t)
	sampled := reviewService(t, reviewLimits(1_000_000, 1_000_000))
	cases := []struct {
		method, path string
		query        [][2]string
		extra        string
	}{
		{"GET", "/search", [][2]string{{"q", "garden chairs"}}, ""},
		{"GET", "/search", [][2]string{{"q", strings.Repeat("a", 101)}}, ""},
		{"GET", "/search", [][2]string{{"q", "pen"}, {"page", "0"}}, ""},
		{"GET", "/nowhere", nil, ""},
		{"POST", "/orders", nil, `"coverage":"complete_json","body":{"sku":"ABC-1234","quantity":1}`},
	}
	for _, c := range cases {
		id := unique("req")
		want := decide(t, plain, check(id, c.method, c.path, c.query, c.extra))
		got := decide(t, sampled.fixture, check(id, c.method, c.path, c.query, c.extra))
		if want.ModelState != "disabled" || got.ModelState == "disabled" || got.ModelState == "" {
			t.Fatalf("%s %s: states %q and %q", c.method, c.path, want.ModelState, got.ModelState)
		}
		want.DecisionID, want.ModelState, got.DecisionID, got.ModelState = "", "", "", ""
		if want != got {
			t.Fatalf("%s %s: sampling changed the decision\nwithout: %+v\nwith:    %+v", c.method, c.path, want, got)
		}
	}
}
