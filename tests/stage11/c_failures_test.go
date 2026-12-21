package stage11

import (
	"net/http"
	"testing"
	"time"

	"wafcore/tests/cmd/aisim/sim"
	"wafcore/tests/kit"
)

func states(items []sampleView) map[string]int {
	out := map[string]int{}
	for _, item := range items {
		out[item.State]++
	}
	return out
}

func (w *world) protects() {
	w.t.Helper()
	if got := w.lab.Send("GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil, nil).Status; got != http.StatusForbidden {
		w.t.Fatalf("local protection stopped while the model was unavailable: attack answered %d", got)
	}
	if got := w.search("ordinary words").Status; got != http.StatusOK {
		w.t.Fatalf("legitimate traffic suffered while the model was unavailable: status %d", got)
	}
}

func TestRejectedKeyClosesTheConnectionAndNoCallFollows(t *testing.T) {
	w := start(t)
	w.external("1.00")
	kit.ModelSimKnob(t, "fail", map[string]any{"endpoint": sim.EndpointDecision, "status": 401, "count": 20})
	w.search("first after the key was revoked")
	state := w.connection("unauthorized")
	if state.LastErrorClass == nil || *state.LastErrorClass == "" {
		t.Fatalf("the status must name the error class: %+v", state)
	}
	for i := 0; i < 4; i++ {
		w.search("later term")
	}
	w.protects()
	items := w.settled(5)
	got := states(items)
	if got["reviewed"] != 0 || got["failed"] != 1 || got["skipped_provider"] < 4 {
		t.Fatalf("after a rejected key one sample fails and the rest are skipped without a call: %v", got)
	}
	if calls := decisionCalls(kit.ModelSimState(t, 0)); calls != 1 {
		t.Fatalf("want exactly one call (the rejected one), the provider saw %d", calls)
	}
	if spent := nano(t, w.status().Spent); spent != 0 {
		t.Fatalf("a rejected call was booked as spending: %d", spent)
	}
	kit.ModelSimReset(t)
	w.must(map[string]any{"traffic_review": true})
	w.search("after the key was fixed")
	w.connection("ready")
	if calls := awaitCalls(t, sim.EndpointDecision, 1, 20*time.Second).Calls[sim.EndpointDecision]; calls < 1 {
		t.Fatalf("review did not resume after an owner confirmed the settings again")
	}
}

func TestExhaustedCreditStopsSpending(t *testing.T) {
	w := start(t)
	w.external("1.00")
	w.search("paid review")
	w.settled(1)
	spent := nano(t, w.status().Spent)
	if spent == 0 {
		t.Fatal("setup: the first review must have a cost")
	}
	kit.ModelSimKnob(t, "fail", map[string]any{"endpoint": sim.EndpointDecision, "status": 402, "count": 20})
	w.search("first after credit ran out")
	w.connection("payment_required")
	for i := 0; i < 4; i++ {
		w.search("later term")
	}
	w.protects()
	items := w.settled(6)
	got := states(items)
	if got["reviewed"] != 1 || got["failed"] != 1 || got["skipped_provider"] < 4 {
		t.Fatalf("after a payment refusal spending must stop: %v", got)
	}
	if calls := decisionCalls(kit.ModelSimState(t, 0)); calls != 2 {
		t.Fatalf("want two calls in total (one paid, one refused), the provider saw %d", calls)
	}
	if after := nano(t, w.status().Spent); after != spent {
		t.Fatalf("spending moved after the provider refused payment: %d -> %d", spent, after)
	}
}

func TestRateLimitWaitsAsLongAsTheProviderAsks(t *testing.T) {
	w := start(t)
	w.external("1.00")
	kit.ModelSimKnob(t, "fail", map[string]any{"endpoint": sim.EndpointDecision, "status": 429, "retry_after": "3", "count": 1})
	w.search("rate limited once")
	awaitCalls(t, sim.EndpointDecision, 1, 20*time.Second)
	refused := time.Now()
	state := awaitCalls(t, sim.EndpointDecision, 2, 30*time.Second)
	waited := time.Since(refused)
	if waited < 2500*time.Millisecond {
		t.Fatalf("the next call came %s after a 429 that asked for 3 seconds", waited)
	}
	if state.Statuses[sim.EndpointDecision][429] != 1 {
		t.Fatalf("want exactly one 429, saw %v", state.Statuses[sim.EndpointDecision])
	}
	items := w.settled(1)
	if items[0].State != "reviewed" {
		t.Fatalf("the sample must be reviewed after the wait: %+v", items[0])
	}
	if calls := decisionCalls(kit.ModelSimState(t, 0)); calls != 2 {
		t.Fatalf("want two calls (the limited one and the retry), saw %d", calls)
	}
}

func TestOutagesAreRetriedWithinBoundsAndNeverBlockTraffic(t *testing.T) {
	w := start(t)
	w.external("1.00")
	kit.ModelSimKnob(t, "fail", map[string]any{"endpoint": sim.EndpointDecision, "status": 503, "count": 1})
	w.search("survives a short outage")
	items := w.settled(1)
	if items[0].State != "reviewed" {
		t.Fatalf("a short outage must be absorbed by a bounded retry: %+v", items[0])
	}
	recovered := decisionCalls(kit.ModelSimState(t, 0))
	if recovered < 2 || recovered > 4 {
		t.Fatalf("want two to four attempts for one sample, saw %d", recovered)
	}
	if spent := nano(t, w.status().Spent); spent == 0 {
		t.Fatal("the reviewed sample must have a cost")
	}
	kit.ModelSimKnob(t, "fail", map[string]any{"endpoint": sim.EndpointDecision, "status": 503, "count": 1000})
	const burst = 30
	started := time.Now()
	for i := 0; i < burst; i++ {
		if got := w.search("during a long outage").Status; got != http.StatusOK {
			t.Fatalf("traffic suffered during a provider outage: status %d", got)
		}
	}
	if took := time.Since(started); took > 15*time.Second {
		t.Fatalf("%d requests took %s during a provider outage; the model must stay off the request path", burst, took)
	}
	w.protects()
	w.connection("unavailable")
	time.Sleep(5 * time.Second)
	during := decisionCalls(kit.ModelSimState(t, 0)) - recovered
	if during >= burst {
		t.Fatalf("%d calls were made for %d samples during a continuous outage; the breaker must stop the attempts", during, burst)
	}
	if got := states(w.settledOrWaiting()); got["reviewed"] != 1 {
		t.Fatalf("no sample may count as reviewed during an outage: %v", got)
	}
}

func TestMalformedAnswersAreRecordedAsFailedReviews(t *testing.T) {
	w := start(t)
	w.external("1.00")
	kinds := []string{sim.KindOutOfRange, sim.KindMissingAnswers, sim.KindNotJSON, sim.KindWrongShape, sim.KindWrongModel}
	for index, kind := range kinds {
		kit.ModelSimKnob(t, "malformed", map[string]any{"endpoint": sim.EndpointDecision, "kind": kind, "count": 1})
		w.search("answer number " + string(rune('a'+index)))
		items := w.settled(index + 1)
		got := states(items)
		if got["failed"] != index+1 || got["reviewed"] != 0 {
			t.Fatalf("a %s answer must end as a failed review, states are %v", kind, got)
		}
	}
	items, _ := w.samples()
	for _, item := range items {
		if item.ErrorClass != "invalid_response" || len(item.Scores) != 0 {
			t.Fatalf("a malformed answer left scores or a wrong class behind: %+v", item)
		}
	}
	w.search("a well formed answer follows")
	if got := states(w.settled(len(kinds) + 1)); got["reviewed"] != 1 {
		t.Fatalf("review must continue after malformed answers: %v", got)
	}
}

func TestMonthlyCapIsNeverExceededAndLocalProtectionContinues(t *testing.T) {
	w := start(t)
	limit := "0.000010000"
	w.external(limit)
	const sent = 14
	for i := 0; i < sent; i++ {
		w.search("capped review number " + string(rune('a'+i)))
	}
	items := w.settled(sent)
	got := states(items)
	state := w.status()
	spent := nano(t, state.Spent)
	provider := kit.ModelSimState(t, 0)
	calls := decisionCalls(provider)
	if spent > nano(t, limit) || spent+nano(t, state.Reserved)+nano(t, state.Unreconciled) > nano(t, limit) {
		t.Fatalf("the cap of %s was exceeded: %+v", limit, state)
	}
	if want := provider.Tokens[sim.EndpointDecision].InputTokens * nanoPerToken; spent != want || spent == 0 {
		t.Fatalf("spending (%d) does not equal the usage the provider reported (%d)", spent, want)
	}
	if got["skipped_budget"] == 0 || got["reviewed"] == 0 || got["reviewed"]+got["skipped_budget"] != sent {
		t.Fatalf("want some reviews and then budget skips, got %v", got)
	}
	if got["reviewed"] != calls {
		t.Fatalf("a skipped sample must not reach the provider: %d reviewed, %d calls", got["reviewed"], calls)
	}
	w.protects()
	w.search("after the budget ran out")
	time.Sleep(3 * time.Second)
	if after := decisionCalls(kit.ModelSimState(t, 0)); after != calls {
		t.Fatalf("calls continued after the budget ran out: %d -> %d", calls, after)
	}
}
