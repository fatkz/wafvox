package review

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/local"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/modelwire"
)

func stuckInQueue(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func refusedWith(t *testing.T, reply modelwire.Reply, code string) {
	t.Helper()
	if reply.Refused != code || reply.Verdicts == nil || len(reply.Verdicts) != 0 || reply.Provider != "" || reply.Model != "" {
		t.Fatalf("expected a reply refused with %s and no verdicts: %+v", code, reply)
	}
}

func (h *harness) inline(mutate ...func(*aisample.Sample)) aisample.Sample {
	changes := append([]func(*aisample.Sample){func(s *aisample.Sample) { s.Trigger = aisample.TriggerInline }}, mutate...)
	return h.sample(changes...)
}

func (h *harness) decide(org, site string, samples ...aisample.Sample) modelwire.Reply {
	h.t.Helper()
	reply, err := h.svc.Decide(context.Background(), agentOf(org, site), modelwire.Request{RequestID: "req_" + strings.Repeat("0", 26), Samples: samples})
	if err != nil {
		h.t.Fatalf("decision call failed: %v", err)
	}
	return reply
}

func (h *harness) nothingQueued(org string) {
	h.t.Helper()
	if stored := h.reviews(org); len(stored) != 0 {
		h.t.Fatalf("a decision call left %d samples in the review queue", len(stored))
	}
	if state := h.status(org); state.QueueDepth != 0 {
		h.t.Fatalf("a decision call changed the queue depth: %+v", state)
	}
}

func inlineOnly(in SettingsInput) SettingsInput {
	in.Sampling = &aisample.Sampling{}
	return in
}

func classes(reply modelwire.Reply) map[string]int {
	out := map[string]int{}
	for _, verdict := range reply.Verdicts {
		if verdict.State == modelwire.StateScored {
			out[modelwire.StateScored]++
			continue
		}
		out[verdict.Class]++
	}
	return out
}

func wantVerdict(t *testing.T, got modelwire.Verdict, id, state, class string) {
	t.Helper()
	if got.ID != id || got.State != state || got.Class != class || state != modelwire.StateScored && got.Score != 0 {
		t.Fatalf("verdict %+v, expected id %q state %q class %q", got, id, state, class)
	}
}

func byValue(scores map[string]float64, cost int64) step {
	return func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		return scored(ProviderCeleris, decisionModel, scores[req.Value.Text()], cost)(ctx, req)
	}
}

func (s site) decisions(org, siteID, media, body string) reply {
	request := httptest.NewRequest(http.MethodPost, modelwire.Path, strings.NewReader(body))
	if media != "" {
		request.Header.Set("Content-Type", media)
	}
	if org != "" {
		request.Header.Set("X-Test-Agent-Org", org)
		request.Header.Set("X-Test-Agent-Site", siteID)
	}
	recorder := httptest.NewRecorder()
	s.agentMux.ServeHTTP(recorder, request)
	return reply{status: recorder.Code, body: recorder.Body.Bytes()}
}

func TestDecideScoresWithTheExternalModel(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, inlineOnly(celerisOn("5.00")))
	h.external.classifier.always(byValue(map[string]float64{"garden chairs": 0.07, "drop every table": 0.93}, 600_000))
	calm, odd := h.inline(), h.inline(func(s *aisample.Sample) { s.Excerpt = "drop every table" })
	reply := h.decide(orgA, siteA, calm, odd)
	if reply.Refused != "" || reply.Provider != ProviderCeleris || reply.Model != decisionModel || len(reply.Verdicts) != 2 {
		t.Fatalf("reply: %+v", reply)
	}
	wantVerdict(t, reply.Verdicts[0], calm.ID, modelwire.StateScored, "")
	wantVerdict(t, reply.Verdicts[1], odd.ID, modelwire.StateScored, "")
	if reply.Verdicts[0].Score != 0.07 || reply.Verdicts[1].Score != 0.93 {
		t.Fatalf("scores do not follow the order of the samples: %+v", reply.Verdicts)
	}
	calls := h.external.classifier.seen()
	if len(calls) != 2 || h.local.count() != 0 {
		t.Fatalf("calls: external %d, local %d", len(calls), h.local.count())
	}
	for _, req := range calls {
		if err := ai.ValidateClassifyRequest(req); err != nil {
			t.Fatalf("request does not pass the shared validation: %v", err)
		}
		if len(req.Questions) != 1 || req.Questions[0].Name != ai.QuestionContradictsUse || req.Endpoint.Path != "/search" || req.Field.Name != "q" || !strings.Contains(req.Endpoint.Purpose, "Trigger: inline") {
			t.Fatalf("request: %+v", req)
		}
	}
	if state := h.status(orgA); state.Spent != "0.001200000" || state.Reserved != "0.000000000" || state.Unreconciled != "0.000000000" || state.Connection != ConnectionReady {
		t.Fatalf("both calls must be charged to the monthly budget: %+v", state)
	}
	h.nothingQueued(orgA)
	if refused := h.send(orgA, siteA, h.sample()); refused.Refused != "SAMPLING_DISABLED" {
		t.Fatalf("the decision path must not need background sampling: %+v", refused)
	}
}

func TestDecideScoresWithTheLocalProvider(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, inlineOnly(localOn()))
	calm, odd := h.inline(), h.inline(func(s *aisample.Sample) { s.Excerpt = "<script>alert(1)</script>" })
	reply := h.decide(orgA, siteA, calm, odd)
	if reply.Refused != "" || reply.Provider != local.ProviderName || reply.Model != local.ModelName || len(reply.Verdicts) != 2 {
		t.Fatalf("reply: %+v", reply)
	}
	wantVerdict(t, reply.Verdicts[0], calm.ID, modelwire.StateScored, "")
	wantVerdict(t, reply.Verdicts[1], odd.ID, modelwire.StateScored, "")
	if reply.Verdicts[0].Score >= 0.5 || reply.Verdicts[1].Score <= 0.5 {
		t.Fatalf("local scores: %+v", reply.Verdicts)
	}
	if h.local.count() != 2 || h.external.classifier.count() != 0 {
		t.Fatalf("calls: local %d, external %d", h.local.count(), h.external.classifier.count())
	}
	if state := h.status(orgA); state.Spent != "0.000000000" || state.Reserved != "0.000000000" {
		t.Fatalf("the local provider must cost nothing: %+v", state)
	}
	h.nothingQueued(orgA)
}

func TestDecideIsRefusedWithoutTrafficReview(t *testing.T) {
	h := newHarness(t)
	reply := h.decide(orgA, siteA, h.inline())
	if reply.Refused != "TRAFFIC_REVIEW_DISABLED" || reply.Verdicts == nil || len(reply.Verdicts) != 0 || reply.Provider != "" || reply.Model != "" {
		t.Fatalf("defaults must refuse: %+v", reply)
	}
	in := celerisOn("5.00")
	in.TrafficReview = nil
	h.put(orgA, in)
	if reply = h.decide(orgA, siteA, h.inline()); reply.Refused != "TRAFFIC_REVIEW_DISABLED" || len(reply.Verdicts) != 0 {
		t.Fatalf("the external provider without the traffic consent must refuse: %+v", reply)
	}
	if h.local.count() != 0 || h.external.classifier.count() != 0 {
		t.Fatalf("a refused call reached a classifier: local %d, external %d", h.local.count(), h.external.classifier.count())
	}
	if state := h.status(orgA); state.Spent != "0.000000000" || state.Reserved != "0.000000000" {
		t.Fatalf("a refused call moved the budget: %+v", state)
	}
}

func TestDecideIsRefusedWhenTheExternalGateFails(t *testing.T) {
	cases := []struct {
		name   string
		change SettingsInput
		code   string
	}{
		{"external calls switched off", SettingsInput{ExternalCalls: ptr(false)}, "EXTERNAL_CALLS_DISABLED"},
		{"privacy confirmation withdrawn", SettingsInput{PrivacyConfirmed: ptr(false)}, "PRIVACY_CONFIRMATION_REQUIRED"},
		{"cap of zero", SettingsInput{MonthlyCap: ptr("0")}, "MONTHLY_CAP_REQUIRED"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			h := newHarness(t)
			h.put(orgA, celerisOn("5.00"))
			h.put(orgA, item.change)
			reply := h.decide(orgA, siteA, h.inline(), h.inline())
			if reply.Refused != item.code || len(reply.Verdicts) != 0 || h.external.classifier.count() != 0 || h.local.count() != 0 {
				t.Fatalf("reply %+v, calls %d", reply, h.external.classifier.count())
			}
			if state := h.status(orgA); state.Spent != "0.000000000" || state.Reserved != "0.000000000" {
				t.Fatalf("a refused call moved the budget: %+v", state)
			}
		})
	}
	t.Run("no key installed", func(t *testing.T) {
		store := NewMemory()
		keyed := newHarness(t, func(deps *Deps) { deps.Store = store })
		keyed.store = store
		keyed.put(orgA, celerisOn("5.00"))
		bare := newHarness(t, func(deps *Deps) { deps.Store = store }, withoutKey)
		bare.store = store
		reply := bare.decide(orgA, siteA, bare.inline())
		if reply.Refused != "PROVIDER_KEY_MISSING" || len(reply.Verdicts) != 0 || bare.local.count() != 0 {
			t.Fatalf("reply without a key: %+v", reply)
		}
	})
	t.Run("halted after a rejected key", func(t *testing.T) {
		h := newHarness(t)
		h.put(orgA, celerisOn("5.00"))
		h.external.classifier.script(failing(status(ai.ErrUnauthorized, 401)))
		first := h.inline()
		reply := h.decide(orgA, siteA, first)
		if reply.Refused != "" || len(reply.Verdicts) != 1 {
			t.Fatalf("the call that meets the 401: %+v", reply)
		}
		wantVerdict(t, reply.Verdicts[0], first.ID, modelwire.StateUnavailable, modelwire.ClassProvider)
		reply = h.decide(orgA, siteA, h.inline(), h.inline())
		if reply.Refused != "PROVIDER_UNAUTHORIZED" || len(reply.Verdicts) != 0 || h.external.classifier.count() != 1 {
			t.Fatalf("a halted provider must refuse without a call: %+v, calls %d", reply, h.external.classifier.count())
		}
		if state := h.status(orgA); state.Connection != ConnectionUnauthorized || state.Spent != "0.000000000" {
			t.Fatalf("status after a 401: %+v", state)
		}
		h.put(orgA, SettingsInput{TrafficReview: ptr(true)})
		if reply = h.decide(orgA, siteA, h.inline()); reply.Refused != "" || classes(reply)[modelwire.StateScored] != 1 {
			t.Fatalf("a settings change must lift the halt: %+v", reply)
		}
	})
}

func TestDecideMarksUnacceptableSamplesAndScoresTheRest(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	batch := []aisample.Sample{
		h.inline(),
		h.sample(),
		h.sample(func(s *aisample.Sample) { s.Trigger = aisample.TriggerRandom }),
		h.inline(func(s *aisample.Sample) { s.Field.Name = "session_id" }),
		h.inline(func(s *aisample.Sample) { s.Field.Name = "otp_code" }),
		h.inline(func(s *aisample.Sample) { s.Excerpt = strings.Repeat("a", aisample.MaxExcerptRunes+1) }),
		h.inline(func(s *aisample.Sample) { s.Outline.Route = "/search?q=1" }),
		h.inline(func(s *aisample.Sample) { s.Excerpt = "drop every table" }),
	}
	h.external.classifier.always(byValue(map[string]float64{"garden chairs": 0.1, "drop every table": 0.9}, 600_000))
	reply := h.decide(orgA, siteA, batch...)
	if reply.Refused != "" || len(reply.Verdicts) != len(batch) {
		t.Fatalf("reply: %+v", reply)
	}
	wantVerdict(t, reply.Verdicts[0], batch[0].ID, modelwire.StateScored, "")
	for index := 1; index < 7; index++ {
		wantVerdict(t, reply.Verdicts[index], batch[index].ID, modelwire.StateUnavailable, modelwire.ClassInvalid)
	}
	wantVerdict(t, reply.Verdicts[7], batch[7].ID, modelwire.StateScored, "")
	if reply.Verdicts[0].Score != 0.1 || reply.Verdicts[7].Score != 0.9 {
		t.Fatalf("scores: %+v", reply.Verdicts)
	}
	if calls := h.external.classifier.seen(); len(calls) != 2 {
		t.Fatalf("only the two acceptable samples may reach the model: %d calls", len(calls))
	}
	typed := h.inline(func(s *aisample.Sample) { s.Field.Type = "file" })
	shapeless := h.inline(func(s *aisample.Sample) { s.ID = "req_01HZX3J9K2M4N6P8Q0R2S4T6V8" })
	reply = h.decide(orgA, siteA, typed, shapeless)
	wantVerdict(t, reply.Verdicts[0], typed.ID, modelwire.StateUnavailable, modelwire.ClassInvalid)
	wantVerdict(t, reply.Verdicts[1], "", modelwire.StateUnavailable, modelwire.ClassInvalid)
	if reply.Provider != "" || reply.Model != "" || h.external.classifier.count() != 2 {
		t.Fatalf("a call without an acceptable sample: %+v, calls %d", reply, h.external.classifier.count())
	}
	if state := h.status(orgA); state.Spent != "0.001200000" {
		t.Fatalf("only the scored samples are charged: %+v", state)
	}
	h.nothingQueued(orgA)
}

func TestDecideMasksTheExcerptAndKeepsItOutOfTheLogs(t *testing.T) {
	planted := "sk-" + strings.Repeat("d", 12) + strings.Repeat("7", 12)
	for _, provider := range []string{ProviderLocal, ProviderCeleris} {
		t.Run(provider, func(t *testing.T) {
			h := newHarness(t)
			fake := h.local
			if provider == ProviderCeleris {
				h.put(orgA, celerisOn("5.00"))
				fake = h.external.classifier
			} else {
				h.put(orgA, localOn())
			}
			reply := h.decide(orgA, siteA, h.inline(func(s *aisample.Sample) { s.Excerpt = "ring me, api_key=" + planted + " then " + planted }))
			if classes(reply)[modelwire.StateScored] != 1 {
				t.Fatalf("reply: %+v", reply)
			}
			calls := fake.seen()
			if len(calls) != 1 {
				t.Fatalf("expected one call, got %d", len(calls))
			}
			sent := fmt.Sprintf("%+v|%+v|%s|%+v", calls[0].Endpoint, calls[0].Field, calls[0].Value.Text(), calls[0].Questions)
			if strings.Contains(sent, planted) || !strings.Contains(calls[0].Value.Text(), "[redacted") {
				t.Fatalf("the excerpt was not masked before the call: %s", sent)
			}
			logs := h.logs.String()
			if !strings.Contains(logs, "ai decision") || !strings.Contains(logs, "scored=1") {
				t.Fatalf("the decision call wrote no summary line: %s", logs)
			}
			if strings.Contains(logs, planted) || strings.Contains(logs, "ring me") {
				t.Fatalf("log output carries sample text: %s", logs)
			}
			encoded, err := json.Marshal(reply)
			if err != nil || strings.Contains(string(encoded), planted) || strings.Contains(string(encoded), "ring me") {
				t.Fatalf("the reply carries sample text: %s %v", encoded, err)
			}
		})
	}
}

func TestDecideWithAnExhaustedBudgetChargesNothing(t *testing.T) {
	h := newHarness(t)
	in := celerisOn("0.0015")
	in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 10, IntakePerMinute: 600, Queue: 64}
	h.put(orgA, in)
	refusedWith(t, h.decide(orgA, siteA, h.inline(), h.inline()), "BUDGET_EXHAUSTED")
	if state := h.status(orgA); h.external.classifier.count() != 0 || state.Spent != "0.000000000" || state.Reserved != "0.000000000" {
		t.Fatalf("a request the cap cannot pay for reached the model: %d calls, %+v", h.external.classifier.count(), state)
	}
	reply := h.decide(orgA, siteA, h.inline())
	if classes(reply)[modelwire.StateScored] != 1 || h.external.classifier.count() != 1 {
		t.Fatalf("the budget is checked before the call rate, so the refused request must not have used the only rate token: %+v", reply)
	}
	h.clock.Advance(time.Minute)
	refusedWith(t, h.decide(orgA, siteA, h.inline()), "BUDGET_EXHAUSTED")
	state := h.status(orgA)
	if h.external.classifier.count() != 1 || state.Spent != "0.000600000" || state.Reserved != "0.000000000" || state.Unreconciled != "0.000000000" || state.Connection != ConnectionReady || state.LastErrorClass != nil {
		t.Fatalf("a refused reservation must charge nothing and is not a provider fault: %d calls, %+v", h.external.classifier.count(), state)
	}
	h.nothingQueued(orgA)
	dear := newHarness(t)
	dear.put(orgA, celerisOn("0.0010"))
	dear.external.classifier.always(scored(ProviderCeleris, decisionModel, 0.2, 1_000_000))
	if reply = dear.decide(orgA, siteA, dear.inline()); classes(reply)[modelwire.StateScored] != 1 {
		t.Fatalf("a call that exactly fits the cap: %+v", reply)
	}
	refusedWith(t, dear.decide(orgA, siteA), "BUDGET_EXHAUSTED")
	refusedWith(t, dear.decide(orgA, siteA, dear.inline()), "BUDGET_EXHAUSTED")
	if dear.external.classifier.count() != 1 || dear.status(orgA).Spent != "0.001000000" {
		t.Fatalf("an exhausted cap let a call through: %d calls, %+v", dear.external.classifier.count(), dear.status(orgA))
	}
}

func TestDecideProviderRateLimitPausesWithoutRetry(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.external.classifier.script(failing(&ai.ProviderError{Kind: ai.ErrRateLimited{RetryAfter: 20 * time.Second}, Status: 429}))
	first := h.inline()
	reply := h.decide(orgA, siteA, first)
	wantVerdict(t, reply.Verdicts[0], first.ID, modelwire.StateUnavailable, modelwire.ClassRateLimited)
	if h.external.classifier.count() != 1 || h.clock.Slept() != 0 {
		t.Fatalf("the decision path must make one attempt and never wait for a retry: calls %d, slept %s", h.external.classifier.count(), h.clock.Slept())
	}
	state := h.status(orgA)
	if state.Connection != ConnectionRateLimited || state.PausedUntil == nil || state.Spent != "0.000000000" || state.Reserved != "0.000000000" || state.LastErrorClass == nil || *state.LastErrorClass != ConnectionRateLimited {
		t.Fatalf("status after a 429: %+v", state)
	}
	refusedWith(t, h.decide(orgA, siteA, h.inline(), h.sample()), "PROVIDER_RATE_LIMITED")
	refusedWith(t, h.decide(orgA, siteA), "PROVIDER_RATE_LIMITED")
	if h.external.classifier.count() != 1 {
		t.Fatalf("a paused organisation was called: %d calls", h.external.classifier.count())
	}
	h.clock.Advance(21 * time.Second)
	reply = h.decide(orgA, siteA, h.inline())
	if classes(reply)[modelwire.StateScored] != 1 || h.external.classifier.count() != 2 {
		t.Fatalf("after the pause: %+v, calls %d", reply, h.external.classifier.count())
	}
	if state := h.status(orgA); state.Connection != ConnectionReady || state.PausedUntil != nil {
		t.Fatalf("status after the pause: %+v", state)
	}
}

func TestDecideProviderFailuresFeedTheCircuitBreaker(t *testing.T) {
	h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 3, OpenFor: 30 * time.Second} })
	h.put(orgA, celerisOn("5.00"))
	down := failing(status(ai.ErrUnavailable, 503))
	h.external.classifier.script(down, down, down)
	for index := range 3 {
		reply := h.decide(orgA, siteA, h.inline())
		if got := classes(reply); got[modelwire.ClassProvider] != 1 {
			t.Fatalf("failure %d: %+v", index, reply)
		}
	}
	if h.external.classifier.count() != 3 {
		t.Fatalf("a failed decision call was retried: %d calls", h.external.classifier.count())
	}
	state := h.status(orgA)
	if state.Connection != ConnectionUnavailable || state.PausedUntil == nil || state.LastErrorClass == nil || *state.LastErrorClass != ConnectionUnavailable {
		t.Fatalf("status with an open breaker: %+v", state)
	}
	refusedWith(t, h.decide(orgA, siteA, h.inline()), "PROVIDER_UNAVAILABLE")
	if h.external.classifier.count() != 3 {
		t.Fatalf("an open breaker let a call through: %d calls", h.external.classifier.count())
	}
	h.put(orgB, celerisOn("5.00"))
	reply := h.decide(orgB, siteB, h.inline())
	if got := classes(reply); got[modelwire.ClassProvider] != 1 || h.external.classifier.count() != 3 {
		t.Fatalf("the breaker is shared by the provider connection: %+v, calls %d", reply, h.external.classifier.count())
	}
	h.clock.Advance(31 * time.Second)
	reply = h.decide(orgA, siteA, h.inline())
	if classes(reply)[modelwire.StateScored] != 1 || h.status(orgA).Connection != ConnectionReady {
		t.Fatalf("after the breaker closed: %+v", reply)
	}
	h.external.classifier.script(failing(status(ai.ErrPaymentRequired, 402)))
	reply = h.decide(orgA, siteA, h.inline())
	if got := classes(reply); got[modelwire.ClassProvider] != 1 {
		t.Fatalf("provider fault: %+v", reply)
	}
	if state := h.status(orgA); state.Connection != ConnectionPaymentRequired {
		t.Fatalf("status after a 402: %+v", state)
	}
}

func TestDecideProviderTimeout(t *testing.T) {
	stuck := func(ctx context.Context, _ ai.ClassifyRequest) (ai.Classification, error) {
		<-ctx.Done()
		return ai.Classification{}, ctx.Err()
	}
	t.Run("settings timeout", func(t *testing.T) {
		h := newHarness(t)
		in := celerisOn("5.00")
		in.Limits = &Limits{TimeoutSeconds: 1, CallsPerMinute: 540, IntakePerMinute: 600, Queue: 64}
		h.put(orgA, in)
		h.external.classifier.script(stuck)
		slow, quick := h.inline(), h.inline()
		started := time.Now()
		reply := h.decide(orgA, siteA, slow, quick)
		if got := classes(reply); got[modelwire.ClassTimeout] != 1 || got[modelwire.StateScored] != 1 {
			t.Fatalf("one stuck call of two: %+v", reply)
		}
		if elapsed := time.Since(started); elapsed < 900*time.Millisecond || elapsed > 5*time.Second {
			t.Fatalf("the call limit of one second was not applied: %s", elapsed)
		}
		state := h.status(orgA)
		if state.Unreconciled != "0.001000000" || state.Spent != "0.000600000" || state.Reserved != "0.000000000" || state.LastErrorClass == nil || *state.LastErrorClass != ConnectionUnavailable {
			t.Fatalf("a timed out call must be held at the estimate as in the background path: %+v", state)
		}
	})
	t.Run("request deadline", func(t *testing.T) {
		h := newHarness(t)
		h.put(orgA, celerisOn("5.00"))
		h.external.classifier.script(stuck)
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		started := time.Now()
		reply, err := h.svc.Decide(ctx, agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{h.inline()}})
		if err != nil || classes(reply)[modelwire.ClassTimeout] != 1 {
			t.Fatalf("reply at the request deadline: %+v %v", reply, err)
		}
		if elapsed := time.Since(started); elapsed > 2*time.Second {
			t.Fatalf("the request deadline did not bound the call: %s", elapsed)
		}
		if state := h.status(orgA); state.Unreconciled != "0.001000000" || state.Reserved != "0.000000000" {
			t.Fatalf("budget after a call cut by the request deadline: %+v", state)
		}
	})
	t.Run("deadline already passed", func(t *testing.T) {
		h := newHarness(t)
		h.put(orgA, celerisOn("5.00"))
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		reply, err := h.svc.Decide(ctx, agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{h.inline(), h.sample()}})
		if err != nil || classes(reply)[modelwire.ClassTimeout] != 1 || classes(reply)[modelwire.ClassInvalid] != 1 || h.external.classifier.count() != 0 {
			t.Fatalf("reply after the deadline: %+v %v, calls %d", reply, err, h.external.classifier.count())
		}
		if state := h.status(orgA); state.Spent != "0.000000000" || state.Unreconciled != "0.000000000" {
			t.Fatalf("no call was made, nothing may be charged: %+v", state)
		}
	})
	t.Run("local provider", func(t *testing.T) {
		h := newHarness(t)
		h.put(orgA, localOn())
		h.local.script(stuck)
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		reply, err := h.svc.Decide(ctx, agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{h.inline()}})
		if err != nil || classes(reply)[modelwire.ClassTimeout] != 1 {
			t.Fatalf("stuck local classifier: %+v %v", reply, err)
		}
	})
}

func TestDecideDoesNotWaitLongerThanTheLimitForTheOrganisationRate(t *testing.T) {
	h := newHarness(t)
	in := celerisOn("5.00")
	in.Limits = &Limits{TimeoutSeconds: 5, CallsPerMinute: 10, IntakePerMinute: 600, Queue: 64}
	h.put(orgA, in)
	h.put(orgB, in)
	reply := h.decide(orgA, siteA, h.inline(), h.inline(), h.inline())
	if got := classes(reply); got[modelwire.StateScored] != 1 || got[modelwire.ClassRateLimited] != 2 || h.external.classifier.count() != 1 {
		t.Fatalf("ten calls a minute leave room for one call at once: %v, calls %d", got, h.external.classifier.count())
	}
	if h.clock.Slept() != 0 {
		t.Fatalf("a decision call waited %s for a rate token", h.clock.Slept())
	}
	state := h.status(orgA)
	if state.Spent != "0.000600000" || state.Reserved != "0.000000000" || state.Unreconciled != "0.000000000" || state.Connection != ConnectionReady || state.PausedUntil != nil || state.LastErrorClass != nil {
		t.Fatalf("a sample that never got a token must cost nothing and must not pause the provider: %+v", state)
	}
	if other := h.decide(orgB, siteB, h.inline()); classes(other)[modelwire.StateScored] != 1 {
		t.Fatalf("the rate of one organisation throttled another: %+v", other)
	}
	h.clock.Advance(6 * time.Second)
	if again := h.decide(orgA, siteA, h.inline(), h.inline()); classes(again)[modelwire.StateScored] != 1 || classes(again)[modelwire.ClassRateLimited] != 1 {
		t.Fatalf("one token is back after six seconds at ten calls a minute: %+v", again)
	}
	h.accept(orgA, siteA, h.sample())
	if handled := h.drain(); handled != 1 || h.states(orgA)[StateReviewed] != 1 || h.clock.Slept() == 0 {
		t.Fatalf("the background worker must still wait for its token: handled %d, %v, slept %s", handled, h.states(orgA), h.clock.Slept())
	}
}

func TestDecideAsksEightSamplesConcurrently(t *testing.T) {
	h := newHarness(t)
	in := celerisOn("5.00")
	in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 540, IntakePerMinute: 600, Queue: 64}
	h.put(orgA, in)
	arrived := make(chan struct{}, modelwire.MaxSamples)
	release := make(chan struct{})
	opened := false
	open := func() {
		if !opened {
			opened = true
			close(release)
		}
	}
	defer open()
	scores := map[string]float64{}
	samples := []aisample.Sample{}
	for index := range modelwire.MaxSamples {
		text := fmt.Sprintf("basket item %d", index)
		scores[text] = float64(index+1) / 10
		samples = append(samples, h.inline(func(s *aisample.Sample) { s.Excerpt = text }))
	}
	answer := byValue(scores, 600_000)
	h.external.classifier.always(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		arrived <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return ai.Classification{}, ctx.Err()
		}
		return answer(ctx, req)
	})
	done := make(chan modelwire.Reply, 1)
	go func() {
		reply, _ := h.svc.Decide(context.Background(), agentOf(orgA, siteA), modelwire.Request{Samples: samples})
		done <- reply
	}()
	for seen := range modelwire.MaxSamples {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d samples were in flight at the same time", seen, modelwire.MaxSamples)
		}
	}
	during, err := h.store.Budget(context.Background(), orgA, "2027-03", h.clock.Now())
	if err != nil || during.ReservedNanoUSD != modelwire.MaxSamples*estimateNano {
		t.Fatalf("the estimate of every call in flight must be reserved: %+v %v", during, err)
	}
	open()
	var reply modelwire.Reply
	select {
	case reply = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the decision call did not return")
	}
	if len(reply.Verdicts) != modelwire.MaxSamples || reply.Provider != ProviderCeleris || reply.Model != decisionModel {
		t.Fatalf("reply: %+v", reply)
	}
	for index, verdict := range reply.Verdicts {
		wantVerdict(t, verdict, samples[index].ID, modelwire.StateScored, "")
		if verdict.Score != float64(index+1)/10 {
			t.Fatalf("verdict %d carries the score of another sample: %+v", index, reply.Verdicts)
		}
	}
	if state := h.status(orgA); state.Spent != "0.004800000" || state.Reserved != "0.000000000" {
		t.Fatalf("budget after eight calls: %+v", state)
	}
}

func TestDecideFinishesACallTheCallerAbandoned(t *testing.T) {
	h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 1, OpenFor: 30 * time.Second} })
	h.put(orgA, celerisOn("5.00"))
	started := make(chan struct{})
	release := make(chan struct{})
	cut := make(chan struct{}, 1)
	h.external.classifier.script(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
			cut <- struct{}{}
			return ai.Classification{}, ctx.Err()
		}
		return scored(ProviderCeleris, decisionModel, 0.2, 600_000)(ctx, req)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		h.svc.Decide(ctx, agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{h.inline()}})
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not start")
	}
	cancel()
	select {
	case <-cut:
		t.Fatal("a call that had been sent was cut when the caller went away")
	case <-time.After(60 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the decision call did not return")
	}
	state := h.status(orgA)
	if state.Spent != "0.000600000" || state.Unreconciled != "0.000000000" || state.Reserved != "0.000000000" || state.Connection != ConnectionReady || state.LastErrorClass != nil {
		t.Fatalf("an abandoned caller must not look like a provider fault: %+v", state)
	}
	if reply := h.decide(orgA, siteA, h.inline()); classes(reply)[modelwire.StateScored] != 1 {
		t.Fatalf("the breaker opened because a caller went away: %+v", reply)
	}
}

func TestDecideDoesNotBookLocalQueueTimeAsAProviderFault(t *testing.T) {
	cases := []struct {
		name  string
		queue func(ctx context.Context) error
	}{
		{"deadline passes in the queue", stuckInQueue},
		{"queue of the provider client is full", func(context.Context) error { return ai.ErrQueueFull }},
		{"the client gives up before sending", func(context.Context) error { return ai.ErrNotSent }},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 1, OpenFor: 30 * time.Second} })
			h.put(orgA, celerisOn("5.00"))
			h.external.classifier.queued(item.queue)
			ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
			defer cancel()
			first, second := h.inline(), h.inline()
			reply, err := h.svc.Decide(ctx, agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{first, second}})
			if err != nil || len(reply.Verdicts) != 2 {
				t.Fatalf("reply: %+v %v", reply, err)
			}
			wantVerdict(t, reply.Verdicts[0], first.ID, modelwire.StateUnavailable, modelwire.ClassRateLimited)
			wantVerdict(t, reply.Verdicts[1], second.ID, modelwire.StateUnavailable, modelwire.ClassRateLimited)
			state := h.status(orgA)
			if h.external.classifier.count() != 0 || state.Spent != "0.000000000" || state.Unreconciled != "0.000000000" || state.Reserved != "0.000000000" {
				t.Fatalf("a call that was never sent must release its reservation: %d calls, %+v", h.external.classifier.count(), state)
			}
			if state.Connection != ConnectionReady || state.PausedUntil != nil || state.LastErrorClass != nil {
				t.Fatalf("time lost in a local queue was recorded as a provider fault: %+v", state)
			}
			h.external.classifier.queued(nil)
			if after := h.decide(orgA, siteA, h.inline()); classes(after)[modelwire.StateScored] != 1 {
				t.Fatalf("a breaker with a threshold of one opened although nothing was sent: %+v", after)
			}
		})
	}
}

func TestDecideDoesNotSendACallWithLessThanTheFloorLeft(t *testing.T) {
	pause := func(wait time.Duration) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			select {
			case <-time.After(wait):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	t.Run("below the floor", func(t *testing.T) {
		h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 1, OpenFor: 30 * time.Second} })
		h.put(orgA, celerisOn("5.00"))
		h.external.classifier.queued(pause(inlineSendFloor))
		h.external.classifier.always(func(ctx context.Context, _ ai.ClassifyRequest) (ai.Classification, error) {
			<-ctx.Done()
			return ai.Classification{}, ctx.Err()
		})
		ctx, cancel := context.WithTimeout(context.Background(), inlineSendFloor+300*time.Millisecond)
		defer cancel()
		sample := h.inline()
		reply, err := h.svc.Decide(ctx, agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{sample}})
		if err != nil || len(reply.Verdicts) != 1 {
			t.Fatalf("reply: %+v %v", reply, err)
		}
		wantVerdict(t, reply.Verdicts[0], sample.ID, modelwire.StateUnavailable, modelwire.ClassRateLimited)
		state := h.status(orgA)
		if h.external.classifier.count() != 0 || state.Spent != "0.000000000" || state.Unreconciled != "0.000000000" || state.Reserved != "0.000000000" || state.Connection != ConnectionReady || state.LastErrorClass != nil {
			t.Fatalf("a call with too little time left was sent or charged: %d calls, %+v", h.external.classifier.count(), state)
		}
		h.external.classifier.queued(nil)
		h.external.classifier.always(scored(ProviderCeleris, decisionModel, 0.1, 600_000))
		if after := h.decide(orgA, siteA, h.inline()); classes(after)[modelwire.StateScored] != 1 {
			t.Fatalf("a breaker with a threshold of one opened although nothing was sent: %+v", after)
		}
	})
	t.Run("above the floor", func(t *testing.T) {
		h := newHarness(t)
		h.put(orgA, celerisOn("5.00"))
		h.external.classifier.queued(pause(50 * time.Millisecond))
		ctx, cancel := context.WithTimeout(context.Background(), inlineSendFloor+300*time.Millisecond)
		defer cancel()
		reply, err := h.svc.Decide(ctx, agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{h.inline()}})
		if err != nil || classes(reply)[modelwire.StateScored] != 1 || h.external.classifier.count() != 1 {
			t.Fatalf("a call with enough time left must be sent: %+v %v", reply, err)
		}
	})
	t.Run("request shorter than the floor", func(t *testing.T) {
		h := newHarness(t)
		in := celerisOn("5.00")
		in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 10, IntakePerMinute: 600, Queue: 64}
		h.put(orgA, in)
		ctx, cancel := context.WithTimeout(context.Background(), inlineSendFloor-100*time.Millisecond)
		defer cancel()
		sample, wrong := h.inline(), h.sample()
		reply, err := h.svc.Decide(ctx, agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{sample, wrong}})
		if err != nil || len(reply.Verdicts) != 2 {
			t.Fatalf("reply: %+v %v", reply, err)
		}
		wantVerdict(t, reply.Verdicts[0], sample.ID, modelwire.StateUnavailable, modelwire.ClassRateLimited)
		wantVerdict(t, reply.Verdicts[1], wrong.ID, modelwire.StateUnavailable, modelwire.ClassInvalid)
		if state := h.status(orgA); h.external.classifier.count() != 0 || state.Spent != "0.000000000" || state.Reserved != "0.000000000" {
			t.Fatalf("a request without room for one call reached the model or the budget: %+v", state)
		}
		if after := h.decide(orgA, siteA, h.inline()); classes(after)[modelwire.StateScored] != 1 {
			t.Fatalf("the short request used the only rate token: %+v", after)
		}
	})
}

func TestDecideAnswersBoundToOneValueAreNotAnOutage(t *testing.T) {
	cases := []struct {
		name         string
		answer       step
		spent        string
		unreconciled string
	}{
		{"status 400", failing(status(ai.ErrBadRequest, 400)), "0.000600000", "0.000000000"},
		{"status 413", failing(status(ai.ErrBadRequest, 413)), "0.000600000", "0.000000000"},
		{"status 422", failing(status(ai.ErrBadRequest, 422)), "0.000600000", "0.000000000"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 1, OpenFor: 30 * time.Second} })
			in := celerisOn("5.00")
			in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 540, IntakePerMinute: 600, Queue: 64}
			h.put(orgA, in)
			h.external.classifier.always(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
				if req.Value.Text() == "odd value" {
					return item.answer(ctx, req)
				}
				return scored(ProviderCeleris, decisionModel, 0.1, 600_000)(ctx, req)
			})
			odd, calm := h.inline(func(s *aisample.Sample) { s.Excerpt = "odd value" }), h.inline()
			reply := h.decide(orgA, siteA, odd, calm)
			if reply.Refused != "" || len(reply.Verdicts) != 2 {
				t.Fatalf("reply: %+v", reply)
			}
			wantVerdict(t, reply.Verdicts[0], odd.ID, modelwire.StateUnavailable, modelwire.ClassInvalid)
			wantVerdict(t, reply.Verdicts[1], calm.ID, modelwire.StateScored, "")
			state := h.status(orgA)
			if state.Connection != ConnectionReady || state.PausedUntil != nil || state.LastErrorClass != nil || state.LastErrorAt != nil {
				t.Fatalf("an answer bound to one value was recorded as a provider fault: %+v", state)
			}
			if state.Spent != item.spent || state.Unreconciled != item.unreconciled || state.Reserved != "0.000000000" {
				t.Fatalf("ledger: %+v", state)
			}
			for range 3 {
				again := h.decide(orgA, siteA, h.inline(func(s *aisample.Sample) { s.Excerpt = "odd value" }), h.inline())
				if got := classes(again); again.Refused != "" || got[modelwire.ClassInvalid] != 1 || got[modelwire.StateScored] != 1 {
					t.Fatalf("repeated odd values paused the organisation or opened the breaker: %+v", again)
				}
			}
		})
	}
	t.Run("request the client refuses to build", func(t *testing.T) {
		h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 1, OpenFor: 30 * time.Second} })
		h.put(orgA, celerisOn("5.00"))
		h.external.classifier.queued(func(context.Context) error {
			return &ai.ProviderError{Kind: ai.ErrBadRequest, Detail: "request was rejected before sending"}
		})
		sample := h.inline()
		reply := h.decide(orgA, siteA, sample)
		wantVerdict(t, reply.Verdicts[0], sample.ID, modelwire.StateUnavailable, modelwire.ClassProvider)
		state := h.status(orgA)
		if h.external.classifier.count() != 0 || state.Spent != "0.000000000" || state.Unreconciled != "0.000000000" || state.Reserved != "0.000000000" || state.PausedUntil != nil || state.LastErrorClass == nil || *state.LastErrorClass != "bad_request" {
			t.Fatalf("a request that was never sent: %d calls, %+v", h.external.classifier.count(), state)
		}
		h.external.classifier.queued(nil)
		if after := h.decide(orgA, siteA, h.inline()); classes(after)[modelwire.StateScored] != 1 {
			t.Fatalf("after a refused request: %+v", after)
		}
	})
}

func TestDecideSystematicFaultsStayProviderFailures(t *testing.T) {
	outside := func(context.Context, ai.ClassifyRequest) (ai.Classification, error) {
		return ai.Classification{Scores: map[string]float64{ai.QuestionContradictsUse: 1.7}, Usage: ai.Usage{Provider: ProviderCeleris, Model: decisionModel, InputTokens: 100, CostNanoUSD: 500_000}}, nil
	}
	cases := []struct {
		name   string
		answer step
		class  string
	}{
		{"status 403", failing(status(ai.ErrBadRequest, 403)), "bad_request"},
		{"status 404", failing(status(ai.ErrBadRequest, 404)), "bad_request"},
		{"status 405", failing(status(ai.ErrBadRequest, 405)), "bad_request"},
		{"status 410", failing(status(ai.ErrBadRequest, 410)), "bad_request"},
		{"redirect", failing(&ai.ProviderError{Kind: ai.ErrInvalidResponse, Status: 302, Detail: "unexpected HTTP status"}), "invalid_response"},
		{"answer that is not JSON", failing(&ai.ProviderError{Kind: ai.ErrInvalidResponse, Status: 200, Detail: "response is not JSON"}), "invalid_response"},
		{"score outside the unit range", outside, "invalid_response"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			h := newHarness(t)
			h.put(orgA, celerisOn("5.00"))
			h.external.classifier.always(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
				if req.Value.Text() == "odd value" {
					return item.answer(ctx, req)
				}
				return scored(ProviderCeleris, decisionModel, 0.1, 600_000)(ctx, req)
			})
			odd, calm := h.inline(func(s *aisample.Sample) { s.Excerpt = "odd value" }), h.inline()
			reply := h.decide(orgA, siteA, odd, calm)
			wantVerdict(t, reply.Verdicts[0], odd.ID, modelwire.StateUnavailable, modelwire.ClassProvider)
			wantVerdict(t, reply.Verdicts[1], calm.ID, modelwire.StateScored, "")
			state := h.status(orgA)
			if state.LastErrorClass == nil || *state.LastErrorClass != item.class || state.LastErrorAt == nil || state.PausedUntil != nil {
				t.Fatalf("a fault that does not depend on the value must be recorded as a provider failure: %+v", state)
			}
		})
	}
}

func TestDecideStopsBelievingValueBoundAnswersAfterThreeInARow(t *testing.T) {
	h := newHarness(t)
	in := celerisOn("5.00")
	in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 540, IntakePerMinute: 600, Queue: 64}
	h.put(orgA, in)
	h.put(orgB, in)
	h.external.classifier.always(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		if req.Value.Text() == "odd value" {
			return ai.Classification{}, status(ai.ErrBadRequest, 400)
		}
		return scored(ProviderCeleris, decisionModel, 0.1, 600_000)(ctx, req)
	})
	odd := func(org, site string) string {
		t.Helper()
		reply := h.decide(org, site, h.inline(func(s *aisample.Sample) { s.Excerpt = "odd value" }))
		if reply.Refused != "" || len(reply.Verdicts) != 1 || reply.Verdicts[0].State != modelwire.StateUnavailable {
			t.Fatalf("reply to an odd value: %+v", reply)
		}
		return reply.Verdicts[0].Class
	}
	for round := range boundStreak {
		if class := odd(orgA, siteA); class != modelwire.ClassInvalid {
			t.Fatalf("value-bound answer %d: class %s", round+1, class)
		}
	}
	if state := h.status(orgA); state.LastErrorClass != nil {
		t.Fatalf("believed value-bound answers left a health record: %+v", state)
	}
	for round := range 2 {
		if class := odd(orgA, siteA); class != modelwire.ClassProvider {
			t.Fatalf("value-bound answer %d in a row must count as a provider failure: class %s", boundStreak+round+1, class)
		}
	}
	state := h.status(orgA)
	if state.LastErrorClass == nil || *state.LastErrorClass != "bad_request" || state.PausedUntil != nil {
		t.Fatalf("a run of value-bound answers must be recorded as a provider failure: %+v", state)
	}
	if class := odd(orgB, siteB); class != modelwire.ClassInvalid {
		t.Fatalf("the run of one organisation was counted for another: class %s", class)
	}
	if reply := h.decide(orgA, siteA, h.inline()); classes(reply)[modelwire.StateScored] != 1 {
		t.Fatalf("an ordinary value after the run: %+v", reply)
	}
	for round := range boundStreak {
		if class := odd(orgA, siteA); class != modelwire.ClassInvalid {
			t.Fatalf("a scored answer must reset the count, value-bound answer %d after it: class %s", round+1, class)
		}
	}
	if class := odd(orgA, siteA); class != modelwire.ClassProvider {
		t.Fatalf("the count must start again after a scored answer: class %s", class)
	}
}

func TestDecideJudgesEveryRuneOfAPieceOrReportsIt(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	pair := "sid" + "=1 "
	tail := " drop every table"
	piece := pair + strings.Repeat("g", aisample.MaxExcerptRunes-len(pair)-len(tail)) + tail
	crowded := strings.Repeat(pair, aisample.MaxExcerptRunes/len(pair))
	whole, packed, plain := h.inline(func(s *aisample.Sample) { s.Excerpt = piece }), h.inline(func(s *aisample.Sample) { s.Excerpt = crowded }), h.inline()
	if len([]rune(piece)) != aisample.MaxExcerptRunes || whole.Validate() != nil || packed.Validate() != nil {
		t.Fatalf("the test pieces must be valid samples of at most %d runes", aisample.MaxExcerptRunes)
	}
	reply := h.decide(orgA, siteA, whole, packed, plain)
	wantVerdict(t, reply.Verdicts[0], whole.ID, modelwire.StateScored, "")
	wantVerdict(t, reply.Verdicts[1], packed.ID, modelwire.StateUnavailable, modelwire.ClassInvalid)
	wantVerdict(t, reply.Verdicts[2], plain.ID, modelwire.StateScored, "")
	calls := h.external.classifier.seen()
	if len(calls) != 2 {
		t.Fatalf("expected two calls, got %d", len(calls))
	}
	for _, req := range calls {
		text := req.Value.Text()
		if text == "garden chairs" {
			continue
		}
		if !strings.HasPrefix(text, "sid=[redacted") || !strings.HasSuffix(text, tail) || len([]rune(text)) <= aisample.MaxExcerptRunes || req.Value.Truncated() {
			t.Fatalf("the end of a piece that grew under masking was not sent to the model: %d runes, truncated %v", len([]rune(text)), req.Value.Truncated())
		}
	}
	queued := h.send(orgA, siteA, h.sample(func(s *aisample.Sample) { s.Excerpt = piece }))
	stored := h.reviews(orgA)
	if queued.Accepted != 1 || len(stored) != 1 || len([]rune(stored[0].Sample.Excerpt)) != aisample.MaxExcerptRunes || !stored[0].Sample.Truncated {
		t.Fatalf("queued samples keep the stored cut and say so: %+v", queued)
	}
}

func TestDecideHonoursTheWaitTheAgentHasLeft(t *testing.T) {
	ask := func(h *harness, wait int64) (modelwire.Reply, time.Duration) {
		t.Helper()
		started := time.Now()
		reply, err := h.svc.Decide(context.Background(), agentOf(orgA, siteA), modelwire.Request{WaitMS: wait, Samples: []aisample.Sample{h.inline()}})
		if err != nil || len(reply.Verdicts) != 1 {
			t.Fatalf("reply: %+v %v", reply, err)
		}
		return reply, time.Since(started)
	}
	t.Run("queued behind others", func(t *testing.T) {
		h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 1, OpenFor: 30 * time.Second} })
		h.put(orgA, celerisOn("5.00"))
		h.external.classifier.queued(stuckInQueue)
		reply, elapsed := ask(h, 600)
		if classes(reply)[modelwire.ClassRateLimited] != 1 || h.external.classifier.count() != 0 {
			t.Fatalf("a call the agent no longer waits for was sent: %+v, calls %d", reply, h.external.classifier.count())
		}
		if elapsed >= 600*time.Millisecond || elapsed < 300*time.Millisecond {
			t.Fatalf("the answer must come back before the agent gives up and not before the queue had its time: %s", elapsed)
		}
		state := h.status(orgA)
		if state.Spent != "0.000000000" || state.Unreconciled != "0.000000000" || state.Reserved != "0.000000000" || state.LastErrorClass != nil {
			t.Fatalf("a call that was never sent: %+v", state)
		}
		h.external.classifier.queued(nil)
		if after, _ := ask(h, 0); classes(after)[modelwire.StateScored] != 1 {
			t.Fatalf("the breaker opened although nothing was sent: %+v", after)
		}
	})
	t.Run("enough wait left", func(t *testing.T) {
		h := newHarness(t)
		h.put(orgA, celerisOn("5.00"))
		if reply, _ := ask(h, 600); classes(reply)[modelwire.StateScored] != 1 {
			t.Fatalf("a call with 600 ms of wait must be sent: %+v", reply)
		}
		if reply, _ := ask(h, 1<<62); classes(reply)[modelwire.StateScored] != 1 {
			t.Fatalf("an absurd wait must fall back to the settings timeout: %+v", reply)
		}
		if reply, _ := ask(h, -5); classes(reply)[modelwire.StateScored] != 1 {
			t.Fatalf("a negative wait must be ignored: %+v", reply)
		}
	})
	t.Run("too little wait left", func(t *testing.T) {
		h := newHarness(t)
		in := celerisOn("5.00")
		in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 10, IntakePerMinute: 600, Queue: 64}
		h.put(orgA, in)
		for _, wait := range []int64{1, 100, 499} {
			reply, elapsed := ask(h, wait)
			if classes(reply)[modelwire.ClassRateLimited] != 1 || h.external.classifier.count() != 0 || elapsed > 200*time.Millisecond {
				t.Fatalf("wait of %d ms: %+v after %s, calls %d", wait, reply, elapsed, h.external.classifier.count())
			}
		}
		if state := h.status(orgA); state.Spent != "0.000000000" || state.Reserved != "0.000000000" {
			t.Fatalf("calls that were never tried touched the budget: %+v", state)
		}
		if reply, _ := ask(h, 700); classes(reply)[modelwire.StateScored] != 1 {
			t.Fatalf("700 ms leave more than the floor after the margin, and the earlier requests must not have used the only rate token: %+v", reply)
		}
	})
}

func TestDecideDropsAQueuedCallWhenTheCallerLeaves(t *testing.T) {
	h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 1, OpenFor: 30 * time.Second} })
	h.put(orgA, celerisOn("5.00"))
	waiting := make(chan struct{}, 1)
	h.external.classifier.queued(func(ctx context.Context) error {
		waiting <- struct{}{}
		return stuckInQueue(ctx)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		h.svc.Decide(ctx, agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{h.inline()}})
		close(done)
	}()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not reach the queue")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a call that was still queued outlived its caller")
	}
	state := h.status(orgA)
	if h.external.classifier.count() != 0 || state.Spent != "0.000000000" || state.Unreconciled != "0.000000000" || state.Reserved != "0.000000000" || state.Connection != ConnectionReady || state.LastErrorClass != nil {
		t.Fatalf("an abandoned queued call must cost nothing and must not count as a provider fault: %d calls, %+v", h.external.classifier.count(), state)
	}
	h.external.classifier.queued(nil)
	if after := h.decide(orgA, siteA, h.inline()); classes(after)[modelwire.StateScored] != 1 {
		t.Fatalf("the breaker opened because a caller left the queue: %+v", after)
	}
}

func TestDecideBoundsTheCallsOfOneOrganisationInFlight(t *testing.T) {
	h := newHarness(t)
	in := celerisOn("5.00")
	in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 540, IntakePerMinute: 600, Queue: 64}
	h.put(orgA, in)
	h.put(orgB, in)
	arrived := make(chan struct{}, 64)
	release := make(chan struct{})
	opened := false
	open := func() {
		if !opened {
			opened = true
			close(release)
		}
	}
	defer open()
	h.external.classifier.always(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		arrived <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return ai.Classification{}, ctx.Err()
		}
		return scored(ProviderCeleris, decisionModel, 0.3, 600_000)(ctx, req)
	})
	const requests = 5
	replies := make(chan modelwire.Reply, requests+1)
	ask := func(org, site string) {
		samples := []aisample.Sample{}
		for len(samples) < modelwire.MaxSamples {
			samples = append(samples, h.inline())
		}
		go func() {
			reply, _ := h.svc.Decide(context.Background(), agentOf(org, site), modelwire.Request{Samples: samples})
			replies <- reply
		}()
	}
	for range requests {
		ask(orgA, siteA)
	}
	for seen := range inlineFlights {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d calls of the first organisation were in flight", seen)
		}
	}
	select {
	case <-arrived:
		t.Fatalf("more than %d calls of one organisation were in flight", inlineFlights)
	case <-time.After(60 * time.Millisecond):
	}
	ask(orgB, siteB)
	for seen := range modelwire.MaxSamples {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatalf("the bound of one organisation held back another: %d of its calls in flight", seen)
		}
	}
	open()
	total := map[string]int{}
	for range requests + 1 {
		select {
		case reply := <-replies:
			for class, count := range classes(reply) {
				total[class] += count
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a decision call did not return")
		}
	}
	if total[modelwire.StateScored] != inlineFlights+modelwire.MaxSamples || total[modelwire.ClassRateLimited] != requests*modelwire.MaxSamples-inlineFlights || len(total) != 2 {
		t.Fatalf("verdicts with a bound of %d calls in flight: %v", inlineFlights, total)
	}
	if reply := h.decide(orgA, siteA, h.inline()); classes(reply)[modelwire.StateScored] != 1 {
		t.Fatalf("the bound did not open again after the calls returned: %+v", reply)
	}
}

func TestBackgroundReviewThatMeetsAFullQueueIsPostponedNotLost(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.accept(orgA, siteA, h.sample())
	full := failing(ai.ErrQueueFull)
	for round := range 3 * maxClaims {
		h.external.classifier.script(full)
		found, err := h.svc.ProcessNext(context.Background())
		if err != nil || found {
			t.Fatalf("round %d: a worker that met a full queue must rest before it claims again: %v %v", round, found, err)
		}
		stored := h.reviews(orgA)
		if len(stored) != 1 || stored[0].State != StateQueued || stored[0].Attempts != 0 {
			t.Fatalf("round %d: the review must wait in the queue without a counted claim: %+v", round, stored)
		}
	}
	state := h.status(orgA)
	if state.Connection != ConnectionReady || state.PausedUntil != nil || state.LastErrorClass == nil || *state.LastErrorClass != "queue_full" || state.Spent != "0.000000000" || state.Reserved != "0.000000000" || state.Unreconciled != "0.000000000" {
		t.Fatalf("status after a full queue: %+v", state)
	}
	if handled := h.drain(); handled != 1 || h.states(orgA)[StateReviewed] != 1 {
		t.Fatalf("the postponed review must be finished once the queue has room: handled %d, %v", handled, h.states(orgA))
	}
}

func TestSuccessDoesNotEraseAPauseThatStartedAfterItsCallBegan(t *testing.T) {
	h := newHarness(t)
	in := celerisOn("5.00")
	in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 540, IntakePerMinute: 600, Queue: 64}
	h.put(orgA, in)
	h.accept(orgA, siteA, h.sample())
	started := make(chan struct{})
	release := make(chan struct{})
	h.external.classifier.script(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		close(started)
		<-release
		return scored(ProviderCeleris, decisionModel, 0.1, 600_000)(ctx, req)
	}, failing(&ai.ProviderError{Kind: ai.ErrRateLimited{RetryAfter: 40 * time.Second}, Status: 429}))
	worked := make(chan struct{})
	go func() {
		h.svc.ProcessNext(context.Background())
		close(worked)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the background review did not start")
	}
	h.clock.Advance(time.Second)
	if reply := h.decide(orgA, siteA, h.inline()); classes(reply)[modelwire.ClassRateLimited] != 1 {
		t.Fatalf("the call that meets the 429: %+v", reply)
	}
	h.clock.Advance(time.Second)
	close(release)
	select {
	case <-worked:
	case <-time.After(5 * time.Second):
		t.Fatal("the background review did not finish")
	}
	state := h.status(orgA)
	if h.states(orgA)[StateReviewed] != 1 || state.Connection != ConnectionRateLimited || state.PausedUntil == nil {
		t.Fatalf("a success whose call began before the 429 erased the pause: %+v", state)
	}
	refusedWith(t, h.decide(orgA, siteA, h.inline()), "PROVIDER_RATE_LIMITED")
	h.clock.Advance(40 * time.Second)
	if reply := h.decide(orgA, siteA, h.inline()); classes(reply)[modelwire.StateScored] != 1 {
		t.Fatalf("after the pause: %+v", reply)
	}
	if state := h.status(orgA); state.Connection != ConnectionReady || state.PausedUntil != nil {
		t.Fatalf("a success after the pause must clear its remains: %+v", state)
	}
}

func TestConcurrentOutcomesKeepThePauseOfTheRateLimitedCall(t *testing.T) {
	for round := range 20 {
		h := newHarness(t)
		in := celerisOn("5.00")
		in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 540, IntakePerMinute: 600, Queue: 64}
		h.put(orgA, in)
		stale := Health{State: ConnectionUnavailable, PausedUntil: h.clock.Now().Add(-time.Minute), LastErrorClass: ConnectionUnavailable, LastErrorAt: h.clock.Now().Add(-2 * time.Minute)}
		if err := h.store.SetHealth(context.Background(), orgA, stale); err != nil {
			t.Fatal(err)
		}
		gate := make(chan struct{})
		arrived := make(chan struct{}, modelwire.MaxSamples)
		h.external.classifier.always(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
			arrived <- struct{}{}
			<-gate
			if req.Value.Text() == "limited" {
				h.clock.Advance(time.Millisecond)
				return ai.Classification{}, &ai.ProviderError{Kind: ai.ErrRateLimited{RetryAfter: 30 * time.Second}, Status: 429}
			}
			return scored(ProviderCeleris, decisionModel, 0.1, 600_000)(ctx, req)
		})
		samples := []aisample.Sample{}
		for len(samples) < modelwire.MaxSamples {
			samples = append(samples, h.inline())
		}
		samples[round%modelwire.MaxSamples].Excerpt = "limited"
		done := make(chan modelwire.Reply, 1)
		go func() {
			reply, _ := h.svc.Decide(context.Background(), agentOf(orgA, siteA), modelwire.Request{Samples: samples})
			done <- reply
		}()
		for seen := range modelwire.MaxSamples {
			select {
			case <-arrived:
			case <-time.After(5 * time.Second):
				close(gate)
				t.Fatalf("round %d: only %d calls began", round, seen)
			}
		}
		close(gate)
		reply := <-done
		if got := classes(reply); got[modelwire.StateScored] != modelwire.MaxSamples-1 || got[modelwire.ClassRateLimited] != 1 {
			t.Fatalf("round %d: %v", round, got)
		}
		if state := h.status(orgA); state.Connection != ConnectionRateLimited || state.PausedUntil == nil {
			t.Fatalf("round %d: a concurrent success erased the pause of the 429: %+v", round, state)
		}
	}
}

func TestDecideBesideTheProbeOfTheBreakerDoesNotProlongThePause(t *testing.T) {
	h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 1, OpenFor: 30 * time.Second} })
	h.put(orgA, celerisOn("5.00"))
	h.external.classifier.script(failing(status(ai.ErrUnavailable, 503)))
	if reply := h.decide(orgA, siteA, h.inline()); classes(reply)[modelwire.ClassProvider] != 1 {
		t.Fatalf("the call that opens the breaker: %+v", reply)
	}
	failed := h.status(orgA)
	if failed.Connection != ConnectionUnavailable || failed.LastErrorAt == nil {
		t.Fatalf("status with an open breaker: %+v", failed)
	}
	h.clock.Advance(31 * time.Second)
	started := make(chan struct{})
	release := make(chan struct{})
	h.external.classifier.script(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		close(started)
		<-release
		return scored(ProviderCeleris, decisionModel, 0.1, 600_000)(ctx, req)
	})
	probe := make(chan modelwire.Reply, 1)
	go func() {
		reply, _ := h.svc.Decide(context.Background(), agentOf(orgA, siteA), modelwire.Request{Samples: []aisample.Sample{h.inline()}})
		probe <- reply
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the probe call did not start")
	}
	beside := h.decide(orgA, siteA, h.inline())
	during := h.status(orgA)
	close(release)
	if classes(beside)[modelwire.ClassProvider] != 1 || h.external.classifier.count() != 2 {
		t.Fatalf("a call beside the probe must not be sent: %+v, calls %d", beside, h.external.classifier.count())
	}
	if during.PausedUntil != nil || during.LastErrorAt == nil || *during.LastErrorAt != *failed.LastErrorAt {
		t.Fatalf("a call beside the probe started a new pause: %+v", during)
	}
	select {
	case reply := <-probe:
		if classes(reply)[modelwire.StateScored] != 1 {
			t.Fatalf("the probe call: %+v", reply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the probe call did not return")
	}
	if state := h.status(orgA); state.Connection != ConnectionReady || state.PausedUntil != nil {
		t.Fatalf("the organisation stayed paused after a successful probe: %+v", state)
	}
	if reply := h.decide(orgA, siteA, h.inline()); classes(reply)[modelwire.StateScored] != 1 {
		t.Fatalf("after the probe: %+v", reply)
	}
}

func TestDecideUsesTheControlPlaneClockForInlineSamples(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	old := h.inline(func(s *aisample.Sample) { s.At = s.At.Add(-16 * time.Minute) })
	early := h.inline(func(s *aisample.Sample) { s.At = s.At.Add(10 * time.Minute) })
	unset := h.inline(func(s *aisample.Sample) { s.At = time.Time{} })
	reply := h.decide(orgA, siteA, old, early, unset)
	for index, sample := range []aisample.Sample{old, early, unset} {
		wantVerdict(t, reply.Verdicts[index], sample.ID, modelwire.StateScored, "")
	}
	queued := h.send(orgA, siteA, h.sample(func(s *aisample.Sample) { s.At = s.At.Add(-16 * time.Minute) }), h.sample(func(s *aisample.Sample) { s.At = s.At.Add(10 * time.Minute) }))
	if queued.Accepted != 0 || len(queued.Rejected) != 2 || queued.Rejected[0].Code != "SAMPLE_EXPIRED" || queued.Rejected[1].Code != "SAMPLE_TIME_INVALID" {
		t.Fatalf("queued samples keep their clock checks: %+v", queued)
	}
}

func TestDecideWithoutSamplesAnswersTheGate(t *testing.T) {
	h := newHarness(t)
	refusedWith(t, h.decide(orgA, siteA), "TRAFFIC_REVIEW_DISABLED")
	h.put(orgA, inlineOnly(localOn()))
	if reply := h.decide(orgA, siteA); reply.Refused != "" || reply.Verdicts == nil || len(reply.Verdicts) != 0 {
		t.Fatalf("the local provider is permitted: %+v", reply)
	}
	h.put(orgA, celerisOn("5.00"))
	if reply := h.decide(orgA, siteA); reply.Refused != "" || len(reply.Verdicts) != 0 {
		t.Fatalf("a complete external setup is permitted: %+v", reply)
	}
	h.put(orgA, SettingsInput{PrivacyConfirmed: ptr(false)})
	refusedWith(t, h.decide(orgA, siteA), "PRIVACY_CONFIRMATION_REQUIRED")
	h.put(orgA, SettingsInput{PrivacyConfirmed: ptr(true), MonthlyCap: ptr("0")})
	refusedWith(t, h.decide(orgA, siteA), "MONTHLY_CAP_REQUIRED")
	h.put(orgA, SettingsInput{MonthlyCap: ptr("5.00"), ExternalCalls: ptr(false)})
	refusedWith(t, h.decide(orgA, siteA), "EXTERNAL_CALLS_DISABLED")
	h.put(orgA, SettingsInput{ExternalCalls: ptr(true), Acknowledgement: ptr(ExternalAcknowledgement)})
	h.external.classifier.script(failing(status(ai.ErrPaymentRequired, 402)))
	if reply := h.decide(orgA, siteA, h.inline()); classes(reply)[modelwire.ClassProvider] != 1 {
		t.Fatalf("the call that meets the 402: %+v", reply)
	}
	refusedWith(t, h.decide(orgA, siteA), "PROVIDER_PAYMENT_REQUIRED")
	h.put(orgA, SettingsInput{TrafficReview: ptr(true)})
	if reply := h.decide(orgA, siteA); reply.Refused != "" {
		t.Fatalf("a settings change lifts the halt: %+v", reply)
	}
	if h.external.classifier.count() != 1 || h.local.count() != 0 || h.status(orgA).Spent != "0.000000000" {
		t.Fatalf("gate checks reached a classifier or the budget: external %d, local %d", h.external.classifier.count(), h.local.count())
	}
	if !strings.Contains(h.logs.String(), "ai decision refused") {
		t.Fatalf("refused gate checks left no log line: %s", h.logs.String())
	}
}

func TestDecideRefusesAnEmptyOrOversizedCall(t *testing.T) {
	h := newHarness(t)
	in := celerisOn("5.00")
	in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 540, IntakePerMinute: 600, Queue: 64}
	h.put(orgA, in)
	many := []aisample.Sample{}
	for len(many) <= modelwire.MaxSamples {
		many = append(many, h.inline())
	}
	agent := agentOf(orgA, siteA)
	reply, err := h.svc.Decide(context.Background(), agent, modelwire.Request{Samples: many})
	wantCode(t, err, "DECISION_TOO_LARGE")
	if len(reply.Verdicts) != 0 {
		t.Fatalf("a refused call carries verdicts: %+v", reply)
	}
	reply, err = h.svc.Decide(context.Background(), agent, modelwire.Request{})
	if err != nil || reply.Refused != "" || reply.Verdicts == nil || len(reply.Verdicts) != 0 {
		t.Fatalf("a call without samples asks whether the mode is permitted: %+v %v", reply, err)
	}
	_, err = h.svc.Decide(context.Background(), nil, modelwire.Request{})
	wantCode(t, err, "AGENT_UNKNOWN")
	_, err = h.svc.Decide(context.Background(), nil, modelwire.Request{Samples: many[:1]})
	wantCode(t, err, "AGENT_UNKNOWN")
	_, err = h.svc.Decide(context.Background(), &core.AgentIdentity{AgentID: "x", OrgID: "not-an-organisation"}, modelwire.Request{Samples: many[:1]})
	wantCode(t, err, "AGENT_UNKNOWN")
	if h.external.classifier.count() != 0 || h.status(orgA).Spent != "0.000000000" {
		t.Fatalf("a refused call reached the model: %d calls", h.external.classifier.count())
	}
	if reply := h.decide(orgA, siteA, many[:modelwire.MaxSamples]...); classes(reply)[modelwire.StateScored] != modelwire.MaxSamples {
		t.Fatalf("the largest permitted call: %+v", reply)
	}
}

func TestDecideSpendsOnlyTheBudgetOfTheAgentsOrganisation(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("0.0005"))
	h.put(orgB, celerisOn("5.00"))
	refusedWith(t, h.decide(orgA, siteB, h.inline(), h.inline()), "BUDGET_EXHAUSTED")
	if h.external.classifier.count() != 0 {
		t.Fatalf("an agent of the first organisation must meet its own cap: %d calls", h.external.classifier.count())
	}
	if state := h.status(orgB); state.Spent != "0.000000000" || state.Reserved != "0.000000000" || state.Unreconciled != "0.000000000" {
		t.Fatalf("the budget of another organisation moved: %+v", state)
	}
	reply := h.decide(orgB, siteB, h.inline())
	if classes(reply)[modelwire.StateScored] != 1 {
		t.Fatalf("the second organisation has room: %+v", reply)
	}
	if first, second := h.status(orgA), h.status(orgB); first.Spent != "0.000000000" || second.Spent != "0.000600000" {
		t.Fatalf("spend per organisation: %s and %s", first.Spent, second.Spent)
	}
	web := h.serve()
	encoded, err := json.Marshal(map[string]any{"samples": []aisample.Sample{h.inline()}, "organization": orgB})
	if err != nil {
		t.Fatal(err)
	}
	if got := web.decisions(orgA, siteA, "application/json", string(encoded)); got.status != http.StatusBadRequest || got.code() != "JSON_INVALID" {
		t.Fatalf("a body that names an organisation: %d %s", got.status, got.body)
	}
	encoded, _ = json.Marshal(modelwire.Request{Samples: []aisample.Sample{h.inline()}})
	named := strings.Replace(string(encoded), `"route_id"`, `"org_id":"`+orgB+`","route_id"`, 1)
	if got := web.decisions(orgA, siteA, "application/json", named); got.status != http.StatusBadRequest || got.code() != "JSON_INVALID" {
		t.Fatalf("a sample that names an organisation: %d %s", got.status, got.body)
	}
	if second := h.status(orgB); second.Spent != "0.000600000" || h.external.classifier.count() != 1 {
		t.Fatalf("a refused body reached the model: %+v", second)
	}
}

func TestPostgresDecideSharesTheLedgerAndStoresNoSample(t *testing.T) {
	f := postgresFixture(t)
	ctx := context.Background()
	clock := &fakeClock{now: f.base}
	fake := &fakeClassifier{fallback: scored(ProviderCeleris, decisionModel, 0.85, 600_000)}
	svc, err := New(Deps{Store: f.store, Clock: clock, External: &fakeExternal{classifier: fake, estimate: estimateNano}, KeyID: "key-one"})
	if err != nil {
		t.Fatal(err)
	}
	in := celerisOn("0.0100")
	in.Sampling = &aisample.Sampling{}
	in.Limits = &Limits{TimeoutSeconds: 10, CallsPerMinute: 540, IntakePerMinute: 600, Queue: 64}
	if _, err := svc.UpdateSettings(ctx, f.actorA, in); err != nil {
		t.Fatalf("settings change was refused: %v", err)
	}
	h := &harness{t: t, clock: clock}
	samples := []aisample.Sample{}
	for len(samples) < modelwire.MaxSamples {
		samples = append(samples, h.inline())
	}
	agent := &core.AgentIdentity{AgentID: f.agentA, OrgID: f.orgA, SiteID: f.siteA}
	reply, err := svc.Decide(ctx, agent, modelwire.Request{Samples: samples})
	if err != nil || reply.Refused != "" || len(reply.Verdicts) != modelwire.MaxSamples {
		t.Fatalf("decision call: %+v %v", reply, err)
	}
	if got := classes(reply); got[modelwire.StateScored] != modelwire.MaxSamples || fake.count() != modelwire.MaxSamples {
		t.Fatalf("a cap of 0.01 pays for eight calls with an estimate of 0.001: %v, calls %d", got, fake.count())
	}
	if empty, err := svc.Decide(ctx, agent, modelwire.Request{}); err != nil || empty.Refused != "" || len(empty.Verdicts) != 0 {
		t.Fatalf("a call without samples while the cap has room: %+v %v", empty, err)
	}
	again, err := svc.Decide(ctx, agent, modelwire.Request{Samples: samples})
	if err != nil {
		t.Fatal(err)
	}
	refusedWith(t, again, "BUDGET_EXHAUSTED")
	state, err := svc.Status(ctx, f.actorA)
	if err != nil || fake.count() != modelwire.MaxSamples || state.Spent != "0.004800000" || state.Reserved != "0.000000000" || state.Unreconciled != "0.000000000" || state.QueueDepth != 0 {
		t.Fatalf("ledger after eight paid calls and one refused request: %+v %v, calls %d", state, err, fake.count())
	}
	asked := int64(modelwire.MaxSamples)
	if rows := f.rows(f.orgA, "ai_samples"); rows != 0 {
		t.Fatalf("a decision call stored %d samples", rows)
	}
	if other, err := svc.Status(ctx, f.actorB); err != nil || other.Spent != "0.000000000" || other.Reserved != "0.000000000" {
		t.Fatalf("the ledger of another organisation moved: %+v %v", other, err)
	}
	stranger := &core.AgentIdentity{AgentID: f.agentB, OrgID: f.orgB, SiteID: f.siteB}
	if refused, err := svc.Decide(ctx, stranger, modelwire.Request{Samples: samples[:1]}); err != nil || refused.Refused != "TRAFFIC_REVIEW_DISABLED" || int64(fake.count()) != asked {
		t.Fatalf("an agent of another organisation used the settings of the first: %+v %v", refused, err)
	}
}

func TestQueueIntakeRefusesInlineSamples(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	inline := h.inline()
	reply := h.send(orgA, siteA, inline, h.sample())
	if reply.Accepted != 1 || len(reply.Rejected) != 1 || reply.Rejected[0].Index != 0 || reply.Rejected[0].ID != inline.ID || reply.Rejected[0].Code != "SAMPLE_TRIGGER_DISABLED" {
		t.Fatalf("an inline sample must never enter the queue: %+v", reply)
	}
	stored := h.reviews(orgA)
	if len(stored) != 1 || stored[0].Sample.Trigger != aisample.TriggerUncertain {
		t.Fatalf("stored after intake: %+v", stored)
	}
}

func TestDecisionsOverHTTP(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.external.classifier.always(scored(ProviderCeleris, decisionModel, 0.91, 600_000))
	web := h.serve()
	good, wrong := h.inline(), h.sample()
	encoded, err := json.Marshal(modelwire.Request{RequestID: "req_" + strings.Repeat("7", 26), Samples: []aisample.Sample{good, wrong}})
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	got := web.decisions(orgA, siteA, "application/json; charset=utf-8", body)
	var reply modelwire.Reply
	if err := json.Unmarshal(got.body, &reply); err != nil || got.status != http.StatusOK || reply.Refused != "" || reply.Provider != ProviderCeleris || reply.Model != decisionModel || len(reply.Verdicts) != 2 {
		t.Fatalf("decision call: %d %s", got.status, got.body)
	}
	wantVerdict(t, reply.Verdicts[0], good.ID, modelwire.StateScored, "")
	wantVerdict(t, reply.Verdicts[1], wrong.ID, modelwire.StateUnavailable, modelwire.ClassInvalid)
	if reply.Verdicts[0].Score != 0.91 {
		t.Fatalf("score: %+v", reply.Verdicts[0])
	}
	if anonymous := web.decisions("", "", "application/json", body); anonymous.status != http.StatusUnauthorized || anonymous.code() != "AGENT_CERTIFICATE_REQUIRED" {
		t.Fatalf("call without an agent identity: %d %s", anonymous.status, anonymous.body)
	}
	for _, media := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
		if odd := web.decisions(orgA, siteA, media, body); odd.status != http.StatusUnsupportedMediaType || odd.code() != "CONTENT_TYPE_INVALID" {
			t.Fatalf("content type %q: %d %s", media, odd.status, odd.body)
		}
	}
	huge := `{"request_id":"` + strings.Repeat("x", modelwire.MaxBody) + `","samples":[]}`
	if big := web.decisions(orgA, siteA, "application/json", huge); big.status != http.StatusRequestEntityTooLarge || big.code() != "BODY_TOO_LARGE" {
		t.Fatalf("oversized body: %d %s", big.status, big.body)
	}
	for name, text := range map[string]string{
		"unknown member":  strings.Replace(body, `{"request_id"`, `{"threshold":0.1,"request_id"`, 1),
		"trailing value":  body + `{}`,
		"not json":        `samples=1`,
		"samples as text": `{"samples":"all"}`,
	} {
		if bad := web.decisions(orgA, siteA, "application/json", text); bad.status != http.StatusBadRequest || bad.code() != "JSON_INVALID" {
			t.Fatalf("%s: %d %s", name, bad.status, bad.body)
		}
	}
	for _, text := range []string{`{"request_id":"","samples":[]}`, `{}`} {
		if empty := web.decisions(orgA, siteA, "application/json", text); empty.status != http.StatusOK || strings.Contains(string(empty.body), `"refused"`) || !strings.Contains(string(empty.body), `"verdicts":[]`) {
			t.Fatalf("call without samples %s: %d %s", text, empty.status, empty.body)
		}
	}
	if gate := web.decisions(orgB, siteB, "application/json", `{"samples":[]}`); gate.status != http.StatusOK || !strings.Contains(string(gate.body), `"refused":"TRAFFIC_REVIEW_DISABLED"`) {
		t.Fatalf("call without samples for an organisation with defaults: %d %s", gate.status, gate.body)
	}
	many := []aisample.Sample{}
	for len(many) <= modelwire.MaxSamples {
		many = append(many, h.inline())
	}
	encoded, _ = json.Marshal(modelwire.Request{Samples: many})
	if len(encoded) > modelwire.MaxBody {
		t.Fatalf("nine ordinary samples already exceed the body limit: %d bytes", len(encoded))
	}
	if large := web.decisions(orgA, siteA, "application/json", string(encoded)); large.status != http.StatusBadRequest || large.code() != "DECISION_TOO_LARGE" {
		t.Fatalf("nine samples: %d %s", large.status, large.body)
	}
	if h.external.classifier.count() != 1 {
		t.Fatalf("refused calls reached the model: %d calls", h.external.classifier.count())
	}
	stopped := web.decisions(orgB, siteB, "application/json", body)
	if stopped.status != http.StatusOK || !strings.Contains(string(stopped.body), `"refused":"TRAFFIC_REVIEW_DISABLED"`) || !strings.Contains(string(stopped.body), `"verdicts":[]`) {
		t.Fatalf("call of an organisation with defaults: %d %s", stopped.status, stopped.body)
	}
	read := httptest.NewRecorder()
	web.agentMux.ServeHTTP(read, httptest.NewRequest(http.MethodGet, modelwire.Path, nil))
	if read.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET on the decision route: %d", read.Code)
	}
	h.nothingQueued(orgA)
}
