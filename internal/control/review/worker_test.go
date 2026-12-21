package review

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/local"
	"wafcore/internal/aisample"
)

func TestExpiredSamplesAreNeverSent(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.accept(orgA, siteA, h.sample(), h.sample())
	h.clock.Advance(15*time.Minute + time.Second)
	fresh := h.sample()
	h.accept(orgA, siteA, fresh)
	if handled := h.drain(); handled != 3 {
		t.Fatalf("worker handled %d samples", handled)
	}
	states := h.states(orgA)
	if states[StateExpired] != 2 || states[StateReviewed] != 1 {
		t.Fatalf("states after expiry: %v", states)
	}
	calls := h.external.classifier.seen()
	if len(calls) != 1 || h.local.count() != 0 {
		t.Fatalf("expired samples reached a classifier: external %d local %d", len(calls), h.local.count())
	}
	for _, review := range h.reviews(orgA) {
		if review.State == StateExpired && (review.ID == fresh.ID || review.CostNanoUSD != 0 || review.FinishedAt.IsZero()) {
			t.Fatalf("expired review: %+v", review)
		}
	}
}

func TestLocalReviewRecordsScoresAndZeroCost(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.accept(orgA, siteA, h.sample(), h.sample(func(s *aisample.Sample) { s.Excerpt = "<script>alert(1)</script>" }))
	h.drain()
	if h.local.count() != 2 || h.external.classifier.count() != 0 {
		t.Fatalf("local provider must be the only classifier: local %d external %d", h.local.count(), h.external.classifier.count())
	}
	for _, review := range h.reviews(orgA) {
		score, present := review.Scores[ai.QuestionContradictsUse]
		if review.State != StateReviewed || !present || review.Provider != local.ProviderName || review.Model != local.ModelName || review.CostNanoUSD != 0 {
			t.Fatalf("local review: %+v", review)
		}
		if strings.Contains(review.Sample.Excerpt, "script") != (score > 0.5) {
			t.Fatalf("score %v does not match excerpt %q", score, review.Sample.Excerpt)
		}
	}
	state := h.status(orgA)
	if state.Connection != ConnectionLocal || state.Spent != "0.000000000" || state.Reserved != "0.000000000" || state.Reviews[StateReviewed] != 2 || state.QueueDepth != 0 {
		t.Fatalf("status after local reviews: %+v", state)
	}
}

func TestLocalProviderIgnoresAClaimedCost(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.local.always(scored(local.ProviderName, local.ModelName, 0.1, 9_000_000))
	h.accept(orgA, siteA, h.sample())
	h.drain()
	review := h.reviews(orgA)[0]
	if review.State != StateReviewed || review.CostNanoUSD != 0 || h.status(orgA).Spent != "0.000000000" {
		t.Fatalf("a local review must record zero cost: %+v", review)
	}
}

func TestClassifierReceivesOutlineAndMaskedExcerptOnly(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.accept(orgA, siteA, h.sample(func(s *aisample.Sample) {
		s.Field = aisample.Field{Name: "note", Location: "body", Type: "string", Length: 2_000_000, Purpose: "Delivery note for the courier"}
		s.Excerpt = "leave at the door"
		s.Truncated = true
		s.Outline = aisample.Outline{
			Method: "POST", Route: "/orders/{id}/note", BodyKind: "multipart", BodyBytes: 2_100_000, Action: "block", Reason: "NOTE_LENGTH",
			Params: []aisample.Shape{{Name: "note", Location: "body", Type: "string", Length: 2_000_000}, {Name: "id", Location: "path", Type: "uuid", Length: 36}},
			Files:  []aisample.FileShape{{Field: "photo", Extension: "png", DeclaredType: "image/png", DetectedType: "image/jpeg", Size: 2_000_000}},
		}
	}))
	h.drain()
	calls := h.external.classifier.seen()
	if len(calls) != 1 {
		t.Fatalf("expected one call, got %d", len(calls))
	}
	req := calls[0]
	if err := ai.ValidateClassifyRequest(req); err != nil {
		t.Fatalf("request does not pass the shared validation: %v", err)
	}
	if req.Endpoint.Method != "POST" || req.Endpoint.Path != "/orders/{id}/note" || req.Endpoint.PolicyID != "search-v1" {
		t.Fatalf("endpoint context: %+v", req.Endpoint)
	}
	for _, expected := range []string{"block", "NOTE_LENGTH", "note", "id", "uuid", "photo", "png", "image/jpeg", "2000000", "multipart"} {
		if !strings.Contains(req.Endpoint.Purpose, expected) {
			t.Fatalf("outline summary lacks %q: %s", expected, req.Endpoint.Purpose)
		}
	}
	if req.Field.Name != "note" || req.Field.Location != ai.LocationForm || req.Field.Type != ai.TypeString || !strings.Contains(req.Field.Description, "Delivery note for the courier") {
		t.Fatalf("field context: %+v", req.Field)
	}
	if req.Value.Text() != "leave at the door" || req.Value.Field() != "note" {
		t.Fatalf("value: %q for %q", req.Value.Text(), req.Value.Field())
	}
	if len(req.Questions) != 1 || req.Questions[0].Name != ai.QuestionContradictsUse {
		t.Fatalf("default questions were not used: %+v", req.Questions)
	}
	for _, question := range req.Questions {
		if strings.Contains(question.Statement+question.WhenTrue+question.WhenFalse, "leave at the door") {
			t.Fatal("field text was placed into the instructions")
		}
	}
}

func TestBudgetIsNeverExceededByConcurrentWorkers(t *testing.T) {
	h := newHarness(t)
	in := celerisOn("0.01")
	in.Limits = &Limits{TimeoutSeconds: 5, CallsPerMinute: 540, IntakePerMinute: 1000, Queue: 1000}
	h.put(orgA, in)
	const total, cost = 60, int64(700_000)
	h.external.classifier.always(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		time.Sleep(time.Millisecond)
		return scored(ProviderCeleris, decisionModel, 0.1, cost)(ctx, req)
	})
	for sent := 0; sent < total; sent += 30 {
		batch := []aisample.Sample{}
		for len(batch) < 30 {
			batch = append(batch, h.sample())
		}
		h.accept(orgA, siteA, batch...)
	}
	var wg sync.WaitGroup
	failures := make(chan error, 50)
	for worker := 0; worker < 50; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				found, err := h.svc.ProcessNext(context.Background())
				if err != nil {
					failures <- err
					return
				}
				if !found {
					return
				}
			}
		}()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("worker failed: %v", err)
	}
	limit := int64(10_000_000)
	budget, err := h.store.Budget(context.Background(), orgA, "2027-03", h.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	calls := int64(h.external.classifier.count())
	states := h.states(orgA)
	if budget.SpentNanoUSD+budget.UnreconciledNanoUSD > limit || budget.ReservedNanoUSD != 0 {
		t.Fatalf("budget exceeded or reservations left behind: %+v", budget)
	}
	if calls == 0 || calls*cost != budget.SpentNanoUSD || calls*cost > limit {
		t.Fatalf("%d calls at %d do not match the spend %d under the cap %d", calls, cost, budget.SpentNanoUSD, limit)
	}
	if int64(states[StateReviewed]) != calls || states[StateReviewed]+states[StateSkippedBudget] != total || states[StateSkippedBudget] == 0 {
		t.Fatalf("states %v with %d calls", states, calls)
	}
	var recorded int64
	for _, review := range h.reviews(orgA) {
		recorded += review.CostNanoUSD
		if review.State == StateSkippedBudget && (review.CostNanoUSD != 0 || review.ErrorClass != "budget") {
			t.Fatalf("skipped review: %+v", review)
		}
	}
	state := h.status(orgA)
	if recorded != budget.SpentNanoUSD || state.Spent != ai.FormatUSD(budget.SpentNanoUSD) || state.Cap != "0.010000000" {
		t.Fatalf("recorded cost %d, spend %d, status %+v", recorded, budget.SpentNanoUSD, state)
	}
}

func TestBudgetReservesTheEstimateBeforeTheCall(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("0.0015"))
	var during Budget
	h.external.classifier.always(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		during, _ = h.store.Budget(ctx, orgA, "2027-03", h.clock.Now())
		return scored(ProviderCeleris, decisionModel, 0.1, 400_000)(ctx, req)
	})
	h.accept(orgA, siteA, h.sample(), h.sample(), h.sample(), h.sample(), h.sample())
	h.drain()
	if during.ReservedNanoUSD != estimateNano {
		t.Fatalf("the estimate was not reserved during the call: %+v", during)
	}
	states := h.states(orgA)
	if states[StateReviewed] != 2 || states[StateSkippedBudget] != 3 || h.external.classifier.count() != 2 {
		t.Fatalf("a cap of 0.0015 with an estimate of 0.001 allows two calls: %v, %d calls", states, h.external.classifier.count())
	}
	if state := h.status(orgA); state.Spent != "0.000800000" || state.Reserved != "0.000000000" {
		t.Fatalf("status after settling: %+v", state)
	}
}

func TestUnauthorizedStopsCallingUntilSettingsChange(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.external.classifier.script(failing(status(ai.ErrUnauthorized, 401)))
	h.accept(orgA, siteA, h.sample(), h.sample(), h.sample())
	h.drain()
	if calls := h.external.classifier.count(); calls != 1 {
		t.Fatalf("calls after a 401: %d", calls)
	}
	states := h.states(orgA)
	if states[StateFailed] != 1 || states[StateSkippedProvider] != 2 {
		t.Fatalf("states after a 401: %v", states)
	}
	for _, review := range h.reviews(orgA) {
		if review.ErrorClass != "unauthorized" {
			t.Fatalf("error class after a 401: %+v", review)
		}
	}
	state := h.status(orgA)
	if state.Connection != ConnectionUnauthorized || state.LastErrorClass == nil || *state.LastErrorClass != "unauthorized" || state.LastErrorAt == nil || state.Spent != "0.000000000" {
		t.Fatalf("status after a 401: %+v", state)
	}
	reply := h.send(orgA, siteA, h.sample(), h.sample())
	if reply.Accepted != 2 || reply.Refused != "" || !reply.Sampling.Enabled {
		t.Fatalf("intake must keep accepting after a 401, the worker decides what happens to the samples: %+v", reply)
	}
	h.drain()
	if states := h.states(orgA); states[StateSkippedProvider] != 4 || h.external.classifier.count() != 1 {
		t.Fatalf("samples that arrive after a 401 must be skipped without a call: %v, %d calls", states, h.external.classifier.count())
	}
	result, err := h.svc.Test(context.Background(), member(orgA, "owner"))
	if err != nil || result.Outcome != "unauthorized" || h.external.classifier.count() != 1 {
		t.Fatalf("the test action must not call a halted provider: %+v %v, %d calls", result, err, h.external.classifier.count())
	}
	if h.resumed.Load() != 0 {
		t.Fatal("the provider client was resumed while the halt was in force")
	}
	h.put(orgA, SettingsInput{TrafficReview: ptr(true)})
	if state := h.status(orgA); state.Connection != ConnectionReady || h.resumed.Load() != 1 {
		t.Fatalf("a settings change must lift the halt and resume the provider client once: %+v, resumed %d", state, h.resumed.Load())
	}
	h.accept(orgA, siteA, h.sample())
	h.drain()
	if h.external.classifier.count() != 2 || h.states(orgA)[StateReviewed] != 1 {
		t.Fatalf("calls must resume after the settings change: %d calls, %v", h.external.classifier.count(), h.states(orgA))
	}
}

func TestANewKeyLiftsTheHalt(t *testing.T) {
	store := NewMemory()
	first := newHarness(t, func(deps *Deps) { deps.Store = store })
	first.store = store
	first.put(orgA, celerisOn("5.00"))
	first.external.classifier.script(failing(status(ai.ErrUnauthorized, 401)))
	first.accept(orgA, siteA, first.sample())
	first.drain()
	same := newHarness(t, func(deps *Deps) { deps.Store = store })
	same.store = store
	if state := same.status(orgA); state.Connection != ConnectionUnauthorized {
		t.Fatalf("a restart with the same key must stay halted: %+v", state)
	}
	next := newHarness(t, func(deps *Deps) { deps.Store, deps.KeyID = store, "key-two" })
	next.store = store
	if state := next.status(orgA); state.Connection != ConnectionReady {
		t.Fatalf("a new key must lift the halt: %+v", state)
	}
	next.accept(orgA, siteA, next.sample())
	next.drain()
	if next.external.classifier.count() != 1 {
		t.Fatalf("calls with the new key: %d", next.external.classifier.count())
	}
}

func TestPaymentRequiredStopsSpending(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.external.classifier.script(failing(status(ai.ErrPaymentRequired, 402)))
	h.accept(orgA, siteA, h.sample(), h.sample())
	h.drain()
	states := h.states(orgA)
	if h.external.classifier.count() != 1 || states[StateFailed] != 1 || states[StateSkippedProvider] != 1 {
		t.Fatalf("after a 402: %d calls, %v", h.external.classifier.count(), states)
	}
	state := h.status(orgA)
	if state.Connection != ConnectionPaymentRequired || state.Spent != "0.000000000" || state.Reserved != "0.000000000" || state.Unreconciled != "0.000000000" {
		t.Fatalf("status after a 402: %+v", state)
	}
}

func TestRateLimitWaitsForRetryAfter(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.external.classifier.script(failing(&ai.ProviderError{Kind: ai.ErrRateLimited{RetryAfter: 7 * time.Second}, Status: 429}))
	h.accept(orgA, siteA, h.sample())
	started := h.clock.Now()
	h.drain()
	if h.external.classifier.count() != 2 || h.states(orgA)[StateReviewed] != 1 {
		t.Fatalf("after one 429: %d calls, %v", h.external.classifier.count(), h.states(orgA))
	}
	if waited := h.clock.Now().Sub(started); waited < 7*time.Second {
		t.Fatalf("the worker waited %s, less than Retry-After", waited)
	}
	if state := h.status(orgA); state.Connection != ConnectionReady || state.Spent != "0.000600000" {
		t.Fatalf("status after recovery: %+v", state)
	}
}

func TestRepeatedRateLimitPausesTheOrganisation(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	limited := failing(&ai.ProviderError{Kind: ai.ErrRateLimited{RetryAfter: 20 * time.Second}, Status: 429})
	h.external.classifier.script(limited, limited, limited)
	h.accept(orgA, siteA, h.sample(), h.sample())
	h.drain()
	if h.external.classifier.count() != 3 {
		t.Fatalf("bounded retry made %d calls", h.external.classifier.count())
	}
	if states := h.states(orgA); states[StateQueued] != 2 {
		t.Fatalf("rate limited samples must stay queued: %v", states)
	}
	state := h.status(orgA)
	if state.Connection != ConnectionRateLimited || state.PausedUntil == nil || state.Spent != "0.000000000" {
		t.Fatalf("status while rate limited: %+v", state)
	}
	if handled := h.drain(); handled != 0 || h.external.classifier.count() != 3 {
		t.Fatalf("a paused organisation was called: handled %d, calls %d", handled, h.external.classifier.count())
	}
	h.put(orgA, SettingsInput{DraftAssist: ptr(true)})
	if handled := h.drain(); handled != 0 || h.external.classifier.count() != 3 || h.resumed.Load() != 0 {
		t.Fatalf("a settings change must not shorten the wait the provider asked for: handled %d, calls %d", handled, h.external.classifier.count())
	}
	h.clock.Advance(21 * time.Second)
	h.drain()
	if states := h.states(orgA); states[StateReviewed] != 2 || h.external.classifier.count() != 5 {
		t.Fatalf("after the pause: %v, %d calls", states, h.external.classifier.count())
	}
	if state := h.status(orgA); state.Connection != ConnectionReady {
		t.Fatalf("status after the pause: %+v", state)
	}
}

func TestServerErrorsUseBoundedRetryAndCircuitBreaker(t *testing.T) {
	h := newHarness(t, func(deps *Deps) { deps.Breaker = ai.BreakerConfig{FailureThreshold: 5, OpenFor: 30 * time.Second} })
	h.put(orgA, celerisOn("5.00"))
	down := failing(status(ai.ErrUnavailable, 503))
	h.external.classifier.script(down, down, down, down, down)
	h.accept(orgA, siteA, h.sample(), h.sample(), h.sample())
	h.drain()
	if calls := h.external.classifier.count(); calls != 5 {
		t.Fatalf("calls before the breaker opened: %d", calls)
	}
	states := h.states(orgA)
	if states[StateFailed] != 1 || states[StateQueued] != 2 {
		t.Fatalf("states with an open breaker: %v", states)
	}
	state := h.status(orgA)
	if state.Connection != ConnectionUnavailable || state.LastErrorClass == nil || *state.LastErrorClass != "unavailable" {
		t.Fatalf("status with an open breaker: %+v", state)
	}
	if handled := h.drain(); handled != 0 || h.external.classifier.count() != 5 {
		t.Fatalf("an open breaker let calls through: handled %d, calls %d", handled, h.external.classifier.count())
	}
	h.clock.Advance(31 * time.Second)
	h.drain()
	if states := h.states(orgA); states[StateReviewed] != 2 || h.external.classifier.count() != 7 {
		t.Fatalf("after the breaker closed: %v, %d calls", states, h.external.classifier.count())
	}
	for _, review := range h.reviews(orgA) {
		if review.State == StateFailed && review.ErrorClass != "unavailable" {
			t.Fatalf("failed review: %+v", review)
		}
	}
}

func TestUnknownChargeIsHeldAgainstTheCap(t *testing.T) {
	h := newHarness(t, func(deps *Deps) { deps.Retry = ai.RetryPolicy{MaxAttempts: 1} })
	h.put(orgA, celerisOn("0.0025"))
	h.external.classifier.script(failing(&ai.ProviderError{Kind: ai.ErrUnavailable, Detail: "call timed out", ChargeUnknown: true}))
	h.accept(orgA, siteA, h.sample(), h.sample(), h.sample())
	h.drain()
	state := h.status(orgA)
	if state.Unreconciled != "0.001000000" || state.Spent != "0.000600000" {
		t.Fatalf("an unknown charge must be held at the estimate: %+v", state)
	}
	if states := h.states(orgA); states[StateFailed] != 1 || states[StateReviewed] != 1 || states[StateSkippedBudget] != 1 {
		t.Fatalf("states: %v", states)
	}
}

func TestMalformedAnswerFailsTheReview(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.external.classifier.script(failing(&ai.ProviderError{Kind: ai.ErrInvalidResponse, Status: 200, Detail: "response is not JSON"}))
	h.accept(orgA, siteA, h.sample(), h.sample())
	h.drain()
	states := h.states(orgA)
	if h.external.classifier.count() != 2 || states[StateFailed] != 1 || states[StateReviewed] != 1 {
		t.Fatalf("after a malformed answer: %d calls, %v", h.external.classifier.count(), states)
	}
	for _, review := range h.reviews(orgA) {
		if review.State == StateFailed && (review.ErrorClass != "invalid_response" || len(review.Scores) != 0) {
			t.Fatalf("failed review: %+v", review)
		}
	}
	state := h.status(orgA)
	if state.Connection != ConnectionReady || state.LastErrorClass == nil || *state.LastErrorClass != "invalid_response" {
		t.Fatalf("status after a malformed answer: %+v", state)
	}
}

func TestScoresOutsideTheUnitRangeAreRefused(t *testing.T) {
	answers := map[string]map[string]float64{
		"above one":        {ai.QuestionContradictsUse: 1.7},
		"below zero":       {ai.QuestionContradictsUse: -0.1},
		"not a number":     {ai.QuestionContradictsUse: math.NaN()},
		"infinite":         {ai.QuestionContradictsUse: math.Inf(1)},
		"missing question": {},
		"other question":   {"something_else": 0.4},
		"extra question":   {ai.QuestionContradictsUse: 0.4, "something_else": 0.4},
	}
	for name, scores := range answers {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.put(orgA, celerisOn("5.00"))
			h.external.classifier.script(func(context.Context, ai.ClassifyRequest) (ai.Classification, error) {
				return ai.Classification{Scores: scores, Usage: ai.Usage{Provider: ProviderCeleris, Model: decisionModel, InputTokens: 100, CostNanoUSD: 500_000}}, nil
			})
			h.accept(orgA, siteA, h.sample())
			h.drain()
			review := h.reviews(orgA)[0]
			if review.State != StateFailed || review.ErrorClass != "invalid_response" || len(review.Scores) != 0 {
				t.Fatalf("review with a refused score: %+v", review)
			}
			if state := h.status(orgA); state.Spent != "0.000500000" {
				t.Fatalf("usage the provider charged must still be recorded: %+v", state)
			}
			if len(h.recommendations(orgA)) != 0 {
				t.Fatal("a refused answer produced a recommendation")
			}
		})
	}
}

func TestReviewStoresModelUsageCostAndLatency(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.accept(orgA, siteA, h.sample())
	h.drain()
	review := h.reviews(orgA)[0]
	if review.State != StateReviewed || review.Provider != ProviderCeleris || review.Model != decisionModel || review.InputTokens != 150 || review.OutputTokens != 4 || review.CostNanoUSD != 600_000 || review.LatencyMS != 180 {
		t.Fatalf("stored result: %+v", review)
	}
	if score := review.Scores[ai.QuestionContradictsUse]; score != 0.1 {
		t.Fatalf("stored score: %v", review.Scores)
	}
}

func TestPlantedSecretNeverReachesTheClassifierOrTheLogs(t *testing.T) {
	secret := "sk-" + strings.Repeat("t", 12) + strings.Repeat("9", 12)
	for _, provider := range []string{ProviderLocal, ProviderCeleris} {
		t.Run(provider, func(t *testing.T) {
			h := newHarness(t, func(deps *Deps) { deps.Thresholds.MinReviews = 2 })
			if provider == ProviderCeleris {
				h.put(orgA, celerisOn("5.00"))
			} else {
				h.put(orgA, localOn())
			}
			plant := func(s *aisample.Sample) { s.Excerpt = "call me, api_key=" + secret + " and " + secret + " again" }
			h.accept(orgA, siteA, h.sample(plant), h.sample(plant), h.sample(plant))
			h.drain()
			fake := h.local
			if provider == ProviderCeleris {
				fake = h.external.classifier
			}
			calls := fake.seen()
			if len(calls) != 3 {
				t.Fatalf("expected three calls, got %d", len(calls))
			}
			for _, req := range calls {
				sent := fmt.Sprintf("%+v|%+v|%s|%+v", req.Endpoint, req.Field, req.Value.Text(), req.Questions)
				if strings.Contains(sent, secret) {
					t.Fatalf("the secret reached the classifier: %s", sent)
				}
				if !strings.Contains(req.Value.Text(), "[redacted") {
					t.Fatalf("the excerpt was not masked: %q", req.Value.Text())
				}
			}
			if strings.Contains(h.logs.String(), secret) || strings.Contains(h.logs.String(), "call me") {
				t.Fatalf("log output carries sample text: %s", h.logs.String())
			}
			if h.logs.String() == "" {
				t.Fatal("the worker wrote no log lines, the log check proves nothing")
			}
			stored, err := json.Marshal(h.reviews(orgA))
			if err != nil || strings.Contains(string(stored), secret) {
				t.Fatalf("the store keeps the secret: %v", err)
			}
			page, err := h.svc.Samples(context.Background(), member(orgA, "owner"), SampleQuery{})
			listed, _ := json.Marshal(page)
			if err != nil || len(page.Items) != 3 || strings.Contains(string(listed), secret) {
				t.Fatalf("sample list: %d items, %v", len(page.Items), err)
			}
			recs := h.recommendations(orgA)
			shown, _ := json.Marshal(recs)
			if len(recs) != 1 || len(recs[0].Examples) == 0 || strings.Contains(string(shown), secret) {
				t.Fatalf("recommendation examples: %s", shown)
			}
			trail, _ := json.Marshal(h.store.AuditTrail(orgA))
			if strings.Contains(string(trail), secret) {
				t.Fatal("audit trail keeps the secret")
			}
		})
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	h := newHarness(t, func(deps *Deps) { deps.Poll = time.Millisecond })
	h.put(orgA, localOn())
	h.accept(orgA, siteA, h.sample(), h.sample())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		h.svc.Run(ctx, 2)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for h.states(orgA)[StateReviewed] != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("background workers did not review the queue: %v", h.states(orgA))
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("background workers did not stop")
	}
}

func TestKeyFingerprintIdentifiesAKeyWithoutRevealingIt(t *testing.T) {
	first := ai.NewSecret("ck_" + strings.Repeat("a", 20))
	second := ai.NewSecret("ck_" + strings.Repeat("b", 20))
	one, again, other := KeyFingerprint(first), KeyFingerprint(first), KeyFingerprint(second)
	if len(one) != 16 || one != again || one == other || strings.Contains(first.Reveal(), one) || strings.Contains(one, "ck_") {
		t.Fatalf("fingerprints: %q %q %q", one, again, other)
	}
	if KeyFingerprint(ai.NewSecret("")) != "" {
		t.Fatal("a missing key must have no fingerprint")
	}
}
