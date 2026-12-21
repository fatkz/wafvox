package review

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

func TestAbandonedReservationIsHeldAgainstTheCap(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()
	now := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	held, err := store.Reserve(ctx, orgA, "2027-03", 1000, 5000, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reserve(ctx, orgA, "2027-03", 4001, 5000, now, time.Minute); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("a reservation above the remaining cap was granted: %v", err)
	}
	if err := store.Settle(ctx, orgB, held, 1, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another organisation settled the reservation: %v", err)
	}
	later := now.Add(2 * time.Minute)
	budget, err := store.Budget(ctx, orgA, "2027-03", later)
	if err != nil || budget.UnreconciledNanoUSD != 1000 || budget.ReservedNanoUSD != 0 || budget.Used() != 1000 {
		t.Fatalf("an expired reservation must be held as unreconciled: %+v %v", budget, err)
	}
	if err := store.Settle(ctx, orgA, held, 400, 0); err != nil {
		t.Fatal(err)
	}
	budget, _ = store.Budget(ctx, orgA, "2027-03", later)
	if budget.SpentNanoUSD != 400 || budget.UnreconciledNanoUSD != 0 {
		t.Fatalf("a late settlement must replace the held amount: %+v", budget)
	}
	if err := store.Release(ctx, orgA, held); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a settled reservation was released again: %v", err)
	}
	if other, _ := store.Budget(ctx, orgB, "2027-03", later); other.Used() != 0 {
		t.Fatalf("budget of another organisation moved: %+v", other)
	}
}

func TestAbandonedClaimIsPickedUpAgainAndGivenUpEventually(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.accept(orgA, siteA, h.sample())
	ctx := context.Background()
	if job, err := h.store.Claim(ctx, h.clock.Now(), time.Minute, nil); err != nil || job == nil {
		t.Fatalf("claim failed: %v", err)
	}
	if handled := h.drain(); handled != 0 {
		t.Fatal("a leased sample was handed to a second worker")
	}
	h.clock.Advance(61 * time.Second)
	h.drain()
	if review := h.reviews(orgA)[0]; review.State != StateReviewed || review.Attempts != 2 {
		t.Fatalf("a sample whose worker vanished must be reviewed by the next one: %+v", review)
	}
	h.accept(orgA, siteA, h.sample())
	for round := 0; round < 5; round++ {
		if job, err := h.store.Claim(ctx, h.clock.Now(), time.Second, nil); err != nil || job == nil {
			t.Fatalf("claim %d failed: %v", round, err)
		}
		h.clock.Advance(2 * time.Second)
	}
	h.drain()
	if review := h.reviews(orgA)[0]; review.State != StateFailed || review.ErrorClass != "abandoned" || h.local.count() != 1 {
		t.Fatalf("a sample that keeps losing its worker must be given up: %+v, calls %d", review, h.local.count())
	}
}

func TestConcurrentApprovalsEditTheDraftOnce(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.02, 5, noteSample(210))
	id := h.recommendations(orgA)[0].ID
	var wg sync.WaitGroup
	codes := make(chan string, 20)
	for worker := 0; worker < 20; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.svc.Approve(context.Background(), member(orgA, core.RolePublisher), id)
			codes <- CodeOf(err)
		}()
	}
	wg.Wait()
	close(codes)
	approved := 0
	for code := range codes {
		switch code {
		case "":
			approved++
		case "RECOMMENDATION_BUSY", "RECOMMENDATION_CLOSED":
		default:
			t.Fatalf("unexpected refusal %q", code)
		}
	}
	applied, publishes := h.drafts.snapshot()
	if approved != 1 || len(applied) != 1 || publishes != 0 {
		t.Fatalf("approvals %d, draft edits %d, publishes %d", approved, len(applied), publishes)
	}
}

func TestQueuedSamplesAreDroppedWhenTheConsentIsWithdrawn(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.accept(orgA, siteA, h.sample(), h.sample())
	h.put(orgA, SettingsInput{TrafficReview: ptr(false)})
	h.drain()
	if states := h.states(orgA); states[StateSkippedProvider] != 2 || h.external.classifier.count() != 0 {
		t.Fatalf("samples queued before the consent was withdrawn were sent: %v, %d calls", states, h.external.classifier.count())
	}
	h.put(orgA, SettingsInput{TrafficReview: ptr(true)})
	h.accept(orgA, siteA, h.sample())
	h.put(orgA, SettingsInput{MonthlyCap: ptr("0")})
	h.drain()
	if states := h.states(orgA); states[StateSkippedProvider] != 3 || h.external.classifier.count() != 0 {
		t.Fatalf("a cap of zero must stop external calls: %v, %d calls", states, h.external.classifier.count())
	}
}

func TestLargeOutlineStaysInsideTheContextLimit(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.accept(orgA, siteA, h.sample(func(s *aisample.Sample) {
		s.Field = aisample.Field{Name: "amount", Location: "body", Type: "integer", Length: 3, Purpose: strings.Repeat("p", aisample.MaxPurposeRunes)}
		s.Excerpt = "120"
		s.Outline.Method, s.Outline.BodyKind, s.Outline.BodyBytes = "POST", "json", 4096
		s.Outline.Params = nil
		for index := 0; index < aisample.MaxParams; index++ {
			s.Outline.Params = append(s.Outline.Params, aisample.Shape{Name: strings.Repeat("n", 62) + string(rune('a'+index)), Location: "body", Type: "string", Length: 1_000_000})
		}
		for index := 0; index < aisample.MaxFiles; index++ {
			s.Outline.Files = append(s.Outline.Files, aisample.FileShape{Field: "upload" + string(rune('a'+index)), Extension: "pdf", DeclaredType: "application/pdf", DetectedType: "application/pdf", Size: 5_000_000})
		}
	}))
	h.drain()
	calls := h.external.classifier.seen()
	if len(calls) != 1 || h.states(orgA)[StateReviewed] != 1 {
		t.Fatalf("a sample with the largest outline must still be reviewed: %d calls, %v", len(calls), h.states(orgA))
	}
	req := calls[0]
	if err := ai.ValidateClassifyRequest(req); err != nil {
		t.Fatalf("request with the largest outline fails the shared validation: %v", err)
	}
	if utf8.RuneCountInString(req.Endpoint.Purpose) > 600 || !strings.Contains(req.Endpoint.Purpose, "more.") {
		t.Fatalf("outline summary is not bounded: %d runes: %s", utf8.RuneCountInString(req.Endpoint.Purpose), req.Endpoint.Purpose)
	}
	if req.Field.Type != ai.TypeInteger || req.Field.Location != ai.LocationJSON {
		t.Fatalf("field context: %+v", req.Field)
	}
}

func TestSlowProviderIsCutOffAndTheChargeIsHeld(t *testing.T) {
	h := newHarness(t, func(deps *Deps) { deps.Retry = ai.RetryPolicy{MaxAttempts: 1} })
	in := celerisOn("5.00")
	in.Limits = &Limits{TimeoutSeconds: 1, CallsPerMinute: 60, IntakePerMinute: 600, Queue: 100}
	h.put(orgA, in)
	h.external.classifier.script(func(ctx context.Context, _ ai.ClassifyRequest) (ai.Classification, error) {
		<-ctx.Done()
		return ai.Classification{}, ctx.Err()
	})
	h.accept(orgA, siteA, h.sample())
	started := time.Now()
	h.drain()
	if took := time.Since(started); took < 900*time.Millisecond || took > 5*time.Second {
		t.Fatalf("the call ran for %s with a timeout of one second", took)
	}
	review := h.reviews(orgA)[0]
	state := h.status(orgA)
	if review.State != StateFailed || review.ErrorClass != "unavailable" || state.Unreconciled != "0.001000000" || state.Spent != "0.000000000" {
		t.Fatalf("after a timeout: %+v, %+v", review, state)
	}
}

func TestCancelledWorkerPutsTheSampleBack(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	ctx, cancel := context.WithCancel(context.Background())
	h.external.classifier.script(func(inner context.Context, _ ai.ClassifyRequest) (ai.Classification, error) {
		cancel()
		<-inner.Done()
		return ai.Classification{}, inner.Err()
	})
	h.accept(orgA, siteA, h.sample())
	if found, err := h.svc.ProcessNext(ctx); err != nil || !found {
		t.Fatalf("worker step: %v %v", found, err)
	}
	if states := h.states(orgA); states[StateQueued] != 1 {
		t.Fatalf("a sample interrupted by shutdown must stay queued: %v", states)
	}
	h.drain()
	if states := h.states(orgA); states[StateReviewed] != 1 {
		t.Fatalf("the sample must be reviewed after the restart: %v", states)
	}
}

type brokenStore struct {
	Store
	detail string
}

func (b brokenStore) Settings(context.Context, string) (Settings, error) {
	return Settings{}, errors.New(b.detail)
}

func TestStoreFailureIsReportedWithoutDetail(t *testing.T) {
	detail := "failing row contains (garden chairs)"
	h := newHarness(t, func(deps *Deps) { deps.Store = brokenStore{Store: deps.Store, detail: detail} })
	web := h.serve()
	got := web.call(http.MethodGet, api+"/settings", orgA, core.RoleOwner, "")
	if got.status != http.StatusServiceUnavailable || got.code() != "STORE_UNAVAILABLE" {
		t.Fatalf("store failure: %d %s", got.status, got.body)
	}
	polled := web.agent(orgA, siteA, `{"samples":[]}`)
	if polled.status != http.StatusServiceUnavailable || polled.code() != "STORE_UNAVAILABLE" {
		t.Fatalf("store failure during intake: %d %s", polled.status, polled.body)
	}
	if strings.Contains(string(got.body)+string(polled.body)+h.logs.String(), "garden chairs") {
		t.Fatalf("store error text leaked: %s %s", got.body, h.logs.String())
	}
}

func TestServiceNeedsAStoreAndValidQuestions(t *testing.T) {
	if _, err := New(Deps{}); err == nil {
		t.Fatal("a service without a store was built")
	}
	if _, err := New(Deps{Store: NewMemory(), Questions: []ai.Question{{Name: "Bad Name", Statement: "x"}}}); err == nil {
		t.Fatal("a service with an invalid question was built")
	}
	if _, err := New(Deps{Store: NewMemory(), Thresholds: Thresholds{PlausibleAtMost: 0.9, ContradictsFrom: 0.5}}); err == nil {
		t.Fatal("a service with overlapping score bounds was built")
	}
	custom := []ai.Question{{Name: "looks_like_markup", Statement: "The text in state.value is markup."}}
	h := newHarness(t, func(deps *Deps) { deps.Questions = custom })
	h.put(orgA, celerisOn("5.00"))
	h.accept(orgA, siteA, h.sample())
	h.drain()
	review := h.reviews(orgA)[0]
	if _, present := review.Scores["looks_like_markup"]; !present || len(review.Scores) != 1 || review.State != StateReviewed {
		t.Fatalf("configured questions were not used: %+v", review)
	}
	if len(h.recommendations(orgA)) != 0 {
		t.Fatal("a review without the standard question produced a recommendation")
	}
}
