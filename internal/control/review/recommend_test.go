package review

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"wafcore/internal/ai/local"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

func noteSample(length int) func(*aisample.Sample) {
	return func(s *aisample.Sample) {
		s.RouteID = "order-note-v1"
		s.Field = aisample.Field{Name: "note", Location: "body", Type: "string", Length: length, Purpose: "Delivery note for the courier"}
		s.Excerpt = "please ring the bell twice, token=" + strings.Repeat("z", 30)
		s.Outline = aisample.Outline{Method: "POST", Route: "/orders/{id}/note", BodyKind: "json", BodyBytes: length + 20, Action: "block", Reason: "NOTE_LENGTH",
			Params: []aisample.Shape{{Name: "note", Location: "body", Type: "string", Length: length}}}
	}
}

func (h *harness) reviewed(org, site string, score float64, count int, mutate ...func(*aisample.Sample)) {
	h.t.Helper()
	h.local.always(scored(local.ProviderName, local.ModelName, score, 0))
	for index := 0; index < count; index++ {
		h.accept(org, site, h.sample(mutate...))
		h.clock.Advance(time.Second)
	}
	h.drain()
}

func TestRecommendationAppearsOnlyPastTheThresholds(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.05, 4)
	if found := h.recommendations(orgA); len(found) != 0 {
		t.Fatalf("four reviews are below the minimum of five: %+v", found)
	}
	h.reviewed(orgA, siteA, 0.05, 1)
	found := h.recommendations(orgA)
	if len(found) != 1 {
		t.Fatalf("five agreeing reviews must produce one recommendation, got %d", len(found))
	}
	rec := found[0]
	if rec.Kind != KindRuleMayBeTooStrict || rec.State != RecommendationOpen || rec.SiteID != siteA || rec.RouteID != "search-v1" || rec.Field != "q" || rec.Location != "query" || rec.Method != "GET" || rec.Route != "/search" {
		t.Fatalf("recommendation header: %+v", rec)
	}
	if rec.Model.Provider != local.ProviderName || rec.Model.Name != local.ModelName || rec.Model.Version != "0" {
		t.Fatalf("model reference: %+v", rec.Model)
	}
	numbers := rec.Evaluation
	if numbers.Reviews != 5 || numbers.Agreeing != 5 || numbers.SharePercent != 100 || numbers.MinReviews != 5 || numbers.MinSharePercent != 60 || numbers.MeanScore != 0.05 || numbers.MaxScore != 0.05 {
		t.Fatalf("evaluation numbers: %+v", numbers)
	}
	if numbers.WindowStart.IsZero() || !numbers.WindowEnd.After(numbers.WindowStart) {
		t.Fatalf("evaluation window: %+v", numbers)
	}
	if !strings.Contains(rec.ScoreNote, "not an attack probability") || !strings.Contains(rec.ScoreNote, "not a calibrated confidence") {
		t.Fatalf("score note: %q", rec.ScoreNote)
	}
	if len(rec.Examples) != 3 {
		t.Fatalf("expected three examples, got %d", len(rec.Examples))
	}
	if rec.ProposedChange.Available || rec.ProposedChange.Change != nil || rec.ProposedChange.Reason == "" {
		t.Fatalf("an allow verdict gives nothing to relax, the reason must say so: %+v", rec.ProposedChange)
	}
}

func TestRecommendationNeedsTheAgreeingShare(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.05, 2)
	h.reviewed(orgA, siteA, 0.5, 3)
	if found := h.recommendations(orgA); len(found) != 0 {
		t.Fatalf("two of five agreeing is below sixty percent: %+v", found)
	}
	h.reviewed(orgA, siteA, 0.05, 3)
	found := h.recommendations(orgA)
	if len(found) != 1 || found[0].Evaluation.Reviews != 8 || found[0].Evaluation.Agreeing != 5 || found[0].Evaluation.SharePercent != 62 {
		t.Fatalf("five of eight agreeing: %+v", found)
	}
}

func TestRecommendationCountsOnlyReviewsInsideTheWindow(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.05, 4)
	h.clock.Advance(8 * 24 * time.Hour)
	h.reviewed(orgA, siteA, 0.05, 4)
	if found := h.recommendations(orgA); len(found) != 0 {
		t.Fatalf("reviews older than the window were counted: %+v", found)
	}
	h.reviewed(orgA, siteA, 0.05, 1)
	if found := h.recommendations(orgA); len(found) != 1 || found[0].Evaluation.Reviews != 5 {
		t.Fatalf("five reviews inside the window: %+v", found)
	}
}

func TestRandomSamplesWithContradictionsProduceTheSecondKind(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	random := func(s *aisample.Sample) { s.Trigger = aisample.TriggerRandom }
	h.reviewed(orgA, siteA, 0.5, 5, random)
	h.reviewed(orgA, siteA, 0.05, 5)
	for _, rec := range h.recommendations(orgA) {
		if rec.Kind == KindFieldAcceptsContradiction {
			t.Fatalf("mid scores are not contradictions: %+v", rec)
		}
	}
	h.reviewed(orgA, siteA, 0.93, 9, random)
	var found *RecommendationView
	for _, rec := range h.recommendations(orgA) {
		if rec.Kind == KindFieldAcceptsContradiction {
			copied := rec
			found = &copied
		}
	}
	if found == nil {
		t.Fatalf("nine of fourteen random samples contradict, a recommendation is due: %+v", h.recommendations(orgA))
	}
	if found.Evaluation.Reviews != 14 || found.Evaluation.Agreeing != 9 || found.Evaluation.SharePercent != 64 || found.Evaluation.ScoreBound != 0.8 {
		t.Fatalf("evaluation numbers: %+v", found.Evaluation)
	}
	if found.ProposedChange.Available || found.ProposedChange.Reason != "tightening_needs_a_human_rule" {
		t.Fatalf("a tightening is never proposed automatically: %+v", found.ProposedChange)
	}
	for _, example := range found.Examples {
		if example.Score < 0.8 {
			t.Fatalf("examples must come from the agreeing reviews: %+v", example)
		}
	}
}

func TestRecommendationCarriesMaskedExamplesAndAProposal(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	for _, length := range []int{180, 260, 240, 199, 251, 233} {
		h.reviewed(orgA, siteA, 0.02, 1, noteSample(length))
	}
	found := h.recommendations(orgA)
	if len(found) != 1 {
		t.Fatalf("expected one recommendation, got %+v", found)
	}
	rec := found[0]
	if len(rec.Examples) != 3 {
		t.Fatalf("at most three examples are carried: %d", len(rec.Examples))
	}
	for _, example := range rec.Examples {
		if strings.Contains(example.Excerpt, strings.Repeat("z", 30)) || !strings.Contains(example.Excerpt, "[redacted:secret]") || example.SampleID == "" {
			t.Fatalf("example is not masked: %+v", example)
		}
	}
	change := rec.ProposedChange
	want := Proposal{Operation: OperationRaiseMaxLength, SiteID: siteA, RouteID: "order-note-v1", Location: "body", Field: "note", MaxLength: 260, ObservedReason: "NOTE_LENGTH"}
	if !change.Available || change.Change == nil || *change.Change != want || change.Reason != "" {
		t.Fatalf("proposal: %+v", change)
	}
}

func TestSecurityVerdictsAreNeverRelaxedAutomatically(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.02, 5, noteSample(120), func(s *aisample.Sample) { s.Outline.Reason = "SECURITY_XSS" })
	found := h.recommendations(orgA)
	if len(found) != 1 || found[0].ProposedChange.Available || found[0].ProposedChange.Reason != "no_automatic_change_for_this_verdict" {
		t.Fatalf("a security verdict must not get an automatic proposal: %+v", found)
	}
	_, err := h.svc.Approve(context.Background(), member(orgA, core.RoleOwner), found[0].ID)
	wantCode(t, err, "PROPOSAL_UNAVAILABLE")
	if applied, _ := h.drafts.snapshot(); len(applied) != 0 {
		t.Fatalf("an approval without a proposal reached the draft: %+v", applied)
	}
}

func TestApprovalEditsTheDraftExactlyOnceAndNeverPublishes(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.02, 5, noteSample(220))
	rec := h.recommendations(orgA)[0]
	ctx := context.Background()
	for _, actor := range []*core.Actor{member(orgA, core.RoleAnalyst), member(orgA, core.RoleReadOnly), member(orgA, "billing"), keyActor(orgA, core.PolicyRead, core.AuditRead)} {
		_, err := h.svc.Approve(ctx, actor, rec.ID)
		wantCode(t, err, "PERMISSION_DENIED")
	}
	h.drafts.err = ErrProposalNotApplicable
	_, err := h.svc.Approve(ctx, member(orgA, core.RoleDeveloper), rec.ID)
	wantCode(t, err, "PROPOSAL_NOT_APPLICABLE")
	h.drafts.err = errors.New("draft store is down")
	_, err = h.svc.Approve(ctx, member(orgA, core.RoleDeveloper), rec.ID)
	wantCode(t, err, "DRAFT_UNAVAILABLE")
	if still := h.recommendations(orgA)[0]; still.State != RecommendationOpen {
		t.Fatalf("a failed draft edit must leave the recommendation open: %+v", still)
	}
	h.drafts.err = nil
	approved, err := h.svc.Approve(ctx, member(orgA, core.RoleDeveloper), rec.ID)
	if err != nil {
		t.Fatalf("approval by a role holding policy.write failed: %v", err)
	}
	if approved.State != RecommendationApproved || approved.DecidedBy == nil || *approved.DecidedBy != userOne || approved.DecidedAt == nil || approved.DraftRevision == nil || *approved.DraftRevision != 1 {
		t.Fatalf("approved recommendation: %+v", approved)
	}
	_, err = h.svc.Approve(ctx, member(orgA, core.RoleOwner), rec.ID)
	wantCode(t, err, "RECOMMENDATION_CLOSED")
	_, err = h.svc.Dismiss(ctx, member(orgA, core.RoleOwner), rec.ID, "")
	wantCode(t, err, "RECOMMENDATION_CLOSED")
	applied, publishes := h.drafts.snapshot()
	if len(applied) != 1 || publishes != 0 {
		t.Fatalf("draft edits %d, publishes %d", len(applied), publishes)
	}
	if applied[0] != *rec.ProposedChange.Change || applied[0].SiteID != siteA {
		t.Fatalf("applied change differs from the proposal: %+v", applied[0])
	}
	trail := h.store.AuditTrail(orgA)
	last := trail[len(trail)-1]
	if last.Action != "ai.recommendation_approve" || last.TargetType != "ai_recommendation" || last.TargetID != rec.ID || last.ActorID != userOne {
		t.Fatalf("approval audit record: %+v", last)
	}
	encoded, _ := json.Marshal(last.Summary)
	for _, expected := range []string{`"draft_revision":1`, `"operation":"raise_max_length"`, `"route_id":"order-note-v1"`, `"max_length":220`} {
		if !strings.Contains(string(encoded), expected) {
			t.Fatalf("approval audit summary lacks %s: %s", expected, encoded)
		}
	}
}

func TestDraftEditorInterfaceCannotPublish(t *testing.T) {
	editor := reflect.TypeOf((*DraftEditor)(nil)).Elem()
	if editor.NumMethod() != 1 || editor.Method(0).Name != "Apply" {
		t.Fatalf("the draft interface must offer exactly one method named Apply, it has %d", editor.NumMethod())
	}
	service := reflect.TypeOf(&Service{})
	for index := 0; index < service.NumMethod(); index++ {
		name := strings.ToLower(service.Method(index).Name)
		for _, forbidden := range []string{"publish", "rollout", "connector", "restriction", "member", "block"} {
			if strings.Contains(name, forbidden) {
				t.Fatalf("service method %s reaches beyond review", service.Method(index).Name)
			}
		}
	}
}

func TestFeedbackAndDismissal(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.02, 5)
	rec := h.recommendations(orgA)[0]
	ctx := context.Background()
	_, err := h.svc.Feedback(ctx, member(orgA, core.RoleAnalyst), rec.ID, FeedbackInput{Verdict: "great"})
	wantCode(t, err, "FEEDBACK_INVALID")
	_, err = h.svc.Feedback(ctx, member(orgA, core.RoleAnalyst), rec.ID, FeedbackInput{Verdict: FeedbackUseful, Note: strings.Repeat("n", 251)})
	wantCode(t, err, "NOTE_INVALID")
	_, err = h.svc.Feedback(ctx, member(orgA, core.RoleReadOnly), rec.ID, FeedbackInput{Verdict: FeedbackUseful})
	wantCode(t, err, "PERMISSION_DENIED")
	noted, err := h.svc.Feedback(ctx, member(orgA, core.RoleAnalyst), rec.ID, FeedbackInput{Verdict: FeedbackNotUseful, Note: " search terms are free text "})
	if err != nil || noted.Feedback == nil || noted.Feedback.Verdict != FeedbackNotUseful || noted.Feedback.Note != "search terms are free text" || noted.Feedback.By != userOne || noted.State != RecommendationOpen {
		t.Fatalf("feedback: %+v %v", noted, err)
	}
	for _, role := range []string{core.RoleAnalyst, core.RoleDeveloper, core.RolePublisher} {
		_, err = h.svc.Dismiss(ctx, member(orgA, role), rec.ID, "")
		wantCode(t, err, "PERMISSION_DENIED")
	}
	dismissed, err := h.svc.Dismiss(ctx, member(orgA, core.RoleAdmin), rec.ID, "expected for this shop")
	if err != nil || dismissed.State != RecommendationDismissed || dismissed.DecisionNote != "expected for this shop" || dismissed.Feedback == nil {
		t.Fatalf("dismissal: %+v %v", dismissed, err)
	}
	actions := []string{}
	for _, record := range h.store.AuditTrail(orgA) {
		actions = append(actions, record.Action)
	}
	if joined := strings.Join(actions, ","); joined != "ai.settings_update,ai.recommendation_feedback,ai.recommendation_dismiss" {
		t.Fatalf("audit actions: %s", joined)
	}
	h.reviewed(orgA, siteA, 0.02, 4)
	open := 0
	for _, item := range h.recommendations(orgA) {
		if item.State == RecommendationOpen {
			open++
		}
	}
	if open != 0 {
		t.Fatal("a dismissed recommendation came back from reviews that predate enough new evidence")
	}
	h.reviewed(orgA, siteA, 0.02, 1)
	all := h.recommendations(orgA)
	if len(all) != 2 || all[0].State != RecommendationOpen || all[0].Evaluation.Reviews != 5 || all[1].State != RecommendationDismissed {
		t.Fatalf("five new reviews after the dismissal must open a fresh recommendation: %+v", all)
	}
	page, err := h.svc.Recommendations(ctx, member(orgA, core.RoleOwner), RecommendationQuery{State: RecommendationDismissed})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != rec.ID || !strings.Contains(page.Note, "not an attack probability") {
		t.Fatalf("filtered list: %+v %v", page, err)
	}
	_, err = h.svc.Recommendations(ctx, member(orgA, core.RoleOwner), RecommendationQuery{State: "odd"})
	wantCode(t, err, "STATE_INVALID")
}

func TestRecommendationListPages(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	for _, route := range []string{"one-v1", "two-v1", "three-v1"} {
		h.reviewed(orgA, siteA, 0.02, 5, func(s *aisample.Sample) { s.RouteID = route })
	}
	ctx := context.Background()
	first, err := h.svc.Recommendations(ctx, member(orgA, core.RoleDeveloper), RecommendationQuery{Limit: 2})
	if err != nil || len(first.Items) != 2 || first.Next == nil || first.Items[0].RouteID != "three-v1" {
		t.Fatalf("first page: %+v %v", first, err)
	}
	second, err := h.svc.Recommendations(ctx, member(orgA, core.RoleDeveloper), RecommendationQuery{Limit: 2, After: *first.Next})
	if err != nil || len(second.Items) != 1 || second.Next != nil || second.Items[0].RouteID != "one-v1" {
		t.Fatalf("second page: %+v %v", second, err)
	}
	_, err = h.svc.Recommendations(ctx, member(orgA, core.RoleReadOnly), RecommendationQuery{})
	wantCode(t, err, "PERMISSION_DENIED")
}
