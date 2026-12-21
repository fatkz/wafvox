package review

import (
	"context"
	"testing"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

func TestOrganisationsCannotReachEachOther(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.put(orgA, localOn())
	h.reviewed(orgA, siteA, 0.02, 5, noteSample(210))
	rec := h.recommendations(orgA)[0]
	sampleID := h.reviews(orgA)[0].ID
	outsider := member(orgB, core.RoleOwner)

	if view, err := h.svc.Settings(ctx, outsider); err != nil || view.TrafficReview || view.Revision != 0 {
		t.Fatalf("settings of one organisation showed up in another: %+v %v", view, err)
	}
	if page, err := h.svc.Samples(ctx, outsider, SampleQuery{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("samples leaked: %+v %v", page, err)
	}
	if page, err := h.svc.Samples(ctx, outsider, SampleQuery{After: sampleID}); err != nil || len(page.Items) != 0 {
		t.Fatalf("a foreign cursor returned samples: %+v %v", page, err)
	}
	if page, err := h.svc.Recommendations(ctx, outsider, RecommendationQuery{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("recommendations leaked: %+v %v", page, err)
	}
	if page, err := h.svc.Recommendations(ctx, outsider, RecommendationQuery{After: rec.ID}); err != nil || len(page.Items) != 0 {
		t.Fatalf("a foreign cursor returned recommendations: %+v %v", page, err)
	}
	_, err := h.svc.Feedback(ctx, outsider, rec.ID, FeedbackInput{Verdict: FeedbackUseful})
	wantCode(t, err, "RECOMMENDATION_UNKNOWN")
	_, err = h.svc.Dismiss(ctx, outsider, rec.ID, "")
	wantCode(t, err, "RECOMMENDATION_UNKNOWN")
	_, err = h.svc.Approve(ctx, outsider, rec.ID)
	wantCode(t, err, "RECOMMENDATION_UNKNOWN")
	if applied, _ := h.drafts.snapshot(); len(applied) != 0 {
		t.Fatalf("a foreign approval reached the draft editor: %+v", applied)
	}
	if still := h.recommendations(orgA)[0]; still.State != RecommendationOpen || still.Feedback != nil {
		t.Fatalf("a foreign request changed the recommendation: %+v", still)
	}
	state := h.status(orgB)
	counted := 0
	for _, count := range state.Reviews {
		counted += count
	}
	if state.QueueDepth != 0 || counted != 0 || state.Connection != ConnectionDisabled {
		t.Fatalf("status of the other organisation: %+v", state)
	}
	if len(h.store.AuditTrail(orgB)) != 0 {
		t.Fatal("refused foreign requests wrote audit records")
	}

	h.put(orgB, localOn())
	shared := h.sample()
	h.accept(orgA, siteA, shared)
	reply := h.send(orgB, siteB, shared)
	if reply.Accepted != 1 || reply.Duplicates != 0 {
		t.Fatalf("an identifier used by another organisation must not count as a duplicate: %+v", reply)
	}
	h.drain()
	mine, theirs := h.reviews(orgB), h.reviews(orgA)
	if len(mine) != 1 || mine[0].SiteID != siteB || mine[0].Org != orgB || len(theirs) != 6 {
		t.Fatalf("stores after a shared identifier: %d and %d", len(mine), len(theirs))
	}
	for _, review := range theirs {
		if review.Org != orgA || review.SiteID != siteA {
			t.Fatalf("review moved between organisations: %+v", review)
		}
	}
}

func TestActorWithoutAnOrganisationIsRefused(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	for _, actor := range []*core.Actor{nil, {Kind: "user", UserID: userOne, Role: core.RoleOwner}, {Kind: "user", UserID: userOne, Role: core.RoleOwner, OrgID: "everything"}} {
		_, err := h.svc.Settings(ctx, actor)
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
		_, err = h.svc.UpdateSettings(ctx, actor, SettingsInput{TrafficReview: ptr(true)})
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
		_, err = h.svc.Samples(ctx, actor, SampleQuery{})
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
		_, err = h.svc.Test(ctx, actor)
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
	}
}

func TestBudgetAndHealthAreKeptPerOrganisation(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("0.001"))
	h.put(orgB, celerisOn("5.00"))
	h.accept(orgA, siteA, h.sample(), h.sample())
	h.accept(orgB, siteB, h.sample(func(s *aisample.Sample) { s.RouteID = "other-v1" }), h.sample())
	h.drain()
	if states := h.states(orgA); states[StateReviewed] != 1 || states[StateSkippedBudget] != 1 {
		t.Fatalf("the small cap must stop its own organisation: %v", states)
	}
	if states := h.states(orgB); states[StateReviewed] != 2 {
		t.Fatalf("the cap of one organisation stopped another: %v", states)
	}
	if a, b := h.status(orgA), h.status(orgB); a.Spent != "0.000600000" || b.Spent != "0.001200000" {
		t.Fatalf("spend is not kept apart: %s and %s", a.Spent, b.Spent)
	}
}
