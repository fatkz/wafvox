package alerts

import (
	"context"
	"testing"
	"time"
)

func TestDeletingARuleRemovesItsAlertsAndTheirDeliveries(t *testing.T) {
	h := newHarness(t, receivers(1))
	ctx := context.Background()
	h.endpoint(orgA, h.rcv[0])
	h.feed.set(orgA, refusal("checkout", 60), refusal("login", 60), Finding{Key: "restriction_stuck:block-7", Kind: KindRestrictionStuck})
	h.tick()
	rule := h.rule(orgA, KindRefusalSeries)
	if got := len(h.deliveries(orgA, DeliveryQuery{Limit: 200})); got != 6 {
		t.Fatalf("three notices on two channels were expected before the removal, got %d", got)
	}
	if err := h.svc.DeleteRule(ctx, owner(orgA), rule.ID); err != nil {
		t.Fatal(err)
	}
	left := h.alerts(orgA)
	if len(left) != 1 || left[0].Kind != KindRestrictionStuck {
		t.Fatalf("alerts of the removed rule must be gone and the others kept: %+v", left)
	}
	log := h.deliveries(orgA, DeliveryQuery{Limit: 200})
	if len(log) != 2 {
		t.Fatalf("the delivery log of the removed alerts must be gone, %d rows remain", len(log))
	}
	for _, item := range log {
		if item.AlertID == nil || *item.AlertID != left[0].ID {
			t.Fatalf("only deliveries of the remaining alert may be left: %+v", item)
		}
	}
	if handled := h.drain(); handled != 1 || h.rcv[0].state().Received != 1 {
		t.Fatalf("queued deliveries of a removed rule must never be sent, %d were handled", handled)
	}
	h.tick()
	if got := len(h.alerts(orgA)); got != 1 {
		t.Fatalf("without the rule its findings no longer alert, got %d alerts", got)
	}
}

func TestDeletingAnEndpointRemovesItsSecretAndItsLog(t *testing.T) {
	h := newHarness(t, receivers(2))
	ctx := context.Background()
	gone := h.endpoint(orgA, h.rcv[0])
	kept := h.endpoint(orgA, h.rcv[1])
	fire(h, orgA, "checkout")
	if err := h.svc.DeleteEndpoint(ctx, owner(orgA), gone.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.Endpoint(ctx, orgA, gone.ID); err != ErrNotFound {
		t.Fatalf("the stored record with the sealed signing value must be gone: %v", err)
	}
	for _, item := range webhookLog(h, orgA) {
		if *item.EndpointID != kept.ID {
			t.Fatalf("the log of the removed endpoint must be gone: %+v", item)
		}
	}
	h.drain()
	if h.rcv[0].state().Received != 0 || h.rcv[1].state().Accepted != 1 {
		t.Fatal("a removed endpoint must not be contacted and the other one must still be served")
	}
	_, err := h.svc.TestEndpoint(ctx, owner(orgA), gone.ID)
	wantCode(t, err, "WEBHOOK_UNKNOWN")
}

func TestDeletingAnOrganisationLeavesNothingReadable(t *testing.T) {
	h := newHarness(t, receivers(2))
	ctx := context.Background()
	hookA := h.endpoint(orgA, h.rcv[0])
	h.endpoint(orgB, h.rcv[1])
	h.feed.set(orgA, refusal("checkout", 60), refusal("login", 60))
	h.feed.set(orgB, refusal("checkout", 60))
	h.tick()
	alert := h.alerts(orgA)[0]
	if _, err := h.svc.Mute(ctx, owner(orgA), alert.ID, MuteInput{Minutes: ptr(30), Reason: ptr("before the removal")}); err != nil {
		t.Fatal(err)
	}
	if held := h.store.Holds(orgA); held < 10 {
		t.Fatalf("the organisation should hold rules, alerts, an endpoint and deliveries before the removal, got %d records", held)
	}
	heldB := h.store.Holds(orgB)
	if err := h.svc.PurgeOrganisation(ctx, orgA); err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	if held := h.store.Holds(orgA); held != 0 {
		t.Fatalf("%d records of the removed organisation remain", held)
	}
	if found, err := h.store.Alerts(ctx, orgA, AlertFilter{Limit: 100}); err != nil || len(found) != 0 {
		t.Fatalf("alerts remain readable: %+v %v", found, err)
	}
	if found, err := h.store.Endpoints(ctx, orgA); err != nil || len(found) != 0 {
		t.Fatalf("endpoints remain readable: %+v %v", found, err)
	}
	if _, err := h.store.Endpoint(ctx, orgA, hookA.ID); err != ErrNotFound {
		t.Fatalf("the sealed signing value remains readable: %v", err)
	}
	if found, err := h.store.Deliveries(ctx, orgA, DeliveryFilter{Limit: 100}); err != nil || len(found) != 0 {
		t.Fatalf("the delivery log remains readable: %+v %v", found, err)
	}
	if _, err := h.store.Alert(ctx, orgA, alert.ID); err != ErrNotFound {
		t.Fatalf("a single alert remains readable: %v", err)
	}
	h.drain()
	if got := h.rcv[0].state().Received; got != 0 {
		t.Fatalf("queued deliveries of a removed organisation must never be sent, the receiver saw %d", got)
	}
	if got := h.rcv[1].state().Accepted; got != 1 || h.store.Holds(orgB) != heldB+0 {
		t.Fatalf("the other organisation must be left exactly as it was: accepted %d, records %d of %d", got, h.store.Holds(orgB), heldB)
	}
	h.store.SetOrganisation(orgA, false)
	h.ticks(3)
	if held := h.store.Holds(orgA); held != 0 {
		t.Fatalf("a removed organisation must not be evaluated or given defaults again, %d records appeared", held)
	}
	if found, err := h.svc.Rules(ctx, owner(orgA)); err != nil || len(found) != 0 {
		t.Fatalf("a removed organisation has no rules: %+v %v", found, err)
	}
	h.store.SetOrganisation(orgB, false)
	h.clock.Advance(2 * time.Hour)
	h.svc.Step(ctx)
	h.svc.Wait()
	if held := h.store.Holds(orgB); held != 0 {
		t.Fatalf("the periodic sweep should remove what an organisation marked as deleted still holds, %d records remain", held)
	}
}
