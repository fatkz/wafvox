package alerts

import (
	"context"
	"strings"
	"testing"

	"wafcore/internal/control/core"
)

func TestOrganisationsWithIdenticalNamesStayApart(t *testing.T) {
	h := newHarness(t, receivers(2))
	ctx := context.Background()
	hookA := h.endpoint(orgA, h.rcv[0])
	hookB := h.endpoint(orgB, h.rcv[1])
	shared := Finding{Key: "refusal_series:checkout", Kind: KindRefusalSeries, SiteID: siteA, AgentID: agentOne, Numbers: map[string]float64{"blocked_security": 60}}
	h.feed.set(orgA, shared)
	h.feed.set(orgB, shared)
	h.fleet.Set(orgA, AgentRecord{AgentID: agentOne, SiteID: siteA, EnrolledAt: base.Add(-time48), LastSeen: base.Add(-time48)})
	ruleA, err := h.svc.CreateRule(ctx, owner(orgA), RuleInput{Kind: KindUsageGap, Thresholds: map[string]float64{"missing": 45}})
	if err != nil {
		t.Fatal(err)
	}
	ruleB, err := h.svc.CreateRule(ctx, owner(orgB), RuleInput{Kind: KindUsageGap, Thresholds: map[string]float64{"missing": 45}})
	if err != nil {
		t.Fatal(err)
	}
	h.tick()
	h.drain()
	alertsA, alertsB := h.alerts(orgA), h.alerts(orgB)
	if len(alertsA) != 2 || len(alertsB) != 1 {
		t.Fatalf("each organisation should see only its own alerts: %d and %d", len(alertsA), len(alertsB))
	}
	var sameKeyA AlertView
	for _, alert := range alertsA {
		if alert.Key == shared.Key {
			sameKeyA = alert
		}
	}
	sameKeyB := alertsB[0]
	if sameKeyA.ID == "" || sameKeyA.ID == sameKeyB.ID || sameKeyA.RuleID == sameKeyB.RuleID || sameKeyB.Key != shared.Key {
		t.Fatalf("the same key in two organisations should be two alerts under two rules: %+v %+v", sameKeyA, sameKeyB)
	}
	intruder := owner(orgA)
	_, err = h.svc.UpdateRule(ctx, intruder, ruleB.ID, RulePatch{Enabled: ptr(false)})
	wantCode(t, err, "RULE_UNKNOWN")
	wantCode(t, h.svc.DeleteRule(ctx, intruder, ruleB.ID), "RULE_UNKNOWN")
	_, err = h.svc.Mute(ctx, intruder, sameKeyB.ID, MuteInput{Minutes: ptr(5)})
	wantCode(t, err, "ALERT_UNKNOWN")
	_, err = h.svc.Unmute(ctx, intruder, sameKeyB.ID)
	wantCode(t, err, "ALERT_UNKNOWN")
	_, err = h.svc.UpdateEndpoint(ctx, intruder, hookB.ID, EndpointPatch{Enabled: ptr(false)})
	wantCode(t, err, "WEBHOOK_UNKNOWN")
	_, err = h.svc.RotateSecret(ctx, intruder, hookB.ID)
	wantCode(t, err, "WEBHOOK_UNKNOWN")
	_, err = h.svc.TestEndpoint(ctx, intruder, hookB.ID)
	wantCode(t, err, "WEBHOOK_UNKNOWN")
	wantCode(t, h.svc.DeleteEndpoint(ctx, intruder, hookB.ID), "WEBHOOK_UNKNOWN")
	if peek, err := h.svc.Deliveries(ctx, intruder, DeliveryQuery{AlertID: sameKeyB.ID}); err != nil || len(peek) != 0 {
		t.Fatalf("the delivery log of another organisation must be empty for a stranger: %+v %v", peek, err)
	}
	if peek, err := h.svc.Deliveries(ctx, intruder, DeliveryQuery{EndpointID: hookB.ID}); err != nil || len(peek) != 0 {
		t.Fatalf("an endpoint of another organisation has no visible log: %+v %v", peek, err)
	}
	if peek, err := h.svc.Alerts(ctx, intruder, AlertQuery{RuleID: sameKeyB.RuleID}); err != nil || len(peek) != 0 {
		t.Fatalf("a rule of another organisation has no visible alerts: %+v %v", peek, err)
	}
	if peek, err := h.svc.Alerts(ctx, intruder, AlertQuery{After: sameKeyB.ID}); err != nil || len(peek) != 0 {
		t.Fatalf("an alert of another organisation cannot serve as a cursor: %+v %v", peek, err)
	}
	for _, rule := range h.rules(orgA) {
		if rule.ID == ruleB.ID {
			t.Fatal("a rule of another organisation must not be listed")
		}
	}
	if still := h.rule(orgB, KindUsageGap); !still.Enabled {
		t.Fatal("a refused change must leave the rule of the other organisation untouched")
	}
	if got := h.only(orgB); got.State != ViewOpen {
		t.Fatalf("a refused mute must leave the alert of the other organisation untouched: %+v", got)
	}
	endpointsA, err := h.svc.Endpoints(ctx, owner(orgA))
	if err != nil || len(endpointsA) != 1 || endpointsA[0].ID != hookA.ID {
		t.Fatalf("an organisation should list only its own endpoint: %+v %v", endpointsA, err)
	}
	stateA, stateB := h.rcv[0].state(), h.rcv[1].state()
	if stateA.Accepted != 2 || stateB.Accepted != 1 || stateA.Rejected+stateB.Rejected != 0 {
		t.Fatalf("each receiver should get the deliveries of its own organisation only: %d and %d", stateA.Accepted, stateB.Accepted)
	}
	for _, record := range stateB.Deliveries {
		if !strings.Contains(record.Body, sameKeyB.ID) || strings.Contains(record.Body, sameKeyA.ID) {
			t.Fatalf("a delivery must describe the alert of its own organisation: %s", record.Body)
		}
	}
	if a, b := len(h.mails(ownerA)), len(h.mails(ownerB)); a != 2 || b != 1 {
		t.Fatalf("messages should reach the members of the right organisation only: %d and %d", a, b)
	}
	for _, mail := range h.mails(ownerB) {
		if strings.Contains(mail.Body, sameKeyA.ID) {
			t.Fatal("a message must not describe the alert of another organisation")
		}
	}
	if _, err := h.svc.UpdateRule(ctx, owner(orgA), ruleA.ID, RulePatch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if still := h.rule(orgB, KindUsageGap); !still.Enabled {
		t.Fatal("a change in one organisation must not reach the rule with the same content in another")
	}
	if _, err := h.svc.Mute(ctx, owner(orgA), sameKeyA.ID, MuteInput{Minutes: ptr(60)}); err != nil {
		t.Fatal(err)
	}
	if got := h.only(orgB); got.State != ViewOpen || got.Occurrences != 1 {
		t.Fatalf("muting in one organisation must not mute the same key in another: %+v", got)
	}
	for _, record := range h.store.AuditTrail(orgB) {
		if record.ActorID == userOne && record.TargetID == sameKeyA.ID {
			t.Fatal("the audit trail of one organisation must not hold actions on another")
		}
	}
}

const time48 = 48 * 60 * 60 * 1000000000

func TestActorWithoutAValidOrganisationIsRefused(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	strangers := []*core.Actor{
		nil,
		{Kind: "user", UserID: userOne, Role: core.RoleOwner},
		{Kind: "user", UserID: userOne, Role: core.RoleOwner, OrgID: "every organisation"},
		{Kind: "user", UserID: userOne, Role: core.RoleOwner, OrgID: strings.ToUpper(orgA)},
	}
	for _, actor := range strangers {
		_, err := h.svc.Rules(ctx, actor)
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
		_, err = h.svc.Alerts(ctx, actor, AlertQuery{})
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
		_, err = h.svc.Endpoints(ctx, actor)
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
		_, err = h.svc.Deliveries(ctx, actor, DeliveryQuery{})
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
		_, err = h.svc.CreateRule(ctx, actor, RuleInput{Kind: KindUsageGap})
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
		_, err = h.svc.CreateEndpoint(ctx, actor, EndpointInput{URL: "https://hooks.example.com/hook"})
		wantCode(t, err, "ORGANIZATION_UNKNOWN")
	}
	unknown := "0c000000-0000-4000-8000-00000000000c"
	if found, err := h.svc.Rules(ctx, owner(unknown)); err != nil || len(found) != 0 {
		t.Fatalf("an organisation that does not exist has no rules and gets no defaults: %+v %v", found, err)
	}
	_, err := h.svc.CreateRule(ctx, owner(unknown), RuleInput{Kind: KindUsageGap})
	wantCode(t, err, "ORGANIZATION_UNKNOWN")
	_, err = h.svc.CreateEndpoint(ctx, owner(unknown), EndpointInput{URL: "https://hooks.example.com/hook"})
	wantCode(t, err, "ORGANIZATION_UNKNOWN")
	if held := h.store.Holds(unknown); held != 0 {
		t.Fatalf("nothing may be stored for an organisation that does not exist, got %d records", held)
	}
}
