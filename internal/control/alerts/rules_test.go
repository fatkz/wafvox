package alerts

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"wafcore/internal/control/core"
)

func TestDefaultRulesExistLazilyForANewOrganisation(t *testing.T) {
	h := newHarness(t)
	if held := h.store.Holds(orgA); held != 0 {
		t.Fatalf("a new organisation should hold nothing before its first use, got %d records", held)
	}
	first := h.rules(orgA)
	seen := map[string]int{}
	percents := []float64{}
	for _, rule := range first {
		seen[rule.Kind]++
		if !rule.Enabled || !rule.Default || rule.Revision != 1 || len(rule.Channels) != 5 {
			t.Fatalf("a default rule should be enabled, marked as default and use every channel: %+v", rule)
		}
		if rule.CooldownSeconds < MinCooldownSeconds || rule.ResolveAfter < MinResolveAfter {
			t.Fatalf("a default rule should carry a cool-down and a recovery count: %+v", rule)
		}
		if rule.Kind == KindSpendCap {
			percents = append(percents, rule.Thresholds["percent"])
		}
	}
	for _, spec := range Kinds() {
		if seen[spec.Kind] == 0 {
			t.Fatalf("kind %s has no default rule, a new organisation would be silent for it", spec.Kind)
		}
	}
	sort.Float64s(percents)
	if len(percents) != 2 || percents[0] != 80 || percents[1] != 100 {
		t.Fatalf("spending should have default rules at 80 and 100 percent, got %v", percents)
	}
	again := h.rules(orgA)
	if len(again) != len(first) || again[0].ID != first[0].ID {
		t.Fatalf("defaults should be created once, got %d rules then %d", len(first), len(again))
	}
	removed := h.rule(orgA, KindTaskBacklog)
	if err := h.svc.DeleteRule(context.Background(), owner(orgA), removed.ID); err != nil {
		t.Fatalf("a default rule should be removable: %v", err)
	}
	for _, rule := range h.rules(orgA) {
		if rule.Kind == KindTaskBacklog {
			t.Fatal("a removed default rule must not come back")
		}
	}
	h.feed.set(orgB, refusal("checkout", 80))
	h.tick()
	if found := h.alerts(orgB); len(found) != 1 || found[0].Kind != KindRefusalSeries {
		t.Fatalf("an organisation that never opened its rules should still be alerted by the defaults, got %+v", found)
	}
	if rule := h.rule(orgB, KindRefusalSeries); rule.Thresholds["count"] != 50 || rule.Severity != SeverityCritical || rule.Threshold != 50 {
		t.Fatalf("default for a critical refusal series should be 50 refusals: %+v", rule)
	}
}

func TestThresholdsAreValidatedPerKind(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	refused := []struct {
		name string
		in   RuleInput
		code string
	}{
		{"unknown kind", RuleInput{Kind: "invoice_overdue"}, "RULE_KIND_UNKNOWN"},
		{"missing kind", RuleInput{}, "RULE_KIND_UNKNOWN"},
		{"threshold of another kind", RuleInput{Kind: KindAgentSilent, Thresholds: map[string]float64{"percent": 80}}, "THRESHOLD_UNKNOWN"},
		{"threshold on a kind without thresholds", RuleInput{Kind: KindRestrictionStuck, Thresholds: map[string]float64{"count": 1}}, "THRESHOLD_UNKNOWN"},
		{"below the lower bound", RuleInput{Kind: KindAgentSilent, Thresholds: map[string]float64{"minutes": 1}}, "THRESHOLD_OUT_OF_RANGE"},
		{"above the upper bound", RuleInput{Kind: KindAgentSilent, Thresholds: map[string]float64{"minutes": 1441}}, "THRESHOLD_OUT_OF_RANGE"},
		{"negative percent", RuleInput{Kind: KindSpendCap, Thresholds: map[string]float64{"percent": -5}}, "THRESHOLD_OUT_OF_RANGE"},
		{"fraction", RuleInput{Kind: KindAgentCertificate, Thresholds: map[string]float64{"days": 7.5}}, "THRESHOLD_INVALID"},
		{"unknown severity", RuleInput{Kind: KindAgentSilent, Severity: ptr("fatal")}, "SEVERITY_INVALID"},
		{"cool-down too short", RuleInput{Kind: KindAgentSilent, CooldownSeconds: ptr(MinCooldownSeconds - 1)}, "COOLDOWN_INVALID"},
		{"cool-down too long", RuleInput{Kind: KindAgentSilent, CooldownSeconds: ptr(MaxCooldownSeconds + 1)}, "COOLDOWN_INVALID"},
		{"recovery count of zero", RuleInput{Kind: KindAgentSilent, ResolveAfter: ptr(0)}, "RESOLVE_AFTER_INVALID"},
		{"recovery count too high", RuleInput{Kind: KindAgentSilent, ResolveAfter: ptr(MaxResolveAfter + 1)}, "RESOLVE_AFTER_INVALID"},
		{"unknown channel", RuleInput{Kind: KindAgentSilent, Channels: []string{"pager"}}, "CHANNELS_INVALID"},
		{"repeated channel", RuleInput{Kind: KindAgentSilent, Channels: []string{ChannelEmail, ChannelEmail}}, "CHANNELS_INVALID"},
		{"no channel", RuleInput{Kind: KindAgentSilent, Channels: []string{}}, "CHANNELS_INVALID"},
	}
	before := len(h.rules(orgA))
	for _, tc := range refused {
		_, err := h.svc.CreateRule(ctx, owner(orgA), tc.in)
		if err == nil {
			t.Fatalf("%s: rule should be refused with %s", tc.name, tc.code)
		}
		if got := CodeOf(err); got != tc.code {
			t.Fatalf("%s: expected refusal %s, got %q", tc.name, tc.code, got)
		}
	}
	if after := len(h.rules(orgA)); after != before {
		t.Fatalf("a refused rule must not be stored, rule count went from %d to %d", before, after)
	}
	created, err := h.svc.CreateRule(ctx, owner(orgA), RuleInput{Kind: KindAgentCertificate, Thresholds: map[string]float64{"days": 30}, Severity: ptr(SeverityCritical)})
	if err != nil {
		t.Fatalf("a valid rule should be accepted: %v", err)
	}
	if created.Thresholds["days"] != 30 || created.Threshold != 30 || created.Severity != SeverityCritical || created.CooldownSeconds != 86400 || created.ResolveAfter != 2 || !created.Enabled || created.Default {
		t.Fatalf("missing fields should be filled from the defaults of the kind: %+v", created)
	}
	bare, err := h.svc.CreateRule(ctx, owner(orgA), RuleInput{Kind: KindUsageGap})
	if err != nil || bare.Thresholds["missing"] != 1 {
		t.Fatalf("a rule without thresholds should take the defaults of its kind: %+v %v", bare, err)
	}
	patches := []struct {
		name string
		in   RulePatch
		code string
	}{
		{"out of range", RulePatch{Thresholds: map[string]float64{"days": 91}}, "THRESHOLD_OUT_OF_RANGE"},
		{"unknown name", RulePatch{Thresholds: map[string]float64{"minutes": 30}}, "THRESHOLD_UNKNOWN"},
		{"severity", RulePatch{Severity: ptr("")}, "SEVERITY_INVALID"},
		{"cool-down", RulePatch{CooldownSeconds: ptr(1)}, "COOLDOWN_INVALID"},
		{"recovery count", RulePatch{ResolveAfter: ptr(-1)}, "RESOLVE_AFTER_INVALID"},
		{"channels", RulePatch{Channels: []string{"sms"}}, "CHANNELS_INVALID"},
	}
	for _, tc := range patches {
		_, err := h.svc.UpdateRule(ctx, owner(orgA), created.ID, tc.in)
		wantCode(t, err, tc.code)
	}
	changed, err := h.svc.UpdateRule(ctx, owner(orgA), created.ID, RulePatch{Thresholds: map[string]float64{"days": 21}, Enabled: ptr(false), Channels: []string{ChannelInApp}})
	if err != nil || changed.Thresholds["days"] != 21 || changed.Enabled || changed.Revision != 2 || len(changed.Channels) != 1 || changed.Severity != SeverityCritical {
		t.Fatalf("a valid change should be stored and leave the other fields alone: %+v %v", changed, err)
	}
	_, err = h.svc.UpdateRule(ctx, owner(orgA), "rul_0000000000000000000000000Z", RulePatch{Enabled: ptr(true)})
	wantCode(t, err, "RULE_UNKNOWN")
	_, err = h.svc.UpdateRule(ctx, owner(orgA), "not an identifier", RulePatch{Enabled: ptr(true)})
	wantCode(t, err, "RULE_UNKNOWN")
}

func TestRuleChangesAreReservedForOwnerAndAdminAndAudited(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	for _, role := range core.Roles {
		_, err := h.svc.CreateRule(ctx, member(orgA, role), RuleInput{Kind: KindUsageGap})
		allowed := role == core.RoleOwner || role == core.RoleAdmin
		if allowed && err != nil {
			t.Fatalf("role %s should be able to create a rule: %v", role, err)
		}
		if !allowed {
			wantCode(t, err, "PERMISSION_DENIED")
		}
		_, err = h.svc.Rules(ctx, member(orgA, role))
		reads := allowed || role == core.RoleAnalyst
		if reads && err != nil {
			t.Fatalf("role %s should be able to read the rules: %v", role, err)
		}
		if !reads {
			wantCode(t, err, "PERMISSION_DENIED")
		}
	}
	_, err := h.svc.CreateRule(ctx, keyActor(orgA, core.AuditRead, core.OrgUpdate), RuleInput{Kind: KindUsageGap})
	wantCode(t, err, "PERMISSION_DENIED")
	if _, err := h.svc.Rules(ctx, keyActor(orgA, core.AuditRead)); err != nil {
		t.Fatalf("an API key with the audit permission should read the rules: %v", err)
	}
	_, err = h.svc.Rules(ctx, keyActor(orgA, core.EventRead))
	wantCode(t, err, "PERMISSION_DENIED")
	created, err := h.svc.CreateRule(ctx, owner(orgA), RuleInput{Kind: KindTaskBacklog, Thresholds: map[string]float64{"count": 250}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.UpdateRule(ctx, member(orgA, core.RoleAdmin), created.ID, RulePatch{CooldownSeconds: ptr(600)}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, h.svc.DeleteRule(ctx, member(orgA, core.RoleAnalyst), created.ID), "PERMISSION_DENIED")
	if err := h.svc.DeleteRule(ctx, owner(orgA), created.ID); err != nil {
		t.Fatal(err)
	}
	wantCode(t, h.svc.DeleteRule(ctx, owner(orgA), created.ID), "RULE_UNKNOWN")
	actions := []string{}
	for _, record := range h.store.AuditTrail(orgA) {
		if record.TargetID == created.ID {
			actions = append(actions, record.Action)
			if record.ActorID != userOne || record.TargetType != "alert_rule" || record.Summary["kind"] != KindTaskBacklog {
				t.Fatalf("audit record should name the actor, the target type and the kind: %+v", record)
			}
		}
	}
	if strings.Join(actions, ",") != "alert.rule_create,alert.rule_update,alert.rule_delete" {
		t.Fatalf("create, change and removal should each be audited once, got %v", actions)
	}
	encoded, _ := json.Marshal(h.store.AuditTrail(orgA))
	if !strings.Contains(string(encoded), `"cooldown_seconds":600`) {
		t.Fatalf("the audit record of a change should carry the new values: %s", encoded)
	}
}

func TestRuleCountIsBoundedPerOrganisation(t *testing.T) {
	h := newHarness(t, limited(func(l *Limits) { l.Rules = 18 }))
	ctx := context.Background()
	existing := len(h.rules(orgA))
	if existing >= 18 {
		t.Fatalf("the test needs room above the %d default rules", existing)
	}
	for existing < 18 {
		if _, err := h.svc.CreateRule(ctx, owner(orgA), RuleInput{Kind: KindUsageGap}); err != nil {
			t.Fatalf("rule %d should fit under the bound: %v", existing+1, err)
		}
		existing++
	}
	_, err := h.svc.CreateRule(ctx, owner(orgA), RuleInput{Kind: KindUsageGap})
	wantCode(t, err, "RULE_LIMIT_REACHED")
	if _, err := h.svc.CreateRule(ctx, owner(orgB), RuleInput{Kind: KindUsageGap}); err != nil {
		t.Fatalf("the bound of one organisation must not block another: %v", err)
	}
}
