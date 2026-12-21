package guard

import (
	"context"
	"testing"
	"time"

	"wafcore/internal/enforce"
	"wafcore/internal/offence"
)

type policyExternal struct {
	targets  []string
	notes    []string
	plans    []string
	follows  []string
	followed enforce.Restriction
	answer   int
}

func (p *policyExternal) Targets(context.Context, offence.Event) ([]string, error) {
	return p.targets, nil
}

func (p *policyExternal) Plan(_ context.Context, restriction enforce.Restriction, event offence.Event, _ []string) int {
	p.plans = append(p.plans, event.EventID)
	return 1
}

func (p *policyExternal) Recall(context.Context, string, string, string) int {
	return 0
}

func (p *policyExternal) Note(_ context.Context, event offence.Event) {
	p.notes = append(p.notes, event.EventID)
}

func (p *policyExternal) Follow(_ context.Context, restriction enforce.Restriction, event offence.Event) int {
	p.follows, p.followed = append(p.follows, event.EventID), restriction
	return p.answer
}

func policyWorld(t *testing.T, external External) *world {
	t.Helper()
	w := build(t, true, nil, DefaultProtected)
	w.guard.cfg.External = external
	if err := w.evidence.Put(context.Background(), "demo", "test", Evidence{IP: "203.0.113.7", Dedicated: true, Note: "Verified by analyst", By: "operator", At: w.now, Until: w.now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) policyRefused(ip string) offence.Event {
	event := w.block("", ip)
	event.Origin = enforce.OriginActiveRestriction
	return event
}

func TestCountedRefusalsAreNotedBeforeTheExternalPlan(t *testing.T) {
	external := &policyExternal{targets: []string{"cf_search"}}
	w := policyWorld(t, external)
	w.repeat(5, "", "203.0.113.7")
	if len(external.notes) != 5 || len(external.plans) != 1 || external.plans[0] != external.notes[4] {
		t.Fatalf("every counted refusal must be noted and the fifth must open the plan: notes %v plans %v", external.notes, external.plans)
	}
	if kind, hit := w.restricted("/search", "", "203.0.113.7"); !hit || kind != "ip" {
		t.Fatal("the local restriction must follow the fixed table")
	}
	if len(external.follows) != 0 {
		t.Fatalf("no follow-up is expected before a refusal by the restriction: %v", external.follows)
	}
}

func TestRefusalsByTheAddressRestrictionReachTheConnectorThresholds(t *testing.T) {
	external := &policyExternal{targets: []string{"cf_search"}, answer: 1}
	w := policyWorld(t, external)
	w.repeat(5, "", "203.0.113.7")
	w.now = w.now.Add(time.Second)
	refused := w.policyRefused("203.0.113.7")
	if got := w.guard.Report(context.Background(), refused); got != enforce.ExcludedActiveRestriction {
		t.Fatalf("a refusal by the restriction must stay out of the counter: %s", got)
	}
	if len(external.follows) != 1 || external.follows[0] != refused.EventID || external.followed.Kind != enforce.KindIP || external.followed.Subject != "203.0.113.7" || external.followed.Route != "/search" {
		t.Fatalf("the refusal must be followed with the active address restriction: %v %+v", external.follows, external.followed)
	}
	if got := w.guard.planned.Load(); got != 2 {
		t.Fatalf("planned external actions %d, want 2", got)
	}
	if len(external.notes) != 5 {
		t.Fatalf("a refusal by the restriction must not be noted as a counted refusal: %v", external.notes)
	}
	other := w.policyRefused("203.0.113.8")
	w.guard.Report(context.Background(), other)
	elsewhere := w.policyRefused("203.0.113.7")
	elsewhere.Route = "/orders"
	w.guard.Report(context.Background(), elsewhere)
	unverified := w.policyRefused("203.0.113.7")
	unverified.IPVerified = false
	w.guard.Report(context.Background(), unverified)
	w.now = w.now.Add(11 * time.Minute)
	w.guard.Report(context.Background(), w.policyRefused("203.0.113.7"))
	if len(external.follows) != 1 {
		t.Fatalf("only a verified refusal inside an active address restriction is followed: %v", external.follows)
	}
}

func TestSessionRestrictionsAndPlainExternalsAreNotFollowed(t *testing.T) {
	external := &policyExternal{}
	w := policyWorld(t, external)
	w.repeat(5, sessionA, "198.51.100.9")
	refused := w.block(sessionA, "198.51.100.9")
	refused.Origin = enforce.OriginActiveRestriction
	w.guard.Report(context.Background(), refused)
	if len(external.follows) != 0 || len(external.notes) != 0 {
		t.Fatalf("a session restriction has no external follow-up: %v %v", external.follows, external.notes)
	}
	plain := build(t, true, []string{"waf-a"}, DefaultProtected)
	plain.repeat(5, sessionA, "198.51.100.9")
	refused = plain.block(sessionA, "198.51.100.9")
	refused.Origin = enforce.OriginActiveRestriction
	if got := plain.guard.Report(context.Background(), refused); got != enforce.ExcludedActiveRestriction {
		t.Fatalf("unexpected result without an external planner: %s", got)
	}
}
