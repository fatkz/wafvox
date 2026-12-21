package gateway

import (
	"net/http"
	"net/url"
	"testing"

	"wafcore/internal/engine"
	"wafcore/internal/offence"
	"wafcore/internal/starter"
)

func learningGateway(t *testing.T, o *origin, enforcer offence.Enforcer) *Gateway {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Site.Learning = true
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(o.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Options{Target: target, Transport: o.server.Client().Transport, RecordCapacity: 64, Enforcer: enforcer})
	if err != nil {
		t.Fatal(err)
	}
	g.Swap(snap)
	return g
}

func TestLearningForwardsAnUnknownPathAndRecordsTheWouldHaveRefusal(t *testing.T) {
	o := newOrigin(t, nil)
	plain := build(t, o)
	refused := send(plain, "GET", "/reports/monthly?year=2026", nil)
	if refused.Code != http.StatusForbidden || o.hits.Load() != 0 {
		t.Fatalf("without learning an unknown path must be refused before the application: %d, %d hits", refused.Code, o.hits.Load())
	}
	g := learningGateway(t, o, nil)
	answer := send(g, "GET", "/reports/monthly?year=2026", nil)
	if answer.Code != http.StatusOK || o.hits.Load() != 1 {
		t.Fatalf("in learning mode an unknown path must reach the application: %d, %d hits", answer.Code, o.hits.Load())
	}
	stored := record(t, g, answer.Header().Get("X-Request-Id"))
	if stored.RouteID != engine.RouteUnmatched || stored.Mode != engine.ModeObserve || stored.Action != "allow" || stored.WouldAction != "block" || stored.ReasonCode != "ROUTE_UNKNOWN" || stored.Applied != "allow" {
		t.Fatalf("record of the unknown path in learning mode: %+v", stored)
	}
	enforced := send(g, "GET", "/search?q=book&page=abc", nil)
	if enforced.Code != http.StatusBadRequest || o.hits.Load() != 1 {
		t.Fatalf("an enforced route must still refuse in learning mode: %d, %d hits", enforced.Code, o.hits.Load())
	}
}

func TestLearningKeepsRestrictionsSetByHand(t *testing.T) {
	o := newOrigin(t, nil)
	enforcer := &fakeEnforcer{restricted: map[string][2]string{"GET  192.0.2.25": {"res_manual", "manual"}}}
	g := learningGateway(t, o, enforcer)
	answer := send(g, "GET", "/reports/monthly", nil)
	if answer.Code != http.StatusForbidden || o.hits.Load() != 0 {
		t.Fatalf("a restricted address passed on an unknown path in learning mode: %d, %d hits", answer.Code, o.hits.Load())
	}
	stored := record(t, g, answer.Header().Get("X-Request-Id"))
	if stored.RouteID != engine.RouteUnmatched || stored.ReasonCode != engine.ReasonRestricted || stored.Action != "block" {
		t.Fatalf("record of the restricted request: %+v", stored)
	}
	if len(enforcer.reports) != 0 {
		t.Fatalf("requests without a route must not feed the automatic counters: %+v", enforcer.reports)
	}
	free := &fakeEnforcer{restricted: map[string][2]string{}}
	open := learningGateway(t, o, free)
	if passed := send(open, "GET", "/reports/monthly", nil); passed.Code != http.StatusOK || len(free.reports) != 0 {
		t.Fatalf("an unknown path in learning mode: %d, reports %+v", passed.Code, free.reports)
	}
}
