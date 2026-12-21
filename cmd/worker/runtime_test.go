package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"wafcore/internal/waf"
)

type scripted struct {
	waf.Connector
	routeScope bool
	report     waf.Report
	failure    error
	tests      int
	adds       int
	removes    int
	statuses   int
}

func (s *scripted) Capabilities() waf.Capabilities {
	return waf.Capabilities{Block: true, Remove: true, RouteScope: s.routeScope, IPv4: true}
}

func (s *scripted) Test(context.Context, waf.Scope) (waf.Report, error) {
	s.tests++
	return s.report, s.failure
}

func (s *scripted) Add(context.Context, waf.Member) (waf.Status, error) {
	s.adds++
	return waf.Status{Presence: waf.Present}, nil
}

func (s *scripted) Remove(context.Context, waf.Member) (waf.Status, error) {
	s.removes++
	return waf.Status{Presence: waf.Absent}, nil
}

func (s *scripted) Status(context.Context, waf.Member) (waf.Status, error) {
	s.statuses++
	return waf.Status{Presence: waf.Present}, nil
}

func member() waf.Member {
	return waf.Member{ActionID: "act_test_000001", IP: netip.MustParseAddr("203.0.113.7")}
}

func kindOf(err error) (waf.Kind, string) {
	var failure *waf.Error
	if errors.As(err, &failure) {
		return failure.Kind, failure.Code
	}
	return "", ""
}

func TestScopeGateChecksOncePerIntervalBeforeAdds(t *testing.T) {
	now := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	inner := &scripted{routeScope: true, report: waf.Report{Reachable: true, Authorized: true, ScopeOK: true}}
	gate := &scoped{Connector: inner, every: time.Minute, now: func() time.Time { return now }}
	for range 3 {
		if _, err := gate.Add(context.Background(), member()); err != nil {
			t.Fatalf("add with a proven scope failed: %v", err)
		}
	}
	if inner.tests != 1 || inner.adds != 3 {
		t.Fatalf("scope was checked %d times for %d adds within one interval", inner.tests, inner.adds)
	}
	now = now.Add(61 * time.Second)
	inner.report.ScopeOK = false
	_, err := gate.Add(context.Background(), member())
	if kind, code := kindOf(err); kind != waf.Unsupported || code != "SCOPE_NOT_PROVEN" {
		t.Fatalf("add after the scope drifted returned %v", err)
	}
	if inner.tests != 2 || inner.adds != 3 {
		t.Fatalf("a drifted scope still reached the provider: tests %d adds %d", inner.tests, inner.adds)
	}
	if _, err := gate.Remove(context.Background(), member()); err != nil || inner.removes != 1 {
		t.Fatalf("removal was blocked by the scope gate: %v", err)
	}
	if _, err := gate.Status(context.Background(), member()); err != nil || inner.statuses != 1 {
		t.Fatalf("status read was blocked by the scope gate: %v", err)
	}
	if inner.tests != 2 {
		t.Fatalf("removal or status triggered a scope check: %d", inner.tests)
	}
}

func TestScopeGateSeparatesOutageAuthorisationAndScope(t *testing.T) {
	for name, tc := range map[string]struct {
		report  waf.Report
		failure error
		kind    waf.Kind
		code    string
	}{
		"unreachable provider is temporary": {waf.Report{Reachable: false}, nil, waf.Temporary, "PROVIDER_UNREACHABLE"},
		"rejected credential pauses":        {waf.Report{Reachable: true, Authorized: false}, nil, waf.Auth, "AUTH_FAILED"},
		"missing permission pauses":         {waf.Report{Reachable: true, Authorized: true, Missing: []string{"lists:write"}}, nil, waf.Auth, "PERMISSION_MISSING"},
		"unproven scope is final":           {waf.Report{Reachable: true, Authorized: true}, nil, waf.Unsupported, "SCOPE_NOT_PROVEN"},
		"test error is passed through":      {waf.Report{}, waf.Fail(waf.RateLimited, "RATE_LIMITED"), waf.RateLimited, "RATE_LIMITED"},
	} {
		t.Run(name, func(t *testing.T) {
			inner := &scripted{routeScope: true, report: tc.report, failure: tc.failure}
			gate := &scoped{Connector: inner, every: time.Minute, now: time.Now}
			_, err := gate.Add(context.Background(), member())
			if kind, code := kindOf(err); kind != tc.kind || code != tc.code {
				t.Fatalf("got %v", err)
			}
			if inner.adds != 0 {
				t.Fatal("the write reached the provider")
			}
			gate.Add(context.Background(), member())
			if inner.tests != 2 {
				t.Fatalf("a failed check was cached: %d checks for 2 adds", inner.tests)
			}
		})
	}
}

func TestEndpointSelection(t *testing.T) {
	rt := &runtime{feedURL: "https://feeds.example.com", endpoints: map[string]string{
		"cloudflare": "https://sim.example.test/cloudflare", "edge_special": "https://sim.example.test/special", "custom_rest": "https://sim.example.test/any",
		"sim_custom_rest": "https://sim.example.test/custom_rest/bearer", "panos": "https://edl.example.test",
	}}
	for name, tc := range map[string]struct {
		id, provider, want string
	}{
		"provider entry applies to official providers": {"cf_search", "cloudflare", "https://sim.example.test/cloudflare"},
		"connector entry wins over the provider entry": {"edge_special", "cloudflare", "https://sim.example.test/special"},
		"custom kinds ignore provider entries":         {"my_rest", "custom_rest", ""},
		"custom kinds accept connector entries":        {"sim_custom_rest", "custom_rest", "https://sim.example.test/custom_rest/bearer"},
		"webhook has no provider entry":                {"my_hook", "custom_webhook", ""},
		"feed kinds default to the feed address":       {"fg_edge", "fortigate", "https://feeds.example.com"},
		"feed kinds accept a provider entry":           {"pa_edge", "panos", "https://edl.example.test"},
		"unknown official provider has no override":    {"aws_main", "aws_waf", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := rt.endpoint(waf.Config{ID: tc.id, Provider: tc.provider}); got != tc.want {
				t.Fatalf("endpoint %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGateIsAppliedOnlyToRouteScopedLiveConnectors(t *testing.T) {
	routed := &scripted{routeScope: true}
	wide := &scripted{routeScope: false}
	live := &runtime{live: true, recheck: time.Minute}
	if _, ok := live.wrap(routed).(*scoped); !ok {
		t.Fatal("a route-scoped connector is not gated")
	}
	if _, ok := live.wrap(wide).(*scoped); ok {
		t.Fatal("a network-wide connector cannot prove a route and must not be gated")
	}
	off := &runtime{live: false, recheck: time.Minute}
	wrapped := off.wrap(routed)
	_, err := wrapped.Add(context.Background(), member())
	if kind, code := kindOf(err); kind != waf.Unsupported || code != "LIVE_WRITES_DISABLED" || routed.adds != 0 || routed.tests != 0 {
		t.Fatalf("writes were not blocked while live writes are off: %v", err)
	}
	if _, err := wrapped.Remove(context.Background(), member()); err != nil || routed.removes != 1 {
		t.Fatalf("removal must stay possible while live writes are off: %v", err)
	}
}
