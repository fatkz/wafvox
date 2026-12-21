package policies

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"wafcore/internal/aisample"
	"wafcore/internal/enforce"
	"wafcore/internal/policy"
)

func impactLogicBundle(paranoia int, routes ...policy.Route) *policy.Bundle {
	return &policy.Bundle{Security: policy.Security{CRSVersion: policy.CRSVersion, Paranoia: paranoia, AnomalyThreshold: 5}, Routes: routes}
}

func impactLogicRoute(id, method, path, mode string, longest int) policy.Route {
	return policy.Route{ID: id, Method: method, Path: path, Mode: mode, AdditionalQuery: "reject", Query: []policy.Param{{Name: "q", Type: "string", MaxLength: &longest}}}
}

func TestImpactCarriesADecisionOnlyWhenTheRequestIsNotNeeded(t *testing.T) {
	search := impactLogicRoute("search-v1", "GET", "/search", "observe", 100)
	item := impactLogicRoute("item-v1", "GET", "/items/{id}", "enforce", 100)
	recorded := impactIndex(impactLogicBundle(1, search, item))
	flipped, described := search, search
	flipped.Mode = "enforce"
	described.Description = "Product search"
	tighter := impactLogicRoute("search-v1", "GET", "/search", "observe", 5)
	special := impactLogicRoute("special-v1", "GET", "/items/special", "enforce", 100)
	create := impactLogicRoute("create-v1", "POST", "/items", "enforce", 100)
	cases := []struct {
		name   string
		route  string
		target *impactTable
		mode   string
		ok     bool
	}{
		{"the recording version itself", "search-v1", recorded, "observe", true},
		{"only the mode differs", "search-v1", impactIndex(impactLogicBundle(1, flipped, item)), "enforce", true},
		{"only the description differs", "search-v1", impactIndex(impactLogicBundle(1, described, item)), "observe", true},
		{"a rule of the route differs", "search-v1", impactIndex(impactLogicBundle(1, tighter, item)), "", false},
		{"the route is gone", "search-v1", impactIndex(impactLogicBundle(1, item)), "", false},
		{"the site security setting differs", "search-v1", impactIndex(impactLogicBundle(2, search, item)), "", false},
		{"a static route keeps its requests when a route is added", "search-v1", impactIndex(impactLogicBundle(1, search, item, special)), "observe", true},
		{"a templated route may lose requests to a new route of its method", "item-v1", impactIndex(impactLogicBundle(1, search, item, special)), "", false},
		{"a templated route may lose requests when its method is reordered", "item-v1", impactIndex(impactLogicBundle(1, item, search)), "", false},
		{"a templated route keeps its requests when another method gains a route", "item-v1", impactIndex(impactLogicBundle(1, search, item, create)), "enforce", true},
		{"an unknown route", "missing-v1", recorded, "", false},
		{"unmatched requests stay unmatched while the route table is the same", "unmatched", impactIndex(impactLogicBundle(1, flipped, item)), "enforce", true},
		{"unmatched requests may match a new route", "unmatched", impactIndex(impactLogicBundle(1, search, item, create)), "enforce", false},
		{"unmatched requests under another security setting", "unmatched", impactIndex(impactLogicBundle(2, search, item)), "enforce", false},
	}
	for _, tc := range cases {
		mode, ok := recorded.carry(tc.route, tc.target)
		if ok != tc.ok || ok && mode != tc.mode {
			t.Errorf("%s: got %q %v, want %q %v", tc.name, mode, ok, tc.mode, tc.ok)
		}
	}
	if impactApplied("observe", "block") != "allow" || impactApplied("enforce", "block") != "block" || impactApplied("enforce", "rate_limit") != "rate_limit" || impactApplied("enforce", "allow") != "allow" {
		t.Errorf("the applied action must follow the mode")
	}
}

func TestImpactThresholdFollowsTheEnforcementLimits(t *testing.T) {
	limits := enforce.DefaultLimits()
	start := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	at := func(seconds ...int) []time.Time {
		out := make([]time.Time, len(seconds))
		for index, second := range seconds {
			out[index] = start.Add(time.Duration(second) * time.Second)
		}
		return out
	}
	cases := []struct {
		name  string
		times []time.Time
		want  bool
	}{
		{"nothing", nil, false},
		{"one short of the count", at(0, 1, 2, 3), false},
		{"the count inside the window", at(0, 30, 60, 90, 119), true},
		{"the count spread over exactly the window", at(0, 30, 60, 90, 120), false},
		{"unordered times inside the window", at(119, 0, 90, 30, 60), true},
		{"a late burst after a slow start", at(0, 400, 800, 1000, 1010, 1020, 1030, 1040), true},
		{"many refusals that never gather", at(0, 100, 200, 300, 400, 500, 600), false},
	}
	for _, tc := range cases {
		if got := impactCrosses(tc.times, limits); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
	eligible := []struct {
		mode, origin, action, severity string
		want                           bool
	}{
		{"enforce", "security", "block", "HIGH", true},
		{"observe", "security", "allow", "HIGH", false},
		{"enforce", "validation", "block", "LOW", false},
		{"enforce", "security", "block", "MEDIUM", false},
		{"enforce", "security", "allow", "HIGH", false},
		{"enforce", "active_restriction", "block", "HIGH", false},
		{"enforce", "security", "rate_limit", "HIGH", false},
	}
	for _, tc := range eligible {
		if got := impactEligible(tc.mode, tc.origin, tc.action, tc.severity); got != tc.want {
			t.Errorf("eligibility of %+v: got %v", tc, got)
		}
	}
}

func impactLogicSample(location, name, value string, change func(sample *aisample.Sample)) *aisample.Sample {
	length := utf8.RuneCountInString(value)
	sample := &aisample.Sample{
		RouteID: "search-v1", PolicyVersion: "rev-1", Field: aisample.Field{Name: name, Location: location, Type: "string", Length: length}, Excerpt: value,
		Outline: aisample.Outline{Method: "GET", Route: "/search", Params: []aisample.Shape{{Name: name, Location: location, Type: "string", Length: length}}, Action: "allow", Reason: "POLICY_OK"},
	}
	if change != nil {
		change(sample)
	}
	return sample
}

func TestImpactReplayRebuildsOnlyWhatWasStoredWhole(t *testing.T) {
	masked := []struct {
		name   string
		sample *aisample.Sample
		reason string
	}{
		{"a redacted excerpt", impactLogicSample("query", "q", "mail [EMAIL]", func(s *aisample.Sample) { s.Redactions = 1 }), impactRedacted},
		{"a control character shown as a picture", impactLogicSample("query", "q", "tab\u2409here", nil), impactRedacted},
		{"a truncated excerpt", impactLogicSample("query", "q", "start of a long", func(s *aisample.Sample) { s.Truncated = true }), impactTruncated},
		{"an excerpt shorter than the value", impactLogicSample("query", "q", "short", func(s *aisample.Sample) { s.Field.Length = 600 }), impactTruncated},
		{"another parameter without a stored value", impactLogicSample("query", "q", "book", func(s *aisample.Sample) {
			s.Outline.Params = append(s.Outline.Params, aisample.Shape{Name: "page", Location: "query", Type: "integer", Length: 1})
		}), impactOtherFields},
		{"an uploaded file", impactLogicSample("query", "q", "book", func(s *aisample.Sample) { s.Outline.Files = []aisample.FileShape{{Field: "photo"}} }), impactOtherFields},
		{"a multipart body", impactLogicSample("body", "note", "book", func(s *aisample.Sample) { s.Outline.BodyKind = "multipart" }), impactOtherFields},
		{"a body next to a query sample", impactLogicSample("query", "q", "book", func(s *aisample.Sample) { s.Outline.BodyKind, s.Outline.BodyBytes = "json", 40 }), impactOtherFields},
		{"a nested body field", impactLogicSample("body", "items[].name", "book", func(s *aisample.Sample) { s.Outline.BodyKind = "json" }), impactOtherFields},
		{"a path parameter that is not the sample", impactLogicSample("query", "q", "book", func(s *aisample.Sample) { s.Outline.Route = "/shops/{shop}/search" }), impactOtherFields},
		{"a path sample without its place in the route", impactLogicSample("path", "id", "42", nil), impactUnreproduced},
		{"a body sample without a body kind", impactLogicSample("body", "note", "book", nil), impactUnreproduced},
	}
	for _, tc := range masked {
		build, reason := impactReplay(tc.sample, "shop.example.com")
		if build != nil || reason != tc.reason {
			t.Errorf("%s: got reason %q, want %q", tc.name, reason, tc.reason)
		}
	}

	build, reason := impactReplay(impactLogicSample("query", "q", "C++ & tea", nil), "shop.example.com")
	if reason != "" {
		t.Fatalf("an exact query sample should be replayable: %s", reason)
	}
	first, second := build(), build()
	if first.Method != "GET" || first.RawPath != "/search" || first.RawQuery != "q=C%2B%2B+%26+tea" || first.Host != "shop.example.com" || first.HasBody || first.ID == second.ID {
		t.Fatalf("query replay: %+v", first)
	}
	build, reason = impactReplay(impactLogicSample("path", "id", "a b", func(s *aisample.Sample) { s.Outline.Route = "/items/{id}/notes" }), "shop.example.com")
	if reason != "" || build().RawPath != "/items/a%20b/notes" || build().RawQuery != "" {
		t.Fatalf("path replay: %q", reason)
	}
	build, reason = impactReplay(impactLogicSample("body", "note", `say "hi"`, func(s *aisample.Sample) {
		s.Outline.Method, s.Outline.BodyKind, s.Outline.BodyBytes = "POST", "json", 19
	}), "shop.example.com")
	if reason != "" {
		t.Fatalf("json body replay: %s", reason)
	}
	if req := build(); req.Method != "POST" || string(req.Body) != `{"note":"say \"hi\""}` || !req.HasBody || req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("json body replay: %+v", req)
	}
	build, reason = impactReplay(impactLogicSample("body", "note", "a&b", func(s *aisample.Sample) { s.Outline.Method, s.Outline.BodyKind = "POST", "form" }), "shop.example.com")
	if reason != "" || string(build().Body) != "note=a%26b" || !strings.HasPrefix(build().Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		t.Fatalf("form body replay: %q", reason)
	}
}

func TestImpactRunCountsEventsOnceAndStopsAtTheDeadline(t *testing.T) {
	observed := impactLogicRoute("search-v1", "GET", "/search", "observe", 100)
	enforced := observed
	enforced.Mode = "enforce"
	active, candidate := impactIndex(impactLogicBundle(1, observed)), impactIndex(impactLogicBundle(1, enforced))
	start := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	var events []impactEvent
	for index := range 5 {
		events = append(events, impactEvent{route: "search-v1", version: "rev-1", mode: "observe", action: "allow", would: "block", origin: "security", severity: "HIGH", address: "203.0.113.9", session: "one", at: start.Add(time.Duration(index) * time.Second)})
	}
	for index := range 5 {
		events = append(events, impactEvent{route: "search-v1", version: "rev-1", mode: "observe", action: "allow", would: "block", origin: "security", severity: "HIGH", address: "203.0.113.9", session: []string{"two", "three"}[index%2], at: start.Add(time.Duration(index) * time.Second)})
	}
	events = append(events,
		impactEvent{route: "search-v1", version: "rev-1", mode: "observe", action: "allow", would: "allow", origin: "policy", severity: "NONE", session: "four", at: start},
		impactEvent{route: "search-v1", version: "rev-9", mode: "observe", action: "allow", would: "block", origin: "security", severity: "HIGH", session: "five", at: start},
		impactEvent{route: "search-v1", version: "rev-1", mode: "enforce", action: "block", would: "block", origin: "active_restriction", severity: "HIGH", session: "six", at: start},
	)
	report := &impactReport{Samples: impactSamples{Reasons: map[string]int{}}}
	run := newImpactRun(report, time.Now().Add(time.Minute))
	run.events(events, map[string]*impactTable{"rev-1": active}, active, candidate)
	run.finish(enforce.DefaultLimits())
	if report.Samples.Events != (impactTally{Evaluated: 13, Reliable: 11, Masked: 2}) || report.Samples.impactTally != report.Samples.Events || report.Samples.Reasons[impactVersion] != 1 || report.Samples.Reasons[impactRestriction] != 1 {
		t.Fatalf("tallies: %+v", report.Samples)
	}
	if report.Decisions.Changed != 10 || report.Decisions.AllowedToRefused != 10 || len(report.Decisions.Routes) != 1 || report.Decisions.Routes[0].AllowedToRefused != 10 || report.Decisions.Routes[0].Evaluated != 13 {
		t.Fatalf("decisions: %+v", report.Decisions)
	}
	if report.Sessions != (impactSessions{Affected: 3, NewlyRefused: 3, Unverified: 1}) {
		t.Fatalf("sessions: %+v", report.Sessions)
	}
	if report.Tasks.EligibleRefusals != 10 || report.Tasks.Addresses != 1 || report.Tasks.Sessions != 1 || report.Tasks.TemporaryTasks != 1 {
		t.Fatalf("tasks: %+v", report.Tasks)
	}

	same := &impactReport{Samples: impactSamples{Reasons: map[string]int{}}}
	run = newImpactRun(same, time.Now().Add(time.Minute))
	run.events(events, map[string]*impactTable{"rev-1": candidate}, candidate, candidate)
	run.finish(enforce.DefaultLimits())
	if same.Decisions.Changed != 0 || same.Tasks.Addresses != 0 || same.Tasks.Sessions != 0 || same.Tasks.EligibleRefusals != 0 || same.Samples.Reasons[impactUnreproduced] != 11 {
		t.Fatalf("events that contradict the mode of their version are not trusted: %+v %+v", same.Samples, same.Tasks)
	}

	late := &impactReport{Samples: impactSamples{Reasons: map[string]int{}}}
	run = newImpactRun(late, time.Now().Add(-time.Second))
	run.events(events, map[string]*impactTable{"rev-1": active}, active, candidate)
	run.finish(enforce.DefaultLimits())
	if !late.Partial.TimeLimitReached || late.Partial.Skipped != len(events) || late.Samples.Evaluated != 0 || late.Decisions.Changed != 0 {
		t.Fatalf("deadline: %+v", late)
	}

	crowded := &impactReport{Samples: impactSamples{Reasons: map[string]int{}}}
	run = newImpactRun(crowded, time.Now().Add(time.Minute))
	for index := range maxImpactRoutes + 7 {
		run.mask(&crowded.Samples.Events, "route-"+string(rune('a'+index/26))+string(rune('a'+index%26)), impactContent)
	}
	run.finish(enforce.DefaultLimits())
	if len(crowded.Decisions.Routes) != maxImpactRoutes || crowded.Decisions.RoutesOmitted != 7 || crowded.Decisions.Routes[0].RouteID != "route-aa" {
		t.Fatalf("route list should be capped and ordered: %d %d", len(crowded.Decisions.Routes), crowded.Decisions.RoutesOmitted)
	}
}
