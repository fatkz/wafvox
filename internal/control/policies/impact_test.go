package policies_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/fleet"
	"wafcore/internal/control/policies"
	"wafcore/internal/ids"
	"wafcore/internal/policy"
)

type impactTallyView struct {
	Evaluated int `json:"evaluated"`
	Reliable  int `json:"reliable"`
	Masked    int `json:"masked"`
}

type impactRouteView struct {
	RouteID string `json:"route_id"`
	impactTallyView
	AllowedToRefused int `json:"allowed_to_refused"`
	RefusedToAllowed int `json:"refused_to_allowed"`
	ObservedOnly     int `json:"observed_only"`
}

type impactView struct {
	State     string `json:"state"`
	Candidate struct {
		Kind     string  `json:"kind"`
		ID       *string `json:"id"`
		Label    *string `json:"label"`
		Revision *int64  `json:"revision"`
	} `json:"candidate"`
	Baseline *struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	} `json:"baseline"`
	Window struct {
		From  string `json:"from"`
		To    string `json:"to"`
		Hours int    `json:"hours"`
	} `json:"window"`
	Samples struct {
		impactTallyView
		Events  impactTallyView `json:"events"`
		Fields  impactTallyView `json:"field_samples"`
		Reasons map[string]int  `json:"masked_reasons"`
	} `json:"samples"`
	Decisions struct {
		Changed          int               `json:"changed"`
		AllowedToRefused int               `json:"allowed_to_refused"`
		RefusedToAllowed int               `json:"refused_to_allowed"`
		ObservedOnly     int               `json:"observed_only"`
		Routes           []impactRouteView `json:"routes"`
		RoutesOmitted    int               `json:"routes_omitted"`
	} `json:"decisions"`
	Sessions struct {
		Affected     int `json:"affected"`
		NewlyRefused int `json:"newly_refused"`
		NewlyAllowed int `json:"newly_allowed"`
		Unverified   int `json:"unverified"`
	} `json:"sessions"`
	Tasks struct {
		Estimate         bool `json:"estimate"`
		EligibleRefusals int  `json:"eligible_refusals"`
		Addresses        int  `json:"addresses"`
		Sessions         int  `json:"sessions"`
		TemporaryTasks   int  `json:"temporary_tasks"`
		Thresholds       struct {
			Severity        string `json:"severity"`
			Count           int    `json:"count"`
			WindowSeconds   int    `json:"window_seconds"`
			DurationSeconds int    `json:"duration_seconds"`
		} `json:"thresholds"`
	} `json:"tasks"`
	Limits struct {
		MaxEvents   int   `json:"max_events"`
		MaxSamples  int   `json:"max_samples"`
		MaxVersions int   `json:"max_versions"`
		TimeLimitMS int64 `json:"time_limit_ms"`
	} `json:"limits"`
	Partial struct {
		EventsCapped     bool `json:"events_capped"`
		SamplesCapped    bool `json:"samples_capped"`
		TimeLimitReached bool `json:"time_limit_reached"`
		Skipped          int  `json:"skipped"`
	} `json:"partial"`
	GeneratedAt string `json:"generated_at"`
}

func impactSetup(t *testing.T, limits policies.ImpactLimits) *harness {
	t.Helper()
	app, clock := coretest.New(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	policies.Register(mux, mux, app, policies.Deps{Signer: private, Impact: limits})
	fleet.Register(nil, mux, app, fleet.Deps{})
	return &harness{t: t, app: app, clock: clock, handler: mux, public: public}
}

func impactRead(k *kit, query string) (impactView, string) {
	k.h.t.Helper()
	var out impactView
	got := expect(k.h.t, k.owner.Do("GET", k.base+"/impact"+query, nil), 200, "", "impact read")
	got.JSON(k.h.t, &out)
	return out, string(got.Body)
}

type impactSeed struct {
	route, version, mode, action, would, origin, severity, reason, address, session string
	ago                                                                             time.Duration
}

func impactSession(letter string) string {
	return strings.Repeat(letter, 64)
}

func impactRefusal(version, mode, session, address string, ago time.Duration) impactSeed {
	action := "block"
	if mode == "observe" {
		action = "allow"
	}
	return impactSeed{route: "search-v1", version: version, mode: mode, action: action, would: "block", origin: "security", severity: "HIGH", reason: "SECURITY_XSS", address: address, session: session, ago: ago}
}

func impactEvents(k *kit, agent core.AgentIdentity, seeds ...impactSeed) {
	k.h.t.Helper()
	ctx := context.Background()
	now := k.h.clock.Now()
	err := k.h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		for _, seed := range seeds {
			status := 200
			if seed.action != "allow" {
				status = 403
			}
			_, err := tx.Exec(ctx, `INSERT INTO waf.events (org_id, environment_id, site_id, agent_id, request_id, decision_id, route_id, policy_version, mode, action, would_action, origin, severity, reason_code, http_status, client_address, session_ref, at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, nullif($16, '')::inet, $17, $18)`,
				k.tenant.OrgID, k.site.EnvironmentID, k.site.SiteID, agent.AgentID, ids.New("req_"), ids.New("dec_"), seed.route, seed.version, seed.mode, seed.action, seed.would,
				seed.origin, seed.severity, seed.reason, status, seed.address, seed.session, now.Add(-seed.ago))
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		k.h.t.Fatalf("could not store events: %v", err)
	}
}

func impactQuerySample(version, value string, change func(sample *aisample.Sample)) aisample.Sample {
	length := utf8.RuneCountInString(value)
	sample := aisample.Sample{
		ID: ids.New("smp_"), RouteID: "search-v1", PolicyVersion: version, Trigger: aisample.TriggerRandom,
		Field:   aisample.Field{Name: "q", Location: "query", Type: "string", Length: length},
		Excerpt: value,
		Outline: aisample.Outline{Method: "GET", Route: "/search", Params: []aisample.Shape{{Name: "q", Location: "query", Type: "string", Length: length}}, Action: "allow", Reason: "POLICY_OK"},
	}
	if change != nil {
		change(&sample)
	}
	return sample
}

func impactSamples(k *kit, agent core.AgentIdentity, samples ...aisample.Sample) {
	k.h.t.Helper()
	ctx := context.Background()
	now := k.h.clock.Now()
	err := k.h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		for _, sample := range samples {
			sample.At = now.Add(-time.Minute)
			raw, err := json.Marshal(sample)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO waf.ai_samples (org_id, id, site_id, agent_id, received_at, sample, sample_trigger, route_id, field_location, field_name)
				VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10)`,
				k.tenant.OrgID, sample.ID, k.site.SiteID, agent.AgentID, sample.At, string(raw), sample.Trigger, sample.RouteID, sample.Field.Location, sample.Field.Name)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		k.h.t.Fatalf("could not store samples: %v", err)
	}
}

func impactRoute(t *testing.T, mode string, longest int) policy.Route {
	t.Helper()
	route := searchRoute(t, 100)
	route.Mode = mode
	query := append([]policy.Param(nil), route.Query...)
	for index := range query {
		if query[index].Name == "q" {
			query[index].MaxLength = &longest
		}
	}
	route.Query = query
	return route
}

func impactPublish(k *kit, route policy.Route) versionView {
	k.h.t.Helper()
	k.put(route)
	k.record("search", probe("q", "book"), "allow", "POLICY_OK")
	return k.activated()
}

func impactRow(t *testing.T, view impactView, route string) impactRouteView {
	t.Helper()
	for _, row := range view.Decisions.Routes {
		if row.RouteID == route {
			return row
		}
	}
	t.Fatalf("impact has no row for route %s: %+v", route, view.Decisions.Routes)
	return impactRouteView{}
}

func TestImpactCountsAModeChangeOverStoredEventsInBothDirections(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	active := impactPublish(k, impactRoute(t, "observe", 100))
	k.put(impactRoute(t, "enforce", 100))
	agent := k.agent()
	label := active.Label
	var seeds []impactSeed
	for index := range 5 {
		seeds = append(seeds, impactRefusal(label, "observe", impactSession("a"), "203.0.113.9", time.Duration(10+10*index)*time.Second))
	}
	for index := range 2 {
		seeds = append(seeds, impactRefusal(label, "observe", impactSession("b"), "203.0.113.10", time.Duration(60+10*index)*time.Second))
	}
	for index := range 5 {
		seeds = append(seeds, impactRefusal(label, "observe", impactSession("c"), "203.0.113.11", time.Duration(1+3*index)*time.Minute))
	}
	for index := range 3 {
		seeds = append(seeds, impactSeed{route: "search-v1", version: label, mode: "observe", action: "allow", would: "block", origin: "validation", severity: "LOW", reason: "PAGE_RANGE", session: impactSession("d"), ago: time.Duration(index+1) * time.Second})
	}
	for index := range 4 {
		seeds = append(seeds, impactSeed{route: "search-v1", version: label, mode: "observe", action: "allow", would: "allow", origin: "policy", severity: "NONE", reason: "POLICY_OK", address: "203.0.113.12", session: impactSession("e"), ago: time.Duration(index+1) * time.Second})
	}
	seeds = append(seeds,
		impactSeed{route: "search-v1", version: label, mode: "enforce", action: "block", would: "block", origin: "active_restriction", severity: "HIGH", reason: "RESTRICTION_ACTIVE", address: "203.0.113.13", session: impactSession("f"), ago: time.Minute},
		impactRefusal("rev-99", "observe", impactSession("0"), "203.0.113.14", time.Minute),
		impactSeed{route: "unmatched", version: label, mode: "enforce", action: "block", would: "block", origin: "policy", severity: "LOW", reason: "ROUTE_UNKNOWN", address: "203.0.113.15", ago: time.Minute},
		impactRefusal(label, "observe", impactSession("1"), "203.0.113.16", 30*time.Hour),
	)
	impactEvents(k, agent, seeds...)

	view, body := impactRead(k, "")
	if view.State != "ready" || view.Baseline == nil || view.Baseline.Label != label || view.Baseline.ID != active.ID || view.Candidate.Kind != "draft" || view.Candidate.Revision == nil || view.Window.Hours != 24 {
		t.Fatalf("impact header: %s", body)
	}
	if view.Samples.Evaluated != 22 || view.Samples.Reliable != 20 || view.Samples.Masked != 2 || view.Samples.Events != view.Samples.impactTallyView || view.Samples.Fields != (impactTallyView{}) {
		t.Fatalf("sample counts: %s", body)
	}
	if len(view.Samples.Reasons) != 2 || view.Samples.Reasons["restriction"] != 1 || view.Samples.Reasons["version_unknown"] != 1 {
		t.Fatalf("masked reasons: %s", body)
	}
	if view.Decisions.Changed != 15 || view.Decisions.AllowedToRefused != 15 || view.Decisions.RefusedToAllowed != 0 || view.Decisions.ObservedOnly != 0 || view.Decisions.RoutesOmitted != 0 || len(view.Decisions.Routes) != 2 {
		t.Fatalf("changed decisions: %s", body)
	}
	if row := impactRow(t, view, "search-v1"); row != (impactRouteView{RouteID: "search-v1", impactTallyView: impactTallyView{Evaluated: 21, Reliable: 19, Masked: 2}, AllowedToRefused: 15}) || view.Decisions.Routes[0].RouteID != "search-v1" {
		t.Fatalf("search route row: %+v", view.Decisions.Routes)
	}
	if row := impactRow(t, view, "unmatched"); row != (impactRouteView{RouteID: "unmatched", impactTallyView: impactTallyView{Evaluated: 1, Reliable: 1}}) {
		t.Fatalf("unmatched row: %+v", row)
	}
	if view.Sessions.Affected != 4 || view.Sessions.NewlyRefused != 4 || view.Sessions.NewlyAllowed != 0 || view.Sessions.Unverified != 1 {
		t.Fatalf("sessions: %s", body)
	}
	if !view.Tasks.Estimate || view.Tasks.EligibleRefusals != 12 || view.Tasks.Addresses != 1 || view.Tasks.Sessions != 1 || view.Tasks.TemporaryTasks != 1 {
		t.Fatalf("task estimate: %s", body)
	}
	if view.Tasks.Thresholds.Severity != "HIGH" || view.Tasks.Thresholds.Count != 5 || view.Tasks.Thresholds.WindowSeconds != 120 || view.Tasks.Thresholds.DurationSeconds != 600 {
		t.Fatalf("thresholds: %s", body)
	}
	if view.Limits.MaxEvents != 5000 || view.Limits.MaxSamples != 300 || view.Limits.TimeLimitMS != 2000 || view.Limits.MaxVersions != 6 || view.Partial != (impactView{}).Partial {
		t.Fatalf("limits: %s", body)
	}
	for _, private := range []string{impactSession("a"), "203.0.113", "RESTRICTION_ACTIVE"} {
		if strings.Contains(body, private) {
			t.Fatalf("impact response carries %q: %s", private, body)
		}
	}

	wide, body := impactRead(k, "?hours=48")
	if wide.Window.Hours != 48 || wide.Decisions.AllowedToRefused != 16 || wide.Sessions.Affected != 5 || wide.Samples.Evaluated != 23 {
		t.Fatalf("wider window: %s", body)
	}
	for _, query := range []string{"?hours=0", "?hours=169", "?hours=day"} {
		expect(t, k.owner.Do("GET", k.base+"/impact"+query, nil), 400, "WINDOW_INVALID", "window "+query)
	}

	enforced := k.activated()
	k.put(impactRoute(t, "observe", 100))
	back, body := impactRead(k, "")
	if back.Baseline == nil || back.Baseline.Label != enforced.Label || back.Decisions.Changed != 15 || back.Decisions.RefusedToAllowed != 15 || back.Decisions.AllowedToRefused != 0 {
		t.Fatalf("reverse direction: %s", body)
	}
	if back.Sessions.Affected != 4 || back.Sessions.NewlyAllowed != 4 || back.Sessions.NewlyRefused != 0 || back.Tasks.EligibleRefusals != 0 || back.Tasks.Addresses != 0 || back.Tasks.Sessions != 0 || back.Tasks.TemporaryTasks != 0 {
		t.Fatalf("reverse direction sessions and tasks: %s", body)
	}
	if back.Samples.Reliable != 20 || back.Samples.Masked != 2 {
		t.Fatalf("events recorded under an older version should be carried: %s", body)
	}
}

func TestImpactMarksEventsWhoseRequestIsNeededToDecide(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	active := impactPublish(k, searchRoute(t, 100))
	agent := k.agent()
	var seeds []impactSeed
	for index := range 3 {
		seeds = append(seeds, impactSeed{route: "search-v1", version: active.Label, mode: "enforce", action: "block", would: "block", origin: "validation", severity: "LOW", reason: "PAGE_RANGE", session: impactSession("a"), ago: time.Duration(index+1) * time.Second})
	}
	seeds = append(seeds,
		impactSeed{route: "search-v1", version: active.Label, mode: "enforce", action: "allow", would: "allow", origin: "policy", severity: "NONE", reason: "POLICY_OK", session: impactSession("b"), ago: time.Second},
		impactSeed{route: "unmatched", version: active.Label, mode: "enforce", action: "block", would: "block", origin: "policy", severity: "LOW", reason: "ROUTE_UNKNOWN", session: impactSession("c"), ago: time.Second},
		impactSeed{route: "search-v1", version: active.Label, mode: "observe", action: "allow", would: "block", origin: "security", severity: "HIGH", reason: "SECURITY_XSS", session: impactSession("d"), ago: time.Second},
	)
	impactEvents(k, agent, seeds...)

	same, body := impactRead(k, "")
	if same.Samples.Evaluated != 6 || same.Samples.Reliable != 5 || same.Samples.Masked != 1 || same.Samples.Reasons["not_reproduced"] != 1 || same.Decisions.Changed != 0 || same.Sessions.Affected != 0 {
		t.Fatalf("an unchanged draft should change nothing and distrust an event that contradicts its version: %s", body)
	}

	find := searchRoute(t, 100)
	find.ID, find.Path = "find-v1", "/find"
	k.put(find)
	added, body := impactRead(k, "")
	if added.Samples.Reliable != 4 || added.Samples.Masked != 2 || added.Samples.Reasons["content_not_stored"] != 1 || added.Decisions.Changed != 0 {
		t.Fatalf("a new route leaves the decisions of an untouched static route exact and the unmatched ones unknown: %s", body)
	}

	k.put(searchRoute(t, 50))
	changed, body := impactRead(k, "")
	if changed.Samples.Evaluated != 6 || changed.Samples.Reliable != 0 || changed.Samples.Masked != 6 || changed.Samples.Reasons["content_not_stored"] != 5 || changed.Samples.Reasons["not_reproduced"] != 1 {
		t.Fatalf("events of a route whose rules changed cannot be replayed: %s", body)
	}
	if changed.Decisions.Changed != 0 || changed.Sessions.Affected != 0 || changed.Sessions.Unverified != 4 || changed.Tasks.EligibleRefusals != 0 || changed.Tasks.TemporaryTasks != 0 {
		t.Fatalf("masked events must not be guessed: %s", body)
	}
	if row := impactRow(t, changed, "search-v1"); row.Masked != 5 || row.Reliable != 0 {
		t.Fatalf("masked events by route: %+v", changed.Decisions.Routes)
	}
}

func TestImpactReplaysExactFieldSamplesAndMarksMaskedOnes(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	active := impactPublish(k, impactRoute(t, "enforce", 100))
	k.put(impactRoute(t, "enforce", 5))
	agent := k.agent()
	label := active.Label
	const private = "garden hose"
	impactSamples(k, agent,
		impactQuerySample(label, private, nil),
		impactQuerySample(label, "book", nil),
		impactQuerySample(label, "<script>alert(1)</script>", func(sample *aisample.Sample) { sample.Outline.Action, sample.Outline.Reason = "block", "SECURITY_XSS" }),
		impactQuerySample(label, "mail [EMAIL]", func(sample *aisample.Sample) { sample.Redactions = 1 }),
		impactQuerySample(label, "long search te", func(sample *aisample.Sample) { sample.Truncated, sample.Field.Length = true, 900 }),
		impactQuerySample(label, "tulip", func(sample *aisample.Sample) {
			sample.Outline.Params = append(sample.Outline.Params, aisample.Shape{Name: "page", Location: "query", Type: "integer", Length: 1})
		}),
		impactQuerySample(label, "daisy", func(sample *aisample.Sample) { sample.Outline.Action, sample.Outline.Reason = "block", "SECURITY_XSS" }),
		impactQuerySample("rev-77", "rose", nil),
	)

	view, body := impactRead(k, "")
	if view.Samples.Fields != (impactTallyView{Evaluated: 8, Reliable: 3, Masked: 5}) || view.Samples.Events != (impactTallyView{}) || view.Samples.impactTallyView != view.Samples.Fields {
		t.Fatalf("field sample counts: %s", body)
	}
	for _, reason := range []string{"redacted", "truncated", "other_fields", "not_reproduced", "version_unknown"} {
		if view.Samples.Reasons[reason] != 1 {
			t.Fatalf("masked reason %s: %s", reason, body)
		}
	}
	if view.Decisions.Changed != 1 || view.Decisions.AllowedToRefused != 1 || view.Decisions.RefusedToAllowed != 0 || view.Decisions.ObservedOnly != 0 {
		t.Fatalf("field sample decisions: %s", body)
	}
	if row := impactRow(t, view, "search-v1"); row.Evaluated != 8 || row.AllowedToRefused != 1 || row.Masked != 5 {
		t.Fatalf("field sample route row: %+v", row)
	}
	if view.Sessions != (impactView{}).Sessions || view.Tasks.EligibleRefusals != 0 || view.Tasks.TemporaryTasks != 0 {
		t.Fatalf("field samples carry no session or address and must not be counted as either: %s", body)
	}
	for _, value := range []string{private, "alert", "tulip", "EMAIL"} {
		if strings.Contains(body, value) {
			t.Fatalf("impact response reflects a sampled value %q: %s", value, body)
		}
	}

	built := k.build()
	versioned, body := impactRead(k, "?version="+built.ID)
	if versioned.Candidate.Kind != "version" || versioned.Candidate.ID == nil || *versioned.Candidate.ID != built.ID || versioned.Candidate.Label == nil || *versioned.Candidate.Label != built.Label ||
		versioned.Decisions.AllowedToRefused != 1 || versioned.Samples.Fields != view.Samples.Fields {
		t.Fatalf("impact of a built version: %s", body)
	}
	expect(t, k.owner.Do("GET", k.base+"/impact?version="+unknownID, nil), 404, "VERSION_UNKNOWN", "unknown version")
	expect(t, k.owner.Do("GET", k.base+"/impact?version=rev-2", nil), 404, "VERSION_UNKNOWN", "malformed version")

	k.put(impactRoute(t, "observe", 5))
	observed, body := impactRead(k, "")
	if observed.Decisions.ObservedOnly != 1 || observed.Decisions.AllowedToRefused != 0 || observed.Decisions.RefusedToAllowed != 1 || observed.Decisions.Changed != 1 {
		t.Fatalf("a draft in observe mode refuses nothing and reports what it would refuse: %s", body)
	}
	if row := impactRow(t, observed, "search-v1"); row.ObservedOnly != 1 || row.RefusedToAllowed != 1 {
		t.Fatalf("observe mode route row: %+v", row)
	}
}

func TestImpactReportsHonestEmptyStates(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	empty, body := impactRead(k, "")
	if empty.State != "no_baseline" || empty.Baseline != nil || empty.Samples.Evaluated != 0 || empty.Decisions.Routes == nil || empty.Samples.Reasons == nil {
		t.Fatalf("site without a published version: %s", body)
	}
	k.put(searchRoute(t, 100))
	if draft, body := impactRead(k, ""); draft.State != "no_baseline" || draft.Candidate.Revision == nil {
		t.Fatalf("draft without a published version: %s", body)
	}
	k.record("search", probe("q", "book"), "allow", "POLICY_OK")
	active := k.activated()
	quiet, body := impactRead(k, "")
	if quiet.State != "ready" || quiet.Samples.Evaluated != 0 || quiet.Decisions.Changed != 0 || quiet.Sessions.Affected != 0 || quiet.Tasks.TemporaryTasks != 0 || !quiet.Tasks.Estimate || len(quiet.Decisions.Routes) != 0 {
		t.Fatalf("published site without stored samples: %s", body)
	}
	agent := k.agent()
	impactEvents(k, agent, impactRefusal(active.Label, "enforce", impactSession("a"), "203.0.113.9", time.Second))
	expect(t, k.owner.Do("DELETE", k.base+"/draft/routes/search-v1", map[string]any{"revision": k.draft().Revision}), 200, "", "route deletion")
	if cleared, body := impactRead(k, ""); cleared.State != "no_candidate" || cleared.Baseline == nil || cleared.Samples.Evaluated != 0 {
		t.Fatalf("empty draft: %s", body)
	}
}

func TestImpactWorkIsBoundedAndSaysSo(t *testing.T) {
	seed := func(h *harness) *kit {
		k := h.tenant("test")
		active := impactPublish(k, impactRoute(t, "observe", 100))
		k.put(impactRoute(t, "enforce", 100))
		agent := k.agent()
		var seeds []impactSeed
		for index := range 3 {
			seeds = append(seeds, impactRefusal(active.Label, "observe", impactSession("a"), "203.0.113.9", time.Duration(index+1)*time.Second))
		}
		for index := range 2 {
			seeds = append(seeds, impactRefusal(active.Label, "observe", impactSession("b"), "203.0.113.10", time.Duration(index+1)*time.Hour))
		}
		impactEvents(k, agent, seeds...)
		impactSamples(k, agent, impactQuerySample(active.Label, "book", nil), impactQuerySample(active.Label, "pen", nil), impactQuerySample(active.Label, "ink", nil), impactQuerySample(active.Label, "desk", nil))
		return k
	}

	capped, body := impactRead(seed(impactSetup(t, policies.ImpactLimits{Events: 3, Samples: 2})), "")
	if !capped.Partial.EventsCapped || !capped.Partial.SamplesCapped || capped.Partial.TimeLimitReached || capped.Partial.Skipped != 0 || capped.Limits.MaxEvents != 3 || capped.Limits.MaxSamples != 2 {
		t.Fatalf("caps should be reported: %s", body)
	}
	if capped.Samples.Events.Evaluated != 3 || capped.Samples.Fields.Evaluated != 2 || capped.Samples.Evaluated != 5 || capped.Decisions.AllowedToRefused != 3 || capped.Sessions.Affected != 1 {
		t.Fatalf("only the newest stored events and samples up to the cap are evaluated: %s", body)
	}

	whole, body := impactRead(seed(setup(t)), "")
	if whole.Partial != (impactView{}).Partial || whole.Samples.Events.Evaluated != 5 || whole.Samples.Fields.Reliable != 4 || whole.Sessions.Affected != 2 {
		t.Fatalf("below the caps nothing is partial: %s", body)
	}

	late, body := impactRead(seed(impactSetup(t, policies.ImpactLimits{Budget: time.Nanosecond})), "")
	if !late.Partial.TimeLimitReached || late.Partial.Skipped != 9 || late.Samples.Evaluated != 0 || late.Decisions.Changed != 0 || late.Limits.TimeLimitMS != 0 || late.State != "ready" {
		t.Fatalf("an exhausted time limit should stop the work and report what was skipped: %s", body)
	}

	for _, limits := range []policies.ImpactLimits{{Events: 1 << 30, Samples: 1 << 30, Budget: time.Hour}, {Events: -1, Samples: -1, Budget: -1}} {
		bounded, body := impactRead(impactSetup(t, limits).tenant("test"), "")
		if bounded.Limits.MaxEvents != 5000 || bounded.Limits.MaxSamples != 300 || bounded.Limits.TimeLimitMS != 2000 {
			t.Fatalf("configured limits cannot exceed the built-in caps: %s", body)
		}
	}
}

func TestImpactStaysInsideTheTenantTheSiteAndThePermission(t *testing.T) {
	h := setup(t)
	a, b := h.tenant("test"), h.tenant("test")
	other := a.sibling("test")
	labels := map[*kit]string{}
	for _, each := range []*kit{a, b, other} {
		labels[each] = impactPublish(each, impactRoute(t, "observe", 100)).Label
		each.put(impactRoute(t, "enforce", 100))
	}
	impactEvents(a, a.agent(), impactRefusal(labels[a], "observe", impactSession("a"), "203.0.113.9", time.Second))
	agentB := b.agent()
	for index := range 4 {
		impactEvents(b, agentB, impactRefusal(labels[b], "observe", impactSession("b"), "203.0.113.10", time.Duration(index+1)*time.Second))
	}
	impactSamples(b, agentB, impactQuerySample(labels[b], "book", nil))
	agentOther := other.agent()
	for index := range 2 {
		impactEvents(other, agentOther, impactRefusal(labels[other], "observe", impactSession("c"), "203.0.113.11", time.Duration(index+1)*time.Second))
	}

	for each, want := range map[*kit][2]int{a: {1, 0}, b: {4, 1}, other: {2, 0}} {
		view, body := impactRead(each, "")
		if view.Samples.Events.Evaluated != want[0] || view.Samples.Fields.Evaluated != want[1] || view.Decisions.AllowedToRefused != want[0] || view.Sessions.Affected != 1 {
			t.Fatalf("impact counts rows of another organization or site: %s", body)
		}
	}
	foreign := expect(t, a.owner.Do("GET", a.org+"/sites/"+b.site.SiteID+"/policy/impact", nil), 404, "SITE_UNKNOWN", "another organization's site")
	missing := a.owner.Do("GET", a.org+"/sites/"+unknownID+"/policy/impact", nil)
	if missing.Status != foreign.Status || missing.Code() != foreign.Code() {
		t.Fatalf("a foreign site can be told apart from a missing one: %d %s", missing.Status, missing.Body)
	}
	expect(t, a.owner.Do("GET", b.base+"/impact", nil), 404, "ORGANIZATION_UNKNOWN", "another organization's path")
	foreignVersion := b.build()
	expect(t, a.owner.Do("GET", a.base+"/impact?version="+foreignVersion.ID, nil), 404, "VERSION_UNKNOWN", "another organization's version")
	siblingVersion := other.build()
	expect(t, a.owner.Do("GET", a.base+"/impact?version="+siblingVersion.ID, nil), 404, "VERSION_UNKNOWN", "another site's version")

	reader, _ := a.member(core.RoleReadOnly)
	expect(t, reader.Do("GET", a.base+"/impact", nil), 200, "", "read-only member")
	expect(t, h.apiKey(a.tenant, "", core.EventRead).Do("GET", a.base+"/impact", nil), 403, "PERMISSION_DENIED", "key without the policy read permission")
	scoped := h.apiKey(a.tenant, a.site.EnvironmentID, core.PolicyRead)
	expect(t, scoped.Do("GET", a.base+"/impact", nil), 200, "", "key scoped to the environment")
	expect(t, scoped.Do("GET", other.base+"/impact", nil), 404, "SITE_UNKNOWN", "key scoped to another environment")
	expect(t, (&coretest.Client{T: t, Handler: h.handler}).Do("GET", a.base+"/impact", nil), 401, "", "no credentials")
}

func TestImpactWritesNothing(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	active := impactPublish(k, impactRoute(t, "observe", 100))
	k.put(impactRoute(t, "enforce", 100))
	agent := k.agent()
	var seeds []impactSeed
	for index := range 6 {
		seeds = append(seeds, impactRefusal(active.Label, "observe", impactSession("a"), "203.0.113.9", time.Duration(index+1)*time.Second))
	}
	impactEvents(k, agent, seeds...)
	impactSamples(k, agent, impactQuerySample(active.Label, "garden hose", nil), impactQuerySample(active.Label, "mail [EMAIL]", func(sample *aisample.Sample) { sample.Redactions = 1 }))
	built := k.build()
	reader, _ := k.member(core.RoleReadOnly)

	tables := []string{
		"audit_log", "events", "ai_samples", "policy_drafts", "policy_versions", "policy_tests", "policy_rollout", "policy_canary_agents",
		"managed_restrictions", "restriction_previews", "agent_commands", "connectors", "alerts", "refusal_hours",
	}
	h.quietAlerts(k.tenant)
	before := map[string]int{}
	for _, table := range tables {
		before[table] = h.count(k.tenant, table)
	}
	state := k.snapshot()
	for who, client := range map[string]*coretest.Client{"owner": k.owner, "read-only member": reader} {
		for _, query := range []string{"", "?hours=1", "?version=" + built.ID} {
			var view impactView
			expect(t, client.Do("GET", k.base+"/impact"+query, nil), 200, "", who+" impact"+query).JSON(t, &view)
			if view.Tasks.Addresses != 1 || view.Tasks.Sessions != 1 || view.Decisions.AllowedToRefused != 6 || view.Samples.Fields.Reliable != 1 || view.Samples.Fields.Masked != 1 {
				t.Fatalf("%s impact%s should foresee a restriction without creating one: %+v", who, query, view)
			}
		}
	}
	for _, table := range tables {
		if after := h.count(k.tenant, table); after != before[table] {
			t.Fatalf("looking at the impact changed the %s table: %d -> %d", table, before[table], after)
		}
	}
	if now := k.snapshot(); !state.same(now) {
		t.Fatalf("looking at the impact changed the policy state: %+v -> %+v", state, now)
	}
}
