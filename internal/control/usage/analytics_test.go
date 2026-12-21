package usage

import (
	"context"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

func analyticsActor(org string) *core.Actor {
	return member(org, core.RoleReadOnly)
}

func (h *harness) analyticsLedger() (time.Time, time.Time) {
	h.t.Helper()
	first, second, third := newEpoch(), newEpoch(), newEpoch()
	h.send(agentOf(orgA, siteOne, agent1),
		record(first, 1, h.minuteAt(10),
			route("search-v1", usagewire.Counts{Allowed: 5, Forwarded: 5}),
			route("checkout-v1", usagewire.Counts{BlockedSecurity: 2}),
			route("login-v1", usagewire.Counts{BlockedValidation: 3})),
		record(first, 2, h.minuteAt(9),
			route("search-v1", usagewire.Counts{Observed: 4, Forwarded: 4}),
			route("checkout-v1", usagewire.Counts{BlockedPolicy: 1, BlockedRestriction: 1, Unavailable: 2})))
	h.send(agentOf(orgA, siteTwo, agent2), record(second, 1, h.minuteAt(8), route("search-v1", usagewire.Counts{Allowed: 7, Forwarded: 7, BlockedSecurity: 1})))
	h.send(agentOf(orgB, siteOne, agent1), record(third, 1, h.minuteAt(8), route("foreign-v1", usagewire.Counts{Allowed: 7777, Forwarded: 7777})))
	return h.minuteAt(60), h.minuteAt(0)
}

func (h *harness) breakdown(actor *core.Actor, query AnalyticsQuery) BreakdownView {
	h.t.Helper()
	view, err := h.svc.Breakdown(context.Background(), actor, query)
	if err != nil {
		h.t.Fatalf("breakdown failed: %v", err)
	}
	return view
}

func analyticsSum(items []BreakdownItem, unlisted Figures) Figures {
	var out Figures
	for _, item := range append(append([]BreakdownItem(nil), items...), BreakdownItem{Figures: unlisted}) {
		out.Requests += item.Requests
		out.Refusals += item.Refusals
		out.Allowed += item.Allowed
		out.Observed += item.Observed
		out.BlockedValidation += item.BlockedValidation
		out.BlockedSecurity += item.BlockedSecurity
		out.BlockedPolicy += item.BlockedPolicy
		out.BlockedRestriction += item.BlockedRestriction
		out.Unavailable += item.Unavailable
	}
	if out.Requests > 0 {
		out.RefusalRate = float64(out.Refusals) / float64(out.Requests)
	}
	return out
}

func analyticsMatchesSummary(t *testing.T, label string, figures Figures, totals TotalsView) {
	t.Helper()
	want := OutcomeCounts{
		Allowed: totals.Allowed, Observed: totals.Observed, BlockedValidation: totals.BlockedValidation, BlockedSecurity: totals.BlockedSecurity,
		BlockedPolicy: totals.BlockedPolicy, BlockedRestriction: totals.BlockedRestriction, Unavailable: totals.Unavailable,
	}
	if figures.Requests != totals.Requests || figures.Refusals != totals.Blocked || figures.OutcomeCounts != want {
		t.Fatalf("%s: analytics %+v differ from the usage summary %+v", label, figures, totals)
	}
}

func TestAnalyticsBreakdownsAddUpToTheUsageSummary(t *testing.T) {
	h := newHarness(t)
	from, to := h.analyticsLedger()
	summary, err := h.svc.Summary(context.Background(), analyticsActor(orgA), SummaryQuery{From: from, To: to, Granularity: StepMinute})
	if err != nil || summary.Totals.Requests != 26 {
		t.Fatalf("usage summary: %+v %v", summary.Totals, err)
	}
	for _, dimension := range []string{DimensionOutcome, DimensionSite, DimensionRoute} {
		view := h.breakdown(analyticsActor(orgA), AnalyticsQuery{Dimension: dimension, From: from, To: to})
		if view.Dimension != dimension || view.From != stamp(from) || view.To != stamp(to) || view.Source != TrafficSource {
			t.Fatalf("%s header: %+v", dimension, view)
		}
		analyticsMatchesSummary(t, dimension+" totals", view.Totals, summary.Totals)
		analyticsMatchesSummary(t, dimension+" rows", analyticsSum(view.Items, view.Unlisted), summary.Totals)
		if !near(view.Totals.RefusalRate, 8.0/26) {
			t.Fatalf("%s refusal rate: %v", dimension, view.Totals.RefusalRate)
		}
	}

	outcomes := h.breakdown(analyticsActor(orgA), AnalyticsQuery{Dimension: DimensionOutcome, From: from, To: to})
	wanted := map[string]uint64{OutcomeAllowed: 12, OutcomeObserved: 4, OutcomeBlockedValidation: 3, OutcomeBlockedSecurity: 3, OutcomeBlockedPolicy: 1, OutcomeBlockedRestriction: 1, OutcomeUnavailable: 2}
	if len(outcomes.Items) != len(Outcomes) {
		t.Fatalf("one row per outcome: %+v", outcomes.Items)
	}
	for index, item := range outcomes.Items {
		if item.Outcome == nil || *item.Outcome != Outcomes[index] || item.Key != Outcomes[index] || item.Requests != wanted[item.Key] || !near(item.Share, float64(wanted[item.Key])/26) {
			t.Fatalf("outcome row %d: %+v", index, item)
		}
		blocked := strings.HasPrefix(item.Key, "blocked_")
		if blocked && item.Refusals != item.Requests || !blocked && item.Refusals != 0 || item.LatencyMS != nil {
			t.Fatalf("outcome row %s refusals and latency: %+v", item.Key, item)
		}
	}
	if got := outcomes.Items[3].Filters; got["origin"] != "security" || got["from"] != stamp(from) || got["to"] != stamp(to) {
		t.Fatalf("security refusals link to their events: %v", got)
	}
	if got := outcomes.Items[0].Filters; got["action"] != "allow" {
		t.Fatalf("allowed requests link to allowed events: %v", got)
	}
	if outcomes.Items[1].Filters != nil || outcomes.Items[6].Filters != nil {
		t.Fatalf("outcomes without refusal records carry no events link: %+v %+v", outcomes.Items[1], outcomes.Items[6])
	}

	sites := h.breakdown(analyticsActor(orgA), AnalyticsQuery{Dimension: DimensionSite, From: from, To: to})
	if len(sites.Items) != 2 || *sites.Items[0].SiteID != siteOne || sites.Items[0].Requests != 18 || sites.Items[0].Refusals != 7 || *sites.Items[1].SiteID != siteTwo || sites.Items[1].Requests != 8 {
		t.Fatalf("site rows: %+v", sites.Items)
	}
	cells := cellsAt(3, 18)
	first := sites.Items[0]
	if first.LatencyMS == nil || first.LatencySamples != 18 || !near(first.LatencyMS.P50, directQuantile(cells, 0.5)*1000) || !near(first.LatencyMS.P99, directQuantile(cells, 0.99)*1000) {
		t.Fatalf("site latency comes from the ledger histograms: %+v", first)
	}
	if first.Filters["site"] != siteOne || !near(first.RefusalRate, 7.0/18) || sites.LatencySamples != 26 {
		t.Fatalf("site row link and rate: %+v %d", first, sites.LatencySamples)
	}

	routes := h.breakdown(analyticsActor(orgA), AnalyticsQuery{Dimension: DimensionRoute, From: from, To: to, Limit: 2})
	if len(routes.Items) != 2 || !routes.Truncated || *routes.Items[0].RouteID != "search-v1" || *routes.Items[0].SiteID != siteOne || routes.Items[0].Requests != 9 ||
		*routes.Items[1].SiteID != siteTwo || routes.Items[1].Requests != 8 || routes.Items[1].Refusals != 1 {
		t.Fatalf("route rows: %+v", routes.Items)
	}
	if routes.Unlisted.Requests != 9 || routes.Unlisted.Refusals != 7 || routes.Items[0].LatencyMS != nil {
		t.Fatalf("routes beyond the limit stay in the unlisted row: %+v", routes.Unlisted)
	}
	if got := routes.Items[0].Filters; got["site"] != siteOne || got["route_id"] != "search-v1" {
		t.Fatalf("route row link: %v", got)
	}
	whole := h.breakdown(analyticsActor(orgA), AnalyticsQuery{Dimension: DimensionRoute, From: from, To: to})
	if len(whole.Items) != 4 || whole.Truncated || whole.Unlisted.Requests != 0 {
		t.Fatalf("all routes fit: %+v", whole)
	}
}

func TestAnalyticsFollowScopeEnvironmentAndPermission(t *testing.T) {
	h := newHarness(t)
	from, to := h.analyticsLedger()
	scoped := analyticsActor(orgA)
	scoped.Environment = envTwo
	view := h.breakdown(scoped, AnalyticsQuery{Dimension: DimensionSite, Environment: envOne, From: from, To: to})
	if view.Totals.Requests != 8 || len(view.Items) != 1 || *view.Items[0].SiteID != siteTwo {
		t.Fatalf("an environment-bound member sees only its environment: %+v", view)
	}
	if mine := h.breakdown(scoped, AnalyticsQuery{Dimension: DimensionOutcome, Site: siteOne, From: from, To: to}); mine.Totals.Requests != 0 {
		t.Fatalf("a site outside the bound environment shows nothing: %+v", mine.Totals)
	}
	if picked := h.breakdown(analyticsActor(orgA), AnalyticsQuery{Dimension: DimensionOutcome, Environment: envOne, From: from, To: to}); picked.Totals.Requests != 18 {
		t.Fatalf("an environment filter: %+v", picked.Totals)
	}
	other := h.breakdown(analyticsActor(orgB), AnalyticsQuery{Dimension: DimensionRoute, From: from, To: to})
	if other.Totals.Requests != 7777 || len(other.Items) != 1 || *other.Items[0].RouteID != "foreign-v1" {
		t.Fatalf("the other organisation sees its own ledger only: %+v", other)
	}
	keyless := &core.Actor{Kind: "api_key", KeyID: "k1", OrgID: orgA, Permissions: map[string]bool{}}
	for _, call := range []func() error{
		func() error {
			_, err := h.svc.Breakdown(context.Background(), keyless, AnalyticsQuery{Dimension: DimensionSite, From: from, To: to})
			return err
		},
		func() error {
			_, err := h.svc.OutcomeSeries(context.Background(), keyless, AnalyticsQuery{From: from, To: to})
			return err
		},
		func() error {
			_, err := h.svc.RefusalTable(context.Background(), keyless, RefusalsBySource, AnalyticsQuery{From: from, To: to})
			return err
		},
	} {
		wantCode(t, call(), "PERMISSION_DENIED")
	}
	bad := []struct {
		query AnalyticsQuery
		code  string
	}{
		{AnalyticsQuery{Dimension: "agent", From: from, To: to}, "DIMENSION_INVALID"},
		{AnalyticsQuery{Dimension: DimensionSite, From: to, To: from}, "RANGE_INVALID"},
		{AnalyticsQuery{Dimension: DimensionSite, Site: "nope", From: from, To: to}, "SITE_INVALID"},
		{AnalyticsQuery{Dimension: DimensionSite, Environment: "nope", From: from, To: to}, "ENVIRONMENT_INVALID"},
		{AnalyticsQuery{Dimension: DimensionRoute, From: to.Add(-40 * Day), To: to}, "RANGE_TOO_LARGE"},
		{AnalyticsQuery{Dimension: DimensionRoute, From: from, To: to, Limit: MaxRoutes + 1}, "LIMIT_INVALID"},
		{AnalyticsQuery{Dimension: DimensionSite, From: to.Add(-401 * Day), To: to}, "RANGE_TOO_LARGE"},
	}
	for _, item := range bad {
		_, err := h.svc.Breakdown(context.Background(), analyticsActor(orgA), item.query)
		wantCode(t, err, item.code)
	}
}

func (h *harness) outcomeSeries(query AnalyticsQuery) OutcomeSeriesView {
	h.t.Helper()
	view, err := h.svc.OutcomeSeries(context.Background(), analyticsActor(orgA), query)
	if err != nil {
		h.t.Fatalf("outcome series failed: %v", err)
	}
	return view
}

func TestAnalyticsSeriesComparesWithThePreviousPeriodOfEqualLength(t *testing.T) {
	h := newHarness(t)
	epoch := newEpoch()
	h.send(agentOf(orgA, siteOne, agent1),
		record(epoch, 1, h.minuteAt(14), route("search-v1", usagewire.Counts{Allowed: 4, Forwarded: 4})),
		record(epoch, 2, h.minuteAt(12), route("search-v1", usagewire.Counts{BlockedSecurity: 2})),
		record(epoch, 3, h.minuteAt(9), route("search-v1", usagewire.Counts{Allowed: 6, Forwarded: 6, BlockedSecurity: 1})),
		record(epoch, 4, h.minuteAt(6), route("search-v1", usagewire.Counts{BlockedValidation: 3})))
	from, to := h.minuteAt(10), h.minuteAt(5)
	view := h.outcomeSeries(AnalyticsQuery{From: from.Add(20 * time.Second), To: to, Step: StepMinute, Compare: true})
	if view.Step != StepMinute || view.StepSeconds != 60 || view.Source != TrafficSource || view.Current.From != stamp(from) || view.Current.To != stamp(to) {
		t.Fatalf("series header: %+v", view)
	}
	if len(view.Current.Points) != 5 || view.Current.Points[0].At != stamp(from) || view.Current.Points[1].Allowed != 6 || view.Current.Points[1].Refusals != 1 ||
		view.Current.Points[1].Requests != 7 || !near(view.Current.Points[1].RefusalRate, 1.0/7) || view.Current.Points[4].BlockedValidation != 3 || view.Current.Points[2].Requests != 0 {
		t.Fatalf("current points: %+v", view.Current.Points)
	}
	if view.Current.Points[1].LatencySamples != 7 || !near(view.Current.Points[1].LatencyMS.P95, directQuantile(cellsAt(3, 7), 0.95)*1000) {
		t.Fatalf("latency per point: %+v", view.Current.Points[1])
	}
	if view.Previous == nil || view.Previous.From != stamp(from.Add(-5*time.Minute)) || view.Previous.To != stamp(from) || len(view.Previous.Points) != 5 ||
		view.Previous.Points[1].Allowed != 4 || view.Previous.Points[3].BlockedSecurity != 2 || view.Previous.Totals.Requests != 6 {
		t.Fatalf("previous window: %+v", view.Previous)
	}
	requests := view.Deltas["requests"]
	if requests.Current != 10 || requests.Previous != 6 || requests.Change != 4 || requests.Ratio == nil || !near(*requests.Ratio, 4.0/6) {
		t.Fatalf("requests delta: %+v", requests)
	}
	refusals := view.Deltas["refusals"]
	if refusals.Current != 4 || refusals.Previous != 2 || refusals.Change != 2 || refusals.Ratio == nil || !near(*refusals.Ratio, 1) {
		t.Fatalf("refusals delta: %+v", refusals)
	}
	if rate := view.Deltas["refusal_rate"]; !near(rate.Current, 0.4) || !near(rate.Previous, 2.0/6) || !near(rate.Change, 0.4-2.0/6) {
		t.Fatalf("refusal rate delta: %+v", rate)
	}
	if validation := view.Deltas["blocked_validation"]; validation.Current != 3 || validation.Previous != 0 || validation.Ratio != nil {
		t.Fatalf("a delta from zero has no ratio: %+v", validation)
	}
	for _, key := range append(append([]string{"requests", "refusals", "refusal_rate"}, Outcomes...), "latency_p50_ms", "latency_p95_ms", "latency_p99_ms") {
		if _, found := view.Deltas[key]; !found {
			t.Fatalf("delta %s is missing: %+v", key, view.Deltas)
		}
	}
	plain := h.outcomeSeries(AnalyticsQuery{From: from, To: to, Step: StepMinute})
	if plain.Previous != nil || len(plain.Deltas) != 0 || plain.Current.Totals.Requests != 10 {
		t.Fatalf("no comparison was asked for: %+v", plain)
	}
	hours := h.outcomeSeries(AnalyticsQuery{From: h.minuteAt(0).Add(-4 * time.Hour).Add(7 * time.Minute), To: h.minuteAt(0)})
	if hours.Step != StepHour || len(hours.Current.Points) != 4 || hours.Current.Totals.Requests != 16 || hours.Current.Points[3].Requests != 16 {
		t.Fatalf("a four hour span is stepped by the hour on aligned buckets: %+v", hours)
	}
	if !strings.HasSuffix(hours.Current.Points[0].At, ":00:00Z") {
		t.Fatalf("hour buckets start on the hour: %+v", hours.Current.Points[0])
	}
	open := h.outcomeSeries(AnalyticsQuery{From: from, To: h.clock.Now().Add(time.Minute), Step: StepMinute})
	if open.Current.State.Settled || open.Current.State.Complete {
		t.Fatalf("a range that has not settled is provisional: %+v", open.Current.State)
	}
	settled := h.outcomeSeries(AnalyticsQuery{From: from.Add(-time.Hour), To: from, Step: StepMinute})
	if !settled.Current.State.Settled || !settled.Current.State.Complete || settled.Current.State.Partial {
		t.Fatalf("a settled range without gaps is complete: %+v", settled.Current.State)
	}
	old := h.outcomeSeries(AnalyticsQuery{From: h.minuteAt(0).Add(-100 * Day), To: h.minuteAt(0).Add(-100*Day + 2*time.Hour), Step: StepHour, Compare: true})
	if !old.Current.State.Partial || old.Current.State.Complete || !old.Previous.State.Partial || old.Current.State.DataFrom == "" {
		t.Fatalf("minute buckets older than the minute retention are partial: %+v", old)
	}
	for _, item := range []struct {
		query AnalyticsQuery
		code  string
	}{
		{AnalyticsQuery{From: from, To: to, Step: "week"}, "STEP_INVALID"},
		{AnalyticsQuery{From: from.Add(-2 * Day), To: to, Step: StepMinute}, "RANGE_TOO_LARGE"},
		{AnalyticsQuery{To: to}, "RANGE_INVALID"},
	} {
		_, err := h.svc.OutcomeSeries(context.Background(), analyticsActor(orgA), item.query)
		wantCode(t, err, item.code)
	}
}

func TestAnalyticsSeriesTotalsEqualTheUsageSummary(t *testing.T) {
	h := newHarness(t)
	from, to := h.analyticsLedger()
	summary, err := h.svc.Summary(context.Background(), analyticsActor(orgA), SummaryQuery{From: from, To: to, Granularity: StepMinute})
	if err != nil {
		t.Fatal(err)
	}
	view := h.outcomeSeries(AnalyticsQuery{From: from, To: to, Step: StepMinute, Compare: true})
	analyticsMatchesSummary(t, "series totals", view.Current.Totals, summary.Totals)
	var points Figures
	for _, point := range view.Current.Points {
		points.Requests += point.Requests
		points.Refusals += point.Refusals
		points.OutcomeCounts.Allowed += point.Allowed
		points.OutcomeCounts.Observed += point.Observed
		points.OutcomeCounts.BlockedValidation += point.BlockedValidation
		points.OutcomeCounts.BlockedSecurity += point.BlockedSecurity
		points.OutcomeCounts.BlockedPolicy += point.BlockedPolicy
		points.OutcomeCounts.BlockedRestriction += point.BlockedRestriction
		points.OutcomeCounts.Unavailable += point.Unavailable
	}
	analyticsMatchesSummary(t, "series points", points, summary.Totals)
	if view.Current.LatencySamples != summary.Totals.Total.Count || !near(view.Current.LatencyMS.P99, summary.Totals.Total.P99MS) {
		t.Fatalf("series latency must equal the summary latency: %+v %+v", view.Current, summary.Totals.Total)
	}
}

func TestRuleFamiliesFollowTheCoreRuleSetRanges(t *testing.T) {
	cases := []struct{ origin, rule, family string }{
		{"security", "crs-941100", "xss"},
		{"security", "crs-942100", "sql_injection"},
		{"security", "942260", "sql_injection"},
		{"security", "crs-930120", "file_path"},
		{"security", "crs-931100", "file_path"},
		{"security", "crs-932160", "command"},
		{"security", "crs-933100", "php"},
		{"security", "crs-934100", "node"},
		{"security", "crs-920350", "protocol"},
		{"security", "crs-921110", "protocol"},
		{"security", "crs-922100", "protocol"},
		{"security", "crs-911100", "protocol"},
		{"security", "crs-913100", "scanner"},
		{"security", "crs-943100", "session_fixation"},
		{"security", "crs-944100", "java"},
		{"security", "crs-949110", "anomaly"},
		{"security", "crs-951100", "data_leakage"},
		{"security", "crs-999999", FamilyOtherCRS},
		{"security", "crs-94210", FamilySecurity},
		{"security", "q-html_tag-v1", FamilySecurity},
		{"validation", "crs-941100", "xss"},
		{"validation", "page-type-v1", FamilyContract},
		{"active_restriction", "", FamilyRestriction},
		{"policy", "", FamilyPolicy},
		{"quota", "", FamilyPolicy},
	}
	for _, item := range cases {
		if got := RuleFamily(item.origin, item.rule); got != item.family {
			t.Fatalf("family of %s/%s = %q, want %q", item.origin, item.rule, got, item.family)
		}
	}
}

type analyticsEvent struct {
	p                                       place
	origin, action, reason, rule, route, ip string
	at                                      time.Duration
	count                                   int
}

func analyticsEvents(f *fixture) []analyticsEvent {
	return []analyticsEvent{
		{f.A, "security", "block", "SECURITY_XSS", "crs-941100", "search-v1", "203.0.113.7", time.Minute, 3},
		{f.A, "security", "block", "SECURITY_SQLI", "crs-942100", "search-v1", "198.51.100.4", 2 * time.Minute, 2},
		{f.A, "security", "rate_limit", "SECURITY_SQLI", "crs-942200", "checkout-v1", "203.0.113.7", 3 * time.Minute, 1},
		{f.A, "validation", "block", "PAGE_TYPE", "page-type-v1", "search-v1", "192.0.2.10", 4 * time.Minute, 4},
		{f.A, "active_restriction", "block", "RESTRICTION_ACTIVE", "", "login-v1", "203.0.113.7", 5 * time.Minute, 1},
		{f.A, "security", "allow", "SECURITY_XSS", "crs-941100", "search-v1", "203.0.113.99", 5 * time.Minute, 2},
		{f.A, "validation", "block", "PAGE_TYPE", "page-type-v1", "search-v1", "192.0.2.10", -time.Minute, 1},
		{f.A, "policy", "block", "ROUTE_UNKNOWN", "", "unknown", "", 6 * time.Minute, 1},
		{f.A2, "security", "block", "SECURITY_RCE", "crs-932100", "upload-v1", "2001:db8::1", 6 * time.Minute, 2},
		{f.B, "security", "block", "FOREIGN_REASON", "crs-941100", "foreign-v1", "203.0.113.200", time.Minute, 5},
	}
}

func TestAnalyticsRefusalTablesFromMemory(t *testing.T) {
	analyticsRefusalSuite(t, memoryFixture(t))
}
