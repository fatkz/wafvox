package usage

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/ids"
	"wafcore/internal/usagewire"
)

func (f *fixture) analyticsRecord(p place, origin, action, reason, rule, route, address string, at time.Time) {
	f.t.Helper()
	if memory, ok := f.store.(*Memory); ok {
		memory.AddRefusal(p.org, MemoryRefusal{Site: p.site, Origin: origin, Action: action, Reason: reason, Rule: rule, Route: route, Address: address, At: at})
		return
	}
	ctx := context.Background()
	err := f.app.Tx(ctx, p.org, "", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO waf.events (org_id, environment_id, site_id, agent_id, request_id, decision_id, route_id, policy_version, mode, action, would_action, origin, severity, reason_code, rule_id, http_status, client_address, at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 'rev-1', 'enforce', $8, 'block', $9, 'HIGH', $10, $11, 403, NULLIF($12, '')::inet, $13)`,
			p.org, p.env, p.site, p.agent, ids.New("req_"), ids.New("dec_"), route, action, origin, reason, rule, address, at)
		return err
	})
	if err != nil {
		f.t.Fatalf("event could not be stored: %v", err)
	}
}

func (f *fixture) analyticsService() *Service {
	f.t.Helper()
	now := f.base.Add(time.Hour)
	svc, err := New(Deps{Store: f.store, Now: func() time.Time { return now }})
	if err != nil {
		f.t.Fatal(err)
	}
	return svc
}

func analyticsTable(t *testing.T, svc *Service, actor *core.Actor, table string, query AnalyticsQuery) RefusalTableView {
	t.Helper()
	view, err := svc.RefusalTable(context.Background(), actor, table, query)
	if err != nil {
		t.Fatalf("%s table failed: %v", table, err)
	}
	return view
}

func analyticsKeys(view RefusalTableView) []string {
	out := []string{}
	for _, item := range view.Items {
		out = append(out, item.Key)
	}
	return out
}

func analyticsRefusalSuite(t *testing.T, f *fixture) {
	for _, item := range analyticsEvents(f) {
		for range item.count {
			f.analyticsRecord(item.p, item.origin, item.action, item.reason, item.rule, item.route, item.ip, f.base.Add(item.at))
		}
	}
	svc := f.analyticsService()
	query := AnalyticsQuery{From: f.base, To: f.base.Add(10 * time.Minute)}
	want := RefusalTotals{Refusals: 14, Security: 8, Validation: 4, Policy: 1, Restriction: 1, Routes: 5}

	reasons := analyticsTable(t, svc, f.actorA, RefusalsByReason, query)
	if reasons.Totals != want || reasons.Rows != 6 || reasons.Source != EventSource || reasons.From != stamp(f.base) || reasons.Truncated || reasons.Unlisted != 0 {
		t.Fatalf("reason table header: %+v", reasons)
	}
	if got := strings.Join(analyticsKeys(reasons), ","); got != "PAGE_TYPE/validation,SECURITY_SQLI/security,SECURITY_XSS/security,SECURITY_RCE/security,RESTRICTION_ACTIVE/active_restriction,ROUTE_UNKNOWN/policy" {
		t.Fatalf("reason order: %s", got)
	}
	sqli := reasons.Items[1]
	if sqli.ReasonCode != "SECURITY_SQLI" || sqli.Origin != "security" || sqli.Refusals != 3 || sqli.Sources != 0 || sqli.Routes != 2 || sqli.Rules != 2 || !near(sqli.Share, 3.0/14) ||
		sqli.Filters["reason"] != "SECURITY_SQLI" || sqli.Filters["origin"] != "security" || sqli.Filters["from"] != stamp(f.base) {
		t.Fatalf("reason row: %+v", sqli)
	}

	families := analyticsTable(t, svc, f.actorA, RefusalsByFamily, query)
	if got := strings.Join(analyticsKeys(families), ","); got != "contract,sql_injection,xss,command,policy,restriction" {
		t.Fatalf("family order: %s", got)
	}
	if len(families.Families) != len(CRSFamilies) || families.Totals != want || families.Rows != 6 {
		t.Fatalf("family table documents its ranges: %+v", families)
	}
	contract, injection := families.Items[0], families.Items[1]
	if contract.Refusals != 4 || contract.Rules != 1 || contract.TopRule != "page-type-v1" || contract.Validation != 4 || contract.Filters["reason"] != "PAGE_TYPE" || contract.Filters["origin"] != "validation" {
		t.Fatalf("contract family: %+v", contract)
	}
	if injection.Family != "sql_injection" || injection.Refusals != 3 || injection.Rules != 2 || injection.TopRule != "crs-942100" || injection.Sources != 0 || injection.Routes != 2 || injection.Filters["reason"] != "SECURITY_SQLI" {
		t.Fatalf("sql injection family: %+v", injection)
	}
	if restriction := families.Items[5]; restriction.Rules != 0 || restriction.TopRule != "" || restriction.Restriction != 1 || restriction.Filters["origin"] != "active_restriction" {
		t.Fatalf("restriction family: %+v", restriction)
	}

	routes := analyticsTable(t, svc, f.actorA, RefusalsByRoute, query)
	if got := strings.Join(analyticsKeys(routes), ","); got != f.A.site+"/search-v1,"+f.A2.site+"/upload-v1,"+f.A.site+"/checkout-v1,"+f.A.site+"/login-v1,"+f.A.site+"/unknown" {
		t.Fatalf("route order: %s", got)
	}
	search := routes.Items[0]
	if search.RouteID != "search-v1" || search.SiteID != f.A.site || search.Security != 5 || search.Validation != 4 || search.Refusals != 9 || search.Sources != 0 || search.Rules != 3 || search.Routes != 0 ||
		search.FirstAt != stamp(f.base.Add(time.Minute)) || search.LastAt != stamp(f.base.Add(4*time.Minute)) || search.Filters["route_id"] != "search-v1" || search.Filters["site"] != f.A.site {
		t.Fatalf("route row: %+v", search)
	}

	sources := analyticsTable(t, svc, f.actorA, RefusalsBySource, query)
	if got := strings.Join(analyticsKeys(sources), ","); got != "203.0.113.7,192.0.2.10,198.51.100.4,2001:db8::1" {
		t.Fatalf("source order: %s", got)
	}
	top := sources.Items[0]
	if top.ClientAddress != "203.0.113.7" || top.Refusals != 5 || top.Security != 4 || top.Restriction != 1 || top.Routes != 0 || top.Rules != 0 || top.Sources != 0 || top.Filters["client_address"] != "203.0.113.7" ||
		top.FirstAt != stamp(f.base.Add(time.Minute)) || top.LastAt != stamp(f.base.Add(5*time.Minute)) {
		t.Fatalf("source row: %+v", top)
	}
	if sources.Totals.Sources == nil || *sources.Totals.Sources != 4 || sources.Rows != 4 || sources.Totals.Refusals != 14 {
		t.Fatalf("the source table counts every source: %+v", sources.Totals)
	}
	limited := analyticsTable(t, svc, f.actorA, RefusalsBySource, AnalyticsQuery{From: query.From, To: query.To, Limit: 2})
	if len(limited.Items) != 2 || !limited.Truncated || limited.Unlisted != 5 || limited.Rows != 4 || *limited.Totals.Sources != 4 {
		t.Fatalf("limited sources: %+v", limited)
	}

	scoped := *f.actorA
	scoped.Environment = f.A2.env
	bound := analyticsTable(t, svc, &scoped, RefusalsByReason, AnalyticsQuery{From: query.From, To: query.To, Environment: f.A.env})
	if bound.Totals.Refusals != 2 || len(bound.Items) != 1 || bound.Items[0].ReasonCode != "SECURITY_RCE" {
		t.Fatalf("an environment-bound member sees its environment only: %+v", bound)
	}
	site := analyticsTable(t, svc, f.actorA, RefusalsByFamily, AnalyticsQuery{From: query.From, To: query.To, Site: f.A2.site})
	if site.Totals.Refusals != 2 || len(site.Items) != 1 || site.Items[0].Family != "command" {
		t.Fatalf("a site filter: %+v", site)
	}
	foreign := analyticsTable(t, svc, f.actorB, RefusalsBySource, query)
	if foreign.Totals.Refusals != 5 || len(foreign.Items) != 1 || foreign.Items[0].ClientAddress != "203.0.113.200" {
		t.Fatalf("the other organisation sees only its records: %+v", foreign)
	}
	for _, table := range []string{RefusalsByReason, RefusalsByFamily, RefusalsByRoute, RefusalsBySource} {
		data, _ := json.Marshal(analyticsTable(t, svc, f.actorA, table, query))
		if strings.Contains(string(data), "FOREIGN") || strings.Contains(string(data), "203.0.113.200") || strings.Contains(string(data), "203.0.113.99") {
			t.Fatalf("%s table leaks records of another organisation or allowed requests: %s", table, data)
		}
	}
	for _, item := range []struct {
		table string
		query AnalyticsQuery
		code  string
	}{
		{"agents", query, "TABLE_UNKNOWN"},
		{RefusalsByReason, AnalyticsQuery{From: query.To, To: query.From}, "RANGE_INVALID"},
		{RefusalsByReason, AnalyticsQuery{From: query.To.Add(-32 * Day), To: query.To}, "RANGE_TOO_LARGE"},
		{RefusalsByReason, AnalyticsQuery{From: query.From, To: query.To, Limit: MaxRefusalRows + 1}, "LIMIT_INVALID"},
		{RefusalsByReason, AnalyticsQuery{From: query.From, To: query.To, Site: "x"}, "SITE_INVALID"},
	} {
		_, err := svc.RefusalTable(context.Background(), f.actorA, item.table, item.query)
		wantCode(t, err, item.code)
	}
}

func TestAnalyticsRefusalTablesFromPostgres(t *testing.T) {
	analyticsRefusalSuite(t, postgresFixture(t))
}

func TestPostgresRuleFamiliesMatchTheGoMapping(t *testing.T) {
	f := postgresFixture(t)
	rules := []struct{ origin, rule string }{
		{"security", "crs-911100"}, {"security", "crs-913110"}, {"security", "crs-920100"}, {"security", "crs-921150"}, {"security", "crs-922110"},
		{"security", "crs-930100"}, {"security", "crs-931120"}, {"security", "crs-932100"}, {"security", "crs-933120"}, {"security", "crs-934110"},
		{"security", "crs-941160"}, {"security", "crs-942430"}, {"security", "942100"}, {"security", "crs-943120"}, {"security", "crs-944110"},
		{"security", "crs-949110"}, {"security", "crs-951110"}, {"security", "crs-959100"}, {"security", "crs-980170"}, {"security", "crs-990100"},
		{"security", "crs-9410"}, {"security", "crs-94110x"}, {"security", "q-html_tag-v1"}, {"validation", "page-type-v1"}, {"validation", "crs-942100"},
		{"active_restriction", ""}, {"policy", ""}, {"quota", ""},
	}
	want := map[string]uint64{}
	for index, item := range rules {
		f.analyticsRecord(f.A, item.origin, "block", "R"+strings.Repeat("X", index%5), item.rule, "search-v1", "", f.base.Add(time.Duration(index)*time.Second))
		want[RuleFamily(item.origin, item.rule)]++
	}
	rows, err := f.store.Refusals(context.Background(), f.A.org, Query{From: f.base, To: f.base.Add(time.Hour)}, RefusalsByFamily, MaxRefusalRows)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, row := range rows {
		got[row.Family] = row.Refusals
	}
	if len(got) != len(want) {
		t.Fatalf("families from SQL %v, from Go %v", got, want)
	}
	for family, count := range want {
		if got[family] != count {
			t.Fatalf("family %s: SQL %d, Go %d (%v)", family, got[family], count, got)
		}
	}
}

func TestPostgresAnalyticsReconcileWithTheSummary(t *testing.T) {
	f := postgresFixture(t)
	svc := f.analyticsService()
	at := f.base
	f.ingest(f.A, at.Add(30*time.Minute), record(newEpoch(), 1, at.Add(time.Minute),
		route("search-v1", usagewire.Counts{Allowed: 9, Forwarded: 9, BlockedValidation: 2}),
		route("checkout-v1", usagewire.Counts{BlockedSecurity: 3, Observed: 1, Forwarded: 1})))
	f.ingest(f.A2, at.Add(30*time.Minute), record(newEpoch(), 1, at.Add(2*time.Minute), route("upload-v1", usagewire.Counts{BlockedPolicy: 4, Unavailable: 1})))
	f.ingest(f.B, at.Add(30*time.Minute), record(newEpoch(), 1, at.Add(2*time.Minute), route("foreign-v1", usagewire.Counts{Allowed: 7777, Forwarded: 7777})))
	from, to := at, at.Add(10*time.Minute)
	summary, err := svc.Summary(context.Background(), f.actorA, SummaryQuery{From: from, To: to, Granularity: StepMinute})
	if err != nil || summary.Totals.Requests != 20 {
		t.Fatalf("summary: %+v %v", summary.Totals, err)
	}
	for _, dimension := range []string{DimensionOutcome, DimensionSite, DimensionRoute} {
		view, err := svc.Breakdown(context.Background(), f.actorA, AnalyticsQuery{Dimension: dimension, From: from, To: to})
		if err != nil {
			t.Fatal(err)
		}
		analyticsMatchesSummary(t, dimension, view.Totals, summary.Totals)
		analyticsMatchesSummary(t, dimension+" rows", analyticsSum(view.Items, view.Unlisted), summary.Totals)
		data, _ := json.Marshal(view)
		if strings.Contains(string(data), "7777") || strings.Contains(string(data), "foreign-v1") {
			t.Fatalf("%s breakdown leaks the other organisation: %s", dimension, data)
		}
	}
	series, err := svc.OutcomeSeries(context.Background(), f.actorA, AnalyticsQuery{From: from, To: to, Step: StepMinute, Compare: true})
	if err != nil {
		t.Fatal(err)
	}
	analyticsMatchesSummary(t, "series", series.Current.Totals, summary.Totals)
	if !series.Current.State.Complete || series.Previous == nil || series.Previous.Totals.Requests != 0 || series.Deltas["requests"].Change != 20 {
		t.Fatalf("series over a settled postgres range: %+v", series)
	}
	theirs, err := svc.Breakdown(context.Background(), f.actorB, AnalyticsQuery{Dimension: DimensionRoute, From: from, To: to})
	if err != nil || theirs.Totals.Requests != 7777 || len(theirs.Items) != 1 {
		t.Fatalf("the other organisation: %+v %v", theirs, err)
	}
}

func analyticsCSV(t *testing.T, got reply) [][]string {
	t.Helper()
	if got.status != http.StatusOK || !strings.HasPrefix(got.header.Get("Content-Type"), "text/csv") || !strings.HasPrefix(got.header.Get("Content-Disposition"), "attachment;") ||
		got.header.Get("Cache-Control") != "no-store" || got.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("csv response: %d %v %s", got.status, got.header, got.body)
	}
	rows, err := csv.NewReader(bytes.NewReader(got.body)).ReadAll()
	if err != nil || len(rows) < 1 {
		t.Fatalf("csv is not well formed: %v %s", err, got.body)
	}
	return rows
}

func TestAnalyticsOverHTTPWithCSVExports(t *testing.T) {
	h := newHarness(t)
	from, to := h.analyticsLedger()
	at := h.minuteAt(9)
	h.store.AddRefusal(orgA, MemoryRefusal{Site: siteOne, Origin: "security", Action: "block", Reason: "SECURITY_XSS", Rule: "crs-941100", Route: `=HYPERLINK("http://x")`, Address: "203.0.113.7", At: at})
	h.store.AddRefusal(orgA, MemoryRefusal{Site: siteOne, Origin: "validation", Action: "block", Reason: "PAGE_TYPE", Rule: "+cmd", Route: "-route", Address: "198.51.100.4", At: at})
	h.store.AddRefusal(orgB, MemoryRefusal{Site: siteOne, Origin: "security", Action: "block", Reason: "FOREIGN_REASON", Rule: "crs-941100", Route: "foreign-v1", Address: "203.0.113.200", At: at})
	web := h.serve()
	base := "/api/v1/orgs/" + orgA + "/analytics"
	window := "?" + between(from, to)
	paths := []string{"/breakdown" + window + "&dimension=route", "/breakdown" + window + "&dimension=site", "/breakdown" + window + "&dimension=outcome",
		"/series" + window + "&compare=true", "/refusals/reason" + window, "/refusals/family" + window, "/refusals/route" + window, "/refusals/source" + window}
	for _, path := range paths {
		for _, role := range core.Roles {
			got := web.call(http.MethodGet, base+path, orgA, role, "")
			if got.status != http.StatusOK || !strings.HasPrefix(got.header.Get("Content-Type"), "application/json") {
				t.Fatalf("GET %s as %s: %d %s", path, role, got.status, got.body)
			}
			if strings.Contains(string(got.body), "7777") || strings.Contains(string(got.body), "FOREIGN") || strings.Contains(string(got.body), "203.0.113.200") {
				t.Fatalf("GET %s returned figures of another organisation: %s", path, got.body)
			}
		}
		outsider := web.call(http.MethodGet, strings.Replace(base, orgA, orgB, 1)+path, orgA, core.RoleOwner, "")
		if outsider.status != http.StatusNotFound {
			t.Fatalf("GET %s for another organisation: %d %s", path, outsider.status, outsider.body)
		}
	}
	var series OutcomeSeriesView
	got := web.call(http.MethodGet, base+"/series"+window+"&step=minute&compare=true", orgA, core.RoleReadOnly, "")
	if err := json.Unmarshal(got.body, &series); err != nil || series.Previous == nil || series.Current.Totals.Requests != 26 || len(series.Current.Points) != 60 {
		t.Fatalf("series over http: %d %s", got.status, got.body)
	}
	exporters := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleAnalyst: true}
	for _, path := range []string{"/breakdown" + window + "&dimension=route&format=csv", "/refusals/route" + window + "&format=csv"} {
		for _, role := range core.Roles {
			got := web.call(http.MethodGet, base+path, orgA, role, "")
			if !exporters[role] {
				if got.status != http.StatusForbidden || got.code() != "PERMISSION_DENIED" {
					t.Fatalf("csv %s as %s must need the export permission: %d %s", path, role, got.status, got.body)
				}
				continue
			}
			analyticsCSV(t, got)
		}
	}
	routes := analyticsCSV(t, web.call(http.MethodGet, base+"/breakdown"+window+"&dimension=route&format=csv", orgA, core.RoleAnalyst, ""))
	if strings.Join(routes[0], ",") != "site_id,route_id,requests,refusals,refusal_rate,share,allowed,observed,blocked_validation,blocked_security,blocked_policy,blocked_restriction,unavailable,latency_p50_ms,latency_p95_ms,latency_p99_ms,latency_samples" || len(routes) != 6 {
		t.Fatalf("route csv: %v", routes)
	}
	if last := routes[len(routes)-1]; last[0] != "" || last[1] != "unlisted" || last[2] != "0" {
		t.Fatalf("the route csv ends with the unlisted row: %v", last)
	}
	refused := analyticsCSV(t, web.call(http.MethodGet, base+"/refusals/route"+window+"&format=csv", orgA, core.RoleOwner, ""))
	width := len(refused[0])
	cells := map[string]bool{}
	for _, row := range refused {
		if len(row) != width {
			t.Fatalf("every csv row has the header's width: %v", refused)
		}
		for _, cell := range row {
			cells[cell] = true
			if cell != "" && strings.ContainsAny(cell[:1], "=+-@\t\r") {
				t.Fatalf("a cell could run as a spreadsheet formula: %q", cell)
			}
		}
	}
	if !cells[`'=HYPERLINK("http://x")`] || !cells["'-route"] {
		t.Fatalf("formula-like cells are neutralised, not dropped: %v", refused)
	}
	rules := analyticsCSV(t, web.call(http.MethodGet, base+"/refusals/family"+window+"&format=csv", orgA, core.RoleOwner, ""))
	for _, row := range rules {
		for _, cell := range row {
			if strings.HasPrefix(cell, "+") {
				t.Fatalf("family csv: %v", rules)
			}
		}
	}
	if disposition := web.call(http.MethodGet, base+"/refusals/source"+window+"&format=csv", orgA, core.RoleOwner, "").header.Get("Content-Disposition"); !strings.Contains(disposition, `filename="analytics-source-`) {
		t.Fatalf("csv file name: %s", disposition)
	}
	for _, item := range []struct{ path, code string }{
		{"/breakdown" + window + "&dimension=agent", "DIMENSION_INVALID"},
		{"/breakdown" + window, "DIMENSION_INVALID"},
		{"/breakdown" + window + "&dimension=site&format=xml", "FORMAT_INVALID"},
		{"/series" + window + "&compare=maybe", "COMPARE_INVALID"},
		{"/series" + window + "&format=csv", "FORMAT_INVALID"},
		{"/series" + window + "&step=week", "STEP_INVALID"},
		{"/refusals/reason" + window + "&limit=0", "LIMIT_INVALID"},
		{"/refusals/reason" + window + "&limit=101", "LIMIT_INVALID"},
		{"/refusals/reason?from=now&to=later", "RANGE_INVALID"},
		{"/refusals/reason", "RANGE_INVALID"},
		{"/breakdown?dimension=site&" + between(to.Add(-500*Day), to), "RANGE_TOO_LARGE"},
		{"/refusals/source" + window + "&environment=nope", "ENVIRONMENT_INVALID"},
	} {
		if got := web.call(http.MethodGet, base+item.path, orgA, core.RoleOwner, ""); got.status != http.StatusBadRequest || got.code() != item.code {
			t.Fatalf("GET %s: %d %s, want %s", item.path, got.status, got.body, item.code)
		}
	}
	if got := web.call(http.MethodGet, base+"/refusals/agents"+window, orgA, core.RoleOwner, ""); got.status != http.StatusNotFound || got.code() != "TABLE_UNKNOWN" {
		t.Fatalf("unknown table: %d %s", got.status, got.body)
	}
}

func analyticsTrimmed(t *testing.T, f *fixture, table string, query Query) []RefusalRow {
	t.Helper()
	rows, err := f.store.Refusals(context.Background(), f.A.org, query, table, MaxRefusalRows)
	if err != nil {
		t.Fatalf("%s rows: %v", table, err)
	}
	for index := range rows {
		rows[index] = trimRefusal(table, rows[index])
	}
	return rows
}

func TestPostgresRefusalRollupsMatchTheEvents(t *testing.T) {
	f := postgresFixture(t)
	for _, item := range analyticsEvents(f) {
		for range item.count {
			f.analyticsRecord(item.p, item.origin, item.action, item.reason, item.rule, item.route, item.ip, f.base.Add(item.at))
		}
	}
	raw := Query{From: f.base, To: f.base.Add(10 * time.Minute)}
	rolled := Query{From: f.base, To: f.base.Add(time.Hour)}
	if hourly(raw) || !hourly(rolled) {
		t.Fatalf("the two ranges must take the two paths")
	}
	compare := func(label string) {
		t.Helper()
		for _, table := range []string{RefusalsTotal, RefusalsByReason, RefusalsByFamily, RefusalsByRoute, RefusalsBySource} {
			left, right := analyticsTrimmed(t, f, table, raw), analyticsTrimmed(t, f, table, rolled)
			if !reflect.DeepEqual(left, right) {
				t.Fatalf("%s %s: events %+v, hourly rollups %+v", label, table, left, right)
			}
		}
	}
	compare("after insert")
	f.dropSite(f.A2)
	compare("after a site was removed")
	if total := analyticsTrimmed(t, f, RefusalsTotal, rolled); total[0].Refusals != 12 {
		t.Fatalf("rollups of the removed site are gone: %+v", total)
	}
}

func TestPostgresHourRollupsFollowTheMinuteRows(t *testing.T) {
	f := postgresFixture(t)
	at := f.base
	one, two := newEpoch(), newEpoch()
	f.ingest(f.A, at.Add(time.Hour), record(one, 1, at.Add(time.Minute), route("search-v1", usagewire.Counts{Allowed: 4, Forwarded: 4}), route("login-v1", usagewire.Counts{BlockedSecurity: 2})))
	f.ingest(f.A, at.Add(time.Hour), record(one, 2, at.Add(2*time.Minute), route("search-v1", usagewire.Counts{BlockedValidation: 3})))
	f.ingest(f.A, at.Add(time.Hour), record(two, 1, at.Add(time.Minute), route("search-v1", usagewire.Counts{Allowed: 5, Forwarded: 5}), route("other-v1", usagewire.Counts{Unavailable: 1})))
	f.ingest(f.A2, at.Add(time.Hour), record(newEpoch(), 1, at.Add(3*time.Minute), route("upload-v1", usagewire.Counts{BlockedPolicy: 6})))
	check := func(label string) {
		t.Helper()
		hours := f.totals(f.A.org, Query{From: at, To: at.Add(time.Hour), Step: StepHour, BySite: true})
		minutes := f.totals(f.A.org, Query{From: at, To: at.Add(time.Hour), Step: StepMinute, BySite: true})
		merged := map[string]Totals{}
		for _, bucket := range minutes {
			sum := merged[bucket.SiteID]
			sum.Merge(bucket.Totals)
			merged[bucket.SiteID] = sum
		}
		if len(hours) != len(merged) {
			t.Fatalf("%s: hour buckets %+v, minute sites %+v", label, hours, merged)
		}
		for _, bucket := range hours {
			if !sameStored(bucket.Totals, merged[bucket.SiteID]) {
				t.Fatalf("%s: hour rollup %+v differs from its minutes %+v", label, bucket.Totals, merged[bucket.SiteID])
			}
		}
		byHour, err := f.store.Routes(context.Background(), f.A.org, Query{From: at, To: at.Add(time.Hour)}, MaxRoutes)
		if err != nil {
			t.Fatal(err)
		}
		byMinute, err := f.store.Routes(context.Background(), f.A.org, Query{From: at.Add(time.Minute), To: at.Add(30 * time.Minute)}, MaxRoutes)
		if err != nil || !reflect.DeepEqual(byHour, byMinute) {
			t.Fatalf("%s: route rollups %+v differ from route minutes %+v (%v)", label, byHour, byMinute, err)
		}
	}
	check("after ingest and a second stream in the same minute")
	f.dropSite(f.A2)
	check("after a site was removed")
	if left := f.totals(f.A.org, Query{From: at, To: at.Add(time.Hour), Step: StepHour, BySite: true}); len(left) != 1 || left[0].Totals.Requests() != 15 {
		t.Fatalf("the removed site leaves no hour rollup: %+v", left)
	}
}
