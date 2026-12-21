package usage

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

func (h *harness) trafficSummary(org string, query TrafficQuery) TrafficSummaryView {
	h.t.Helper()
	view, err := h.svc.TrafficSummary(context.Background(), member(org, core.RoleReadOnly), query)
	if err != nil {
		h.t.Fatalf("traffic summary failed: %v", err)
	}
	return view
}

func TestTrafficSummaryIsAViewOverTheLedger(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(30)
	lossy := steady
	lossy.OriginFailed = 2
	h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 10, lossy)
	h.traffic(orgA, siteTwo, agent2, newEpoch(), 1, start, 10, mix{Allowed: 40, Security: 2})
	h.traffic(orgB, siteOne, agent1, newEpoch(), 1, start, 10, mix{Allowed: 7777})
	view := h.trafficSummary(orgA, TrafficQuery{Site: siteOne, From: start.Add(20 * time.Second), To: start.Add(9*time.Minute + 30*time.Second)})
	if view.From != stamp(start) || view.To != stamp(start.Add(10*time.Minute)) || view.Source != TrafficSource || view.SamplingRate != 1 || view.GeneratedAt != stamp(h.clock.Now()) {
		t.Fatalf("summary header: %+v", view)
	}
	if view.Requests != 1190 || view.Allowed != 1000 || view.Blocked != 130 || view.WouldBlock != 50 || view.ValidationRejected != 70 || view.SecurityRejected != 30 ||
		view.PolicyRejected != 20 || view.RestrictionRejected != 10 || view.Unavailable != 10 || view.OriginErrors != 20 {
		t.Fatalf("summary counts: %+v", view)
	}
	if !near(view.RequestsPerSecond, 1190.0/600) || view.LatencySamples != 1190 || view.OpenGaps != 0 || !view.Complete {
		t.Fatalf("summary rate and completeness: %+v", view)
	}
	cells := cellsAt(3, 1190)
	if !near(view.LatencyMS.P50, directQuantile(cells, 0.5)*1000) || !near(view.LatencyMS.P95, directQuantile(cells, 0.95)*1000) || !near(view.LatencyMS.P99, directQuantile(cells, 0.99)*1000) {
		t.Fatalf("summary latency: %+v", view.LatencyMS)
	}
	whole := h.trafficSummary(orgA, TrafficQuery{From: start, To: start.Add(10 * time.Minute)})
	if whole.Requests != 1190+420 || whole.SecurityRejected != 50 {
		t.Fatalf("summary over both sites: %+v", whole)
	}
	scoped := h.trafficSummary(orgA, TrafficQuery{Environment: envTwo, From: start, To: start.Add(10 * time.Minute)})
	if scoped.Requests != 420 {
		t.Fatalf("summary of one environment: %+v", scoped)
	}
	empty := h.trafficSummary(orgA, TrafficQuery{From: start.Add(-2 * time.Hour), To: start.Add(-time.Hour)})
	if empty.Requests != 0 || empty.RequestsPerSecond != 0 || empty.LatencySamples != 0 || empty.LatencyMS != (Percentiles{}) {
		t.Fatalf("summary of an empty range: %+v", empty)
	}
	open := h.trafficSummary(orgA, TrafficQuery{From: start, To: h.clock.Now().Add(time.Hour)})
	if open.Complete || !near(open.RequestsPerSecond, 1610.0/h.clock.Now().Sub(start).Seconds()) {
		t.Fatalf("a range that reaches the future is not complete and its rate covers the elapsed part: %+v", open)
	}
	ctx := context.Background()
	owner := member(orgA, core.RoleOwner)
	for name, check := range map[string]struct {
		query TrafficQuery
		code  string
	}{
		"no range":       {TrafficQuery{}, "RANGE_INVALID"},
		"reversed range": {TrafficQuery{From: start, To: start.Add(-time.Minute)}, "RANGE_INVALID"},
		"too long":       {TrafficQuery{From: start.Add(-MaxTrafficRange - 2*Day), To: start}, "RANGE_TOO_LARGE"},
		"unknown step":   {TrafficQuery{From: start, To: start.Add(time.Hour), Step: "second"}, "STEP_INVALID"},
		"bad site":       {TrafficQuery{From: start, To: start.Add(time.Hour), Site: "shop"}, "SITE_INVALID"},
		"bad env":        {TrafficQuery{From: start, To: start.Add(time.Hour), Environment: "prod"}, "ENVIRONMENT_INVALID"},
	} {
		if _, err := h.svc.TrafficSummary(ctx, owner, check.query); CodeOf(err) != check.code {
			t.Fatalf("%s: code %q, expected %s", name, CodeOf(err), check.code)
		}
		if _, err := h.svc.TrafficSeries(ctx, owner, check.query); CodeOf(err) != check.code {
			t.Fatalf("series, %s: code %q, expected %s", name, CodeOf(err), check.code)
		}
		if _, err := h.svc.TrafficLatency(ctx, owner, check.query); CodeOf(err) != check.code {
			t.Fatalf("latency, %s: code %q, expected %s", name, CodeOf(err), check.code)
		}
	}
	_, err := h.svc.TrafficSummary(ctx, member(orgA, "billing"), TrafficQuery{From: start, To: start.Add(time.Hour)})
	wantCode(t, err, "PERMISSION_DENIED")
	bound := &core.Actor{Kind: "api_key", KeyID: "key-1", OrgID: orgA, Environment: envTwo, Permissions: map[string]bool{core.EventRead: true}}
	if limited, err := h.svc.TrafficSummary(ctx, bound, TrafficQuery{From: start, To: start.Add(10 * time.Minute)}); err != nil || limited.Requests != 420 {
		t.Fatalf("a key bound to one environment: %+v %v", limited, err)
	}
	if other := h.trafficSummary(orgB, TrafficQuery{Site: siteOne, From: start, To: start.Add(10 * time.Minute)}); other.Requests != 77770 || other.Blocked != 0 {
		t.Fatalf("summary of the other organisation: %+v", other)
	}
}

func TestTrafficSeriesChoosesItsStepAndFillsEmptyBuckets(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	reader := member(orgA, core.RoleAnalyst)
	start := h.minuteAt(30)
	epoch := newEpoch()
	h.traffic(orgA, siteOne, agent1, epoch, 1, start, 3, steady)
	h.traffic(orgA, siteOne, agent1, epoch, 4, start.Add(5*time.Minute), 2, steady)
	h.traffic(orgB, siteOne, agent1, newEpoch(), 1, start, 10, mix{Allowed: 7777})
	series, err := h.svc.TrafficSeries(ctx, reader, TrafficQuery{From: start.Add(10 * time.Second), To: start.Add(8 * time.Minute)})
	if err != nil || series.StepSeconds != 60 || series.Unit != "requests" || series.Source != TrafficSource || series.SamplingRate != 1 || len(series.Points) != 8 || series.From != stamp(start) || series.To != stamp(start.Add(8*time.Minute)) {
		t.Fatalf("minute series: %+v %v", series, err)
	}
	for index, point := range series.Points {
		if point.At != stamp(start.Add(time.Duration(index)*time.Minute)) {
			t.Fatalf("point %d is at %s", index, point.At)
		}
		filled := index < 3 || index == 5 || index == 6
		if filled && (point.Allowed != 100 || point.Blocked != 13 || point.WouldBlock != 5 || point.Unavailable != 1) || !filled && (point != TrafficPointView{At: point.At}) {
			t.Fatalf("point %d: %+v", index, point)
		}
	}
	hour := h.clock.Now().Truncate(time.Hour)
	hourly, err := h.svc.TrafficSeries(ctx, reader, TrafficQuery{From: hour.Add(-47 * time.Hour), To: hour.Add(time.Hour)})
	if err != nil || hourly.StepSeconds != 3600 || len(hourly.Points) != 48 {
		t.Fatalf("hour series: step %d, %d points, %v", hourly.StepSeconds, len(hourly.Points), err)
	}
	var total uint64
	for _, point := range hourly.Points {
		total += point.Allowed
	}
	if total != 500 {
		t.Fatalf("hour series holds %d allowed requests", total)
	}
	daily, err := h.svc.TrafficSeries(ctx, reader, TrafficQuery{From: hour.Add(-20 * Day), To: hour.Add(time.Hour)})
	if err != nil || daily.StepSeconds != 86400 || len(daily.Points) != 21 || daily.Points[20].Allowed != 500 || daily.Points[20].At != stamp(hour.Truncate(Day)) {
		t.Fatalf("day series: step %d, %d points, %v", daily.StepSeconds, len(daily.Points), err)
	}
	forced, err := h.svc.TrafficSeries(ctx, reader, TrafficQuery{From: start, To: start.Add(10 * time.Minute), Step: StepHour})
	if err != nil || forced.StepSeconds != 3600 || len(forced.Points) != 1 || forced.Points[0].Allowed != 500 || forced.Points[0].At != stamp(start.Truncate(time.Hour)) {
		t.Fatalf("series with a requested step: %+v %v", forced, err)
	}
	_, err = h.svc.TrafficSeries(ctx, reader, TrafficQuery{From: hour.Add(-3 * Day), To: hour, Step: StepMinute})
	wantCode(t, err, "RANGE_TOO_LARGE")
}

func TestTrafficReasonsCountRefusalsFromEvents(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	reader := member(orgA, core.RoleAnalyst)
	start := h.minuteAt(30)
	add := func(org, site, action, reason string, count int) {
		for index := range count {
			h.store.AddReason(org, site, "security", action, reason, start.Add(time.Duration(index)*time.Second))
		}
	}
	add(orgA, siteOne, "block", "SQL_INJECTION", 9)
	add(orgA, siteOne, "block", "BODY_TOO_LARGE", 4)
	add(orgA, siteOne, "rate_limit", "RATE_LIMITED", 4)
	add(orgA, siteOne, "allow", "POLICY_OK", 50)
	add(orgA, siteTwo, "block", "SQL_INJECTION", 2)
	add(orgA, siteTwo, "block", "PATH_MALFORMED", 1)
	add(orgB, siteOne, "block", "FOREIGN_REASON", 30)
	h.store.AddReason(orgA, siteOne, "security", "block", "TOO_EARLY", start.Add(-time.Second))
	h.store.AddReason(orgA, siteOne, "security", "block", "TOO_LATE", start.Add(10*time.Minute))
	query := TrafficQuery{From: start, To: start.Add(10 * time.Minute)}
	got, err := h.svc.TrafficReasons(ctx, reader, query)
	want := []ReasonTotal{{"SQL_INJECTION", 11}, {"BODY_TOO_LARGE", 4}, {"RATE_LIMITED", 4}, {"PATH_MALFORMED", 1}}
	if err != nil || len(got) != len(want) {
		t.Fatalf("reasons: %+v %v", got, err)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("reason %d is %+v, expected %+v", index, got[index], want[index])
		}
	}
	query.Site = siteTwo
	if one, _ := h.svc.TrafficReasons(ctx, reader, query); len(one) != 2 || one[0] != (ReasonTotal{"SQL_INJECTION", 2}) {
		t.Fatalf("reasons of one site: %+v", one)
	}
	query.Site, query.Environment = "", envOne
	if scoped, _ := h.svc.TrafficReasons(ctx, reader, query); len(scoped) != 3 || scoped[0].Count != 9 {
		t.Fatalf("reasons of one environment: %+v", scoped)
	}
	query.Environment, query.Limit = "", 2
	if top, _ := h.svc.TrafficReasons(ctx, reader, query); len(top) != 2 || top[1].ReasonCode != "BODY_TOO_LARGE" {
		t.Fatalf("limited reasons: %+v", top)
	}
	query.Limit = MaxReasons + 1
	_, err = h.svc.TrafficReasons(ctx, reader, query)
	wantCode(t, err, "LIMIT_INVALID")
	query.Limit = 0
	if none, err := h.svc.TrafficReasons(ctx, reader, TrafficQuery{From: start.Add(time.Hour), To: start.Add(2 * time.Hour)}); err != nil || none == nil || len(none) != 0 {
		t.Fatalf("reasons of an empty range must be an empty list: %+v %v", none, err)
	}
	if theirs, _ := h.svc.TrafficReasons(ctx, member(orgB, core.RoleOwner), query); len(theirs) != 1 || theirs[0] != (ReasonTotal{"FOREIGN_REASON", 30}) {
		t.Fatalf("reasons of the other organisation: %+v", theirs)
	}
	_, err = h.svc.TrafficReasons(ctx, member(orgA, "billing"), query)
	wantCode(t, err, "PERMISSION_DENIED")
}

func TestTrafficLatencyKeepsTheThreeStagesApart(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	start := h.minuteAt(30)
	fast := simple(newEpoch(), 1, start, 1000)
	fast.Engine = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(1, 1000), SumNS: 1}
	fast.Upstream = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(10, 1000), SumNS: 1}
	fast.Total = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(11, 1000), SumNS: 1}
	slow := simple(newEpoch(), 1, start, 100)
	slow.Engine = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(4, 100), SumNS: 1}
	slow.Upstream = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(25, 100), SumNS: 1}
	slow.Total = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(26, 100), SumNS: 1}
	later := record(newEpoch(), 1, start.Add(2*time.Minute), route("login-v1", usagewire.Counts{BlockedValidation: 40}))
	h.send(agentOf(orgA, siteOne, agent1), fast)
	h.send(agentOf(orgA, siteOne, agent2), slow)
	h.send(agentOf(orgA, siteOne, agent3), later)
	h.send(agentOf(orgB, siteOne, agent1), simple(newEpoch(), 1, start, 5))
	stages, err := h.svc.TrafficLatency(ctx, member(orgA, core.RoleReadOnly), TrafficQuery{Site: siteOne, From: start, To: start.Add(5 * time.Minute)})
	if err != nil || len(stages) != 3 || stages[0].Stage != StageInspection || stages[1].Stage != StageOrigin || stages[2].Stage != StageTotal {
		t.Fatalf("latency stages: %+v %v", stages, err)
	}
	merged := func(first, second int) []uint64 {
		cells := make([]uint64, usagewire.LatencyCells)
		cells[first], cells[second] = 1000, 100
		return cells
	}
	expect := []struct {
		cells   []uint64
		samples uint64
		points  int
	}{{merged(1, 4), 1100, 2}, {merged(10, 25), 1100, 1}, {merged(11, 26), 1100, 2}}
	for index, stage := range stages {
		want := expect[index]
		if stage.Unit != "ms" || stage.StepSeconds != 60 || len(stage.Points) != want.points {
			t.Fatalf("stage %s: unit %q, step %d, %d points", stage.Stage, stage.Unit, stage.StepSeconds, len(stage.Points))
		}
		first := stage.Points[0]
		if first.At != stamp(start) || first.Samples != want.samples || !near(first.P50, directQuantile(want.cells, 0.5)*1000) || !near(first.P95, directQuantile(want.cells, 0.95)*1000) || !near(first.P99, directQuantile(want.cells, 0.99)*1000) {
			t.Fatalf("stage %s, first point: %+v", stage.Stage, first)
		}
	}
	engine, total := stages[0], stages[2]
	whole := merged(1, 4)
	whole[1] += 40
	if engine.Samples != 1140 || !near(engine.P99, directQuantile(whole, 0.99)*1000) || engine.Points[1].At != stamp(start.Add(2*time.Minute)) || engine.Points[1].Samples != 40 {
		t.Fatalf("the whole-range figures of a stage come from all its cells: %+v", engine)
	}
	if stages[1].Samples != 1100 || total.Samples != 1140 {
		t.Fatalf("origin wait has samples for forwarded requests only: %d, total %d", stages[1].Samples, total.Samples)
	}
	if difference := total.P99 - stages[1].P99; near(engine.P99, difference) {
		t.Fatalf("the inspection percentile must not be a difference of the other two: %v", engine.P99)
	}
	idle, err := h.svc.TrafficLatency(ctx, member(orgA, core.RoleReadOnly), TrafficQuery{Site: siteTwo, From: start, To: start.Add(5 * time.Minute)})
	if err != nil || len(idle) != 3 || idle[0].Samples != 0 || idle[0].Points == nil || len(idle[0].Points) != 0 || idle[2].P99 != 0 {
		t.Fatalf("latency of a site without traffic: %+v %v", idle, err)
	}
}

func TestTrafficViewsReachFoldedDays(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	owner := member(orgA, core.RoleOwner)
	if _, err := h.svc.UpdateRetention(ctx, owner, RetentionInput{MinuteDays: new(7)}); err != nil {
		t.Fatal(err)
	}
	firstDay := h.clock.Now().Truncate(Day)
	h.traffic(orgA, siteOne, agent1, newEpoch(), 1, h.minuteAt(30), 10, steady)
	h.clock.Advance(8 * Day)
	if _, err := h.svc.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	h.traffic(orgA, siteOne, agent2, newEpoch(), 1, h.minuteAt(30), 1, steady)
	long := h.trafficSummary(orgA, TrafficQuery{From: firstDay.Add(3 * time.Hour), To: firstDay.Add(9*Day - time.Hour)})
	if long.Requests != 1190+119 || long.From != stamp(firstDay) || long.To != stamp(firstDay.Add(9*Day)) || long.LatencySamples != 1190+119 {
		t.Fatalf("a long range is read from day summaries and live minutes: %+v", long)
	}
	short := h.trafficSummary(orgA, TrafficQuery{From: firstDay.Add(9 * time.Hour), To: firstDay.Add(11 * time.Hour)})
	if short.Requests != 1190 || short.From != stamp(firstDay) || short.To != stamp(firstDay.Add(Day)) {
		t.Fatalf("a short range inside a folded day widens to that day: %+v", short)
	}
	series, err := h.svc.TrafficSeries(ctx, owner, TrafficQuery{From: firstDay.Add(9 * time.Hour), To: firstDay.Add(11 * time.Hour)})
	if err != nil || series.StepSeconds != 86400 || len(series.Points) != 1 || series.Points[0].Allowed != 1000 {
		t.Fatalf("series inside a folded day: %+v %v", series, err)
	}
	stages, err := h.svc.TrafficLatency(ctx, owner, TrafficQuery{From: firstDay, To: firstDay.Add(9 * Day)})
	if err != nil || stages[2].Samples != 1190+119 || len(stages[2].Points) != 2 || stages[2].StepSeconds != 86400 {
		t.Fatalf("latency over folded days: %+v %v", stages, err)
	}
}

func TestTrafficRoutesOverHTTP(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(30)
	h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 5, steady)
	h.traffic(orgB, siteOne, agent1, newEpoch(), 1, start, 5, mix{Allowed: 7777, Security: 6666})
	h.store.AddReason(orgA, siteOne, "security", "block", "SQL_INJECTION", start.Add(time.Second))
	h.store.AddReason(orgB, siteOne, "security", "block", "FOREIGN_REASON", start.Add(time.Second))
	web := h.serve()
	base := "/api/v1/orgs/" + orgA + "/traffic"
	window := "?" + between(start, start.Add(5*time.Minute))
	readers := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleAnalyst: true, core.RoleDeveloper: true, core.RolePublisher: true, core.RoleReadOnly: true}
	for _, path := range []string{"/summary", "/series", "/reasons", "/latency"} {
		for _, role := range core.Roles {
			got := web.call(http.MethodGet, base+path+window, orgA, role, "")
			want := http.StatusForbidden
			if readers[role] {
				want = http.StatusOK
			}
			if got.status != want {
				t.Fatalf("GET %s as %s: status %d, expected %d, body %s", path, role, got.status, want, got.body)
			}
			if strings.Contains(string(got.body), "7777") || strings.Contains(string(got.body), "6666") || strings.Contains(string(got.body), "FOREIGN") {
				t.Fatalf("GET %s as %s returned figures of another organisation: %s", path, role, got.body)
			}
		}
		outsider := web.call(http.MethodGet, strings.Replace(base, orgA, orgB, 1)+path+window, orgA, core.RoleOwner, "")
		if outsider.status != http.StatusNotFound || outsider.code() != "ORGANIZATION_UNKNOWN" {
			t.Fatalf("GET %s for another organisation: %d %s", path, outsider.status, outsider.body)
		}
		if bad := web.call(http.MethodGet, base+path+"?from=now&to=later", orgA, core.RoleOwner, ""); bad.status != http.StatusBadRequest || bad.code() != "RANGE_INVALID" {
			t.Fatalf("GET %s with a range that is no time: %d %s", path, bad.status, bad.body)
		}
	}
	var summary TrafficSummaryView
	got := web.call(http.MethodGet, base+"/summary"+window+"&site="+siteOne, orgA, core.RoleReadOnly, "")
	if err := json.Unmarshal(got.body, &summary); err != nil || summary.Requests != 595 || summary.WouldBlock != 25 {
		t.Fatalf("summary: %d %s", got.status, got.body)
	}
	for _, member := range []string{`"sampling_rate":1`, `"requests_per_second"`, `"validation_rejected":35`, `"security_rejected":15`, `"origin_errors":0`, `"latency_ms":{"p50"`, `"generated_at"`, `"source":"usage_ledger"`} {
		if !strings.Contains(string(got.body), member) {
			t.Fatalf("summary lacks %s: %s", member, got.body)
		}
	}
	var series TrafficSeriesView
	got = web.call(http.MethodGet, base+"/series"+window+"&step=minute", orgA, core.RoleReadOnly, "")
	if err := json.Unmarshal(got.body, &series); err != nil || series.StepSeconds != 60 || len(series.Points) != 5 || series.Points[4].Blocked != 13 {
		t.Fatalf("series: %d %s", got.status, got.body)
	}
	var reasons []ReasonTotal
	got = web.call(http.MethodGet, base+"/reasons"+window+"&limit=5", orgA, core.RoleReadOnly, "")
	if err := json.Unmarshal(got.body, &reasons); err != nil || !strings.HasPrefix(string(got.body), "[") || len(reasons) != 5 || reasons[0].Count != 35 {
		t.Fatalf("reasons must be a plain list: %d %s", got.status, got.body)
	}
	if bad := web.call(http.MethodGet, base+"/reasons"+window+"&limit=none", orgA, core.RoleOwner, ""); bad.status != http.StatusBadRequest || bad.code() != "LIMIT_INVALID" {
		t.Fatalf("reasons with a limit that is no number: %d %s", bad.status, bad.body)
	}
	var stages []LatencyStageView
	got = web.call(http.MethodGet, base+"/latency"+window, orgA, core.RoleReadOnly, "")
	if err := json.Unmarshal(got.body, &stages); err != nil || !strings.HasPrefix(string(got.body), "[") || len(stages) != 3 || stages[2].Samples != 595 || len(stages[2].Points) != 5 {
		t.Fatalf("latency must be a plain list of three stages: %d %s", got.status, got.body)
	}
	theirs := web.call(http.MethodGet, strings.Replace(base, orgA, orgB, 1)+"/summary"+window, orgB, core.RoleOwner, "")
	if err := json.Unmarshal(theirs.body, &summary); err != nil || summary.Allowed != 38885 || summary.SecurityRejected != 33330 {
		t.Fatalf("summary of the other organisation: %d %s", theirs.status, theirs.body)
	}
}
