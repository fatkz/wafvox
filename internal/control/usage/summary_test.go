package usage

import (
	"context"
	"math/rand/v2"
	"reflect"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

func spread(random *rand.Rand, count uint64) usagewire.Histogram {
	if count == 0 {
		return usagewire.Histogram{}
	}
	cells := make([]uint64, usagewire.LatencyCells)
	left := count
	for left > 0 {
		part := 1 + random.Uint64N(left)
		cells[random.IntN(usagewire.LatencyCells)] += part
		left -= part
	}
	return usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cells, SumNS: count * (1 + random.Uint64N(5_000_000))}
}

func randomCounts(random *rand.Rand) usagewire.Counts {
	counts := usagewire.Counts{
		Allowed: random.Uint64N(400), Observed: random.Uint64N(20), BlockedValidation: random.Uint64N(30), BlockedSecurity: random.Uint64N(15),
		BlockedPolicy: random.Uint64N(10), BlockedRestriction: random.Uint64N(5), Unavailable: random.Uint64N(3), Deferred: random.Uint64N(4),
	}
	if counts.Requests() == 0 {
		counts.Allowed = 1
	}
	counts.Forwarded = random.Uint64N(counts.Allowed + counts.Observed + 1)
	counts.OriginFailed = random.Uint64N(counts.Forwarded/10 + 1)
	counts.ResponseHeld = random.Uint64N(counts.Forwarded/20 + 1)
	return counts
}

func randomMinute(random *rand.Rand, epoch string, seq uint64, at time.Time) usagewire.Minute {
	pool := []string{"search-v1", "orders-create-v1", "login-v1", usagewire.OtherRoute}
	random.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	routes := []usagewire.Route{}
	var totals usagewire.Counts
	for _, name := range pool[:1+random.IntN(len(pool))] {
		counts := randomCounts(random)
		routes = append(routes, usagewire.Route{RouteID: name, Counts: counts})
		totals = totals.Add(counts)
	}
	return usagewire.Minute{
		Epoch: epoch, Seq: seq, Minute: at, PolicyVersion: "rev-3", Totals: totals, Routes: routes, Decisions: random.Uint64N(6),
		Engine: spread(random, totals.Requests()), Total: spread(random, totals.Requests()), Upstream: spread(random, totals.Forwarded),
		Dropped: usagewire.Dropped{Events: random.Uint64N(3), Samples: random.Uint64N(2)},
	}
}

func sameLatency(t *testing.T, label string, view LatencyView, want Latency, cells bool) {
	t.Helper()
	if view.Count != want.Count() {
		t.Fatalf("%s: latency count %d, expected %d", label, view.Count, want.Count())
	}
	if want.Count() == 0 {
		return
	}
	for _, check := range []struct {
		got float64
		q   float64
	}{{view.P50MS, 0.5}, {view.P95MS, 0.95}, {view.P99MS, 0.99}} {
		if direct := directQuantile(want.Cells, check.q) * 1000; !near(check.got, direct) {
			t.Fatalf("%s: quantile %.2f is %v, a direct computation on the merged cells gives %v", label, check.q, check.got, direct)
		}
	}
	if mean := want.SumNS / float64(want.Count()) / 1e6; !near(view.MeanMS, mean) {
		t.Fatalf("%s: mean %v, expected %v", label, view.MeanMS, mean)
	}
	if cells && !reflect.DeepEqual(view.Cells, want.Cells) {
		t.Fatalf("%s: merged cells differ", label)
	}
}

func sameTotals(t *testing.T, label string, view TotalsView, want Totals, cells bool) {
	t.Helper()
	if view.Counts != want.Counts || view.Requests != want.Requests() || view.Blocked != want.Blocked() || view.OriginAttempts != want.OriginAttempts() {
		t.Fatalf("%s: counts %+v requests %d, expected %+v requests %d", label, view.Counts, view.Requests, want.Counts, want.Requests())
	}
	if view.Decisions != want.Decisions || view.DroppedEvents != want.DroppedEvents || view.DroppedSamples != want.DroppedSamples || view.Records != want.Records {
		t.Fatalf("%s: decisions %d dropped %d/%d records %d, expected %d %d/%d %d", label, view.Decisions, view.DroppedEvents, view.DroppedSamples, view.Records,
			want.Decisions, want.DroppedEvents, want.DroppedSamples, want.Records)
	}
	sameLatency(t, label+" engine", view.Engine, want.Engine, cells)
	sameLatency(t, label+" total", view.Total, want.Total, cells)
	sameLatency(t, label+" upstream", view.Upstream, want.Upstream, cells)
}

type expectation struct {
	minutes map[string]map[time.Time]*Totals
	hours   map[time.Time]*Totals
	sites   map[string]*Totals
	routes  map[string]map[string]usagewire.Counts
	all     Totals
}

func newExpectation() *expectation {
	return &expectation{minutes: map[string]map[time.Time]*Totals{}, hours: map[time.Time]*Totals{}, sites: map[string]*Totals{}, routes: map[string]map[string]usagewire.Counts{}}
}

func (e *expectation) add(site string, minute usagewire.Minute) {
	totals := TotalsOf(minute)
	if e.minutes[site] == nil {
		e.minutes[site], e.sites[site], e.routes[site] = map[time.Time]*Totals{}, &Totals{}, map[string]usagewire.Counts{}
	}
	if e.minutes[site][minute.Minute] == nil {
		e.minutes[site][minute.Minute] = &Totals{}
	}
	hour := minute.Minute.Truncate(time.Hour)
	if e.hours[hour] == nil {
		e.hours[hour] = &Totals{}
	}
	e.minutes[site][minute.Minute].Merge(totals)
	e.hours[hour].Merge(totals)
	e.sites[site].Merge(totals)
	e.all.Merge(totals)
	for _, item := range minute.Routes {
		e.routes[site][item.RouteID] = e.routes[site][item.RouteID].Add(item.Counts)
	}
}

func TestSummariesEqualTheSumOfWhatWasSent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	random := rand.New(rand.NewPCG(12, 2026))
	expected := map[string]*expectation{orgA: newExpectation(), orgB: newExpectation()}
	for _, org := range []string{orgA, orgB} {
		for _, site := range []string{siteOne, siteTwo} {
			for _, agent := range []string{agent1, agent2} {
				identity := agentOf(org, site, agent)
				epoch, seq := newEpoch(), uint64(0)
				pending := []usagewire.Minute{}
				flush := func() {
					if len(pending) == 0 {
						return
					}
					random.Shuffle(len(pending), func(i, j int) { pending[i], pending[j] = pending[j], pending[i] })
					got := h.send(identity, pending...)
					if got.Accepted != len(pending) {
						t.Fatalf("delivery accepted %d of %d records", got.Accepted, len(pending))
					}
					if random.IntN(3) == 0 {
						if again := h.send(identity, pending[:1+random.IntN(len(pending))]...); again.Accepted != 0 {
							t.Fatalf("a repeated delivery was accepted: %+v", again)
						}
					}
					pending = pending[:0]
				}
				for back := 150; back >= 1; back-- {
					if random.IntN(10) < 3 {
						continue
					}
					seq++
					minute := randomMinute(random, epoch, seq, h.minuteAt(back))
					expected[org].add(site, minute)
					pending = append(pending, minute)
					if len(pending) == 1+random.IntN(usagewire.MaxBatch) || len(pending) == usagewire.MaxBatch {
						flush()
					}
				}
				flush()
			}
		}
	}
	hour := h.clock.Now().Truncate(time.Hour)
	for org, want := range expected {
		actor := member(org, core.RoleAnalyst)
		for site, minutes := range want.minutes {
			view, err := h.svc.Summary(ctx, actor, SummaryQuery{Site: site, From: hour.Add(-3 * time.Hour), To: hour.Add(time.Hour), Granularity: StepMinute})
			if err != nil {
				t.Fatal(err)
			}
			if len(view.Buckets) != len(minutes) || view.SiteID == nil || *view.SiteID != site || len(view.Sites) != 0 {
				t.Fatalf("minute view of one site has %d buckets, expected %d", len(view.Buckets), len(minutes))
			}
			previous := ""
			for _, bucket := range view.Buckets {
				at, err := time.Parse(time.RFC3339, bucket.Start)
				if err != nil || minutes[at] == nil || bucket.Start <= previous {
					t.Fatalf("unexpected or unordered bucket %q", bucket.Start)
				}
				previous = bucket.Start
				sameTotals(t, "minute "+bucket.Start, bucket.TotalsView, *minutes[at], false)
			}
			sameTotals(t, "site total", view.Totals, *want.sites[site], true)
		}
		hourly, err := h.svc.Summary(ctx, actor, SummaryQuery{Period: "day"})
		if err != nil {
			t.Fatal(err)
		}
		if hourly.Granularity != StepHour || len(hourly.Buckets) != len(want.hours) || len(hourly.Sites) != 2 || hourly.SiteID != nil {
			t.Fatalf("hour view: granularity %q, %d buckets, %d sites", hourly.Granularity, len(hourly.Buckets), len(hourly.Sites))
		}
		for _, bucket := range hourly.Buckets {
			at, _ := time.Parse(time.RFC3339, bucket.Start)
			if want.hours[at] == nil {
				t.Fatalf("unexpected hour %q", bucket.Start)
			}
			sameTotals(t, "hour "+bucket.Start, bucket.TotalsView, *want.hours[at], false)
		}
		for _, item := range hourly.Sites {
			sameTotals(t, "site "+item.SiteID, item.TotalsView, *want.sites[item.SiteID], false)
		}
		sameTotals(t, "organisation total", hourly.Totals, want.all, true)
		month, err := h.svc.Summary(ctx, actor, SummaryQuery{Period: "month"})
		if err != nil {
			t.Fatal(err)
		}
		if month.Granularity != StepDay || month.From != "2027-03-01T00:00:00Z" || month.To != "2027-03-11T00:00:00Z" || len(month.Buckets) != 1 || month.Buckets[0].Start != "2027-03-10T00:00:00Z" {
			t.Fatalf("month to date: %+v", month)
		}
		sameTotals(t, "month to date", month.Totals, want.all, true)
		sameTotals(t, "the day bucket", month.Buckets[0].TotalsView, want.all, false)
		lastHour, err := h.svc.Summary(ctx, actor, SummaryQuery{Period: "hour", Site: siteTwo})
		if err != nil {
			t.Fatal(err)
		}
		var recent Totals
		for at, totals := range want.minutes[siteTwo] {
			if !at.Before(h.minuteAt(59)) {
				recent.Merge(*totals)
			}
		}
		if lastHour.Granularity != StepMinute || lastHour.From != stamp(h.minuteAt(59)) || lastHour.To != stamp(h.minuteAt(-1)) {
			t.Fatalf("last hour range: %s %s %s", lastHour.Granularity, lastHour.From, lastHour.To)
		}
		sameTotals(t, "last hour", lastHour.Totals, recent, true)
		for site, routes := range want.routes {
			view, err := h.svc.Routes(ctx, actor, RoutesQuery{Site: site, From: hour.Add(-3 * time.Hour), To: hour.Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			if len(view.Items) != len(routes) || view.Truncated {
				t.Fatalf("route breakdown has %d rows, expected %d", len(view.Items), len(routes))
			}
			for index, item := range view.Items {
				if item.Counts != routes[item.RouteID] || item.SiteID != site || item.Requests != item.Counts.Requests() || item.Blocked != item.Counts.Blocked() {
					t.Fatalf("route %s: %+v, expected %+v", item.RouteID, item.Counts, routes[item.RouteID])
				}
				if index > 0 && view.Items[index-1].Requests+view.Items[index-1].Deferred < item.Requests+item.Deferred {
					t.Fatalf("routes are not ordered by volume at row %d", index)
				}
			}
		}
		whole, err := h.svc.Routes(ctx, actor, RoutesQuery{From: hour.Add(-3 * time.Hour), To: hour.Add(time.Hour), Limit: 3})
		if err != nil {
			t.Fatal(err)
		}
		if len(whole.Items) != 3 || !whole.Truncated || whole.SiteID != nil {
			t.Fatalf("limited route breakdown: %d rows truncated %v", len(whole.Items), whole.Truncated)
		}
	}
}

func TestPercentilesComeFromMergedCells(t *testing.T) {
	h := newHarness(t)
	at := h.minuteAt(4)
	fast := simple(newEpoch(), 1, at, 1000)
	fast.Total = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(2, 1000), SumNS: 1000 * 60_000}
	slow := simple(newEpoch(), 1, at, 100)
	slow.Total = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(20, 100), SumNS: 100 * 6_000_000}
	h.send(agentOf(orgA, siteOne, agent1), fast)
	h.send(agentOf(orgA, siteOne, agent2), slow)
	view, err := h.svc.Summary(context.Background(), member(orgA, core.RoleOwner), SummaryQuery{Site: siteOne, From: at, To: at.Add(time.Minute), Granularity: StepMinute})
	if err != nil {
		t.Fatal(err)
	}
	merged := make([]uint64, usagewire.LatencyCells)
	merged[2], merged[20] = 1000, 100
	sameLatency(t, "merged", view.Totals.Total, Latency{Cells: merged, SumNS: 1000*60_000 + 100*6_000_000}, true)
	averaged := (directQuantile(fast.Total.Cells, 0.99) + directQuantile(slow.Total.Cells, 0.99)) / 2 * 1000
	if near(view.Totals.Total.P99MS, averaged) || view.Totals.Total.P99MS < 5 || view.Totals.Total.P50MS > 0.1 {
		t.Fatalf("p50 %v p99 %v, the mean of the two percentiles would be %v", view.Totals.Total.P50MS, view.Totals.Total.P99MS, averaged)
	}
	if len(view.Buckets) != 1 || !near(view.Buckets[0].Total.P99MS, view.Totals.Total.P99MS) || view.Buckets[0].Total.Cells != nil {
		t.Fatalf("bucket latency: %+v", view.Buckets)
	}
	if view.Totals.Engine.Count != 1100 || view.Totals.Upstream.Count != 1100 {
		t.Fatalf("other histograms: %+v", view.Totals)
	}
}

func TestSummaryRangesAreBounded(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	owner := member(orgA, core.RoleOwner)
	day := h.clock.Now().Truncate(Day)
	cases := []struct {
		name  string
		query SummaryQuery
		code  string
	}{
		{"unknown granularity", SummaryQuery{From: day, To: day.Add(time.Hour), Granularity: "week"}, "GRANULARITY_INVALID"},
		{"no range", SummaryQuery{Granularity: StepHour}, "RANGE_INVALID"},
		{"empty range", SummaryQuery{From: day, To: day, Granularity: StepHour}, "RANGE_INVALID"},
		{"reversed range", SummaryQuery{From: day, To: day.Add(-time.Hour), Granularity: StepHour}, "RANGE_INVALID"},
		{"seconds in a minute range", SummaryQuery{From: day.Add(5 * time.Second), To: day.Add(time.Hour), Granularity: StepMinute}, "RANGE_INVALID"},
		{"minutes in an hour range", SummaryQuery{From: day, To: day.Add(90 * time.Minute), Granularity: StepHour}, "RANGE_INVALID"},
		{"hours in a day range", SummaryQuery{From: day.Add(time.Hour), To: day.Add(Day), Granularity: StepDay}, "RANGE_INVALID"},
		{"too many minutes", SummaryQuery{From: day.Add(-MaxMinuteRange - time.Minute), To: day, Granularity: StepMinute}, "RANGE_TOO_LARGE"},
		{"too many hours", SummaryQuery{From: day.Add(-MaxHourRange - time.Hour), To: day, Granularity: StepHour}, "RANGE_TOO_LARGE"},
		{"too many days", SummaryQuery{From: day.Add(-MaxDayRange - Day), To: day, Granularity: StepDay}, "RANGE_TOO_LARGE"},
		{"unknown period", SummaryQuery{Period: "year"}, "PERIOD_INVALID"},
		{"period with a range", SummaryQuery{Period: "day", From: day, To: day.Add(time.Hour)}, "PERIOD_INVALID"},
		{"period with a granularity", SummaryQuery{Period: "day", Granularity: StepHour}, "PERIOD_INVALID"},
		{"site that is no identifier", SummaryQuery{Period: "day", Site: "shop"}, "SITE_INVALID"},
		{"environment that is no identifier", SummaryQuery{Period: "day", Environment: "test"}, "ENVIRONMENT_INVALID"},
	}
	for _, item := range cases {
		_, err := h.svc.Summary(ctx, owner, item.query)
		if CodeOf(err) != item.code {
			t.Fatalf("%s: code %q, expected %s (%v)", item.name, CodeOf(err), item.code, err)
		}
	}
	for _, query := range []SummaryQuery{
		{From: day.Add(-MaxMinuteRange), To: day, Granularity: StepMinute},
		{From: day.Add(-MaxHourRange), To: day, Granularity: StepHour},
		{From: day.Add(-MaxDayRange), To: day, Granularity: StepDay},
	} {
		view, err := h.svc.Summary(ctx, owner, query)
		if err != nil || view.Granularity != query.Granularity || view.Buckets == nil || view.Sites == nil {
			t.Fatalf("largest allowed %s range: %+v %v", query.Granularity, view, err)
		}
	}
	_, err := h.svc.Routes(ctx, owner, RoutesQuery{From: day.Add(-MaxRouteRange - time.Minute), To: day})
	wantCode(t, err, "RANGE_TOO_LARGE")
	_, err = h.svc.Routes(ctx, owner, RoutesQuery{From: day, To: day.Add(time.Hour), Limit: MaxRoutes + 1})
	wantCode(t, err, "LIMIT_INVALID")
	_, err = h.svc.Routes(ctx, owner, RoutesQuery{From: day.Add(time.Second), To: day.Add(time.Hour)})
	wantCode(t, err, "RANGE_INVALID")
	_, err = h.svc.Summary(ctx, member(orgA, "billing"), SummaryQuery{Period: "day"})
	wantCode(t, err, "PERMISSION_DENIED")
	_, err = h.svc.Summary(ctx, &core.Actor{Kind: "user", Role: core.RoleOwner}, SummaryQuery{Period: "day"})
	wantCode(t, err, "ORGANIZATION_UNKNOWN")
}

func TestSummaryShowsWhetherTheRangeIsComplete(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	owner := member(orgA, core.RoleOwner)
	epoch := newEpoch()
	h.send(agentOf(orgA, siteOne, agent1), simple(epoch, 1, h.minuteAt(40), 3), simple(epoch, 2, h.minuteAt(39), 3), simple(epoch, 4, h.minuteAt(20), 3))
	closed := SummaryQuery{From: h.minuteAt(60), To: h.minuteAt(30), Granularity: StepMinute}
	view, err := h.svc.Summary(ctx, owner, closed)
	if err != nil || !view.Settled || view.OpenGaps != 1 || view.Complete || view.Totals.Requests != 6 {
		t.Fatalf("a range touched by an open gap: %+v %v", view, err)
	}
	other, err := h.svc.Summary(ctx, owner, SummaryQuery{Site: siteTwo, From: h.minuteAt(60), To: h.minuteAt(30), Granularity: StepMinute})
	if err != nil || other.OpenGaps != 0 || !other.Complete {
		t.Fatalf("a site without gaps: %+v %v", other, err)
	}
	h.send(agentOf(orgA, siteOne, agent1), simple(epoch, 3, h.minuteAt(38), 3))
	view, err = h.svc.Summary(ctx, owner, closed)
	if err != nil || view.OpenGaps != 0 || !view.Complete || view.Totals.Requests != 9 {
		t.Fatalf("the same range after the gap closed: %+v %v", view, err)
	}
	open, err := h.svc.Summary(ctx, owner, SummaryQuery{From: h.minuteAt(30), To: h.minuteAt(0), Granularity: StepMinute})
	if err != nil || open.Settled || open.Complete {
		t.Fatalf("a range that reaches the present: %+v %v", open, err)
	}
	scoped := &core.Actor{Kind: "api_key", KeyID: "key-1", OrgID: orgA, Environment: envTwo, Permissions: map[string]bool{core.EventRead: true}}
	h.send(agentOf(orgA, siteTwo, agent2), simple(newEpoch(), 1, h.minuteAt(35), 50))
	limited, err := h.svc.Summary(ctx, scoped, SummaryQuery{From: h.minuteAt(60), To: h.minuteAt(30), Granularity: StepMinute})
	if err != nil || limited.Totals.Requests != 50 || len(limited.Sites) != 1 || limited.Sites[0].SiteID != siteTwo {
		t.Fatalf("a key bound to one environment must see only that environment: %+v %v", limited, err)
	}
	if hidden, err := h.svc.Summary(ctx, scoped, SummaryQuery{Site: siteOne, From: h.minuteAt(60), To: h.minuteAt(30), Granularity: StepMinute}); err != nil || hidden.Totals.Requests != 0 {
		t.Fatalf("a key bound to one environment read a site of another: %+v %v", hidden, err)
	}
	if routes, err := h.svc.Routes(ctx, scoped, RoutesQuery{From: h.minuteAt(60), To: h.minuteAt(30)}); err != nil || len(routes.Items) != 1 || routes.Items[0].SiteID != siteTwo {
		t.Fatalf("route breakdown for a key bound to one environment: %+v %v", routes, err)
	}
	if gaps, err := h.svc.Gaps(ctx, scoped, GapsQuery{}); err != nil || len(gaps.Streams) != 1 || gaps.Streams[0].SiteID != siteTwo {
		t.Fatalf("gaps view for a key bound to one environment: %+v %v", gaps, err)
	}
	without := &core.Actor{Kind: "api_key", KeyID: "key-2", OrgID: orgA, Permissions: map[string]bool{core.PolicyRead: true}}
	_, err = h.svc.Summary(ctx, without, SummaryQuery{Period: "day"})
	wantCode(t, err, "PERMISSION_DENIED")
}
