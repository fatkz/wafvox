package usage

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"sync"
	"testing"
	"time"

	"wafcore/internal/telemetry"
	"wafcore/internal/usagewire"
)

func cut(t *testing.T, m *Meter, at time.Time) usagewire.Minute {
	t.Helper()
	minute, ok := m.Seal(at)
	if !ok {
		t.Fatalf("a minute with traffic produced no record")
	}
	if err := stamp(minute).Validate(); err != nil {
		t.Fatalf("the sealed minute does not satisfy the wire contract: %v (%+v)", err, minute)
	}
	return minute
}

func counts(minute usagewire.Minute, id string) usagewire.Counts {
	for _, route := range minute.Routes {
		if route.RouteID == id {
			return route.Counts
		}
	}
	return usagewire.Counts{}
}

func expected(o Observation) usagewire.Counts {
	var c usagewire.Counts
	switch o.Class {
	case Allowed:
		c.Allowed = 1
	case Observed:
		c.Observed = 1
	case BlockedValidation:
		c.BlockedValidation = 1
	case BlockedSecurity:
		c.BlockedSecurity = 1
	case BlockedPolicy, RateLimited:
		c.BlockedPolicy = 1
	case BlockedRestriction:
		c.BlockedRestriction = 1
	case Unavailable:
		c.Unavailable = 1
	}
	if o.Class > Observed {
		return c
	}
	if o.Forwarded || o.OriginFailed || o.ResponseHeld {
		c.Forwarded = 1
	}
	if o.OriginFailed {
		c.OriginFailed = 1
	}
	if o.ResponseHeld {
		c.ResponseHeld = 1
	}
	return c
}

func TestEveryRequestIsCountedInExactlyOneClass(t *testing.T) {
	m := NewMeter()
	table := m.Bind("rev-7", []string{"search-v1", "orders-v1"})
	search, orders := table.Route("search-v1"), table.Route("orders-v1")
	if search.ID() != "search-v1" || orders.ID() != "orders-v1" {
		t.Fatalf("bound routes were not resolved: %q %q", search.ID(), orders.ID())
	}
	fast := 40 * time.Microsecond
	for range 7 {
		m.Observe(Observation{Route: search, Class: Allowed, Forwarded: true, Engine: fast, Total: 3 * ms, Upstream: 2 * ms})
	}
	m.Observe(Observation{Route: search, Class: Observed, Forwarded: true, OriginFailed: true, Engine: fast, Total: 5 * ms, Upstream: 4 * ms})
	m.Observe(Observation{Route: search, Class: BlockedValidation, Engine: fast, Total: fast})
	m.Observe(Observation{Route: search, Class: BlockedValidation, Engine: fast, Total: fast})
	m.Observe(Observation{Route: search, Class: BlockedSecurity, Engine: fast, Total: fast})
	m.Observe(Observation{Route: orders, Class: Allowed, Forwarded: true, ResponseHeld: true, Engine: fast, Total: 9 * ms, Upstream: 8 * ms})
	m.Observe(Observation{Route: orders, Class: Allowed, Engine: fast, Total: ms})
	m.Observe(Observation{Route: orders, Class: BlockedPolicy, Engine: fast, Total: fast})
	m.Observe(Observation{Route: orders, Class: BlockedRestriction, Total: fast})
	m.Observe(Observation{Route: orders, Class: Unavailable, Engine: fast, Total: fast})
	minute := cut(t, m, start)
	wantSearch := usagewire.Counts{Allowed: 7, Observed: 1, BlockedValidation: 2, BlockedSecurity: 1, Forwarded: 8, OriginFailed: 1}
	wantOrders := usagewire.Counts{Allowed: 2, BlockedPolicy: 1, BlockedRestriction: 1, Unavailable: 1, Forwarded: 1, ResponseHeld: 1}
	if got := counts(minute, "search-v1"); got != wantSearch {
		t.Errorf("search route: %+v, want %+v", got, wantSearch)
	}
	if got := counts(minute, "orders-v1"); got != wantOrders {
		t.Errorf("orders route: %+v, want %+v", got, wantOrders)
	}
	if len(minute.Routes) != 2 || minute.Totals != wantSearch.Add(wantOrders) {
		t.Errorf("totals %+v over %d routes", minute.Totals, len(minute.Routes))
	}
	if !minute.Minute.Equal(start.Truncate(time.Minute)) || minute.Minute.Location() != time.UTC || minute.PolicyVersion != "rev-7" {
		t.Errorf("minute %s policy %q", minute.Minute, minute.PolicyVersion)
	}
	if minute.Total.Count() != 16 || minute.Upstream.Count() != 9 || minute.Engine.Count() != 15 {
		t.Errorf("histogram counts: total %d upstream %d engine %d", minute.Total.Count(), minute.Upstream.Count(), minute.Engine.Count())
	}
	if again, ok := m.Seal(start.Add(time.Minute)); ok {
		t.Errorf("the same requests were reported a second time: %+v", again)
	}
}

func TestOriginFlagsOnlyCountForRequestsThatWereLetThrough(t *testing.T) {
	m := NewMeter()
	route := m.Bind("rev-1", []string{"a-v1"}).Route("a-v1")
	for class := BlockedValidation; class <= Unavailable; class++ {
		m.Observe(Observation{Route: route, Class: class, Forwarded: true, OriginFailed: true, ResponseHeld: true, Total: ms, Upstream: ms})
	}
	m.Observe(Observation{Route: route, Class: Allowed, OriginFailed: true, Total: ms, Upstream: ms})
	m.Observe(Observation{Route: route, Class: Observed, ResponseHeld: true, Total: ms, Upstream: ms})
	m.Observe(Observation{Route: route, Class: Allowed, Forwarded: true, OriginFailed: true, ResponseHeld: true, Total: ms})
	m.Observe(Observation{Route: route, Class: Class(200), Forwarded: true, Total: ms})
	minute := cut(t, m, start)
	want := usagewire.Counts{
		Allowed: 2, Observed: 1, BlockedValidation: 1, BlockedSecurity: 1, BlockedPolicy: 1, BlockedRestriction: 1, Unavailable: 1,
		Forwarded: 3, OriginFailed: 2, ResponseHeld: 2,
	}
	if minute.Totals != want {
		t.Fatalf("totals %+v, want %+v", minute.Totals, want)
	}
	if minute.Upstream.Count() != 3 || minute.Total.Count() != 8 {
		t.Fatalf("upstream cells %d, total cells %d", minute.Upstream.Count(), minute.Total.Count())
	}
}

func TestLatencyCellsFollowTheSharedLayout(t *testing.T) {
	if len(telemetry.LatencyBounds)+1 != usagewire.LatencyCells {
		t.Fatalf("the shared layout has %d cells, the wire expects %d", len(telemetry.LatencyBounds)+1, usagewire.LatencyCells)
	}
	durations := []time.Duration{-time.Second, 0, 1, 11 * time.Second, time.Hour}
	for _, bound := range telemetry.LatencyBounds {
		edge := time.Duration(bound * float64(time.Second))
		durations = append(durations, edge-1, edge, edge+1)
	}
	m := NewMeter()
	all, positive := telemetry.NewHistogram(telemetry.LatencyBounds), telemetry.NewHistogram(telemetry.LatencyBounds)
	var sum uint64
	for _, d := range durations {
		m.Observe(Observation{Class: Allowed, Forwarded: true, Engine: d, Total: d, Upstream: d})
		all.Observe(d)
		if d > 0 {
			positive.Observe(d)
			sum += uint64(d)
		}
	}
	minute := cut(t, m, start)
	for name, check := range map[string]struct {
		got  usagewire.Histogram
		want []uint64
	}{
		"total": {minute.Total, all.Snapshot().Counts}, "upstream": {minute.Upstream, all.Snapshot().Counts}, "engine": {minute.Engine, positive.Snapshot().Counts},
	} {
		if check.got.Layout != usagewire.LatencyLayout || len(check.got.Cells) != usagewire.LatencyCells || check.got.SumNS != sum {
			t.Fatalf("%s: layout %q, %d cells, sum %d (want %d)", name, check.got.Layout, len(check.got.Cells), check.got.SumNS, sum)
		}
		for i, want := range check.want {
			if check.got.Cells[i] != want {
				t.Errorf("%s: cell %d holds %d, the shared histogram puts %d there", name, i, check.got.Cells[i], want)
			}
		}
	}
}

func TestAnIdleMinuteProducesNoRecord(t *testing.T) {
	m := NewMeter()
	m.Bind("rev-1", []string{"a-v1"})
	if minute, ok := m.Seal(start); ok {
		t.Fatalf("a minute without traffic produced a record: %+v", minute)
	}
	m.Observe(Observation{Class: Allowed, Total: ms})
	cut(t, m, start)
	for i := 1; i <= 3; i++ {
		if minute, ok := m.Seal(start.Add(time.Duration(i) * time.Minute)); ok {
			t.Fatalf("idle minute %d produced a record: %+v", i, minute)
		}
	}
}

func TestRequestsWithoutAKnownRouteAreCountedUnderOther(t *testing.T) {
	m := NewMeter()
	table := m.Bind("rev-1", []string{"a-v1", "/search?q=1", "", "with space"})
	m.Observe(Observation{Class: Unavailable, Total: ms})
	m.Observe(Observation{Route: table.Route("never-bound"), Class: BlockedPolicy, Total: ms})
	m.Observe(Observation{Route: table.Route("/search?q=1"), Class: Allowed, Forwarded: true, Total: ms, Upstream: ms})
	m.Observe(Observation{Route: table.Route("with space"), Class: Allowed, Total: ms})
	m.Observe(Observation{Route: table.Route("a-v1"), Class: Allowed, Total: ms})
	var none *Table
	m.Observe(Observation{Route: none.Route("a-v1"), Class: Allowed, Total: ms})
	minute := cut(t, m, start)
	want := usagewire.Counts{Allowed: 3, BlockedPolicy: 1, Unavailable: 1, Forwarded: 1}
	if got := counts(minute, usagewire.OtherRoute); got != want {
		t.Fatalf("other: %+v, want %+v (routes %+v)", got, want, minute.Routes)
	}
	if got := counts(minute, "a-v1"); got.Allowed != 1 || len(minute.Routes) != 2 {
		t.Fatalf("named route %+v, %d routes", got, len(minute.Routes))
	}
}

func TestRoutesBeyondTheLimitAreFoldedIntoOther(t *testing.T) {
	m := NewMeter()
	const routes = 250
	ids := make([]string, routes)
	for i := range ids {
		ids[i] = fmt.Sprintf("route-%03d", i)
	}
	table := m.Bind("rev-1", ids)
	var total uint64
	for i, id := range ids {
		handle := table.Route(id)
		for range i + 1 {
			m.Observe(Observation{Route: handle, Class: Allowed, Forwarded: true, Total: ms, Upstream: ms})
			total++
		}
	}
	m.Deferred(ids[0])
	minute := cut(t, m, start)
	if len(minute.Routes) != usagewire.MaxRoutes {
		t.Fatalf("%d routes in the record, limit is %d", len(minute.Routes), usagewire.MaxRoutes)
	}
	folded := routes - (usagewire.MaxRoutes - 1)
	want := usagewire.Counts{Allowed: uint64(folded * (folded + 1) / 2), Forwarded: uint64(folded * (folded + 1) / 2), Deferred: 1}
	if got := counts(minute, usagewire.OtherRoute); got != want {
		t.Fatalf("other holds %+v, want the %d quietest routes: %+v", got, folded, want)
	}
	if busiest := counts(minute, ids[routes-1]); busiest.Allowed != routes {
		t.Fatalf("the busiest route was not kept: %+v", busiest)
	}
	if kept := counts(minute, ids[folded]); kept.Allowed != uint64(folded+1) {
		t.Fatalf("the quietest kept route: %+v", kept)
	}
	if minute.Totals.Requests() != total || minute.Totals.Deferred != 1 {
		t.Fatalf("folding changed the totals: %+v, want %d requests", minute.Totals, total)
	}
}

func TestDeferredForwardsAndDecisionsAreRecordedWithoutRequests(t *testing.T) {
	m := NewMeter()
	m.Bind("rev-3", []string{"orders-v1"})
	m.Deferred("orders-v1")
	m.Deferred("orders-v1")
	m.Deferred("forgotten-v1")
	for range 3 {
		m.Decision()
	}
	minute := cut(t, m, start)
	if got := counts(minute, "orders-v1"); got != (usagewire.Counts{Deferred: 2}) {
		t.Fatalf("orders: %+v", got)
	}
	if got := counts(minute, usagewire.OtherRoute); got != (usagewire.Counts{Deferred: 1}) {
		t.Fatalf("other: %+v", got)
	}
	if minute.Decisions != 3 || minute.Totals.Requests() != 0 || minute.Totals.OriginAttempts() != 3 || len(minute.Total.Cells) != 0 {
		t.Fatalf("decisions %d totals %+v total cells %d", minute.Decisions, minute.Totals, len(minute.Total.Cells))
	}
	m.Decision()
	only := cut(t, m, start.Add(time.Minute))
	if only.Decisions != 1 || len(only.Routes) != 0 {
		t.Fatalf("a minute with one decision: %+v", only)
	}
}

func TestHandlesStayValidWhenThePolicyIsSwapped(t *testing.T) {
	m := NewMeter()
	first := m.Bind("rev-1", []string{"legacy-v1", "search-v1"})
	legacy := first.Route("legacy-v1")
	second := m.Bind("rev-2", []string{"search-v1", "orders-v1"})
	if m.Table() != second || second.Version() != "rev-2" || first.Version() != "rev-1" {
		t.Fatalf("the newest table is not the current one")
	}
	if second.Route("search-v1") != first.Route("search-v1") || first.Route("search-v1") == nil {
		t.Fatalf("a route kept across versions received a new handle")
	}
	if m.Table().Route("legacy-v1") != legacy || legacy == nil {
		t.Fatalf("a request decided under the old policy can no longer resolve its route")
	}
	m.Observe(Observation{Route: legacy, Class: Allowed, Total: ms})
	m.Observe(Observation{Route: second.Route("orders-v1"), Class: BlockedSecurity, Total: ms})
	minute := cut(t, m, start)
	if counts(minute, "legacy-v1").Allowed != 1 || counts(minute, "orders-v1").BlockedSecurity != 1 || minute.PolicyVersion != "rev-2" {
		t.Fatalf("after the swap: %+v", minute)
	}
	m.Bind("not a version", nil)
	m.Observe(Observation{Route: legacy, Class: Allowed, Total: ms})
	if plain := cut(t, m, start.Add(time.Minute)); plain.PolicyVersion != "" {
		t.Fatalf("a version the wire refuses was reported: %q", plain.PolicyVersion)
	}
}

func TestTheNumberOfKnownRoutesIsBounded(t *testing.T) {
	m := NewMeter()
	ids := make([]string, MaxKnownRoutes+50)
	for i := range ids {
		ids[i] = fmt.Sprintf("r%05d", i)
	}
	table := m.Bind("rev-1", ids)
	named := 0
	for _, id := range ids {
		handle := table.Route(id)
		if handle != nil {
			named++
		}
		m.Observe(Observation{Route: handle, Class: Allowed, Total: ms})
	}
	if named != MaxKnownRoutes {
		t.Fatalf("%d routes received a handle, limit is %d", named, MaxKnownRoutes)
	}
	minute := cut(t, m, start)
	if minute.Totals.Allowed != uint64(len(ids)) || len(minute.Routes) != usagewire.MaxRoutes {
		t.Fatalf("totals %+v over %d routes", minute.Totals, len(minute.Routes))
	}
}

func TestSealingNeverLosesOrRepeatsARequest(t *testing.T) {
	m := NewMeter()
	ids := []string{"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"}
	table := m.Bind("rev-1", ids)
	const workers, each = 8, 20000
	var tallies [workers]map[string]usagewire.Counts
	var decisions, deferred [workers]uint64
	stop, done := make(chan struct{}), make(chan struct{})
	var minutes []usagewire.Minute
	go func() {
		defer close(done)
		at := start
		for {
			select {
			case <-stop:
				return
			default:
			}
			if minute, ok := m.Seal(at); ok {
				minutes = append(minutes, minute)
			}
			at = at.Add(time.Minute)
			runtime.Gosched()
		}
	}()
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			random := rand.New(rand.NewPCG(uint64(w), 7))
			tally := map[string]usagewire.Counts{}
			for i := range each {
				id := ids[random.IntN(len(ids))]
				o := Observation{Route: table.Route(id), Class: Class(random.IntN(int(classes))), Engine: time.Duration(random.IntN(200_000)), Total: time.Duration(random.IntN(5_000_000))}
				if o.Class <= Observed && random.IntN(4) != 0 {
					o.Forwarded, o.Upstream = true, time.Duration(random.IntN(4_000_000))
					switch random.IntN(6) {
					case 0:
						o.OriginFailed = true
					case 1:
						o.ResponseHeld = true
					}
				}
				m.Observe(o)
				tally[id] = tally[id].Add(expected(o))
				if i%64 == 0 {
					m.Decision()
					decisions[w]++
					runtime.Gosched()
				}
				if i%257 == 0 {
					m.Deferred(id)
					deferred[w]++
					entry := tally[id]
					entry.Deferred++
					tally[id] = entry
				}
			}
			tallies[w] = tally
		}()
	}
	wg.Wait()
	close(stop)
	<-done
	for i := range 2 {
		if minute, ok := m.Seal(start.Add(-time.Duration(i+1) * time.Minute)); ok {
			minutes = append(minutes, minute)
		}
	}
	want := map[string]usagewire.Counts{}
	var wantDecisions uint64
	for w := range workers {
		wantDecisions += decisions[w]
		for id, c := range tallies[w] {
			want[id] = want[id].Add(c)
		}
	}
	got := map[string]usagewire.Counts{}
	var gotDecisions, gotRequests, cells uint64
	for _, minute := range minutes {
		if err := stamp(minute).Validate(); err != nil {
			t.Fatalf("a minute sealed under load is inconsistent: %v (%+v)", err, minute)
		}
		if minute.Total.Count() != minute.Totals.Requests() || minute.Upstream.Count() != minute.Totals.Forwarded {
			t.Fatalf("a request was split over two minutes: %d requests with %d latency cells, %d forwarded with %d upstream cells",
				minute.Totals.Requests(), minute.Total.Count(), minute.Totals.Forwarded, minute.Upstream.Count())
		}
		gotDecisions += minute.Decisions
		gotRequests += minute.Totals.Requests()
		cells += minute.Total.Count()
		for _, route := range minute.Routes {
			got[route.RouteID] = got[route.RouteID].Add(route.Counts)
		}
	}
	if gotRequests != workers*each || cells != workers*each || gotDecisions != wantDecisions {
		t.Fatalf("%d requests, %d latency cells and %d decisions over %d minutes, want %d, %d and %d",
			gotRequests, cells, gotDecisions, len(minutes), workers*each, workers*each, wantDecisions)
	}
	for _, id := range ids {
		if got[id] != want[id] {
			t.Errorf("route %s: %+v, want %+v", id, got[id], want[id])
		}
	}
	if len(got) != len(ids) || len(minutes) < 3 {
		t.Fatalf("%d routes over %d minutes", len(got), len(minutes))
	}
}

func TestCountingARequestDoesNotAllocate(t *testing.T) {
	m := NewMeter()
	m.Bind("rev-1", []string{"search-v1"})
	o := Observation{Class: Allowed, Forwarded: true, Engine: 40 * time.Microsecond, Total: 3 * ms, Upstream: 2 * ms}
	allocs := testing.AllocsPerRun(1000, func() {
		o.Route = m.Table().Route("search-v1")
		m.Observe(o)
		m.Decision()
	})
	if allocs != 0 {
		t.Fatalf("counting a request allocates %.1f times", allocs)
	}
	minute := cut(t, m, start)
	if got := counts(minute, "search-v1"); got.Allowed != 1001 || got.Forwarded != 1001 || minute.Decisions != 1001 {
		t.Fatalf("the measured calls were not counted: %+v, %d decisions", got, minute.Decisions)
	}
}
