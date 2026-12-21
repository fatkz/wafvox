package usage

import (
	"context"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

func TestRetentionIsBounded(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	owner := member(orgA, core.RoleOwner)
	view, err := h.svc.Retention(ctx, member(orgA, core.RoleReadOnly))
	if err != nil || view.EventDays != 7 || view.MinuteDays != 90 || view.SummaryDays != 400 || view.Revision != 0 || view.UpdatedBy != nil || view.UpdatedAt != nil {
		t.Fatalf("default retention: %+v %v", view, err)
	}
	if view.Bounds.EventDays != (Bound{MinEventDays, MaxEventDays}) || view.Bounds.MinuteDays != (Bound{MinMinuteDays, MaxMinuteDays}) || view.Bounds.SummaryDays != (Bound{MinSummaryDays, MaxSummaryDays}) {
		t.Fatalf("retention bounds: %+v", view.Bounds)
	}
	refusals := []RetentionInput{
		{},
		{EventDays: new(MinEventDays - 1)},
		{EventDays: new(MaxEventDays + 1)},
		{MinuteDays: new(MinMinuteDays - 1)},
		{MinuteDays: new(MaxMinuteDays + 1)},
		{SummaryDays: new(MinSummaryDays - 1)},
		{SummaryDays: new(MaxSummaryDays + 1)},
		{MinuteDays: new(120), SummaryDays: new(100)},
		{EventDays: new(3), MinuteDays: new(-1)},
	}
	for index, in := range refusals {
		_, err := h.svc.UpdateRetention(ctx, owner, in)
		if CodeOf(err) != "RETENTION_INVALID" {
			t.Fatalf("input %d: code %q (%v)", index, CodeOf(err), err)
		}
	}
	if still, _ := h.svc.Retention(ctx, owner); still.Revision != 0 || still.EventDays != 7 || len(h.store.AuditTrail(orgA)) != 0 {
		t.Fatalf("refused changes were stored: %+v", still)
	}
	_, err = h.svc.UpdateRetention(ctx, member(orgA, core.RoleAnalyst), RetentionInput{EventDays: new(3)})
	wantCode(t, err, "PERMISSION_DENIED")
	key := &core.Actor{Kind: "api_key", KeyID: "key-1", OrgID: orgA, Permissions: map[string]bool{core.EventRead: true}}
	_, err = h.svc.UpdateRetention(ctx, key, RetentionInput{EventDays: new(3)})
	wantCode(t, err, "PERMISSION_DENIED")
	h.clock.Advance(time.Minute)
	changed, err := h.svc.UpdateRetention(ctx, member(orgA, core.RoleAdmin), RetentionInput{EventDays: new(3), MinuteDays: new(30)})
	if err != nil || changed.EventDays != 3 || changed.MinuteDays != 30 || changed.SummaryDays != 400 || changed.Revision != 1 || changed.UpdatedBy == nil || *changed.UpdatedBy != userOne || changed.UpdatedAt == nil || *changed.UpdatedAt != stamp(h.clock.Now()) {
		t.Fatalf("stored retention: %+v %v", changed, err)
	}
	edge, err := h.svc.UpdateRetention(ctx, owner, RetentionInput{EventDays: new(MaxEventDays), MinuteDays: new(MaxMinuteDays), SummaryDays: new(MaxMinuteDays)})
	if err != nil || edge.Revision != 2 || edge.SummaryDays != MaxMinuteDays {
		t.Fatalf("largest allowed retention: %+v %v", edge, err)
	}
	trail := h.store.AuditTrail(orgA)
	if len(trail) != 2 || trail[0].Action != "usage.retention_update" || trail[0].ActorID != userOne || trail[0].TargetType != "organization" || trail[0].TargetID != orgA {
		t.Fatalf("audit records: %+v", trail)
	}
	if trail[0].Summary["event_days"] != 3 || trail[0].Summary["previous_event_days"] != 7 || trail[0].Summary["minute_days"] != 30 || trail[0].Summary["previous_minute_days"] != 90 {
		t.Fatalf("audit summary: %+v", trail[0].Summary)
	}
	if other, _ := h.svc.Retention(ctx, member(orgB, core.RoleOwner)); other.EventDays != 7 || other.Revision != 0 || len(h.store.AuditTrail(orgB)) != 0 {
		t.Fatalf("retention of another organisation changed: %+v", other)
	}
}

func (h *harness) dayView(org, site string, day time.Time) SummaryView {
	h.t.Helper()
	view, err := h.svc.Summary(context.Background(), member(org, core.RoleOwner), SummaryQuery{Site: site, From: day, To: day.Add(Day), Granularity: StepDay})
	if err != nil {
		h.t.Fatalf("day summary failed: %v", err)
	}
	return view
}

func TestCleanupFoldsExpiredMinutesIntoDaySummaries(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	owner := member(orgA, core.RoleOwner)
	if _, err := h.svc.UpdateRetention(ctx, owner, RetentionInput{EventDays: new(2), MinuteDays: new(7), SummaryDays: new(90)}); err != nil {
		t.Fatal(err)
	}
	firstDay := h.clock.Now().Truncate(Day)
	start := h.minuteAt(40)
	epochA, epochB := newEpoch(), newEpoch()
	sent := &Totals{}
	old := []usagewire.Minute{}
	for index := range 10 {
		minute := randomMinuteFor(uint64(index+1), epochA, start.Add(time.Duration(index)*time.Minute))
		old = append(old, minute)
		sent.Merge(TotalsOf(minute))
	}
	h.send(agentOf(orgA, siteOne, agent1), old[0], old[1], old[4], old[5], old[6], old[7], old[8], old[9])
	h.send(agentOf(orgA, siteOne, agent1), old[2], old[3])
	lost, kept := newEpoch(), newEpoch()
	h.traffic(orgA, siteTwo, agent2, lost, 1, start, 1, steady)
	h.clock.Advance(time.Second)
	h.traffic(orgA, siteTwo, agent2, kept, 1, start.Add(time.Minute), 2, steady)
	h.traffic(orgB, siteOne, agent1, epochB, 1, start, 10, steady)
	h.events(orgA, siteOne, start, steady)
	if view := h.gaps(orgA); len(view.Streams) != 3 || len(view.EpochChanges) != 1 {
		t.Fatalf("streams before cleanup: %+v", view)
	}
	before := h.dayView(orgA, siteOne, firstDay)
	sameTotals(t, "day before cleanup", before.Totals, *sent, true)
	rowsBefore, eventsBefore, eventsOther := h.store.Rows(orgA), h.store.EventRows(orgA), h.store.EventRows(orgB)
	if rowsBefore != 13 || eventsBefore != 72 || eventsOther != 180 {
		t.Fatalf("rows %d events %d and %d before cleanup", rowsBefore, eventsBefore, eventsOther)
	}
	early, err := h.svc.Cleanup(ctx)
	if err != nil || early.Minutes != 0 || early.Records != 0 || early.Days != 0 || early.Events != 0 || early.Gaps != 1 {
		t.Fatalf("cleanup before anything expired removes the closed gap only: %+v %v", early, err)
	}

	h.clock.Advance(8 * Day)
	fresh := h.minuteAt(5)
	h.send(agentOf(orgA, siteOne, agent1), simple(epochA, 11, fresh, 4))
	result, err := h.svc.Cleanup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if result.Minutes != 13 || result.Records != 13 || result.Days != 2 || result.ExpiredDays != 0 || result.Events != int64(eventsBefore+eventsOther) || result.Streams != 1 {
		t.Fatalf("cleanup result: %+v", result)
	}
	after := h.dayView(orgA, siteOne, firstDay)
	sameTotals(t, "day after cleanup", after.Totals, *sent, true)
	if len(after.Buckets) != 1 || after.Buckets[0].Start != stamp(firstDay) {
		t.Fatalf("day buckets after cleanup: %+v", after.Buckets)
	}
	sameTotals(t, "day bucket after cleanup", after.Buckets[0].TotalsView, *sent, false)
	minutes, err := h.svc.Summary(ctx, owner, SummaryQuery{Site: siteOne, From: firstDay, To: firstDay.Add(Day), Granularity: StepMinute})
	if err != nil || len(minutes.Buckets) != 0 || minutes.Totals.Requests != 0 || minutes.MinuteDataFrom != stamp(firstDay.Add(Day)) {
		t.Fatalf("minute rows of the folded day must be gone: %+v %v", minutes, err)
	}
	if routes, err := h.svc.Routes(ctx, owner, RoutesQuery{Site: siteOne, From: firstDay, To: firstDay.Add(Day)}); err != nil || len(routes.Items) != 0 {
		t.Fatalf("route rows of the folded day must be gone: %+v %v", routes, err)
	}
	if h.store.Rows(orgA) != 1 || h.store.EventRows(orgA) != 0 {
		t.Fatalf("rows %d events %d after cleanup", h.store.Rows(orgA), h.store.EventRows(orgA))
	}
	month, err := h.svc.Summary(ctx, owner, SummaryQuery{Site: siteOne, Period: "month"})
	want := sent.clone()
	want.Merge(TotalsOf(simple(epochA, 11, fresh, 4)))
	if err != nil || len(month.Buckets) != 2 {
		t.Fatalf("month to date over folded and live days: %+v %v", month, err)
	}
	sameTotals(t, "month to date", month.Totals, want, true)
	remaining := h.gaps(orgA)
	if len(remaining.Streams) != 2 || len(remaining.EpochChanges) != 0 {
		t.Fatalf("the newest stream of every agent survives cleanup, older ones and their epoch changes go: %+v", remaining)
	}
	for _, stream := range remaining.Streams {
		if stream.Epoch == lost || stream.Epoch == epochA && (stream.Highest != 11 || stream.Contiguous != 11 || stream.OpenGaps != 0) {
			t.Fatalf("stream after cleanup: %+v", stream)
		}
	}
	if other := h.range24(orgB, ""); h.store.Rows(orgB) != 10 || len(h.gaps(orgB).Streams) != 1 {
		t.Fatalf("an organisation with the default retention lost rows: %d %+v", h.store.Rows(orgB), other.Totals)
	}
	if kept := h.dayView(orgB, siteOne, firstDay); kept.Totals.Requests != 1190 {
		t.Fatalf("minute rows of the other organisation: %+v", kept.Totals)
	}
	again, err := h.svc.Cleanup(ctx)
	if err != nil || again.Minutes != 0 || again.Records != 0 || again.Days != 0 {
		t.Fatalf("a second cleanup found work: %+v %v", again, err)
	}
	sameTotals(t, "day after the second cleanup", h.dayView(orgA, siteOne, firstDay).Totals, *sent, true)

	h.clock.Advance(83 * Day)
	late, err := h.svc.Cleanup(ctx)
	if err != nil || late.Days != 2 || late.ExpiredDays != 2 {
		t.Fatalf("cleanup after the summary retention: %+v %v", late, err)
	}
	if gone := h.dayView(orgA, "", firstDay); gone.Totals.Requests != 0 || len(gone.Buckets) != 0 {
		t.Fatalf("day summaries past their retention: %+v", gone)
	}
	if recent := h.dayView(orgA, "", firstDay.Add(8*Day)); recent.Totals.Requests != 4 {
		t.Fatalf("a day summary inside its retention: %+v", recent.Totals)
	}
	if kept := h.dayView(orgB, siteOne, firstDay); kept.Totals.Requests != 1190 || h.store.Rows(orgB) != 0 {
		t.Fatalf("the other organisation after 91 days: folded total %d, rows %d", kept.Totals.Requests, h.store.Rows(orgB))
	}
}

func randomMinuteFor(seq uint64, epoch string, at time.Time) usagewire.Minute {
	counts := usagewire.Counts{Allowed: 20 + seq, Observed: seq % 3, BlockedSecurity: seq, BlockedValidation: 2, Forwarded: 20 + seq, OriginFailed: 1, ResponseHeld: seq % 2, Deferred: 1}
	minute := record(epoch, seq, at, route("search-v1", counts), route("login-v1", passed(seq)))
	minute.Decisions, minute.Dropped = seq, usagewire.Dropped{Events: seq % 4, Samples: 1}
	minute.Total = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(int(seq)%usagewire.LatencyCells, minute.Totals.Requests()), SumNS: minute.Totals.Requests() * 2048}
	return minute
}

func TestDeletionLeavesNothingReadable(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	start := h.minuteAt(40)
	for _, org := range []string{orgA, orgB} {
		old, next := newEpoch(), newEpoch()
		h.send(agentOf(org, siteOne, agent1), simple(old, 1, start, 5), simple(old, 3, start.Add(2*time.Minute), 5))
		h.refused(agentOf(org, siteOne, agent1), "USAGE_CONFLICT", simple(old, 1, start, 6))
		h.send(agentOf(org, siteOne, agent1), simple(next, 1, start.Add(4*time.Minute), 5))
		h.traffic(org, siteTwo, agent2, newEpoch(), 1, start, 4, steady)
		h.events(org, siteOne, start, steady)
		h.store.SetAgent(org, agent1, siteOne, true, h.clock.Now())
		if _, err := h.svc.UpdateRetention(ctx, member(org, core.RoleOwner), RetentionInput{EventDays: new(5)}); err != nil {
			t.Fatal(err)
		}
	}
	holdsB := h.store.Holds(orgB)
	if h.store.Holds(orgA) != holdsB || holdsB == 0 {
		t.Fatalf("both organisations hold the same amount before deletion: %d %d", h.store.Holds(orgA), holdsB)
	}
	h.store.RemoveSite(orgA, siteOne)
	owner := member(orgA, core.RoleOwner)
	if view := h.range24(orgA, siteOne); view.Totals.Requests != 0 || len(view.Buckets) != 0 {
		t.Fatalf("usage of a deleted site: %+v", view.Totals)
	}
	if view := h.range24(orgA, ""); view.Totals.Requests != 4*119 || len(view.Sites) != 1 || view.Sites[0].SiteID != siteTwo {
		t.Fatalf("the remaining site after a site deletion: %+v", view)
	}
	view := h.gaps(orgA)
	if len(view.Streams) != 1 || view.Streams[0].SiteID != siteTwo || len(view.EpochChanges) != 0 || len(view.Conflicts) != 0 {
		t.Fatalf("streams of a deleted site: %+v", view)
	}
	_, err := h.svc.Reconcile(ctx, owner, ReconcileInput{Site: siteOne, From: start, To: start.Add(4 * time.Minute)})
	wantCode(t, err, "SITE_UNKNOWN")
	if h.store.Holds(orgB) != holdsB || h.range24(orgB, siteOne).Totals.Requests != 15 {
		t.Fatal("deleting a site of one organisation touched the site with the same identifier in another")
	}

	h.store.RemoveOrganisation(orgA)
	if left := h.store.Holds(orgA); left != 0 {
		t.Fatalf("%d records of a deleted organisation remain", left)
	}
	if view := h.range24(orgA, ""); view.Totals.Requests != 0 || view.Totals.Records != 0 || len(view.Buckets) != 0 || len(view.Sites) != 0 {
		t.Fatalf("summary of a deleted organisation: %+v", view)
	}
	if routes, err := h.svc.Routes(ctx, owner, RoutesQuery{From: start.Add(-time.Hour), To: start.Add(time.Hour)}); err != nil || len(routes.Items) != 0 {
		t.Fatalf("routes of a deleted organisation: %+v %v", routes, err)
	}
	if view := h.gaps(orgA); len(view.Streams) != 0 || len(view.EpochChanges) != 0 || len(view.Conflicts) != 0 {
		t.Fatalf("gaps view of a deleted organisation: %+v", view)
	}
	if found := h.signals(orgA, DefaultRules()); len(found) != 0 {
		t.Fatalf("findings of a deleted organisation: %+v", found)
	}
	if kept, err := h.svc.Retention(ctx, owner); err != nil || kept.EventDays != DefaultEventDays || kept.Revision != 0 {
		t.Fatalf("retention of a deleted organisation: %+v %v", kept, err)
	}
	_, err = h.svc.Reconcile(ctx, owner, ReconcileInput{Site: siteTwo, From: start, To: start.Add(4 * time.Minute)})
	wantCode(t, err, "SITE_UNKNOWN")
	if h.store.Holds(orgB) != holdsB || h.range24(orgB, "").Totals.Requests != 15+4*119 || len(h.gaps(orgB).EpochChanges) != 1 {
		t.Fatal("deleting one organisation touched another")
	}
}
