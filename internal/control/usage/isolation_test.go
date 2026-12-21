package usage

import (
	"context"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

func TestOrganisationsCannotReachEachOther(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	epoch := newEpoch()
	start := h.minuteAt(30)
	first := []usagewire.Minute{simple(epoch, 1, start, 10), simple(epoch, 2, start.Add(time.Minute), 10), simple(epoch, 5, start.Add(4*time.Minute), 10)}
	second := []usagewire.Minute{simple(epoch, 1, start, 300), simple(epoch, 2, start.Add(time.Minute), 300)}
	if got := h.send(agentOf(orgA, siteOne, agent1), first...); got.Accepted != 3 || len(got.Gaps) != 1 {
		t.Fatalf("first organisation: %+v", got)
	}
	got := h.send(agentOf(orgB, siteOne, agent1), second...)
	if got.Accepted != 2 || got.Duplicates != 0 || len(got.Gaps) != 0 {
		t.Fatalf("the same agent, epoch, sequence numbers and minutes in another organisation are new records there, and its reply must not carry foreign gaps: %+v", got)
	}
	if view := h.gaps(orgA); len(view.Conflicts) != 0 || len(view.Streams) != 1 || view.Streams[0].Records != 3 {
		t.Fatalf("writes of another organisation reached the first one: %+v", view)
	}
	h.store.AddEvent(orgA, siteOne, "security", "block", start.Add(10*time.Second))
	if _, err := h.svc.UpdateRetention(ctx, member(orgA, core.RoleOwner), RetentionInput{EventDays: new(2)}); err != nil {
		t.Fatal(err)
	}

	outsider := member(orgB, core.RoleOwner)
	for _, query := range []SummaryQuery{
		{Period: "day"},
		{Period: "day", Site: siteOne},
		{Period: "day", Environment: envOne},
		{Site: siteOne, From: start, To: start.Add(10 * time.Minute), Granularity: StepMinute},
	} {
		view, err := h.svc.Summary(ctx, outsider, query)
		if err != nil || view.Totals.Requests != 600 || view.Totals.Records != 2 || view.OpenGaps != 0 {
			t.Fatalf("summary of the second organisation holds figures of the first: %+v %v", view, err)
		}
	}
	if own, err := h.svc.Summary(ctx, member(orgA, core.RoleOwner), SummaryQuery{Period: "day"}); err != nil || own.Totals.Requests != 30 || own.OpenGaps != 1 {
		t.Fatalf("summary of the first organisation: %+v %v", own, err)
	}
	routes, err := h.svc.Routes(ctx, outsider, RoutesQuery{From: start, To: start.Add(10 * time.Minute)})
	if err != nil || len(routes.Items) != 1 || routes.Items[0].Requests != 600 {
		t.Fatalf("routes of the second organisation: %+v %v", routes, err)
	}
	view, err := h.svc.Gaps(ctx, outsider, GapsQuery{Agent: agent1, Site: siteOne})
	if err != nil || len(view.Streams) != 1 || view.Streams[0].Missing != 0 || view.Streams[0].Highest != 2 || len(view.EpochChanges) != 0 {
		t.Fatalf("gaps view of the second organisation: %+v %v", view, err)
	}
	verdict, err := h.svc.Reconcile(ctx, outsider, ReconcileInput{Site: siteOne, From: start, To: start.Add(10 * time.Minute), Origin: &OriginFigures{Requests: 600}})
	if err != nil || verdict.Verdict != VerdictMatch || verdict.Events.Blocked != 0 || verdict.Ledger.Requests != 600 {
		t.Fatalf("reconciliation of the second organisation saw gaps, events or figures of the first: %+v %v", verdict, err)
	}
	if kept, err := h.svc.Retention(ctx, outsider); err != nil || kept.EventDays != DefaultEventDays {
		t.Fatalf("retention of the second organisation: %+v %v", kept, err)
	}
	h.clock.Advance(time.Second)
	if found := h.signals(orgB, Rules{GapAfter: time.Nanosecond}); len(found) != 0 {
		t.Fatalf("findings of the second organisation: %+v", found)
	}
	if found := h.signals(orgA, Rules{GapAfter: time.Nanosecond}); len(found) != 1 {
		t.Fatalf("findings of the first organisation: %+v", found)
	}

	h.refused(agentOf(orgB, siteOne, agent1), "USAGE_CONFLICT", simple(epoch, 1, start, 10))
	if view := h.gaps(orgA); len(view.Conflicts) != 0 {
		t.Fatalf("a conflict inside the second organisation showed up in the first: %+v", view.Conflicts)
	}
	if again := h.send(agentOf(orgA, siteOne, agent1), first[0]); again.Duplicates != 1 {
		t.Fatalf("the first organisation no longer recognises its own record: %+v", again)
	}
	filled := h.send(agentOf(orgB, siteOne, agent1), simple(epoch, 3, start.Add(2*time.Minute), 1), simple(epoch, 4, start.Add(3*time.Minute), 1), simple(epoch, 5, start.Add(4*time.Minute), 1))
	if filled.Accepted != 3 {
		t.Fatalf("second organisation continues its own sequence: %+v", filled)
	}
	if stream := h.gaps(orgA).Streams[0]; stream.Missing != 2 || stream.Contiguous != 2 || stream.Records != 3 {
		t.Fatalf("records of the second organisation closed a gap of the first: %+v", stream)
	}
	if own := h.range24(orgA, ""); own.Totals.Requests != 30 {
		t.Fatalf("ledger of the first organisation after all foreign writes: %+v", own.Totals)
	}
	if h.store.Rows(orgA) != 3 || h.store.Rows(orgB) != 5 {
		t.Fatalf("stored rows: %d and %d", h.store.Rows(orgA), h.store.Rows(orgB))
	}
}
