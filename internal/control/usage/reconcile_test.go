package usage

import (
	"context"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

type mix struct {
	Allowed, Observed, Validation, Security, Policy, Restriction, Unavailable uint64
	OriginFailed, Held, Deferred, Decisions, DroppedEvents                    uint64
}

func (m mix) counts() usagewire.Counts {
	return usagewire.Counts{
		Allowed: m.Allowed, Observed: m.Observed, BlockedValidation: m.Validation, BlockedSecurity: m.Security, BlockedPolicy: m.Policy, BlockedRestriction: m.Restriction,
		Unavailable: m.Unavailable, Forwarded: m.Allowed + m.Observed, OriginFailed: m.OriginFailed, ResponseHeld: m.Held, Deferred: m.Deferred,
	}
}

func (m mix) minute(epoch string, seq uint64, at time.Time) usagewire.Minute {
	out := record(epoch, seq, at, route("checkout-v1", m.counts()))
	out.Decisions, out.Dropped.Events = m.Decisions, m.DroppedEvents
	return out
}

func (h *harness) events(org, site string, at time.Time, m mix) {
	left := m.DroppedEvents
	for _, class := range []struct {
		origin string
		count  uint64
	}{{"validation", m.Validation}, {"security", m.Security}, {"policy", m.Policy}, {"active_restriction", m.Restriction}} {
		for range class.count {
			if left > 0 {
				left--
				continue
			}
			h.store.AddEvent(org, site, class.origin, "block", at.Add(10*time.Second))
		}
	}
	for range m.Observed {
		h.store.AddEvent(org, site, "security", "allow", at.Add(20*time.Second))
	}
}

func (h *harness) traffic(org, site, agent, epoch string, firstSeq uint64, start time.Time, minutes int, m mix) uint64 {
	h.t.Helper()
	batch := []usagewire.Minute{}
	var origin uint64
	for index := range minutes {
		at := start.Add(time.Duration(index) * time.Minute)
		batch = append(batch, m.minute(epoch, firstSeq+uint64(index), at))
		h.events(org, site, at, m)
		origin += m.counts().OriginAttempts()
	}
	if got := h.send(agentOf(org, site, agent), batch...); got.Accepted != minutes {
		h.t.Fatalf("traffic was not accepted: %+v", got)
	}
	return origin
}

func (h *harness) reconcile(org string, in ReconcileInput) Verdict {
	h.t.Helper()
	verdict, err := h.svc.Reconcile(context.Background(), member(org, core.RoleAnalyst), in)
	if err != nil {
		h.t.Fatalf("reconciliation failed: %v", err)
	}
	if verdict.Checks == nil || verdict.Differences == nil || verdict.Causes == nil {
		h.t.Fatalf("a verdict must carry its lists even when they are empty: %+v", verdict)
	}
	return verdict
}

func difference(v Verdict, class string) (Check, bool) {
	for _, check := range v.Differences {
		if check.Class == class {
			return check, true
		}
	}
	return Check{}, false
}

var steady = mix{Allowed: 100, Observed: 5, Validation: 7, Security: 3, Policy: 2, Restriction: 1, Unavailable: 1, Deferred: 2}

func TestReconciliationOfAKnownTrafficMixMatches(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(30)
	origin := h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 10, steady)
	h.traffic(orgA, siteTwo, agent2, newEpoch(), 1, start, 10, mix{Allowed: 9, Security: 4})
	h.traffic(orgB, siteOne, agent1, newEpoch(), 1, start, 10, mix{Allowed: 55, Validation: 8})
	in := ReconcileInput{Site: siteOne, From: start, To: start.Add(10 * time.Minute), Origin: &OriginFigures{Requests: origin}}
	verdict := h.reconcile(orgA, in)
	if verdict.Verdict != VerdictMatch || len(verdict.Differences) != 0 || len(verdict.Causes) != 0 || len(verdict.Checks) != 5 {
		t.Fatalf("exact match: %+v", verdict)
	}
	if origin != 1070 || verdict.Ledger.Requests != 1190 || verdict.Ledger.OriginAttempts != 1070 || verdict.Events.Blocked != 130 || verdict.Events.BlockedSecurity != 30 || verdict.Origin == nil || verdict.Origin.Requests != 1070 {
		t.Fatalf("figures of the exact match: %+v", verdict)
	}
	if verdict.SiteID != siteOne || verdict.From != stamp(start) || verdict.To != stamp(start.Add(10*time.Minute)) || verdict.EvaluatedAt != stamp(h.clock.Now()) {
		t.Fatalf("verdict header: %+v", verdict)
	}
	for _, check := range verdict.Checks {
		if check.Difference != 0 || check.Ledger != check.Reference || !check.Accounted {
			t.Fatalf("check of a matching range: %+v", check)
		}
	}
	in.Origin = nil
	if without := h.reconcile(orgA, in); without.Verdict != VerdictMatch || len(without.Checks) != 4 || without.Origin != nil {
		t.Fatalf("match without origin figures: %+v", without)
	}
	part := h.reconcile(orgA, ReconcileInput{Site: siteOne, From: start.Add(2 * time.Minute), To: start.Add(5 * time.Minute), Origin: &OriginFigures{Requests: 321}})
	if part.Verdict != VerdictMatch || part.Ledger.Requests != 357 {
		t.Fatalf("part of the range: %+v", part)
	}
	foreign := h.reconcile(orgB, ReconcileInput{Site: siteOne, From: start, To: start.Add(10 * time.Minute), Origin: &OriginFigures{Requests: 550}})
	if foreign.Verdict != VerdictMatch || foreign.Ledger.Requests != 630 || foreign.Events.Blocked != 80 {
		t.Fatalf("the other organisation with the same site identifier must see only its own figures: %+v", foreign)
	}
}

func TestReconciliationReportsMissingOriginHits(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(30)
	origin := h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 10, steady)
	in := ReconcileInput{Site: siteOne, From: start, To: start.Add(10 * time.Minute), Origin: &OriginFigures{Requests: origin - 3}}
	verdict := h.reconcile(orgA, in)
	check, found := difference(verdict, ClassOriginRequests)
	if verdict.Verdict != VerdictMismatch || len(verdict.Differences) != 1 || !found || check.Source != SourceOrigin || check.Ledger != origin || check.Reference != origin-3 || check.Difference != -3 || check.Accounted {
		t.Fatalf("three requests missing at the origin: %+v", verdict)
	}
	if len(verdict.Causes) != 0 {
		t.Fatalf("no cause can be proven for the missing origin hits: %+v", verdict.Causes)
	}
	in.Origin = &OriginFigures{Requests: origin + 5}
	more := h.reconcile(orgA, in)
	if check, found = difference(more, ClassOriginRequests); more.Verdict != VerdictMismatch || !found || check.Difference != 5 || check.Accounted {
		t.Fatalf("the origin saw more than the ledger holds: %+v", more)
	}

	failing := newHarness(t)
	lossy := steady
	lossy.OriginFailed = 1
	origin = failing.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 10, lossy)
	in.Origin = &OriginFigures{Requests: origin - 3}
	explained := failing.reconcile(orgA, in)
	cause, known := explained.Cause(CauseOriginFailed)
	if check, found = difference(explained, ClassOriginRequests); explained.Verdict != VerdictExplained || !found || !check.Accounted || !known || cause.Count != 10 || cause.Blocking {
		t.Fatalf("missing origin hits within the failed origin attempts: %+v", explained)
	}
	in.Origin = &OriginFigures{Requests: origin - 11}
	if beyond := failing.reconcile(orgA, in); beyond.Verdict != VerdictMismatch {
		t.Fatalf("more hits are missing than origin attempts failed: %+v", beyond)
	}
}

func TestReconciliationNeverMatchesOverAnOpenGap(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(40)
	epoch := newEpoch()
	origin := h.traffic(orgA, siteOne, agent1, epoch, 1, start, 5, steady)
	origin += h.traffic(orgA, siteOne, agent1, epoch, 7, start.Add(6*time.Minute), 4, steady)
	in := ReconcileInput{Site: siteOne, From: start, To: start.Add(10 * time.Minute)}
	verdict := h.reconcile(orgA, in)
	cause, known := verdict.Cause(CauseOpenGap)
	if verdict.Verdict != VerdictIncomplete || len(verdict.Differences) != 0 || !known || !cause.Blocking || cause.Count != 1 {
		t.Fatalf("equal figures over an open gap must not be reported as a match: %+v", verdict)
	}
	in.Origin = &OriginFigures{Requests: origin + steady.counts().OriginAttempts()}
	with := h.reconcile(orgA, in)
	if check, found := difference(with, ClassOriginRequests); with.Verdict != VerdictIncomplete || !found || check.Difference != int64(steady.counts().OriginAttempts()) {
		t.Fatalf("the origin saw the minute the ledger misses: %+v", with)
	}
	before := h.reconcile(orgA, ReconcileInput{Site: siteOne, From: start, To: start.Add(4 * time.Minute)})
	if _, listed := before.Cause(CauseOpenGap); before.Verdict != VerdictMatch || listed {
		t.Fatalf("a range that ends before the gap: %+v", before)
	}
	other := h.reconcile(orgA, ReconcileInput{Site: siteTwo, From: start, To: start.Add(10 * time.Minute)})
	if other.Verdict != VerdictMatch {
		t.Fatalf("a gap of one site must not touch another: %+v", other)
	}
	late := steady.minute(epoch, 6, start.Add(5*time.Minute))
	h.events(orgA, siteOne, start.Add(5*time.Minute), steady)
	h.send(agentOf(orgA, siteOne, agent1), late)
	if closed := h.reconcile(orgA, in); closed.Verdict != VerdictMatch || len(closed.Causes) != 0 {
		t.Fatalf("the range after the missing record arrived: %+v", closed)
	}
}

func TestReconciliationExplainsDroppedEvents(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(30)
	dropping := steady
	dropping.DroppedEvents = 2
	h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 10, dropping)
	in := ReconcileInput{Site: siteOne, From: start, To: start.Add(10 * time.Minute)}
	verdict := h.reconcile(orgA, in)
	check, found := difference(verdict, ClassValidation)
	cause, known := verdict.Cause(CauseEventsDropped)
	if verdict.Verdict != VerdictExplained || len(verdict.Differences) != 1 || !found || check.Source != SourceEvents || check.Ledger != 70 || check.Reference != 50 || check.Difference != -20 || !check.Accounted {
		t.Fatalf("events dropped by the agent: %+v", verdict)
	}
	if !known || cause.Count != 20 || cause.Blocking {
		t.Fatalf("cause for the dropped events: %+v", verdict.Causes)
	}
	lost := mix{Security: 4}
	extra := lost.minute(newEpoch(), 1, start.Add(3*time.Minute))
	h.send(agentOf(orgA, siteOne, agent2), extra)
	worse := h.reconcile(orgA, in)
	if check, found = difference(worse, ClassSecurity); worse.Verdict != VerdictMismatch || !found || check.Difference != -4 || check.Accounted {
		t.Fatalf("more events are missing than the agents counted as dropped: %+v", worse)
	}

	surplus := newHarness(t)
	surplus.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 10, steady)
	for range 3 {
		surplus.store.AddEvent(orgA, siteOne, "policy", "block", start.Add(90*time.Second))
	}
	more := surplus.reconcile(orgA, in)
	if check, found = difference(more, ClassPolicy); more.Verdict != VerdictMismatch || !found || check.Difference != 3 || check.Accounted {
		t.Fatalf("more block events than blocked requests: %+v", more)
	}
	decided := newHarness(t)
	deciding := steady
	deciding.Decisions = 1
	decided.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 10, deciding)
	for range 3 {
		decided.store.AddEvent(orgA, siteOne, "policy", "block", start.Add(90*time.Second))
	}
	api := decided.reconcile(orgA, in)
	cause, known = api.Cause(CauseDecisionAPI)
	if api.Verdict != VerdictExplained || !known || cause.Count != 10 || cause.Blocking {
		t.Fatalf("surplus events while the decision interface was in use: %+v", api)
	}
}

func TestReconciliationWaitsForTheRangeToClose(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(12)
	origin := h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 12, steady)
	in := ReconcileInput{Site: siteOne, From: start, To: start.Add(12 * time.Minute), Origin: &OriginFigures{Requests: origin}}
	verdict := h.reconcile(orgA, in)
	cause, known := verdict.Cause(CauseRangeOpen)
	if verdict.Verdict != VerdictIncomplete || !known || !cause.Blocking || len(verdict.Differences) != 0 {
		t.Fatalf("a range that ends at the present minute: %+v", verdict)
	}
	h.clock.Advance(4 * time.Minute)
	if later := h.reconcile(orgA, in); later.Verdict != VerdictMatch || len(later.Causes) != 0 {
		t.Fatalf("the same range after it settled: %+v", later)
	}
	_, err := h.svc.Reconcile(context.Background(), member(orgA, core.RoleOwner), ReconcileInput{Site: siteOne, From: start, To: h.clock.Now().Truncate(time.Minute).Add(10 * time.Minute)})
	if err != nil {
		t.Fatalf("a range that ends in the future is answered as incomplete, not refused: %v", err)
	}
}

func TestReconciliationKeepsEpochChangesVisible(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(40)
	origin := h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 5, steady)
	origin += h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start.Add(6*time.Minute), 4, steady)
	in := ReconcileInput{Site: siteOne, From: start, To: start.Add(10 * time.Minute)}
	verdict := h.reconcile(orgA, in)
	cause, known := verdict.Cause(CauseEpochChange)
	if verdict.Verdict != VerdictIncomplete || !known || !cause.Blocking || cause.Count != 1 {
		t.Fatalf("an epoch change inside the range without origin figures: %+v", verdict)
	}
	in.Origin = &OriginFigures{Requests: origin}
	proven := h.reconcile(orgA, in)
	cause, known = proven.Cause(CauseEpochChange)
	if proven.Verdict != VerdictMatch || !known || cause.Blocking {
		t.Fatalf("origin figures prove that nothing was lost over the epoch change, the change stays listed: %+v", proven)
	}
	in.Origin = &OriginFigures{Requests: origin + 107}
	if lost := h.reconcile(orgA, in); lost.Verdict != VerdictMismatch {
		t.Fatalf("the origin saw a minute the lost spool held: %+v", lost)
	}
}

func TestReconciliationKnowsWhenEventsAreGone(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.svc.UpdateRetention(ctx, member(orgA, core.RoleOwner), RetentionInput{EventDays: new(1)}); err != nil {
		t.Fatal(err)
	}
	start := h.minuteAt(30)
	origin := h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 10, steady)
	in := ReconcileInput{Site: siteOne, From: start, To: start.Add(10 * time.Minute), Origin: &OriginFigures{Requests: origin}}
	if fresh := h.reconcile(orgA, in); fresh.Verdict != VerdictMatch {
		t.Fatalf("before the events expire: %+v", fresh)
	}
	h.clock.Advance(30 * time.Hour)
	if _, err := h.svc.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	verdict := h.reconcile(orgA, in)
	cause, known := verdict.Cause(CauseEventsExpired)
	if verdict.Verdict != VerdictExplained || len(verdict.Differences) != 4 || !known || cause.Blocking || verdict.Events.Blocked != 0 {
		t.Fatalf("events outside their retention: %+v", verdict)
	}
	for _, check := range verdict.Differences {
		if !check.Accounted || check.Source != SourceEvents {
			t.Fatalf("difference after the events expired: %+v", check)
		}
	}
}

func TestReconciliationInputIsChecked(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	owner := member(orgA, core.RoleOwner)
	start := h.minuteAt(30)
	h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 3, steady)
	h.store.AddSite(orgB, "5b000000-0000-4000-8000-00000000000b", envOne)
	cases := []struct {
		name string
		in   ReconcileInput
		code string
	}{
		{"no site", ReconcileInput{From: start, To: start.Add(time.Minute)}, "SITE_INVALID"},
		{"site that is no identifier", ReconcileInput{Site: "shop", From: start, To: start.Add(time.Minute)}, "SITE_INVALID"},
		{"unknown site", ReconcileInput{Site: "5c000000-0000-4000-8000-00000000000c", From: start, To: start.Add(time.Minute)}, "SITE_UNKNOWN"},
		{"site of another organisation", ReconcileInput{Site: "5b000000-0000-4000-8000-00000000000b", From: start, To: start.Add(time.Minute)}, "SITE_UNKNOWN"},
		{"no range", ReconcileInput{Site: siteOne}, "RANGE_INVALID"},
		{"reversed range", ReconcileInput{Site: siteOne, From: start, To: start.Add(-time.Minute)}, "RANGE_INVALID"},
		{"seconds", ReconcileInput{Site: siteOne, From: start.Add(time.Second), To: start.Add(time.Minute)}, "RANGE_INVALID"},
		{"too long", ReconcileInput{Site: siteOne, From: start.Add(-MaxReconcile - time.Minute), To: start}, "RANGE_TOO_LARGE"},
		{"older than the minute records", ReconcileInput{Site: siteOne, From: start.Add(-100 * Day), To: start.Add(-99 * Day)}, "RANGE_EXPIRED"},
		{"origin figure out of range", ReconcileInput{Site: siteOne, From: start, To: start.Add(time.Minute), Origin: &OriginFigures{Requests: 1 << 62}}, "ORIGIN_INVALID"},
	}
	for _, item := range cases {
		_, err := h.svc.Reconcile(ctx, owner, item.in)
		if CodeOf(err) != item.code {
			t.Fatalf("%s: code %q, expected %s (%v)", item.name, CodeOf(err), item.code, err)
		}
	}
	_, err := h.svc.Reconcile(ctx, member(orgA, "billing"), ReconcileInput{Site: siteOne, From: start, To: start.Add(time.Minute)})
	wantCode(t, err, "PERMISSION_DENIED")
	bound := &core.Actor{Kind: "api_key", KeyID: "key-1", OrgID: orgA, Environment: envTwo, Permissions: map[string]bool{core.EventRead: true}}
	_, err = h.svc.Reconcile(ctx, bound, ReconcileInput{Site: siteOne, From: start, To: start.Add(time.Minute)})
	wantCode(t, err, "SITE_UNKNOWN")
}
