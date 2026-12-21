package usage

import (
	"context"
	"sort"
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

func quietRules() Rules {
	return Rules{
		Lag: 2 * time.Minute, SurgeWindow: 5 * time.Minute, SurgeBaseline: time.Hour, SurgeFactorPercent: 300, SurgeMinRequests: 100,
		RefusalWindow: 10 * time.Minute, RefusalThreshold: 50, SilentAfter: 10 * time.Minute, SilentLookback: 24 * time.Hour,
		GapAfter: 15 * time.Minute, ConflictWindow: time.Hour, DroppedWindow: 15 * time.Minute, DroppedThreshold: 100,
	}
}

func (h *harness) steadyTraffic(org, site, agent string, from, to int, perMinute uint64, shape func(*usagewire.Counts)) (string, uint64) {
	h.t.Helper()
	epoch, seq := newEpoch(), uint64(0)
	batch := []usagewire.Minute{}
	for back := from; back >= to; back-- {
		seq++
		counts := passed(perMinute)
		if shape != nil {
			shape(&counts)
		}
		batch = append(batch, record(epoch, seq, h.minuteAt(back), route("search-v1", counts)))
		if len(batch) == usagewire.MaxBatch {
			h.send(agentOf(org, site, agent), batch...)
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		h.send(agentOf(org, site, agent), batch...)
	}
	return epoch, seq + 1
}

func TestTrafficSurgeIsFoundAndRecovers(t *testing.T) {
	h := newHarness(t)
	rules := quietRules()
	h.steadyTraffic(orgA, siteOne, agent1, 67, 8, 10, nil)
	h.steadyTraffic(orgA, siteTwo, agent2, 67, 3, 10, nil)
	h.store.SetAgent(orgA, agent1, siteOne, true, h.clock.Now())
	h.store.SetAgent(orgA, agent2, siteTwo, true, h.clock.Now())
	if found := h.signals(orgA, rules); len(found) != 0 {
		t.Fatalf("steady traffic produced findings: %+v", found)
	}
	h.steadyTraffic(orgA, siteOne, agent3, 7, 3, 100, nil)
	found := h.signals(orgA, rules)
	surge, ok := found[KindSurge+":"+siteOne]
	if !ok || len(found) != 1 || surge.Kind != KindSurge || surge.Severity != SeverityWarning || surge.SiteID != siteOne || surge.AgentID != "" {
		t.Fatalf("surge finding: %+v", found)
	}
	if surge.Numbers["window_requests"] != 500 || surge.Numbers["baseline_requests"] != 600 || surge.Numbers["ratio_percent"] != 1000 || surge.Numbers["window_minutes"] != 5 || surge.Numbers["baseline_minutes"] != 60 {
		t.Fatalf("surge numbers: %+v", surge.Numbers)
	}
	if !surge.FirstSeen.Equal(h.minuteAt(7)) || !surge.LastSeen.Equal(h.minuteAt(2)) {
		t.Fatalf("surge window %s to %s", surge.FirstSeen, surge.LastSeen)
	}
	again := h.signals(orgA, rules)
	if again[surge.Key].Key != surge.Key || again[surge.Key].Numbers["window_requests"] != 500 {
		t.Fatalf("the same condition must keep its key: %+v", again)
	}
	strict := rules
	strict.SurgeFactorPercent = 1100
	if calm := h.signals(orgA, strict); len(calm) != 0 {
		t.Fatalf("a factor above the measured ratio still reported a surge: %+v", calm)
	}
	floor := rules
	floor.SurgeMinRequests = 501
	if calm := h.signals(orgA, floor); len(calm) != 0 {
		t.Fatalf("a window below the request floor reported a surge: %+v", calm)
	}
	if other := h.signals(orgB, rules); len(other) != 0 {
		t.Fatalf("findings of one organisation showed up in another: %+v", other)
	}
	h.clock.Advance(6 * time.Minute)
	h.store.SetAgent(orgA, agent1, siteOne, true, h.clock.Now())
	h.store.SetAgent(orgA, agent2, siteTwo, true, h.clock.Now())
	if after := h.signals(orgA, rules); len(after) != 0 {
		t.Fatalf("the surge did not recover: %+v", after)
	}

	fresh := newHarness(t)
	fresh.steadyTraffic(orgA, siteOne, agent1, 7, 3, 40, nil)
	fresh.store.SetAgent(orgA, agent1, siteOne, true, fresh.clock.Now())
	sudden, ok := fresh.signals(orgA, rules)[KindSurge+":"+siteOne]
	if !ok || sudden.Numbers["baseline_requests"] != 0 || sudden.Numbers["ratio_percent"] != 0 || sudden.Numbers["window_requests"] != 200 {
		t.Fatalf("traffic over the floor on a site that was idle before: %+v", sudden)
	}
}

func TestRefusalSeriesAndDroppedEventsAreFound(t *testing.T) {
	h := newHarness(t)
	rules := quietRules()
	h.steadyTraffic(orgA, siteOne, agent1, 80, 3, 20, func(c *usagewire.Counts) { c.BlockedSecurity = 1 })
	h.steadyTraffic(orgA, siteTwo, agent2, 80, 3, 20, func(c *usagewire.Counts) { c.BlockedSecurity, c.BlockedValidation = 4, 30 })
	h.store.SetAgent(orgA, agent1, siteOne, true, h.clock.Now())
	h.store.SetAgent(orgA, agent2, siteTwo, true, h.clock.Now())
	if found := h.signals(orgA, rules); len(found) != 0 {
		t.Fatalf("security blocks below the threshold: %+v", found)
	}
	late := newEpoch()
	h.send(agentOf(orgA, siteOne, agent3),
		record(late, 1, h.minuteAt(9), route("login-v1", usagewire.Counts{BlockedSecurity: 25})),
		record(late, 2, h.minuteAt(4), route("login-v1", usagewire.Counts{BlockedSecurity: 16})))
	found := h.signals(orgA, rules)
	series, ok := found[KindRefusals+":"+siteOne]
	if !ok || len(found) != 1 || series.Severity != SeverityCritical || series.Numbers["blocked_security"] != 51 || series.Numbers["threshold"] != 50 || series.Numbers["window_minutes"] != 10 {
		t.Fatalf("refusal series: %+v", found)
	}
	if !series.FirstSeen.Equal(h.minuteAt(12)) || !series.LastSeen.Equal(h.minuteAt(3)) {
		t.Fatalf("refusal series from %s to %s", series.FirstSeen, series.LastSeen)
	}
	h.clock.Advance(6 * time.Minute)
	h.store.SetAgent(orgA, agent1, siteOne, true, h.clock.Now())
	h.store.SetAgent(orgA, agent2, siteTwo, true, h.clock.Now())
	if after := h.signals(orgA, rules); len(after) != 0 {
		t.Fatalf("the refusal series did not recover: %+v", after)
	}

	dropping := newHarness(t)
	epoch := newEpoch()
	batch := []usagewire.Minute{}
	for index := range 12 {
		minute := simple(epoch, uint64(index+1), dropping.minuteAt(16-index), 20)
		minute.Dropped.Events = 10
		batch = append(batch, minute)
	}
	dropping.send(agentOf(orgA, siteOne, agent1), batch...)
	dropping.store.SetAgent(orgA, agent1, siteOne, true, dropping.clock.Now())
	lost, ok := dropping.signals(orgA, rules)[KindDropped+":"+siteOne]
	if !ok || lost.Severity != SeverityWarning || lost.Numbers["dropped_events"] != 120 || lost.Numbers["threshold"] != 100 || !lost.FirstSeen.Equal(dropping.minuteAt(16)) || !lost.LastSeen.Equal(dropping.minuteAt(5)) {
		t.Fatalf("dropped events finding: %+v", lost)
	}
	higher := rules
	higher.DroppedThreshold = 121
	if calm := dropping.signals(orgA, higher); len(calm) != 0 {
		t.Fatalf("dropped events below the threshold: %+v", calm)
	}
}

func TestSilentAgentsAreFoundWhileTheirSiteHadTraffic(t *testing.T) {
	h := newHarness(t)
	rules := quietRules()
	epoch, next := h.steadyTraffic(orgA, siteOne, agent1, 5, 1, 20, nil)
	sentAt := h.clock.Now()
	h.store.SetAgent(orgA, agent1, siteOne, true, sentAt)
	h.store.SetAgent(orgA, agent2, siteOne, true, sentAt)
	h.store.SetAgent(orgA, agent3, siteTwo, false, sentAt)
	h.clock.Advance(9 * time.Minute)
	if found := h.signals(orgA, rules); len(found) != 0 {
		t.Fatalf("an agent that was seen nine minutes ago: %+v", found)
	}
	h.clock.Advance(21 * time.Minute)
	found := h.signals(orgA, rules)
	silent, ok := found[KindSilent+":"+agent1]
	if !ok || len(found) != 1 || silent.Severity != SeverityCritical || silent.AgentID != agent1 || silent.SiteID != siteOne || silent.Numbers["silent_minutes"] != 30 || !silent.FirstSeen.Equal(sentAt) || !silent.LastSeen.Equal(h.clock.Now()) {
		t.Fatalf("an agent without usage and heartbeat for thirty minutes, the other agents never had traffic: %+v", found)
	}
	h.store.SetAgent(orgA, agent1, siteOne, true, h.clock.Now().Add(-time.Minute))
	if beating := h.signals(orgA, rules); len(beating) != 0 {
		t.Fatalf("an agent with a recent heartbeat: %+v", beating)
	}
	h.store.SetAgent(orgA, agent1, siteOne, true, sentAt)
	h.send(agentOf(orgA, siteOne, agent1), simple(epoch, next, h.minuteAt(1), 3))
	if reporting := h.signals(orgA, rules); len(reporting) != 0 {
		t.Fatalf("an agent that delivered usage again: %+v", reporting)
	}
	h.clock.Advance(40 * time.Minute)
	h.store.SetAgent(orgA, agent1, siteOne, false, sentAt)
	if revoked := h.signals(orgA, rules); len(revoked) != 0 {
		t.Fatalf("a revoked agent is not silent: %+v", revoked)
	}
	h.store.SetAgent(orgA, agent1, siteOne, true, sentAt)
	if back := h.signals(orgA, rules); len(back) != 1 {
		t.Fatalf("the silent agent after it was activated again: %+v", back)
	}
	h.clock.Advance(25 * time.Hour)
	if old := h.signals(orgA, rules); len(old) != 0 {
		t.Fatalf("an agent whose last traffic is older than the look-back: %+v", old)
	}
}

func TestOpenGapsAndConflictsAreFoundAndRecover(t *testing.T) {
	h := newHarness(t)
	rules := quietRules()
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	h.send(agent, simple(epoch, 1, h.minuteAt(5), 2), simple(epoch, 4, h.minuteAt(2), 2))
	keep := func() { h.store.SetAgent(orgA, agent1, siteOne, true, h.clock.Now()) }
	opened := h.clock.Now()
	h.clock.Advance(14 * time.Minute)
	keep()
	if found := h.signals(orgA, rules); len(found) != 0 {
		t.Fatalf("a gap younger than the bound: %+v", found)
	}
	h.clock.Advance(2 * time.Minute)
	keep()
	found := h.signals(orgA, rules)
	gap, ok := found[KindGap+":"+agent1+":"+epoch]
	if !ok || len(found) != 1 || gap.Severity != SeverityWarning || gap.Numbers["gaps"] != 1 || gap.Numbers["missing"] != 2 || gap.Numbers["repairable"] != 1 || !gap.FirstSeen.Equal(opened) || !gap.LastSeen.Equal(h.clock.Now()) {
		t.Fatalf("open gap finding: %+v", found)
	}
	h.send(agent, simple(epoch, 3, h.minuteAt(19), 2))
	if part := h.signals(orgA, rules)[gap.Key]; part.Numbers["missing"] != 1 || !part.FirstSeen.Equal(opened) {
		t.Fatalf("a gap that was filled in part keeps its key and age: %+v", part)
	}
	h.send(agent, simple(epoch, 2, h.minuteAt(20), 2))
	if closed := h.signals(orgA, rules); len(closed) != 0 {
		t.Fatalf("the gap finding did not recover: %+v", closed)
	}
	h.refused(agent, "USAGE_CONFLICT", simple(epoch, 2, h.minuteAt(20), 77))
	conflictAt := h.clock.Now()
	h.clock.Advance(30 * time.Minute)
	keep()
	h.send(agent, simple(epoch, 5, h.minuteAt(1), 2))
	conflict, ok := h.signals(orgA, rules)[KindConflict+":"+agent1+":"+epoch]
	if !ok || !conflict.FirstSeen.Equal(conflictAt) || !conflict.LastSeen.Equal(conflictAt) || conflict.Numbers["records"] != 1 {
		t.Fatalf("conflict finding: %+v", conflict)
	}
	h.clock.Advance(31 * time.Minute)
	keep()
	h.send(agent, simple(epoch, 6, h.minuteAt(1), 2))
	if old := h.signals(orgA, rules); len(old) != 0 {
		t.Fatalf("a conflict older than its window: %+v", old)
	}
}

func TestSignalsAreOrderedAndUseDefaults(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.svc.Signals(ctx, "not-an-organisation", h.clock.Now(), DefaultRules()); CodeOf(err) != "ORGANIZATION_UNKNOWN" {
		t.Fatalf("signals for an invalid organisation: %v", err)
	}
	h.steadyTraffic(orgA, siteOne, agent1, 7, 3, 400, func(c *usagewire.Counts) { c.BlockedSecurity = 30 })
	h.steadyTraffic(orgA, siteTwo, agent2, 7, 3, 400, func(c *usagewire.Counts) { c.BlockedSecurity = 30 })
	h.store.SetAgent(orgA, agent1, siteOne, true, h.clock.Now())
	h.store.SetAgent(orgA, agent2, siteTwo, true, h.clock.Now())
	found, err := h.svc.Signals(ctx, orgA, h.clock.Now(), Rules{})
	if err != nil || len(found) != 4 {
		t.Fatalf("with empty rules the defaults apply: %+v %v", found, err)
	}
	keys := []string{}
	for _, item := range found {
		keys = append(keys, item.Key)
		if item.Numbers == nil || item.FirstSeen.IsZero() || item.LastSeen.Before(item.FirstSeen) {
			t.Fatalf("incomplete finding: %+v", item)
		}
	}
	if !sort.StringsAreSorted(keys) {
		t.Fatalf("findings are not ordered by key: %v", keys)
	}
}
