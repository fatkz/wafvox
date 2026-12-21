package usage

import (
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

func TestStorageSignalWarnsBeforeTheRowCapIsReached(t *testing.T) {
	h := newHarness(t, func(d *Deps) { d.Limits = Limits{RequestsPerMinute: 1000, InFlight: 8, StoredRows: 10} })
	rules := quietRules()
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	fill := func(from, to uint64) {
		batch := []usagewire.Minute{}
		for seq := from; seq <= to; seq++ {
			batch = append(batch, simple(epoch, seq, h.minuteAt(20-int(seq)), 1))
		}
		h.send(agent, batch...)
	}
	fill(1, 8)
	if found := h.signals(orgA, rules); len(found) != 0 {
		t.Fatalf("eight of ten rows are below the default bound of ninety percent: %+v", found)
	}
	fill(9, 9)
	found := h.signals(orgA, rules)
	storage, ok := found[KindStorage+":"+orgA]
	if !ok || len(found) != 1 || storage.Severity != SeverityWarning || storage.Numbers["rows"] != 9 || storage.Numbers["limit"] != 10 || storage.Numbers["percent"] != 90 || storage.SiteID != "" || storage.AgentID != "" || !storage.LastSeen.Equal(h.clock.Now()) {
		t.Fatalf("storage finding at ninety percent: %+v", found)
	}
	fill(10, 10)
	if full := h.signals(orgA, rules)[storage.Key]; full.Severity != SeverityCritical || full.Numbers["percent"] != 100 {
		t.Fatalf("storage finding at the cap: %+v", full)
	}
	h.refused(agent, "USAGE_STORAGE_FULL", simple(epoch, 11, h.minuteAt(1), 1))
	early := rules
	early.StoragePercent = 50
	h.send(agentOf(orgB, siteOne, agent1), simple(newEpoch(), 1, h.minuteAt(3), 1))
	if other := h.signals(orgB, rules); len(other) != 0 {
		t.Fatalf("the row count of one organisation raised a finding in another: %+v", other)
	}
	for range 4 {
		h.send(agentOf(orgB, siteOne, agent1), simple(newEpoch(), 1, h.minuteAt(3), 1))
	}
	if other := h.signals(orgB, early); other[KindStorage+":"+orgB].Numbers["percent"] != 50 {
		t.Fatalf("a lower bound from the rules: %+v", other)
	}
}

func TestEpochChangeSignalRecoversAfterItsWindow(t *testing.T) {
	h := newHarness(t)
	rules := quietRules()
	rules.EpochWindow = 2 * time.Hour
	agent := agentOf(orgA, siteOne, agent1)
	old, next := newEpoch(), newEpoch()
	h.send(agent, simple(old, 1, h.minuteAt(9), 1), simple(old, 3, h.minuteAt(7), 1))
	if found := h.signals(orgA, rules); len(found) != 0 {
		t.Fatalf("a first epoch is no change: %+v", found)
	}
	h.clock.Advance(time.Minute)
	changed := h.clock.Now()
	h.send(agent, simple(next, 1, h.minuteAt(1), 1))
	found := h.signals(orgA, rules)
	change, ok := found[KindEpoch+":"+agent1]
	if !ok || len(found) != 1 || change.Severity != SeverityWarning || change.AgentID != agent1 || change.SiteID != siteOne || change.Numbers["changes"] != 1 || change.Numbers["previous_missing"] != 1 || !change.FirstSeen.Equal(changed) || !change.LastSeen.Equal(changed) {
		t.Fatalf("epoch change finding: %+v", found)
	}
	h.clock.Advance(time.Hour)
	later := h.clock.Now()
	h.send(agent, simple(newEpoch(), 1, h.minuteAt(1), 1))
	again := h.signals(orgA, rules)[change.Key]
	if again.Numbers["changes"] != 2 || !again.FirstSeen.Equal(changed) || !again.LastSeen.Equal(later) {
		t.Fatalf("two changes of one agent share a key: %+v", again)
	}
	if other := h.signals(orgB, rules); len(other) != 0 {
		t.Fatalf("epoch change of one organisation in another: %+v", other)
	}
	h.clock.Advance(90 * time.Minute)
	h.store.SetAgent(orgA, agent1, siteOne, true, h.clock.Now())
	if one := h.signals(orgA, rules)[change.Key]; one.Numbers["changes"] != 1 {
		t.Fatalf("the older change left the window: %+v", one)
	}
	h.clock.Advance(time.Hour)
	h.store.SetAgent(orgA, agent1, siteOne, true, h.clock.Now())
	if still, found := h.signals(orgA, rules)[change.Key]; found {
		t.Fatalf("the epoch change finding did not recover: %+v", still)
	}
	if view := h.gaps(orgA); len(view.EpochChanges) != 2 {
		t.Fatalf("the changes themselves stay listed: %+v", view.EpochChanges)
	}
}
