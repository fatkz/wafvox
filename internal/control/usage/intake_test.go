package usage

import (
	"context"
	"reflect"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

func TestSecondDeliveryAddsNothing(t *testing.T) {
	h := newHarness(t)
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	batch := []usagewire.Minute{
		record(epoch, 1, h.minuteAt(5), route("search-v1", usagewire.Counts{Allowed: 7, Observed: 1, BlockedSecurity: 2, Forwarded: 8, OriginFailed: 1}), route("orders-v1", passed(3))),
		simple(epoch, 2, h.minuteAt(4), 11),
		simple(epoch, 3, h.minuteAt(3), 5),
	}
	first := h.send(agent, batch...)
	if first.Accepted != 3 || first.Duplicates != 0 || len(first.Gaps) != 0 {
		t.Fatalf("first delivery: %+v", first)
	}
	before, streams := h.range24(orgA, ""), h.gaps(orgA)
	if before.Totals.Requests != 29 || before.Totals.Records != 3 || before.Totals.Forwarded != 27 || before.Totals.BlockedSecurity != 2 {
		t.Fatalf("totals after the first delivery: %+v", before.Totals)
	}
	h.clock.Advance(20 * time.Second)
	second := h.send(agent, batch...)
	if second.Accepted != 0 || second.Duplicates != 3 || len(second.Gaps) != 0 {
		t.Fatalf("a second delivery must be reported as duplicates only: %+v", second)
	}
	partly := h.send(agent, batch[1], simple(epoch, 4, h.minuteAt(2), 1))
	if partly.Accepted != 1 || partly.Duplicates != 1 {
		t.Fatalf("a batch mixing known and new records: %+v", partly)
	}
	after := h.range24(orgA, "")
	if after.Totals.Requests != before.Totals.Requests+1 || after.Totals.Records != 4 {
		t.Fatalf("totals changed by a repeated delivery: before %+v after %+v", before.Totals, after.Totals)
	}
	if h.store.Rows(orgA) != 4 {
		t.Fatalf("stored rows: %d", h.store.Rows(orgA))
	}
	again := h.gaps(orgA)
	if len(streams.Streams) != 1 || len(again.Streams) != 1 || again.Streams[0].Contiguous != 4 || again.Streams[0].Records != 4 || len(again.Conflicts) != 0 {
		t.Fatalf("stream after repeated deliveries: %+v", again)
	}
}

func TestConflictingRedeliveryIsRefusedAndFlagged(t *testing.T) {
	h := newHarness(t)
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	h.send(agent, simple(epoch, 1, h.minuteAt(4), 10))
	before := h.range24(orgA, "")
	h.refused(agent, "USAGE_CONFLICT", simple(epoch, 1, h.minuteAt(4), 9000), simple(epoch, 2, h.minuteAt(3), 4))
	if after := h.range24(orgA, ""); after.Totals.Requests != before.Totals.Requests || after.Totals.Requests != 10 || h.store.Rows(orgA) != 1 {
		t.Fatalf("a batch with a conflicting record changed the ledger: before %d after %d", before.Totals.Requests, after.Totals.Requests)
	}
	h.refused(agent, "USAGE_CONFLICT", simple(epoch, 1, h.minuteAt(4), 9000))
	if rest := h.send(agent, simple(epoch, 2, h.minuteAt(3), 4)); rest.Accepted != 1 {
		t.Fatalf("the rest of the batch must be accepted once the conflicting record is left out: %+v", rest)
	}
	view := h.gaps(orgA)
	if len(view.Conflicts) != 1 || view.Conflicts[0].Seq != 1 || view.Conflicts[0].Epoch != epoch || view.Conflicts[0].Attempts != 2 || view.Conflicts[0].AgentID != agent1 {
		t.Fatalf("conflict record: %+v", view.Conflicts)
	}
	found := h.signals(orgA, DefaultRules())
	finding, ok := found[KindConflict+":"+agent1+":"+epoch]
	if !ok || finding.Severity != SeverityCritical || finding.Numbers["records"] != 1 || finding.Numbers["attempts"] != 2 || finding.AgentID != agent1 || finding.SiteID != siteOne {
		t.Fatalf("usage conflict finding: %+v", found)
	}
	if again := h.send(agent, simple(epoch, 1, h.minuteAt(4), 10)); again.Duplicates != 1 {
		t.Fatalf("the original record must still be the stored one: %+v", again)
	}
	if len(h.gaps(orgB).Conflicts) != 0 || len(h.signals(orgB, DefaultRules())) != 0 {
		t.Fatal("a conflict of one organisation is visible in another")
	}
}

func TestOutOfOrderDeliveryClosesGaps(t *testing.T) {
	h := newHarness(t)
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	first := h.send(agent, simple(epoch, 6, h.minuteAt(4), 1), simple(epoch, 1, h.minuteAt(9), 1), simple(epoch, 4, h.minuteAt(6), 1))
	want := []usagewire.Gap{{Epoch: epoch, From: 2, To: 3}, {Epoch: epoch, From: 5, To: 5}}
	if first.Accepted != 3 || !reflect.DeepEqual(first.Gaps, want) {
		t.Fatalf("open gaps after sequence numbers 1, 4, 6: %+v", first)
	}
	stream := h.gaps(orgA).Streams[0]
	if stream.Contiguous != 1 || stream.Highest != 6 || stream.Missing != 3 || stream.OpenGaps != 2 || len(stream.Gaps) != 2 {
		t.Fatalf("stream with two gaps: %+v", stream)
	}
	if stream.Gaps[0].From != 2 || stream.Gaps[0].To != 3 || stream.Gaps[0].AfterMinute == nil || *stream.Gaps[0].AfterMinute != stamp(h.minuteAt(9)) || stream.Gaps[0].BeforeMinute != stamp(h.minuteAt(6)) || !stream.Gaps[0].Repairable {
		t.Fatalf("first gap: %+v", stream.Gaps[0])
	}
	second := h.send(agent, simple(epoch, 3, h.minuteAt(7), 1))
	want = []usagewire.Gap{{Epoch: epoch, From: 2, To: 2}, {Epoch: epoch, From: 5, To: 5}}
	if !reflect.DeepEqual(second.Gaps, want) {
		t.Fatalf("gaps after the late record 3: %+v", second.Gaps)
	}
	if stream = h.gaps(orgA).Streams[0]; stream.Contiguous != 1 || stream.Missing != 2 {
		t.Fatalf("stream after record 3: %+v", stream)
	}
	third := h.send(agent, simple(epoch, 5, h.minuteAt(5), 1), simple(epoch, 2, h.minuteAt(8), 1))
	if third.Accepted != 2 || len(third.Gaps) != 0 || third.Gaps == nil {
		t.Fatalf("all gaps were filled, the reply must carry an empty list: %+v", third)
	}
	stream = h.gaps(orgA).Streams[0]
	if stream.Contiguous != 6 || stream.Highest != 6 || stream.Missing != 0 || stream.OpenGaps != 0 || len(stream.Gaps) != 0 || stream.Records != 6 {
		t.Fatalf("stream after the gaps closed: %+v", stream)
	}
	if view := h.range24(orgA, ""); view.Totals.Requests != 6 || view.OpenGaps != 0 {
		t.Fatalf("totals after late delivery: %+v", view.Totals)
	}
}

func TestGapListIsBounded(t *testing.T) {
	h := newHarness(t)
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	batch := []usagewire.Minute{}
	for index := range usagewire.MaxBatch {
		batch = append(batch, simple(epoch, uint64(2*index+1), h.minuteAt(70-index), 1))
	}
	got := h.send(agent, batch...)
	if got.Accepted != usagewire.MaxBatch || len(got.Gaps) != MaxReplyGaps {
		t.Fatalf("reply carries %d gaps, the bound is %d", len(got.Gaps), MaxReplyGaps)
	}
	for index, gap := range got.Gaps {
		if expected := uint64(2*index + 2); gap.From != expected || gap.To != expected || gap.Epoch != epoch {
			t.Fatalf("gap %d is %+v, the lowest missing numbers must come first", index, gap)
		}
	}
	view := h.gaps(orgA)
	if len(view.Streams) != 1 || view.Streams[0].OpenGaps != usagewire.MaxBatch-1 || view.Streams[0].Missing != uint64(usagewire.MaxBatch-1) {
		t.Fatalf("stream counters: %+v", view.Streams)
	}
	if len(view.Streams[0].Gaps) != MaxStreamGaps || !view.Streams[0].GapsTruncated {
		t.Fatalf("the gaps view lists %d ranges for one stream, the bound is %d", len(view.Streams[0].Gaps), MaxStreamGaps)
	}
}

func TestEpochChangeStaysVisible(t *testing.T) {
	h := newHarness(t)
	agent := agentOf(orgA, siteOne, agent1)
	old, next := newEpoch(), newEpoch()
	h.send(agent, simple(old, 1, h.minuteAt(30), 2), simple(old, 2, h.minuteAt(29), 2), simple(old, 4, h.minuteAt(27), 2))
	if view := h.gaps(orgA); len(view.EpochChanges) != 0 {
		t.Fatalf("a first epoch is not a change: %+v", view.EpochChanges)
	}
	h.clock.Advance(time.Minute)
	started := h.send(agent, simple(next, 1, h.minuteAt(3), 5))
	if started.Accepted != 1 || len(started.Gaps) != 0 {
		t.Fatalf("first record of the new epoch: %+v", started)
	}
	h.send(agent, simple(next, 2, h.minuteAt(2), 5))
	view := h.gaps(orgA)
	if len(view.EpochChanges) != 1 {
		t.Fatalf("epoch changes: %+v", view.EpochChanges)
	}
	change := view.EpochChanges[0]
	if change.PreviousEpoch != old || change.Epoch != next || change.AgentID != agent1 || change.PreviousContiguous != 2 || change.PreviousHighest != 4 || change.PreviousMissing != 1 || !change.PossibleLoss {
		t.Fatalf("epoch change: %+v", change)
	}
	if change.PreviousLastMinute != stamp(h.minuteAt(28)) || change.FirstMinute != stamp(h.minuteAt(3)) || change.DetectedAt != stamp(h.clock.Now()) {
		t.Fatalf("epoch change times: %+v", change)
	}
	if len(view.Streams) != 2 {
		t.Fatalf("both epochs must stay listed: %+v", view.Streams)
	}
	for _, stream := range view.Streams {
		if stream.Epoch == old && (stream.OpenGaps != 1 || stream.Missing != 1 || len(stream.Gaps) != 1 || stream.Gaps[0].Repairable) {
			t.Fatalf("the gap of the lost epoch must stay open and is no longer repairable: %+v", stream)
		}
	}
	if totals := h.range24(orgA, "").Totals; totals.Requests != 16 {
		t.Fatalf("both epochs count towards the ledger: %+v", totals)
	}
	h.clock.Advance(30 * time.Hour)
	if still := h.gaps(orgA); len(still.EpochChanges) != 1 {
		t.Fatalf("the epoch change disappeared: %+v", still.EpochChanges)
	}
}

func TestStaleAndFutureMinutesAreRefused(t *testing.T) {
	h := newHarness(t)
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	now := h.clock.Now()
	stale := now.Add(-usagewire.MaxAge).Truncate(time.Minute).Add(-time.Minute)
	ahead := now.Add(usagewire.MaxFuture).Truncate(time.Minute).Add(time.Minute)
	h.refused(agent, "USAGE_STALE", simple(epoch, 1, stale, 3))
	h.refused(agent, "USAGE_FUTURE", simple(epoch, 1, ahead, 3))
	h.refused(agent, "USAGE_STALE", simple(epoch, 1, h.minuteAt(2), 3), simple(epoch, 2, stale, 3))
	if h.store.Rows(orgA) != 0 || len(h.gaps(orgA).Streams) != 0 {
		t.Fatal("a refused batch left records behind")
	}
	edge := h.send(agent, simple(epoch, 1, now.Add(-usagewire.MaxAge).Truncate(time.Minute).Add(time.Minute), 3), simple(epoch, 2, now.Add(usagewire.MaxFuture).Truncate(time.Minute), 3))
	if edge.Accepted != 2 {
		t.Fatalf("minutes on the edge of the accepted window: %+v", edge)
	}
}

func TestInvalidBatchesAreRefused(t *testing.T) {
	h := newHarness(t)
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	h.refused(agent, "USAGE_INVALID")
	broken := simple(epoch, 1, h.minuteAt(2), 3)
	broken.Totals.Allowed = 99
	h.refused(agent, "USAGE_INVALID", broken)
	h.refused(agent, "USAGE_INVALID", simple(epoch, 1, h.minuteAt(2), 3), simple(epoch, 1, h.minuteAt(2), 3))
	huge := simple(epoch, 1, h.minuteAt(2), MaxCount+1)
	h.refused(agent, "USAGE_INVALID", huge)
	sum := simple(epoch, 1, h.minuteAt(2), 3)
	sum.Total.SumNS = MaxSumNS + 1
	h.refused(agent, "USAGE_INVALID", sum)
	_, err := h.svc.Intake(context.Background(), nil, usagewire.Batch{Minutes: []usagewire.Minute{simple(epoch, 1, h.minuteAt(2), 3)}})
	wantCode(t, err, "AGENT_UNKNOWN")
	_, err = h.svc.Intake(context.Background(), &core.AgentIdentity{AgentID: agent1, OrgID: "x", SiteID: siteOne}, usagewire.Batch{Minutes: []usagewire.Minute{simple(epoch, 1, h.minuteAt(2), 3)}})
	wantCode(t, err, "AGENT_UNKNOWN")
	h.send(agent, simple(epoch, 1, h.minuteAt(2), 3))
	h.refused(agent, "USAGE_SEQUENCE_INVALID", simple(epoch, MaxSeqJump+3, h.minuteAt(1), 3))
	h.refused(agent, "USAGE_SEQUENCE_INVALID", simple(epoch, 2, h.minuteAt(1), 3), simple(epoch, MaxSeqJump+4, h.minuteAt(1), 3))
	if h.store.Rows(orgA) != 1 || h.range24(orgA, "").Totals.Requests != 3 {
		t.Fatal("refused batches reached the ledger")
	}
	far := h.send(agent, simple(epoch, MaxSeqJump+1, h.minuteAt(1), 3))
	if far.Accepted != 1 || len(far.Gaps) != 1 || far.Gaps[0].From != 2 || far.Gaps[0].To != MaxSeqJump {
		t.Fatalf("the largest allowed jump: %+v", far)
	}
}

func TestRecordsOfTheSameMinuteAreSummed(t *testing.T) {
	h := newHarness(t)
	epochOne, epochTwo := newEpoch(), newEpoch()
	at := h.minuteAt(5)
	h.send(agentOf(orgA, siteOne, agent1), simple(epochOne, 1, at, 4), simple(epochOne, 2, at, 6))
	h.send(agentOf(orgA, siteOne, agent2), simple(epochTwo, 1, at, 10))
	view, err := h.svc.Summary(context.Background(), member(orgA, core.RoleReadOnly), SummaryQuery{Site: siteOne, From: at, To: at.Add(time.Minute), Granularity: StepMinute})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Buckets) != 1 || view.Buckets[0].Start != stamp(at) || view.Buckets[0].Requests != 20 || view.Buckets[0].Records != 3 || view.Totals.Total.Count != 20 {
		t.Fatalf("minute totals over two agents and two records of one agent: %+v", view)
	}
}
