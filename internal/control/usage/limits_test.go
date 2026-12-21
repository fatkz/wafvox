package usage

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

func TestIntakeLimitHoldsUnderConcurrentSenders(t *testing.T) {
	const allowed, senders, steady = 20, 50, 40
	h := newHarness(t, func(d *Deps) { d.Limits = Limits{RequestsPerMinute: allowed, InFlight: senders, StoredRows: 1_000_000} })
	ctx := context.Background()
	at := h.minuteAt(3)
	var accepted, limited, other atomic.Int64
	var group sync.WaitGroup
	start := make(chan struct{})
	for index := range senders {
		group.Add(1)
		go func() {
			defer group.Done()
			agent := agentOf(orgA, siteOne, fmt.Sprintf("a1000000-0000-4000-8000-%012d", index))
			<-start
			_, err := h.svc.Intake(ctx, agent, usagewire.Batch{Minutes: []usagewire.Minute{simple(newEpoch(), 1, at, 7)}})
			switch CodeOf(err) {
			case "":
				if err != nil {
					other.Add(1)
					return
				}
				accepted.Add(1)
			case "USAGE_RATE_LIMITED":
				limited.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	served := make(chan int, 1)
	go func() {
		<-start
		epoch, done := newEpoch(), 0
		for seq := 1; seq <= steady/2; seq++ {
			if _, err := h.svc.Intake(ctx, agentOf(orgB, siteOne, agent1), usagewire.Batch{Minutes: []usagewire.Minute{simple(epoch, uint64(seq), at, 1)}}); err == nil {
				done++
			}
		}
		served <- done
	}()
	close(start)
	group.Wait()
	if done := <-served; done != steady/2 {
		t.Fatalf("the other organisation was served %d of %d times while the first one was over its limit", done, steady/2)
	}
	if accepted.Load() != allowed || limited.Load() != senders-allowed || other.Load() != 0 {
		t.Fatalf("accepted %d, rate limited %d, other outcomes %d; the limit is %d per minute", accepted.Load(), limited.Load(), other.Load(), allowed)
	}
	if totals := h.range24(orgA, "").Totals; totals.Requests != allowed*7 || totals.Records != allowed {
		t.Fatalf("ledger of the limited organisation: %+v", totals)
	}
	if totals := h.range24(orgB, "").Totals; totals.Requests != steady/2 {
		t.Fatalf("ledger of the other organisation: %+v", totals)
	}
	h.refused(agentOf(orgA, siteOne, agent1), "USAGE_RATE_LIMITED", simple(newEpoch(), 1, at, 1))
	h.clock.Advance(time.Minute)
	if again := h.send(agentOf(orgA, siteOne, agent1), simple(newEpoch(), 1, at, 1)); again.Accepted != 1 {
		t.Fatalf("the limit did not reset with the next minute: %+v", again)
	}
}

type slowStore struct {
	Store
	org     string
	entered chan struct{}
	release chan struct{}
}

func (s *slowStore) Ingest(ctx context.Context, org string, in Intake) (IngestResult, error) {
	if org == s.org {
		s.entered <- struct{}{}
		<-s.release
	}
	return s.Store.Ingest(ctx, org, in)
}

func TestOneOrganisationCannotOccupyTheStore(t *testing.T) {
	slow := &slowStore{org: orgA, entered: make(chan struct{}, 8), release: make(chan struct{})}
	h := newHarness(t, func(d *Deps) {
		slow.Store = d.Store
		d.Store = slow
		d.Limits = Limits{RequestsPerMinute: 1000, InFlight: 2, StoredRows: 1_000_000}
	})
	ctx := context.Background()
	at := h.minuteAt(3)
	results := make(chan error, 2)
	for index := range 2 {
		go func() {
			_, err := h.svc.Intake(ctx, agentOf(orgA, siteOne, fmt.Sprintf("a1000000-0000-4000-8000-%012d", index)), usagewire.Batch{Minutes: []usagewire.Minute{simple(newEpoch(), 1, at, 2)}})
			results <- err
		}()
	}
	for range 2 {
		select {
		case <-slow.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the held requests never reached the store")
		}
	}
	h.refused(agentOf(orgA, siteOne, agent1), "USAGE_BUSY", simple(newEpoch(), 1, at, 2))
	if got := h.send(agentOf(orgB, siteOne, agent1), simple(newEpoch(), 1, at, 5)); got.Accepted != 1 {
		t.Fatalf("another organisation must be served while the first one fills its own slots: %+v", got)
	}
	close(slow.release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("a held request failed: %v", err)
		}
	}
	if got := h.send(agentOf(orgA, siteOne, agent1), simple(newEpoch(), 1, at, 2)); got.Accepted != 1 {
		t.Fatalf("slots were not returned: %+v", got)
	}
	if totals := h.range24(orgA, "").Totals; totals.Requests != 6 {
		t.Fatalf("ledger after the held requests: %+v", totals)
	}
}

func TestStoredRowLimitIsPerOrganisation(t *testing.T) {
	h := newHarness(t, func(d *Deps) { d.Limits = Limits{RequestsPerMinute: 1000, InFlight: 8, StoredRows: 5} })
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	batch := []usagewire.Minute{}
	for seq := uint64(1); seq <= 4; seq++ {
		batch = append(batch, simple(epoch, seq, h.minuteAt(10-int(seq)), 2))
	}
	h.send(agent, batch...)
	h.refused(agent, "USAGE_STORAGE_FULL", simple(epoch, 5, h.minuteAt(5), 2), simple(epoch, 6, h.minuteAt(4), 2))
	if h.store.Rows(orgA) != 4 || h.range24(orgA, "").Totals.Requests != 8 {
		t.Fatalf("a batch over the row limit must leave nothing behind: rows %d", h.store.Rows(orgA))
	}
	if stream := h.gaps(orgA).Streams[0]; stream.Highest != 4 || stream.Records != 4 {
		t.Fatalf("stream after the refused batch: %+v", stream)
	}
	if got := h.send(agent, simple(epoch, 5, h.minuteAt(5), 2)); got.Accepted != 1 {
		t.Fatalf("the last free row: %+v", got)
	}
	h.refused(agent, "USAGE_STORAGE_FULL", simple(epoch, 6, h.minuteAt(4), 2))
	if again := h.send(agent, batch...); again.Duplicates != 4 {
		t.Fatalf("a repeated delivery at the limit must still be answered: %+v", again)
	}
	other := agentOf(orgB, siteOne, agent1)
	if got := h.send(other, simple(epoch, 1, h.minuteAt(5), 2), simple(epoch, 2, h.minuteAt(4), 2)); got.Accepted != 2 {
		t.Fatalf("the limit of one organisation held back another: %+v", got)
	}
	if _, err := h.svc.Summary(context.Background(), member(orgB, core.RoleOwner), SummaryQuery{Period: "hour"}); err != nil {
		t.Fatal(err)
	}
}
