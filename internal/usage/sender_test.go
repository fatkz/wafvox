package usage

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

func TestMinutesAreDeliveredOldestFirstInBoundedBatches(t *testing.T) {
	r := build(t, nil)
	r.minutes(t, 150)
	if got := r.Stats(); got.Sealed != 150 || got.Spooled != 150 || got.Pending != 150 || got.Sent != 0 {
		t.Fatalf("before delivery: %+v", got)
	}
	r.run(t)
	stats := r.settle(t, "all minutes delivered", func(s Stats) bool { return s.Sent == 150 })
	batches := r.usage.sent()
	if len(batches) != 3 {
		t.Fatalf("%d batches for 150 minutes", len(batches))
	}
	next := uint64(1)
	for i, batch := range batches {
		if err := batch.Validate(); err != nil {
			t.Fatalf("batch %d does not satisfy the wire contract: %v", i, err)
		}
		if size := len(encode(t, batch)); size > usagewire.MaxBody {
			t.Fatalf("batch %d encodes to %d bytes", i, size)
		}
		if !consecutive(seqs(batch.Minutes), next) || len(batch.Minutes) != []int{60, 60, 30}[i] {
			t.Fatalf("batch %d carries %v, want %d minutes from %d", i, seqs(batch.Minutes), []int{60, 60, 30}[i], next)
		}
		next += uint64(len(batch.Minutes))
	}
	if stats.Pending != 0 || stats.Retained != 150 || stats.Duplicates != 0 || stats.SendFailures != 0 || stats.Epoch != batches[0].Minutes[0].Epoch {
		t.Fatalf("after delivery: %+v", stats)
	}
}

func TestNothingIsAcknowledgedBeforeTheControlPlaneAccepts(t *testing.T) {
	r := build(t, nil)
	hold := make(chan struct{})
	r.usage.gate = hold
	r.usage.reply = func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		if call <= 3 {
			return usagewire.Reply{}, errors.New("dial tcp 203.0.113.77:443: connection refused")
		}
		return r.usage.store(batch), nil
	}
	r.minutes(t, 5)
	r.run(t)
	if !until(3*time.Second, func() bool { return r.usage.count() == 1 }) {
		t.Fatalf("no delivery was attempted")
	}
	if got := r.Stats(); got.Pending != 5 || got.Sent != 0 {
		t.Fatalf("minutes left the spool while the request was still open: %+v", got)
	}
	close(hold)
	stats := r.settle(t, "delivered after three failures", func(s Stats) bool { return s.Sent == 5 })
	batches := r.usage.sent()
	if len(batches) != 4 || stats.SendFailures != 3 || stats.Pending != 0 {
		t.Fatalf("%d attempts, %+v", len(batches), stats)
	}
	for i, batch := range batches {
		if !consecutive(seqs(batch.Minutes), 1) || len(batch.Minutes) != 5 {
			t.Fatalf("attempt %d carried %v, every attempt must repeat the unacknowledged minutes", i, seqs(batch.Minutes))
		}
	}
	if log := r.log.String(); strings.Count(log, "usage: send failed, class=unavailable minutes=5") != 3 {
		t.Fatalf("failures were not logged by class and count:\n%s", log)
	}
}

func TestDuplicatesAreAcknowledged(t *testing.T) {
	r := build(t, nil)
	r.usage.reply = func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		return usagewire.Reply{Duplicates: len(batch.Minutes)}, nil
	}
	r.minutes(t, 4)
	r.run(t)
	stats := r.settle(t, "duplicates acknowledged", func(s Stats) bool { return s.Duplicates == 4 })
	time.Sleep(30 * ms)
	if stats.Pending != 0 || stats.Sent != 0 || r.usage.count() != 1 {
		t.Fatalf("minutes the control plane already holds were sent again: %d calls, %+v", r.usage.count(), stats)
	}
}

func TestAnAnswerThatCoversLessThanTheBatchAcknowledgesNothing(t *testing.T) {
	r := build(t, nil)
	r.usage.reply = func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		if call == 1 {
			return usagewire.Reply{Accepted: len(batch.Minutes) - 2, Duplicates: 1}, nil
		}
		return r.usage.store(batch), nil
	}
	r.minutes(t, 6)
	r.run(t)
	stats := r.settle(t, "delivered on the second attempt", func(s Stats) bool { return s.Sent == 6 })
	batches := r.usage.sent()
	if len(batches) != 2 || len(batches[1].Minutes) != 6 || stats.SendFailures != 1 || stats.Duplicates != 0 {
		t.Fatalf("%d attempts, %+v", len(batches), stats)
	}
	if !strings.Contains(r.log.String(), "class=incomplete") {
		t.Fatalf("the incomplete answer was not logged:\n%s", r.log.String())
	}
}

func TestMinutesInsideAReportedGapAreSentAgain(t *testing.T) {
	r := build(t, nil)
	r.minutes(t, 6)
	r.run(t)
	first := r.settle(t, "six minutes delivered", func(s Stats) bool { return s.Sent == 6 })
	r.usage.answer(func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		reply := r.usage.store(batch)
		if call == 2 {
			reply.Gaps = []usagewire.Gap{
				{Epoch: first.Epoch, From: 2, To: 3},
				{Epoch: first.Epoch, From: 900, To: 1 << 40},
				{Epoch: "ep_" + strings.Repeat("Z", 26), From: 1, To: 6},
			}
		}
		return reply, nil
	})
	r.minutes(t, 1)
	stats := r.settle(t, "gap closed", func(s Stats) bool { return s.Resent == 2 && s.Duplicates == 2 && s.Sent == 7 })
	time.Sleep(30 * ms)
	batches := r.usage.sent()
	if len(batches) != 3 || len(batches[2].Minutes) != 2 || !consecutive(seqs(batches[2].Minutes), 2) {
		t.Fatalf("after the gap report %d batches were sent, the last one %v", len(batches), seqs(batches[len(batches)-1].Minutes))
	}
	if stats.Pending != 0 || stats.Retained != 7 || stats.SendFailures != 0 {
		t.Fatalf("after the gap: %+v", stats)
	}
}

func TestAMinuteTheControlPlaneStillMissesIsNotAcknowledged(t *testing.T) {
	r := build(t, nil)
	r.usage.reply = func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		if call == 1 {
			return usagewire.Reply{Accepted: 2, Gaps: []usagewire.Gap{{Epoch: batch.Minutes[0].Epoch, From: 2, To: 2}}}, nil
		}
		return usagewire.Reply{Accepted: len(batch.Minutes)}, nil
	}
	r.minutes(t, 3)
	r.run(t)
	stats := r.settle(t, "missing minute delivered", func(s Stats) bool { return s.Sent == 3 })
	batches := r.usage.sent()
	if len(batches) != 2 || len(batches[1].Minutes) != 1 || batches[1].Minutes[0].Seq != 2 {
		t.Fatalf("%d batches, the second one %v", len(batches), seqs(batches[len(batches)-1].Minutes))
	}
	if stats.Pending != 0 || stats.SendFailures != 1 {
		t.Fatalf("after the repair: %+v", stats)
	}
}

func TestARefusedBatchIsNarrowedUntilTheRefusedMinuteIsSetAside(t *testing.T) {
	r := build(t, nil)
	var mu sync.Mutex
	refuse := true
	r.usage.reply = func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		mu.Lock()
		defer mu.Unlock()
		for _, minute := range batch.Minutes {
			if minute.Seq == 5 && refuse {
				return usagewire.Reply{}, fmt.Errorf("status 409: %w", ErrRejected)
			}
		}
		return r.usage.store(batch), nil
	}
	r.minutes(t, 12)
	r.run(t)
	stats := r.settle(t, "everything but the refused minute delivered", func(s Stats) bool { return s.Sent == 11 && s.Parked == 1 })
	calls := r.usage.count()
	time.Sleep(40 * ms)
	if r.usage.count() != calls || calls > 16 || stats.Pending != 1 {
		t.Fatalf("%d calls, then %d more while the minute was set aside: %+v", calls, r.usage.count()-calls, stats)
	}
	for _, minute := range r.usage.kept() {
		if minute.Seq == 5 {
			t.Fatalf("the refused minute was stored")
		}
	}
	sizes := []int{}
	for _, batch := range r.usage.sent() {
		sizes = append(sizes, len(batch.Minutes))
	}
	if sizes[0] != 12 || sizes[1] != 6 || sizes[2] != 3 {
		t.Fatalf("batch sizes %v, a refused batch must be halved", sizes)
	}
	mu.Lock()
	refuse = false
	mu.Unlock()
	r.clock.Advance(r.parked + time.Minute)
	r.settle(t, "the minute is offered again later", func(s Stats) bool { return s.Sent == 12 && s.Pending == 0 })
	if log := r.log.String(); !strings.Contains(log, "class=rejected") {
		t.Fatalf("the refusal was not logged:\n%s", log)
	}
}

func TestRetryPausesGrowAndStayBounded(t *testing.T) {
	base, longest := 5*time.Second, 5*time.Minute
	previous := time.Duration(0)
	for failures := 1; failures <= 64; failures++ {
		low, high := pause(base, longest, failures, 0), pause(base, longest, failures, math.MaxUint32)
		if low < base/2 || high > longest || low > high || high < previous || low != high/2 {
			t.Fatalf("after %d failures the pause is between %s and %s (previous longest %s)", failures, low, high, previous)
		}
		previous = high
	}
	if first, second := pause(base, longest, 1, math.MaxUint32), pause(base, longest, 2, math.MaxUint32); first != base || second != 2*base {
		t.Fatalf("first pauses %s and %s", first, second)
	}
	if previous != longest || pause(base, longest, 0, math.MaxUint32) != base {
		t.Fatalf("the pause settles at %s, limit %s", previous, longest)
	}
	if a, b := pause(base, longest, 3, 1<<30), pause(base, longest, 3, 3<<30); a >= b || a <= 10*time.Second || b >= 20*time.Second {
		t.Fatalf("jitter does not spread retries: %s and %s", a, b)
	}
}

func TestAnUnreachableControlPlaneIsRetriedWithoutSpinning(t *testing.T) {
	r := build(t, nil)
	r.usage.reply = func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		return usagewire.Reply{}, errors.New("no route to host")
	}
	r.minutes(t, 2)
	stop := r.run(t)
	time.Sleep(300 * ms)
	stop()
	calls := r.usage.count()
	if calls < 5 || calls > 40 {
		t.Fatalf("%d attempts in 300ms with pauses from 2ms to 20ms", calls)
	}
	if got := r.Stats(); got.Pending != 2 || got.SendFailures != uint64(calls) {
		t.Fatalf("after %d failed attempts: %+v", calls, got)
	}
}

func TestABusyControlPlaneSetsTheShortestPause(t *testing.T) {
	r := build(t, nil)
	var mu sync.Mutex
	var at []time.Time
	r.usage.reply = func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		if call == 1 {
			return usagewire.Reply{}, Busy{RetryAfter: 150 * ms}
		}
		return r.usage.store(batch), nil
	}
	r.minutes(t, 1)
	r.run(t)
	r.settle(t, "delivered after the pause", func(s Stats) bool { return s.Sent == 1 })
	mu.Lock()
	defer mu.Unlock()
	if len(at) != 2 || at[1].Sub(at[0]) < 140*ms {
		t.Fatalf("the retry came %s after a request to wait 150ms", at[len(at)-1].Sub(at[0]))
	}
	if !strings.Contains(r.log.String(), "class=busy") {
		t.Fatalf("the pause was not logged:\n%s", r.log.String())
	}
}
