package sampler

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
)

func fill(t *testing.T, r *rig, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		r.clock.Advance(time.Second)
		if !r.Offer(search("garden chairs"), aisample.TriggerRandom) {
			t.Fatalf("offer %d of %d was refused: %+v", i+1, n, r.Stats())
		}
	}
}

func TestBatchesNeverExceedTheLimitAndFullBatchesGoEarly(t *testing.T) {
	limits := settings(1_000_000, 0)
	limits.Queue = aisample.MaxQueue
	r := build(t, limits, func(cfg *Config) { cfg.Interval = time.Hour })
	r.sink.reply = func(int) (aisample.Sampling, error) { return limits, nil }
	fill(t, r, 2*aisample.MaxBatch+6)
	r.run(t)
	r.await(t, 2*aisample.MaxBatch)
	time.Sleep(40 * time.Millisecond)
	sizes := r.sink.sizes()
	if len(sizes) != 2 || sizes[0] != aisample.MaxBatch || sizes[1] != aisample.MaxBatch {
		t.Fatalf("full batches were not sent as soon as they filled: %v", sizes)
	}
	if stats := r.Stats(); stats.Sent != 2*aisample.MaxBatch || r.depth() != 0 {
		t.Fatalf("counters after two full batches: %+v queued=%d", stats, r.depth())
	}
}

func TestPartialBatchIsSentOnTheInterval(t *testing.T) {
	r := build(t, settings(1_000_000, 0), func(cfg *Config) { cfg.Interval = 20 * time.Millisecond })
	r.run(t)
	fill(t, r, 5)
	samples := r.await(t, 5)
	seen := map[string]bool{}
	for _, sample := range samples {
		if seen[sample.ID] {
			t.Fatalf("identifier %s was used twice", sample.ID)
		}
		seen[sample.ID] = true
	}
	for _, size := range r.sink.sizes() {
		if size == 0 || size > aisample.MaxBatch {
			t.Fatalf("a batch of %d samples was sent", size)
		}
	}
	stats := r.settle(t, func(s Stats) bool { return s.Sent == 5 })
	if stats.Accepted != 5 || stats.SendFailed != 0 || stats.Unusable != 0 {
		t.Fatalf("counters after one partial batch: %+v", stats)
	}
	calls := r.sink.count()
	time.Sleep(80 * time.Millisecond)
	if r.sink.count() != calls {
		t.Fatalf("the sender was called %d more times without any sample", r.sink.count()-calls)
	}
}

func TestInjectedIdentifierAndClockAreUsed(t *testing.T) {
	r := build(t, settings(1_000_000, 0), func(cfg *Config) {
		cfg.NewID = func(at time.Time) string {
			if !at.Equal(start.Add(time.Second)) {
				return "smp_wrong"
			}
			return "smp_" + strings.Repeat("7", 26)
		}
	})
	r.run(t)
	fill(t, r, 1)
	sample := r.await(t, 1)[0]
	if sample.ID != "smp_"+strings.Repeat("7", 26) || !sample.At.Equal(start.Add(time.Second)) {
		t.Fatalf("the injected identifier or clock was ignored: %s %s", sample.ID, sample.At)
	}
}

func TestSettingsReturnedBySenderAreApplied(t *testing.T) {
	t.Run("new shares", func(t *testing.T) {
		r := build(t, settings(1_000_000, 0), nil)
		next := settings(0, 1_000_000)
		r.sink.reply = func(int) (aisample.Sampling, error) { return next, nil }
		r.run(t)
		fill(t, r, 1)
		r.await(t, 1)
		if !until(3*time.Second, func() bool {
			_, random := r.Wants("allow", "allow", "policy")
			_, uncertain := r.Wants("allow", "block", "validation")
			return !random && uncertain
		}) {
			t.Fatalf("the shares returned by the sender were not applied")
		}
		if !r.Active() {
			t.Fatalf("sampling was switched off by active settings")
		}
	})
	t.Run("switch off", func(t *testing.T) {
		r := build(t, settings(1_000_000, 0), nil)
		r.sink.reply = func(int) (aisample.Sampling, error) { return aisample.Sampling{}, nil }
		r.run(t)
		fill(t, r, 1)
		r.await(t, 1)
		if !until(3*time.Second, func() bool { return !r.Active() }) {
			t.Fatalf("sampling stayed active after the sender returned disabled settings")
		}
		if _, ok := r.Wants("allow", "allow", "policy"); ok {
			t.Fatalf("a request is wanted after the sender switched sampling off")
		}
		if r.Offer(search("garden chairs"), aisample.TriggerRandom) {
			t.Fatalf("a candidate was accepted after the sender switched sampling off")
		}
		calls := r.sink.count()
		time.Sleep(40 * time.Millisecond)
		if r.sink.count() != calls {
			t.Fatalf("the sender was called while sampling is off")
		}
	})
	t.Run("invalid settings switch off", func(t *testing.T) {
		r := build(t, settings(1_000_000, 0), nil)
		r.sink.reply = func(int) (aisample.Sampling, error) {
			return aisample.Sampling{Enabled: true, RandomPerMillion: 2_000_000, PerMinute: 60, Queue: 8}, nil
		}
		r.run(t)
		fill(t, r, 1)
		r.await(t, 1)
		if !until(3*time.Second, func() bool { return !r.Active() }) {
			t.Fatalf("sampling stayed active after the sender returned invalid settings")
		}
	})
	t.Run("settings of a failed send are ignored", func(t *testing.T) {
		r := build(t, settings(1_000_000, 0), nil)
		r.sink.reply = func(int) (aisample.Sampling, error) { return aisample.Sampling{}, ai.ErrUnavailable }
		r.run(t)
		fill(t, r, 1)
		r.settle(t, func(s Stats) bool { return s.SendFailed == 1 })
		if !r.Active() {
			t.Fatalf("a failed send switched sampling off")
		}
	})
}

func TestSendFailureDropsTheBatchAndBacksOff(t *testing.T) {
	const interval = 50 * time.Millisecond
	r := build(t, settings(1_000_000, 0), func(cfg *Config) { cfg.Interval = interval })
	keep := settings(1_000_000, 0)
	var moments []time.Time
	r.sink.reply = func(call int) (aisample.Sampling, error) {
		moments = append(moments, time.Now())
		if call <= 2 {
			return aisample.Sampling{}, ai.ErrUnavailable
		}
		return keep, nil
	}
	fill(t, r, 3)
	r.run(t)
	r.settle(t, func(s Stats) bool { return s.SendFailed == 3 })
	fill(t, r, 2)
	r.settle(t, func(s Stats) bool { return s.SendFailed == 5 })
	fill(t, r, 4)
	stats := r.settle(t, func(s Stats) bool { return s.Sent == 4 })
	if stats.SendFailed != 5 || stats.Accepted != 9 {
		t.Fatalf("failed batches were retried or miscounted: %+v", stats)
	}
	sizes := r.sink.sizes()
	if len(sizes) != 3 || sizes[0] != 3 || sizes[1] != 2 || sizes[2] != 4 {
		t.Fatalf("failed samples were sent again: %v", sizes)
	}
	r.sink.mu.Lock()
	first, second := moments[1].Sub(moments[0]), moments[2].Sub(moments[1])
	r.sink.mu.Unlock()
	if first < interval || second < 2*interval {
		t.Fatalf("no growing pause after failures: %s then %s with an interval of %s", first, second, interval)
	}
	if text := r.log.String(); !strings.Contains(text, "unavailable") || !strings.Contains(text, "samples=3") {
		t.Fatalf("the failure was not logged with its class and count: %q", text)
	}
}

func TestRetryAfterOfTheSenderIsHonoured(t *testing.T) {
	r := build(t, settings(1_000_000, 0), nil)
	keep := settings(1_000_000, 0)
	var moments []time.Time
	r.sink.reply = func(call int) (aisample.Sampling, error) {
		moments = append(moments, time.Now())
		if call == 1 {
			return aisample.Sampling{}, ai.ErrRateLimited{RetryAfter: 150 * time.Millisecond}
		}
		return keep, nil
	}
	r.run(t)
	fill(t, r, 1)
	r.settle(t, func(s Stats) bool { return s.SendFailed == 1 })
	fill(t, r, 1)
	r.settle(t, func(s Stats) bool { return s.Sent == 1 })
	r.sink.mu.Lock()
	pause := moments[1].Sub(moments[0])
	r.sink.mu.Unlock()
	if pause < 150*time.Millisecond {
		t.Fatalf("the next attempt came after %s although the sender asked for 150ms", pause)
	}
	if !strings.Contains(r.log.String(), "rate_limited") {
		t.Fatalf("the failure class is missing from the log: %q", r.log.String())
	}
}

func TestRunReturnsWithoutSendingWhenContextEnds(t *testing.T) {
	r := build(t, settings(1_000_000, 0), func(cfg *Config) { cfg.Interval = time.Hour })
	fill(t, r, 7)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()
	if !until(3*time.Second, func() bool { return r.depth() == 0 }) {
		t.Fatalf("the queue was not drained into a batch: %d left", r.depth())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("Run did not return after its context ended")
	}
	if r.sink.count() != 0 || r.Stats().Sent != 0 {
		t.Fatalf("a batch was sent while shutting down: calls=%d stats=%+v", r.sink.count(), r.Stats())
	}
	ended, stop := context.WithCancel(context.Background())
	stop()
	fill(t, r, 3)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		r.Run(ended)
	}()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatalf("Run did not return for a context that had already ended")
	}
	if r.sink.count() != 0 {
		t.Fatalf("a batch was sent for a context that had already ended")
	}
}

func TestRunLeavesNoGoroutineBehind(t *testing.T) {
	before := runtime.NumGoroutine()
	for round := 0; round < 5; round++ {
		r := build(t, settings(1_000_000, 0), nil)
		r.sink.gate = make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.Run(ctx)
		}()
		fill(t, r, 40)
		if !until(3*time.Second, func() bool { return r.sink.count() == 1 }) {
			t.Fatalf("the sender was not reached: %+v", r.Stats())
		}
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("Run did not return while the sender was waiting")
		}
	}
	if !until(3*time.Second, func() bool { return runtime.NumGoroutine() <= before }) {
		t.Fatalf("goroutines grew from %d to %d", before, runtime.NumGoroutine())
	}
}

func TestOfferReturnsQuicklyWhileSenderIsBlocked(t *testing.T) {
	limits := settings(1_000_000, 0)
	limits.Queue = 64
	r := build(t, limits, nil)
	r.sink.gate = make(chan struct{})
	r.run(t)
	fill(t, r, 1)
	if !until(3*time.Second, func() bool { return r.sink.count() == 1 }) {
		t.Fatalf("the sender was not reached: %+v", r.Stats())
	}
	const offers = 5000
	c := search(strings.Repeat("garden chairs ", 20))
	var slowest time.Duration
	begun := time.Now()
	for i := 0; i < offers; i++ {
		r.clock.Advance(time.Second)
		before := time.Now()
		r.Offer(c, aisample.TriggerRandom)
		if took := time.Since(before); took > slowest {
			slowest = took
		}
	}
	total := time.Since(begun)
	if average := total / offers; average > 100*time.Microsecond {
		t.Fatalf("Offer took %s on average while the sender was blocked", average)
	}
	if slowest > 50*time.Millisecond {
		t.Fatalf("one Offer took %s while the sender was blocked", slowest)
	}
	stats := r.Stats()
	if r.sink.count() != 1 || stats.Sent != 0 || stats.DroppedQueue == 0 || stats.Accepted+stats.DroppedQueue+stats.DroppedRate != offers+1 {
		t.Fatalf("offers during a blocked send were not dropped and counted: calls=%d %+v", r.sink.count(), stats)
	}
	if r.depth() > limits.Queue {
		t.Fatalf("the queue holds %d entries, limit is %d", r.depth(), limits.Queue)
	}
}

func TestSwitchingOffDiscardsQueuedSamples(t *testing.T) {
	r := build(t, settings(1_000_000, 0), func(cfg *Config) { cfg.Interval = 200 * time.Millisecond })
	fill(t, r, 6)
	r.Configure(aisample.Sampling{})
	if r.depth() != 0 || r.Stats().Discarded != 6 {
		t.Fatalf("queued samples survived the switch off: queued=%d %+v", r.depth(), r.Stats())
	}
	r.Configure(settings(1_000_000, 0))
	r.run(t)
	fill(t, r, 4)
	if !until(3*time.Second, func() bool { return r.depth() == 0 }) {
		t.Fatalf("the queue was not drained: %d left", r.depth())
	}
	r.Configure(aisample.Sampling{})
	r.Configure(settings(1_000_000, 0))
	time.Sleep(300 * time.Millisecond)
	if r.sink.count() != 0 {
		t.Fatalf("samples collected before the switch off were sent afterwards: %v", r.sink.sizes())
	}
	if stats := r.Stats(); stats.Discarded != 10 || stats.Sent != 0 {
		t.Fatalf("discarded samples were not counted: %+v", stats)
	}
	fill(t, r, 2)
	r.await(t, 2)
}

func TestLogCarriesCountsAndClassesOnly(t *testing.T) {
	secret := marker(9)
	r := build(t, settings(1_000_000, 1_000_000), func(cfg *Config) { cfg.Masker = masker(t, "q", "note") })
	keep := settings(1_000_000, 1_000_000)
	r.sink.reply = func(call int) (aisample.Sampling, error) {
		switch call {
		case 1:
			return aisample.Sampling{}, errors.New("upstream said: " + secret)
		case 2:
			return aisample.Sampling{}, context.DeadlineExceeded
		case 3:
			return keep, nil
		}
		return aisample.Sampling{}, nil
	}
	r.run(t)
	offer := func() {
		t.Helper()
		r.clock.Advance(time.Second)
		c := search("looking for " + secret)
		c.RouteID, c.Route = "find-"+secret, "/find/"+secret
		if !r.Offer(c, aisample.TriggerRandom) {
			t.Fatalf("the candidate was refused: %+v", r.Stats())
		}
	}
	offer()
	r.settle(t, func(s Stats) bool { return s.SendFailed == 1 })
	offer()
	r.settle(t, func(s Stats) bool { return s.SendFailed == 2 })
	offer()
	r.settle(t, func(s Stats) bool { return s.Sent == 1 })
	c := search(secret)
	c.Params[0].Name = "title"
	r.clock.Advance(time.Second)
	if !r.Offer(c, aisample.TriggerRandom) {
		t.Fatalf("the candidate was refused: %+v", r.Stats())
	}
	r.settle(t, func(s Stats) bool { return s.Unusable == 1 })
	offer()
	r.settle(t, func(s Stats) bool { return s.Sent == 2 })
	if !until(3*time.Second, func() bool { return !r.Active() && strings.Contains(r.log.String(), "off") }) {
		t.Fatalf("sampling was not switched off by the last answer: %q", r.log.String())
	}
	text := r.log.String()
	if text == "" {
		t.Fatalf("nothing was logged for two failures and a switch off")
	}
	for _, forbidden := range []string{secret, "looking for", "upstream said", "find-", "/find/", "smp_", "title"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("the log carries %q: %q", forbidden, text)
		}
	}
	for _, expected := range []string{"class=failed", "class=timeout", "samples=1", "off"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("the log lacks %q: %q", expected, text)
		}
	}
}

func TestSecondRunDoesNotStealTheQueue(t *testing.T) {
	r := build(t, settings(1_000_000, 0), nil)
	r.sink.gate = make(chan struct{})
	r.run(t)
	fill(t, r, 1)
	if !until(3*time.Second, func() bool { return r.sink.count() == 1 }) {
		t.Fatalf("the sender was not reached: %+v", r.Stats())
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		r.Run(context.Background())
	}()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatalf("a second Run kept going next to the first one")
	}
}
