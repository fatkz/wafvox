package usage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

func TestMinutesAreCutAtTheBoundaryAndIdleMinutesAreSkipped(t *testing.T) {
	r := build(t, nil)
	r.run(t)
	r.traffic("search-v1", 3)
	r.clock.Advance(40 * time.Second)
	r.settle(t, "the background sealer cut the first minute", func(s Stats) bool { return s.Sent == 1 })
	r.clock.Advance(2 * time.Minute)
	r.roll(false)
	r.traffic("orders-v1", 2)
	r.clock.Advance(30 * time.Second)
	r.roll(false)
	r.Meter.Decision()
	r.clock.Advance(30 * time.Second)
	r.roll(false)
	stats := r.settle(t, "the second minute was delivered", func(s Stats) bool { return s.Sent == 2 })
	kept := r.usage.kept()
	if len(kept) != 2 || stats.Sealed != 2 || stats.Spooled != 2 {
		t.Fatalf("%d records for two busy and two idle minutes: %+v", len(kept), stats)
	}
	first, second := kept[0], kept[1]
	if first.Seq != 1 || !first.Minute.Equal(start.Truncate(time.Minute)) || first.Totals.Requests() != 3 || counts(first, "search-v1").Allowed != 3 {
		t.Fatalf("first record: %+v", first)
	}
	if second.Seq != 2 || !second.Minute.Equal(start.Truncate(time.Minute).Add(3*time.Minute)) || second.Totals.Requests() != 2 || second.Decisions != 1 {
		t.Fatalf("second record: %+v", second)
	}
	for _, minute := range kept {
		if err := minute.Validate(); err != nil || minute.Epoch != stats.Epoch || minute.PolicyVersion != "rev-7" || !minute.Fresh(r.clock.Now()) {
			t.Fatalf("record %d: %v, epoch %q, policy %q", minute.Seq, err, minute.Epoch, minute.PolicyVersion)
		}
	}
}

func TestARestartContinuesTheSameSequence(t *testing.T) {
	r := build(t, nil)
	r.minutes(t, 3)
	before := r.Stats()
	if before.Pending != 3 || !epochShape.MatchString(before.Epoch) {
		t.Fatalf("before the restart: %+v", before)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	r.open(t, nil)
	if got := r.Stats(); got.Epoch != before.Epoch || got.Pending != 3 {
		t.Fatalf("after the restart: %+v, before it %+v", got, before)
	}
	r.minutes(t, 2)
	r.run(t)
	r.settle(t, "minutes from both runs delivered", func(s Stats) bool { return s.Sent == 5 })
	kept := r.usage.kept()
	if !consecutive(seqs(kept), 1) || len(kept) != 5 {
		t.Fatalf("sequence numbers across the restart: %v", seqs(kept))
	}
	for i, minute := range kept {
		if minute.Epoch != before.Epoch || minute.Totals.Requests() != uint64([]int{1, 2, 3, 1, 2}[i]) {
			t.Fatalf("record %d: epoch %q with %d requests", minute.Seq, minute.Epoch, minute.Totals.Requests())
		}
	}
}

func TestFlushSealsTheOpenMinuteAndDeliversIt(t *testing.T) {
	r := build(t, nil)
	r.traffic("search-v1", 4)
	e := sample("search-v1", r.clock.Now(), 1)
	r.Events.Offer(nil, &e)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r.Flush(ctx)
	kept := r.usage.kept()
	if len(kept) != 1 || kept[0].Totals.Requests() != 4 || !kept[0].Minute.Equal(start.Truncate(time.Minute)) {
		t.Fatalf("records after the flush: %+v", kept)
	}
	if got := r.events.delivered(); len(got) != 1 || got[0].RequestID != e.RequestID {
		t.Fatalf("events after the flush: %+v", got)
	}
	r.Flush(ctx)
	if got := r.Stats(); got.Sealed != 1 || got.Pending != 0 || got.Sent != 1 || got.EventsSent != 1 || r.usage.count() != 1 {
		t.Fatalf("a second flush with nothing new: %+v after %d calls", got, r.usage.count())
	}
	r.traffic("search-v1", 2)
	r.Flush(ctx)
	if again := r.usage.kept(); len(again) != 2 || again[1].Seq != 2 || !again[1].Minute.Equal(again[0].Minute) || again[1].Totals.Requests() != 2 {
		t.Fatalf("a later flush inside the same minute must add a record: %+v", again)
	}
}

func TestDroppedEventsAreReportedWithTheNextMinute(t *testing.T) {
	var samples atomic.Uint64
	r := build(t, func(cfg *Config) {
		cfg.EventQueue = 8
		cfg.DroppedSamples = samples.Load
	})
	if got := flood(r.Events, nil, "search-v1", r.clock.Now(), 20); got != 4 {
		t.Fatalf("%d of 20 events fit a queue of eight", got)
	}
	samples.Store(5)
	r.clock.Advance(time.Minute)
	r.roll(false)
	r.minutes(t, 1)
	samples.Store(7)
	r.minutes(t, 1)
	r.minutes(t, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r.Flush(ctx)
	kept := r.usage.kept()
	if len(kept) != 3 {
		t.Fatalf("%d records", len(kept))
	}
	want := []usagewire.Dropped{{Events: 16, Samples: 5}, {Samples: 2}, {}}
	for i, minute := range kept {
		if minute.Dropped != want[i] {
			t.Fatalf("record %d reports %+v, want %+v", minute.Seq, minute.Dropped, want[i])
		}
	}
	if got := r.Stats(); got.EventsOffered != 20 || got.EventsAccepted != 4 || got.EventsDropped != 16 || got.EventsSent != 4 {
		t.Fatalf("counters %+v", got)
	}
}

func TestAMinuteThatCannotBeWrittenIsKeptAndWrittenLater(t *testing.T) {
	r := build(t, nil)
	var broken atomic.Bool
	r.spool.sync = func(*os.File) error {
		if broken.Load() {
			return errors.New("no space left on device")
		}
		return nil
	}
	broken.Store(true)
	r.minutes(t, 2)
	if got := r.Stats(); got.Sealed != 2 || got.Spooled != 0 || got.Pending != 0 || got.WriteFailures == 0 {
		t.Fatalf("with a failing disk: %+v", got)
	}
	r.run(t)
	time.Sleep(30 * ms)
	if r.usage.count() != 0 {
		t.Fatalf("a minute was delivered before it reached the disk")
	}
	broken.Store(false)
	r.minutes(t, 1)
	r.settle(t, "all three minutes delivered", func(s Stats) bool { return s.Sent == 3 })
	kept := r.usage.kept()
	if !consecutive(seqs(kept), 1) || !kept[0].Minute.Before(kept[1].Minute) || !kept[1].Minute.Before(kept[2].Minute) {
		t.Fatalf("minutes written late lost their order: %+v", kept)
	}
	if !strings.Contains(r.log.String(), "usage: spool write failed") {
		t.Fatalf("the write failure was not logged:\n%s", r.log.String())
	}
}

func TestASlowControlPlaneNeverSlowsTheRequestPath(t *testing.T) {
	r := build(t, func(cfg *Config) {
		cfg.EventQueue = 1024
		cfg.EventAge = time.Hour
	})
	hold := make(chan struct{})
	r.usage.gate, r.events.gate = hold, hold
	names := []string{"search-v1", "orders-v1", "login-v1"}
	var observed, offered atomic.Uint64
	burst := func(workers, each int) time.Duration {
		began := time.Now()
		var wg sync.WaitGroup
		for w := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				name := names[w%len(names)]
				route := r.Meter.Table().Route(name)
				at := r.clock.Now()
				for i := range each {
					o := Observation{Route: route, Class: BlockedSecurity, Engine: 50 * time.Microsecond, Total: 80 * time.Microsecond}
					if i%4 == 0 {
						o = Observation{Route: route, Class: Allowed, Forwarded: true, OriginFailed: i%8 == 0, Engine: 50 * time.Microsecond, Total: 4 * ms, Upstream: 3 * ms}
					}
					r.Meter.Observe(o)
					observed.Add(1)
					if r.Events.Wants(o) {
						e := sample(name, at, w*each+i)
						r.Events.Offer(route, &e)
						offered.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		return time.Since(began)
	}
	burst(1, 8)
	r.clock.Advance(time.Minute)
	r.run(t)
	if !until(3*time.Second, func() bool { return r.usage.count() == 1 && r.events.count() == 1 }) {
		t.Fatalf("the senders did not start: %d usage calls, %d event calls", r.usage.count(), r.events.count())
	}
	blocked := time.Now()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if took := burst(8, 10000); took > 3*time.Second {
		t.Fatalf("80000 requests took %s while the control plane did not answer", took)
	}
	for range 4 {
		r.clock.Advance(time.Minute)
		r.roll(false)
		if took := burst(4, 2000); took > 3*time.Second {
			t.Fatalf("8000 requests took %s while the control plane did not answer", took)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grown := int64(after.HeapAlloc) - int64(before.HeapAlloc); grown > 8<<20 {
		t.Fatalf("the heap grew by %d bytes while nothing could be delivered", grown)
	}
	if wait := 1500*ms - time.Since(blocked); wait > 0 {
		time.Sleep(wait)
	}
	if took := burst(8, 1000); took > 3*time.Second {
		t.Fatalf("8000 requests took %s after the control plane had been silent for more than a second", took)
	}
	stuck := r.Stats()
	if r.usage.count() != 1 || r.events.count() != 1 || stuck.Sent != 0 || stuck.EventsSent != 0 {
		t.Fatalf("the test did not keep the senders waiting: %+v", stuck)
	}
	if stuck.EventQueueDepth > r.Events.Capacity() || stuck.Pending > 6 || stuck.Sealed < 5 {
		t.Fatalf("queues are not bounded while nothing is delivered: %+v", stuck)
	}
	if stuck.EventsOffered != offered.Load() || stuck.EventsAccepted+stuck.EventsDropped != stuck.EventsOffered || stuck.EventsDropped == 0 {
		t.Fatalf("event counters are not exact: %+v for %d offers", stuck, offered.Load())
	}
	close(hold)
	r.clock.Advance(time.Minute)
	r.roll(false)
	burst(1, 1)
	r.clock.Advance(time.Minute)
	r.roll(false)
	done := r.settle(t, "everything delivered after the control plane came back", func(s Stats) bool {
		return s.Pending == 0 && s.Sent == s.Sealed && s.EventQueueDepth == 0 && s.EventsSent+s.EventsExpired+s.EventsInvalid+s.EventsDiscarded == s.EventsAccepted
	})
	kept := r.usage.kept()
	var reported uint64
	for _, minute := range kept {
		if err := minute.Validate(); err != nil {
			t.Fatalf("record %d: %v", minute.Seq, err)
		}
		reported += minute.Dropped.Events
	}
	if got := requests(kept); got != observed.Load() || !consecutive(seqs(kept), 1) {
		t.Fatalf("%d requests in %d delivered minutes %v, %d were counted", got, len(kept), seqs(kept), observed.Load())
	}
	if uint64(len(r.events.delivered())) != done.EventsSent || done.EventsExpired != 0 || done.EventsInvalid != 0 || reported != done.EventsDropped {
		t.Fatalf("%d events delivered, %d drops reported in the minutes: %+v", len(r.events.delivered()), reported, done)
	}
}

func TestLogLinesCarryCountsAndClassesOnly(t *testing.T) {
	credential := assemble("wv", "-live-", "k9", "QmX7", "pT2s", "LzR8", "uE4c", "Hn6b")
	injection := "' OR 1=1 --"
	session := strings.Repeat("d", 64)
	planted := []string{"203.0.113.77", "2001:db8::77", credential, injection, session, "q=", "Bearer"}
	r := build(t, func(cfg *Config) { cfg.EventQueue = 8 })
	r.Meter.Bind("rev-7", []string{"search-v1", "/search?q=" + injection})
	failure := func() error {
		return fmt.Errorf("post to 203.0.113.77 from 2001:db8::77 with Bearer %s failed for q=%s", credential, injection)
	}
	var mu sync.Mutex
	step := 0
	r.usage.reply = func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		mu.Lock()
		defer mu.Unlock()
		step++
		switch step {
		case 1, 2:
			return usagewire.Reply{}, failure()
		case 3:
			return usagewire.Reply{}, fmt.Errorf("%w: %w", ErrRejected, failure())
		case 4:
			return usagewire.Reply{}, Busy{RetryAfter: 5 * ms}
		case 5:
			return usagewire.Reply{Accepted: 0}, nil
		case 6:
			return usagewire.Reply{}, context.DeadlineExceeded
		}
		reply := r.usage.store(batch)
		if step == 7 {
			reply.Gaps = []usagewire.Gap{{Epoch: batch.Minutes[0].Epoch, From: 1, To: 1}}
		}
		return reply, nil
	}
	r.events.reply = func(call int, batch []Event) error {
		if call <= 2 {
			return failure()
		}
		if call == 3 {
			return fmt.Errorf("%w: %w", ErrRejected, failure())
		}
		return nil
	}
	offer := func(n int) {
		for i := range n {
			e := sample("search-v1", r.clock.Now(), i)
			e.ClientAddress, e.SessionRef, e.Field = "2001:db8::77", session, "query.q"
			if i%3 == 2 {
				e.ReasonCode = injection
			}
			r.Events.Offer(nil, &e)
		}
	}
	offer(30)
	var broken atomic.Bool
	broken.Store(true)
	r.spool.sync = func(*os.File) error {
		if broken.Load() {
			return failure()
		}
		return nil
	}
	r.traffic("/search?q="+injection, 3)
	r.clock.Advance(time.Minute)
	r.roll(false)
	broken.Store(false)
	r.minutes(t, 3)
	r.run(t)
	r.settle(t, "usage delivered through every kind of failure", func(s Stats) bool { return s.Pending == 0 && s.Sent+s.Duplicates == 4 && s.Resent == 1 })
	offer(3)
	r.settle(t, "events delivered after failures", func(s Stats) bool { return s.EventsSent > 0 && s.EventSendFailures == 2 && s.EventsDiscarded > 0 })
	log := r.log.String()
	shape := regexp.MustCompile(`^usage: [a-z ]+(, [a-z_]+=[a-z0-9_.µ]+( [a-z_]+=[a-z0-9_.µ]+)*)?$`)
	lines := strings.Split(strings.TrimSpace(log), "\n")
	for _, line := range lines {
		if !shape.MatchString(line) {
			t.Errorf("log line is not made of counts and classes: %q", line)
		}
	}
	for _, private := range planted {
		if strings.Contains(log, private) {
			t.Errorf("the log contains %q:\n%s", private, log)
		}
	}
	for _, expected := range []string{
		"usage: spool write failed", "usage: send failed, class=unavailable", "usage: send failed, class=rejected", "usage: send failed, class=busy",
		"usage: send failed, class=incomplete", "usage: send failed, class=timeout", "usage: gap reported", "usage: event send failed, class=unavailable",
		"usage: event batch refused", "usage: events dropped",
	} {
		if !strings.Contains(log, expected) {
			t.Errorf("no log line starts with %q:\n%s", expected, log)
		}
	}
	var metrics bytes.Buffer
	r.WriteMetrics(&metrics)
	exposed := metrics.String() + encode(t, r.Stats())
	for _, private := range planted[:5] {
		if strings.Contains(exposed, private) {
			t.Errorf("metrics contain %q", private)
		}
	}
}

func TestStatsAndMetricsDescribeThePipeline(t *testing.T) {
	r := build(t, nil)
	r.minutes(t, 2)
	flood(r.Events, nil, "search-v1", r.clock.Now(), 3)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r.Flush(ctx)
	stats := r.Stats()
	if stats.Sealed != 2 || stats.Spooled != 2 || stats.Sent != 2 || stats.SpoolBytes <= 0 || stats.Retained != 2 || stats.EventsSent != 3 {
		t.Fatalf("stats %+v", stats)
	}
	var out bytes.Buffer
	r.WriteMetrics(&out)
	for _, line := range []string{
		`waf_usage_minutes_total{result="sealed"} 2`, `waf_usage_minutes_total{result="spooled"} 2`, `waf_usage_minutes_total{result="sent"} 2`,
		`waf_usage_minutes_total{result="duplicate"} 0`, `waf_usage_minutes_total{result="dropped"} 0`, `waf_usage_spool_pending_minutes 0`,
		`waf_usage_spool_dropped_bytes_total 0`, `waf_usage_send_failures_total 0`, `waf_events_total{result="offered"} 3`,
		`waf_events_total{result="accepted"} 3`, `waf_events_total{result="dropped"} 0`, `waf_events_total{result="sent"} 3`,
		`waf_events_total{result="expired"} 0`, `waf_event_queue_depth 0`, `waf_event_send_failures_total 0`,
	} {
		if !strings.Contains(out.String(), line+"\n") {
			t.Errorf("metrics lack %q:\n%s", line, out.String())
		}
	}
	if !strings.Contains(out.String(), fmt.Sprintf("waf_usage_spool_bytes %d\n", stats.SpoolBytes)) {
		t.Errorf("metrics lack the spool size:\n%s", out.String())
	}
}

func TestConfigurationIsChecked(t *testing.T) {
	good := func() Config {
		return Config{
			Dir:        t.TempDir(),
			Send:       func(context.Context, usagewire.Batch) (usagewire.Reply, error) { return usagewire.Reply{}, nil },
			SendEvents: func(context.Context, []Event) error { return nil },
		}
	}
	bad := map[string]func(cfg *Config){
		"no directory":            func(cfg *Config) { cfg.Dir = "" },
		"no usage sender":         func(cfg *Config) { cfg.Send = nil },
		"no event sender":         func(cfg *Config) { cfg.SendEvents = nil },
		"negative interval":       func(cfg *Config) { cfg.Interval = -time.Second },
		"pause below interval":    func(cfg *Config) { cfg.Interval, cfg.MaxPause = time.Minute, time.Second },
		"tiny spool":              func(cfg *Config) { cfg.SpoolBytes = 4096 },
		"huge event queue":        func(cfg *Config) { cfg.EventQueue = 1 << 20 },
		"negative event queue":    func(cfg *Config) { cfg.EventQueue = -1 },
		"event age above a week":  func(cfg *Config) { cfg.EventAge = 8 * 24 * time.Hour },
		"share above one million": func(cfg *Config) { cfg.AllowedPerMillion = 1_000_001 },
		"negative share":          func(cfg *Config) { cfg.AllowedPerMillion = -1 },
	}
	for name, spoil := range bad {
		cfg := good()
		spoil(&cfg)
		if c, err := New(cfg); err == nil {
			c.Close()
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := New(good())
	if err != nil {
		t.Fatalf("defaults refused: %v", err)
	}
	defer c.Close()
	if c.Events.Capacity() != 4096 || c.Meter == nil || !epochShape.MatchString(c.Stats().Epoch) {
		t.Fatalf("defaults: queue %d, epoch %q", c.Events.Capacity(), c.Stats().Epoch)
	}
	if c.Events.Wants(Observation{Class: Allowed, Forwarded: true}) {
		t.Fatalf("plain allowed requests must not become events by default")
	}
	odd := good()
	odd.EventQueue = 1000
	rounded, err := New(odd)
	if err != nil || rounded.Events.Capacity() != 1024 {
		t.Fatalf("a queue of 1000 slots: %v", err)
	}
	rounded.Close()
}
