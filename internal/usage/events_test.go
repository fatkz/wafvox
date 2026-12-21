package usage

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func queue(capacity int, now func() time.Time, allowed int, random func() uint32) *Events {
	if random == nil {
		random = func() uint32 { return 0 }
	}
	return newEvents(eventConfig{capacity: capacity, maxAge: 10 * time.Minute, allowed: allowed, now: now, random: random})
}

func spread(n int) func() uint32 {
	i := 0
	return func() uint32 {
		value := uint32(((uint64(i%n) << 32) + (1 << 31)) / uint64(n))
		i++
		return value
	}
}

func flood(q *Events, route *Route, name string, at time.Time, n int) int {
	accepted := 0
	for i := range n {
		e := sample(name, at, i)
		if q.Offer(route, &e) {
			accepted++
		}
	}
	return accepted
}

func TestTheEventMirrorsTheIngestContract(t *testing.T) {
	e := sample("search-v1", start, 7)
	e.SessionRef, e.SubjectRef = strings.Repeat("a", 64), strings.Repeat("b", 64)
	var fields map[string]any
	if err := json.Unmarshal([]byte(encode(t, e)), &fields); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"action", "at", "client_address", "decision_id", "field", "http_status", "mode", "origin", "policy_version",
		"reason_code", "request_id", "route_id", "rule_id", "session_ref", "severity", "subject_ref", "would_action",
	}
	got := make([]string, 0, len(fields))
	for name := range fields {
		got = append(got, name)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("event fields %v, the ingest contract has %v", got, want)
	}
	at, err := time.Parse(time.RFC3339, fields["at"].(string))
	if err != nil || !at.Equal(start) || fields["http_status"] != float64(403) {
		t.Fatalf("at %v (%v), status %v", fields["at"], err, fields["http_status"])
	}
}

func TestOnlyNotableRequestsBecomeEvents(t *testing.T) {
	q := queue(64, time.Now, 0, nil)
	cases := []struct {
		name string
		o    Observation
		want bool
	}{
		{"plain allowed", Observation{Class: Allowed, Forwarded: true}, false},
		{"origin failed", Observation{Class: Allowed, Forwarded: true, OriginFailed: true}, true},
		{"response withheld", Observation{Class: Allowed, Forwarded: true, ResponseHeld: true}, true},
		{"would have been blocked", Observation{Class: Observed, Forwarded: true}, true},
		{"blocked by validation", Observation{Class: BlockedValidation}, true},
		{"blocked by security", Observation{Class: BlockedSecurity}, true},
		{"blocked by policy", Observation{Class: BlockedPolicy}, true},
		{"blocked by a restriction", Observation{Class: BlockedRestriction}, true},
		{"agent unavailable", Observation{Class: Unavailable}, false},
		{"unknown class", Observation{Class: Class(99)}, false},
	}
	for _, c := range cases {
		if got := q.Wants(c.o); got != c.want {
			t.Errorf("%s: wants = %v, want %v", c.name, got, c.want)
		}
	}
	quarter := queue(64, time.Now, 250_000, spread(4))
	chosen := 0
	for range 4000 {
		if quarter.Wants(Observation{Class: Allowed, Forwarded: true}) {
			chosen++
		}
	}
	if chosen != 1000 {
		t.Errorf("a share of one quarter chose %d of 4000 plain requests", chosen)
	}
	every := queue(64, time.Now, 1_000_000, func() uint32 { return 1<<32 - 1 })
	if !every.Wants(Observation{Class: Allowed}) || !quarter.Wants(Observation{Class: BlockedSecurity}) {
		t.Errorf("a full share must choose every request and a share never hides a block")
	}
}

func TestQueuedEventsComeOutUnchangedAndInOrder(t *testing.T) {
	now := &clock{at: start}
	q := queue(64, now.Now, 0, nil)
	m := NewMeter()
	table := m.Bind("rev-7", []string{"search-v1", "orders-v1"})
	var want []Event
	for i := range 6 {
		name := []string{"search-v1", "orders-v1"}[i%2]
		e := sample(name, start.Add(-time.Duration(i)*time.Second), i)
		want = append(want, e)
		if !q.Offer(table.Route(name), &e) {
			t.Fatalf("offer %d was refused with an almost empty queue", i)
		}
	}
	if q.Depth() != 6 || q.Capacity() != 64 {
		t.Fatalf("depth %d of %d", q.Depth(), q.Capacity())
	}
	got := q.take(nil, 4)
	got = append(got, q.take(nil, 4)...)
	if encode(t, got) != encode(t, want) || q.Depth() != 0 {
		t.Fatalf("events changed in the queue:\n got %s\nwant %s", encode(t, got), encode(t, want))
	}
	if c := q.counts(); c.offered != 6 || c.accepted != 6 || c.refused != 0 {
		t.Fatalf("counters %+v", c)
	}
}

func TestANoisyRouteCannotTakeTheWholeQueue(t *testing.T) {
	now := &clock{at: start}
	q := queue(64, now.Now, 0, nil)
	m := NewMeter()
	quiet := []string{"quiet-a", "quiet-b", "quiet-c", "quiet-d", "quiet-e"}
	table := m.Bind("rev-7", append([]string{"noisy-a", "noisy-b"}, quiet...))
	if got := flood(q, table.Route("noisy-a"), "noisy-a", start, 1000); got != 32 {
		t.Fatalf("one noisy route holds %d of 64 slots, the rule allows as many as there are free slots: 32", got)
	}
	if got := flood(q, table.Route("noisy-b"), "noisy-b", start, 1000); got != 16 {
		t.Fatalf("a second noisy route holds %d slots, want 16", got)
	}
	for _, name := range quiet {
		if got := flood(q, table.Route(name), name, start, 2); got != 2 {
			t.Fatalf("quiet route %s placed %d of 2 events behind two noisy routes", name, got)
		}
	}
	if got := flood(q, nil, "unrouted", start, 3); got != 3 {
		t.Fatalf("events without a route handle placed %d of 3", got)
	}
	if got := flood(q, table.Route("noisy-a"), "noisy-a", start, 50); got != 0 {
		t.Fatalf("the noisy route took %d more slots", got)
	}
	if c := q.counts(); c.offered != 2063 || c.accepted != 61 || c.refused != 2002 || q.Depth() != 61 {
		t.Fatalf("counters %+v, depth %d", c, q.Depth())
	}
	seen := map[string]int{}
	for _, e := range q.take(nil, MaxEventBatch) {
		seen[e.RouteID]++
	}
	for _, name := range quiet {
		if seen[name] != 2 {
			t.Fatalf("events of %s delivered: %d", name, seen[name])
		}
	}
	if seen["noisy-a"] != 32 || seen["noisy-b"] != 16 || seen["unrouted"] != 3 {
		t.Fatalf("delivered per route: %v", seen)
	}
	if got := flood(q, table.Route("noisy-a"), "noisy-a", start, 50); got != 32 {
		t.Fatalf("after the queue drained the route may hold %d slots, want 32", got)
	}
}

func TestOfferingAndRefusingDoNotAllocate(t *testing.T) {
	now := &clock{at: start}
	q := queue(4096, now.Now, 0, nil)
	m := NewMeter()
	table := m.Bind("rev-7", []string{"search-v1", "orders-v1"})
	route, busy := table.Route("search-v1"), table.Route("orders-v1")
	e := sample("search-v1", start, 1)
	o := Observation{Route: route, Class: BlockedSecurity}
	taken := 0
	if allocs := testing.AllocsPerRun(1000, func() {
		if q.Wants(o) && q.Offer(route, &e) {
			taken++
		}
	}); allocs != 0 || taken != 1001 {
		t.Fatalf("an accepted offer allocates %.1f times (%d accepted)", allocs, taken)
	}
	full := queue(8, now.Now, 0, nil)
	flood(full, busy, "orders-v1", start, 100)
	refused := 0
	if allocs := testing.AllocsPerRun(1000, func() {
		if !full.Offer(busy, &e) {
			refused++
		}
	}); allocs != 0 || refused != 1001 {
		t.Fatalf("a refused offer allocates %.1f times (%d refused)", allocs, refused)
	}
	if c := full.counts(); c.refused != 1001+96 || c.accepted != 4 {
		t.Fatalf("refusals were not counted: %+v", c)
	}
}

func TestOldEventsAreDroppedInsteadOfSentLate(t *testing.T) {
	now := &clock{at: start}
	q := queue(64, now.Now, 0, nil)
	ages := []time.Duration{11 * time.Minute, 9 * time.Minute, time.Hour, 0, 8 * time.Minute}
	for i, age := range ages {
		e := sample("search-v1", start.Add(-age), i)
		if !q.Offer(nil, &e) {
			t.Fatalf("offer %d refused", i)
		}
	}
	batch := q.take(nil, MaxEventBatch)
	if len(batch) != 3 || q.counts().expired != 2 {
		t.Fatalf("%d events taken, %d expired, want 3 and 2", len(batch), q.counts().expired)
	}
	now.Advance(90 * time.Second)
	batch = q.fresh(batch)
	if len(batch) != 2 || !batch[0].At.Equal(start) || q.counts().expired != 3 {
		t.Fatalf("after a failed attempt %d events remain, %d expired", len(batch), q.counts().expired)
	}
	now.Advance(time.Hour)
	if batch = q.fresh(batch); len(batch) != 0 || q.counts().expired != 5 {
		t.Fatalf("events older than the limit were kept for sending: %d, expired %d", len(batch), q.counts().expired)
	}
}

func TestEventsTheControlPlaneWouldRefuseAreNotSent(t *testing.T) {
	now := &clock{at: start}
	q := queue(64, now.Now, 0, nil)
	spoil := map[string]func(e *Event){
		"no status":              func(e *Event) { e.HTTPStatus = 0 },
		"short request id":       func(e *Event) { e.RequestID = "req_1" },
		"decision id with slash": func(e *Event) { e.DecisionID = "dec_0000000000/0000000000" },
		"no route":               func(e *Event) { e.RouteID = "" },
		"long route":             func(e *Event) { e.RouteID = strings.Repeat("r", 101) },
		"unknown mode":           func(e *Event) { e.Mode = "shadow" },
		"unknown action":         func(e *Event) { e.Action = "drop" },
		"unknown would action":   func(e *Event) { e.WouldAction = "" },
		"origin with a value":    func(e *Event) { e.Origin = "q=1 OR 1=1" },
		"unknown severity":       func(e *Event) { e.Severity = "CRITICAL" },
		"reason in lower case":   func(e *Event) { e.ReasonCode = "sqli" },
		"rule with a line break": func(e *Event) { e.RuleID = "a\nb" },
		"long field":             func(e *Event) { e.Field = strings.Repeat("f", 201) },
		"address with a zone":    func(e *Event) { e.ClientAddress = "fe80::1%eth0" },
		"address with a port":    func(e *Event) { e.ClientAddress = "203.0.113.77:443" },
		"short session ref":      func(e *Event) { e.SessionRef = "abc" },
		"subject ref in capital": func(e *Event) { e.SubjectRef = strings.Repeat("A", 64) },
		"from the future":        func(e *Event) { e.At = start.Add(6 * time.Minute) },
		"no time":                func(e *Event) { e.At = time.Time{} },
	}
	names := make([]string, 0, len(spoil))
	for name := range spoil {
		names = append(names, name)
	}
	sort.Strings(names)
	for i, name := range names {
		e := sample("search-v1", start, i)
		spoil[name](&e)
		if !q.Offer(nil, &e) {
			t.Fatalf("%s: the offer itself was refused", name)
		}
		if got := q.take(nil, MaxEventBatch); len(got) != 0 {
			t.Errorf("%s: an event the ingest endpoint refuses was kept for sending", name)
		}
	}
	good := sample("search-v1", start, 1)
	good.ClientAddress, good.SessionRef, good.RuleID, good.Field, good.PolicyVersion = "::ffff:203.0.113.9", strings.Repeat("c", 64), "", "", ""
	q.Offer(nil, &good)
	got := q.take(nil, MaxEventBatch)
	if len(got) != 1 || q.counts().invalid != uint64(len(spoil)) {
		t.Fatalf("%d valid events taken, %d counted as invalid of %d", len(got), q.counts().invalid, len(spoil))
	}
}

func TestAnEventWithOversizedTextIsRefusedAtTheDoor(t *testing.T) {
	now := &clock{at: start}
	q := queue(64, now.Now, 0, nil)
	huge := sample("search-v1", start, 1)
	huge.Field = strings.Repeat("f", 5000)
	if q.Offer(nil, &huge) {
		t.Fatalf("an event holding %d bytes of text entered the queue", len(huge.Field))
	}
	normal := sample("search-v1", start, 2)
	normal.Field = strings.Repeat("f", 200)
	if !q.Offer(nil, &normal) {
		t.Fatalf("an event within the contract limits was refused")
	}
	if c := q.counts(); c.offered != 2 || c.accepted != 1 || c.refused != 1 || q.Depth() != 1 {
		t.Fatalf("counters %+v", c)
	}
}

func TestAnEventBatchStaysBelowTheBodyLimit(t *testing.T) {
	now := &clock{at: start}
	q := queue(2048, now.Now, 0, nil)
	wide := strings.Repeat("<", 200)
	for i := range 600 {
		e := sample("search-v1", start, i)
		e.RuleID, e.Field = wide, wide
		if !q.Offer(nil, &e) {
			t.Fatalf("offer %d refused", i)
		}
	}
	total := 0
	for round := 0; q.Depth() > 0 || round == 0; round++ {
		batch := q.take(nil, MaxEventBatch)
		size := len(encode(t, map[string]any{"events": batch}))
		if len(batch) == 0 || len(batch) >= MaxEventBatch || size > 1<<20 {
			t.Fatalf("round %d: %d events encode to %d bytes, the ingest endpoint reads at most %d", round, len(batch), size, 1<<20)
		}
		total += len(batch)
	}
	total += len(q.take(nil, MaxEventBatch))
	if c := q.counts(); total != 600 || c.invalid != 0 || c.expired != 0 {
		t.Fatalf("%d of 600 wide events came out: %+v", total, c)
	}
}

func TestEventsAreSentInBoundedBatches(t *testing.T) {
	r := build(t, func(cfg *Config) { cfg.EventQueue = 4096 })
	for _, name := range []string{"search-v1", "orders-v1", "login-v1"} {
		if got := flood(r.Events, r.Meter.Table().Route(name), name, r.clock.Now(), 400); got != 400 {
			t.Fatalf("%s: %d of 400 events were accepted", name, got)
		}
	}
	r.run(t)
	stats := r.settle(t, "all events sent", func(s Stats) bool { return s.EventsSent == 1200 })
	if stats.EventQueueDepth != 0 || stats.EventsOffered != 1200 || stats.EventsAccepted != 1200 || stats.EventsDropped != 0 {
		t.Fatalf("counters %+v", stats)
	}
	sizes := r.events.sizes()
	for _, n := range sizes {
		if n < 1 || n > MaxEventBatch {
			t.Fatalf("batch sizes %v, limit %d", sizes, MaxEventBatch)
		}
	}
	seen := map[string]bool{}
	for _, e := range r.events.delivered() {
		seen[e.RouteID+e.RequestID] = true
	}
	if len(seen) != 1200 {
		t.Fatalf("%d distinct events delivered in batches %v", len(seen), sizes)
	}
}

func TestAFailedEventBatchIsRetriedThenDroppedWhenRefused(t *testing.T) {
	r := build(t, nil)
	var mu sync.Mutex
	refused := map[string]int{}
	r.events.reply = func(call int, batch []Event) error {
		if call <= 3 {
			return errors.New("connection reset by 203.0.113.77")
		}
		if batch[0].RouteID != "orders-v1" {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		for _, e := range batch {
			refused[e.RequestID]++
		}
		return fmt.Errorf("status 400: %w", ErrRejected)
	}
	flood(r.Events, nil, "search-v1", r.clock.Now(), 5)
	r.run(t)
	stats := r.settle(t, "first batch delivered after three failures", func(s Stats) bool { return s.EventsSent == 5 })
	if stats.EventSendFailures != 3 || r.events.count() != 4 {
		t.Fatalf("%d failures counted over %d calls", stats.EventSendFailures, r.events.count())
	}
	flood(r.Events, nil, "orders-v1", r.clock.Now(), 7)
	r.settle(t, "refused batch dropped", func(s Stats) bool { return s.EventsDiscarded == 7 })
	flood(r.Events, nil, "login-v1", r.clock.Now(), 2)
	stats = r.settle(t, "later events still flow", func(s Stats) bool { return s.EventsSent == 7 })
	mu.Lock()
	defer mu.Unlock()
	for id, times := range refused {
		if times != 1 {
			t.Fatalf("refused event %s was sent %d times", id, times)
		}
	}
	if len(refused) != 7 || stats.EventQueueDepth != 0 || stats.EventSendFailures != 3 {
		t.Fatalf("%d refused events seen, %+v", len(refused), stats)
	}
	if log := r.log.String(); !strings.Contains(log, "class=unavailable") || !strings.Contains(log, "class=rejected") {
		t.Fatalf("failures were not logged by class:\n%s", log)
	}
}

func TestEventsThatWaitedTooLongAreNotSentAfterAnOutage(t *testing.T) {
	r := build(t, func(cfg *Config) { cfg.EventAge = 5 * time.Minute })
	var down atomic.Bool
	down.Store(true)
	r.events.reply = func(call int, batch []Event) error {
		if down.Load() {
			return errors.New("no route to host")
		}
		return nil
	}
	flood(r.Events, nil, "search-v1", r.clock.Now(), 9)
	r.run(t)
	r.settle(t, "outage noticed", func(s Stats) bool { return s.EventSendFailures >= 2 })
	r.clock.Advance(6 * time.Minute)
	r.settle(t, "waiting events expired", func(s Stats) bool { return s.EventsExpired == 9 })
	down.Store(false)
	flood(r.Events, nil, "orders-v1", r.clock.Now(), 4)
	stats := r.settle(t, "fresh events delivered", func(s Stats) bool { return s.EventsSent == 4 })
	for _, e := range r.events.delivered() {
		if e.RouteID != "orders-v1" {
			t.Fatalf("an event from before the outage was delivered late: %+v", e)
		}
	}
	if stats.EventsExpired != 9 || stats.EventsAccepted != 13 {
		t.Fatalf("counters %+v", stats)
	}
}

func TestEventCountersStayExactUnderConcurrency(t *testing.T) {
	now := &clock{at: start}
	q := queue(256, now.Now, 0, nil)
	m := NewMeter()
	names := []string{"a-v1", "b-v1", "c-v1", "d-v1"}
	table := m.Bind("rev-7", names)
	const workers, each = 8, 5000
	var accepted atomic.Uint64
	stop, done := make(chan struct{}), make(chan struct{})
	seen := map[string]int{}
	go func() {
		defer close(done)
		var batch []Event
		for {
			batch = q.take(batch[:0], 100)
			for _, e := range batch {
				seen[e.RequestID]++
			}
			if len(batch) == 0 {
				select {
				case <-stop:
					return
				default:
					time.Sleep(50 * time.Microsecond)
				}
			}
		}
	}()
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := names[w%len(names)]
			route := table.Route(name)
			for i := range each {
				e := sample(name, start, w*each+i)
				if q.Offer(route, &e) {
					accepted.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if !until(3*time.Second, func() bool { return q.Depth() == 0 }) {
		t.Fatalf("the queue did not drain: depth %d", q.Depth())
	}
	close(stop)
	<-done
	c := q.counts()
	if c.offered != workers*each || c.accepted != accepted.Load() || c.accepted+c.refused != c.offered || c.accepted == 0 {
		t.Fatalf("counters %+v, %d offers returned true", c, accepted.Load())
	}
	if uint64(len(seen)) != c.accepted {
		t.Fatalf("%d distinct events came out for %d accepted", len(seen), c.accepted)
	}
	for id, times := range seen {
		if times != 1 {
			t.Fatalf("event %s came out %d times", id, times)
		}
	}
	if got := flood(q, table.Route("a-v1"), "a-v1", start, 200); got != 128 {
		t.Fatalf("after the load a route may hold %d of 256 slots, want 128", got)
	}
}
