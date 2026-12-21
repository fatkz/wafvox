package alerts

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type scriptFeed struct {
	mu    sync.Mutex
	order []string
	on    func(ctx context.Context, org string, position int) ([]Finding, error)
}

func (f *scriptFeed) Findings(ctx context.Context, org string, _ time.Time) ([]Finding, error) {
	f.mu.Lock()
	f.order = append(f.order, org)
	position, on := len(f.order), f.on
	f.mu.Unlock()
	if on == nil {
		return nil, nil
	}
	return on(ctx, org, position)
}

func (f *scriptFeed) taken() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.order...)
	f.order = nil
	return out
}

func (f *scriptFeed) times(org string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for _, seen := range f.order {
		if seen == org {
			total++
		}
	}
	return total
}

func manyOrganisations(count int) (*Memory, []string) {
	store := NewMemory()
	orgs := make([]string, 0, count)
	for index := 0; index < count; index++ {
		org := fmt.Sprintf("0f000000-0000-4000-8000-%012d", index)
		store.SetOrganisation(org, true)
		orgs = append(orgs, org)
	}
	return store, orgs
}

func scripted(store *Memory, feed *scriptFeed, change func(*Limits), deps func(*Deps)) func(*setup) {
	return func(s *setup) {
		s.store, s.limits = store, change
		s.deps = func(d *Deps) {
			d.Feeds = []Feed{{Name: "scripted", Kinds: []string{KindRefusalSeries}, Source: feed}}
			if deps != nil {
				deps(d)
			}
		}
	}
}

func TestManyOrganisationsAreEvaluatedConcurrently(t *testing.T) {
	const count, pause = 2000, 2 * time.Millisecond
	store, orgs := manyOrganisations(count)
	feed := &scriptFeed{on: func(context.Context, string, int) ([]Finding, error) {
		time.Sleep(pause)
		return nil, nil
	}}
	h := newHarness(t, scripted(store, feed, nil, nil))
	began := time.Now()
	applied, err := h.svc.EvaluateDue(context.Background())
	elapsed := time.Since(began)
	sequential := count * pause
	t.Logf("measured: %d organisations with a source of %s each were evaluated in %s by %d workers; one after another the sources alone take %s", count, pause, elapsed, h.deps.Limits.EvaluateWorkers, sequential)
	if err != nil || applied != count {
		t.Fatalf("every organisation should be evaluated: %d of %d, %v", applied, count, err)
	}
	if elapsed > sequential*2/5 {
		t.Fatalf("the round took %s, it should stay well under the %s the sources take one after another", elapsed, sequential)
	}
	for _, org := range []string{orgs[0], orgs[count/2], orgs[count-1]} {
		if got := feed.times(org); got != 1 {
			t.Fatalf("organisation %s should be evaluated exactly once in a slot, its source was asked %d times", org, got)
		}
	}
	stats := h.svc.Stats()
	if stats.Evaluations != count || stats.Rounds != 1 || stats.LastRoundOrganisations != count || stats.LastRoundMS < 1 || stats.LastRoundMS > elapsed.Milliseconds()+1 || stats.RoundsOverInterval != 0 {
		t.Fatalf("the round should be recorded with its size and duration: %+v", stats)
	}
	feed.taken()
	if again, err := h.svc.EvaluateDue(context.Background()); err != nil || again != 0 || len(feed.taken()) != 0 {
		t.Fatalf("a second round in the same slot must not ask any source again: %d %v", again, err)
	}
}

func TestBlockedOrganisationDoesNotDelayTheOthers(t *testing.T) {
	const count, timeout = 40, 1200 * time.Millisecond
	store, orgs := manyOrganisations(count)
	stuck := orgs[0]
	feed := &scriptFeed{on: func(ctx context.Context, org string, _ int) ([]Finding, error) {
		if org == stuck {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []Finding{refusal("checkout", 60)}, nil
	}}
	h := newHarness(t, scripted(store, feed, func(l *Limits) { l.EvaluateTimeout, l.EvaluateWorkers = timeout, 4 }, func(d *Deps) { d.Interval = time.Second }))
	done := make(chan struct{})
	began := time.Now()
	go func() {
		defer close(done)
		h.svc.EvaluateDue(context.Background())
	}()
	others, reached := waitFor(t, 5*time.Second, func() bool { return h.svc.Stats().AlertsOpened == count-1 })
	select {
	case <-done:
		t.Fatalf("the round should still be waiting for the blocked organisation after %s", time.Since(began))
	default:
	}
	if !reached || others > 500*time.Millisecond {
		t.Fatalf("the other %d organisations should not wait for the blocked one, they took %s", count-1, others)
	}
	<-done
	total := time.Since(began)
	t.Logf("measured: %d organisations next to one whose source blocks until its timeout of %s were evaluated after %s; the whole round took %s", count-1, timeout, others, total)
	stats := h.svc.Stats()
	if total < timeout || total > timeout+2*time.Second || stats.LastRoundMS < timeout.Milliseconds() {
		t.Fatalf("the blocked organisation should cost its own timeout and nothing more: round %s, recorded %d ms", total, stats.LastRoundMS)
	}
	if stats.Evaluations != count || stats.SourceErrors != 1 || stats.LastRoundOrganisations != count || stats.RoundsOverInterval != 1 || stats.Rounds != 1 {
		t.Fatalf("the round should be recorded as longer than its interval: %+v", stats)
	}
	if lines := strings.Count(h.logs.String(), "took longer than its interval"); lines != 1 {
		t.Fatalf("a round longer than the interval should be reported with one log line, got %d", lines)
	}
}

func TestRoundNeverRunsTwiceAtOnceInOneProcess(t *testing.T) {
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var first sync.Once
	feed := &scriptFeed{on: func(_ context.Context, org string, _ int) ([]Finding, error) {
		if org == orgA {
			blocked := false
			first.Do(func() { blocked = true })
			if blocked {
				entered <- struct{}{}
				<-release
			}
		}
		return nil, nil
	}}
	store := NewMemory()
	store.SetOrganisation(orgA, true)
	store.SetOrganisation(orgB, true)
	h := newHarness(t, scripted(store, feed, nil, nil))
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.svc.EvaluateDue(context.Background())
	}()
	<-entered
	began := time.Now()
	applied, err := h.svc.EvaluateDue(context.Background())
	if err != nil || applied != 0 || time.Since(began) > 200*time.Millisecond {
		t.Fatalf("a round that is asked for while one is running should return at once: %d %v after %s", applied, err, time.Since(began))
	}
	if stats := h.svc.Stats(); stats.RoundsBusy != 1 || feed.times(orgA) != 1 {
		t.Fatalf("the second request must not start a round: %+v, source asked %d times", stats, feed.times(orgA))
	}
	close(release)
	<-done
	if stats := h.svc.Stats(); stats.Rounds != 1 || stats.Evaluations != 2 {
		t.Fatalf("the first round should finish normally: %+v", stats)
	}
	h.clock.Advance(interval)
	if applied, err := h.svc.EvaluateDue(context.Background()); err != nil || applied != 2 {
		t.Fatalf("the next slot should be evaluated again: %d %v", applied, err)
	}
}

func TestStartingPointRotatesAndACutRoundIsResumed(t *testing.T) {
	store, orgs := manyOrganisations(6)
	feed := &scriptFeed{}
	h := newHarness(t, scripted(store, feed, func(l *Limits) { l.EvaluateWorkers = 1 }, nil))
	round := func(ctx context.Context) string {
		t.Helper()
		feed.taken()
		h.clock.Advance(interval)
		h.svc.EvaluateDue(ctx)
		return strings.Join(feed.taken(), ",")
	}
	expect := func(got string, indexes ...int) {
		t.Helper()
		want := []string{}
		for _, index := range indexes {
			want = append(want, orgs[index])
		}
		if got != strings.Join(want, ",") {
			t.Fatalf("round order differs: got positions of %s, wanted %v", got, indexes)
		}
	}
	expect(round(context.Background()), 0, 1, 2, 3, 4, 5)
	expect(round(context.Background()), 1, 2, 3, 4, 5, 0)
	ctx, cancel := context.WithCancel(context.Background())
	feed.mu.Lock()
	feed.on = func(_ context.Context, _ string, position int) ([]Finding, error) {
		if position == 3 {
			cancel()
		}
		return nil, nil
	}
	feed.mu.Unlock()
	expect(round(ctx), 2, 3, 4)
	if stats := h.svc.Stats(); stats.RoundsCut != 1 || stats.LastRoundOrganisations != 3 {
		t.Fatalf("a round that was cut short should be recorded with the organisations it reached: %+v", stats)
	}
	feed.mu.Lock()
	feed.on = nil
	feed.mu.Unlock()
	expect(round(context.Background()), 5, 0, 1, 2, 3, 4)
	expect(round(context.Background()), 0, 1, 2, 3, 4, 5)
}

func TestOrganisationsThatCannotAlertAreLeftOutUntilTheFullRound(t *testing.T) {
	h := newHarness(t)
	h.store.SetDormant(orgB, true)
	h.patch(orgB, KindRefusalSeries, RulePatch{ResolveAfter: ptr(1)})
	h.tick()
	if h.feed.asked(orgA) != 1 || h.feed.asked(orgB) != 1 {
		t.Fatalf("the first round after a start is a full round: %d and %d", h.feed.asked(orgA), h.feed.asked(orgB))
	}
	h.ticks(5)
	if h.feed.asked(orgA) != 6 || h.feed.asked(orgB) != 1 {
		t.Fatalf("an organisation that cannot produce a finding should be left out of the ordinary rounds: %d and %d", h.feed.asked(orgA), h.feed.asked(orgB))
	}
	h.feed.set(orgB, refusal("checkout", 60))
	h.clock.Advance(h.deps.Limits.FullRound)
	h.tick()
	if h.feed.asked(orgB) != 2 || len(h.alerts(orgB)) != 1 {
		t.Fatalf("the hourly full round should still reach the organisation: asked %d times, %d alerts", h.feed.asked(orgB), len(h.alerts(orgB)))
	}
	h.ticks(2)
	if h.feed.asked(orgB) != 4 {
		t.Fatalf("an organisation with a firing alert must stay in every round, asked %d times", h.feed.asked(orgB))
	}
	h.feed.set(orgB)
	h.tick()
	if got := h.only(orgB); got.State != ViewRecovered || h.feed.asked(orgB) != 5 {
		t.Fatalf("the alert should recover in an ordinary round: %+v", got)
	}
	h.ticks(3)
	if h.feed.asked(orgB) != 5 {
		t.Fatalf("after the recovery the organisation is left out again, asked %d times", h.feed.asked(orgB))
	}
}

func TestSlowCustomerOnASharedReceiverDoesNotDelayOthers(t *testing.T) {
	const stall, timeout = 3 * time.Second, 700 * time.Millisecond
	var fast atomic.Int64
	shared := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if strings.HasPrefix(r.URL.Path, "/slow") {
			select {
			case <-r.Context().Done():
			case <-time.After(stall):
			}
			return
		}
		fast.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	shared.StartTLS()
	defer shared.Close()
	hostport := strings.TrimPrefix(shared.URL, "https://")
	h := newHarness(t, limited(func(l *Limits) { l.AttemptTimeout = timeout }), func(s *setup) {
		s.deps = func(d *Deps) {
			d.Allow = append(d.Allow, hostport)
			d.RootCAs.AddCert(shared.Certificate())
		}
	})
	slow := h.named(orgA, shared.URL+"/slow/customer-a")
	quick := h.named(orgB, shared.URL+"/fast/customer-b")
	if slow.Target != hostport || quick.Target != hostport {
		t.Fatalf("both customers should use the same receiver host: %q and %q", slow.Target, quick.Target)
	}
	h.feed.set(orgA, refusal("a", 60), refusal("b", 60))
	h.feed.set(orgB, refusal("a", 60), refusal("b", 60))
	h.tick()
	began := time.Now()
	h.svc.Pump(context.Background())
	served, reached := waitFor(t, 5*time.Second, func() bool { return fast.Load() == 2 })
	if !reached || served > 500*time.Millisecond || time.Since(began) >= timeout {
		t.Fatalf("the other customer's notices to the shared host should not wait for the slow endpoint: %s", served)
	}
	h.svc.Wait()
	t.Logf("measured: two notices of another organisation to the same receiver host were delivered after %s while the first organisation's endpoint there stalled for its timeout of %s; everything settled after %s", served, timeout, time.Since(began))
	for _, item := range webhookLog(h, orgB) {
		if item.State != DeliveryDelivered {
			t.Fatalf("the prompt customer should be delivered: %+v", item)
		}
	}
	for _, item := range webhookLog(h, orgA) {
		if item.State != DeliveryQueued || item.ErrorClass != ErrorTimeout {
			t.Fatalf("the slow customer's deliveries should wait for their retry: %+v", item)
		}
	}
}

func TestUnreadableEndpointEndsItsQueueOnceAndLogsOncePerHour(t *testing.T) {
	h := newHarness(t, receivers(3))
	ctx := context.Background()
	broken := h.endpoint(orgA, h.rcv[0])
	h.endpoint(orgA, h.rcv[1])
	h.patch(orgA, KindRefusalSeries, RulePatch{CooldownSeconds: ptr(MaxCooldownSeconds)})
	spoil := func(org, id string) {
		t.Helper()
		_, err := h.store.UpdateEndpoint(ctx, org, id, h.clock.Now(), func(current Endpoint) (Endpoint, AuditEntry, error) {
			current.Sealed = bytes.Repeat([]byte{7}, 60)
			return current, AuditEntry{}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	spoil(orgA, broken.ID)
	lines := func() int { return strings.Count(h.logs.String(), "could not be opened") }
	fire(h, orgA, "a", "b", "c", "d", "e", "f")
	if handled := h.drain(); handled != 7 {
		t.Fatalf("six deliveries to the readable endpoint and one attempt at the unreadable one were expected, %d were handled", handled)
	}
	attempts := 0
	rows := h.deliveries(orgA, DeliveryQuery{EndpointID: broken.ID, Limit: 200})
	for _, item := range rows {
		attempts += item.Attempts
		if item.State != DeliveryFailed || item.ErrorClass != ErrorSecret || item.FinishedAt == nil {
			t.Fatalf("every queued delivery of the unreadable endpoint should end as failed with its error class: %+v", item)
		}
	}
	if len(rows) != 6 || attempts != 1 || lines() != 1 {
		t.Fatalf("the queue of the endpoint should end with one attempt and one log line: %d rows, %d attempts, %d lines", len(rows), attempts, lines())
	}
	if h.rcv[0].state().Received != 0 || h.rcv[1].state().Accepted != 6 {
		t.Fatalf("the unreadable endpoint must not be contacted and the other endpoint of the organisation must be served: %d and %d", h.rcv[0].state().Received, h.rcv[1].state().Accepted)
	}
	fire(h, orgA, "a", "b", "c", "d", "e", "f", "g")
	h.drain()
	if got := len(h.deliveries(orgA, DeliveryQuery{EndpointID: broken.ID, State: DeliveryFailed, Limit: 200})); got != 7 || lines() != 1 {
		t.Fatalf("a later notice should fail once more without another log line inside the hour: %d rows, %d lines", got, lines())
	}
	other := h.endpoint(orgB, h.rcv[2])
	h.patch(orgB, KindRefusalSeries, RulePatch{CooldownSeconds: ptr(MaxCooldownSeconds)})
	spoil(orgB, other.ID)
	fire(h, orgB, "a")
	h.drain()
	if lines() != 2 {
		t.Fatalf("another unreadable endpoint should get its own line, got %d", lines())
	}
	h.clock.Advance(time.Hour)
	fire(h, orgA, "a", "b", "c", "d", "e", "f", "g", "h")
	h.drain()
	if lines() != 3 {
		t.Fatalf("after an hour the endpoint may be reported again, got %d lines", lines())
	}
	if stats := h.svc.Stats(); stats.UnreadableEndpoints != 4 || stats.Delivered != 8 {
		t.Fatalf("every refused attempt should be counted: %+v", stats)
	}
	if strings.Contains(h.logs.String(), h.rcv[0].hostport) {
		t.Fatal("the log line must name the endpoint by its identifier only")
	}
}
