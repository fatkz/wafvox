package enforce_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/enforce"
)

const (
	shopHost  = "shop.example.com"
	shopRoute = "/search"
	clientIP  = "192.0.2.25"
)

var dawn = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

func restriction(kind, subject string, starts time.Time) enforce.Restriction {
	return enforce.Restriction{
		ID: unique("rst"), Kind: kind, Subject: subject, Tenant: "demo", Environment: "test", Host: shopHost, Method: "GET", Route: shopRoute,
		Family: "xss", Severity: "HIGH", StartsAt: starts, ExpiresAt: starts.Add(10 * time.Minute), State: enforce.StateActive,
	}
}

func TestTableMatch(t *testing.T) {
	session := restriction(enforce.KindSession, "A", dawn)
	ip := restriction(enforce.KindIP, clientIP, dawn)
	table := enforce.NewTable([]enforce.Restriction{ip, session})
	at := dawn.Add(time.Minute)
	cases := []struct {
		name                             string
		host, method, route, session, ip string
		want                             string
	}{
		{"session takes precedence over IP", shopHost, "GET", shopRoute, "A", clientIP, session.ID},
		{"session alone", shopHost, "GET", shopRoute, "A", "", session.ID},
		{"session with another IP", shopHost, "GET", shopRoute, "A", "198.51.100.1", session.ID},
		{"other session same IP", shopHost, "GET", shopRoute, "B", clientIP, ip.ID},
		{"IP only", shopHost, "GET", shopRoute, "", clientIP, ip.ID},
		{"no match", shopHost, "GET", shopRoute, "B", "198.51.100.1", ""},
		{"empty subject", shopHost, "GET", shopRoute, "", "", ""},
		{"other host", "api.example.com", "GET", shopRoute, "A", clientIP, ""},
		{"uppercase host", "Shop.Example.com", "GET", shopRoute, "A", clientIP, ""},
		{"other method", shopHost, "POST", shopRoute, "A", clientIP, ""},
		{"other route", shopHost, "GET", "/items", "A", clientIP, ""},
		{"session value in the IP field", shopHost, "GET", shopRoute, "", "A", ""},
		{"IP value in the session field", shopHost, "GET", shopRoute, clientIP, "", ""},
	}
	for _, tc := range cases {
		got, ok := table.Match(tc.host, tc.method, tc.route, tc.session, tc.ip, at)
		if ok != (tc.want != "") || got.ID != tc.want {
			t.Errorf("%s: %q %v, want %q", tc.name, got.ID, ok, tc.want)
		}
	}
	var missing *enforce.Table
	if _, ok := missing.Match(shopHost, "GET", shopRoute, "A", clientIP, at); ok {
		t.Errorf("empty table matched")
	}
}

func TestTableBoundariesAndState(t *testing.T) {
	item := restriction(enforce.KindSession, "A", dawn)
	table := enforce.NewTable([]enforce.Restriction{item})
	for _, tc := range []struct {
		name string
		at   time.Time
		want bool
	}{
		{"before start", item.StartsAt.Add(-time.Millisecond), false},
		{"start instant", item.StartsAt, true},
		{"one millisecond before expiry", item.ExpiresAt.Add(-time.Millisecond), true},
		{"expiry instant", item.ExpiresAt, false},
		{"after expiry", item.ExpiresAt.Add(time.Hour), false},
	} {
		if _, ok := table.Match(shopHost, "GET", shopRoute, "A", "", tc.at); ok != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, ok, tc.want)
		}
	}
	at := dawn.Add(time.Minute)
	for _, state := range []string{enforce.StateRevoked, enforce.StateExpired, "", "pending"} {
		dead := item
		dead.State = state
		if _, ok := enforce.NewTable([]enforce.Restriction{dead}).Match(shopHost, "GET", shopRoute, "A", "", at); ok {
			t.Errorf("restriction in state %q matched", state)
		}
	}
	odd := item
	odd.Kind = "device"
	blank := item
	blank.Subject = ""
	if _, ok := enforce.NewTable([]enforce.Restriction{odd, blank}).Match(shopHost, "GET", shopRoute, "A", "", at); ok {
		t.Errorf("restriction of unknown kind or without a subject matched")
	}
	if _, ok := enforce.NewTable([]enforce.Restriction{blank}).Match(shopHost, "GET", shopRoute, "", "", at); ok {
		t.Errorf("empty subject matched")
	}
	mixed := item
	mixed.Host = "Shop.Example.COM"
	upper := enforce.NewTable([]enforce.Restriction{mixed})
	if _, ok := upper.Match(shopHost, "GET", shopRoute, "A", "", at); !ok {
		t.Errorf("lowercased host did not match")
	}
	if _, ok := upper.Match("Shop.Example.COM", "GET", shopRoute, "A", "", at); ok {
		t.Errorf("host that was not lowercased matched")
	}
	later := restriction(enforce.KindSession, "A", item.ExpiresAt)
	chain := enforce.NewTable([]enforce.Restriction{item, later})
	if got, ok := chain.Match(shopHost, "GET", shopRoute, "A", "", item.ExpiresAt.Add(-time.Second)); !ok || got.ID != item.ID {
		t.Errorf("first period matched the wrong restriction: %+v", got)
	}
	if got, ok := chain.Match(shopHost, "GET", shopRoute, "A", "", item.ExpiresAt); !ok || got.ID != later.ID {
		t.Errorf("second period matched the wrong restriction: %+v", got)
	}
	source := []enforce.Restriction{item}
	frozen := enforce.NewTable(source)
	source[0].State = enforce.StateRevoked
	source[0].Subject = "B"
	if _, ok := frozen.Match(shopHost, "GET", shopRoute, "A", "", at); !ok {
		t.Errorf("table was affected by a change to the source slice")
	}
}

func populated() (*enforce.Table, enforce.Restriction) {
	items := make([]enforce.Restriction, 0, 5121)
	for range 4096 {
		items = append(items, restriction(enforce.KindSession, unique("session"), dawn))
	}
	for range 1024 {
		items = append(items, restriction(enforce.KindIP, unique("ip"), dawn))
	}
	hit := restriction(enforce.KindSession, "A", dawn)
	return enforce.NewTable(append(items, hit)), hit
}

func TestTableMatchDoesNotAllocate(t *testing.T) {
	table, hit := populated()
	at := dawn.Add(time.Minute)
	empty := enforce.NewTable(nil)
	found := 0
	for _, tc := range []struct {
		name string
		run  func()
	}{
		{"empty table", func() {
			if _, ok := empty.Match(shopHost, "GET", shopRoute, "B", clientIP, at); ok {
				found++
			}
		}},
		{"unknown subject", func() {
			if _, ok := table.Match(shopHost, "GET", shopRoute, "B", clientIP, at); ok {
				found++
			}
		}},
		{"other route", func() {
			if _, ok := table.Match(shopHost, "GET", "/items", "A", clientIP, at); ok {
				found++
			}
		}},
		{"expired", func() {
			if _, ok := table.Match(shopHost, "GET", shopRoute, "A", clientIP, hit.ExpiresAt); ok {
				found++
			}
		}},
		{"request without subject", func() {
			if _, ok := table.Match(shopHost, "GET", shopRoute, "", "", at); ok {
				found++
			}
		}},
	} {
		if allocs := testing.AllocsPerRun(1000, tc.run); allocs != 0 {
			t.Errorf("%s: %v allocations on a miss", tc.name, allocs)
		}
	}
	if found != 0 {
		t.Fatalf("%d matches where a miss was expected", found)
	}
	hits := 0
	allocs := testing.AllocsPerRun(1000, func() {
		if got, ok := table.Match(shopHost, "GET", shopRoute, "A", clientIP, at); ok && got.ID == hit.ID {
			hits++
		}
	})
	if allocs != 0 || hits == 0 {
		t.Errorf("%v allocations on a hit, %d matches", allocs, hits)
	}
}

func TestCacheUpdates(t *testing.T) {
	at := dawn.Add(time.Minute)
	match := func(table *enforce.Table, session string) (enforce.Restriction, bool) {
		return table.Match(shopHost, "GET", shopRoute, session, "", at)
	}
	cache := enforce.NewCache()
	if cache.Load() == nil {
		t.Fatalf("new cache has no table")
	}
	if _, ok := match(cache.Load(), "A"); ok {
		t.Fatalf("empty cache matched")
	}
	first := restriction(enforce.KindSession, "A", dawn)
	empty := cache.Load()
	cache.Add(first)
	if _, ok := match(empty, "A"); ok {
		t.Fatalf("old table changed")
	}
	if got, ok := match(cache.Load(), "A"); !ok || got.ID != first.ID {
		t.Fatalf("added restriction did not match")
	}
	longer := first
	longer.ExpiresAt = first.ExpiresAt.Add(time.Hour)
	cache.Add(longer)
	if got, ok := cache.Load().Match(shopHost, "GET", shopRoute, "A", "", first.ExpiresAt); !ok || !got.ExpiresAt.Equal(longer.ExpiresAt) {
		t.Fatalf("record with the same ID was not replaced: %+v", got)
	}
	second := restriction(enforce.KindSession, "B", dawn)
	cache.Add(second)
	cache.Remove(first.ID)
	if _, ok := match(cache.Load(), "A"); ok {
		t.Fatalf("deleted restriction matched")
	}
	if _, ok := match(cache.Load(), "B"); !ok {
		t.Fatalf("delete touched another restriction")
	}
	cache.Remove("rst_yok")
	revoked := second
	revoked.State = enforce.StateRevoked
	cache.Add(revoked)
	if _, ok := match(cache.Load(), "B"); ok {
		t.Fatalf("revoked restriction matched")
	}
	cache.Replace([]enforce.Restriction{first})
	if _, ok := match(cache.Load(), "A"); !ok {
		t.Fatalf("replaced table did not match")
	}
	cache.Replace(nil)
	if _, ok := match(cache.Load(), "A"); ok {
		t.Fatalf("cleared table matched")
	}
	var zero enforce.Cache
	if _, ok := zero.Load().Match(shopHost, "GET", shopRoute, "A", "", at); ok {
		t.Fatalf("zero-value cache matched")
	}
	zero.Add(first)
	if _, ok := match(zero.Load(), "A"); !ok {
		t.Fatalf("adding to a zero-value cache did not work")
	}
}

func TestCacheConcurrentReaders(t *testing.T) {
	cache := enforce.NewCache()
	steady := restriction(enforce.KindSession, "steady", dawn)
	cache.Add(steady)
	at := dawn.Add(time.Minute)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var misses atomic.Int64
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, ok := cache.Load().Match(shopHost, "GET", shopRoute, "steady", clientIP, at); !ok {
					misses.Add(1)
				}
			}
		})
	}
	for i := range 500 {
		item := restriction(enforce.KindIP, unique("ip"), dawn)
		cache.Add(item)
		if i%2 == 0 {
			cache.Remove(item.ID)
		}
	}
	close(stop)
	wg.Wait()
	if misses.Load() != 0 {
		t.Fatalf("%d reads missed the persistent restriction during writes", misses.Load())
	}
}

type flaky struct {
	enforce.Store
	fail  atomic.Bool
	mute  bool
	reads atomic.Int64
}

func (f *flaky) Active(ctx context.Context, tenant, environment string, now time.Time) ([]enforce.Restriction, error) {
	defer f.reads.Add(1)
	if f.fail.Load() {
		return nil, errors.New("store is down")
	}
	return f.Store.Active(ctx, tenant, environment, now)
}

func (f *flaky) Changes(ctx context.Context, tenant, environment string) (<-chan struct{}, error) {
	if !f.mute {
		return f.Store.Changes(ctx, tenant, environment)
	}
	silent := make(chan struct{})
	go func() {
		<-ctx.Done()
		close(silent)
	}()
	return silent, nil
}

type ticking struct {
	mu  sync.Mutex
	now time.Time
}

func (c *ticking) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *ticking) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatalf("expected condition was not reached: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

type bench struct {
	clock  *ticking
	store  *flaky
	writer *enforce.Engine
	reader *enforce.Engine
	cache  *enforce.Cache
	done   chan struct{}
	cancel context.CancelFunc
}

func startCache(t *testing.T, mute bool, every time.Duration) *bench {
	t.Helper()
	clock := &ticking{now: dawn}
	memory := enforce.NewMemoryStore()
	b := &bench{clock: clock, store: &flaky{Store: memory, mute: mute}, cache: enforce.NewCache(), done: make(chan struct{})}
	b.writer = enforce.New(memory, enforce.Config{Now: clock.Now})
	b.reader = enforce.New(b.store, enforce.Config{Now: clock.Now})
	ctx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	go func() {
		defer close(b.done)
		b.cache.Run(ctx, b.reader, "demo", "test", every, clock.Now)
	}()
	t.Cleanup(b.stop)
	eventually(t, "initial load", func() bool { return b.store.reads.Load() >= 1 })
	return b
}

func (b *bench) stop() {
	b.cancel()
	<-b.done
}

func (b *bench) restrict(t *testing.T, session string) enforce.Restriction {
	t.Helper()
	var verdict enforce.Verdict
	for range 5 {
		event := enforce.Event{
			Scope:   enforce.Scope{Tenant: "demo", Environment: "test", Host: shopHost, Method: "GET", Route: shopRoute, Family: "xss", Severity: "HIGH"},
			EventID: unique("evt"), RequestID: unique("req"), At: b.clock.Now(), Session: session,
			Mode: "enforce", Origin: "security", Action: "block", Applied: "block", ApprovedRule: true,
		}
		var err error
		if verdict, err = b.writer.Observe(context.Background(), event, enforce.Guards{}); err != nil || !verdict.Counted {
			t.Fatalf("event was not counted: %+v %v", verdict, err)
		}
	}
	if len(verdict.Created) != 1 {
		t.Fatalf("restriction was not created: %+v", verdict)
	}
	return verdict.Created[0]
}

func (b *bench) hit(session string) bool {
	_, ok := b.cache.Load().Match(shopHost, "GET", shopRoute, session, "", b.clock.Now())
	return ok
}

func TestCacheRunFollowsChanges(t *testing.T) {
	b := startCache(t, false, time.Hour)
	if b.hit("A") {
		t.Fatalf("match without a restriction")
	}
	created := b.restrict(t, "A")
	eventually(t, "refresh on create signal", func() bool { return b.hit("A") })
	other := b.restrict(t, "B")
	eventually(t, "refresh on second create signal", func() bool { return b.hit("B") })
	if _, changed, err := b.writer.Revoke(context.Background(), "demo", "test", created.ID, "manual", "oncall"); err != nil || !changed {
		t.Fatalf("revoke failed: %v %v", changed, err)
	}
	eventually(t, "refresh on revoke signal", func() bool { return !b.hit("A") })
	if !b.hit("B") {
		t.Fatalf("revoke dropped another restriction: %+v", other)
	}
	b.stop()
	reads := b.store.reads.Load()
	b.restrict(t, "C")
	time.Sleep(20 * time.Millisecond)
	if b.store.reads.Load() != reads || b.hit("C") {
		t.Fatalf("refresh continued after the context ended")
	}
}

func TestCacheRunRefreshesOnIntervalAndKeepsTableOnFailure(t *testing.T) {
	b := startCache(t, true, 5*time.Millisecond)
	created := b.restrict(t, "A")
	eventually(t, "periodic refresh", func() bool { return b.hit("A") })
	b.store.fail.Store(true)
	mark := b.store.reads.Load()
	eventually(t, "first failed refresh", func() bool { return b.store.reads.Load() >= mark+2 })
	kept := b.cache.Load()
	if _, changed, err := b.writer.Revoke(context.Background(), "demo", "test", created.ID, "manual", "oncall"); err != nil || !changed {
		t.Fatalf("revoke failed: %v %v", changed, err)
	}
	mark = b.store.reads.Load()
	eventually(t, "consecutive failed refreshes", func() bool { return b.store.reads.Load() >= mark+4 })
	if b.cache.Load() != kept || !b.hit("A") {
		t.Fatalf("failed refresh did not keep the previous table")
	}
	b.store.fail.Store(false)
	eventually(t, "refresh once the store recovers", func() bool { return !b.hit("A") })
	later := b.restrict(t, "B")
	eventually(t, "loading the new restriction", func() bool { return b.hit("B") })
	b.clock.Advance(later.ExpiresAt.Sub(b.clock.Now()))
	eventually(t, "dropping the expired restriction", func() bool { return !b.hit("B") })
}
