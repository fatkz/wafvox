package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var rateStart = time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)

type rateClock struct {
	mu sync.Mutex
	at time.Time
}

func newRateClock() *rateClock {
	return &rateClock{at: rateStart}
}

func (c *rateClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *rateClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
	return c.at
}

var rateSerial atomic.Uint64

func rateKey(t testing.TB, subject string) string {
	t.Helper()
	tenant := fmt.Sprintf("ratetest%d-%d", time.Now().UnixNano(), rateSerial.Add(1))
	return Key(Prefix(tenant, "test", "site", "search-v1"), "a", subject)
}

func rateTake(t testing.TB, counter Counter, key string, rule Rule, now time.Time) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := counter.Take(ctx, key, rule, now)
	if err != nil {
		t.Fatalf("counter failed: %v", err)
	}
	return result
}

func counterSuite(t *testing.T, open func() Counter) {
	rule := Rule{Limit: 3, Window: 10 * time.Second}
	t.Run("the window opens at the first request and frees every slot at its edge", func(t *testing.T) {
		counter, clock, key := open(), newRateClock(), rateKey(t, "192.0.2.10")
		for index := range 3 {
			result := rateTake(t, counter, key, rule, clock.Advance(time.Second))
			if !result.Allowed || result.Count != index+1 {
				t.Fatalf("request %d inside the limit: %+v", index+1, result)
			}
		}
		refused := rateTake(t, counter, key, rule, clock.Advance(time.Second))
		if refused.Allowed || refused.Count != 3 || refused.RetryAfter != 7*time.Second {
			t.Fatalf("fourth request: %+v, want a refusal that frees in 7s", refused)
		}
		edge := rateTake(t, counter, key, rule, clock.Advance(7*time.Second-time.Millisecond))
		if edge.Allowed || edge.RetryAfter != time.Millisecond || Seconds(edge.RetryAfter) != 1 {
			t.Fatalf("one millisecond before the edge: %+v", edge)
		}
		fresh := rateTake(t, counter, key, rule, clock.Advance(time.Millisecond))
		if !fresh.Allowed || fresh.Count != 1 || fresh.RetryAfter != rule.Window {
			t.Fatalf("at the edge: %+v, want the first slot of a new window", fresh)
		}
	})
	t.Run("a refusal does not extend the window", func(t *testing.T) {
		counter, clock, key := open(), newRateClock(), rateKey(t, "192.0.2.11")
		single := Rule{Limit: 1, Window: 5 * time.Second}
		rateTake(t, counter, key, single, clock.Now())
		for range 20 {
			if rateTake(t, counter, key, single, clock.Advance(200*time.Millisecond)).Allowed {
				t.Fatal("request inside the window was allowed")
			}
		}
		if result := rateTake(t, counter, key, single, clock.Advance(time.Second)); !result.Allowed {
			t.Fatalf("refusals moved the window: %+v", result)
		}
	})
	t.Run("keys are counted apart", func(t *testing.T) {
		counter, clock := open(), newRateClock()
		first, second := rateKey(t, "192.0.2.12"), rateKey(t, "192.0.2.13")
		single := Rule{Limit: 1, Window: time.Minute}
		if !rateTake(t, counter, first, single, clock.Now()).Allowed || !rateTake(t, counter, second, single, clock.Now()).Allowed {
			t.Fatal("two different keys shared one slot")
		}
		if rateTake(t, counter, first, single, clock.Now()).Allowed {
			t.Fatal("the first key got a second slot")
		}
	})
	t.Run("a shorter window discards the longer one", func(t *testing.T) {
		counter, clock, key := open(), newRateClock(), rateKey(t, "192.0.2.14")
		long := Rule{Limit: 1, Window: time.Hour}
		rateTake(t, counter, key, long, clock.Now())
		short := Rule{Limit: 1, Window: time.Second}
		if result := rateTake(t, counter, key, short, clock.Advance(time.Second)); !result.Allowed || result.RetryAfter != time.Second {
			t.Fatalf("the stored hour outlived the new rule: %+v", result)
		}
	})
	t.Run("a clock that moved back starts a new window", func(t *testing.T) {
		counter, clock, key := open(), newRateClock(), rateKey(t, "192.0.2.15")
		single := Rule{Limit: 1, Window: 10 * time.Second}
		rateTake(t, counter, key, single, clock.Advance(time.Hour))
		if result := rateTake(t, counter, key, single, clock.Advance(-30*time.Minute)); !result.Allowed {
			t.Fatalf("a window from the future kept refusing: %+v", result)
		}
	})
	t.Run("concurrent requests take exactly the limit", func(t *testing.T) {
		counter, clock, key := open(), newRateClock(), rateKey(t, "192.0.2.16")
		wide := Rule{Limit: 25, Window: time.Minute}
		var allowed, failed atomic.Int64
		var group sync.WaitGroup
		for range 8 {
			group.Add(1)
			go func() {
				defer group.Done()
				for range 20 {
					result, err := counter.Take(context.Background(), key, wide, clock.Now())
					if err != nil {
						failed.Add(1)
					} else if result.Allowed {
						allowed.Add(1)
					}
				}
			}()
		}
		group.Wait()
		if failed.Load() != 0 {
			t.Fatalf("%d concurrent requests failed", failed.Load())
		}
		if allowed.Load() != 25 {
			t.Fatalf("%d of 160 concurrent requests were allowed, want 25", allowed.Load())
		}
	})
}

func TestMemoryCounter(t *testing.T) {
	counterSuite(t, func() Counter { return NewMemory(1024) })
}

func TestTwoAgentsShareOneCount(t *testing.T) {
	shared, clock := NewMemory(1024), newRateClock()
	first := New(Config{Shared: shared, Local: NewMemory(64)})
	second := New(Config{Shared: shared, Local: NewMemory(64)})
	rule, key := Rule{Limit: 5, Window: 30 * time.Second}, rateKey(t, "198.51.100.7")
	allowed := 0
	for index := range 12 {
		agent := first
		if index%2 == 1 {
			agent = second
		}
		result := agent.Take(context.Background(), key, rule, clock.Advance(time.Second))
		if result.Degraded {
			t.Fatalf("request %d was counted locally: %+v", index, result)
		}
		if result.Allowed {
			allowed++
			continue
		}
		if want := 30*time.Second - time.Duration(index)*time.Second; result.RetryAfter != want {
			t.Fatalf("request %d: retry after %s, want %s", index, result.RetryAfter, want)
		}
	}
	if allowed != 5 {
		t.Fatalf("two agents allowed %d requests, want 5", allowed)
	}
	if first.Stats().Keys != 0 || second.Stats().Keys != 0 {
		t.Fatal("the agents kept local counts while the shared store answered")
	}
	if stats := second.Stats(); stats.Shared != 6 || stats.Refused == 0 || stats.Failures != 0 {
		t.Fatalf("second agent statistics: %+v", stats)
	}
}

func TestKeysExpire(t *testing.T) {
	memory, clock := NewMemory(4096), newRateClock()
	rule := Rule{Limit: 2, Window: 10 * time.Second}
	for index := range 400 {
		memory.Take(context.Background(), fmt.Sprintf("old-%d", index), rule, clock.Now())
	}
	if memory.Len() != 400 {
		t.Fatalf("%d keys are held, want 400", memory.Len())
	}
	clock.Advance(10 * time.Second)
	for index := range 300 {
		memory.Take(context.Background(), fmt.Sprintf("new-%d", index), rule, clock.Now())
	}
	if memory.Len() != 300 || memory.Evicted() != 0 {
		t.Fatalf("%d keys are held after the window with %d evictions, want the 300 new keys and no eviction", memory.Len(), memory.Evicted())
	}
}

func TestMemoryIsBounded(t *testing.T) {
	memory, clock := NewMemory(64), newRateClock()
	if memory.Capacity() != 64 {
		t.Fatalf("capacity %d, want 64", memory.Capacity())
	}
	rule := Rule{Limit: 1, Window: time.Hour}
	for index := range 20000 {
		result, _ := memory.Take(context.Background(), fmt.Sprintf("flood-%d", index), rule, clock.Advance(time.Millisecond))
		if !result.Allowed {
			t.Fatalf("new key %d was refused", index)
		}
		if held := memory.Len(); held > 64 {
			t.Fatalf("%d keys are held, the bound is 64", held)
		}
	}
	if memory.Evicted() < 20000-64 {
		t.Fatalf("%d keys were evicted, want at least %d", memory.Evicted(), 20000-64)
	}
	if tiny := NewMemory(1); tiny.Capacity() != memoryShards {
		t.Fatalf("smallest capacity %d, want %d", tiny.Capacity(), memoryShards)
	}
}

func TestEvictionRemovesTheWindowThatEndsFirst(t *testing.T) {
	memory, clock := NewMemory(memoryShards), newRateClock()
	single := Rule{Limit: 1, Window: time.Minute}
	shard := func(key string) *memoryShard {
		for index := range memory.shards {
			if _, held := memory.shards[index].entries[key]; held {
				return &memory.shards[index]
			}
		}
		return nil
	}
	memory.Take(context.Background(), "first", single, clock.Now())
	home := shard("first")
	for index := 0; ; index++ {
		key := fmt.Sprintf("later-%d", index)
		memory.Take(context.Background(), key, Rule{Limit: 1, Window: time.Hour}, clock.Now())
		if shard(key) == home {
			break
		}
		if index > 10000 {
			t.Fatal("no key landed in the shard of the first one")
		}
	}
	if shard("first") != nil {
		t.Fatal("the key whose window ends first survived the eviction")
	}
	if result, _ := memory.Take(context.Background(), "first", single, clock.Now()); !result.Allowed {
		t.Fatalf("an evicted key kept its count: %+v", result)
	}
}

type flakyCounter struct {
	next    Counter
	down    atomic.Bool
	stall   atomic.Bool
	calls   atomic.Int64
	refused error
}

func (f *flakyCounter) Take(ctx context.Context, key string, rule Rule, now time.Time) (Result, error) {
	f.calls.Add(1)
	if f.stall.Load() {
		<-ctx.Done()
		return Result{}, ctx.Err()
	}
	if f.down.Load() {
		return Result{}, f.refused
	}
	return f.next.Take(ctx, key, rule, now)
}

func TestStoreOutageFallsBackToABoundedLocalCount(t *testing.T) {
	store := &flakyCounter{next: NewMemory(1024), refused: errors.New("connection refused")}
	wall, clock := newRateClock(), newRateClock()
	first := New(Config{Shared: store, Local: NewMemory(32), Hold: 2 * time.Second, Clock: wall.Now})
	second := New(Config{Shared: store, Local: NewMemory(32), Hold: 2 * time.Second, Clock: wall.Now})
	rule, key := Rule{Limit: 3, Window: time.Minute}, rateKey(t, "203.0.113.9")
	take := func(agent *Guarded) Result {
		return agent.Take(context.Background(), key, rule, clock.Advance(time.Second))
	}
	if result := take(first); !result.Allowed || result.Degraded {
		t.Fatalf("healthy store: %+v", result)
	}

	store.down.Store(true)
	before := store.calls.Load()
	for _, agent := range []*Guarded{first, second} {
		for index := range 3 {
			if result := take(agent); !result.Allowed || !result.Degraded || result.Count != index+1 {
				t.Fatalf("outage, request %d: %+v, want a local slot", index+1, result)
			}
		}
		refused := take(agent)
		if refused.Allowed || !refused.Degraded || refused.RetryAfter <= 0 || refused.RetryAfter > time.Minute {
			t.Fatalf("outage, request over the local limit: %+v", refused)
		}
	}
	if probes := store.calls.Load() - before; probes != 2 {
		t.Fatalf("the store was tried %d times during the hold, want once per agent", probes)
	}
	if stats := first.Stats(); !stats.Degraded || stats.Failures != 1 || stats.Local != 4 || stats.Keys != 1 {
		t.Fatalf("statistics during the outage: %+v", stats)
	}
	for index := range 500 {
		first.Take(context.Background(), rateKey(t, fmt.Sprintf("203.0.113.%d", index)), rule, clock.Now())
	}
	if held := first.Stats().Keys; held > 32 {
		t.Fatalf("%d local keys are held during the outage, the bound is 32", held)
	}

	wall.Advance(2 * time.Second)
	if result := take(first); !result.Degraded {
		t.Fatalf("the store is still down after the hold: %+v", result)
	}
	if first.Stats().Failures != 2 {
		t.Fatalf("the store was not tried again after the hold: %+v", first.Stats())
	}

	store.down.Store(false)
	wall.Advance(2 * time.Second)
	back := take(first)
	if back.Degraded || !back.Allowed || back.Count != 2 {
		t.Fatalf("after recovery: %+v, want the second slot of the shared window", back)
	}
	if first.Stats().Degraded {
		t.Fatal("the agent still reports a degraded counter after recovery")
	}
}

func TestSlowStoreIsCutOff(t *testing.T) {
	store := &flakyCounter{next: NewMemory(64)}
	store.stall.Store(true)
	limiter := New(Config{Shared: store, Timeout: 20 * time.Millisecond, Hold: time.Hour})
	rule, key := Rule{Limit: 1, Window: time.Minute}, rateKey(t, "203.0.113.20")
	started := time.Now()
	result := limiter.Take(context.Background(), key, rule, rateStart)
	if !result.Allowed || !result.Degraded {
		t.Fatalf("stalled store: %+v, want a local slot", result)
	}
	if waited := time.Since(started); waited > 2*time.Second {
		t.Fatalf("the request waited %s for the store", waited)
	}
	if again := limiter.Take(context.Background(), key, rule, rateStart); again.Allowed || !again.Degraded || store.calls.Load() != 1 {
		t.Fatalf("second request: %+v after %d store calls, want a local refusal without a store call", again, store.calls.Load())
	}
}

func TestLocalOnlyLimiterIsNotDegraded(t *testing.T) {
	limiter := New(Config{})
	rule, key := Rule{Limit: 1, Window: time.Minute}, rateKey(t, "203.0.113.30")
	if result := limiter.Take(context.Background(), key, rule, rateStart); !result.Allowed || result.Degraded {
		t.Fatalf("first request: %+v", result)
	}
	if result := limiter.Take(context.Background(), key, rule, rateStart); result.Allowed || result.Degraded {
		t.Fatalf("second request: %+v", result)
	}
	var out strings.Builder
	limiter.WriteMetrics(&out)
	for _, line := range []string{"waf_rate_limit_checks_total{counter=\"local\"} 2\n", "waf_rate_limit_refusals_total 1\n", "waf_rate_limit_degraded 0\n", "waf_rate_limit_local_keys 1\n"} {
		if !strings.Contains(out.String(), line) {
			t.Fatalf("metrics lack %q:\n%s", line, out.String())
		}
	}
}

func TestKeysAreScopedAndBounded(t *testing.T) {
	prefix := Prefix("acme", "prod", "shop", "search-v1")
	if key := Key(prefix, "a", "192.0.2.1"); key != "rl:{acme/prod}:shop|search-v1|a|192.0.2.1" {
		t.Fatalf("key %q", key)
	}
	if Key(Prefix("a/b", "c", "s", "r"), "a", "x") == Key(Prefix("a", "b/c", "s", "r"), "a", "x") {
		t.Fatal("two scopes produced the same key")
	}
	if Key(Prefix("t", "e", "s|r", "x"), "a", "y") == Key(Prefix("t", "e", "s", "r|x"), "a", "y") {
		t.Fatal("two routes produced the same key")
	}
	long := Key(prefix, "s", strings.Repeat("z", 5000))
	if len(long) != len(prefix)+2+64 {
		t.Fatalf("a long subject produced a key of %d bytes", len(long))
	}
	if long == Key(prefix, "s", strings.Repeat("z", 5001)) {
		t.Fatal("two long subjects produced the same key")
	}
}

func TestSecondsRoundsUpInsideTheContractRange(t *testing.T) {
	cases := map[time.Duration]int{
		-time.Second: 1, 0: 1, time.Millisecond: 1, time.Second: 1, time.Second + time.Millisecond: 2,
		90 * time.Second: 90, 24 * time.Hour: 86400, 48 * time.Hour: 86400,
	}
	for wait, want := range cases {
		if got := Seconds(wait); got != want {
			t.Errorf("%s gives %d seconds, want %d", wait, got, want)
		}
	}
}
