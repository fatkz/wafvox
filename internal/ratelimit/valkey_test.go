//go:build valkey

package ratelimit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func rateValkey(t testing.TB) *redis.Client {
	t.Helper()
	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		t.Fatalf("REDIS_ADDR environment variable is not set")
	}
	secret, err := os.ReadFile(filepath.Join(os.Getenv("SECRETS_DIR"), "redis_password"))
	if err != nil {
		t.Fatalf("Valkey password could not be read: %v", err)
	}
	client := redis.NewClient(&redis.Options{Addr: addr, Password: strings.TrimSpace(string(secret))})
	t.Cleanup(func() { client.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatalf("Valkey connection could not be established: %v", err)
	}
	return client
}

func rateSweep(t testing.TB, client *redis.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	iter := client.Scan(ctx, 0, "rl:{ratetest*", 1000).Iterator()
	for iter.Next(ctx) {
		if err := client.Unlink(ctx, iter.Val()).Err(); err != nil {
			t.Fatalf("test key could not be deleted: %v", err)
		}
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("test keys could not be scanned: %v", err)
	}
}

func TestValkeyCounter(t *testing.T) {
	client := rateValkey(t)
	t.Cleanup(func() { rateSweep(t, client) })
	counterSuite(t, func() Counter { return NewStore(client) })
}

func TestValkeyTwoAgentsShareOneCount(t *testing.T) {
	client := rateValkey(t)
	t.Cleanup(func() { rateSweep(t, client) })
	first := New(Config{Shared: NewStore(client), Local: NewMemory(64), Timeout: 5 * time.Second})
	second := New(Config{Shared: NewStore(rateValkey(t)), Local: NewMemory(64), Timeout: 5 * time.Second})
	rule, key, clock := Rule{Limit: 7, Window: 40 * time.Second}, rateKey(t, "198.51.100.40"), newRateClock()
	allowed := 0
	for index := range 20 {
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
		if want := 40*time.Second - time.Duration(index)*time.Second; result.RetryAfter != want {
			t.Fatalf("request %d: retry after %s, want %s", index, result.RetryAfter, want)
		}
	}
	if allowed != 7 {
		t.Fatalf("two agents allowed %d requests, want 7", allowed)
	}
	if first.Stats().Keys != 0 || second.Stats().Keys != 0 || first.Stats().Failures != 0 || second.Stats().Failures != 0 {
		t.Fatalf("the agents fell back to local counts: %+v %+v", first.Stats(), second.Stats())
	}
}

func TestValkeyKeysExpire(t *testing.T) {
	client := rateValkey(t)
	t.Cleanup(func() { rateSweep(t, client) })
	store, key := NewStore(client), rateKey(t, "198.51.100.41")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rateTake(t, store, key, Rule{Limit: 5, Window: time.Hour}, rateStart)
	left, err := client.PTTL(ctx, key).Result()
	if err != nil || left <= 0 || left > time.Hour {
		t.Fatalf("stored key lives for %s (%v), want at most the window", left, err)
	}
	rateTake(t, store, key, Rule{Limit: 5, Window: time.Hour}, rateStart.Add(59*time.Minute))
	left, err = client.PTTL(ctx, key).Result()
	if err != nil || left <= 0 || left > time.Minute {
		t.Fatalf("after 59 minutes the key lives for %s (%v), want at most the rest of the window", left, err)
	}
	short := rateKey(t, "198.51.100.42")
	rateTake(t, store, short, Rule{Limit: 1, Window: time.Second}, rateStart)
	deadline := time.Now().Add(10 * time.Second)
	for {
		held, err := client.Exists(ctx, short).Result()
		if err != nil {
			t.Fatalf("key could not be checked: %v", err)
		}
		if held == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a key outlived its window by more than nine seconds")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestValkeyOutageIsReported(t *testing.T) {
	gone := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { gone.Close() })
	limiter := New(Config{Shared: NewStore(gone), Local: NewMemory(64), Timeout: 500 * time.Millisecond, Hold: time.Hour})
	rule, key := Rule{Limit: 2, Window: time.Minute}, rateKey(t, "198.51.100.43")
	for index := range 2 {
		if result := limiter.Take(context.Background(), key, rule, rateStart); !result.Allowed || !result.Degraded {
			t.Fatalf("request %d without a store: %+v, want a local slot", index+1, result)
		}
	}
	if result := limiter.Take(context.Background(), key, rule, rateStart); result.Allowed || !result.Degraded {
		t.Fatalf("request over the local limit: %+v", result)
	}
	if stats := limiter.Stats(); stats.Failures != 1 || !stats.Degraded || stats.Keys != 1 {
		t.Fatalf("statistics without a store: %+v", stats)
	}
}
