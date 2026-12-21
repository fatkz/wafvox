package ai

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConcurrencyLimiterNeverExceedsLimit(t *testing.T) {
	limiter := NewConcurrencyLimiter(3)
	var active, peak atomic.Int64
	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := limiter.Acquire(context.Background()); err != nil {
				t.Errorf("permit could not be acquired: %v", err)
				return
			}
			defer limiter.Release()
			now := active.Add(1)
			for {
				old := peak.Load()
				if now <= old || peak.CompareAndSwap(old, now) {
					break
				}
			}
			time.Sleep(2 * time.Millisecond)
			active.Add(-1)
		}()
	}
	wg.Wait()
	if peak.Load() != 3 {
		t.Fatalf("peak concurrent calls should be 3, got %d", peak.Load())
	}
}

func TestConcurrencyLimiterHonorsCancellation(t *testing.T) {
	limiter := NewConcurrencyLimiter(1)
	if err := limiter.Acquire(context.Background()); err != nil {
		t.Fatalf("first permit could not be acquired: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	err := limiter.Acquire(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a full limiter should fail when the deadline expires, result: %v", err)
	}
}

func TestTokenBucketAllowsBurstThenPaces(t *testing.T) {
	clock := newFakeClock()
	bucket := NewTokenBucket(10, 5, clock)
	for range 5 {
		if err := bucket.Wait(context.Background()); err != nil {
			t.Fatalf("a request within the burst allowance should pass without waiting: %v", err)
		}
	}
	if clock.totalSlept() != 0 {
		t.Fatalf("there should be no waiting within the burst allowance, waited %s", clock.totalSlept())
	}
	for range 10 {
		if err := bucket.Wait(context.Background()); err != nil {
			t.Fatalf("rate-limited request failed: %v", err)
		}
	}
	got := clock.totalSlept()
	if got < 990*time.Millisecond || got > 1010*time.Millisecond {
		t.Fatalf("10 extra requests at 10 per second should wait about 1 second, waited %s", got)
	}
}

func TestTokenBucketRefillsOverTime(t *testing.T) {
	clock := newFakeClock()
	bucket := NewTokenBucket(2, 4, clock)
	for range 4 {
		_ = bucket.Wait(context.Background())
	}
	clock.advance(10 * time.Second)
	for range 4 {
		_ = bucket.Wait(context.Background())
	}
	if clock.totalSlept() != 0 {
		t.Fatalf("a refilled bucket should pass 4 requests without waiting, waited %s", clock.totalSlept())
	}
	_ = bucket.Wait(context.Background())
	if clock.totalSlept() == 0 {
		t.Fatalf("the bucket capacity should stay capped at 4, the fifth request should wait")
	}
}

func TestTokenBucketRejectsOversizedAndCancelled(t *testing.T) {
	clock := newFakeClock()
	bucket := NewTokenBucket(1, 2, clock)
	if err := bucket.WaitN(context.Background(), 3); err == nil {
		t.Fatalf("a request larger than the capacity should be rejected")
	}
	_ = bucket.WaitN(context.Background(), 2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := bucket.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting on a cancelled context should fail, result: %v", err)
	}
}

func TestTokenBucketTryTakeNeverWaits(t *testing.T) {
	clock := newFakeClock()
	bucket := NewTokenBucket(1, 2, clock)
	if !bucket.TryTake() || !bucket.TryTake() {
		t.Fatalf("the burst allowance should be available without waiting")
	}
	if bucket.TryTake() {
		t.Fatalf("an empty bucket should refuse instead of waiting")
	}
	if clock.totalSlept() != 0 {
		t.Fatalf("a refused take should not sleep, slept %s", clock.totalSlept())
	}
	clock.advance(time.Second)
	if !bucket.TryTake() || bucket.TryTake() {
		t.Fatalf("one second at one token per second should give back exactly one token")
	}
	if err := bucket.Wait(context.Background()); err != nil || clock.totalSlept() == 0 {
		t.Fatalf("a waiting caller should share the same bucket and wait for the next token, error %v slept %s", err, clock.totalSlept())
	}
}
