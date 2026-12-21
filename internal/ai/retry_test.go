package ai

import (
	"context"
	"errors"
	"testing"
	"time"
)

func fixedJitter(v float64) func() float64 {
	return func() float64 { return v }
}

func TestRetryRecoversFromUnavailable(t *testing.T) {
	clock := newFakeClock()
	calls := 0
	err := Retry(context.Background(), clock, RetryPolicy{MaxAttempts: 4, BaseDelay: 100 * time.Millisecond, MaxDelay: time.Second, Jitter: fixedJitter(1)}, func(ctx context.Context, attempt int) error {
		calls++
		if attempt != calls {
			t.Errorf("attempt number should be %d, got %d", calls, attempt)
		}
		if calls < 3 {
			return &ProviderError{Kind: ErrUnavailable, Status: 503}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("success was expected on the third attempt, error: %v", err)
	}
	if calls != 3 {
		t.Fatalf("3 attempts were expected, %d were made", calls)
	}
	sleeps := clock.slept()
	if len(sleeps) != 2 || sleeps[0] != 100*time.Millisecond || sleeps[1] != 200*time.Millisecond {
		t.Fatalf("exponential backoff should be 100ms and 200ms, got: %v", sleeps)
	}
}

func TestRetryNeverRetriesTerminalErrors(t *testing.T) {
	terminal := []error{
		&ProviderError{Kind: ErrUnauthorized, Status: 401},
		&ProviderError{Kind: ErrPaymentRequired, Status: 402},
		&ProviderError{Kind: ErrBadRequest, Status: 400},
		ErrInvalidResponse,
		ErrBudgetExceeded,
		ErrCircuitOpen,
	}
	for _, want := range terminal {
		clock := newFakeClock()
		calls := 0
		err := Retry(context.Background(), clock, RetryPolicy{MaxAttempts: 5, BaseDelay: time.Millisecond, MaxDelay: time.Second, Jitter: fixedJitter(0.5)}, func(ctx context.Context, attempt int) error {
			calls++
			return want
		})
		if !errors.Is(err, want) {
			t.Fatalf("error %v should be returned unchanged, got: %v", want, err)
		}
		if calls != 1 {
			t.Fatalf("there should be no retry on error %v, %d attempts were made", want, calls)
		}
		if len(clock.slept()) != 0 {
			t.Fatalf("there should be no waiting on error %v", want)
		}
	}
}

func TestRetryHonorsRetryAfterAsFloor(t *testing.T) {
	clock := newFakeClock()
	calls := 0
	err := Retry(context.Background(), clock, RetryPolicy{MaxAttempts: 3, BaseDelay: 50 * time.Millisecond, MaxDelay: time.Second, Jitter: fixedJitter(0)}, func(ctx context.Context, attempt int) error {
		calls++
		if calls == 1 {
			return ErrRateLimited{RetryAfter: 2 * time.Second}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("success was expected on the second attempt: %v", err)
	}
	sleeps := clock.slept()
	if len(sleeps) != 1 || sleeps[0] < 2*time.Second {
		t.Fatalf("Retry-After of 2 seconds should be the floor, waited durations: %v", sleeps)
	}
}

func TestRetryCapsDelayAndAttempts(t *testing.T) {
	clock := newFakeClock()
	calls := 0
	err := Retry(context.Background(), clock, RetryPolicy{MaxAttempts: 6, BaseDelay: 100 * time.Millisecond, MaxDelay: 300 * time.Millisecond, Jitter: fixedJitter(1)}, func(ctx context.Context, attempt int) error {
		calls++
		return ErrUnavailable
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("the last error should be returned, got: %v", err)
	}
	if calls != 6 {
		t.Fatalf("at most 6 attempts should be made, %d were made", calls)
	}
	for _, d := range clock.slept() {
		if d > 300*time.Millisecond {
			t.Fatalf("the 300ms wait cap should not be exceeded, got %s", d)
		}
	}
	if len(clock.slept()) != 5 {
		t.Fatalf("there should be 5 waits between 6 attempts, got %d", len(clock.slept()))
	}
}

func TestRetryJitterSpreadsDelay(t *testing.T) {
	low := newFakeClock()
	high := newFakeClock()
	fail := func(ctx context.Context, attempt int) error { return ErrUnavailable }
	_ = Retry(context.Background(), low, RetryPolicy{MaxAttempts: 2, BaseDelay: 100 * time.Millisecond, MaxDelay: time.Second, Jitter: fixedJitter(0)}, fail)
	_ = Retry(context.Background(), high, RetryPolicy{MaxAttempts: 2, BaseDelay: 100 * time.Millisecond, MaxDelay: time.Second, Jitter: fixedJitter(1)}, fail)
	if low.slept()[0] != 50*time.Millisecond || high.slept()[0] != 100*time.Millisecond {
		t.Fatalf("jitter should spread the wait between half and full, got: %v and %v", low.slept(), high.slept())
	}
}

func TestRetryStopsWhenContextEnds(t *testing.T) {
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	err := Retry(ctx, clock, RetryPolicy{MaxAttempts: 5, BaseDelay: time.Millisecond, MaxDelay: time.Second, Jitter: fixedJitter(1)}, func(ctx context.Context, attempt int) error {
		calls++
		cancel()
		return ErrUnavailable
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled context error should be returned, got: %v", err)
	}
	if calls != 1 {
		t.Fatalf("there should be no new attempt after cancellation, %d attempts were made", calls)
	}
}
