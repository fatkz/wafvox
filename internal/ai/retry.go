package ai

import (
	"context"
	"math/rand/v2"
	"time"
)

type RetryPolicy struct {
	MaxAttempts int
	BaseDelay   time.Duration
	MaxDelay    time.Duration
	Jitter      func() float64
}

func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{MaxAttempts: 3, BaseDelay: 200 * time.Millisecond, MaxDelay: 5 * time.Second}
}

func (p RetryPolicy) delay(attempt int, floor time.Duration) time.Duration {
	base := p.BaseDelay
	if base <= 0 {
		base = 100 * time.Millisecond
	}
	limit := p.MaxDelay
	if limit <= 0 {
		limit = 30 * time.Second
	}
	backoff := base
	for i := 1; i < attempt && backoff < limit; i++ {
		backoff *= 2
	}
	if backoff > limit {
		backoff = limit
	}
	jitter := p.Jitter
	if jitter == nil {
		jitter = rand.Float64
	}
	factor := jitter()
	if factor < 0 {
		factor = 0
	}
	if factor > 1 {
		factor = 1
	}
	half := backoff / 2
	wait := half + time.Duration(factor*float64(backoff-half))
	if floor > 0 {
		return floor + time.Duration(factor*float64(wait))
	}
	return wait
}

func Retry(ctx context.Context, clock Clock, policy RetryPolicy, fn func(ctx context.Context, attempt int) error) error {
	if clock == nil {
		clock = SystemClock()
	}
	attempts := policy.MaxAttempts
	if attempts < 1 {
		attempts = 1
	}
	var last error
	for attempt := 1; attempt <= attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			if last != nil {
				return last
			}
			return err
		}
		last = fn(ctx, attempt)
		if last == nil {
			return nil
		}
		if !Retryable(last) || attempt == attempts {
			return last
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := clock.Sleep(ctx, policy.delay(attempt, RetryAfterOf(last))); err != nil {
			return err
		}
	}
	return last
}
