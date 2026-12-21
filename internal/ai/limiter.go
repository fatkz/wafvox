package ai

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

type ConcurrencyLimiter struct {
	slots chan struct{}
}

func NewConcurrencyLimiter(n int) *ConcurrencyLimiter {
	if n < 1 {
		n = 1
	}
	return &ConcurrencyLimiter{slots: make(chan struct{}, n)}
}

func (l *ConcurrencyLimiter) Acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case l.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *ConcurrencyLimiter) Release() {
	select {
	case <-l.slots:
	default:
	}
}

type TokenBucket struct {
	mu        sync.Mutex
	clock     Clock
	perSecond float64
	capacity  float64
	tokens    float64
	updated   time.Time
}

func NewTokenBucket(perSecond float64, burst int, clock Clock) *TokenBucket {
	if clock == nil {
		clock = SystemClock()
	}
	if burst < 1 {
		burst = 1
	}
	if perSecond <= 0 {
		perSecond = 1
	}
	return &TokenBucket{clock: clock, perSecond: perSecond, capacity: float64(burst), tokens: float64(burst), updated: clock.Now()}
}

func (b *TokenBucket) Wait(ctx context.Context) error {
	return b.WaitN(ctx, 1)
}

func (b *TokenBucket) WaitN(ctx context.Context, n int) error {
	if n <= 0 {
		return ctx.Err()
	}
	need := float64(n)
	if need > b.capacity {
		return errors.New("request exceeds the rate limiter capacity")
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		wait := b.take(need)
		if wait == 0 {
			return nil
		}
		if err := b.clock.Sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func (b *TokenBucket) TryTake() bool {
	return b.take(1) == 0
}

func (b *TokenBucket) TakeOrDelay() time.Duration {
	return b.take(1)
}

func (b *TokenBucket) take(need float64) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock.Now()
	elapsed := now.Sub(b.updated).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(b.capacity, b.tokens+elapsed*b.perSecond)
		b.updated = now
	}
	if b.tokens+1e-9 >= need {
		b.tokens -= need
		if b.tokens < 0 {
			b.tokens = 0
		}
		return 0
	}
	missing := need - b.tokens
	wait := time.Duration(math.Ceil(missing / b.perSecond * float64(time.Second)))
	if wait < time.Microsecond {
		wait = time.Microsecond
	}
	return wait
}
