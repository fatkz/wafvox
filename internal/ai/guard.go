package ai

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

type CallSpec struct {
	Model           string
	WorstNanoUSD    int64
	InputTokens     int
	MaxOutputTokens int
}

type GuardConfig struct {
	MaxConcurrent         int
	MaxQueued             int
	RequestsPerMinute     float64
	Burst                 int
	InputTokensPerMinute  float64
	OutputTokensPerMinute float64
	CallTimeout           time.Duration
	Retry                 RetryPolicy
	Breaker               BreakerConfig
	Unmetered             bool
}

type Guard struct {
	cfg      GuardConfig
	ledger   *Ledger
	clock    Clock
	slots    *ConcurrencyLimiter
	requests *TokenBucket
	input    *TokenBucket
	output   *TokenBucket
	breaker  *Breaker
	mu       sync.Mutex
	halted   error
	queued   int
}

func NewGuard(cfg GuardConfig, ledger *Ledger, clock Clock) *Guard {
	if clock == nil {
		clock = SystemClock()
	}
	if cfg.MaxConcurrent < 1 {
		cfg.MaxConcurrent = 1
	}
	if cfg.RequestsPerMinute <= 0 {
		cfg.RequestsPerMinute = 60
	}
	if cfg.Burst < 1 {
		cfg.Burst = 1
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = 10 * time.Second
	}
	guard := &Guard{
		cfg:      cfg,
		ledger:   ledger,
		clock:    clock,
		slots:    NewConcurrencyLimiter(cfg.MaxConcurrent),
		requests: NewTokenBucket(cfg.RequestsPerMinute/60, cfg.Burst, clock),
		breaker:  NewBreaker(cfg.Breaker, clock),
	}
	if cfg.InputTokensPerMinute > 0 {
		guard.input = NewTokenBucket(cfg.InputTokensPerMinute/60, tokenBurst(cfg.InputTokensPerMinute), clock)
	}
	if cfg.OutputTokensPerMinute > 0 {
		guard.output = NewTokenBucket(cfg.OutputTokensPerMinute/60, tokenBurst(cfg.OutputTokensPerMinute), clock)
	}
	return guard
}

func tokenBurst(perMinute float64) int {
	burst := int(perMinute / 4)
	if burst < 1 {
		burst = 1
	}
	return burst
}

func (g *Guard) Halted() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.halted
}

func (g *Guard) Resume() {
	g.mu.Lock()
	g.halted = nil
	g.mu.Unlock()
}

func (g *Guard) Queued() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.queued
}

func (g *Guard) BreakerState() BreakerState {
	return g.breaker.State()
}

func (g *Guard) halt(kind error) {
	g.mu.Lock()
	g.halted = kind
	g.mu.Unlock()
}

func (g *Guard) haltedError() error {
	if kind := g.Halted(); kind != nil {
		return &ProviderError{Kind: kind, Detail: "provider connection is halted"}
	}
	return nil
}

type sendGateKey struct{}

func WithSendGate(ctx context.Context, gate func() bool) context.Context {
	return context.WithValue(ctx, sendGateKey{}, gate)
}

func EnterSend(ctx context.Context) bool {
	gate, gated := ctx.Value(sendGateKey{}).(func() bool)
	if !gated {
		return true
	}
	return ctx.Err() == nil && gate()
}

func (g *Guard) acquire(ctx context.Context) error {
	select {
	case g.slots.slots <- struct{}{}:
		return nil
	default:
	}
	g.mu.Lock()
	if g.cfg.MaxQueued > 0 && g.queued >= g.cfg.MaxQueued {
		g.mu.Unlock()
		return ErrQueueFull
	}
	g.queued++
	g.mu.Unlock()
	err := g.slots.Acquire(ctx)
	g.mu.Lock()
	g.queued--
	g.mu.Unlock()
	return err
}

func waitTokens(ctx context.Context, bucket *TokenBucket, n int) error {
	if bucket == nil || n <= 0 {
		return nil
	}
	if limit := int(bucket.capacity); n > limit {
		n = limit
	}
	return bucket.WaitN(ctx, n)
}

func (g *Guard) Do(ctx context.Context, spec CallSpec, call func(ctx context.Context) (Usage, error)) (Usage, error) {
	if err := ctx.Err(); err != nil {
		return Usage{}, fmt.Errorf("job deadline has passed: %w", err)
	}
	if err := g.haltedError(); err != nil {
		return Usage{}, err
	}
	if g.ledger == nil && !g.cfg.Unmetered {
		return Usage{}, fmt.Errorf("%w: spending ledger is not configured", ErrBudgetExceeded)
	}
	if spec.Model == "" || spec.WorstNanoUSD <= 0 {
		return Usage{}, errors.New("a call requires a model and a worst-case cost")
	}
	if err := g.acquire(ctx); err != nil {
		return Usage{}, err
	}
	defer g.slots.Release()
	var usage Usage
	attempts := 0
	err := Retry(ctx, g.clock, g.cfg.Retry, func(ctx context.Context, attempt int) error {
		attempts = attempt
		var err error
		usage, err = g.attempt(ctx, spec, call)
		return err
	})
	usage.Attempts = attempts
	return usage, err
}

type booking struct {
	ledger *Ledger
}

func (g *Guard) booking() booking {
	return booking{ledger: g.ledger}
}

func (b booking) reserve(spec CallSpec) (Reservation, error) {
	if b.ledger == nil {
		return Reservation{}, nil
	}
	return b.ledger.Reserve(spec.Model, spec.WorstNanoUSD)
}

func (b booking) release(reservation Reservation) {
	if b.ledger != nil {
		_ = b.ledger.Release(reservation)
	}
}

func (b booking) commit(reservation Reservation, usage Usage) error {
	if b.ledger == nil {
		return nil
	}
	return b.ledger.Commit(reservation, usage)
}

func (b booking) worst(reservation Reservation) {
	if b.ledger != nil {
		_ = b.ledger.CommitWorstCase(reservation)
	}
}

func (g *Guard) attempt(ctx context.Context, spec CallSpec, call func(ctx context.Context) (Usage, error)) (Usage, error) {
	if err := g.haltedError(); err != nil {
		return Usage{}, err
	}
	if err := g.requests.Wait(ctx); err != nil {
		return Usage{}, err
	}
	if err := waitTokens(ctx, g.input, spec.InputTokens); err != nil {
		return Usage{}, err
	}
	if err := waitTokens(ctx, g.output, spec.MaxOutputTokens); err != nil {
		return Usage{}, err
	}
	books := g.booking()
	reservation, err := books.reserve(spec)
	if err != nil {
		return Usage{}, err
	}
	if err := g.breaker.Allow(); err != nil {
		books.release(reservation)
		return Usage{}, err
	}
	if !EnterSend(ctx) {
		books.release(reservation)
		g.breaker.Record(ErrNotSent)
		return Usage{}, ErrNotSent
	}
	callCtx, cancel := context.WithTimeout(ctx, g.cfg.CallTimeout)
	usage, callErr := call(callCtx)
	timedOut := callCtx.Err() != nil && ctx.Err() == nil
	cancel()
	if usage.Model == "" {
		usage.Model = spec.Model
	}
	if callErr != nil && timedOut && !errors.Is(callErr, ErrUnavailable) {
		callErr = &ProviderError{Kind: ErrUnavailable, Detail: "call timed out", ChargeUnknown: true}
	}
	g.breaker.Record(callErr)
	billed := usage.InputTokens > 0 || usage.OutputTokens > 0 || usage.CostNanoUSD > 0
	var providerErr *ProviderError
	switch {
	case callErr == nil || billed:
		if err := books.commit(reservation, usage); err != nil && callErr == nil {
			return usage, err
		}
	case errors.As(callErr, &providerErr) && providerErr.Status >= 400 && !providerErr.ChargeUnknown:
		books.release(reservation)
	default:
		books.worst(reservation)
	}
	if errors.Is(callErr, ErrUnauthorized) {
		g.halt(ErrUnauthorized)
	}
	if errors.Is(callErr, ErrPaymentRequired) {
		g.halt(ErrPaymentRequired)
	}
	return usage, callErr
}
