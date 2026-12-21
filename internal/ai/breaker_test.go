package ai

import (
	"errors"
	"testing"
	"time"
)

func TestBreakerOpensAfterConsecutiveFailures(t *testing.T) {
	clock := newFakeClock()
	breaker := NewBreaker(BreakerConfig{FailureThreshold: 3, OpenFor: 30 * time.Second}, clock)
	for range 2 {
		if err := breaker.Allow(); err != nil {
			t.Fatalf("a closed circuit should allow the call: %v", err)
		}
		breaker.Record(ErrUnavailable)
	}
	if breaker.State() != BreakerClosed {
		t.Fatalf("the circuit should stay closed below the threshold, state: %s", breaker.State())
	}
	_ = breaker.Allow()
	breaker.Record(ErrUnavailable)
	if breaker.State() != BreakerOpen {
		t.Fatalf("the circuit should open after 3 consecutive failures, state: %s", breaker.State())
	}
	if err := breaker.Allow(); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("an open circuit should reject the call, result: %v", err)
	}
}

func TestBreakerSuccessResetsFailureCount(t *testing.T) {
	clock := newFakeClock()
	breaker := NewBreaker(BreakerConfig{FailureThreshold: 2, OpenFor: time.Second}, clock)
	_ = breaker.Allow()
	breaker.Record(ErrUnavailable)
	_ = breaker.Allow()
	breaker.Record(nil)
	_ = breaker.Allow()
	breaker.Record(ErrUnavailable)
	if breaker.State() != BreakerClosed {
		t.Fatalf("an intervening success should reset the counter, state: %s", breaker.State())
	}
}

func TestBreakerHalfOpenProbe(t *testing.T) {
	clock := newFakeClock()
	breaker := NewBreaker(BreakerConfig{FailureThreshold: 1, OpenFor: 10 * time.Second}, clock)
	_ = breaker.Allow()
	breaker.Record(ErrUnavailable)
	clock.advance(9 * time.Second)
	if err := breaker.Allow(); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("the call should be rejected before the cooldown elapses, result: %v", err)
	}
	clock.advance(2 * time.Second)
	if err := breaker.Allow(); err != nil {
		t.Fatalf("a single probe call should be allowed once the cooldown elapses: %v", err)
	}
	if breaker.State() != BreakerHalfOpen {
		t.Fatalf("the state should be half-open during the probe, state: %s", breaker.State())
	}
	if err := breaker.Allow(); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("a second concurrent call should be rejected in the half-open state, result: %v", err)
	}
	breaker.Record(ErrUnavailable)
	if breaker.State() != BreakerOpen {
		t.Fatalf("a failed probe should reopen the circuit, state: %s", breaker.State())
	}
	clock.advance(11 * time.Second)
	if err := breaker.Allow(); err != nil {
		t.Fatalf("the second probe call should be allowed: %v", err)
	}
	breaker.Record(nil)
	if breaker.State() != BreakerClosed {
		t.Fatalf("a successful probe should close the circuit, state: %s", breaker.State())
	}
}

func TestBreakerIgnoresCallerErrors(t *testing.T) {
	clock := newFakeClock()
	breaker := NewBreaker(BreakerConfig{FailureThreshold: 1, OpenFor: time.Second}, clock)
	for _, err := range []error{ErrBadRequest, ErrInvalidResponse, ErrBudgetExceeded, ErrRateLimited{RetryAfter: time.Second}} {
		_ = breaker.Allow()
		breaker.Record(err)
	}
	if breaker.State() != BreakerClosed {
		t.Fatalf("errors unrelated to provider reachability should not open the circuit, state: %s", breaker.State())
	}
}
