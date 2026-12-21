package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testGuard(t *testing.T, capNano int64, cfg GuardConfig) (*Guard, *Ledger, *fakeClock) {
	t.Helper()
	clock := newFakeClock()
	ledger := openTestLedger(t, filepath.Join(t.TempDir(), "spend.json"), BudgetConfig{MonthlyCapNanoUSD: capNano}, clock)
	if cfg.MaxConcurrent == 0 {
		cfg.MaxConcurrent = 4
	}
	if cfg.RequestsPerMinute == 0 {
		cfg.RequestsPerMinute = 6000
		cfg.Burst = 100
	}
	if cfg.CallTimeout == 0 {
		cfg.CallTimeout = time.Second
	}
	if cfg.Retry.MaxAttempts == 0 {
		cfg.Retry = RetryPolicy{MaxAttempts: 3, BaseDelay: time.Millisecond, MaxDelay: 10 * time.Millisecond, Jitter: fixedJitter(1)}
	}
	if cfg.Breaker.FailureThreshold == 0 {
		cfg.Breaker = BreakerConfig{FailureThreshold: 50, OpenFor: time.Minute}
	}
	return NewGuard(cfg, ledger, clock), ledger, clock
}

func TestGuardCommitsActualUsage(t *testing.T) {
	guard, ledger, _ := testGuard(t, 10_000, GuardConfig{})
	usage, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 900}, func(ctx context.Context) (Usage, error) {
		return Usage{Model: "m", InputTokens: 50, CostNanoUSD: 120}, nil
	})
	if err != nil {
		t.Fatalf("the call should succeed: %v", err)
	}
	if usage.CostNanoUSD != 120 || usage.Attempts != 1 {
		t.Fatalf("usage should be 120 with a single attempt, got %+v", usage)
	}
	snap, _ := ledger.Snapshot()
	if snap.MonthUsedNanoUSD != 120 || snap.ReservedNanoUSD != 0 {
		t.Fatalf("the ledger should record the actual usage, got %+v", snap)
	}
}

func TestGuardRefusesCallOverBudgetWithoutInvoking(t *testing.T) {
	guard, _, _ := testGuard(t, 100, GuardConfig{})
	called := false
	_, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 101}, func(ctx context.Context) (Usage, error) {
		called = true
		return Usage{}, nil
	})
	if !errors.Is(err, ErrBudgetExceeded) || called {
		t.Fatalf("a call over budget should be rejected before reaching the provider, error %v called %v", err, called)
	}
}

func TestGuardNilLedgerRefuses(t *testing.T) {
	guard := NewGuard(GuardConfig{MaxConcurrent: 1, RequestsPerMinute: 60, Burst: 1, CallTimeout: time.Second, Retry: RetryPolicy{MaxAttempts: 1}}, nil, newFakeClock())
	_, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 1}, func(ctx context.Context) (Usage, error) {
		t.Fatalf("no call should be made without a ledger")
		return Usage{}, nil
	})
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("an external call should be rejected without a ledger, result: %v", err)
	}
}

func TestGuardRetriesUnavailableThenSucceeds(t *testing.T) {
	guard, ledger, _ := testGuard(t, 10_000, GuardConfig{})
	calls := 0
	usage, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 500}, func(ctx context.Context) (Usage, error) {
		calls++
		if calls < 3 {
			return Usage{}, &ProviderError{Kind: ErrUnavailable, Status: 502}
		}
		return Usage{Model: "m", CostNanoUSD: 80}, nil
	})
	if err != nil || calls != 3 || usage.Attempts != 3 {
		t.Fatalf("the third attempt should succeed after two 5xx responses, error %v attempts %d usage %+v", err, calls, usage)
	}
	snap, _ := ledger.Snapshot()
	if snap.MonthUsedNanoUSD != 80 || snap.ReservedNanoUSD != 0 {
		t.Fatalf("unbilled 5xx attempts should not be written to the ledger, got %+v", snap)
	}
}

func TestGuardHaltsOnUnauthorizedAndPaymentRequired(t *testing.T) {
	for _, kind := range []error{ErrUnauthorized, ErrPaymentRequired} {
		guard, ledger, _ := testGuard(t, 10_000, GuardConfig{})
		calls := 0
		call := func(ctx context.Context) (Usage, error) {
			calls++
			return Usage{}, &ProviderError{Kind: kind, Status: 401}
		}
		if _, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 10}, call); !errors.Is(err, kind) {
			t.Fatalf("error %v should be returned, got: %v", kind, err)
		}
		if _, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 10}, call); !errors.Is(err, kind) {
			t.Fatalf("a halted guard should return the same error, got: %v", err)
		}
		if calls != 1 {
			t.Fatalf("no new call should reach the provider after %v, %d calls were made", kind, calls)
		}
		if !errors.Is(guard.Halted(), kind) {
			t.Fatalf("the guard should report why it was halted, got: %v", guard.Halted())
		}
		guard.Resume()
		if guard.Halted() != nil {
			t.Fatalf("a resumed guard should not appear halted")
		}
		snap, _ := ledger.Snapshot()
		if snap.MonthUsedNanoUSD != 0 || snap.ReservedNanoUSD != 0 {
			t.Fatalf("a rejected call should not record spending, got %+v", snap)
		}
	}
}

func TestGuardTimeoutCommitsWorstCase(t *testing.T) {
	clock := newFakeClock()
	ledger := openTestLedger(t, filepath.Join(t.TempDir(), "spend.json"), BudgetConfig{MonthlyCapNanoUSD: 10_000}, clock)
	guard := NewGuard(GuardConfig{MaxConcurrent: 1, RequestsPerMinute: 6000, Burst: 10, CallTimeout: 20 * time.Millisecond, Retry: RetryPolicy{MaxAttempts: 1}, Breaker: BreakerConfig{FailureThreshold: 5, OpenFor: time.Minute}}, ledger, clock)
	_, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 700}, func(ctx context.Context) (Usage, error) {
		<-ctx.Done()
		return Usage{}, ctx.Err()
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a timeout should be returned as an unavailability error, got: %v", err)
	}
	snap, _ := ledger.Snapshot()
	if snap.MonthUsedNanoUSD != 700 || snap.Models["m"].UnreconciledRequests != 1 {
		t.Fatalf("a call with an unknown outcome should be recorded at the worst-case amount, got %+v", snap)
	}
}

func TestGuardDropsExpiredWork(t *testing.T) {
	guard, _, _ := testGuard(t, 10_000, GuardConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	_, err := guard.Do(ctx, CallSpec{Model: "m", WorstNanoUSD: 10}, func(ctx context.Context) (Usage, error) {
		called = true
		return Usage{}, nil
	})
	if err == nil || called {
		t.Fatalf("an expired job should not be sent to the provider, error %v called %v", err, called)
	}
}

func TestGuardBreakerOpensAndBlocks(t *testing.T) {
	guard, _, clock := testGuard(t, 1_000_000, GuardConfig{Retry: RetryPolicy{MaxAttempts: 1}, Breaker: BreakerConfig{FailureThreshold: 2, OpenFor: 30 * time.Second}})
	calls := 0
	fail := func(ctx context.Context) (Usage, error) {
		calls++
		return Usage{}, &ProviderError{Kind: ErrUnavailable, Status: 503}
	}
	for range 2 {
		_, _ = guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 1}, fail)
	}
	if _, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 1}, fail); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("the circuit breaker should reject the call after the threshold, result: %v", err)
	}
	if calls != 2 {
		t.Fatalf("no call should reach the provider while the circuit is open, %d calls were made", calls)
	}
	clock.advance(31 * time.Second)
	if _, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 1}, func(ctx context.Context) (Usage, error) {
		return Usage{CostNanoUSD: 1}, nil
	}); err != nil {
		t.Fatalf("the probe call should succeed after the cooldown: %v", err)
	}
}

func TestGuardQueueLimit(t *testing.T) {
	guard, _, _ := testGuard(t, 1_000_000, GuardConfig{MaxConcurrent: 1, MaxQueued: 1})
	release := make(chan struct{})
	started := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 1}, func(ctx context.Context) (Usage, error) {
			close(started)
			<-release
			return Usage{CostNanoUSD: 1}, nil
		})
	}()
	<-started
	queued := make(chan error, 1)
	go func() {
		_, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 1}, func(ctx context.Context) (Usage, error) {
			return Usage{CostNanoUSD: 1}, nil
		})
		queued <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for guard.Queued() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	_, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 1}, func(ctx context.Context) (Usage, error) {
		return Usage{CostNanoUSD: 1}, nil
	})
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("the job should be rejected once the queue limit is exceeded, result: %v", err)
	}
	close(release)
	wg.Wait()
	if err := <-queued; err != nil {
		t.Fatalf("the queued job should complete when its turn comes: %v", err)
	}
}

func TestGuardBilledFailureCommitsReportedUsage(t *testing.T) {
	guard, ledger, _ := testGuard(t, 10_000, GuardConfig{})
	_, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 900}, func(ctx context.Context) (Usage, error) {
		return Usage{Model: "m", InputTokens: 10, CostNanoUSD: 33}, ErrInvalidResponse
	})
	if !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("a validation error should be returned, got: %v", err)
	}
	snap, _ := ledger.Snapshot()
	if snap.MonthUsedNanoUSD != 33 {
		t.Fatalf("a billed faulty response should be written to the ledger, got %+v", snap)
	}
}

func TestSecretNeverPrints(t *testing.T) {
	secret := NewSecret("ck_test_SUPERSECRET_0123456789")
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	logger.Info("probe", "key", secret, "wrapped", struct{ K Secret }{secret})
	encoded, _ := json.Marshal(map[string]any{"key": secret})
	outputs := []string{
		fmt.Sprint(secret), fmt.Sprintf("%v %+v %#v %s %q %x", secret, secret, secret, secret, secret, secret),
		fmt.Sprintf("%v", &secret), logs.String(), string(encoded),
		fmt.Sprintf("%v %+v %#v", struct{ hidden Secret }{secret}, struct{ hidden Secret }{secret}, struct{ hidden *Secret }{&secret}),
		secret.Redact("first ck_test_SUPERSECRET_0123456789 then ck_test_SUPERSECRET_0123456789"),
	}
	for _, out := range outputs {
		if strings.Contains(out, "SUPERSECRET") || strings.Contains(strings.ToLower(out), "5355504552") {
			t.Fatalf("the secret value should not leak into the output: %s", out)
		}
	}
	if secret.Reveal() != "ck_test_SUPERSECRET_0123456789" || secret.Empty() || !NewSecret("").Empty() {
		t.Fatalf("the secret value should be readable only through the explicit call")
	}
}

func TestSendGateDecidesWhetherACallLeaves(t *testing.T) {
	guard, ledger, clock := testGuard(t, 10_000, GuardConfig{Retry: RetryPolicy{MaxAttempts: 1}, Breaker: BreakerConfig{FailureThreshold: 1, OpenFor: 30 * time.Second}})
	asked, called := 0, 0
	closed := WithSendGate(context.Background(), func() bool {
		asked++
		return false
	})
	_, err := guard.Do(closed, CallSpec{Model: "m", WorstNanoUSD: 700}, func(ctx context.Context) (Usage, error) {
		called++
		return Usage{CostNanoUSD: 1}, nil
	})
	if !errors.Is(err, ErrNotSent) || asked != 1 || called != 0 {
		t.Fatalf("a closed gate should keep the call from the provider, error %v asked %d called %d", err, asked, called)
	}
	if Retryable(err) {
		t.Fatalf("a call that was not sent should not be retried")
	}
	snap, _ := ledger.Snapshot()
	if snap.MonthUsedNanoUSD != 0 || snap.ReservedNanoUSD != 0 {
		t.Fatalf("a call that was not sent should leave nothing on the ledger, got %+v", snap)
	}
	if guard.BreakerState() != BreakerClosed {
		t.Fatalf("a call that was not sent should not count on the circuit breaker, state %s", guard.BreakerState())
	}
	open := WithSendGate(context.Background(), func() bool {
		asked++
		return true
	})
	usage, err := guard.Do(open, CallSpec{Model: "m", WorstNanoUSD: 700}, func(ctx context.Context) (Usage, error) {
		called++
		return Usage{CostNanoUSD: 120}, nil
	})
	if err != nil || usage.CostNanoUSD != 120 || asked != 2 || called != 1 {
		t.Fatalf("an open gate should let the call through once, error %v asked %d called %d", err, asked, called)
	}
	if _, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 1}, func(ctx context.Context) (Usage, error) {
		return Usage{}, &ProviderError{Kind: ErrUnavailable, Status: 503}
	}); !errors.Is(err, ErrUnavailable) || guard.BreakerState() != BreakerOpen {
		t.Fatalf("a failed call without a gate should open the circuit as before, error %v state %s", err, guard.BreakerState())
	}
	clock.advance(31 * time.Second)
	if _, err := guard.Do(closed, CallSpec{Model: "m", WorstNanoUSD: 1}, func(ctx context.Context) (Usage, error) {
		called++
		return Usage{}, nil
	}); !errors.Is(err, ErrNotSent) || called != 1 {
		t.Fatalf("a closed gate should hold back the probe call, error %v called %d", err, called)
	}
	if _, err := guard.Do(context.Background(), CallSpec{Model: "m", WorstNanoUSD: 1}, func(ctx context.Context) (Usage, error) {
		return Usage{CostNanoUSD: 1}, nil
	}); err != nil || guard.BreakerState() != BreakerClosed {
		t.Fatalf("a probe that was not sent should leave the probe slot free for the next call, error %v state %s", err, guard.BreakerState())
	}
}

func TestSendGateIsAskedForEveryAttemptAndNeverAfterTheDeadline(t *testing.T) {
	guard, _, _ := testGuard(t, 10_000, GuardConfig{})
	asked, called := 0, 0
	gated := WithSendGate(context.Background(), func() bool {
		asked++
		return true
	})
	_, err := guard.Do(gated, CallSpec{Model: "m", WorstNanoUSD: 10}, func(ctx context.Context) (Usage, error) {
		called++
		if called < 3 {
			return Usage{}, &ProviderError{Kind: ErrUnavailable, Status: 503}
		}
		return Usage{CostNanoUSD: 1}, nil
	})
	if err != nil || asked != 3 || called != 3 {
		t.Fatalf("every attempt should pass the gate, error %v asked %d called %d", err, asked, called)
	}
	if !EnterSend(context.Background()) {
		t.Fatalf("a context without a gate should always be allowed to send")
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	if !EnterSend(done) {
		t.Fatalf("a context without a gate should keep the behaviour it had before, also when it is cancelled")
	}
	late, stop := context.WithCancel(gated)
	stop()
	if EnterSend(late) || asked != 3 {
		t.Fatalf("a gated call whose context has ended should not be sent and the gate should not be asked, asked %d", asked)
	}
}
