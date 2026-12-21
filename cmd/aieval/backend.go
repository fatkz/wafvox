package main

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/celeris"
	"wafcore/internal/ai/jev"
	"wafcore/internal/ai/local"
)

const (
	sourceReal      = "real-api"
	sourceSimulated = "simulated-local"
	sourceDouble    = "test-double"
	keyVariable     = "CELERIS_API_KEY"
	providerCeleris = "celeris"
	providerJev     = "jev"
	providerLocal   = "local"
)

var transportFactory = func() http.RoundTripper { return nil }

type backend struct {
	provider        string
	source          string
	client          *celeris.Client
	jev             *jev.Client
	local           *local.Provider
	ledger          *ai.Ledger
	settings        celeris.Settings
	pricesCheckedAt string
	capNanoUSD      int64
	attempts        int
}

type backendTuning struct {
	decision celeris.ModelConfig
	draft    celeris.ModelConfig
	key      string
}

func openLedger(opts options) (*ai.Ledger, int64, error) {
	capNano, err := parseUSD(opts.maxUSD)
	if err != nil {
		return nil, 0, fmt.Errorf("--max-usd is invalid: %w", err)
	}
	if capNano > hardCapNanoUSD {
		return nil, 0, errors.New("--max-usd can be at most 0.90")
	}
	ledger, err := ai.OpenLedger(opts.ledger, ai.BudgetConfig{MonthlyCapNanoUSD: capNano, LifetimeCapNanoUSD: capNano}, nil)
	if err != nil {
		return nil, 0, err
	}
	return ledger, capNano, nil
}

func newBackend(opts options, getenv func(string) string, tuning backendTuning) (*backend, error) {
	ledger, capNano, err := openLedger(opts)
	if err != nil {
		return nil, err
	}
	be := &backend{provider: opts.provider, ledger: ledger, settings: celeris.DefaultSettings(), capNanoUSD: capNano, attempts: 1}
	be.pricesCheckedAt = be.settings.CheckedAt
	switch opts.provider {
	case providerLocal:
		be.source = sourceSimulated
		be.local = local.New()
		return be, nil
	case providerJev:
		return be, be.connectJev(opts, getenv, tuning)
	case providerCeleris:
	default:
		return nil, errors.New("provider must be celeris, jev or local")
	}
	key := tuning.key
	if key == "" {
		key = getenv(keyVariable)
	}
	if key == "" {
		return nil, errors.New(keyVariable + " environment variable is not set; use --provider local for an offline trial")
	}
	transport := transportFactory()
	be.source = sourceReal
	if transport != nil {
		be.source = sourceDouble
	} else if opts.http1 {
		transport = celeris.NewTransport(celeris.TransportConfig{DisableHTTP2: true})
	}
	if tuning.decision.Retry.MaxAttempts < 1 {
		tuning.decision.Retry = ai.DefaultRetryPolicy()
	}
	if tuning.draft.Retry.MaxAttempts < 1 {
		tuning.draft.Retry = ai.RetryPolicy{MaxAttempts: 2, BaseDelay: 500 * time.Millisecond, MaxDelay: 5 * time.Second}
	}
	if tuning.decision.CallTimeout <= 0 {
		tuning.decision.CallTimeout = opts.timeout
	}
	if tuning.decision.MaxConcurrent < 1 {
		tuning.decision.MaxConcurrent = opts.concurrency
	}
	be.attempts = tuning.decision.Retry.MaxAttempts
	if tuning.draft.Retry.MaxAttempts > be.attempts {
		be.attempts = tuning.draft.Retry.MaxAttempts
	}
	client, err := celeris.New(celeris.Config{
		APIKey:        ai.NewSecret(key),
		Ledger:        ledger,
		Settings:      be.settings,
		Transport:     transport,
		AllowDraft:    true,
		AllowDecision: true,
		Draft:         tuning.draft,
		Decision:      tuning.decision,
	})
	if err != nil {
		return nil, err
	}
	be.client = client
	return be, nil
}

func (b *backend) connectJev(opts options, getenv func(string) string, tuning backendTuning) error {
	key, err := jev.KeyFromEnv(getenv)
	if err != nil {
		return fmt.Errorf("%w; jev is an optional benchmark provider, the other providers work without it", err)
	}
	transport := transportFactory()
	b.source = sourceReal
	if transport != nil {
		b.source = sourceDouble
	} else if opts.http1 {
		transport = jev.NewTransport(jev.TransportConfig{DisableHTTP2: true})
	}
	decision := tuning.decision
	if decision.Retry.MaxAttempts < 1 {
		decision.Retry = ai.DefaultRetryPolicy()
	}
	if decision.CallTimeout <= 0 {
		decision.CallTimeout = opts.timeout
	}
	if decision.MaxConcurrent < 1 {
		decision.MaxConcurrent = opts.concurrency
	}
	settings := jev.DefaultSettings()
	client, err := jev.New(jev.Config{
		APIKey:        key,
		Ledger:        b.ledger,
		Settings:      settings,
		Transport:     transport,
		Allow:         true,
		MaxConcurrent: decision.MaxConcurrent,
		MaxQueued:     decision.MaxQueued,
		Burst:         decision.Burst,
		CallTimeout:   decision.CallTimeout,
		Retry:         decision.Retry,
		Breaker:       decision.Breaker,
	})
	if err != nil {
		return err
	}
	b.jev = client
	b.attempts = decision.Retry.MaxAttempts
	b.pricesCheckedAt = settings.CheckedAt
	return nil
}

func (b *backend) classifier() ai.Classifier {
	if b.jev != nil {
		return b.jev
	}
	if b.client != nil {
		return b.client.Classifier()
	}
	return b.local
}

func (b *backend) drafter() ai.Drafter {
	if b.client != nil {
		return b.client.Drafter()
	}
	return b.local
}

func (b *backend) decisionModel() string {
	if b.jev != nil {
		return jev.Model
	}
	if b.client != nil {
		return celeris.ModelDecision
	}
	return local.ModelName
}

func (b *backend) draftModel() string {
	if b.client != nil {
		return celeris.ModelDraft
	}
	return local.ModelName
}

func (b *backend) estimateClassify(req ai.ClassifyRequest) int64 {
	if b.jev != nil {
		estimate, err := b.jev.Estimate(req)
		if err != nil {
			return 0
		}
		return estimate
	}
	if b.client == nil {
		return 0
	}
	estimate, err := b.client.EstimateClassify(req)
	if err != nil {
		return 0
	}
	return estimate
}

func (b *backend) estimateDraft(req ai.DraftRequest) int64 {
	if b.client == nil {
		return 0
	}
	estimate, err := b.client.EstimateDraft(req)
	if err != nil {
		return 0
	}
	return estimate
}

func (b *backend) used() int64 {
	snap, err := b.ledger.Snapshot()
	if err != nil {
		return 0
	}
	return snap.LifetimeUsedNanoUSD
}

func (b *backend) ensureBudget(plannedWorst int64) error {
	if b.client == nil && b.jev == nil {
		return nil
	}
	snap, err := b.ledger.Snapshot()
	if err != nil {
		return err
	}
	return checkPlan(snap.RemainingNanoUSD, plannedWorst*int64(b.attempts))
}

func (b *backend) close() {
	if b.client != nil {
		b.client.CloseIdleConnections()
	}
	if b.jev != nil {
		b.jev.CloseIdleConnections()
	}
}

func sourceLabel(source string) string {
	switch source {
	case sourceReal:
		return "real API"
	case sourceSimulated:
		return "simulation (local provider)"
	default:
		return "test double"
	}
}

func newMasker(policies map[string]Policy) (*ai.Masker, error) {
	fields := map[string]struct{}{}
	for _, policy := range policies {
		fields[policy.Field.Name] = struct{}{}
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	return ai.NewMasker(ai.MaskConfig{AllowedFields: names, MaxRunes: 400})
}

func errorKind(err error) string {
	var limited ai.ErrRateLimited
	switch {
	case err == nil:
		return ""
	case errors.As(err, &limited):
		return "rate_limited"
	case errors.Is(err, ai.ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, ai.ErrPaymentRequired):
		return "payment_required"
	case errors.Is(err, ai.ErrBudgetExceeded):
		return "budget_exceeded"
	case errors.Is(err, ai.ErrCircuitOpen):
		return "circuit_open"
	case errors.Is(err, ai.ErrQueueFull):
		return "queue_full"
	case errors.Is(err, ai.ErrInvalidResponse):
		return "invalid_response"
	case errors.Is(err, ai.ErrBadRequest):
		return "bad_request"
	case errors.Is(err, ai.ErrUnavailable):
		return "unavailable"
	case errors.Is(err, ai.ErrFieldNotAllowed), errors.Is(err, ai.ErrSensitiveField):
		return "masked_out"
	default:
		return "other"
	}
}
