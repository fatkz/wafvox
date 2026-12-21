package review

import (
	"errors"
	"net/http"

	"wafcore/internal/ai/celeris"
	"wafcore/internal/ai/compat"
	"wafcore/internal/ai/local"
	"wafcore/internal/aisample"
)

const (
	ProviderLocal      = local.ProviderName
	ProviderCeleris    = celeris.ProviderName
	ProviderCompatible = compat.ProviderName
)

const (
	StateQueued          = "queued"
	StateReviewing       = "reviewing"
	StateReviewed        = "reviewed"
	StateFailed          = "failed"
	StateExpired         = "expired"
	StateSkippedBudget   = "skipped_budget"
	StateSkippedProvider = "skipped_provider"
)

const (
	ConnectionDisabled        = "disabled"
	ConnectionLocal           = "local"
	ConnectionReady           = "ready"
	ConnectionUnauthorized    = "unauthorized"
	ConnectionPaymentRequired = "payment_required"
	ConnectionRateLimited     = "rate_limited"
	ConnectionUnavailable     = "unavailable"
)

var reviewStates = []string{StateQueued, StateReviewing, StateReviewed, StateFailed, StateExpired, StateSkippedBudget, StateSkippedProvider}

const (
	RecommendationOpen      = "open"
	RecommendationDismissed = "dismissed"
	RecommendationApproved  = "approved"
)

const (
	KindRuleMayBeTooStrict        = "rule_may_be_too_strict"
	KindFieldAcceptsContradiction = "field_accepts_contradicting_values"
)

const (
	FeedbackUseful    = "useful"
	FeedbackNotUseful = "not_useful"
)

const (
	OperationRaiseMaxLength = "raise_max_length"
	ExternalAcknowledgement = "external-calls-accepted"
	ScoreNote               = "A score is the answer of the model to one question about one sampled value. It is not an attack probability and it is not a calibrated confidence."
)

const (
	defaultTimeoutSeconds  = 10
	maxTimeoutSeconds      = 60
	defaultCallsPerMinute  = 60
	defaultIntakePerMinute = 600
	defaultQueue           = 1024
	maxQueue               = 65536
	maxCapNanoUSD          = 1_000_000 * 1_000_000_000
)

func DefaultSettings() Settings {
	return Settings{
		Provider: ProviderLocal,
		Limits:   Limits{TimeoutSeconds: defaultTimeoutSeconds, CallsPerMinute: defaultCallsPerMinute, IntakePerMinute: defaultIntakePerMinute, Queue: defaultQueue},
		Sampling: aisample.Sampling{},
	}
}

type Problem struct {
	Status int
	Code   string
	Extra  map[string]any
}

func (p *Problem) Error() string {
	return p.Code
}

func reject(status int, code string) error {
	return &Problem{Status: status, Code: code}
}

func invalid(code string) error {
	return reject(http.StatusBadRequest, code)
}

func CodeOf(err error) string {
	var known *Problem
	if errors.As(err, &known) {
		return known.Code
	}
	return ""
}
