package ai

import (
	"errors"
	"fmt"
	"time"
)

var (
	ErrUnauthorized     = errors.New("provider rejected the credentials")
	ErrPaymentRequired  = errors.New("provider credit is exhausted")
	ErrUnavailable      = errors.New("provider is unreachable")
	ErrInvalidResponse  = errors.New("provider response could not be validated")
	ErrBadRequest       = errors.New("provider rejected the request")
	ErrBudgetExceeded   = errors.New("spending cap would be exceeded")
	ErrCircuitOpen      = errors.New("circuit breaker is open")
	ErrQueueFull        = errors.New("AI queue is full")
	ErrExternalDisabled = errors.New("external calls are disabled")
	ErrFieldNotAllowed  = errors.New("field is not on the outbound allow list")
	ErrSensitiveField   = errors.New("field carries secret data and cannot be sent out")
	ErrNotSent          = errors.New("call was not sent to the provider")
	ErrTargetRefused    = errors.New("provider address was refused")
)

type ErrRateLimited struct {
	RetryAfter time.Duration
}

func (e ErrRateLimited) Error() string {
	return fmt.Sprintf("provider rate limit exceeded, retry is possible after %s", e.RetryAfter)
}

type ProviderError struct {
	Kind          error
	Status        int
	Code          string
	RequestID     string
	Detail        string
	ChargeUnknown bool
}

func (e *ProviderError) Error() string {
	text := e.Kind.Error()
	if e.Status != 0 {
		text += fmt.Sprintf(" (status %d", e.Status)
		if e.Code != "" {
			text += ", code " + e.Code
		}
		text += ")"
	}
	if e.Detail != "" {
		text += ": " + e.Detail
	}
	return text
}

func (e *ProviderError) Unwrap() error {
	return e.Kind
}

func Retryable(err error) bool {
	if err == nil {
		return false
	}
	var limited ErrRateLimited
	if errors.As(err, &limited) {
		return true
	}
	return errors.Is(err, ErrUnavailable)
}

func RetryAfterOf(err error) time.Duration {
	var limited ErrRateLimited
	if errors.As(err, &limited) {
		return limited.RetryAfter
	}
	return 0
}
