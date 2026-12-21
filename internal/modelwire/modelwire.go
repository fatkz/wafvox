package modelwire

import (
	"context"
	"time"

	"wafcore/internal/aisample"
)

const (
	Path       = "/agent/v1/ai/decisions"
	MaxSamples = 8
	MaxBody    = 96 << 10

	StateScored      = "scored"
	StateUnavailable = "unavailable"

	ClassBudget      = "budget"
	ClassRateLimited = "rate_limited"
	ClassTimeout     = "timeout"
	ClassProvider    = "provider"
	ClassInvalid     = "invalid_sample"
	ClassInternal    = "internal"
)

type Request struct {
	RequestID string            `json:"request_id"`
	WaitMS    int64             `json:"wait_ms,omitempty"`
	Samples   []aisample.Sample `json:"samples"`
}

func Remaining(ctx context.Context) int64 {
	deadline, bounded := ctx.Deadline()
	if !bounded {
		return 0
	}
	left := time.Until(deadline).Milliseconds()
	if left < 1 {
		return 1
	}
	return left
}

type Verdict struct {
	ID    string  `json:"id"`
	State string  `json:"state"`
	Score float64 `json:"score"`
	Class string  `json:"class,omitempty"`
}

type Reply struct {
	Refused  string    `json:"refused,omitempty"`
	Provider string    `json:"provider,omitempty"`
	Model    string    `json:"model,omitempty"`
	Verdicts []Verdict `json:"verdicts"`
}
