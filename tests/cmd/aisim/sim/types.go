package sim

import (
	"errors"
	"time"
)

const (
	PathDraft      = "/celeris-1/v1/chat/completions"
	PathDecision   = "/celeris-1-decision/v1/systemone"
	PathCompatible = "/compatible/v1/chat/completions"
	PathHealth     = "/healthz"
	PathControl    = "/__sim/ai/"

	ModelDraft      = "celeris-1"
	ModelDecision   = "celeris-1.1-decision"
	ModelCompatible = "sim-compatible-1"

	SchemaScores = "field_review_scores"
	SchemaDraft  = "endpoint_policy_draft"

	EndpointDraft    = "draft"
	EndpointDecision = "decision"
	EndpointOther    = "other"

	EndpointCompatible = "compatible"

	MarkerHostile   = "sim-hostile"
	MarkerUncertain = "sim-uncertain"
	MarkerScore     = "sim-score-"

	ScoreHostile   = 0.97
	ScoreUncertain = 0.5
	ScoreBaseline  = 0.03

	MaxBodyBytes     = 1 << 20
	MaxRecords       = 500
	MaxRecordedBytes = 16 << 20
	MaxDelayMillis   = 30000
	MaxKnobCount     = 1000
	MaxQueuedSteps   = 64
	MaxQuestions     = 32
	MaxTokenOverride = 100_000_000

	ServerTiming       = "processing;dur=7.250"
	ServerTimingMicros = 7250
	RequestIDPrefix    = "sim-req-"
	RedactedKey        = "[redacted]"

	OutcomeAnswered     = "answered"
	OutcomeMalformed    = "malformed"
	OutcomeFailed       = "failed"
	OutcomeUnauthorized = "unauthorized"
	OutcomeRefused      = "refused"
	OutcomeTooLarge     = "too_large"
	OutcomeDropped      = "dropped"
	OutcomeClientGone   = "client_gone"

	KindWrongShape     = "wrong_shape"
	KindOutOfRange     = "out_of_range"
	KindMissingAnswers = "missing_answers"
	KindNotJSON        = "not_json"
	KindSchemaInvalid  = "schema_invalid"
	KindMissingUsage   = "missing_usage"
	KindWrongModel     = "wrong_model"
	KindTruncated      = "truncated"
)

var (
	ErrInput       = errors.New("knob body is invalid")
	ErrUnsupported = errors.New("this knob is not supported")
)

type Options struct {
	Key string
	Now func() time.Time
}

type TokenUsage struct {
	InputTokens  int64 `json:"input_tokens"`
	CachedTokens int64 `json:"cached_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

type TokenOverride struct {
	InputTokens  *int64 `json:"input_tokens,omitempty"`
	CachedTokens *int64 `json:"cached_tokens,omitempty"`
	OutputTokens *int64 `json:"output_tokens,omitempty"`
}

type Record struct {
	Seq          int64              `json:"seq"`
	Endpoint     string             `json:"endpoint"`
	Proto        string             `json:"proto"`
	Method       string             `json:"method"`
	Host         string             `json:"host"`
	Path         string             `json:"path"`
	Query        string             `json:"query"`
	Status       int                `json:"status"`
	Outcome      string             `json:"outcome"`
	RequestID    string             `json:"request_id"`
	KeyPresent   bool               `json:"key_present"`
	KeyMatched   bool               `json:"key_matched"`
	KeyInBody    bool               `json:"key_in_body"`
	KeyInHeaders bool               `json:"key_in_headers"`
	HeaderNames  []string           `json:"header_names"`
	Headers      map[string]string  `json:"headers"`
	Bytes        int                `json:"bytes"`
	Body         string             `json:"body"`
	Usage        TokenUsage         `json:"usage"`
	Scores       map[string]float64 `json:"scores,omitempty"`
}

type Pending struct {
	Fail      int            `json:"fail"`
	Drop      int            `json:"drop"`
	Malformed int            `json:"malformed"`
	DelayMS   map[string]int `json:"delay_ms"`
}

type Rules struct {
	Reviewed       string  `json:"reviewed"`
	FirstQuestion  string  `json:"first_question"`
	Hostile        string  `json:"hostile"`
	HostileScore   float64 `json:"hostile_score"`
	Uncertain      string  `json:"uncertain"`
	UncertainScore float64 `json:"uncertain_score"`
	ScorePrefix    string  `json:"score_prefix"`
	ScoreDivisor   int     `json:"score_divisor"`
	Baseline       float64 `json:"baseline"`
	InputTokens    string  `json:"input_tokens"`
	OutputTokens   string  `json:"output_tokens"`
	Draft          string  `json:"draft"`
}

type State struct {
	Rules        Rules                    `json:"rules"`
	Calls        map[string]int           `json:"calls"`
	Statuses     map[string]map[int]int   `json:"statuses"`
	Authorized   int                      `json:"authorized"`
	Unauthorized int                      `json:"unauthorized"`
	Dropped      int                      `json:"dropped"`
	KeyLeaks     int                      `json:"key_leaks"`
	Tokens       map[string]TokenUsage    `json:"tokens"`
	Overrides    map[string]TokenOverride `json:"overrides"`
	Pending      Pending                  `json:"pending"`
	Recorded     int                      `json:"recorded"`
	RecordedSize int                      `json:"recorded_bytes"`
	Discarded    int                      `json:"discarded"`
	Requests     []Record                 `json:"requests"`
}
