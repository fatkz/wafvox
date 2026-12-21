package sim

import (
	"errors"
	"time"
)

const (
	PathHook    = "/hook"
	PathHealth  = "/healthz"
	PathControl = "/__sim/hook/"
	PathSlack   = "/chat/slack/"
	PathTeams   = "/chat/teams/"

	ProviderSlack = "slack"
	ProviderTeams = "teams"

	HeaderTimestamp   = "X-Waf-Timestamp"
	HeaderSignature   = "X-Waf-Signature"
	HeaderEvent       = "X-Waf-Event"
	HeaderIdempotency = "Idempotency-Key"
	SignatureScheme   = "v1"

	MaxBodyBytes     = 64 << 10
	MaxRecordedBody  = 16 << 10
	DefaultCapacity  = 200
	MaxCapacity      = 5000
	MaxDelayMillis   = 30000
	MaxKnobCount     = 1000
	MaxQueuedSteps   = 64
	MaxSecretBytes   = 512
	MinSecretBytes   = 16
	MaxLocationBytes = 2048
	DefaultTolerance = 5 * time.Minute

	OutcomeAccepted   = "accepted"
	OutcomeRejected   = "rejected"
	OutcomeFailed     = "failed"
	OutcomeDropped    = "dropped"
	OutcomeRedirected = "redirected"
	OutcomeRefused    = "refused"
	OutcomeTooLarge   = "too_large"
	OutcomeClientGone = "client_gone"

	ReasonNone      = ""
	ReasonNoSecret  = "secret_not_set"
	ReasonMissing   = "signature_missing"
	ReasonMalformed = "signature_malformed"
	ReasonStale     = "timestamp_stale"
	ReasonMismatch  = "signature_mismatch"
	ReasonPayload   = "payload_invalid"
)

var (
	ErrInput       = errors.New("knob body is invalid")
	ErrUnsupported = errors.New("this knob is not supported")
)

type Options struct {
	Secret    string
	Capacity  int
	Tolerance time.Duration
	Now       func() time.Time
}

type Record struct {
	Seq            int64    `json:"seq"`
	ReceivedAt     string   `json:"received_at"`
	Proto          string   `json:"proto"`
	Method         string   `json:"method"`
	Host           string   `json:"host"`
	Path           string   `json:"path"`
	Provider       string   `json:"provider"`
	Event          string   `json:"event"`
	IdempotencyKey string   `json:"idempotency_key"`
	Timestamp      string   `json:"timestamp"`
	Signed         bool     `json:"signed"`
	Verified       bool     `json:"verified"`
	Reason         string   `json:"reason"`
	Duplicate      bool     `json:"duplicate"`
	Status         int      `json:"status"`
	Outcome        string   `json:"outcome"`
	ContentType    string   `json:"content_type"`
	UserAgent      string   `json:"user_agent"`
	HeaderNames    []string `json:"header_names"`
	Bytes          int      `json:"bytes"`
	Body           string   `json:"body"`
	Truncated      bool     `json:"truncated"`
}

type Pending struct {
	Fail     int `json:"fail"`
	Drop     int `json:"drop"`
	Redirect int `json:"redirect"`
	Delay    int `json:"delay"`
	DelayMS  int `json:"delay_ms"`
}

type State struct {
	SecretSet  bool     `json:"secret_set"`
	Received   int      `json:"received"`
	Accepted   int      `json:"accepted"`
	Rejected   int      `json:"rejected"`
	Duplicates int      `json:"duplicates"`
	Failed     int      `json:"failed"`
	Dropped    int      `json:"dropped"`
	Redirected int      `json:"redirected"`
	Pending    Pending  `json:"pending"`
	Recorded   int      `json:"recorded"`
	Discarded  int      `json:"discarded"`
	Deliveries []Record `json:"deliveries"`
}
