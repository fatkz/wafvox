package alerts

import (
	"context"
	"errors"
	"net/http"
	"time"
)

const (
	KindAgentSilent      = "agent_silent"
	KindAgentCertificate = "agent_certificate_expiring"
	KindTrafficSurge     = "traffic_surge"
	KindRefusalSeries    = "refusal_series"
	KindUsageGap         = "usage_gap"
	KindUsageConflict    = "usage_conflict"
	KindUsageStorage     = "usage_storage_full"
	KindUsageEpoch       = "usage_epoch_change"
	KindEventsDropped    = "events_dropped"
	KindSpendCap         = "spend_cap"
	KindTaskBacklog      = "task_backlog"
	KindRestrictionStuck = "restriction_stuck"
	KindRefusalDisputed  = "refusal_disputed"
	KindTaskOwnerless    = "task_ownerless"
	KindResponseWithheld = "response_withheld"
)

const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

const (
	StateFiring   = "firing"
	StateResolved = "resolved"
)

const (
	ResolutionRecovered    = "recovered"
	ResolutionRuleDisabled = "rule_disabled"
)

const (
	ChannelInApp   = "in_app"
	ChannelWebhook = "webhook"
	ChannelSlack   = "slack"
	ChannelTeams   = "teams"
	ChannelEmail   = "email"
)

const (
	EventFiring   = "firing"
	EventResolved = "resolved"
	EventTest     = "test"
)

const (
	DeliveryQueued    = "queued"
	DeliverySending   = "sending"
	DeliveryDelivered = "delivered"
	DeliveryFailed    = "failed"
	DeliveryDropped   = "dropped"
	DeliveryExpired   = "expired"
)

const (
	ErrorTargetRefused   = "target_refused"
	ErrorRedirectRefused = "redirect_refused"
	ErrorTimeout         = "timeout"
	ErrorConnection      = "connection_failed"
	ErrorStatus          = "status_refused"
	ErrorQueueFull       = "queue_full"
	ErrorMailRate        = "mail_rate"
	ErrorNoRecipients    = "no_recipients"
	ErrorEndpointOff     = "endpoint_disabled"
	ErrorSecret          = "secret_unreadable"
	ErrorDeadline        = "deadline"
	ErrorLeaseLost       = "lease_lost"
	ErrorMessage         = "message_unreadable"
)

const (
	ViewOpen      = "open"
	ViewMuted     = "muted"
	ViewRecovered = "recovered"
)

var (
	severities = []string{SeverityInfo, SeverityWarning, SeverityCritical}
	channels   = []string{ChannelInApp, ChannelWebhook, ChannelSlack, ChannelTeams, ChannelEmail}
)

type Finding struct {
	Key       string
	Kind      string
	Severity  string
	SiteID    string
	AgentID   string
	Numbers   map[string]float64
	Codes     map[string]string
	FirstSeen time.Time
	LastSeen  time.Time
}

type Source interface {
	Findings(ctx context.Context, org string, at time.Time) ([]Finding, error)
}

type SourceFunc func(ctx context.Context, org string, at time.Time) ([]Finding, error)

func (f SourceFunc) Findings(ctx context.Context, org string, at time.Time) ([]Finding, error) {
	return f(ctx, org, at)
}

type Feed struct {
	Name   string
	Kinds  []string
	Source Source
}

func Adapt[T any](name string, kinds []string, fetch func(ctx context.Context, org string, at time.Time) ([]T, error), convert func(T) Finding) Feed {
	return Feed{Name: name, Kinds: append([]string(nil), kinds...), Source: SourceFunc(func(ctx context.Context, org string, at time.Time) ([]Finding, error) {
		items, err := fetch(ctx, org, at)
		if err != nil {
			return nil, err
		}
		out := make([]Finding, 0, len(items))
		for _, item := range items {
			out = append(out, convert(item))
		}
		return out, nil
	})}
}

func Whole(numbers map[string]int64) map[string]float64 {
	out := make(map[string]float64, len(numbers))
	for name, value := range numbers {
		out[name] = float64(value)
	}
	return out
}

type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

type systemClock struct{}

func (systemClock) Now() time.Time {
	return time.Now()
}

func (systemClock) Sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type Problem struct {
	Status int
	Code   string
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
