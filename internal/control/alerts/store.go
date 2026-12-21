package alerts

import (
	"context"
	"errors"
	"time"

	"wafcore/internal/control/core"
)

var (
	ErrNotFound  = errors.New("record was not found in this organisation")
	ErrConflict  = errors.New("record is not in a state that allows the change")
	ErrLimit     = errors.New("organisation holds the largest permitted number of these records")
	ErrRate      = errors.New("action was requested too often")
	ErrDuplicate = errors.New("organisation already holds a record with the same content")
)

type Rule struct {
	ID              string
	Org             string
	Kind            string
	Enabled         bool
	Severity        string
	Thresholds      map[string]float64
	CooldownSeconds int
	ResolveAfter    int
	Channels        []string
	Default         bool
	Revision        int64
	CreatedAt       time.Time
	UpdatedAt       time.Time
	UpdatedBy       string
}

type Alert struct {
	ID          string
	Org         string
	RuleID      string
	Kind        string
	Severity    string
	Key         string
	SiteID      string
	AgentID     string
	State       string
	Resolution  string
	Numbers     map[string]float64
	Codes       map[string]string
	Occurrences int64
	Misses      int
	Notices     int
	FirstSeen   time.Time
	LastSeen    time.Time
	OpenedAt    time.Time
	ResolvedAt  time.Time
	NotifiedAt  time.Time
	MutedUntil  time.Time
	MuteReason  string
	MutedBy     string
}

func (a Alert) Muted(at time.Time) bool {
	return a.MutedUntil.After(at)
}

type Endpoint struct {
	ID                  string
	Org                 string
	Kind                string
	Target              string
	SealedURL           []byte
	URLDigest           []byte
	Enabled             bool
	Sealed              []byte
	SecretVersion       int
	ConsecutiveFailures int
	LastStatusClass     string
	LastDeliveryAt      time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
	UpdatedBy           string
}

type Delivery struct {
	ID            string
	Org           string
	AlertID       string
	RuleID        string
	EndpointID    string
	Channel       string
	Event         string
	Sequence      int
	State         string
	Attempts      int
	StatusClass   string
	ErrorClass    string
	DurationMS    int64
	Recipients    int
	CreatedAt     time.Time
	NextAttemptAt time.Time
	ExpiresAt     time.Time
	FinishedAt    time.Time
}

type Job struct {
	Delivery  Delivery
	OrgName   string
	Target    string
	SealedURL []byte
	Sealed    []byte
	Body      []byte
}

type Attempt struct {
	State         string
	StatusClass   string
	ErrorClass    string
	DurationMS    int64
	At            time.Time
	NextAttemptAt time.Time
	Sweep         bool
}

type FanOut struct {
	QueuePerEndpoint int
	MailPerHour      int
	MailRecipients   int
	MailRoles        []string
	Deadline         time.Duration
}

type Round struct {
	Org    string
	Slot   int64
	At     time.Time
	FanOut FanOut
}

type Snapshot struct {
	Rules []Rule
	Open  []Alert
}

type Notice struct {
	AlertID     string
	RuleID      string
	Event       string
	Sequence    int
	Channels    []string
	Body        []byte
	MailSubject string
	MailBody    string
}

type Changes struct {
	Opened  []Alert
	Updated []Alert
	Notices []Notice
}

type Outcome struct {
	Applied     bool
	Queued      int
	Dropped     int
	Mailed      int
	MailDropped int
}

type Mute struct {
	Until  time.Time
	Reason string
	By     string
}

type AlertFilter struct {
	State    string
	Muted    int
	At       time.Time
	Kind     string
	Severity string
	SiteID   string
	RuleID   string
	After    string
	Limit    int
}

type DeliveryFilter struct {
	AlertID    string
	EndpointID string
	Channel    string
	State      string
	After      string
	Limit      int
}

const LeaseHorizon = time.Hour

type ClaimLimits struct {
	PerOrg       int
	PerOrgTarget int
	PerTarget    int
	MaxAttempts  int
}

type TestStart struct {
	Delivery  Delivery
	Body      []byte
	PerMinute int
	Lease     time.Duration
}

type AuditEntry struct {
	Actor      *core.Actor
	Action     string
	TargetType string
	TargetID   string
	Summary    map[string]any
	Reason     string
}

type Store interface {
	Organisations(ctx context.Context, every bool) ([]string, error)

	Rules(ctx context.Context, org string, now time.Time) ([]Rule, error)
	CreateRule(ctx context.Context, org string, rule Rule, limit int, entry AuditEntry) (Rule, error)
	UpdateRule(ctx context.Context, org, id string, change func(current Rule) (Rule, AuditEntry, error)) (Rule, error)
	DeleteRule(ctx context.Context, org, id string, entry AuditEntry) error

	Evaluate(ctx context.Context, round Round, decide func(snapshot Snapshot) (Changes, error)) (Outcome, error)

	Alerts(ctx context.Context, org string, filter AlertFilter) ([]Alert, error)
	Alert(ctx context.Context, org, id string) (Alert, error)
	SetMute(ctx context.Context, org, id string, mute Mute, entry AuditEntry) (Alert, error)

	Endpoints(ctx context.Context, org string) ([]Endpoint, error)
	Endpoint(ctx context.Context, org, id string) (Endpoint, error)
	CreateEndpoint(ctx context.Context, org string, endpoint Endpoint, limit int, entry AuditEntry) (Endpoint, error)
	UpdateEndpoint(ctx context.Context, org, id string, now time.Time, change func(current Endpoint) (Endpoint, AuditEntry, error)) (Endpoint, error)
	DeleteEndpoint(ctx context.Context, org, id string, entry AuditEntry) error

	StartTest(ctx context.Context, org, endpoint string, start TestStart, entry AuditEntry) (Job, error)
	ClaimDelivery(ctx context.Context, now time.Time, lease time.Duration, limits ClaimLimits) (*Job, error)
	FinishDelivery(ctx context.Context, org, id string, result Attempt) error
	Deliveries(ctx context.Context, org string, filter DeliveryFilter) ([]Delivery, error)

	Purge(ctx context.Context, org string) error
	PurgeDeleted(ctx context.Context) (int64, error)
	Cleanup(ctx context.Context, now time.Time, keep time.Duration) (int64, error)
}
