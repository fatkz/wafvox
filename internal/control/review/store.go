package review

import (
	"context"
	"errors"
	"time"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

var (
	ErrNotFound       = errors.New("record was not found in this organisation")
	ErrConflict       = errors.New("record is not in a state that allows the change")
	ErrBusy           = errors.New("record is being changed by another request")
	ErrBudgetExceeded = errors.New("monthly spending cap would be exceeded")
)

type Limits struct {
	TimeoutSeconds  int `json:"timeout_seconds"`
	CallsPerMinute  int `json:"calls_per_minute"`
	IntakePerMinute int `json:"intake_per_minute"`
	Queue           int `json:"queue"`
}

type Settings struct {
	Provider           string
	ExternalCalls      bool
	PrivacyConfirmed   bool
	PrivacyConfirmedBy string
	PrivacyConfirmedAt time.Time
	DraftAssist        bool
	TrafficReview      bool
	MonthlyCapNanoUSD  int64
	Sampling           aisample.Sampling
	Limits             Limits
	Revision           int64
	UpdatedBy          string
	UpdatedAt          time.Time
}

type Connection struct {
	Kind            string
	Incarnation     int64
	Address         string
	DecisionModel   string
	DraftModel      string
	InputPriceNano  int64
	OutputPriceNano int64
	SealedKey       []byte
	KeyUpdatedAt    time.Time
	KeyUpdatedBy    string
	Revision        int64
	UpdatedAt       time.Time
	UpdatedBy       string
}

type Health struct {
	State          string
	Halted         bool
	KeyID          string
	PausedUntil    time.Time
	LastErrorClass string
	LastErrorAt    time.Time
}

type Review struct {
	Org               string
	ID                string
	SiteID            string
	AgentID           string
	Sample            aisample.Sample
	ReceivedAt        time.Time
	State             string
	Attempts          int
	Scores            map[string]float64
	Provider          string
	Model             string
	InputTokens       int64
	CachedInputTokens int64
	OutputTokens      int64
	CostNanoUSD       int64
	LatencyMS         int64
	ErrorClass        string
	FinishedAt        time.Time
}

type Outcome struct {
	State             string
	Scores            map[string]float64
	Provider          string
	Model             string
	InputTokens       int64
	CachedInputTokens int64
	OutputTokens      int64
	CostNanoUSD       int64
	LatencyMS         int64
	ErrorClass        string
	FinishedAt        time.Time
}

type Queued struct {
	SiteID  string
	AgentID string
	Sample  aisample.Sample
}

type IntakeLimits struct {
	Queue     int
	PerMinute int
}

type IntakeResult struct {
	Accepted      int
	Duplicates    int
	DroppedQueue  int
	DroppedMinute int
}

type ReviewFilter struct {
	State string
	After string
	Limit int
}

type GroupKey struct {
	SiteID   string
	RouteID  string
	Location string
	Field    string
	Trigger  string
	Provider string
	Model    string
}

type Budget struct {
	Month               string
	SpentNanoUSD        int64
	UnreconciledNanoUSD int64
	ReservedNanoUSD     int64
}

func (b Budget) Used() int64 {
	return b.SpentNanoUSD + b.UnreconciledNanoUSD + b.ReservedNanoUSD
}

type RecommendationKey struct {
	SiteID   string `json:"site_id"`
	RouteID  string `json:"route_id"`
	Location string `json:"location"`
	Field    string `json:"field"`
	Kind     string `json:"kind"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

type Evaluation struct {
	Question        string    `json:"question"`
	Reviews         int       `json:"reviews"`
	Agreeing        int       `json:"agreeing"`
	SharePercent    int       `json:"share_percent"`
	MeanScore       float64   `json:"mean_score"`
	MinScore        float64   `json:"min_score"`
	MaxScore        float64   `json:"max_score"`
	ScoreBound      float64   `json:"score_bound"`
	MinReviews      int       `json:"min_reviews"`
	MinSharePercent int       `json:"min_share_percent"`
	WindowStart     time.Time `json:"window_start"`
	WindowEnd       time.Time `json:"window_end"`
}

type Example struct {
	SampleID  string  `json:"sample_id"`
	Excerpt   string  `json:"excerpt"`
	Score     float64 `json:"score"`
	Truncated bool    `json:"truncated"`
}

type Proposal struct {
	Operation      string `json:"operation"`
	SiteID         string `json:"site_id"`
	RouteID        string `json:"route_id"`
	Location       string `json:"location"`
	Field          string `json:"field"`
	MaxLength      int    `json:"max_length"`
	ObservedReason string `json:"observed_reason"`
}

type Feedback struct {
	Verdict string    `json:"verdict"`
	Note    string    `json:"note"`
	By      string    `json:"by"`
	At      time.Time `json:"at"`
}

type Recommendation struct {
	ID               string
	Org              string
	Key              RecommendationKey
	Method           string
	Route            string
	ModelVersion     string
	Evaluation       Evaluation
	Examples         []Example
	Proposal         *Proposal
	NoProposalReason string
	State            string
	Feedback         *Feedback
	CreatedAt        time.Time
	UpdatedAt        time.Time
	DecidedBy        string
	DecidedAt        time.Time
	DecisionNote     string
	DraftRevision    int64
}

type RecommendationFilter struct {
	State string
	After string
	Limit int
}

type Decision struct {
	State string
	By    string
	At    time.Time
	Note  string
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
	Settings(ctx context.Context, org string) (Settings, error)
	UpdateSettings(ctx context.Context, org string, change func(current Settings) (Settings, AuditEntry, error)) (Settings, error)

	Connection(ctx context.Context, org, kind string) (Connection, bool, error)
	Connections(ctx context.Context, org string) ([]Connection, error)
	SaveConnection(ctx context.Context, org, kind string, change func(current Connection, found bool) (Connection, AuditEntry, error)) (Connection, error)
	DeleteConnection(ctx context.Context, org, kind string, entry AuditEntry) (bool, error)

	Health(ctx context.Context, org string) (Health, error)
	SetHealth(ctx context.Context, org string, health Health) error

	Enqueue(ctx context.Context, org string, batch []Queued, limits IntakeLimits, now time.Time) (IntakeResult, error)
	Claim(ctx context.Context, now time.Time, lease time.Duration, skip []string) (*Review, error)
	Requeue(ctx context.Context, org, id string) error
	Postpone(ctx context.Context, org, id string) error
	Finish(ctx context.Context, org, id string, outcome Outcome) error
	Reviews(ctx context.Context, org string, filter ReviewFilter) ([]Review, error)
	Group(ctx context.Context, org string, key GroupKey, since time.Time, limit int) ([]Review, error)
	Counts(ctx context.Context, org string) (map[string]int, error)

	Reserve(ctx context.Context, org, month string, amount, limit int64, now time.Time, ttl time.Duration) (string, error)
	Settle(ctx context.Context, org, reservation string, spent, unreconciled int64) error
	Release(ctx context.Context, org, reservation string) error
	Budget(ctx context.Context, org, month string, now time.Time) (Budget, error)

	RecommendationCutoff(ctx context.Context, org string, key RecommendationKey) (time.Time, error)
	UpsertOpenRecommendation(ctx context.Context, org string, rec Recommendation) (Recommendation, error)
	Recommendations(ctx context.Context, org string, filter RecommendationFilter) ([]Recommendation, error)
	Recommendation(ctx context.Context, org, id string) (Recommendation, error)
	DecideRecommendation(ctx context.Context, org, id string, decision Decision, entry AuditEntry, apply func(rec Recommendation) (int64, error)) (Recommendation, error)
	RecommendationFeedback(ctx context.Context, org, id string, feedback Feedback, entry AuditEntry) (Recommendation, error)

	Audit(ctx context.Context, org string, entry AuditEntry) error
}
