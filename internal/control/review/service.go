package review

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/celeris"
	"wafcore/internal/ai/local"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/ids"
)

var ErrProposalNotApplicable = errors.New("proposed change does not apply to the current policy draft")

func KeyFingerprint(key ai.Secret) string {
	if key.Empty() {
		return ""
	}
	sum := sha256.Sum256([]byte("wafcore-ai-key-fingerprint\x00" + key.Reveal()))
	return hex.EncodeToString(sum[:8])
}

var _ External = (*celeris.Client)(nil)

type External interface {
	Classifier() ai.Classifier
	EstimateClassify(req ai.ClassifyRequest) (int64, error)
	Drafter() ai.Drafter
	EstimateDraft(req ai.DraftRequest) (int64, error)
}

type DraftEditor interface {
	Apply(ctx context.Context, actor *core.Actor, change Proposal) (int64, error)
}

type Gate interface {
	Org(permission string, next core.Handler) http.HandlerFunc
	OrgWide(permission string, next core.Handler) http.HandlerFunc
	Agent(next core.AgentHandler) http.HandlerFunc
	Fresh(w http.ResponseWriter, actor *core.Actor) bool
}

type Thresholds struct {
	Window           time.Duration
	MinReviews       int
	MinSharePercent  int
	PlausibleAtMost  float64
	ContradictsFrom  float64
	MaxExamples      int
	MaxGroup         int
	MaxProposedRunes int
}

func DefaultThresholds() Thresholds {
	return Thresholds{Window: 7 * 24 * time.Hour, MinReviews: 5, MinSharePercent: 60, PlausibleAtMost: 0.2, ContradictsFrom: 0.8, MaxExamples: 3, MaxGroup: 500, MaxProposedRunes: 8192}
}

type Deps struct {
	Store          Store
	Clock          ai.Clock
	Local          ai.Classifier
	External       External
	KeyID          string
	Drafts         DraftEditor
	Logger         *slog.Logger
	Questions      []ai.Question
	Thresholds     Thresholds
	Retry          ai.RetryPolicy
	Breaker        ai.BreakerConfig
	Expiry         time.Duration
	Lease          time.Duration
	Poll           time.Duration
	Pause          time.Duration
	ReservationTTL time.Duration
	NewID          func(prefix string) string
	Resume         func()
	MaxCalls       int
	SealKey        []byte
	Outbound       *Outbound
	Connect        Connector
	PanelForbidden bool
}

type Service struct {
	store         Store
	clock         ai.Clock
	local         ai.Classifier
	fallback      *backend
	breakerConfig ai.BreakerConfig
	sealer        *sealer
	outbound      *Outbound
	connect       Connector
	forbidden     bool
	links         *links
	shared        sync.Map
	cooling       *cooling
	claiming      sync.Mutex
	drafts        DraftEditor
	logger        *slog.Logger
	questions     []ai.Question
	thresholds    Thresholds
	retry         ai.RetryPolicy
	expiry        time.Duration
	lease         time.Duration
	poll          time.Duration
	pause         time.Duration
	reserveTTL    time.Duration
	newID         func(prefix string) string
	rates         *rates
	maxCalls      int
	healthMu      *locks
	flights       *flights
	streaks       *streaks
}

func New(deps Deps) (*Service, error) {
	if deps.Store == nil {
		return nil, errors.New("review store is required")
	}
	if deps.Clock == nil {
		deps.Clock = ai.SystemClock()
	}
	if deps.Local == nil {
		deps.Local = local.New()
	}
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.DiscardHandler)
	}
	if len(deps.Questions) == 0 {
		deps.Questions = ai.DefaultQuestions()
	}
	if err := ai.ValidateQuestions(deps.Questions); err != nil {
		return nil, err
	}
	defaults := DefaultThresholds()
	if deps.Thresholds.Window <= 0 {
		deps.Thresholds.Window = defaults.Window
	}
	if deps.Thresholds.MinReviews < 1 {
		deps.Thresholds.MinReviews = defaults.MinReviews
	}
	if deps.Thresholds.MinSharePercent < 1 || deps.Thresholds.MinSharePercent > 100 {
		deps.Thresholds.MinSharePercent = defaults.MinSharePercent
	}
	if deps.Thresholds.PlausibleAtMost <= 0 || deps.Thresholds.PlausibleAtMost >= 1 {
		deps.Thresholds.PlausibleAtMost = defaults.PlausibleAtMost
	}
	if deps.Thresholds.ContradictsFrom <= 0 || deps.Thresholds.ContradictsFrom >= 1 {
		deps.Thresholds.ContradictsFrom = defaults.ContradictsFrom
	}
	if deps.Thresholds.PlausibleAtMost >= deps.Thresholds.ContradictsFrom {
		return nil, errors.New("recommendation score bounds overlap")
	}
	if deps.Thresholds.MaxExamples < 1 || deps.Thresholds.MaxExamples > defaults.MaxExamples {
		deps.Thresholds.MaxExamples = defaults.MaxExamples
	}
	if deps.Thresholds.MaxGroup < deps.Thresholds.MinReviews {
		deps.Thresholds.MaxGroup = max(defaults.MaxGroup, deps.Thresholds.MinReviews)
	}
	if deps.Thresholds.MaxProposedRunes < 1 {
		deps.Thresholds.MaxProposedRunes = defaults.MaxProposedRunes
	}
	if deps.Retry.MaxAttempts < 1 {
		deps.Retry = ai.DefaultRetryPolicy()
	}
	if deps.Breaker.FailureThreshold < 1 {
		deps.Breaker = ai.BreakerConfig{FailureThreshold: 5, OpenFor: 30 * time.Second}
	}
	if deps.Expiry <= 0 {
		deps.Expiry = 15 * time.Minute
	}
	if deps.Lease <= 0 {
		deps.Lease = 2 * time.Minute
	}
	if deps.Poll <= 0 {
		deps.Poll = 2 * time.Second
	}
	if deps.Pause <= 0 {
		deps.Pause = deps.Breaker.OpenFor
	}
	if deps.Pause <= 0 {
		deps.Pause = 30 * time.Second
	}
	if deps.ReservationTTL <= 0 {
		deps.ReservationTTL = 15 * time.Minute
	}
	if deps.NewID == nil {
		deps.NewID = ids.New
	}
	if deps.MaxCalls < 1 {
		deps.MaxCalls = celeris.Config{}.DecisionRequestsPerMinute()
	}
	fallback := absent(ProviderCeleris)
	if deps.External != nil {
		fallback = &backend{provider: ProviderCeleris, external: deps.External, keyID: deps.KeyID, breaker: ai.NewBreaker(deps.Breaker, deps.Clock), resume: deps.Resume}
	}
	var sealed *sealer
	if deps.SealKey != nil {
		made, err := newSealer(deps.SealKey)
		if err != nil {
			return nil, err
		}
		sealed = made
	}
	return &Service{
		store: deps.Store, clock: deps.Clock, local: deps.Local, fallback: fallback, breakerConfig: deps.Breaker, sealer: sealed, outbound: deps.Outbound, connect: deps.Connect,
		forbidden: deps.PanelForbidden,
		links:     &links{held: map[string]link{}}, cooling: &cooling{until: map[string]time.Time{}}, drafts: deps.Drafts, logger: deps.Logger,
		questions: deps.Questions, thresholds: deps.Thresholds, retry: deps.Retry,
		expiry: deps.Expiry, lease: deps.Lease, poll: deps.Poll, pause: deps.Pause, reserveTTL: deps.ReservationTTL, newID: deps.NewID, rates: newRates(deps.Clock),
		maxCalls: deps.MaxCalls, healthMu: &locks{held: map[string]*sync.Mutex{}}, flights: &flights{active: map[string]int{}}, streaks: &streaks{bound: map[string]int{}},
	}, nil
}

type locks struct {
	mu   sync.Mutex
	held map[string]*sync.Mutex
}

func (l *locks) of(org string) *sync.Mutex {
	l.mu.Lock()
	defer l.mu.Unlock()
	lock := l.held[org]
	if lock == nil {
		lock = &sync.Mutex{}
		l.held[org] = lock
	}
	return lock
}

type flights struct {
	mu     sync.Mutex
	active map[string]int
}

func (f *flights) enter(org string, limit int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active[org] >= limit {
		return false
	}
	f.active[org]++
	return true
}

func (f *flights) leave(org string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active[org] <= 1 {
		delete(f.active, org)
		return
	}
	f.active[org]--
}

func (s *Service) rate(settings Settings) int {
	return max(min(settings.Limits.CallsPerMinute, s.maxCalls), 1)
}

type rate struct {
	limit  int
	bucket *ai.TokenBucket
}

type rates struct {
	mu      sync.Mutex
	clock   ai.Clock
	buckets map[string]*rate
}

func newRates(clock ai.Clock) *rates {
	return &rates{clock: clock, buckets: map[string]*rate{}}
}

func (r *rates) bucket(org string, perMinute int) *ai.TokenBucket {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.buckets[org]
	if entry == nil || entry.limit != perMinute {
		entry = &rate{limit: perMinute, bucket: ai.NewTokenBucket(float64(perMinute)/60, max(1, perMinute/10), r.clock)}
		r.buckets[org] = entry
	}
	return entry.bucket
}

func (r *rates) wait(ctx context.Context, org string, perMinute int) error {
	return r.bucket(org, perMinute).Wait(ctx)
}

func (r *rates) take(org string, perMinute int) bool {
	return r.bucket(org, perMinute).TryTake()
}

func (r *rates) delay(org string, perMinute int) time.Duration {
	return r.bucket(org, perMinute).TakeOrDelay()
}

type cooling struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (c *cooling) rest(org string, until time.Time) {
	c.mu.Lock()
	c.until[org] = until
	c.mu.Unlock()
}

func (c *cooling) resting(now time.Time) ([]string, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.until) == 0 {
		return nil, 0
	}
	out := make([]string, 0, len(c.until))
	shortest := time.Duration(0)
	for org, until := range c.until {
		left := until.Sub(now)
		if left <= 0 {
			delete(c.until, org)
			continue
		}
		if shortest == 0 || left < shortest {
			shortest = left
		}
		out = append(out, org)
	}
	return out, shortest
}

type SettingsInput struct {
	Provider         *string            `json:"provider"`
	ExternalCalls    *bool              `json:"external_calls"`
	Acknowledgement  *string            `json:"acknowledgement"`
	PrivacyConfirmed *bool              `json:"privacy_confirmed"`
	DraftAssist      *bool              `json:"draft_assist"`
	TrafficReview    *bool              `json:"traffic_review"`
	MonthlyCap       *string            `json:"monthly_cap"`
	Sampling         *aisample.Sampling `json:"sampling"`
	Limits           *Limits            `json:"limits"`
}

type SettingsView struct {
	Provider                string            `json:"provider"`
	ExternalCalls           bool              `json:"external_calls"`
	PrivacyConfirmed        bool              `json:"privacy_confirmed"`
	PrivacyConfirmedBy      *string           `json:"privacy_confirmed_by"`
	PrivacyConfirmedAt      *string           `json:"privacy_confirmed_at"`
	PrivacyBasis            string            `json:"privacy_basis"`
	DraftAssist             bool              `json:"draft_assist"`
	TrafficReview           bool              `json:"traffic_review"`
	MonthlyCap              string            `json:"monthly_cap"`
	Sampling                aisample.Sampling `json:"sampling"`
	Limits                  Limits            `json:"limits"`
	KeyInstalled            bool              `json:"key_installed"`
	RequiredAcknowledgement string            `json:"required_acknowledgement"`
	Revision                int64             `json:"revision"`
	UpdatedBy               *string           `json:"updated_by"`
	UpdatedAt               *string           `json:"updated_at"`
}

type StatusView struct {
	Provider       string         `json:"provider"`
	KeyInstalled   bool           `json:"key_installed"`
	Connection     string         `json:"connection"`
	Month          string         `json:"month"`
	Spent          string         `json:"spent"`
	Unreconciled   string         `json:"unreconciled"`
	Reserved       string         `json:"reserved"`
	Cap            string         `json:"cap"`
	QueueDepth     int            `json:"queue_depth"`
	Reviews        map[string]int `json:"reviews"`
	LastErrorClass *string        `json:"last_error_class"`
	LastErrorAt    *string        `json:"last_error_at"`
	PausedUntil    *string        `json:"paused_until"`
}

type Rejection struct {
	Index int    `json:"index"`
	ID    string `json:"id,omitempty"`
	Code  string `json:"code"`
}

type IntakeReply struct {
	Accepted           int               `json:"accepted"`
	Duplicates         int               `json:"duplicates"`
	Dropped            int               `json:"dropped"`
	DroppedQueueFull   int               `json:"dropped_queue_full"`
	DroppedRateLimited int               `json:"dropped_rate_limited"`
	Rejected           []Rejection       `json:"rejected"`
	Refused            string            `json:"refused"`
	Sampling           aisample.Sampling `json:"sampling"`
}

type UsageView struct {
	InputTokens       int64 `json:"input_tokens"`
	CachedInputTokens int64 `json:"cached_input_tokens"`
	OutputTokens      int64 `json:"output_tokens"`
}

type SampleView struct {
	ID            string             `json:"id"`
	SiteID        string             `json:"site_id"`
	RouteID       string             `json:"route_id"`
	PolicyVersion string             `json:"policy_version"`
	Trigger       string             `json:"trigger"`
	At            string             `json:"at"`
	ReceivedAt    string             `json:"received_at"`
	Field         aisample.Field     `json:"field"`
	Excerpt       string             `json:"excerpt"`
	Redactions    int                `json:"redactions"`
	Truncated     bool               `json:"truncated"`
	Outline       aisample.Outline   `json:"outline"`
	State         string             `json:"state"`
	Scores        map[string]float64 `json:"scores"`
	Provider      string             `json:"provider"`
	Model         string             `json:"model"`
	Usage         UsageView          `json:"usage"`
	Cost          string             `json:"cost"`
	LatencyMS     int64              `json:"latency_ms"`
	ErrorClass    string             `json:"error_class"`
	FinishedAt    *string            `json:"finished_at"`
}

type SampleQuery struct {
	State string
	After string
	Limit int
}

type SamplePage struct {
	Items []SampleView `json:"items"`
	Next  *string      `json:"next"`
	Note  string       `json:"note"`
}

type ModelView struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	Version  string `json:"version"`
}

type ProposedChange struct {
	Available bool      `json:"available"`
	Change    *Proposal `json:"change"`
	Reason    string    `json:"reason"`
}

type FeedbackView struct {
	Verdict string `json:"verdict"`
	Note    string `json:"note"`
	By      string `json:"by"`
	At      string `json:"at"`
}

type RecommendationView struct {
	ID             string         `json:"id"`
	Kind           string         `json:"kind"`
	SiteID         string         `json:"site_id"`
	RouteID        string         `json:"route_id"`
	Method         string         `json:"method"`
	Route          string         `json:"route"`
	Location       string         `json:"location"`
	Field          string         `json:"field"`
	Model          ModelView      `json:"model"`
	Evaluation     Evaluation     `json:"evaluation"`
	Examples       []Example      `json:"examples"`
	ProposedChange ProposedChange `json:"proposed_change"`
	State          string         `json:"state"`
	Feedback       *FeedbackView  `json:"feedback"`
	CreatedAt      string         `json:"created_at"`
	UpdatedAt      string         `json:"updated_at"`
	DecidedBy      *string        `json:"decided_by"`
	DecidedAt      *string        `json:"decided_at"`
	DecisionNote   string         `json:"decision_note"`
	DraftRevision  *int64         `json:"draft_revision"`
	ScoreNote      string         `json:"score_note"`
}

type RecommendationQuery struct {
	State string
	After string
	Limit int
}

type RecommendationPage struct {
	Items []RecommendationView `json:"items"`
	Next  *string              `json:"next"`
	Note  string               `json:"note"`
}

type FeedbackInput struct {
	Verdict string
	Note    string
}

type TestResult struct {
	Provider   string             `json:"provider"`
	Model      string             `json:"model"`
	Outcome    string             `json:"outcome"`
	Connection string             `json:"connection"`
	Scores     map[string]float64 `json:"scores"`
	Cost       string             `json:"cost"`
	LatencyMS  int64              `json:"latency_ms"`
	Note       string             `json:"note"`
}
