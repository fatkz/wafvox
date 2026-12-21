package usage

import (
	"time"

	"wafcore/internal/usagewire"
)

type LatencyView struct {
	Count  uint64   `json:"count"`
	MeanMS float64  `json:"mean_ms"`
	P50MS  float64  `json:"p50_ms"`
	P95MS  float64  `json:"p95_ms"`
	P99MS  float64  `json:"p99_ms"`
	Cells  []uint64 `json:"cells,omitempty"`
}

type TotalsView struct {
	Requests uint64 `json:"requests"`
	Blocked  uint64 `json:"blocked"`
	usagewire.Counts
	OriginAttempts uint64      `json:"origin_attempts"`
	Decisions      uint64      `json:"decisions"`
	DroppedEvents  uint64      `json:"dropped_events"`
	DroppedSamples uint64      `json:"dropped_samples"`
	Records        uint64      `json:"records"`
	Engine         LatencyView `json:"engine"`
	Total          LatencyView `json:"total"`
	Upstream       LatencyView `json:"upstream"`
}

type BucketView struct {
	Start string `json:"start"`
	TotalsView
}

type SiteView struct {
	SiteID string `json:"site_id"`
	TotalsView
}

type SummaryQuery struct {
	Site        string
	Environment string
	Period      string
	Granularity string
	From        time.Time
	To          time.Time
}

type SummaryView struct {
	From           string       `json:"from"`
	To             string       `json:"to"`
	Granularity    string       `json:"granularity"`
	SiteID         *string      `json:"site_id"`
	Totals         TotalsView   `json:"totals"`
	Buckets        []BucketView `json:"buckets"`
	Sites          []SiteView   `json:"sites"`
	MinuteDataFrom string       `json:"minute_data_from"`
	OpenGaps       int          `json:"open_gaps"`
	Settled        bool         `json:"settled"`
	Complete       bool         `json:"complete"`
}

type RoutesQuery struct {
	Site        string
	Environment string
	From        time.Time
	To          time.Time
	Limit       int
}

type RouteView struct {
	SiteID   string `json:"site_id"`
	RouteID  string `json:"route_id"`
	Requests uint64 `json:"requests"`
	Blocked  uint64 `json:"blocked"`
	usagewire.Counts
	OriginAttempts uint64 `json:"origin_attempts"`
}

type RoutesView struct {
	From      string      `json:"from"`
	To        string      `json:"to"`
	SiteID    *string     `json:"site_id"`
	Items     []RouteView `json:"items"`
	Truncated bool        `json:"truncated"`
}

type GapsQuery struct {
	Site        string
	Environment string
	Agent       string
}

type GapView struct {
	From         uint64  `json:"from"`
	To           uint64  `json:"to"`
	Missing      uint64  `json:"missing"`
	OpenedAt     string  `json:"opened_at"`
	AfterMinute  *string `json:"after_minute"`
	BeforeMinute string  `json:"before_minute"`
	Repairable   bool    `json:"repairable"`
}

type StreamView struct {
	AgentID       string    `json:"agent_id"`
	SiteID        string    `json:"site_id"`
	Epoch         string    `json:"epoch"`
	Contiguous    uint64    `json:"contiguous"`
	Highest       uint64    `json:"highest"`
	Missing       uint64    `json:"missing"`
	OpenGaps      int       `json:"open_gaps"`
	Records       uint64    `json:"records"`
	FirstSeen     string    `json:"first_seen"`
	LastSeen      string    `json:"last_seen"`
	FirstMinute   string    `json:"first_minute"`
	LastMinute    string    `json:"last_minute"`
	Gaps          []GapView `json:"gaps"`
	GapsTruncated bool      `json:"gaps_truncated"`
}

type EpochChangeView struct {
	AgentID            string `json:"agent_id"`
	SiteID             string `json:"site_id"`
	PreviousEpoch      string `json:"previous_epoch"`
	Epoch              string `json:"epoch"`
	PreviousContiguous uint64 `json:"previous_contiguous"`
	PreviousHighest    uint64 `json:"previous_highest"`
	PreviousMissing    uint64 `json:"previous_missing"`
	PreviousLastMinute string `json:"previous_last_minute"`
	FirstMinute        string `json:"first_minute"`
	DetectedAt         string `json:"detected_at"`
	PossibleLoss       bool   `json:"possible_loss"`
}

type ConflictView struct {
	AgentID  string `json:"agent_id"`
	SiteID   string `json:"site_id"`
	Epoch    string `json:"epoch"`
	Seq      uint64 `json:"seq"`
	Minute   string `json:"minute"`
	FirstAt  string `json:"first_at"`
	LastAt   string `json:"last_at"`
	Attempts int    `json:"attempts"`
}

type GapsView struct {
	Streams      []StreamView      `json:"streams"`
	EpochChanges []EpochChangeView `json:"epoch_changes"`
	Conflicts    []ConflictView    `json:"conflicts"`
	Truncated    bool              `json:"truncated"`
}

type OriginFigures struct {
	Requests uint64 `json:"requests"`
}

type ReconcileInput struct {
	Site   string
	From   time.Time
	To     time.Time
	Origin *OriginFigures
}

type EventsView struct {
	BlockedValidation  uint64 `json:"blocked_validation"`
	BlockedSecurity    uint64 `json:"blocked_security"`
	BlockedPolicy      uint64 `json:"blocked_policy"`
	BlockedRestriction uint64 `json:"blocked_restriction"`
	Blocked            uint64 `json:"blocked"`
}

type Check struct {
	Class      string `json:"class"`
	Source     string `json:"source"`
	Ledger     uint64 `json:"ledger"`
	Reference  uint64 `json:"reference"`
	Difference int64  `json:"difference"`
	Accounted  bool   `json:"accounted"`
}

type Cause struct {
	Code     string `json:"code"`
	Count    uint64 `json:"count"`
	Blocking bool   `json:"blocking"`
}

type Verdict struct {
	Verdict     string         `json:"verdict"`
	SiteID      string         `json:"site_id"`
	From        string         `json:"from"`
	To          string         `json:"to"`
	EvaluatedAt string         `json:"evaluated_at"`
	Ledger      TotalsView     `json:"ledger"`
	Events      EventsView     `json:"events"`
	Origin      *OriginFigures `json:"origin"`
	Checks      []Check        `json:"checks"`
	Differences []Check        `json:"differences"`
	Causes      []Cause        `json:"causes"`
}

func (v Verdict) Cause(code string) (Cause, bool) {
	for _, cause := range v.Causes {
		if cause.Code == code {
			return cause, true
		}
	}
	return Cause{}, false
}

type Bound struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

type RetentionBounds struct {
	EventDays   Bound `json:"event_days"`
	MinuteDays  Bound `json:"minute_days"`
	SummaryDays Bound `json:"summary_days"`
}

type RetentionInput struct {
	EventDays   *int `json:"event_days"`
	MinuteDays  *int `json:"minute_days"`
	SummaryDays *int `json:"summary_days"`
}

type RetentionView struct {
	EventDays   int             `json:"event_days"`
	MinuteDays  int             `json:"minute_days"`
	SummaryDays int             `json:"summary_days"`
	Bounds      RetentionBounds `json:"bounds"`
	Revision    int64           `json:"revision"`
	UpdatedBy   *string         `json:"updated_by"`
	UpdatedAt   *string         `json:"updated_at"`
}

const (
	TrafficSource     = "usage_ledger"
	StageInspection   = "local_inspection"
	StageOrigin       = "origin_wait"
	StageTotal        = "total"
	DefaultReasons    = 10
	MaxReasons        = 50
	MaxTrafficRange   = MaxDayRange
	trafficMinuteSpan = 3 * time.Hour
	trafficHourSpan   = 8 * Day
)

type TrafficQuery struct {
	Site        string
	Environment string
	Step        string
	From        time.Time
	To          time.Time
	Limit       int
}

type Percentiles struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
}

type TrafficSummaryView struct {
	From                string      `json:"from"`
	To                  string      `json:"to"`
	Source              string      `json:"source"`
	SamplingRate        float64     `json:"sampling_rate"`
	RequestsPerSecond   float64     `json:"requests_per_second"`
	Requests            uint64      `json:"requests"`
	Allowed             uint64      `json:"allowed"`
	Blocked             uint64      `json:"blocked"`
	WouldBlock          uint64      `json:"would_block"`
	ValidationRejected  uint64      `json:"validation_rejected"`
	SecurityRejected    uint64      `json:"security_rejected"`
	PolicyRejected      uint64      `json:"policy_rejected"`
	RestrictionRejected uint64      `json:"restriction_rejected"`
	Unavailable         uint64      `json:"unavailable"`
	OriginErrors        uint64      `json:"origin_errors"`
	LatencyMS           Percentiles `json:"latency_ms"`
	LatencySamples      uint64      `json:"latency_samples"`
	OpenGaps            int         `json:"open_gaps"`
	Complete            bool        `json:"complete"`
	GeneratedAt         string      `json:"generated_at"`
}

type TrafficPointView struct {
	At                  string `json:"at"`
	Allowed             uint64 `json:"allowed"`
	Blocked             uint64 `json:"blocked"`
	WouldBlock          uint64 `json:"would_block"`
	Unavailable         uint64 `json:"unavailable"`
	RestrictionRejected uint64 `json:"restriction_rejected"`
}

type TrafficSeriesView struct {
	StepSeconds  int                `json:"step_seconds"`
	Unit         string             `json:"unit"`
	Source       string             `json:"source"`
	SamplingRate float64            `json:"sampling_rate"`
	From         string             `json:"from"`
	To           string             `json:"to"`
	Points       []TrafficPointView `json:"points"`
}

type LatencyPointView struct {
	At      string  `json:"at"`
	P50     float64 `json:"p50"`
	P95     float64 `json:"p95"`
	P99     float64 `json:"p99"`
	Samples uint64  `json:"samples"`
}

type LatencyStageView struct {
	Stage       string             `json:"stage"`
	Unit        string             `json:"unit"`
	StepSeconds int                `json:"step_seconds"`
	P50         float64            `json:"p50"`
	P95         float64            `json:"p95"`
	P99         float64            `json:"p99"`
	Samples     uint64             `json:"samples"`
	Points      []LatencyPointView `json:"points"`
}
