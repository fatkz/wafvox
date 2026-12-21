package usage

import (
	"errors"
	"net/http"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/telemetry"
	"wafcore/internal/usagewire"
)

const (
	IntakePath      = usagewire.Path
	MaxReplyGaps    = 32
	MaxSeqJump      = 1 << 20
	MaxCount        = 1 << 40
	MaxSumNS        = 1 << 53
	GapHorizon      = usagewire.MaxAge
	StepMinute      = "minute"
	StepHour        = "hour"
	StepDay         = "day"
	Day             = 24 * time.Hour
	MaxMinuteRange  = 24 * time.Hour
	MaxHourRange    = 31 * Day
	MaxDayRange     = 400 * Day
	MaxRouteRange   = 31 * Day
	MaxReconcile    = 31 * Day
	DefaultRoutes   = 50
	MaxRoutes       = 500
	MaxStreams      = 200
	MaxGapRows      = 1000
	MaxStreamGaps   = 20
	MaxEpochChanges = 200
	MaxConflicts    = 200
	MaxAgents       = 5000
	MaxSites        = 500
)

const (
	DefaultEventDays   = 7
	DefaultMinuteDays  = 90
	DefaultSummaryDays = 400
	MinEventDays       = 1
	MaxEventDays       = 90
	MinMinuteDays      = 7
	MaxMinuteDays      = 400
	MinSummaryDays     = 90
	MaxSummaryDays     = 1100
)

const (
	VerdictMatch      = "match"
	VerdictExplained  = "explained"
	VerdictMismatch   = "mismatch"
	VerdictIncomplete = "incomplete"

	CauseOpenGap        = "open_gap"
	CauseEpochChange    = "epoch_change"
	CauseRangeOpen      = "range_open"
	CauseEventsDropped  = "events_dropped"
	CauseEventsExpired  = "events_outside_retention"
	CauseOriginFailed   = "origin_failed"
	CauseDecisionAPI    = "decision_api"
	CauseUsageConflict  = "usage_conflict"
	SourceEvents        = "events"
	SourceOrigin        = "origin"
	ClassValidation     = "blocked_validation"
	ClassSecurity       = "blocked_security"
	ClassPolicy         = "blocked_policy"
	ClassRestriction    = "blocked_restriction"
	ClassOriginRequests = "origin_requests"
)

const (
	KindSurge    = "traffic_surge"
	KindRefusals = "refusal_series"
	KindSilent   = "agent_silent"
	KindGap      = "usage_gap"
	KindConflict = "usage_conflict"
	KindDropped  = "events_dropped"
	KindStorage  = "usage_storage_full"
	KindEpoch    = "usage_epoch_change"

	SeverityCritical = "critical"
	SeverityWarning  = "warning"
	SeverityInfo     = "info"
)

var (
	ErrFull     = errors.New("stored usage rows of the organisation reached their limit")
	ErrSequence = errors.New("usage sequence number is too far ahead of the stored ones")
)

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

type Latency struct {
	Cells []uint64
	SumNS float64
}

func (l Latency) Count() uint64 {
	var total uint64
	for _, cell := range l.Cells {
		total += cell
	}
	return total
}

func (l *Latency) Merge(cells []uint64, sum float64) {
	l.SumNS += sum
	if len(cells) == 0 {
		return
	}
	if len(l.Cells) == 0 {
		l.Cells = make([]uint64, len(cells))
	}
	for index := range l.Cells {
		if index < len(cells) {
			l.Cells[index] += cells[index]
		}
	}
}

func (l Latency) Quantile(q float64) float64 {
	if len(l.Cells) != len(telemetry.LatencyBounds)+1 {
		return 0
	}
	return telemetry.Snapshot{Bounds: telemetry.LatencyBounds, Counts: l.Cells, Count: l.Count()}.Quantile(q)
}

func (l Latency) clone() Latency {
	return Latency{Cells: append([]uint64(nil), l.Cells...), SumNS: l.SumNS}
}

type Totals struct {
	usagewire.Counts
	Decisions      uint64
	DroppedEvents  uint64
	DroppedSamples uint64
	Records        uint64
	Engine         Latency
	Total          Latency
	Upstream       Latency
}

func (t *Totals) Merge(other Totals) {
	t.Counts = t.Counts.Add(other.Counts)
	t.Decisions += other.Decisions
	t.DroppedEvents += other.DroppedEvents
	t.DroppedSamples += other.DroppedSamples
	t.Records += other.Records
	t.Engine.Merge(other.Engine.Cells, other.Engine.SumNS)
	t.Total.Merge(other.Total.Cells, other.Total.SumNS)
	t.Upstream.Merge(other.Upstream.Cells, other.Upstream.SumNS)
}

func (t Totals) clone() Totals {
	out := t
	out.Engine, out.Total, out.Upstream = t.Engine.clone(), t.Total.clone(), t.Upstream.clone()
	return out
}

func TotalsOf(minute usagewire.Minute) Totals {
	return Totals{
		Counts: minute.Totals, Decisions: minute.Decisions, DroppedEvents: minute.Dropped.Events, DroppedSamples: minute.Dropped.Samples, Records: 1,
		Engine:   Latency{Cells: append([]uint64(nil), minute.Engine.Cells...), SumNS: float64(minute.Engine.SumNS)},
		Total:    Latency{Cells: append([]uint64(nil), minute.Total.Cells...), SumNS: float64(minute.Total.SumNS)},
		Upstream: Latency{Cells: append([]uint64(nil), minute.Upstream.Cells...), SumNS: float64(minute.Upstream.SumNS)},
	}
}

type Intake struct {
	AgentID       string
	SiteID        string
	EnvironmentID string
	Minutes       []usagewire.Minute
	Now           time.Time
	MaxRows       int64
	MaxGaps       int
}

type RecordKey struct {
	Epoch string
	Seq   uint64
}

type IngestResult struct {
	Accepted     int
	Duplicates   int
	Conflicts    []RecordKey
	Gaps         []usagewire.Gap
	EpochChanges int
}

type Query struct {
	Site        string
	Environment string
	From        time.Time
	To          time.Time
	Step        string
	BySite      bool
	Days        bool
}

type Bucket struct {
	SiteID string
	Start  time.Time
	Totals Totals
}

type RouteTotal struct {
	SiteID  string
	RouteID string
	Counts  usagewire.Counts
}

type Scope struct {
	Site        string
	Environment string
	Agent       string
	From        time.Time
	To          time.Time
	Since       time.Time
	Limit       int
}

type Stream struct {
	AgentID       string
	SiteID        string
	EnvironmentID string
	Epoch         string
	Contiguous    uint64
	MaxSeq        uint64
	Missing       uint64
	OpenGaps      int
	Records       uint64
	FirstSeen     time.Time
	LastSeen      time.Time
	FirstMinute   time.Time
	LastMinute    time.Time
}

type GapRecord struct {
	AgentID  string
	SiteID   string
	Epoch    string
	From     uint64
	To       uint64
	OpenedAt time.Time
	After    time.Time
	Before   time.Time
}

func (g GapRecord) Missing() uint64 {
	return g.To - g.From + 1
}

func (g GapRecord) Lower() time.Time {
	if g.After.IsZero() {
		return g.Before.Add(-GapHorizon)
	}
	if g.After.After(g.Before) {
		return g.Before
	}
	return g.After
}

func (g GapRecord) Upper() time.Time {
	if g.After.After(g.Before) {
		return g.After
	}
	return g.Before
}

type EpochChange struct {
	AgentID            string
	SiteID             string
	PreviousEpoch      string
	Epoch              string
	PreviousContiguous uint64
	PreviousMaxSeq     uint64
	PreviousMissing    uint64
	PreviousLastMinute time.Time
	FirstMinute        time.Time
	DetectedAt         time.Time
}

func (c EpochChange) Lower() time.Time {
	if c.FirstMinute.Before(c.PreviousLastMinute) {
		return c.FirstMinute
	}
	return c.PreviousLastMinute
}

func (c EpochChange) Upper() time.Time {
	if c.FirstMinute.Before(c.PreviousLastMinute) {
		return c.PreviousLastMinute
	}
	return c.FirstMinute
}

type Conflict struct {
	AgentID  string
	SiteID   string
	Epoch    string
	Seq      uint64
	Minute   time.Time
	FirstAt  time.Time
	LastAt   time.Time
	Attempts int
}

type AgentState struct {
	AgentID       string
	SiteID        string
	Active        bool
	LastHeartbeat time.Time
	LastUsage     time.Time
	LastMinute    time.Time
}

type EventCounts struct {
	Validation  uint64
	Security    uint64
	Policy      uint64
	Restriction uint64
}

func (e EventCounts) Blocked() uint64 {
	return e.Validation + e.Security + e.Policy + e.Restriction
}

type Retention struct {
	EventDays   int
	MinuteDays  int
	SummaryDays int
	Revision    int64
	UpdatedBy   string
	UpdatedAt   time.Time
}

func DefaultRetention() Retention {
	return Retention{EventDays: DefaultEventDays, MinuteDays: DefaultMinuteDays, SummaryDays: DefaultSummaryDays}
}

func (r Retention) Valid() bool {
	return r.EventDays >= MinEventDays && r.EventDays <= MaxEventDays && r.MinuteDays >= MinMinuteDays && r.MinuteDays <= MaxMinuteDays &&
		r.SummaryDays >= MinSummaryDays && r.SummaryDays <= MaxSummaryDays && r.SummaryDays >= r.MinuteDays
}

func (r Retention) MinuteCutoff(now time.Time) time.Time {
	return now.UTC().Truncate(Day).Add(-time.Duration(r.MinuteDays) * Day)
}

func (r Retention) SummaryCutoff(now time.Time) time.Time {
	return now.UTC().Truncate(Day).Add(-time.Duration(r.SummaryDays) * Day)
}

func (r Retention) EventCutoff(now time.Time) time.Time {
	return now.UTC().Add(-time.Duration(r.EventDays) * Day)
}

type CleanupResult struct {
	Organisations int
	Events        int64
	Minutes       int64
	Records       int64
	Days          int64
	ExpiredDays   int64
	Gaps          int64
	Streams       int64
}

func (c *CleanupResult) add(other CleanupResult) {
	c.Organisations += other.Organisations
	c.Events += other.Events
	c.Minutes += other.Minutes
	c.Records += other.Records
	c.Days += other.Days
	c.ExpiredDays += other.ExpiredDays
	c.Gaps += other.Gaps
	c.Streams += other.Streams
}

type AuditEntry struct {
	Actor      *core.Actor
	Action     string
	TargetType string
	TargetID   string
	Summary    map[string]any
	Reason     string
}

type Finding struct {
	Key       string           `json:"key"`
	Kind      string           `json:"kind"`
	Severity  string           `json:"severity"`
	SiteID    string           `json:"site_id"`
	AgentID   string           `json:"agent_id"`
	FirstSeen time.Time        `json:"first_seen"`
	LastSeen  time.Time        `json:"last_seen"`
	Numbers   map[string]int64 `json:"numbers"`
}

type Rules struct {
	Lag                time.Duration
	SurgeWindow        time.Duration
	SurgeBaseline      time.Duration
	SurgeFactorPercent int
	SurgeMinRequests   uint64
	RefusalWindow      time.Duration
	RefusalThreshold   uint64
	SilentAfter        time.Duration
	SilentLookback     time.Duration
	GapAfter           time.Duration
	ConflictWindow     time.Duration
	DroppedWindow      time.Duration
	DroppedThreshold   uint64
	StoragePercent     int
	EpochWindow        time.Duration
}

func DefaultRules() Rules {
	return Rules{
		Lag: 2 * time.Minute, SurgeWindow: 5 * time.Minute, SurgeBaseline: time.Hour, SurgeFactorPercent: 300, SurgeMinRequests: 500,
		RefusalWindow: 10 * time.Minute, RefusalThreshold: 50, SilentAfter: 10 * time.Minute, SilentLookback: 24 * time.Hour,
		GapAfter: 15 * time.Minute, ConflictWindow: 24 * time.Hour, DroppedWindow: 15 * time.Minute, DroppedThreshold: 100,
		StoragePercent: 90, EpochWindow: 24 * time.Hour,
	}
}

type ReasonTotal struct {
	ReasonCode string `json:"reason_code"`
	Count      uint64 `json:"count"`
}
