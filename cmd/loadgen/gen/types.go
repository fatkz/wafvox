package gen

import (
	"net/http"
	"time"

	"wafcore/internal/telemetry"
)

const (
	KindNormal     = "normal"
	KindValidation = "validation"
	KindSecurity   = "security"
)

type Item struct {
	Kind        string
	Class       string
	Method      string
	Path        string
	ContentType string
	Body        []byte
	Expect      []int
}

type Source interface {
	Item(i int) Item
}

type SourceFunc func(i int) Item

func (f SourceFunc) Item(i int) Item { return f(i) }

type Target struct {
	Name    string
	BaseURL string
	Host    string
	Client  *http.Client
}

type Plan struct {
	Rate          int
	Warmup        time.Duration
	Duration      time.Duration
	MaxInFlight   int
	Deadline      time.Duration
	Drain         time.Duration
	LagLimit      time.Duration
	Sessions      int
	SessionCookie string
	AbortRatio    float64
	AbortAfter    int
}

type Latency struct {
	MinMS  float64 `json:"min_ms"`
	MeanMS float64 `json:"mean_ms"`
	P50MS  float64 `json:"p50_ms"`
	P90MS  float64 `json:"p90_ms"`
	P95MS  float64 `json:"p95_ms"`
	P99MS  float64 `json:"p99_ms"`
	MaxMS  float64 `json:"max_ms"`
}

type Histogram struct {
	Bounds []float64 `json:"bounds"`
	Counts []uint64  `json:"counts"`
	Sum    float64   `json:"sum"`
}

func FromSnapshot(s telemetry.Snapshot) Histogram {
	return Histogram{Bounds: append([]float64{}, s.Bounds...), Counts: append([]uint64{}, s.Counts...), Sum: s.Sum}
}

func (h Histogram) Snapshot() telemetry.Snapshot {
	out := telemetry.Snapshot{Bounds: h.Bounds, Counts: h.Counts, Sum: h.Sum}
	for _, count := range h.Counts {
		out.Count += count
	}
	return out
}

type KindResult struct {
	Started    int64 `json:"started"`
	Completed  int64 `json:"completed"`
	Expected   int64 `json:"expected"`
	Unexpected int64 `json:"unexpected"`
}

type Sizes struct {
	Min  int64   `json:"min"`
	Mean float64 `json:"mean"`
	Max  int64   `json:"max"`
}

type Result struct {
	Name                    string                `json:"name"`
	URL                     string                `json:"url"`
	IntendedRPS             float64               `json:"intended_rps"`
	StartedRPS              float64               `json:"started_rps"`
	CompletedRPS            float64               `json:"completed_rps"`
	WarmupSeconds           float64               `json:"warmup_seconds"`
	DurationSeconds         float64               `json:"duration_seconds"`
	MaxInFlight             int                   `json:"max_in_flight"`
	DeadlineMS              float64               `json:"deadline_ms"`
	Planned                 int64                 `json:"planned"`
	Started                 int64                 `json:"started"`
	Completed               int64                 `json:"completed"`
	CompletedInWindow       int64                 `json:"completed_in_window"`
	Dropped                 int64                 `json:"dropped_iterations"`
	DeadlineMissed          int64                 `json:"deadline_missed"`
	Errors                  int64                 `json:"errors"`
	Timeouts                int64                 `json:"timeouts"`
	UnexpectedStatus        int64                 `json:"unexpected_status"`
	WrongAllow              int64                 `json:"wrong_allow"`
	WrongRefusal            int64                 `json:"wrong_refusal"`
	ExpectedRefusals        int64                 `json:"expected_refusals"`
	InFlightAtStart         int64                 `json:"in_flight_at_start"`
	InFlightAtEnd           int64                 `json:"in_flight_at_end"`
	Unfinished              int64                 `json:"unfinished"`
	WarmupStarted           int64                 `json:"warmup_started"`
	WarmupNormalStarted     int64                 `json:"warmup_normal_started"`
	StatusCounts            map[string]int64      `json:"status_counts"`
	Kinds                   map[string]KindResult `json:"kinds"`
	Methods                 map[string]int64      `json:"methods"`
	HTTPRequests            int64                 `json:"http_requests"`
	RequestsPerIteration    float64               `json:"requests_per_iteration"`
	ConnectionsOpened       int64                 `json:"connections_opened"`
	RequestsPerConnection   float64               `json:"requests_per_connection"`
	SessionsOpened          int64                 `json:"sessions_opened"`
	RequestsWithSession     int64                 `json:"requests_with_session"`
	UniqueRequests          int64                 `json:"unique_requests"`
	BytesSent               int64                 `json:"bytes_sent"`
	BytesReceived           int64                 `json:"bytes_received"`
	RequestBytes            Sizes                 `json:"request_bytes"`
	MaxStartLagMS           float64               `json:"max_start_lag_ms"`
	P99StartLagMS           float64               `json:"p99_start_lag_ms"`
	LateStarts              int64                 `json:"late_starts"`
	LagLimitMS              float64               `json:"lag_limit_ms"`
	GeneratorCPUSeconds     float64               `json:"generator_cpu_seconds"`
	GeneratorCPUUtilisation float64               `json:"generator_cpu_utilisation"`
	GeneratorCPUMeasured    bool                  `json:"generator_cpu_measured"`
	Saturated               bool                  `json:"generator_saturated"`
	SaturationReasons       []string              `json:"saturation_reasons"`
	Aborted                 bool                  `json:"aborted"`
	AbortReason             string                `json:"abort_reason"`
	Latency                 Latency               `json:"latency"`
	Service                 Latency               `json:"service"`
	LatencyHistogram        Histogram             `json:"latency_histogram"`
	TLS                     string                `json:"tls"`
}

type Part struct {
	Class  string  `json:"class"`
	Weight float64 `json:"weight"`
}

type Workload struct {
	Class         string             `json:"class"`
	Mix           map[string]float64 `json:"mix"`
	Seed          uint64             `json:"seed"`
	BodyBytes     [2]int             `json:"body_bytes"`
	OversizeBytes [2]int             `json:"oversize_bytes"`
	Parts         []Part             `json:"parts,omitempty"`
}
