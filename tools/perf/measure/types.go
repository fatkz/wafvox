package measure

import (
	"wafcore/cmd/loadgen/gen"
	"wafcore/internal/telemetry"
)

var HistogramNames = map[string]string{
	"engine":   "waf_engine_duration_seconds",
	"overhead": "waf_overhead_duration_seconds",
	"upstream": "waf_upstream_duration_seconds",
	"request":  "waf_request_duration_seconds",
}

type Scrape struct {
	Histograms    map[string]telemetry.Snapshot
	Requests      map[string]float64
	PolicyVersion string
	ReviewActive  *bool
	LiveWrites    *bool
	CPUSeconds    *float64
	ResidentBytes *float64
}

type AgentDelta struct {
	Agent         string                   `json:"agent"`
	PolicyVersion string                   `json:"policy_version"`
	Histograms    map[string]gen.Histogram `json:"histograms"`
	Requests      map[string]float64       `json:"requests"`
	RequestsTotal float64                  `json:"requests_total"`
	Blocked       float64                  `json:"blocked"`
	CPUSeconds    *float64                 `json:"cpu_seconds"`
	ResidentBytes *float64                 `json:"resident_bytes"`
}

type Quantiles struct {
	Count  uint64  `json:"count"`
	MeanMS float64 `json:"mean_ms"`
	P50MS  float64 `json:"p50_ms"`
	P95MS  float64 `json:"p95_ms"`
	P99MS  float64 `json:"p99_ms"`
}
