package result

import (
	"wafcore/cmd/loadgen/gen"
	"wafcore/tools/perf/measure"
	"wafcore/tools/perf/profile"
)

const (
	Schema = 1

	Pass   = "PASS"
	Fail   = "FAIL"
	NotRun = "NOT_RUN"

	StateMeasured = "measured"
	StateNotRun   = "not_run"

	ManifestName  = "manifest.json"
	QualityName   = "quality.json"
	SummaryName   = "summary.md"
	RootCauseName = "root-cause.json"

	ErrorRateLimit     = 0.001
	RateTolerance      = 0.01
	ChangeLimit        = 0.10
	MinRepetitions     = 3
	OverheadP95LimitMS = 1.0
	OverheadP99LimitMS = 2.0
)

type Measure struct {
	State  string  `json:"state"`
	Reason string  `json:"reason,omitempty"`
	Value  float64 `json:"value"`
}

type External struct {
	ReviewSampling string `json:"review_sampling"`
	LiveWrites     string `json:"live_writes"`
}

type Environment struct {
	Timestamp     string   `json:"timestamp"`
	SourceVersion string   `json:"source_version"`
	Platform      string   `json:"platform"`
	GoVersion     string   `json:"go_version"`
	CPUModel      string   `json:"cpu_model"`
	Cores         int      `json:"cores"`
	GOMAXPROCS    int      `json:"gomaxprocs"`
	MemoryBytes   uint64   `json:"memory_bytes"`
	Network       string   `json:"network"`
	TLS           string   `json:"tls"`
	Clients       int      `json:"clients"`
	Sessions      int      `json:"sessions"`
	RuleVersion   string   `json:"rule_version"`
	AgentCount    int      `json:"agent_count"`
	WarmupSeconds float64  `json:"warmup_seconds"`
	Data          string   `json:"data"`
	External      External `json:"external"`
}

type Origin struct {
	Before                 int64 `json:"before"`
	After                  int64 `json:"after"`
	Delta                  int64 `json:"delta"`
	NormalSent             int64 `json:"normal_sent"`
	RefusalsReachingOrigin int64 `json:"refusals_reaching_origin"`
}

type Agents struct {
	Count         int                          `json:"count"`
	Deltas        []measure.AgentDelta         `json:"deltas"`
	Merged        map[string]measure.Quantiles `json:"merged"`
	RequestsTotal float64                      `json:"requests_total"`
	Blocked       float64                      `json:"blocked"`
	TelemetryGap  float64                      `json:"telemetry_gap"`
}

type Resources struct {
	AgentCPUSeconds Measure `json:"agent_cpu_seconds"`
	AgentCPUPer1000 Measure `json:"agent_cpu_seconds_per_1000_requests"`
	AgentMemory     Measure `json:"agent_resident_bytes"`
}

type Step struct {
	Repetition  int         `json:"repetition"`
	StartedAt   string      `json:"started_at"`
	FinishedAt  string      `json:"finished_at"`
	Environment Environment `json:"environment"`
	Load        gen.Result  `json:"load"`
	Origin      *Origin     `json:"origin"`
	Agents      *Agents     `json:"agents"`
	AgentsNote  string      `json:"agents_note,omitempty"`
	Resources   Resources   `json:"resources"`
}

type RateResult struct {
	Rate    int    `json:"rate"`
	Steps   []Step `json:"steps"`
	Stopped string `json:"stopped,omitempty"`
}

type ProfileResult struct {
	Schema  int             `json:"schema"`
	Profile profile.Profile `json:"profile"`
	Digest  string          `json:"profile_digest"`
	State   string          `json:"state"`
	Reason  string          `json:"reason,omitempty"`
	Rates   []RateResult    `json:"rates"`
}

type Entry struct {
	ID     string `json:"id"`
	File   string `json:"file,omitempty"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

type Manifest struct {
	Schema        int     `json:"schema"`
	RunID         string  `json:"run_id"`
	Suite         string  `json:"suite"`
	StartedAt     string  `json:"started_at"`
	FinishedAt    string  `json:"finished_at"`
	SourceVersion string  `json:"source_version"`
	Profiles      []Entry `json:"profiles"`
	Quality       string  `json:"quality,omitempty"`
	Stopped       string  `json:"stopped,omitempty"`
}

type RootCause struct {
	Profile   string `json:"profile"`
	Rate      int    `json:"rate"`
	Cause     string `json:"cause"`
	Reference string `json:"reference"`
}

type Bundle struct {
	Directory string            `json:"directory"`
	Files     map[string]string `json:"files"`
}

type Verdict struct {
	ID       string   `json:"id"`
	Tier     string   `json:"tier"`
	Status   string   `json:"status"`
	Messages []string `json:"messages"`
	Notes    []string `json:"notes"`
}

type Report struct {
	Directory string    `json:"directory"`
	Profiles  []Verdict `json:"profiles"`
	Quality   Verdict   `json:"quality"`
	Short     string    `json:"short_suite"`
	Capacity  string    `json:"capacity"`
	Statement string    `json:"statement"`
	ExitCode  int       `json:"exit_code"`
}

type Options struct {
	Catalog         []profile.Profile
	Previous        string
	Repeat          string
	QualityManifest string
}
