package profile

import "wafcore/cmd/loadgen/gen"

const (
	TierShort = "short"
	TierLong  = "long"

	PathReference = "reference"
	PathInline    = "agent-inline"
	PathAdapter   = "decision-adapter"
	PathFull      = "full"

	StateRun    = "run"
	StateNotRun = "not_run"

	NeedRates     = "rates"
	NeedLatency   = "latency"
	NeedOrigin    = "origin_counter"
	NeedOverhead  = "agent_overhead"
	NeedAgentCPU  = "agent_cpu"
	NeedAgentMem  = "agent_memory"
	NeedGenerator = "generator_cpu"
	NeedTelemetry = "telemetry"
)

type Target struct {
	Service    string `json:"service"`
	URLEnv     string `json:"url_env"`
	ServerName string `json:"server_name"`
	HostHeader bool   `json:"host_header"`
	Identity   bool   `json:"identity"`
}

type Stack struct {
	Runnable bool   `json:"runnable"`
	Basis    string `json:"basis"`
	Needs    string `json:"needs,omitempty"`
}

type Profile struct {
	ID                    string       `json:"id"`
	Title                 string       `json:"title"`
	Section               string       `json:"section"`
	Tier                  string       `json:"tier"`
	Path                  string       `json:"path"`
	Entry                 string       `json:"entry"`
	Target                Target       `json:"target"`
	Workload              gen.Workload `json:"workload"`
	Rates                 []int        `json:"rates"`
	DurationSeconds       float64      `json:"duration_seconds"`
	WarmupSeconds         float64      `json:"warmup_seconds"`
	Repetitions           int          `json:"repetitions"`
	MaxInFlight           int          `json:"max_in_flight"`
	DeadlineMS            int          `json:"deadline_ms"`
	Sessions              int          `json:"sessions"`
	Requires              []string     `json:"requires"`
	EnforceOverheadTarget bool         `json:"enforce_overhead_target"`
	Stack                 Stack        `json:"stack"`
}

type Selection struct {
	Only            []string
	AllowHighVolume bool
}

type Planned struct {
	Profile Profile
	State   string
	Reason  string
	Steps   int
	Seconds float64
}
