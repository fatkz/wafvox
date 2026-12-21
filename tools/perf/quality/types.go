package quality

const (
	SplitTuning = "tuning"
	SplitCheck  = "check"

	LabelLegitimate = "legitimate"
	LabelViolation  = "violation"

	GroupSecurity   = "security"
	GroupValidation = "validation"

	ModeEngine = "engine"
	ModeStack  = "stack"

	FalseRefusalTarget = 0.0001
	Confidence         = 0.95

	StatePass   = "PASS"
	StateFail   = "FAIL"
	StateNotRun = "NOT_RUN"
)

type SplitSize struct {
	Legitimate int `json:"legitimate"`
	Violations int `json:"violations"`
}

type Legitimate struct {
	Class    string   `json:"class"`
	Carrier  string   `json:"carrier"`
	Weight   int      `json:"weight"`
	Patterns []string `json:"patterns"`
	Fill     int      `json:"fill,omitempty"`
}

type Violation struct {
	Class    string   `json:"class"`
	Group    string   `json:"group"`
	Weight   int      `json:"weight"`
	Carriers []string `json:"carriers,omitempty"`
	Payloads []string `json:"payloads,omitempty"`
	Form     string   `json:"form,omitempty"`
	Values   []string `json:"values,omitempty"`
}

type Templates struct {
	Schema     int                  `json:"schema"`
	Seed       uint64               `json:"seed"`
	Splits     map[string]SplitSize `json:"splits"`
	Words      map[string][]string  `json:"words"`
	Legitimate []Legitimate         `json:"legitimate"`
	Violations []Violation          `json:"violations"`
}

type Manifest struct {
	Schema  int               `json:"schema"`
	Seed    uint64            `json:"seed"`
	Digests map[string]string `json:"digests"`
	Counts  map[string]int    `json:"counts"`
}

type Sample struct {
	ID          string `json:"id"`
	Split       string `json:"split"`
	Label       string `json:"label"`
	Group       string `json:"group,omitempty"`
	Class       string `json:"class"`
	Carrier     string `json:"carrier"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	ContentType string `json:"content_type,omitempty"`
	Body        string `json:"body,omitempty"`
	Expect      []int  `json:"expect"`
}

type Outcome struct {
	Status  int
	Refused bool
	Origin  string
	Reason  string
}

type Decider func(Sample) (Outcome, error)

type ClassStats struct {
	Class           string  `json:"class"`
	Label           string  `json:"label"`
	Group           string  `json:"group,omitempty"`
	Total           int     `json:"total"`
	Allowed         int     `json:"allowed"`
	Refused         int     `json:"refused"`
	Errors          int     `json:"errors"`
	Caught          int     `json:"caught"`
	CaughtOtherwise int     `json:"caught_otherwise"`
	Missed          int     `json:"missed"`
	WronglyRefused  int     `json:"wrongly_refused"`
	Rate            float64 `json:"rate"`
	Low             float64 `json:"interval_low"`
	High            float64 `json:"interval_high"`
}

type Totals struct {
	Total          int     `json:"total"`
	Caught         int     `json:"caught"`
	Missed         int     `json:"missed"`
	WronglyRefused int     `json:"wrongly_refused"`
	Errors         int     `json:"errors"`
	Rate           float64 `json:"rate"`
	Low            float64 `json:"interval_low"`
	High           float64 `json:"interval_high"`
	UpperBound     float64 `json:"upper_bound"`
}

type Example struct {
	ID     string `json:"id"`
	Class  string `json:"class"`
	Kind   string `json:"kind"`
	Status int    `json:"status"`
	Origin string `json:"origin,omitempty"`
	Reason string `json:"reason,omitempty"`
	Path   string `json:"path,omitempty"`
	Body   string `json:"body,omitempty"`
}

type Measure struct {
	State  string  `json:"state"`
	Reason string  `json:"reason,omitempty"`
	Value  float64 `json:"value"`
}

type Report struct {
	Schema                   int          `json:"schema"`
	Split                    string       `json:"split"`
	Digest                   string       `json:"digest"`
	Seed                     uint64       `json:"seed"`
	Mode                     string       `json:"mode"`
	Entry                    string       `json:"entry,omitempty"`
	PolicyVersion            string       `json:"policy_version"`
	StartedAt                string       `json:"started_at"`
	FinishedAt               string       `json:"finished_at"`
	Legitimate               Totals       `json:"legitimate"`
	Violations               Totals       `json:"violations"`
	Classes                  []ClassStats `json:"classes"`
	Unlabelled               int          `json:"unlabelled"`
	Uncertain                int          `json:"uncertain"`
	SentToModel              Measure      `json:"sent_to_model"`
	RefusalsReachingOrigin   Measure      `json:"refusals_reaching_origin"`
	FalseRefusalTarget       float64      `json:"false_refusal_target"`
	Confidence               float64      `json:"confidence"`
	RequiredZeroErrorSamples int          `json:"required_zero_error_samples"`
	Method                   string       `json:"method"`
	Examples                 []Example    `json:"examples"`
}

type KnownEntry struct {
	Rule        string   `json:"rule"`
	Fields      []string `json:"fields"`
	FirstCount  int      `json:"first_count"`
	TuningCount int      `json:"tuning_count"`
	Pattern     string   `json:"pattern"`
	Example     string   `json:"example"`
	State       string   `json:"state"`
}

type Round struct {
	Round         int    `json:"round"`
	Change        string `json:"change"`
	FalseRefusals int    `json:"false_refusals"`
	Missed        int    `json:"missed"`
}

type Known struct {
	Schema        int          `json:"schema"`
	PolicyVersion string       `json:"policy_version"`
	Split         string       `json:"split"`
	Mode          string       `json:"mode"`
	Legitimate    int          `json:"legitimate"`
	Violations    int          `json:"violations"`
	History       []Round      `json:"history"`
	Entries       []KnownEntry `json:"entries"`
}
