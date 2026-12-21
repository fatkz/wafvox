package engine

import "net/http"

type Pair struct {
	Name  string
	Value string
}

type BodyState uint8

const (
	BodyAbsent BodyState = iota
	BodyComplete
	BodyTooLarge
	BodyIncomplete
)

type BodyPlan struct {
	Read  bool
	Limit int
}

type Request struct {
	ID         string
	Host       string
	Method     string
	RawPath    string
	RawQuery   string
	Proto      string
	RemoteAddr string
	RemotePort int
	Header     http.Header
	HasBody    bool
	Body       []byte
	BodyState  BodyState
	Session    string
	counted    bool
}

type Decision struct {
	DecisionID        string  `json:"decision_id"`
	RequestID         string  `json:"request_id"`
	RouteID           string  `json:"route_id"`
	PolicyVersion     string  `json:"policy_version"`
	Mode              string  `json:"mode"`
	Action            string  `json:"action"`
	WouldAction       string  `json:"would_action"`
	Origin            string  `json:"origin"`
	Severity          string  `json:"severity"`
	ReasonCode        string  `json:"reason_code"`
	RuleID            string  `json:"rule_id,omitempty"`
	Field             string  `json:"field,omitempty"`
	ClientStatus      int     `json:"client_status,omitempty"`
	RetryAfterSeconds int     `json:"retry_after_seconds,omitempty"`
	ModelState        string  `json:"model_state"`
	Family            string  `json:"-"`
	Upload            *Upload `json:"-"`
}

const (
	ModeEnforce = "enforce"
	ModeObserve = "observe"

	ActionAllow = "allow"
	ActionBlock = "block"

	OriginPolicy      = "policy"
	OriginSecurity    = "security"
	OriginValidation  = "validation"
	OriginRestriction = "active_restriction"

	SeverityNone   = "NONE"
	SeverityLow    = "LOW"
	SeverityMedium = "MEDIUM"
	SeverityHigh   = "HIGH"

	ReasonOK         = "POLICY_OK"
	ReasonRestricted = "RESTRICTION_ACTIVE"

	RouteUnmatched = "unmatched"
)

type finding struct {
	origin   string
	severity string
	reason   string
	rule     string
	field    string
	family   string
	status   int
}
