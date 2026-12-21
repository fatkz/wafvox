package alerts

type RuleInput struct {
	Kind            string             `json:"kind"`
	Enabled         *bool              `json:"enabled"`
	Severity        *string            `json:"severity"`
	Thresholds      map[string]float64 `json:"thresholds"`
	CooldownSeconds *int               `json:"cooldown_seconds"`
	ResolveAfter    *int               `json:"resolve_after"`
	Channels        []string           `json:"channels"`
}

type RulePatch struct {
	Enabled         *bool              `json:"enabled"`
	Severity        *string            `json:"severity"`
	Thresholds      map[string]float64 `json:"thresholds"`
	CooldownSeconds *int               `json:"cooldown_seconds"`
	ResolveAfter    *int               `json:"resolve_after"`
	Channels        []string           `json:"channels"`
}

type RuleView struct {
	ID              string             `json:"id"`
	Kind            string             `json:"kind"`
	Enabled         bool               `json:"enabled"`
	Severity        string             `json:"severity"`
	Threshold       float64            `json:"threshold"`
	Thresholds      map[string]float64 `json:"thresholds"`
	WindowSeconds   int                `json:"window_seconds"`
	CooldownSeconds int                `json:"cooldown_seconds"`
	ResolveAfter    int                `json:"resolve_after"`
	Channels        []string           `json:"channels"`
	MutedUntil      *string            `json:"muted_until"`
	Default         bool               `json:"default"`
	Revision        int64              `json:"revision"`
	CreatedAt       string             `json:"created_at"`
	UpdatedAt       string             `json:"updated_at"`
}

type AlertQuery struct {
	State    string
	Kind     string
	Severity string
	SiteID   string
	RuleID   string
	After    string
	Limit    int
}

type AlertView struct {
	ID          string             `json:"id"`
	RuleID      string             `json:"rule_id"`
	Kind        string             `json:"kind"`
	Severity    string             `json:"severity"`
	State       string             `json:"state"`
	Key         string             `json:"key"`
	SiteID      *string            `json:"site_id"`
	AgentID     *string            `json:"agent_id"`
	Numbers     map[string]float64 `json:"numbers"`
	Codes       map[string]string  `json:"codes"`
	Occurrences int64              `json:"occurrences"`
	OpenedAt    string             `json:"opened_at"`
	FirstSeenAt string             `json:"first_seen_at"`
	LastSeenAt  string             `json:"last_seen_at"`
	RecoveredAt *string            `json:"recovered_at"`
	Resolution  string             `json:"resolution"`
	MutedUntil  *string            `json:"muted_until"`
	MuteReason  string             `json:"mute_reason"`
}

type MuteInput struct {
	Minutes *int    `json:"minutes"`
	Until   *string `json:"until"`
	Reason  *string `json:"reason"`
}

type EndpointInput struct {
	URL     string `json:"url"`
	Kind    string `json:"kind"`
	Enabled *bool  `json:"enabled"`
}

type EndpointPatch struct {
	URL     *string `json:"url"`
	Enabled *bool   `json:"enabled"`
}

type EndpointView struct {
	ID                  string  `json:"id"`
	Kind                string  `json:"kind"`
	URL                 string  `json:"url"`
	Target              string  `json:"target"`
	Enabled             bool    `json:"enabled"`
	SecretVersion       int     `json:"secret_version"`
	ConsecutiveFailures int     `json:"consecutive_failures"`
	LastStatusClass     string  `json:"last_status_class"`
	LastDeliveryAt      *string `json:"last_delivery_at"`
	CreatedAt           string  `json:"created_at"`
	UpdatedAt           string  `json:"updated_at"`
}

type EndpointCreated struct {
	EndpointView
	Secret string `json:"secret,omitempty"`
}

type DeliveryQuery struct {
	AlertID    string
	EndpointID string
	Channel    string
	State      string
	After      string
	Limit      int
}

type DeliveryView struct {
	ID            string  `json:"id"`
	AlertID       *string `json:"alert_id"`
	RuleID        *string `json:"rule_id"`
	EndpointID    *string `json:"endpoint_id"`
	Channel       string  `json:"channel"`
	Event         string  `json:"event"`
	Sequence      int     `json:"sequence"`
	State         string  `json:"state"`
	Attempts      int     `json:"attempts"`
	StatusClass   string  `json:"status_class"`
	ErrorClass    string  `json:"error_class"`
	DurationMS    int64   `json:"duration_ms"`
	Recipients    int     `json:"recipients"`
	CreatedAt     string  `json:"created_at"`
	NextAttemptAt *string `json:"next_attempt_at"`
	FinishedAt    *string `json:"finished_at"`
}

type TestResult struct {
	DeliveryID  string `json:"delivery_id"`
	State       string `json:"state"`
	StatusClass string `json:"status_class"`
	ErrorClass  string `json:"error_class"`
	DurationMS  int64  `json:"duration_ms"`
}

type Payload struct {
	Version  int          `json:"version"`
	Event    string       `json:"event"`
	Sequence int          `json:"sequence"`
	Alert    PayloadAlert `json:"alert"`
}

type PayloadAlert struct {
	ID          string             `json:"id"`
	RuleID      string             `json:"rule_id"`
	Kind        string             `json:"kind"`
	Severity    string             `json:"severity"`
	State       string             `json:"state"`
	Key         string             `json:"key"`
	SiteID      *string            `json:"site_id"`
	AgentID     *string            `json:"agent_id"`
	Numbers     map[string]float64 `json:"numbers"`
	Codes       map[string]string  `json:"codes"`
	Occurrences int64              `json:"occurrences"`
	OpenedAt    string             `json:"opened_at"`
	LastSeenAt  string             `json:"last_seen_at"`
	ResolvedAt  *string            `json:"resolved_at"`
}
