package enforce

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/ids"
)

const (
	KindSession = "session"
	KindIP      = "ip"
	JobAdd      = "add"

	StateActive  = "active"
	StateRevoked = "revoked"
	StateExpired = "expired"

	ModeEnforce             = "enforce"
	OriginSecurity          = "security"
	OriginActiveRestriction = "active_restriction"
	ActionBlock             = "block"
	SeverityHigh            = "HIGH"
	FamilyManual            = "manual"
)

const (
	ExcludedActiveRestriction = "ACTIVE_RESTRICTION"
	ExcludedNotEnforced       = "NOT_ENFORCED"
	ExcludedOrigin            = "ORIGIN_NOT_SECURITY"
	ExcludedAction            = "ACTION_NOT_BLOCK"
	ExcludedNotApplied        = "NOT_APPLIED"
	ExcludedRule              = "RULE_NOT_APPROVED"
	ExcludedSeverity          = "SEVERITY_NOT_ELIGIBLE"
	ExcludedFuture            = "FUTURE_EVENT"
	ExcludedStale             = "STALE_EVENT"
	ExcludedNoSubject         = "NO_SUBJECT"
	ExcludedDuplicateEvent    = "DUPLICATE_EVENT"
	ExcludedDuplicateDecision = "DUPLICATE_DECISION"
)

const (
	MaxField         = 256
	FutureTolerance  = 5 * time.Second
	DedupeWindow     = 24 * time.Hour
	IncidentHold     = 10 * time.Minute
	CounterRetention = 10 * time.Minute
	HistoryRetention = 24 * time.Hour
	DefaultListLimit = 100
	MaxListLimit     = 1000
	MaxImposition    = time.Hour
	MinReason        = 5
	MaxReason        = 250
	MaxActor         = 128
)

var ErrInvalid = errors.New("invalid input")

type Scope struct{ Tenant, Environment, Host, Method, Route, Family, Severity string }

type Event struct {
	Scope
	EventID, RequestID            string
	At                            time.Time
	Session                       string
	IP                            string
	IPVerified                    bool
	Mode, Origin, Action, Applied string
	ApprovedRule                  bool
}

type Guards struct {
	DedicatedIP, IndependentEvidence, ProtectedIP, ScopeSupported, AutomationEnabled bool
	Targets                                                                          []string
}

type Limits struct {
	AlertCount  int
	AlertWindow time.Duration
	BlockCount  int
	BlockWindow time.Duration
	Duration    time.Duration
}

func DefaultLimits() Limits {
	return Limits{AlertCount: 3, AlertWindow: 60 * time.Second, BlockCount: 5, BlockWindow: 120 * time.Second, Duration: 600 * time.Second}
}

type Config struct {
	Rules map[string]Limits
	Now   func() time.Time
}

type Restriction struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"`
	Subject     string     `json:"subject"`
	Tenant      string     `json:"tenant"`
	Environment string     `json:"environment"`
	Host        string     `json:"host"`
	Method      string     `json:"method"`
	Route       string     `json:"route"`
	Family      string     `json:"family"`
	Severity    string     `json:"severity"`
	IncidentID  string     `json:"incident_id,omitempty"`
	StartsAt    time.Time  `json:"starts_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	State       string     `json:"state"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	RevokedBy   string     `json:"revoked_by,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	ImposedBy   string     `json:"imposed_by,omitempty"`
}

type Imposition struct {
	Tenant, Environment, Host, Method, Route string
	Kind                                     string
	Subject                                  string
	ID                                       string
	ExpiresAt                                time.Time
	Reason                                   string
	Actor                                    string
}

type Job struct {
	ID            string    `json:"id"`
	RestrictionID string    `json:"restriction_id"`
	Target        string    `json:"target"`
	Kind          string    `json:"kind"`
	CreatedAt     time.Time `json:"created_at"`
}

type Incident struct {
	ID       string    `json:"id"`
	Opened   bool      `json:"opened"`
	OpenedAt time.Time `json:"opened_at"`
	Events   int       `json:"events"`
	Review   bool      `json:"review"`
}

type Verdict struct {
	Counted      bool
	Excluded     string
	IPCount      int
	SessionCount int
	Alert        *Incident
	Created      []Restriction
	Active       []Restriction
	Jobs         []Job
	Review       bool
}

type Engine struct {
	store Store
	rules map[string]Limits
	now   func() time.Time
	own   claims
}

func New(store Store, cfg Config) *Engine {
	if store == nil {
		panic("enforce: store is required")
	}
	if cfg.Now == nil {
		panic("enforce: Config.Now is required")
	}
	rules := map[string]Limits{SeverityHigh: DefaultLimits()}
	if cfg.Rules != nil {
		rules = make(map[string]Limits, len(cfg.Rules))
		for severity, limits := range cfg.Rules {
			rules[severity] = limits.normalized()
		}
	}
	return &Engine{store: store, rules: rules, now: cfg.Now}
}

func (l Limits) normalized() Limits {
	base := DefaultLimits()
	l.AlertWindow = l.AlertWindow.Truncate(time.Millisecond)
	l.BlockWindow = l.BlockWindow.Truncate(time.Millisecond)
	l.Duration = l.Duration.Truncate(time.Millisecond)
	if l.AlertCount < 1 {
		l.AlertCount = base.AlertCount
	}
	if l.AlertWindow < time.Millisecond {
		l.AlertWindow = base.AlertWindow
	}
	if l.BlockCount < 1 {
		l.BlockCount = base.BlockCount
	}
	if l.BlockWindow < time.Millisecond {
		l.BlockWindow = base.BlockWindow
	}
	if l.Duration < time.Millisecond {
		l.Duration = base.Duration
	}
	return l
}

func (l Limits) retention() time.Duration {
	return max(CounterRetention, l.BlockWindow, l.AlertWindow)
}

func (g Guards) allow() bool {
	return g.DedicatedIP && g.IndependentEvidence && !g.ProtectedIP && g.ScopeSupported && g.AutomationEnabled
}

func Ineligible(event Event, rules map[string]Limits) string {
	switch {
	case event.Origin == OriginActiveRestriction:
		return ExcludedActiveRestriction
	case event.Mode != ModeEnforce:
		return ExcludedNotEnforced
	case event.Origin != OriginSecurity:
		return ExcludedOrigin
	case event.Action != ActionBlock:
		return ExcludedAction
	case event.Applied != ActionBlock:
		return ExcludedNotApplied
	case !event.ApprovedRule:
		return ExcludedRule
	}
	if rules == nil {
		if event.Severity != SeverityHigh {
			return ExcludedSeverity
		}
		return ""
	}
	if _, ok := rules[event.Severity]; !ok {
		return ExcludedSeverity
	}
	return ""
}

func checkText(name, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%w: %s must not be empty", ErrInvalid, name)
		}
		return nil
	}
	if len(value) > MaxField {
		return fmt.Errorf("%w: %s must be at most %d bytes", ErrInvalid, name, MaxField)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s must not contain control characters", ErrInvalid, name)
		}
	}
	return nil
}

type field struct {
	name, value string
	required    bool
}

func checkFields(fields ...field) error {
	for _, f := range fields {
		if err := checkText(f.name, f.value, f.required); err != nil {
			return err
		}
	}
	return nil
}

func checkSpace(tenant, environment string) error {
	return checkFields(field{"tenant", tenant, true}, field{"environment", environment, true})
}

func checkScope(scope Scope) error {
	return checkFields(
		field{"tenant", scope.Tenant, true}, field{"environment", scope.Environment, true}, field{"host", scope.Host, true},
		field{"method", scope.Method, true}, field{"route", scope.Route, true}, field{"family", scope.Family, true},
		field{"severity", scope.Severity, true},
	)
}

func checkEvent(event Event) error {
	if err := checkScope(event.Scope); err != nil {
		return err
	}
	return checkFields(
		field{"event_id", event.EventID, true}, field{"request_id", event.RequestID, true}, field{"session", event.Session, false},
		field{"ip", event.IP, false}, field{"mode", event.Mode, false}, field{"origin", event.Origin, false},
		field{"action", event.Action, false}, field{"applied", event.Applied, false},
	)
}

func checkTargets(targets []string) ([]string, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(targets))
	for _, target := range targets {
		if err := checkText("target", target, true); err != nil {
			return nil, err
		}
		known := false
		for _, seen := range out {
			if seen == target {
				known = true
				break
			}
		}
		if !known {
			out = append(out, target)
		}
	}
	return out, nil
}

func (e *Engine) clock() time.Time {
	return e.now().UTC().Truncate(time.Millisecond)
}

func (e *Engine) Observe(ctx context.Context, event Event, guards Guards) (Verdict, error) {
	if err := checkEvent(event); err != nil {
		return Verdict{}, err
	}
	targets, err := checkTargets(guards.Targets)
	if err != nil {
		return Verdict{}, err
	}
	if code := Ineligible(event, e.rules); code != "" {
		return Verdict{Excluded: code}, nil
	}
	limits := e.rules[event.Severity]
	now := e.clock()
	at := event.At.UTC().Truncate(time.Millisecond)
	if at.After(now.Add(FutureTolerance)) {
		return Verdict{Excluded: ExcludedFuture}, nil
	}
	if at.After(now) {
		now = at
	}
	if !at.After(now.Add(-limits.BlockWindow)) {
		return Verdict{Excluded: ExcludedStale}, nil
	}
	event.IPVerified = event.IPVerified && event.IP != ""
	if event.Session == "" && !event.IPVerified {
		return Verdict{Excluded: ExcludedNoSubject}, nil
	}
	event.At = at
	in := Observation{Event: event, Now: now, Limits: limits, IncidentID: ids.NewAt("inc_", now)}
	if event.Session != "" {
		in.SessionRestrictionID = ids.NewAt("rst_", now)
	}
	if event.IPVerified && guards.allow() {
		in.Guarded = true
		in.IPRestrictionID = ids.NewAt("rst_", now)
		in.Targets = targets
		in.JobIDs = make([]string, len(targets))
		for i := range targets {
			in.JobIDs[i] = ids.NewAt("job_", now)
		}
	}
	e.own.hold(claimMade, now, now.Add(limits.Duration), in.SessionRestrictionID, in.IPRestrictionID)
	out, err := e.store.Observe(ctx, in)
	e.own.keep(claimMade, out.Created, in.SessionRestrictionID, in.IPRestrictionID)
	if err != nil {
		return Verdict{}, err
	}
	if out.Excluded != "" {
		return Verdict{Excluded: out.Excluded}, nil
	}
	return Verdict{
		Counted: true, IPCount: out.IPCount, SessionCount: out.SessionCount, Alert: out.Alert,
		Created: out.Created, Active: out.Active, Jobs: out.Jobs, Review: out.Review,
	}, nil
}

func (e *Engine) Counts(ctx context.Context, scope Scope, session, ip string) (ipCount, sessionCount int, err error) {
	if err := checkScope(scope); err != nil {
		return 0, 0, err
	}
	if err := checkFields(field{"session", session, false}, field{"ip", ip, false}); err != nil {
		return 0, 0, err
	}
	limits, ok := e.rules[scope.Severity]
	if !ok || (session == "" && ip == "") {
		return 0, 0, nil
	}
	return e.store.Counts(ctx, scope, session, ip, e.clock().Add(-limits.BlockWindow))
}

func settle(item Restriction, now time.Time) Restriction {
	if item.State == StateActive && !now.Before(item.ExpiresAt) {
		item.State = StateExpired
	}
	return item
}

func (e *Engine) Active(ctx context.Context, tenant, environment string) ([]Restriction, error) {
	if err := checkSpace(tenant, environment); err != nil {
		return nil, err
	}
	return e.store.Active(ctx, tenant, environment, e.clock())
}

func listLimit(limit int) int {
	if limit < 1 {
		return DefaultListLimit
	}
	return min(limit, MaxListLimit)
}

func (e *Engine) Restrictions(ctx context.Context, tenant, environment string, limit int) ([]Restriction, error) {
	if err := checkSpace(tenant, environment); err != nil {
		return nil, err
	}
	now := e.clock()
	items, err := e.store.Restrictions(ctx, tenant, environment, now, listLimit(limit))
	if err != nil {
		return nil, err
	}
	for i := range items {
		items[i] = settle(items[i], now)
	}
	return items, nil
}

func (e *Engine) Revoke(ctx context.Context, tenant, environment, id, reason, actor string) (Restriction, bool, error) {
	if err := checkSpace(tenant, environment); err != nil {
		return Restriction{}, false, err
	}
	if err := checkFields(field{"id", id, true}, field{"reason", reason, false}, field{"actor", actor, false}); err != nil {
		return Restriction{}, false, err
	}
	now := e.clock()
	fresh := e.own.hold(claimLifted, now, now.Add(HistoryRetention), id)
	item, changed, err := e.store.Revoke(ctx, tenant, environment, id, reason, actor, now)
	e.own.finish(claimLifted, id, fresh, changed && err == nil, item.ExpiresAt)
	if err != nil {
		return Restriction{}, false, err
	}
	return settle(item, now), changed, nil
}

func checkProse(name, value string, least, most int) error {
	if n := utf8.RuneCountInString(value); n < least || n > most {
		return fmt.Errorf("%w: %s must be between %d and %d characters", ErrInvalid, name, least, most)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s must not contain control characters", ErrInvalid, name)
		}
	}
	return nil
}

func checkManualID(id string) error {
	rest, ok := strings.CutPrefix(id, "rst_")
	if !ok || len(rest) < 12 || len(rest) > 76 {
		return fmt.Errorf("%w: id must start with rst_ followed by 12 to 76 characters", ErrInvalid)
	}
	for i := range len(rest) {
		c := rest[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return fmt.Errorf("%w: id may contain only letters, digits, underscores and hyphens", ErrInvalid)
		}
	}
	return nil
}

func (e *Engine) Impose(ctx context.Context, in Imposition) (Restriction, bool, error) {
	err := checkFields(
		field{"tenant", in.Tenant, true}, field{"environment", in.Environment, true}, field{"host", in.Host, true},
		field{"method", in.Method, true}, field{"route", in.Route, true}, field{"subject", in.Subject, true},
	)
	if err != nil {
		return Restriction{}, false, err
	}
	if in.Kind != KindIP && in.Kind != KindSession {
		return Restriction{}, false, fmt.Errorf("%w: kind must be ip or session", ErrInvalid)
	}
	if err := checkManualID(in.ID); err != nil {
		return Restriction{}, false, err
	}
	if err := checkProse("reason", in.Reason, MinReason, MaxReason); err != nil {
		return Restriction{}, false, err
	}
	if err := checkProse("actor", in.Actor, 0, MaxActor); err != nil {
		return Restriction{}, false, err
	}
	now := e.clock()
	expires := in.ExpiresAt.UTC().Truncate(time.Millisecond)
	if expires.After(now.Add(MaxImposition)) {
		return Restriction{}, false, fmt.Errorf("%w: expires_at must be at most one hour ahead", ErrInvalid)
	}
	fresh := e.own.hold(claimMade, now, expires, in.ID)
	item, created, err := e.store.Impose(ctx, Restriction{
		ID: in.ID, Kind: in.Kind, Subject: in.Subject, Tenant: in.Tenant, Environment: in.Environment,
		Host: in.Host, Method: in.Method, Route: in.Route, Family: FamilyManual, Severity: SeverityHigh,
		StartsAt: now, ExpiresAt: expires, State: StateActive, Reason: in.Reason, ImposedBy: in.Actor,
	}, now)
	e.own.finish(claimMade, in.ID, fresh, created && err == nil, expires)
	if err != nil {
		return Restriction{}, false, err
	}
	if item.ID == "" {
		return Restriction{}, false, fmt.Errorf("%w: expires_at must be later than the clock", ErrInvalid)
	}
	return settle(item, now), created, nil
}

func (e *Engine) Jobs(ctx context.Context, tenant, environment string, limit int) ([]Job, error) {
	if err := checkSpace(tenant, environment); err != nil {
		return nil, err
	}
	return e.store.Jobs(ctx, tenant, environment, e.clock(), listLimit(limit))
}

func (e *Engine) Changes(ctx context.Context, tenant, environment string) (<-chan struct{}, error) {
	if err := checkSpace(tenant, environment); err != nil {
		return nil, err
	}
	return e.store.Changes(ctx, tenant, environment)
}
