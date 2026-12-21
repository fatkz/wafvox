package tasks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/ids"
	"wafcore/internal/waf"
)

const (
	StatePending   = "pending"
	StateSubmitted = "submitted"
	StateConfirmed = "confirmed"
	StateRevoking  = "revoking"
	StateRevoked   = "revoked"
	StateExpired   = "expired"
	StateFailed    = "failed"

	HaltAdds = "adds"
	HaltAll  = "all"

	AlertRemovalOverdue = "REMOVAL_OVERDUE"
	AlertAuthFailed     = "CONNECTOR_AUTH_FAILED"
	AlertOwnershipLost  = "OWNERSHIP_LOST"
	AlertUnproven       = "OWNERSHIP_UNPROVEN"
	AlertReconcile      = "RECONCILE_UNCLEAR"
	AlertOwnerless      = "TASK_OWNERLESS"

	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"

	QueueLimit    = 10_000
	MaxConnectors = 256
	Retention     = 7 * 24 * time.Hour
	DefaultLease  = 30 * time.Second
	MaxBackoff    = 60 * time.Second
	listDefault   = 100
	listMax       = 1000
	tickBatch     = 256
	deferDelay    = time.Second
)

var (
	ErrInvalid    = errors.New("invalid provider task request")
	ErrQueueFull  = errors.New("provider task queue is full")
	ErrLeaseLost  = errors.New("task lease passed to another worker")
	ErrConflict   = errors.New("operation id was used with another request")
	ErrNotFound   = errors.New("record not found")
	ErrPaused     = errors.New("connector is paused")
	ErrIncomplete = errors.New("task service requires a store, a resolver and a clock")
)

type ConnectorRef struct {
	ID       string
	Version  int
	Provider string
	Account  string
	Mode     string
}

type Plan struct {
	Tenant, Environment string
	ParentID            string
	IP                  netip.Addr
	Scope               waf.Scope
	RouteID             string
	ReasonCode          string
	ScopeDigest         string
	RequestedAt         time.Time
	ExpiresAt           time.Time
	Connectors          []ConnectorRef
	Owner               string
}

type Action struct {
	ActionID          string     `json:"action_id"`
	Provider          string     `json:"provider"`
	ParentID          string     `json:"parent_id,omitempty"`
	ConnectorID       string     `json:"connector_id,omitempty"`
	ConnectorVersion  int        `json:"connector_version,omitempty"`
	ScopeDigest       string     `json:"scope_digest,omitempty"`
	VerificationLevel string     `json:"verification_level,omitempty"`
	ReasonCode        string     `json:"reason_code,omitempty"`
	RouteID           string     `json:"route_id"`
	State             string     `json:"state"`
	ExpiresAt         time.Time  `json:"expires_at"`
	CheckedAt         *time.Time `json:"checked_at,omitempty"`
	ErrorCode         string     `json:"error_code,omitempty"`
	RemoteRef         string     `json:"remote_ref,omitempty"`
}

type Detail struct {
	Action
	Tenant, Environment string
	IP                  string
	Scope               waf.Scope
	Account             string
	Mode                string
	Owned               bool
	Foreign             bool
	Overdue             bool
	Attempts            int
	NextAttempt         time.Time
	RequestedAt         time.Time
	UpdatedAt           time.Time
	RevokeReason        string
	RevokedBy           string
	Steps               []waf.Step
	Owner               string
	Ownerless           bool
}

type Status int

const (
	Accepted Status = iota + 1
	Duplicate
	Conflict
	Missing
)

type Stats struct {
	Depth            map[string]int
	Adds             int
	Removals         int
	Verifications    int
	OldestAge        time.Duration
	OverdueRemovals  int
	PausedConnectors []string
	Halt             string
	Ownerless        int
}

type Alert struct {
	ID          string
	Kind        string
	Severity    string
	ActionID    string
	ConnectorID string
	Code        string
	At          time.Time
	Open        bool
}

type Drift struct {
	Readded  int
	Adopted  int
	Removed  int
	Unknown  int
	InFlight int
}

type Resolver func(ctx context.Context, tenant, environment, connectorID string, version int) (waf.Connector, error)

type Config struct {
	Store    Store
	Resolve  Resolver
	Now      func() time.Time
	Jitter   func(max time.Duration) time.Duration
	WorkerID string
	Lease    time.Duration
	Log      io.Writer
}

type Service struct {
	store   Store
	resolve Resolver
	now     func() time.Time
	jitter  func(time.Duration) time.Duration
	worker  string
	lease   time.Duration
	logMu   sync.Mutex
	log     io.Writer
	owner   atomic.Pointer[func() string]
}

var (
	connectorShape = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,63}$`)
	operationShape = regexp.MustCompile(`^[a-zA-Z0-9_-]{12,80}$`)
	digestShape    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	ownerShape     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$`)
	providers      = map[string]bool{
		"cloudflare": true, "aws_waf": true, "google_cloud_armor": true, "azure_front_door": true, "fastly_edge_acl": true,
		"akamai_client_lists": true, "oci_waf": true, "tencent_edgeone": true, "nginx_plus": true, "haproxy": true,
		"crowdsec": true, "fortigate": true, "panos": true, "local": true, "custom_rest": true, "custom_webhook": true, "custom_feed": true,
	}
)

func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Resolve == nil || cfg.Now == nil {
		return nil, ErrIncomplete
	}
	s := &Service{store: cfg.Store, resolve: cfg.Resolve, now: cfg.Now, jitter: cfg.Jitter, worker: cfg.WorkerID, lease: cfg.Lease, log: cfg.Log}
	if s.jitter == nil {
		s.jitter = func(limit time.Duration) time.Duration {
			if limit < 4 {
				return 0
			}
			return rand.N(limit / 4)
		}
	}
	if s.worker == "" {
		s.worker = ids.NewAt("wrk_", cfg.Now())
	}
	if !plain(s.worker, 1, 100) {
		return nil, fmt.Errorf("%w: worker id", ErrInvalid)
	}
	if s.lease == 0 {
		s.lease = DefaultLease
	}
	if s.lease < time.Second || s.lease > time.Hour {
		return nil, fmt.Errorf("%w: lease duration", ErrInvalid)
	}
	if s.log == nil {
		s.log = io.Discard
	}
	return s, nil
}

func plain(value string, least, most int) bool {
	if !utf8.ValidString(value) {
		return false
	}
	if n := utf8.RuneCountInString(value); n < least || n > most {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func routable(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast()
}

func validSpace(tenant, environment string) error {
	if !plain(tenant, 1, 100) || !plain(environment, 1, 100) {
		return fmt.Errorf("%w: tenant or environment", ErrInvalid)
	}
	return nil
}

func validate(plan *Plan, now time.Time) error {
	if err := validSpace(plan.Tenant, plan.Environment); err != nil {
		return err
	}
	if !plain(plan.ParentID, 1, 80) || strings.ContainsRune(plan.ParentID, ' ') {
		return fmt.Errorf("%w: parent restriction id", ErrInvalid)
	}
	plan.IP = plan.IP.Unmap()
	if !routable(plan.IP) {
		return fmt.Errorf("%w: address must be a single routable address", ErrInvalid)
	}
	if err := plan.Scope.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !plain(plan.RouteID, 1, 100) {
		return fmt.Errorf("%w: route id", ErrInvalid)
	}
	if plan.ReasonCode != "" && !plain(plan.ReasonCode, 1, 100) {
		return fmt.Errorf("%w: reason code", ErrInvalid)
	}
	if plan.ScopeDigest != "" && !digestShape.MatchString(plan.ScopeDigest) {
		return fmt.Errorf("%w: scope digest", ErrInvalid)
	}
	if plan.Owner != "" && !ownerShape.MatchString(plan.Owner) {
		return fmt.Errorf("%w: owner", ErrInvalid)
	}
	if plan.RequestedAt.IsZero() || plan.RequestedAt.After(now) {
		plan.RequestedAt = now
	}
	if !plan.ExpiresAt.After(now) || plan.ExpiresAt.UnixMilli() <= now.UnixMilli() {
		return fmt.Errorf("%w: expiry time must be in the future", ErrInvalid)
	}
	if len(plan.Connectors) == 0 || len(plan.Connectors) > MaxConnectors {
		return fmt.Errorf("%w: connector count must be between 1 and %d", ErrInvalid, MaxConnectors)
	}
	seen := make(map[string]bool, len(plan.Connectors))
	for _, ref := range plan.Connectors {
		if !connectorShape.MatchString(ref.ID) || ref.Version < 1 || seen[ref.ID] {
			return fmt.Errorf("%w: connector id or version", ErrInvalid)
		}
		seen[ref.ID] = true
		if !providers[ref.Provider] {
			return fmt.Errorf("%w: provider is not recognised", ErrInvalid)
		}
		if !plain(ref.Account, 1, 200) {
			return fmt.Errorf("%w: provider account", ErrInvalid)
		}
		if ref.Mode != waf.ModeDryRun && ref.Mode != waf.ModeLive {
			return fmt.Errorf("%w: connector mode", ErrInvalid)
		}
	}
	return nil
}

func actions(details []Detail) []Action {
	out := make([]Action, len(details))
	for i, detail := range details {
		out[i] = detail.Action
	}
	return out
}

func (s *Service) note(event string, detail Detail) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	fmt.Fprintf(s.log, "waf task event=%s action=%s connector=%s status=%s evidence=%s code=%s\n", event, detail.ActionID, detail.ConnectorID, detail.State, detail.VerificationLevel, detail.ErrorCode)
}

func (s *Service) remark(event, tenant, environment, subject, code string) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	fmt.Fprintf(s.log, "waf task event=%s tenant=%s environment=%s subject=%s code=%s\n", event, tenant, environment, subject, code)
}

func (s *Service) Plan(ctx context.Context, plan Plan) ([]Action, error) {
	now := s.now()
	plan.Connectors = append([]ConnectorRef(nil), plan.Connectors...)
	if owner := s.owner.Load(); plan.Owner == "" && owner != nil {
		plan.Owner = (*owner)()
	}
	if err := validate(&plan, now); err != nil {
		return nil, err
	}
	candidates := make([]string, len(plan.Connectors))
	for i := range candidates {
		candidates[i] = ids.NewAt("act_", now)
	}
	details, created, err := s.store.Plan(ctx, PlanInput{Plan: plan, IDs: candidates, Now: now, Limit: QueueLimit})
	if err != nil {
		return nil, err
	}
	for i, detail := range details {
		if i < len(created) && created[i] {
			s.note("planned", detail)
		}
	}
	return actions(details), nil
}

func (s *Service) Get(ctx context.Context, tenant, environment, actionID string) (Detail, bool, error) {
	if validSpace(tenant, environment) != nil || !plain(actionID, 1, 80) {
		return Detail{}, false, nil
	}
	return s.store.Action(ctx, Space{tenant, environment}, actionID, s.now())
}

func (s *Service) Children(ctx context.Context, tenant, environment, parentID string) ([]Detail, error) {
	if validSpace(tenant, environment) != nil || !plain(parentID, 1, 80) {
		return nil, nil
	}
	return s.store.Children(ctx, Space{tenant, environment}, parentID, s.now())
}

func (s *Service) List(ctx context.Context, tenant, environment string, limit int) ([]Detail, error) {
	if err := validSpace(tenant, environment); err != nil {
		return nil, err
	}
	if limit < 1 {
		limit = listDefault
	}
	return s.store.List(ctx, Space{tenant, environment}, s.now(), min(limit, listMax))
}

func (s *Service) Revoke(ctx context.Context, tenant, environment, actionID, operationID, reason, actor string) (string, Status, error) {
	if err := validSpace(tenant, environment); err != nil {
		return "", 0, err
	}
	if !operationShape.MatchString(operationID) || !plain(reason, 1, 250) || !plain(actor, 0, 100) {
		return "", 0, fmt.Errorf("%w: rollback operation or reason", ErrInvalid)
	}
	if !plain(actionID, 1, 80) {
		return "", Missing, nil
	}
	now := s.now()
	receipt, status, changed, err := s.store.Revoke(ctx, RevokeInput{
		Space: Space{tenant, environment}, TargetID: actionID, OperationID: operationID, Reason: reason, Actor: actor, Receipt: ids.NewAt("rcp_", now), Now: now,
	})
	if err != nil {
		return "", 0, err
	}
	for _, detail := range changed {
		s.note("rollback requested", detail)
	}
	return receipt, status, nil
}

func (s *Service) RevokeParent(ctx context.Context, tenant, environment, parentID, operationID, reason, actor string) ([]string, error) {
	if err := validSpace(tenant, environment); err != nil {
		return nil, err
	}
	if !operationShape.MatchString(operationID) || !plain(reason, 1, 250) || !plain(actor, 0, 100) {
		return nil, fmt.Errorf("%w: rollback operation or reason", ErrInvalid)
	}
	if !plain(parentID, 1, 80) {
		return nil, ErrNotFound
	}
	now := s.now()
	children, status, changed, err := s.store.RevokeParent(ctx, RevokeInput{
		Space: Space{tenant, environment}, TargetID: parentID, OperationID: operationID, Reason: reason, Actor: actor, Receipt: ids.NewAt("rcp_", now), Now: now,
	})
	if err != nil {
		return nil, err
	}
	switch status {
	case Conflict:
		return nil, ErrConflict
	case Missing:
		return nil, ErrNotFound
	}
	for _, detail := range changed {
		s.note("rollback requested", detail)
	}
	return children, nil
}

func (s *Service) Halt(ctx context.Context, tenant, environment, level, reason, actor string) error {
	if err := validSpace(tenant, environment); err != nil {
		return err
	}
	if level != HaltAdds && level != HaltAll {
		return fmt.Errorf("%w: stop level must be adds or all", ErrInvalid)
	}
	if !plain(reason, 1, 250) || !plain(actor, 0, 100) {
		return fmt.Errorf("%w: stop reason", ErrInvalid)
	}
	if err := s.store.Halt(ctx, Space{tenant, environment}, level, reason, actor, s.now()); err != nil {
		return err
	}
	s.remark("stopped", tenant, environment, level, "")
	return nil
}

func (s *Service) Resume(ctx context.Context, tenant, environment, actor string) error {
	if err := validSpace(tenant, environment); err != nil {
		return err
	}
	if !plain(actor, 0, 100) {
		return fmt.Errorf("%w: actor", ErrInvalid)
	}
	if err := s.store.Resume(ctx, Space{tenant, environment}); err != nil {
		return err
	}
	s.remark("resumed", tenant, environment, "", "")
	return nil
}

func (s *Service) Halted(ctx context.Context, tenant, environment string) (string, string, error) {
	if err := validSpace(tenant, environment); err != nil {
		return "", "", err
	}
	level, reason, _, err := s.store.Halted(ctx, Space{tenant, environment})
	return level, reason, err
}

func (s *Service) ResumeConnector(ctx context.Context, tenant, environment, connectorID string) error {
	if err := validSpace(tenant, environment); err != nil {
		return err
	}
	if !connectorShape.MatchString(connectorID) {
		return fmt.Errorf("%w: connector id", ErrInvalid)
	}
	if err := s.store.ResumeConnector(ctx, Space{tenant, environment}, connectorID, s.now()); err != nil {
		return err
	}
	s.remark("connector resumed", tenant, environment, connectorID, "")
	return nil
}

func (s *Service) Stats(ctx context.Context, tenant, environment string) (Stats, error) {
	if err := validSpace(tenant, environment); err != nil {
		return Stats{}, err
	}
	return s.store.Stats(ctx, Space{tenant, environment}, s.now())
}

func (s *Service) Alerts(ctx context.Context, tenant, environment string, limit int) ([]Alert, error) {
	if err := validSpace(tenant, environment); err != nil {
		return nil, err
	}
	if limit < 1 {
		limit = listDefault
	}
	return s.store.Alerts(ctx, Space{tenant, environment}, min(limit, listMax))
}
