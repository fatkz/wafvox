package decisionapi

import (
	"context"
	"time"
)

const (
	MaxBody      = 64 << 10
	ReplayTTL    = 120 * time.Second
	RecordTTL    = 15 * time.Minute
	EventTTL     = RecordTTL
	QueueTTL     = RecordTTL
	OperationTTL = 7 * 24 * time.Hour
	QueueLimit   = 1_000_000
)

type Scope struct {
	Tenant      string
	Environment string
}

type Reservation struct {
	Won         bool
	Fingerprint string
	Payload     []byte
}

type Status uint8

const (
	Accepted Status = iota + 1
	Duplicate
	Conflict
	Missing
	Full
)

type OutcomeEntry struct {
	EventID     string
	DecisionID  string
	Fingerprint string
	Content     string
	Receipt     string
	Entry       []byte
}

type RevokeRequest struct {
	ActionID    string
	OperationID string
	Fingerprint string
	Receipt     string
	Reason      string
	Caller      string
	Now         time.Time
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

const (
	StatePending   = "pending"
	StateSubmitted = "submitted"
	StateConfirmed = "confirmed"
	StateRevoking  = "revoking"
	StateRevoked   = "revoked"
	StateExpired   = "expired"
	StateFailed    = "failed"
)

func Active(state string) bool {
	return state == StatePending || state == StateSubmitted || state == StateConfirmed
}

type Store interface {
	Reserve(ctx context.Context, scope Scope, requestID, fingerprint string, payload, record []byte, decisionID string) (Reservation, error)
	Replay(ctx context.Context, scope Scope, requestID string) ([]byte, bool, error)
	PutRecord(ctx context.Context, scope Scope, decisionID string, record []byte) error
	Record(ctx context.Context, scope Scope, decisionID string) ([]byte, bool, error)
	Enqueue(ctx context.Context, scope Scope, entry OutcomeEntry) (string, Status, error)
	Outcomes(ctx context.Context, scope Scope, limit int) ([][]byte, error)
	PutAction(ctx context.Context, scope Scope, action Action) (bool, error)
	Action(ctx context.Context, scope Scope, id string, now time.Time) (Action, bool, error)
	Revoke(ctx context.Context, scope Scope, req RevokeRequest) (string, Status, error)
	Settle(ctx context.Context, scope Scope, now time.Time) (int, error)
	Ping(ctx context.Context) error
}
