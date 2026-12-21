package tasks

import (
	"context"
	"fmt"
	"time"

	"wafcore/internal/waf"
)

const (
	JobAdd     = "add"
	JobCheck   = "check"
	JobRemove  = "remove"
	JobUncheck = "uncheck"

	CallAdd     = "add"
	CallStatus  = "status"
	CallRemove  = "remove"
	CallPreview = "preview"
	CallHold    = "hold"

	ResultPreview = "preview"
	ResultOurs    = "ours"
	ResultForeign = "foreign"
	ResultPending = "pending"
	ResultPoll    = "poll"
	ResultRetry   = "retry"
	ResultFail    = "fail"
	ResultKeep    = "keep"
	ResultStale   = "stale"
	ResultAbsent  = "absent"
	ResultLost    = "lost"
	ResultAgain   = "again"
	ResultAwait   = "await"
	ResultRedo    = "redo"

	RepairReadd = "readd"
	RepairAdopt = "adopt"

	RepairedNone     = "none"
	RepairedReadded  = "readded"
	RepairedAdopted  = "adopted"
	RepairedRemoved  = "removed"
	RepairedUnknown  = "unknown"
	RepairedInFlight = "inflight"

	causeExpired = "expired"
	causeRevoked = "revoked"
	causeFailed  = "failed"

	codeAddFailed = "ADD_FAILED"
	maxRemoteRef  = 160

	ownerlessSubject = "tasks"
)

type Space struct {
	Tenant      string
	Environment string
}

type PlanInput struct {
	Plan  Plan
	IDs   []string
	Now   time.Time
	Limit int
}

type LeaseInput struct {
	Space  Space
	Worker string
	Now    time.Time
	Length time.Duration
	Defer  time.Duration
}

type Lease struct {
	Token     int64
	Kind      string
	Call      string
	Detail    Detail
	Ref       string
	Operation string
	Claimed   bool
	Version   int
	Conflicts int
	Epoch     int
}

type Completion struct {
	Space     Space
	Lane      string
	Token     int64
	ActionID  string
	Now       time.Time
	Result    string
	Level     string
	Ref       string
	Operation string
	Code      string
	CheckedAt time.Time
	Delay     time.Duration
	Hold      time.Duration
	Count     bool
	Conflict  bool
	Maybe     bool
	Claim     bool
	Pause     bool
	Version   int
	Steps     []waf.Step
}

type RevokeInput struct {
	Space       Space
	TargetID    string
	OperationID string
	Reason      string
	Actor       string
	Receipt     string
	Now         time.Time
}

type Membership struct {
	IP        string
	Ref       string
	Operation string
	Removing  bool
	Verified  bool
	InFlight  bool
	Holders   []string
}

type Repair struct {
	Space       Space
	ConnectorID string
	IP          string
	Ref         string
	Kind        string
	Now         time.Time
}

type HandoverInput struct {
	Space Space
	From  string
	To    string
	Now   time.Time
}

type Handover struct {
	Owner     string
	Moved     []Detail
	Ownerless int
}

type Store interface {
	Plan(ctx context.Context, in PlanInput) ([]Detail, []bool, error)
	Tick(ctx context.Context, space Space, now time.Time, grace time.Duration, limit int) ([]Detail, error)
	Lease(ctx context.Context, in LeaseInput) (Lease, bool, error)
	Complete(ctx context.Context, in Completion) (Detail, bool, error)
	Hold(ctx context.Context, space Space, lane, worker string, now time.Time, length time.Duration) (int64, bool, error)
	Release(ctx context.Context, space Space, lane string, token int64) error
	Revoke(ctx context.Context, in RevokeInput) (string, Status, []Detail, error)
	RevokeParent(ctx context.Context, in RevokeInput) ([]string, Status, []Detail, error)
	Halt(ctx context.Context, space Space, level, reason, actor string, now time.Time) error
	Resume(ctx context.Context, space Space) error
	Halted(ctx context.Context, space Space) (level, reason, actor string, err error)
	Paused(ctx context.Context, space Space, connectorID string) (bool, error)
	ResumeConnector(ctx context.Context, space Space, connectorID string, now time.Time) error
	Action(ctx context.Context, space Space, actionID string, now time.Time) (Detail, bool, error)
	Children(ctx context.Context, space Space, parentID string, now time.Time) ([]Detail, error)
	List(ctx context.Context, space Space, now time.Time, limit int) ([]Detail, error)
	Stats(ctx context.Context, space Space, now time.Time) (Stats, error)
	Alerts(ctx context.Context, space Space, limit int) ([]Alert, error)
	Raise(ctx context.Context, space Space, alert Alert, subject string, now time.Time) error
	Settle(ctx context.Context, space Space, kind, subject string, now time.Time) error
	Ledger(ctx context.Context, space Space, connectorID string, now time.Time) ([]Membership, error)
	Repair(ctx context.Context, in Repair) (string, error)
	Handover(ctx context.Context, in HandoverInput) (Handover, error)
}

func jobClass(kind, mode string) int {
	switch kind {
	case JobRemove:
		return 0
	case JobAdd:
		if mode == waf.ModeDryRun {
			return 3
		}
		return 2
	}
	return 1
}

func classAllowed(class int, halt string) bool {
	switch halt {
	case HaltAdds:
		return class != 2
	case HaltAll:
		return class == 1 || class == 3
	}
	return true
}

func active(state string) bool {
	return state == StatePending || state == StateSubmitted || state == StateConfirmed
}

func alertID(serial int64) string {
	return fmt.Sprintf("alr_%012d", serial)
}

func wireRef(ref string) string {
	if len(ref) > maxRemoteRef {
		return ""
	}
	return ref
}

func instant(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func visible(finished int64, job string, now int64) bool {
	return finished == 0 || job != "" || finished+Retention.Milliseconds() > now
}
