package usage

import (
	"context"
	"time"
)

type Store interface {
	Ingest(ctx context.Context, org string, in Intake) (IngestResult, error)

	Totals(ctx context.Context, org string, query Query) ([]Bucket, error)
	Routes(ctx context.Context, org string, query Query, limit int) ([]RouteTotal, error)
	Reasons(ctx context.Context, org string, query Query, limit int) ([]ReasonTotal, error)
	Refusals(ctx context.Context, org string, query Query, by string, limit int) ([]RefusalRow, error)
	StoredRows(ctx context.Context, org string) (int64, error)

	Streams(ctx context.Context, org string, scope Scope) ([]Stream, error)
	Gaps(ctx context.Context, org string, scope Scope) ([]GapRecord, error)
	EpochChanges(ctx context.Context, org string, scope Scope) ([]EpochChange, error)
	Conflicts(ctx context.Context, org string, scope Scope) ([]Conflict, error)

	Agents(ctx context.Context, org string) ([]AgentState, error)
	Events(ctx context.Context, org, site string, from, to time.Time) (EventCounts, error)
	Site(ctx context.Context, org, site string) (string, bool, error)

	Retention(ctx context.Context, org string) (Retention, error)
	UpdateRetention(ctx context.Context, org string, change func(current Retention) (Retention, AuditEntry, error)) (Retention, error)

	Cleanup(ctx context.Context, now time.Time) (CleanupResult, error)
}
