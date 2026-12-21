package enforce

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
)

type Observation struct {
	Event                Event
	Now                  time.Time
	Limits               Limits
	Guarded              bool
	Targets              []string
	IncidentID           string
	SessionRestrictionID string
	IPRestrictionID      string
	JobIDs               []string
}

type Outcome struct {
	Excluded     string
	IPCount      int
	SessionCount int
	Alert        *Incident
	Created      []Restriction
	Active       []Restriction
	Jobs         []Job
	Review       bool
}

type Store interface {
	Observe(ctx context.Context, in Observation) (Outcome, error)
	Counts(ctx context.Context, scope Scope, session, ip string, since time.Time) (ipCount, sessionCount int, err error)
	Active(ctx context.Context, tenant, environment string, now time.Time) ([]Restriction, error)
	Restrictions(ctx context.Context, tenant, environment string, now time.Time, limit int) ([]Restriction, error)
	Revoke(ctx context.Context, tenant, environment, id, reason, actor string, now time.Time) (Restriction, bool, error)
	Impose(ctx context.Context, item Restriction, now time.Time) (Restriction, bool, error)
	Jobs(ctx context.Context, tenant, environment string, now time.Time, limit int) ([]Job, error)
	Changes(ctx context.Context, tenant, environment string) (<-chan struct{}, error)
	Find(ctx context.Context, tenant, environment string, ids []string) ([]Restriction, error)
}

const hexDigits = "0123456789ABCDEF"

func escape(value, special string) string {
	if !strings.ContainsAny(value, special) {
		return value
	}
	var b strings.Builder
	b.Grow(len(value) + 8)
	for i := range len(value) {
		c := value[i]
		if strings.IndexByte(special, c) < 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&15])
	}
	return b.String()
}

func prefix(tenant, environment string) string {
	return "enf:{" + escape(tenant, "%/{}") + "/" + escape(environment, "%/{}") + "}:"
}

func join(parts ...string) string {
	var b strings.Builder
	for i, part := range parts {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(escape(part, "%|"))
	}
	return b.String()
}

func newest(items []Restriction) {
	slices.SortFunc(items, func(a, b Restriction) int {
		if c := b.StartsAt.Compare(a.StartsAt); c != 0 {
			return c
		}
		return cmp.Compare(b.ID, a.ID)
	})
}

func newestJobs(items []Job) {
	slices.SortFunc(items, func(a, b Job) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return cmp.Compare(b.ID, a.ID)
	})
}
