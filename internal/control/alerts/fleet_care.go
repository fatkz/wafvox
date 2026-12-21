package alerts

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

func OwnerlessTasks(app *core.App) Feed {
	return Feed{Name: "ownerless_tasks", Kinds: []string{KindTaskOwnerless}, Source: SourceFunc(func(ctx context.Context, org string, at time.Time) ([]Finding, error) {
		type row struct {
			site  string
			count int64
		}
		var rows []row
		err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			rs, err := tx.Query(ctx, `SELECT site_id::text, count(*) FROM waf.agent_commands
				WHERE org_id = $1::uuid AND state = 'queued' AND expires_at > $2
				AND NOT EXISTS (SELECT 1 FROM waf.agents a WHERE a.site_id = agent_commands.site_id AND a.status = 'active' AND a.last_seen_at > $3)
				GROUP BY site_id`, org, at, at.Add(-connectedWindow))
			if err != nil {
				return err
			}
			defer rs.Close()
			for rs.Next() {
				var r row
				if err := rs.Scan(&r.site, &r.count); err != nil {
					return err
				}
				rows = append(rows, r)
			}
			return rs.Err()
		})
		if err != nil {
			return nil, err
		}
		out := make([]Finding, 0, len(rows))
		for _, r := range rows {
			out = append(out, Finding{Key: "task_ownerless:" + r.site, Kind: KindTaskOwnerless, Severity: SeverityCritical, SiteID: r.site, Numbers: map[string]float64{"ownerless": float64(r.count)}, FirstSeen: at, LastSeen: at})
		}
		return out, nil
	})}
}

const connectedWindow = 90 * time.Second

func WithheldResponses(app *core.App) Feed {
	return Feed{Name: "withheld_responses", Kinds: []string{KindResponseWithheld}, Source: SourceFunc(func(ctx context.Context, org string, at time.Time) ([]Finding, error) {
		type row struct {
			site  string
			count int64
		}
		var rows []row
		err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			rs, err := tx.Query(ctx, `SELECT site_id::text, sum(response_held) FROM waf.usage_site_minutes
				WHERE org_id = $1::uuid AND minute >= $2 AND minute < $3 AND response_held > 0
				GROUP BY site_id`, org, at.Add(-10*time.Minute).Truncate(time.Minute), at.Truncate(time.Minute))
			if err != nil {
				return err
			}
			defer rs.Close()
			for rs.Next() {
				var r row
				if err := rs.Scan(&r.site, &r.count); err != nil {
					return err
				}
				rows = append(rows, r)
			}
			return rs.Err()
		})
		if err != nil {
			return nil, err
		}
		out := make([]Finding, 0, len(rows))
		for _, r := range rows {
			out = append(out, Finding{Key: "response_withheld:" + r.site, Kind: KindResponseWithheld, Severity: SeverityWarning, SiteID: r.site, Numbers: map[string]float64{"withheld": float64(r.count)}, FirstSeen: at, LastSeen: at})
		}
		return out, nil
	})}
}
