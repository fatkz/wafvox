package policies

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5"
)

func enforcementGate(ctx context.Context, tx pgx.Tx, kind, siteID, versionID string) error {
	if kind != "production" {
		return nil
	}
	enforcing, ready := false, false
	err := tx.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM waf.policy_versions v, jsonb_array_elements(coalesce(v.bundle -> 'routes', '[]'::jsonb)) r WHERE v.id = $2 AND r ->> 'mode' = 'enforce'),
		(SELECT waf.site_enforcement_ready(s.id, s.enforcement_ready) FROM waf.sites s WHERE s.id = $1)`, siteID, versionID).Scan(&enforcing, &ready)
	if err != nil {
		return err
	}
	if enforcing && !ready {
		return rejectWith(http.StatusConflict, "SITE_NOT_READY", map[string]any{"site_id": siteID})
	}
	return nil
}
