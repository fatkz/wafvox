package policies

import (
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const (
	markerDefaultLimit = 200
	markerMaxLimit     = 500
	markerMaxRange     = 400 * 24 * time.Hour
)

type marker struct {
	At            string  `json:"at"`
	Kind          string  `json:"kind"`
	SiteID        string  `json:"site_id"`
	EnvironmentID string  `json:"environment_id"`
	VersionID     string  `json:"version_id"`
	VersionLabel  string  `json:"version_label"`
	Serial        int64   `json:"serial"`
	ActorType     string  `json:"actor_type"`
	RestoredLabel *string `json:"restored_label"`
}

type markerList struct {
	From          string   `json:"from"`
	To            string   `json:"to"`
	SiteID        *string  `json:"site_id"`
	EnvironmentID *string  `json:"environment_id"`
	Items         []marker `json:"items"`
	Truncated     bool     `json:"truncated"`
}

func markerKind(action, step string) string {
	switch action {
	case "policy.build":
		return "publish"
	case "policy.observe":
		return "observe"
	case "policy.rollback":
		return "rollback"
	case "policy.rollout":
		if step == "canary" {
			return "canary"
		}
		return "rollout"
	case "policy.cancel":
		if step == "observe" {
			return "cancel_observe"
		}
		return "cancel_canary"
	}
	return ""
}

func optionalID(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

const markerQuery = `SELECT a.at, a.action, coalesce(a.summary->>'step', ''), a.summary->>'restored_label', a.actor_type, v.id::text, v.label, v.serial, v.site_id::text, s.environment_id::text
	FROM waf.audit_log a
	JOIN LATERAL (
		SELECT p.id, p.label, p.serial, p.site_id FROM waf.policy_versions p
		WHERE p.org_id = a.org_id AND p.id = CASE WHEN a.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN a.target_id::uuid END LIMIT 1
	) v ON true
	JOIN waf.sites s ON s.org_id = a.org_id AND s.id = v.site_id
	WHERE a.org_id = $1::uuid AND a.target_type = 'policy_version' AND a.at >= $2 AND a.at < $3
		AND a.action IN ('policy.build', 'policy.observe', 'policy.rollout', 'policy.cancel', 'policy.rollback')
		AND ($4 = '' OR v.site_id = nullif($4, '')::uuid) AND ($5 = '' OR s.environment_id = nullif($5, '')::uuid)
	ORDER BY a.at DESC, a.id DESC LIMIT $6`

func (s *service) markers(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query := r.URL.Query()
	from, fromErr := time.Parse(time.RFC3339, query.Get("from"))
	to, toErr := time.Parse(time.RFC3339, query.Get("to"))
	if fromErr != nil || toErr != nil || !from.Before(to) {
		core.Fail(w, http.StatusBadRequest, "RANGE_INVALID")
		return
	}
	if to.Sub(from) > markerMaxRange {
		core.Fail(w, http.StatusBadRequest, "RANGE_TOO_LARGE")
		return
	}
	siteID, environment := query.Get("site"), query.Get("environment")
	if siteID != "" && !core.UUID.MatchString(siteID) {
		core.Fail(w, http.StatusBadRequest, "SITE_INVALID")
		return
	}
	if environment != "" && !core.UUID.MatchString(environment) {
		core.Fail(w, http.StatusBadRequest, "ENVIRONMENT_INVALID")
		return
	}
	if actor.Environment != "" {
		environment = actor.Environment
	}
	limit := markerDefaultLimit
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
			return
		}
		limit = min(parsed, markerMaxLimit)
	}
	out := markerList{From: stamp(from), To: stamp(to), SiteID: optionalID(siteID), EnvironmentID: optionalID(environment), Items: []marker{}}
	ctx := r.Context()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, markerQuery, actor.OrgID, from, to, siteID, environment, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item marker
			var at time.Time
			var action, step string
			if err := rows.Scan(&at, &action, &step, &item.RestoredLabel, &item.ActorType, &item.VersionID, &item.VersionLabel, &item.Serial, &item.SiteID, &item.EnvironmentID); err != nil {
				return err
			}
			item.At, item.Kind = stamp(at), markerKind(action, step)
			out.Items = append(out.Items, item)
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	if len(out.Items) > limit {
		out.Items, out.Truncated = out.Items[:limit], true
	}
	core.JSON(w, http.StatusOK, out)
}
