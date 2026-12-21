package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

type certificate struct {
	Serial   string `json:"serial"`
	NotAfter string `json:"not_after"`
	Revoked  bool   `json:"revoked"`
}

type origin struct {
	Kind    string  `json:"kind"`
	TokenID *string `json:"join_token_id"`
	Label   *string `json:"label"`
}

type agent struct {
	ID            string       `json:"id"`
	SiteID        string       `json:"site_id"`
	Name          string       `json:"name"`
	Status        string       `json:"status"`
	Version       string       `json:"version"`
	PolicyVersion string       `json:"policy_version"`
	Health        string       `json:"health"`
	EnrolledAt    string       `json:"enrolled_at"`
	LastSeenAt    *string      `json:"last_seen_at"`
	Certificate   *certificate `json:"certificate"`
	Connected     bool         `json:"connected"`
	Inactive      bool         `json:"inactive"`
	Origin        origin       `json:"origin"`
}

func (a *api) listAgents(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	limits, ok := paging(w, r)
	if !ok {
		return
	}
	filter := r.URL.Query().Get("site")
	if filter != "" && !core.UUID.MatchString(filter) {
		core.Fail(w, http.StatusBadRequest, "SITE_INVALID")
		return
	}
	ctx := r.Context()
	a.sweep(ctx, actor.OrgID)
	now := a.app.Now()
	items := []agent{}
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT g.id::text, g.site_id::text, g.name, g.status, g.version, g.policy_version, g.health, g.enrolled_at, g.last_seen_at, c.serial, c.not_after, c.revoked, g.join_token_id::text, t.label
			FROM waf.agents g
			JOIN waf.sites s ON s.id = g.site_id AND s.org_id = g.org_id
			LEFT JOIN waf.join_tokens t ON t.org_id = g.org_id AND t.id = g.join_token_id
			LEFT JOIN LATERAL (
				SELECT k.serial, k.not_after, k.revoked_at IS NOT NULL AS revoked FROM waf.agent_certificates k
				WHERE k.org_id = g.org_id AND k.agent_id = g.id
				ORDER BY (k.revoked_at IS NULL) DESC, k.not_before DESC, k.created_at DESC, k.serial LIMIT 1
			) c ON true
			WHERE ($1 = '' OR g.site_id = nullif($1, '')::uuid)
			AND ($2 = '' OR s.environment_id = nullif($2, '')::uuid)
			AND ($3 = '' OR (g.enrolled_at, g.id) > (SELECT x.enrolled_at, x.id FROM waf.agents x WHERE x.id = nullif($3, '')::uuid))
			ORDER BY g.enrolled_at, g.id LIMIT $4`, filter, actor.Environment, limits.after, limits.limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item agent
			var enrolled time.Time
			var seen, notAfter *time.Time
			var serial *string
			var revoked *bool
			item.Origin.Kind = "enrollment"
			if err := rows.Scan(&item.ID, &item.SiteID, &item.Name, &item.Status, &item.Version, &item.PolicyVersion, &item.Health, &enrolled, &seen, &serial, &notAfter, &revoked, &item.Origin.TokenID, &item.Origin.Label); err != nil {
				return err
			}
			if item.Origin.TokenID != nil {
				item.Origin.Kind = "join_token"
			}
			item.EnrolledAt = stamp(enrolled)
			item.LastSeenAt = stampOptional(seen)
			if serial != nil && notAfter != nil && revoked != nil {
				item.Certificate = &certificate{Serial: *serial, NotAfter: stamp(*notAfter), Revoked: *revoked}
			}
			item.Connected = item.Status == "active" && seen != nil && now.Sub(*seen) <= connectedWindow
			item.Inactive = item.Status == "active" && (item.Certificate == nil || item.Certificate.Revoked || !notAfter.After(now))
			items = append(items, item)
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, items)
}

func reasonText(value *string) (string, bool) {
	if value == nil || !utf8.ValidString(*value) {
		return "", false
	}
	text := strings.TrimSpace(*value)
	if length := utf8.RuneCountInString(text); length < minReasonLength || length > maxReasonLength {
		return "", false
	}
	for _, r := range text {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return text, true
}

func (a *api) revokeAgent(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "agent", "AGENT_UNKNOWN")
	if !ok {
		return
	}
	if !a.app.Fresh(w, actor) {
		return
	}
	var in struct {
		Reason *string `json:"reason"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	reason, ok := reasonText(in.Reason)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "REASON_INVALID")
		return
	}
	ctx := r.Context()
	now := a.app.Now()
	already := false
	var revokedAt *time.Time
	var successor string
	var siteID string
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		status, envID := "", ""
		err := tx.QueryRow(ctx, "SELECT g.status, g.site_id::text, s.environment_id::text, g.revoked_at FROM waf.agents g JOIN waf.sites s ON s.id = g.site_id AND s.org_id = g.org_id WHERE g.id = $1 FOR UPDATE OF g", id).Scan(&status, &siteID, &envID, &revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusNotFound, "AGENT_UNKNOWN")
		}
		if err != nil {
			return err
		}
		already = status == "revoked"
		if !already {
			successor, err = a.pickSuccessor(ctx, tx, id, siteID, envID, now)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE waf.agents SET status = 'revoked', revoked_at = $1 WHERE id = $2", now, id); err != nil {
				return err
			}
			revokedAt = &now
		}
		tag, err := tx.Exec(ctx, "UPDATE waf.agent_certificates SET revoked_at = $1, revoke_reason = $2 WHERE agent_id = $3 AND revoked_at IS NULL", now, reason, id)
		if err != nil {
			return err
		}
		if already && tag.RowsAffected() == 0 {
			return nil
		}
		audit := map[string]any{"site_id": siteID, "certificates": tag.RowsAffected()}
		if !already {
			audit["successor"] = successor
		}
		return a.app.Audit(ctx, tx, actor, "agent.revoke", "agent", id, audit, reason)
	})
	if failed(w, err) {
		return
	}
	var handover any
	if !already {
		handover = a.handoverTasks(ctx, actor, id, siteID, successor)
	}
	out := map[string]any{"id": id, "status": "revoked", "revoked_at": stampOptional(revokedAt), "already_revoked": already}
	if handover != nil {
		out["handover"] = handover
	}
	core.JSON(w, http.StatusOK, out)
}

func (a *api) pickSuccessor(ctx context.Context, tx pgx.Tx, agentID, siteID, envID string, now time.Time) (string, error) {
	var successor string
	err := tx.QueryRow(ctx, `SELECT g.id::text FROM waf.agents g
		JOIN waf.sites s ON s.id = g.site_id AND s.org_id = g.org_id
		WHERE g.id <> $1 AND g.site_id = $2 AND s.environment_id = $3::uuid
		AND g.status = 'active' AND g.last_seen_at > $4
		ORDER BY g.last_seen_at DESC LIMIT 1`, agentID, siteID, envID, now.Add(-connectedWindow)).Scan(&successor)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return successor, err
}

func (a *api) handoverTasks(ctx context.Context, actor *core.Actor, agentID, agentSiteID, successor string) map[string]any {
	if successor == "" {
		return map[string]any{"state": "no_successor"}
	}
	payload := map[string]string{"from": agentID, "to": successor}
	var commandID string
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		now := a.app.Now()
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, "INSERT INTO waf.agent_commands (org_id, site_id, kind, payload, created_by, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text",
			actor.OrgID, agentSiteID, "ownership.handover", encoded, actor.UserID, now, now.Add(30*time.Second)).Scan(&commandID)
	})
	if err != nil || commandID == "" {
		return map[string]any{"state": "no_successor"}
	}
	result := a.awaitHandover(ctx, actor.OrgID, commandID)
	result["successor"] = successor
	result["command_id"] = commandID
	return result
}

const (
	handoverWait = 3 * time.Second
	handoverPoll = 200 * time.Millisecond
)

func (a *api) awaitHandover(ctx context.Context, org, commandID string) map[string]any {
	deadline := time.NewTimer(handoverWait)
	defer deadline.Stop()
	tick := time.NewTicker(handoverPoll)
	defer tick.Stop()
	store := context.WithoutCancel(ctx)
	for {
		expired := false
		select {
		case <-ctx.Done():
			expired = true
		case <-deadline.C:
			expired = true
		case <-tick.C:
		}
		var state, code string
		var result []byte
		err := a.app.Tx(store, org, "", func(tx pgx.Tx) error {
			return tx.QueryRow(store, "SELECT state, result, error_code FROM waf.agent_commands WHERE id = $1", commandID).Scan(&state, &result, &code)
		})
		if err != nil {
			return map[string]any{"state": "queued"}
		}
		switch state {
		case "done":
			return a.parseHandoverResult(result)
		case "failed", "expired":
			return map[string]any{"state": "queued"}
		}
		if expired {
			return map[string]any{"state": "queued"}
		}
	}
}

func (a *api) parseHandoverResult(raw []byte) map[string]any {
	var parsed struct {
		Moved     int `json:"moved"`
		Ownerless int `json:"ownerless"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return map[string]any{"state": "queued"}
	}
	return map[string]any{"state": "done", "handed_over": parsed.Moved, "ownerless": parsed.Ownerless}
}
