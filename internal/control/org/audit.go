package org

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

type entry struct {
	ID         int64           `json:"id"`
	At         time.Time       `json:"at"`
	ActorType  string          `json:"actor_type"`
	ActorID    string          `json:"actor_id"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	Summary    json.RawMessage `json:"summary"`
	Reason     string          `json:"reason"`
}

func (s *service) audit(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if actor.Environment != "" {
		core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	size, ok := limit(w, r)
	if !ok {
		return
	}
	var before *int64
	if raw := r.URL.Query().Get("before"); raw != "" {
		value, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || value < 1 {
			core.Fail(w, http.StatusBadRequest, "CURSOR_INVALID")
			return
		}
		before = &value
	}
	ctx := r.Context()
	out := []entry{}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id, at, actor_type, actor_id, action, target_type, target_id, summary::text, reason FROM waf.audit_log WHERE org_id = $1 AND ($2::bigint IS NULL OR id < $2::bigint) ORDER BY id DESC LIMIT $3", actor.OrgID, before, size)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item entry
			var summary string
			if err := rows.Scan(&item.ID, &item.At, &item.ActorType, &item.ActorID, &item.Action, &item.TargetType, &item.TargetID, &summary, &item.Reason); err != nil {
				return err
			}
			item.At, item.Summary = item.At.UTC(), json.RawMessage(summary)
			out = append(out, item)
		}
		return rows.Err()
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, out)
}
