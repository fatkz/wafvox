package events

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

var errStaffUnknown = errors.New("support staff not found")

type grantInput struct {
	StaffEmail string `json:"staff_email"`
	Reason     string `json:"reason"`
	Hours      int    `json:"hours"`
}

type grantView struct {
	ID          string     `json:"id"`
	StaffUserID string     `json:"staff_user_id"`
	GrantedBy   string     `json:"granted_by"`
	Reason      string     `json:"reason"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	CreatedAt   time.Time  `json:"created_at"`
	Active      bool       `json:"active"`
}

func (s *service) grantCreate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	var in grantInput
	if !core.Decode(w, r, &in) {
		return
	}
	in.StaffEmail, in.Reason = strings.TrimSpace(in.StaffEmail), strings.TrimSpace(in.Reason)
	if length := utf8.RuneCountInString(in.StaffEmail); length < 3 || length > 254 {
		core.Fail(w, http.StatusBadRequest, "STAFF_EMAIL_INVALID")
		return
	}
	if !plain(in.Reason, 5, 250) {
		core.Fail(w, http.StatusBadRequest, "REASON_INVALID")
		return
	}
	if in.Hours < 1 || in.Hours > 72 {
		core.Fail(w, http.StatusBadRequest, "HOURS_INVALID")
		return
	}
	now := s.app.Now().UTC()
	view := grantView{GrantedBy: actor.UserID, Reason: in.Reason, ExpiresAt: now.Add(time.Duration(in.Hours) * time.Hour), CreatedAt: now, Active: true}
	ctx := r.Context()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var staff *string
		if err := tx.QueryRow(ctx, "SELECT waf.staff_by_email($1)::text", in.StaffEmail).Scan(&staff); err != nil {
			return err
		}
		if staff == nil {
			return errStaffUnknown
		}
		view.StaffUserID = *staff
		if err := tx.QueryRow(ctx, "INSERT INTO waf.support_grants (org_id, staff_user_id, granted_by, reason, expires_at, created_at) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6) RETURNING id::text",
			actor.OrgID, view.StaffUserID, actor.UserID, in.Reason, view.ExpiresAt, now).Scan(&view.ID); err != nil {
			return err
		}
		return s.app.Audit(ctx, tx, actor, "support.grant", "support_grant", view.ID, map[string]any{"staff_user_id": view.StaffUserID, "hours": in.Hours, "expires_at": view.ExpiresAt}, in.Reason)
	})
	if errors.Is(err, errStaffUnknown) {
		core.Fail(w, http.StatusNotFound, "STAFF_UNKNOWN")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusCreated, view)
}

func (s *service) grantList(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	now := s.app.Now()
	items := []grantView{}
	err := s.app.AsOrg(r.Context(), actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), "SELECT id::text, staff_user_id::text, granted_by::text, reason, expires_at, revoked_at, created_at FROM waf.support_grants WHERE org_id = $1::uuid ORDER BY created_at DESC, id LIMIT 200", actor.OrgID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g grantView
			if err := rows.Scan(&g.ID, &g.StaffUserID, &g.GrantedBy, &g.Reason, &g.ExpiresAt, &g.RevokedAt, &g.CreatedAt); err != nil {
				return err
			}
			g.ExpiresAt, g.CreatedAt = g.ExpiresAt.UTC(), g.CreatedAt.UTC()
			if g.RevokedAt != nil {
				revoked := g.RevokedAt.UTC()
				g.RevokedAt = &revoked
			}
			g.Active = g.RevokedAt == nil && g.ExpiresAt.After(now)
			items = append(items, g)
		}
		return rows.Err()
	})
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *service) grantRevoke(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id := r.PathValue("id")
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, "SUPPORT_GRANT_UNKNOWN")
		return
	}
	now := s.app.Now().UTC()
	ctx := r.Context()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var staff string
		if err := tx.QueryRow(ctx, "UPDATE waf.support_grants SET revoked_at = $1 WHERE id = $2::uuid AND org_id = $3::uuid AND revoked_at IS NULL RETURNING staff_user_id::text", now, id, actor.OrgID).Scan(&staff); err != nil {
			return err
		}
		return s.app.Audit(ctx, tx, actor, "support.revoke", "support_grant", id, map[string]any{"staff_user_id": staff}, "")
	})
	if errors.Is(err, pgx.ErrNoRows) {
		core.Fail(w, http.StatusNotFound, "SUPPORT_GRANT_UNKNOWN")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"id": id, "revoked_at": now})
}
