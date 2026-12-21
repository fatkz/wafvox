package org

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const (
	defaultLimit = 50
	maxLimit     = 200
)

type service struct {
	app *core.App
}

type problem struct {
	status int
	code   string
}

func (p problem) Error() string {
	return "request rejected: " + p.code
}

var errStepUp = errors.New("re-authentication required")

func Register(mux *http.ServeMux, app *core.App) {
	s := &service{app: app}
	mux.HandleFunc("GET /api/v1/orgs/{org}", app.Org(core.OrgRead, s.organization))
	mux.HandleFunc("PATCH /api/v1/orgs/{org}", app.Org(core.OrgUpdate, interactive(s.rename)))
	mux.HandleFunc("DELETE /api/v1/orgs/{org}", app.Org(core.OrgDelete, interactive(s.offboard)))
	mux.HandleFunc("GET /api/v1/orgs/{org}/members", app.Org(core.MemberRead, s.members))
	mux.HandleFunc("PATCH /api/v1/orgs/{org}/members/{user}", app.Org(core.MemberUpdate, interactive(s.memberUpdate)))
	mux.HandleFunc("DELETE /api/v1/orgs/{org}/members/{user}", app.Org(core.OrgRead, interactive(s.memberRemove)))
	mux.HandleFunc("POST /api/v1/orgs/{org}/invitations", app.Org(core.MemberInvite, interactive(s.invite)))
	mux.HandleFunc("GET /api/v1/orgs/{org}/invitations", app.Org(core.MemberInvite, s.invitations))
	mux.HandleFunc("DELETE /api/v1/orgs/{org}/invitations/{id}", app.Org(core.MemberInvite, interactive(s.invitationRevoke)))
	mux.HandleFunc("GET /api/v1/orgs/{org}/roles", app.Org(core.MemberRead, s.roles))
	mux.HandleFunc("POST /api/v1/orgs/{org}/roles", app.Org(core.MemberRoles, interactive(s.roleCreate)))
	mux.HandleFunc("PATCH /api/v1/orgs/{org}/roles/{id}", app.Org(core.MemberRoles, interactive(s.roleUpdate)))
	mux.HandleFunc("DELETE /api/v1/orgs/{org}/roles/{id}", app.Org(core.MemberRoles, interactive(s.roleDelete)))
	mux.HandleFunc("GET /api/v1/invitations/lookup", s.invitationLookup)
	mux.HandleFunc("POST /api/v1/invitations/accept", app.Session(s.invitationAccept))
	mux.HandleFunc("POST /api/v1/invitations/register", s.invitationRegister)
	mux.HandleFunc("POST /api/v1/orgs/{org}/api-keys", app.Org(core.KeyWrite, interactive(s.keyCreate)))
	mux.HandleFunc("GET /api/v1/orgs/{org}/api-keys", app.Org(core.KeyRead, s.keys))
	mux.HandleFunc("DELETE /api/v1/orgs/{org}/api-keys/{id}", app.Org(core.KeyWrite, interactive(s.keyRevoke)))
	mux.HandleFunc("GET /api/v1/orgs/{org}/audit", app.Org(core.AuditRead, s.audit))
}

func interactive(next core.Handler) core.Handler {
	return func(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
		if actor.Kind != "user" {
			core.Fail(w, http.StatusForbidden, "SESSION_REQUIRED")
			return
		}
		next(w, r, actor)
	}
}

func fail(w http.ResponseWriter, err error) {
	var known problem
	if errors.As(err, &known) {
		core.Fail(w, known.status, known.code)
		return
	}
	core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
}

func text(value *string, longest int) (string, bool) {
	if value == nil {
		return "", false
	}
	trimmed := strings.TrimSpace(*value)
	if length := utf8.RuneCountInString(trimmed); length < 1 || length > longest {
		return "", false
	}
	if strings.ContainsFunc(trimmed, unicode.IsControl) {
		return "", false
	}
	return trimmed, true
}

func limit(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return defaultLimit, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
		return 0, false
	}
	return min(value, maxLimit), true
}

func after(w http.ResponseWriter, r *http.Request) (*string, bool) {
	raw := r.URL.Query().Get("after")
	if raw == "" {
		return nil, true
	}
	if !core.UUID.MatchString(raw) {
		core.Fail(w, http.StatusBadRequest, "CURSOR_INVALID")
		return nil, false
	}
	return &raw, true
}

type organization struct {
	ID            string    `json:"id"`
	Slug          string    `json:"slug"`
	Name          string    `json:"name"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	Role          string    `json:"role"`
	RoleName      string    `json:"role_name"`
	CustomRoleID  *string   `json:"custom_role_id"`
	EnvironmentID *string   `json:"environment_id"`
	Permissions   []string  `json:"permissions"`
}

func optional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func load(ctx context.Context, tx pgx.Tx, actor *core.Actor) (organization, error) {
	out := organization{ID: actor.OrgID, Role: actor.Role, RoleName: actor.RoleName, CustomRoleID: optional(actor.CustomRoleID), EnvironmentID: optional(actor.Environment), Permissions: actor.PermissionList()}
	err := tx.QueryRow(ctx, "SELECT slug, name, status, created_at FROM waf.organizations WHERE id = $1 AND status <> 'deleted'", actor.OrgID).Scan(&out.Slug, &out.Name, &out.Status, &out.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, problem{http.StatusNotFound, "ORGANIZATION_UNKNOWN"}
	}
	out.CreatedAt = out.CreatedAt.UTC()
	return out, err
}

func (s *service) organization(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var out organization
	err := s.app.AsOrg(r.Context(), actor, func(tx pgx.Tx) error {
		var err error
		out, err = load(r.Context(), tx, actor)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) rename(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		Name *string `json:"name"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	name, ok := text(in.Name, 120)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return
	}
	ctx := r.Context()
	var out organization
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.organizations SET name = $2 WHERE id = $1 AND status <> 'deleted' AND name <> $2", actor.OrgID, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			if err := s.app.Audit(ctx, tx, actor, "organization.update", "organization", actor.OrgID, map[string]any{"name": name}, ""); err != nil {
				return err
			}
		}
		out, err = load(ctx, tx, actor)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) offboard(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	var in struct {
		ConfirmSlug *string `json:"confirm_slug"`
		Reason      *string `json:"reason"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.ConfirmSlug == nil || *in.ConfirmSlug == "" {
		core.Fail(w, http.StatusBadRequest, "CONFIRMATION_MISMATCH")
		return
	}
	reason, ok := text(in.Reason, 250)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "REASON_INVALID")
		return
	}
	ctx := r.Context()
	var revoked *int
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var slug string
		err := tx.QueryRow(ctx, "SELECT slug FROM waf.organizations WHERE id = $1 AND status <> 'deleted' FOR NO KEY UPDATE", actor.OrgID).Scan(&slug)
		if errors.Is(err, pgx.ErrNoRows) {
			return problem{http.StatusNotFound, "ORGANIZATION_UNKNOWN"}
		}
		if err != nil {
			return err
		}
		if slug != *in.ConfirmSlug {
			return problem{http.StatusBadRequest, "CONFIRMATION_MISMATCH"}
		}
		if err := s.app.Audit(ctx, tx, actor, "organization.delete_request", "organization", actor.OrgID, map[string]any{"slug": slug}, reason); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT waf.org_offboard($1)", s.app.Now()).Scan(&revoked); err != nil {
			return err
		}
		if revoked == nil {
			return problem{http.StatusForbidden, "PERMISSION_DENIED"}
		}
		if _, err = tx.Exec(ctx, "SELECT waf.usage_purge($1::uuid)", actor.OrgID); err != nil {
			return err
		}
		for _, table := range []string{"alert_deliveries", "alerts", "alert_endpoints", "alert_rules", "alert_state", "event_disputes"} {
			if _, err = tx.Exec(ctx, "DELETE FROM waf."+table+" WHERE org_id = $1::uuid", actor.OrgID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, map[string]int{"revoked_certificates": *revoked})
}
