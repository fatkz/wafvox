package org

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
)

const (
	invitationTTL  = 7 * 24 * time.Hour
	lookupWindow   = 15 * time.Minute
	lookupAttempts = 30
	longestToken   = 200
	uniqueConflict = "23505"
)

type invitation struct {
	ID              string    `json:"id"`
	Email           string    `json:"email"`
	Role            string    `json:"role"`
	CustomRoleID    *string   `json:"custom_role_id"`
	CustomRoleName  *string   `json:"custom_role_name"`
	EnvironmentID   *string   `json:"environment_id"`
	EnvironmentName *string   `json:"environment_name"`
	InvitedBy       string    `json:"invited_by"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type preview struct {
	OrganizationName string  `json:"organization_name"`
	Email            string  `json:"email"`
	Role             string  `json:"role"`
	RoleName         string  `json:"role_name"`
	EnvironmentName  *string `json:"environment_name"`
}

func address(value *string) (string, bool) {
	if value == nil {
		return "", false
	}
	email := strings.ToLower(strings.TrimSpace(*value))
	if len(email) < 3 || len(email) > 254 {
		return "", false
	}
	for _, c := range []byte(email) {
		if c <= ' ' || c > '~' {
			return "", false
		}
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Name != "" || parsed.Address != email {
		return "", false
	}
	return email, true
}

func masked(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at < 1 {
		return "***"
	}
	return email[:1] + "***" + email[at:]
}

func printable(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
}

func source(r *http.Request) string {
	addr := core.ClientIP(r)
	if !addr.IsValid() {
		return "unknown"
	}
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func (s *service) invite(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		Email         *string `json:"email"`
		Role          *string `json:"role"`
		RoleID        *string `json:"role_id"`
		EnvironmentID *string `json:"environment_id"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	email, ok := address(in.Email)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "EMAIL_INVALID")
		return
	}
	role, customID, err := pickRole(in.Role, in.RoleID)
	if err != nil {
		fail(w, err)
		return
	}
	if in.EnvironmentID != nil && !core.UUID.MatchString(*in.EnvironmentID) {
		core.Fail(w, http.StatusBadRequest, "ENVIRONMENT_UNKNOWN")
		return
	}
	if role == core.RoleOwner && in.EnvironmentID != nil {
		core.Fail(w, http.StatusBadRequest, "OWNER_SCOPE_FORBIDDEN")
		return
	}
	if role == core.RoleOwner {
		if actor.Role != core.RoleOwner {
			core.Fail(w, http.StatusForbidden, "OWNER_REQUIRED")
			return
		}
		if !s.app.Fresh(w, actor) {
			return
		}
	}
	token, digest, err := authn.Token("inv_")
	if err != nil {
		core.Fail(w, http.StatusInternalServerError, "TOKEN_UNAVAILABLE")
		return
	}
	ctx := r.Context()
	now := s.app.Now()
	out := invitation{Email: email, Role: role, ExpiresAt: now.Add(invitationTTL).UTC()}
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "invitation:"+actor.OrgID+":"+email); err != nil {
			return err
		}
		target := assignment{role: role, customID: customID, environment: in.EnvironmentID}
		if err := resolveRole(ctx, tx, actor.OrgID, &target); err != nil {
			return err
		}
		if err := resolveEnvironment(ctx, tx, actor.OrgID, &target); err != nil {
			return err
		}
		if !actor.Holds(target.holder().effective()) {
			return problem{http.StatusForbidden, "PERMISSION_ESCALATION"}
		}
		out.CustomRoleID, out.CustomRoleName, out.EnvironmentID, out.EnvironmentName = target.customID, target.customName, target.environment, target.environmentName
		if role == core.RoleOwner {
			var owner bool
			err := tx.QueryRow(ctx, "SELECT true FROM waf.memberships WHERE org_id = $1 AND user_id = $2 AND role = 'owner' FOR SHARE", actor.OrgID, actor.UserID).Scan(&owner)
			if errors.Is(err, pgx.ErrNoRows) {
				return problem{http.StatusForbidden, "OWNER_REQUIRED"}
			}
			if err != nil {
				return err
			}
		}
		var name string
		var member bool
		err := tx.QueryRow(ctx, "SELECT o.name, EXISTS (SELECT 1 FROM waf.memberships m JOIN waf.users u ON u.id = m.user_id WHERE m.org_id = o.id AND u.email = $2) FROM waf.organizations o WHERE o.id = $1 AND o.status <> 'deleted'", actor.OrgID, email).Scan(&name, &member)
		if errors.Is(err, pgx.ErrNoRows) {
			return problem{http.StatusNotFound, "ORGANIZATION_UNKNOWN"}
		}
		if err != nil {
			return err
		}
		if member {
			return problem{http.StatusConflict, "ALREADY_MEMBER"}
		}
		replaced, err := revokePending(ctx, tx, actor.OrgID, email, now)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "INSERT INTO waf.invitations (org_id, email, role, custom_role_id, environment_id, token_hash, invited_by, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id::text",
			actor.OrgID, email, role, out.CustomRoleID, out.EnvironmentID, digest, actor.UserID, out.ExpiresAt, now).Scan(&out.ID); err != nil {
			return err
		}
		summary := map[string]any{"email": masked(email), "role": role, "expires_at": out.ExpiresAt.Format(time.RFC3339)}
		if len(replaced) > 0 {
			summary["replaced"] = replaced
		}
		label := role
		if out.CustomRoleID != nil {
			summary["custom_role_id"], summary["custom_role_name"] = *out.CustomRoleID, *out.CustomRoleName
			label = *out.CustomRoleName
		}
		scope := ""
		if out.EnvironmentID != nil {
			summary["environment_id"] = *out.EnvironmentID
			scope = fmt.Sprintf(" Your access is limited to the %s environment.", printable(*out.EnvironmentName))
		}
		if err := s.app.Audit(ctx, tx, actor, "invitation.create", "invitation", out.ID, summary, ""); err != nil {
			return err
		}
		link := s.app.Link("/accept-invitation", token)
		name = printable(name)
		subject := fmt.Sprintf("You have been invited to the %s organization", name)
		body := fmt.Sprintf("Hello,\n\nYou have been invited to join the %s organization with the %s role.%s\n\nOpen the link below to accept the invitation. The link is valid for 7 days and can be used only once.\n\n%s\n\nIf you were not expecting this invitation, you can ignore this message.\n", name, printable(label), scope, link)
		return s.app.Mail(ctx, tx, actor.OrgID, email, "invitation", subject, body)
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusCreated, map[string]any{"id": out.ID, "email": out.Email, "role": out.Role, "custom_role_id": out.CustomRoleID, "custom_role_name": out.CustomRoleName,
		"environment_id": out.EnvironmentID, "environment_name": out.EnvironmentName, "expires_at": out.ExpiresAt})
}

func revokePending(ctx context.Context, tx pgx.Tx, org, email string, now time.Time) ([]string, error) {
	rows, err := tx.Query(ctx, "UPDATE waf.invitations SET revoked_at = $3 WHERE org_id = $1 AND email = $2 AND accepted_at IS NULL AND revoked_at IS NULL RETURNING id::text", org, email, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (s *service) invitations(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	size, ok := limit(w, r)
	if !ok {
		return
	}
	cursor, ok := after(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	out := []invitation{}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT i.id::text, i.email, i.role, i.custom_role_id::text, c.name, i.environment_id::text, e.name, i.invited_by::text, i.created_at, i.expires_at
			FROM waf.invitations i
			LEFT JOIN waf.custom_roles c ON c.org_id = i.org_id AND c.id = i.custom_role_id
			LEFT JOIN waf.environments e ON e.org_id = i.org_id AND e.id = i.environment_id
			WHERE i.org_id = $1 AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > $2 AND ($4::uuid IS NULL OR (i.created_at, i.id) < (SELECT x.created_at, x.id FROM waf.invitations x WHERE x.org_id = $1 AND x.id = $4::uuid)) ORDER BY i.created_at DESC, i.id DESC LIMIT $3`,
			actor.OrgID, s.app.Now(), size, cursor)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item invitation
			if err := rows.Scan(&item.ID, &item.Email, &item.Role, &item.CustomRoleID, &item.CustomRoleName, &item.EnvironmentID, &item.EnvironmentName, &item.InvitedBy, &item.CreatedAt, &item.ExpiresAt); err != nil {
				return err
			}
			item.CreatedAt, item.ExpiresAt = item.CreatedAt.UTC(), item.ExpiresAt.UTC()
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

func (s *service) invitationRevoke(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id := r.PathValue("id")
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, "INVITATION_UNKNOWN")
		return
	}
	ctx := r.Context()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var email, role string
		err := tx.QueryRow(ctx, "UPDATE waf.invitations SET revoked_at = $3 WHERE org_id = $1 AND id = $2 AND accepted_at IS NULL AND revoked_at IS NULL RETURNING email, role", actor.OrgID, id, s.app.Now()).Scan(&email, &role)
		if errors.Is(err, pgx.ErrNoRows) {
			return problem{http.StatusNotFound, "INVITATION_UNKNOWN"}
		}
		if err != nil {
			return err
		}
		return s.app.Audit(ctx, tx, actor, "invitation.revoke", "invitation", id, map[string]any{"email": masked(email), "role": role}, "")
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *service) preview(ctx context.Context, token string) (preview, error) {
	var out preview
	if token == "" || len(token) > longestToken {
		return out, problem{http.StatusNotFound, "INVITATION_INVALID"}
	}
	err := s.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT org_name, email, role, role_name, environment_name FROM waf.invitation_lookup($1, $2)", s.app.Now(), authn.HashToken(token)).Scan(&out.OrganizationName, &out.Email, &out.Role, &out.RoleName, &out.EnvironmentName)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return out, problem{http.StatusNotFound, "INVITATION_INVALID"}
	}
	return out, err
}

func (s *service) invitationLookup(w http.ResponseWriter, r *http.Request) {
	core.RequestID(w)
	allowed, err := s.app.Attempt(r.Context(), "invitation-lookup:"+source(r), lookupWindow, lookupAttempts)
	if err != nil {
		fail(w, err)
		return
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, "RATE_LIMITED")
		return
	}
	out, err := s.preview(r.Context(), r.URL.Query().Get("token"))
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) invitationAccept(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		Token *string `json:"token"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Token == nil || *in.Token == "" {
		core.Fail(w, http.StatusBadRequest, "TOKEN_REQUIRED")
		return
	}
	if len(*in.Token) > longestToken {
		core.Fail(w, http.StatusNotFound, "INVITATION_INVALID")
		return
	}
	ctx := r.Context()
	var joined *string
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.invitation_accept($1, $2, $3)::text", s.app.Now(), authn.HashToken(*in.Token), actor.UserID).Scan(&joined)
	})
	if err != nil {
		fail(w, err)
		return
	}
	if joined == nil {
		core.Fail(w, http.StatusNotFound, "INVITATION_INVALID")
		return
	}
	core.JSON(w, http.StatusOK, map[string]string{"organization_id": *joined})
}

func (s *service) invitationRegister(w http.ResponseWriter, r *http.Request) {
	core.RequestID(w)
	var in struct {
		Token    *string `json:"token"`
		Name     *string `json:"name"`
		Password *string `json:"password"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Token == nil || *in.Token == "" {
		core.Fail(w, http.StatusBadRequest, "TOKEN_REQUIRED")
		return
	}
	ctx := r.Context()
	if _, err := s.preview(ctx, *in.Token); err != nil {
		fail(w, err)
		return
	}
	name, ok := text(in.Name, 120)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return
	}
	if in.Password == nil || authn.PasswordPolicy(*in.Password) != nil {
		core.Fail(w, http.StatusBadRequest, "PASSWORD_WEAK")
		return
	}
	hash, err := authn.HashPassword(*in.Password)
	if err != nil {
		core.Fail(w, http.StatusInternalServerError, "PASSWORD_UNAVAILABLE")
		return
	}
	var joined string
	err = s.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT org_id::text FROM waf.invitation_register($1, $2, $3, $4)", s.app.Now(), authn.HashToken(*in.Token), name, hash).Scan(&joined)
	})
	var conflict *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &conflict) && conflict.Code == uniqueConflict {
		core.Fail(w, http.StatusNotFound, "INVITATION_INVALID")
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusCreated, map[string]string{"organization_id": joined})
}
