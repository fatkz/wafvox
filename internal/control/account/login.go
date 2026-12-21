package account

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
)

func (s *service) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    *string `json:"email"`
		Password *string `json:"password"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	email, password := normalize(text(in.Email)), text(in.Password)
	if email == "" || len(email) > maxEmail || password == "" || len(password) > maxPassword {
		core.Fail(w, http.StatusBadRequest, "VALIDATION_FAILED")
		return
	}
	bucket := emailBucket("login", email)
	if !s.allow(w, r, addressBucket("login", r), shortWindow, 30) || !s.allow(w, r, bucket, shortWindow, 5) {
		return
	}
	ctx := r.Context()
	user, err := s.lookup(ctx, email)
	if err != nil {
		unavailable(w)
		return
	}
	if !user.found || user.status == "deleted" {
		authn.VerifyAbsent(password)
		core.Fail(w, http.StatusUnauthorized, "CREDENTIALS_INVALID")
		return
	}
	if !authn.VerifyPassword(user.hash, password) || user.status != "active" {
		core.Fail(w, http.StatusUnauthorized, "CREDENTIALS_INVALID")
		return
	}
	grant, err := s.startSession(r, user.mfaEnabled)
	if err != nil {
		unavailable(w)
		return
	}
	err = s.app.System(ctx, func(tx pgx.Tx) error {
		if err := grant.store(tx, user.id); err != nil {
			return err
		}
		return clearBucket(ctx, tx, bucket)
	})
	if err != nil {
		unavailable(w)
		return
	}
	grant.issue(w, http.StatusOK, nil)
}

type sessionGrant struct {
	s          *service
	r          *http.Request
	mfa        bool
	now        time.Time
	token      string
	digest     []byte
	csrf       string
	csrfDigest []byte
}

func (s *service) startSession(r *http.Request, mfa bool) (*sessionGrant, error) {
	token, digest, err := authn.Token("ses_")
	if err != nil {
		return nil, err
	}
	csrf, csrfDigest, err := authn.Token("csrf_")
	if err != nil {
		return nil, err
	}
	return &sessionGrant{s: s, r: r, mfa: mfa, now: s.app.Now(), token: token, digest: digest, csrf: csrf, csrfDigest: csrfDigest}, nil
}

func (g *sessionGrant) store(tx pgx.Tx, user string) error {
	address := ""
	if ip := core.ClientIP(g.r); ip.IsValid() {
		address = ip.String()
	}
	cfg := g.s.app.Config
	_, err := tx.Exec(g.r.Context(), "SELECT waf.session_create($1, $2, $3, $4, $5, $6::interval, $7::interval, NULLIF($8::text, '')::inet, $9)",
		g.now, user, g.digest, g.csrfDigest, g.mfa, cfg.SessionIdle.String(), cfg.SessionTTL.String(), address, agentText(g.r))
	return err
}

func (g *sessionGrant) issue(w http.ResponseWriter, code int, extra map[string]any) {
	body := map[string]any{"csrf_token": g.csrf, "mfa_required": g.mfa}
	for key, value := range extra {
		body[key] = value
	}
	g.s.app.SetSession(w, g.token, g.now.Add(g.s.app.Config.SessionTTL))
	core.JSON(w, code, body)
}

func (s *service) mfaVerify(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	code, ok := readCode(w, r)
	if !ok {
		return
	}
	bucket := userBucket("mfa", actor.UserID)
	if !s.allow(w, r, bucket, shortWindow, 5) {
		return
	}
	token, digest, err := authn.Token("ses_")
	if err != nil {
		unavailable(w)
		return
	}
	csrf, csrfDigest, err := authn.Token("csrf_")
	if err != nil {
		unavailable(w)
		return
	}
	ctx := r.Context()
	var expires time.Time
	err = s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		if err := s.secondFactor(ctx, tx, actor.UserID, code, true); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT waf.session_promote($1, $2, $3, $4)", s.app.Now(), actor.SessionID, digest, csrfDigest); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT expires_at FROM waf.sessions WHERE id = $1 AND token_hash = $2 AND NOT pending_mfa AND revoked_at IS NULL", actor.SessionID, digest).Scan(&expires); err != nil {
			return err
		}
		return clearBucket(ctx, tx, bucket)
	})
	if errors.Is(err, errFactor) {
		core.Fail(w, http.StatusUnauthorized, "MFA_INVALID")
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		s.app.ClearSession(w)
		core.Fail(w, http.StatusUnauthorized, "SESSION_REQUIRED")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	s.app.SetSession(w, token, expires)
	core.JSON(w, http.StatusOK, map[string]string{"csrf_token": csrf})
}

type membershipView struct {
	OrganizationID string   `json:"organization_id"`
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Role           string   `json:"role"`
	RoleName       string   `json:"role_name"`
	CustomRoleID   *string  `json:"custom_role_id"`
	EnvironmentID  *string  `json:"environment_id"`
	Permissions    []string `json:"permissions"`
}

type userView struct {
	ID         string `json:"id"`
	Email      string `json:"email"`
	Name       string `json:"name"`
	MFAEnabled bool   `json:"mfa_enabled"`
}

type currentView struct {
	ID        string  `json:"id"`
	ExpiresAt string  `json:"expires_at"`
	ReauthAt  *string `json:"reauth_at"`
}

type sessionView struct {
	User        userView         `json:"user"`
	Session     currentView      `json:"session"`
	StaffRole   *string          `json:"staff_role"`
	Memberships []membershipView `json:"memberships"`
}

func (s *service) session(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	ctx := r.Context()
	out := sessionView{
		User:        userView{ID: actor.UserID, Email: actor.Email, Name: actor.Name, MFAEnabled: actor.MFAEnabled},
		Session:     currentView{ID: actor.SessionID, ReauthAt: stampOrNil(actor.ReauthAt)},
		Memberships: []membershipView{},
	}
	if actor.StaffRole != "" {
		out.StaffRole = &actor.StaffRole
	}
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		var expires time.Time
		if err := tx.QueryRow(ctx, "SELECT expires_at FROM waf.sessions WHERE id = $1", actor.SessionID).Scan(&expires); err != nil {
			return err
		}
		out.Session.ExpiresAt = stamp(expires)
		rows, err := tx.Query(ctx, `SELECT m.org_id::text, o.slug, o.name, m.role, coalesce(c.name, m.role), m.custom_role_id::text, c.permissions, m.environment_id::text
			FROM waf.memberships m JOIN waf.organizations o ON o.id = m.org_id
			LEFT JOIN waf.custom_roles c ON c.org_id = m.org_id AND c.id = m.custom_role_id
			WHERE m.user_id = $1 AND o.status <> 'deleted' ORDER BY o.name, o.id LIMIT $2`, actor.UserID, listLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item membershipView
			var custom []string
			if err := rows.Scan(&item.OrganizationID, &item.Slug, &item.Name, &item.Role, &item.RoleName, &item.CustomRoleID, &custom, &item.EnvironmentID); err != nil {
				return err
			}
			environment := ""
			if item.EnvironmentID != nil {
				environment = *item.EnvironmentID
			}
			item.Permissions = core.Effective(item.Role, custom, environment)
			out.Memberships = append(out.Memberships, item)
		}
		return rows.Err()
	})
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) logout(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	ctx := r.Context()
	err := s.app.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT waf.session_revoke($1, $2)", s.app.Now(), actor.SessionID)
		return err
	})
	if err != nil {
		unavailable(w)
		return
	}
	s.app.ClearSession(w)
	noContent(w)
}

type deviceView struct {
	ID         string  `json:"id"`
	CreatedAt  string  `json:"created_at"`
	LastSeenAt string  `json:"last_seen_at"`
	IP         *string `json:"ip"`
	UserAgent  string  `json:"user_agent"`
	Current    bool    `json:"current"`
}

func (s *service) sessions(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	ctx := r.Context()
	items := []deviceView{}
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id::text, created_at, last_seen_at, host(ip), user_agent FROM waf.sessions WHERE user_id = $1 AND revoked_at IS NULL AND idle_expires_at > $2 AND expires_at > $2 ORDER BY created_at DESC, id LIMIT $3",
			actor.UserID, s.app.Now(), listLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item deviceView
			var created, seen time.Time
			if err := rows.Scan(&item.ID, &created, &seen, &item.IP, &item.UserAgent); err != nil {
				return err
			}
			item.CreatedAt, item.LastSeenAt, item.Current = stamp(created), stamp(seen), item.ID == actor.SessionID
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"sessions": items})
}

func (s *service) sessionRevoke(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id := r.PathValue("id")
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, "SESSION_UNKNOWN")
		return
	}
	ctx := r.Context()
	revoked := false
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.sessions SET revoked_at = $1 WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL", s.app.Now(), id, actor.UserID)
		revoked = tag.RowsAffected() == 1
		return err
	})
	if err != nil {
		unavailable(w)
		return
	}
	if !revoked {
		core.Fail(w, http.StatusNotFound, "SESSION_UNKNOWN")
		return
	}
	if id == actor.SessionID {
		s.app.ClearSession(w)
	}
	noContent(w)
}

func (s *service) sessionsRevokeOthers(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	ctx := r.Context()
	var count int64
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.sessions SET revoked_at = $1 WHERE user_id = $2 AND id <> $3 AND revoked_at IS NULL", s.app.Now(), actor.UserID, actor.SessionID)
		count = tag.RowsAffected()
		return err
	})
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusOK, map[string]int64{"revoked": count})
}
