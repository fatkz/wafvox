package fleet

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/enroll"
)

const (
	joinAddressWindow = 15 * time.Minute
	joinAddressLimit  = 30
	joinTokenWindow   = 15 * time.Minute
	joinTokenLimit    = 120
	maxJoinTokens     = 20
	maxJoinInput      = 128
	joinListLimit     = 200
)

type joinClaim struct {
	now      time.Time
	selector string
	hash     []byte
	name     string
	version  string
	ip       netip.Addr
}

type joinStore interface {
	attempt(ctx context.Context, bucket string, window time.Duration, limit int) (bool, error)
	secret(ctx context.Context, selector string) ([]byte, error)
	claim(ctx context.Context, in joinClaim, issue func(agentID string) (*enroll.Issued, error)) (*credential, error)
}

type sqlJoin struct {
	app *core.App
}

func (s sqlJoin) attempt(ctx context.Context, bucket string, window time.Duration, limit int) (bool, error) {
	return s.app.Attempt(ctx, bucket, window, limit)
}

func (s sqlJoin) secret(ctx context.Context, selector string) ([]byte, error) {
	var stored []byte
	err := s.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.join_token_secret($1)", selector).Scan(&stored)
	})
	return stored, err
}

func (s sqlJoin) claim(ctx context.Context, in joinClaim, issue func(agentID string) (*enroll.Issued, error)) (*credential, error) {
	var out *credential
	var address any
	if in.ip.IsValid() {
		address = in.ip.String()
	}
	err := s.app.System(ctx, func(tx pgx.Tx) error {
		var found credential
		err := tx.QueryRow(ctx, "SELECT agent_id::text, org_id::text, site_id::text, environment_id::text, hostname FROM waf.join_claim($1, $2, $3, $4, $5, $6::inet)", in.now, in.selector, in.hash, in.name, in.version, address).
			Scan(&found.AgentID, &found.OrganizationID, &found.SiteID, &found.EnvironmentID, &found.Hostname)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		issued, err := issue(found.AgentID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT set_config('waf.org_id', $1, true)", found.OrganizationID); err != nil {
			return err
		}
		found.attach(issued)
		if err := storeCertificate(ctx, tx, found.OrganizationID, found.AgentID, issued, in.now); err != nil {
			return err
		}
		out = &found
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (a *api) throttled(w http.ResponseWriter, r *http.Request, bucket string, window time.Duration, limit int) bool {
	allowed, err := a.join.attempt(r.Context(), bucket, window, limit)
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
		return true
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, "ENROLL_RATE_LIMITED")
		return true
	}
	return false
}

func (a *api) joinAgent(w http.ResponseWriter, r *http.Request) {
	if a.deps.Issuer == nil {
		core.Fail(w, http.StatusServiceUnavailable, "ENROLLMENT_UNAVAILABLE")
		return
	}
	if a.throttled(w, r, clientBucket("agent-join:", r), joinAddressWindow, joinAddressLimit) {
		return
	}
	var in struct {
		Token   *string `json:"token"`
		CSR     *string `json:"csr"`
		Name    *string `json:"name"`
		Version *string `json:"version"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Token == nil || len(*in.Token) > maxJoinInput {
		core.Fail(w, http.StatusBadRequest, "TOKEN_INVALID")
		return
	}
	selector, presented, ok := enroll.ParseJoinToken(*in.Token)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "TOKEN_INVALID")
		return
	}
	name, ok := label(in.Name)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return
	}
	version := ""
	if in.Version != nil {
		version = *in.Version
	}
	if !token(version, maxVersionLength) {
		core.Fail(w, http.StatusBadRequest, "VERSION_INVALID")
		return
	}
	if in.CSR == nil || *in.CSR == "" || len(*in.CSR) > enroll.MaxCSRSize {
		core.Fail(w, http.StatusBadRequest, "CSR_INVALID")
		return
	}
	if a.throttled(w, r, "agent-join-token:"+selector, joinTokenWindow, joinTokenLimit) {
		return
	}
	ctx := r.Context()
	stored, err := a.join.secret(ctx, selector)
	if failed(w, err) {
		return
	}
	if !enroll.JoinMatches(stored, presented) {
		core.Fail(w, http.StatusForbidden, "ENROLLMENT_REJECTED")
		return
	}
	now := a.app.Now()
	out, err := a.join.claim(ctx, joinClaim{now: now, selector: selector, hash: presented, name: name, version: version, ip: core.ClientIP(r)}, func(agentID string) (*enroll.Issued, error) {
		return a.issue(*in.CSR, agentID, now)
	})
	if failed(w, err) {
		return
	}
	if out == nil {
		core.Fail(w, http.StatusForbidden, "ENROLLMENT_REJECTED")
		return
	}
	a.sweep(ctx, out.OrganizationID)
	core.JSON(w, http.StatusCreated, out)
}

type joinTokenView struct {
	ID            string  `json:"id"`
	SiteID        string  `json:"site_id"`
	Label         string  `json:"label"`
	Status        string  `json:"status"`
	CreatedAt     string  `json:"created_at"`
	CreatedBy     string  `json:"created_by"`
	ExpiresAt     string  `json:"expires_at"`
	MaxUses       *int    `json:"max_uses"`
	Uses          int     `json:"uses"`
	LastUsedAt    *string `json:"last_used_at"`
	Refused       int64   `json:"refused_attempts"`
	LastRefusedAt *string `json:"last_refused_at"`
	RevokedAt     *string `json:"revoked_at"`
	Token         string  `json:"token,omitempty"`
}

func elevated(actor *core.Actor) bool {
	return actor.Kind == "user" && (actor.Role == core.RoleOwner || actor.Role == core.RoleAdmin)
}

func (a *api) createJoinToken(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	if !elevated(actor) {
		core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	if !a.app.Fresh(w, actor) {
		return
	}
	var in struct {
		Label          *string `json:"label"`
		ExpiresInHours *int    `json:"expires_in_hours"`
		MaxUses        *int    `json:"max_uses"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	name, ok := label(in.Label)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "LABEL_INVALID")
		return
	}
	if in.ExpiresInHours == nil {
		core.Fail(w, http.StatusBadRequest, "EXPIRY_INVALID")
		return
	}
	lifetime, ok := enroll.JoinLifetime(*in.ExpiresInHours)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "EXPIRY_INVALID")
		return
	}
	if in.MaxUses != nil && (*in.MaxUses < 1 || *in.MaxUses > enroll.MaxJoinUses) {
		core.Fail(w, http.StatusBadRequest, "MAX_USES_INVALID")
		return
	}
	made, err := enroll.NewJoinToken()
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, "TOKEN_UNAVAILABLE")
		return
	}
	ctx := r.Context()
	now := a.app.Now()
	out := joinTokenView{SiteID: id, Label: name, Status: enroll.JoinActive, CreatedAt: stamp(now), CreatedBy: actor.UserID, ExpiresAt: stamp(now.Add(lifetime)), MaxUses: in.MaxUses, Token: made.Text}
	err = a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var verified *time.Time
		err := tx.QueryRow(ctx, "SELECT s.verified_at FROM waf.sites s WHERE s.id = $1 FOR UPDATE", id).Scan(&verified)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusNotFound, "SITE_UNKNOWN")
		}
		if err != nil {
			return err
		}
		if verified == nil {
			return reject(http.StatusConflict, "SITE_NOT_VERIFIED")
		}
		usable := 0
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM waf.join_tokens t WHERE t.site_id = $1 AND t.revoked_at IS NULL AND t.expires_at > $2 AND (t.max_uses IS NULL OR t.uses < t.max_uses)", id, now).Scan(&usable); err != nil {
			return err
		}
		if usable >= maxJoinTokens {
			return reject(http.StatusConflict, "TOO_MANY_JOIN_TOKENS")
		}
		if err := tx.QueryRow(ctx, "INSERT INTO waf.join_tokens (org_id, site_id, label, selector, secret_hash, max_uses, created_by, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id::text",
			actor.OrgID, id, name, made.Selector, made.Hash, in.MaxUses, actor.UserID, now, now.Add(lifetime)).Scan(&out.ID); err != nil {
			return err
		}
		return a.app.Audit(ctx, tx, actor, "join_token.create", "join_token", out.ID, map[string]any{"site_id": id, "label": name, "expires_at": out.ExpiresAt, "max_uses": in.MaxUses}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, out)
}

func (a *api) listJoinTokens(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	now := a.app.Now()
	items := []joinTokenView{}
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, _, err := a.loadSite(ctx, tx, actor, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT t.id::text, t.label, t.created_at, t.created_by::text, t.expires_at, t.max_uses, t.uses, t.last_used_at, t.refusals, t.last_refused_at, t.revoked_at
			FROM waf.join_tokens t WHERE t.site_id = $1 ORDER BY t.created_at DESC, t.id LIMIT $2`, id, joinListLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item := joinTokenView{SiteID: id}
			var created, expires time.Time
			var used, refused, revoked *time.Time
			if err := rows.Scan(&item.ID, &item.Label, &created, &item.CreatedBy, &expires, &item.MaxUses, &item.Uses, &used, &item.Refused, &refused, &revoked); err != nil {
				return err
			}
			item.Status = enroll.JoinStatus(now, expires, revoked, item.MaxUses, item.Uses)
			item.CreatedAt, item.ExpiresAt = stamp(created), stamp(expires)
			item.LastUsedAt, item.LastRefusedAt, item.RevokedAt = stampOptional(used), stampOptional(refused), stampOptional(revoked)
			items = append(items, item)
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, items)
}

func (a *api) revokeJoinToken(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	site, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	id, ok := pathID(w, r, "token", "JOIN_TOKEN_UNKNOWN")
	if !ok {
		return
	}
	if !elevated(actor) {
		core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	reason := ""
	if r.ContentLength != 0 {
		var in struct {
			Reason *string `json:"reason"`
		}
		if !core.Decode(w, r, &in) {
			return
		}
		if in.Reason != nil {
			text, ok := reasonText(in.Reason)
			if !ok {
				core.Fail(w, http.StatusBadRequest, "REASON_INVALID")
				return
			}
			reason = text
		}
	}
	ctx := r.Context()
	now := a.app.Now()
	already := false
	var revokedAt *time.Time
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		name, uses := "", 0
		err := tx.QueryRow(ctx, "SELECT t.label, t.uses, t.revoked_at FROM waf.join_tokens t WHERE t.id = $1 AND t.site_id = $2 FOR UPDATE", id, site).Scan(&name, &uses, &revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusNotFound, "JOIN_TOKEN_UNKNOWN")
		}
		if err != nil {
			return err
		}
		if already = revokedAt != nil; already {
			return nil
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.join_tokens SET revoked_at = $1, revoked_by = $2 WHERE id = $3", now, actor.UserID, id); err != nil {
			return err
		}
		revokedAt = &now
		return a.app.Audit(ctx, tx, actor, "join_token.revoke", "join_token", id, map[string]any{"site_id": site, "label": name, "uses": uses}, reason)
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"id": id, "status": enroll.JoinRevoked, "revoked_at": stampOptional(revokedAt), "already_revoked": already})
}
