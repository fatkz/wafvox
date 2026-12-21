package org

import (
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
)

const longestKeyLife = 365

type key struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Prefix        string     `json:"prefix"`
	Permissions   []string   `json:"permissions"`
	EnvironmentID *string    `json:"environment_id"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	LastUsedAt    *time.Time `json:"last_used_at"`
	Status        string     `json:"status"`
}

func grants(requested []string) ([]string, bool) {
	for _, permission := range requested {
		if !slices.Contains(core.KeyPermissions, permission) {
			return nil, false
		}
	}
	granted := make([]string, 0, len(core.KeyPermissions))
	for _, permission := range core.KeyPermissions {
		if slices.Contains(requested, permission) {
			granted = append(granted, permission)
		}
	}
	return granted, len(granted) > 0
}

func (s *service) keyCreate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	var in struct {
		Name          *string  `json:"name"`
		Permissions   []string `json:"permissions"`
		EnvironmentID *string  `json:"environment_id"`
		ExpiresInDays *int     `json:"expires_in_days"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	name, ok := text(in.Name, 80)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return
	}
	permissions, ok := grants(in.Permissions)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "PERMISSIONS_INVALID")
		return
	}
	if in.ExpiresInDays == nil || *in.ExpiresInDays < 1 || *in.ExpiresInDays > longestKeyLife {
		core.Fail(w, http.StatusBadRequest, "EXPIRY_INVALID")
		return
	}
	if in.EnvironmentID != nil && !core.UUID.MatchString(*in.EnvironmentID) {
		core.Fail(w, http.StatusBadRequest, "ENVIRONMENT_UNKNOWN")
		return
	}
	prefix := "wafk_" + strings.ToLower(rand.Text()[:8])
	secret, digest, err := authn.Token(prefix + "_")
	if err != nil {
		core.Fail(w, http.StatusInternalServerError, "TOKEN_UNAVAILABLE")
		return
	}
	ctx := r.Context()
	now := s.app.Now()
	expires := now.Add(time.Duration(*in.ExpiresInDays) * 24 * time.Hour).UTC()
	var id string
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		summary := map[string]any{"name": name, "prefix": prefix, "permissions": permissions, "expires_at": expires.Format(time.RFC3339)}
		if in.EnvironmentID != nil {
			var known bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM waf.environments WHERE org_id = $1 AND id = $2)", actor.OrgID, *in.EnvironmentID).Scan(&known); err != nil {
				return err
			}
			if !known {
				return problem{http.StatusBadRequest, "ENVIRONMENT_UNKNOWN"}
			}
			summary["environment_id"] = *in.EnvironmentID
		}
		if err := tx.QueryRow(ctx, "INSERT INTO waf.api_keys (org_id, environment_id, name, prefix, key_hash, permissions, created_by, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id::text",
			actor.OrgID, in.EnvironmentID, name, prefix, digest, permissions, actor.UserID, expires, now).Scan(&id); err != nil {
			return err
		}
		return s.app.Audit(ctx, tx, actor, "apikey.create", "api_key", id, summary, "")
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusCreated, map[string]any{"id": id, "key": secret, "prefix": prefix, "expires_at": expires})
}

func (s *service) keys(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	size, ok := limit(w, r)
	if !ok {
		return
	}
	cursor, ok := after(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	now := s.app.Now()
	out := []key{}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id::text, name, prefix, permissions, environment_id::text, created_by::text, created_at, expires_at, last_used_at FROM waf.api_keys WHERE org_id = $1 AND revoked_at IS NULL AND ($3::uuid IS NULL OR (created_at, id) < (SELECT x.created_at, x.id FROM waf.api_keys x WHERE x.org_id = $1 AND x.id = $3::uuid)) ORDER BY created_at DESC, id DESC LIMIT $2",
			actor.OrgID, size, cursor)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item := key{Status: "active"}
			if err := rows.Scan(&item.ID, &item.Name, &item.Prefix, &item.Permissions, &item.EnvironmentID, &item.CreatedBy, &item.CreatedAt, &item.ExpiresAt, &item.LastUsedAt); err != nil {
				return err
			}
			item.CreatedAt, item.ExpiresAt = item.CreatedAt.UTC(), item.ExpiresAt.UTC()
			if item.LastUsedAt != nil {
				used := item.LastUsedAt.UTC()
				item.LastUsedAt = &used
			}
			if !item.ExpiresAt.After(now) {
				item.Status = "expired"
			}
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

func (s *service) keyRevoke(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id := r.PathValue("id")
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, "API_KEY_UNKNOWN")
		return
	}
	ctx := r.Context()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var name, prefix string
		err := tx.QueryRow(ctx, "UPDATE waf.api_keys SET revoked_at = $3 WHERE org_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING name, prefix", actor.OrgID, id, s.app.Now()).Scan(&name, &prefix)
		if errors.Is(err, pgx.ErrNoRows) {
			return problem{http.StatusNotFound, "API_KEY_UNKNOWN"}
		}
		if err != nil {
			return err
		}
		return s.app.Audit(ctx, tx, actor, "apikey.revoke", "api_key", id, map[string]any{"name": name, "prefix": prefix}, "")
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, map[string]bool{"revoked": true})
}
