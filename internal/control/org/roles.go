package org

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"wafcore/internal/control/core"
)

const (
	longestRoleName    = 60
	longestDescription = 200
	foreignKeyConflict = "23503"
)

type builtInRole struct {
	ID          string   `json:"id"`
	Permissions []string `json:"permissions"`
}

type roleView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Permissions []string  `json:"permissions"`
	Members     int       `json:"members"`
	Invitations int       `json:"invitations"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type roleCatalogue struct {
	Areas   []core.Area   `json:"areas"`
	BuiltIn []builtInRole `json:"built_in"`
	Custom  []roleView    `json:"custom"`
}

const roleSelect = `SELECT c.id::text, c.name, c.description, c.permissions, c.created_at, c.updated_at,
	(SELECT count(*) FROM waf.memberships m WHERE m.org_id = c.org_id AND m.custom_role_id = c.id),
	(SELECT count(*) FROM waf.invitations i WHERE i.org_id = c.org_id AND i.custom_role_id = c.id AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > $2)
	FROM waf.custom_roles c WHERE c.org_id = $1`

func (v *roleView) scan(row pgx.Row) error {
	err := row.Scan(&v.ID, &v.Name, &v.Description, &v.Permissions, &v.CreatedAt, &v.UpdatedAt, &v.Members, &v.Invitations)
	v.CreatedAt, v.UpdatedAt = v.CreatedAt.UTC(), v.UpdatedAt.UTC()
	if v.Permissions == nil {
		v.Permissions = []string{}
	}
	return err
}

func roleName(value *string) (string, error) {
	name, ok := text(value, longestRoleName)
	if !ok {
		return "", problem{http.StatusBadRequest, "ROLE_NAME_INVALID"}
	}
	folded := strings.ToLower(name)
	if folded == core.RoleCustom {
		return "", problem{http.StatusConflict, "ROLE_NAME_TAKEN"}
	}
	for _, role := range core.Roles {
		if folded == role || folded == strings.ReplaceAll(role, "_", " ") {
			return "", problem{http.StatusConflict, "ROLE_NAME_TAKEN"}
		}
	}
	return name, nil
}

func description(value *string) (string, error) {
	if value == nil {
		return "", nil
	}
	trimmed := strings.TrimSpace(*value)
	if utf8.RuneCountInString(trimmed) > longestDescription || strings.ContainsFunc(trimmed, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "", problem{http.StatusBadRequest, "DESCRIPTION_INVALID"}
	}
	return trimmed, nil
}

func permitRole(actor *core.Actor, permissions []string) error {
	for _, permission := range core.OwnerOnly {
		if slices.Contains(permissions, permission) && actor.Role != core.RoleOwner {
			return problem{http.StatusForbidden, "OWNER_REQUIRED"}
		}
	}
	if !actor.Holds(permissions) {
		return problem{http.StatusForbidden, "PERMISSION_ESCALATION"}
	}
	return nil
}

func nameConflict(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == uniqueConflict {
		return problem{http.StatusConflict, "ROLE_NAME_TAKEN"}
	}
	return err
}

func (s *service) roles(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	ctx := r.Context()
	out := roleCatalogue{Areas: core.Areas, BuiltIn: []builtInRole{}, Custom: []roleView{}}
	for _, role := range core.Roles {
		out.BuiltIn = append(out.BuiltIn, builtInRole{ID: role, Permissions: core.RolePermissions(role)})
	}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, roleSelect+" ORDER BY lower(c.name), c.id", actor.OrgID, s.app.Now())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item roleView
			if err := item.scan(rows); err != nil {
				return err
			}
			out.Custom = append(out.Custom, item)
		}
		return rows.Err()
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) roleCreate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		Name        *string  `json:"name"`
		Description *string  `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	name, err := roleName(in.Name)
	if err != nil {
		fail(w, err)
		return
	}
	about, err := description(in.Description)
	if err != nil {
		fail(w, err)
		return
	}
	permissions, ok := core.Normalize(in.Permissions)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "PERMISSIONS_INVALID")
		return
	}
	if err := permitRole(actor, permissions); err != nil {
		fail(w, err)
		return
	}
	ctx := r.Context()
	now := s.app.Now()
	var out roleView
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, "INSERT INTO waf.custom_roles (org_id, name, description, permissions, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $6) RETURNING id::text",
			actor.OrgID, name, about, permissions, actor.UserID, now).Scan(&id)
		if err != nil {
			return nameConflict(err)
		}
		if err := s.app.Audit(ctx, tx, actor, "role.create", "role", id, map[string]any{"name": name, "permissions": permissions}, ""); err != nil {
			return err
		}
		return out.scan(tx.QueryRow(ctx, roleSelect+" AND c.id = $3", actor.OrgID, now, id))
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusCreated, out)
}

func roleID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if id == core.RoleCustom || core.ValidRole(id) {
		core.Fail(w, http.StatusConflict, "ROLE_BUILT_IN")
		return "", false
	}
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, "ROLE_UNKNOWN")
		return "", false
	}
	return id, true
}

type storedRole struct {
	name        string
	description string
	permissions []string
}

func lockRole(ctx context.Context, tx pgx.Tx, org, id string) (storedRole, error) {
	var out storedRole
	err := tx.QueryRow(ctx, "SELECT name, description, permissions FROM waf.custom_roles WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&out.name, &out.description, &out.permissions)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, problem{http.StatusNotFound, "ROLE_UNKNOWN"}
	}
	return out, err
}

func (s *service) roleUpdate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := roleID(w, r)
	if !ok {
		return
	}
	var in struct {
		Name        *string  `json:"name"`
		Description *string  `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Name == nil && in.Description == nil && in.Permissions == nil {
		core.Fail(w, http.StatusBadRequest, "CHANGE_REQUIRED")
		return
	}
	var name, about string
	var err error
	if in.Name != nil {
		if name, err = roleName(in.Name); err != nil {
			fail(w, err)
			return
		}
	}
	if in.Description != nil {
		if about, err = description(in.Description); err != nil {
			fail(w, err)
			return
		}
	}
	var permissions []string
	if in.Permissions != nil {
		if permissions, ok = core.Normalize(in.Permissions); !ok {
			core.Fail(w, http.StatusBadRequest, "PERMISSIONS_INVALID")
			return
		}
	}
	ctx := r.Context()
	now := s.app.Now()
	var out roleView
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		stored, err := lockRole(ctx, tx, actor.OrgID, id)
		if err != nil {
			return err
		}
		next := stored
		if in.Name != nil {
			next.name = name
		}
		if in.Description != nil {
			next.description = about
		}
		if in.Permissions != nil {
			next.permissions = permissions
		}
		if err := permitRole(actor, stored.permissions); err != nil {
			return err
		}
		if err := permitRole(actor, next.permissions); err != nil {
			return err
		}
		if next.name != stored.name || next.description != stored.description || !slices.Equal(next.permissions, stored.permissions) {
			if _, err := tx.Exec(ctx, "UPDATE waf.custom_roles SET name = $3, description = $4, permissions = $5, updated_at = $6 WHERE org_id = $1 AND id = $2", actor.OrgID, id, next.name, next.description, next.permissions, now); err != nil {
				return nameConflict(err)
			}
			summary := map[string]any{"name": next.name, "permissions": next.permissions}
			if next.name != stored.name {
				summary["previous_name"] = stored.name
			}
			if !slices.Equal(next.permissions, stored.permissions) {
				summary["previous_permissions"] = stored.permissions
			}
			if err := s.app.Audit(ctx, tx, actor, "role.update", "role", id, summary, ""); err != nil {
				return err
			}
		}
		return out.scan(tx.QueryRow(ctx, roleSelect+" AND c.id = $3", actor.OrgID, now, id))
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) roleDelete(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := roleID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	now := s.app.Now()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		stored, err := lockRole(ctx, tx, actor.OrgID, id)
		if err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM waf.memberships WHERE org_id = $1 AND custom_role_id = $2)
			OR EXISTS (SELECT 1 FROM waf.invitations WHERE org_id = $1 AND custom_role_id = $2 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > $3)`, actor.OrgID, id, now).Scan(&used); err != nil {
			return err
		}
		if used {
			return problem{http.StatusConflict, "ROLE_IN_USE"}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM waf.custom_roles WHERE org_id = $1 AND id = $2", actor.OrgID, id); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == foreignKeyConflict {
				return problem{http.StatusConflict, "ROLE_IN_USE"}
			}
			return err
		}
		return s.app.Audit(ctx, tx, actor, "role.delete", "role", id, map[string]any{"name": stored.name, "permissions": stored.permissions}, "")
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, map[string]bool{"deleted": true})
}
