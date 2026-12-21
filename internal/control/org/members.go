package org

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const memberSelect = `SELECT m.user_id::text, u.email, u.name, m.role, m.custom_role_id::text, c.name, m.environment_id::text, e.name, m.created_at, u.mfa_enabled_at IS NOT NULL, a.last_sign_in_at
	FROM waf.memberships m JOIN waf.users u ON u.id = m.user_id
	LEFT JOIN waf.custom_roles c ON c.org_id = m.org_id AND c.id = m.custom_role_id
	LEFT JOIN waf.environments e ON e.org_id = m.org_id AND e.id = m.environment_id
	LEFT JOIN waf.member_activity() a ON a.user_id = m.user_id
	WHERE m.org_id = $1`

type member struct {
	UserID          string     `json:"user_id"`
	Email           string     `json:"email"`
	Name            string     `json:"name"`
	Role            string     `json:"role"`
	CustomRoleID    *string    `json:"custom_role_id"`
	CustomRoleName  *string    `json:"custom_role_name"`
	EnvironmentID   *string    `json:"environment_id"`
	EnvironmentName *string    `json:"environment_name"`
	JoinedAt        time.Time  `json:"joined_at"`
	MFAEnabled      bool       `json:"mfa_enabled"`
	LastSignInAt    *time.Time `json:"last_sign_in_at"`
}

func (m *member) scan(row pgx.Row) error {
	err := row.Scan(&m.UserID, &m.Email, &m.Name, &m.Role, &m.CustomRoleID, &m.CustomRoleName, &m.EnvironmentID, &m.EnvironmentName, &m.JoinedAt, &m.MFAEnabled, &m.LastSignInAt)
	m.JoinedAt = m.JoinedAt.UTC()
	if m.LastSignInAt != nil {
		seen := m.LastSignInAt.UTC()
		m.LastSignInAt = &seen
	}
	return err
}

type holder struct {
	role        string
	customID    *string
	custom      []string
	environment *string
}

func (h holder) effective() []string {
	environment := ""
	if h.environment != nil {
		environment = *h.environment
	}
	return core.Effective(h.role, h.custom, environment)
}

func (h holder) grants() map[string]bool {
	out := map[string]bool{}
	for _, permission := range h.effective() {
		out[permission] = true
	}
	return out
}

func covers(granted map[string]bool, wanted []string) bool {
	for _, permission := range wanted {
		if !granted[permission] {
			return false
		}
	}
	return true
}

type standing struct {
	actor       *holder
	target      *holder
	otherOwners int
}

func lockStanding(ctx context.Context, tx pgx.Tx, actor *core.Actor, target string) (standing, error) {
	var state standing
	rows, err := tx.Query(ctx, `SELECT m.user_id::text, m.role, m.custom_role_id::text, c.permissions, m.environment_id::text
		FROM waf.memberships m LEFT JOIN waf.custom_roles c ON c.org_id = m.org_id AND c.id = m.custom_role_id
		WHERE m.org_id = $1 AND (m.role = 'owner' OR m.user_id = $2 OR m.user_id = $3) ORDER BY m.user_id FOR UPDATE OF m`, actor.OrgID, target, actor.UserID)
	if err != nil {
		return state, err
	}
	defer rows.Close()
	for rows.Next() {
		var user string
		var row holder
		if err := rows.Scan(&user, &row.role, &row.customID, &row.custom, &row.environment); err != nil {
			return state, err
		}
		if user == actor.UserID {
			copied := row
			state.actor = &copied
		}
		if user == target {
			copied := row
			state.target = &copied
		} else if row.role == core.RoleOwner {
			state.otherOwners++
		}
	}
	return state, rows.Err()
}

type assignment struct {
	role            string
	customID        *string
	customName      *string
	custom          []string
	environment     *string
	environmentName *string
}

func (a assignment) holder() holder {
	return holder{role: a.role, customID: a.customID, custom: a.custom, environment: a.environment}
}

func pickRole(role, roleID *string) (string, *string, error) {
	switch {
	case role != nil && roleID != nil, role == nil && roleID == nil:
		return "", nil, problem{http.StatusBadRequest, "ROLE_INVALID"}
	case role != nil:
		if !core.ValidRole(*role) {
			return "", nil, problem{http.StatusBadRequest, "ROLE_INVALID"}
		}
		return *role, nil, nil
	default:
		if !core.UUID.MatchString(*roleID) {
			return "", nil, problem{http.StatusNotFound, "ROLE_UNKNOWN"}
		}
		return core.RoleCustom, roleID, nil
	}
}

func resolveRole(ctx context.Context, tx pgx.Tx, org string, out *assignment) error {
	if out.customID == nil {
		out.customName, out.custom = nil, nil
		return nil
	}
	var name string
	err := tx.QueryRow(ctx, "SELECT name, permissions FROM waf.custom_roles WHERE org_id = $1 AND id = $2 FOR SHARE", org, *out.customID).Scan(&name, &out.custom)
	if errors.Is(err, pgx.ErrNoRows) {
		return problem{http.StatusNotFound, "ROLE_UNKNOWN"}
	}
	out.customName = &name
	return err
}

func resolveEnvironment(ctx context.Context, tx pgx.Tx, org string, out *assignment) error {
	if out.environment == nil {
		out.environmentName = nil
		return nil
	}
	var name string
	err := tx.QueryRow(ctx, "SELECT name FROM waf.environments WHERE org_id = $1 AND id = $2", org, *out.environment).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return problem{http.StatusBadRequest, "ENVIRONMENT_UNKNOWN"}
	}
	out.environmentName = &name
	return err
}

func (s *service) members(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	size, ok := limit(w, r)
	if !ok {
		return
	}
	cursor, ok := after(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	out := []member{}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, memberSelect+" AND ($3::uuid IS NULL OR (m.created_at, m.user_id) > (SELECT x.created_at, x.user_id FROM waf.memberships x WHERE x.org_id = $1 AND x.user_id = $3::uuid)) ORDER BY m.created_at, m.user_id LIMIT $2", actor.OrgID, size, cursor)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item member
			if err := item.scan(rows); err != nil {
				return err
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

type memberChange struct {
	role        *string
	roleID      *string
	environment *string
	scope       bool
}

func environmentField(raw json.RawMessage) (*string, bool, error) {
	if raw == nil {
		return nil, false, nil
	}
	if string(raw) == "null" {
		return nil, true, nil
	}
	var value string
	if json.Unmarshal(raw, &value) != nil || !core.UUID.MatchString(value) {
		return nil, true, problem{http.StatusBadRequest, "ENVIRONMENT_UNKNOWN"}
	}
	return &value, true, nil
}

func (s *service) memberUpdate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	target := r.PathValue("user")
	if !core.UUID.MatchString(target) {
		core.Fail(w, http.StatusNotFound, "MEMBER_UNKNOWN")
		return
	}
	var in struct {
		Role          *string         `json:"role"`
		RoleID        *string         `json:"role_id"`
		EnvironmentID json.RawMessage `json:"environment_id"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	change := memberChange{role: in.Role, roleID: in.RoleID}
	environment, scope, err := environmentField(in.EnvironmentID)
	if err != nil {
		fail(w, err)
		return
	}
	change.environment, change.scope = environment, scope
	if in.Role == nil && in.RoleID == nil && !scope {
		core.Fail(w, http.StatusBadRequest, "CHANGE_REQUIRED")
		return
	}
	if in.Role != nil || in.RoleID != nil {
		if _, _, err := pickRole(in.Role, in.RoleID); err != nil {
			fail(w, err)
			return
		}
	}
	out, err := s.changeRole(r.Context(), actor, target, change, false)
	if errors.Is(err, errStepUp) {
		if !s.app.Fresh(w, actor) {
			return
		}
		out, err = s.changeRole(r.Context(), actor, target, change, true)
	}
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func same(left, right *string) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

func (s *service) changeRole(ctx context.Context, actor *core.Actor, target string, change memberChange, fresh bool) (member, error) {
	var out member
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		state, err := lockStanding(ctx, tx, actor, target)
		if err != nil {
			return err
		}
		if state.actor == nil {
			return problem{http.StatusNotFound, "ORGANIZATION_UNKNOWN"}
		}
		granted := state.actor.grants()
		if !granted[core.MemberUpdate] {
			return problem{http.StatusForbidden, "PERMISSION_DENIED"}
		}
		if target == actor.UserID {
			return problem{http.StatusForbidden, "SELF_ROLE_CHANGE"}
		}
		if state.target == nil {
			return problem{http.StatusNotFound, "MEMBER_UNKNOWN"}
		}
		current := *state.target
		next := assignment{role: current.role, customID: current.customID, environment: current.environment}
		if change.role != nil || change.roleID != nil {
			next.role, next.customID, _ = pickRole(change.role, change.roleID)
		}
		if change.scope {
			next.environment = change.environment
		}
		if err := resolveRole(ctx, tx, actor.OrgID, &next); err != nil {
			return err
		}
		if err := resolveEnvironment(ctx, tx, actor.OrgID, &next); err != nil {
			return err
		}
		if next.role == core.RoleOwner && next.environment != nil {
			return problem{http.StatusBadRequest, "OWNER_SCOPE_FORBIDDEN"}
		}
		if current.role == core.RoleOwner || next.role == core.RoleOwner {
			if state.actor.role != core.RoleOwner {
				return problem{http.StatusForbidden, "OWNER_REQUIRED"}
			}
			if !fresh {
				return errStepUp
			}
		}
		if !covers(granted, next.holder().effective()) || !covers(granted, current.effective()) {
			return problem{http.StatusForbidden, "PERMISSION_ESCALATION"}
		}
		changed := current.role != next.role || !same(current.customID, next.customID) || !same(current.environment, next.environment)
		if changed {
			if current.role == core.RoleOwner && next.role != core.RoleOwner && state.otherOwners == 0 {
				return problem{http.StatusConflict, "LAST_OWNER"}
			}
			if _, err := tx.Exec(ctx, "UPDATE waf.memberships SET role = $3, custom_role_id = $4, environment_id = $5 WHERE org_id = $1 AND user_id = $2", actor.OrgID, target, next.role, next.customID, next.environment); err != nil {
				return err
			}
			summary := map[string]any{"from": current.role, "to": next.role}
			if next.customID != nil {
				summary["custom_role_id"], summary["custom_role_name"] = *next.customID, *next.customName
			}
			if current.customID != nil && !same(current.customID, next.customID) {
				summary["custom_role_from"] = *current.customID
			}
			if next.environment != nil {
				summary["environment_id"] = *next.environment
			}
			if current.environment != nil && !same(current.environment, next.environment) {
				summary["environment_from"] = *current.environment
			}
			if err := s.app.Audit(ctx, tx, actor, "member.update", "user", target, summary, ""); err != nil {
				return err
			}
		}
		return out.scan(tx.QueryRow(ctx, memberSelect+" AND m.user_id = $2", actor.OrgID, target))
	})
	return out, err
}

func (s *service) memberRemove(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	target := r.PathValue("user")
	if !core.UUID.MatchString(target) {
		core.Fail(w, http.StatusNotFound, "MEMBER_UNKNOWN")
		return
	}
	if target != actor.UserID && !actor.Can(core.MemberRemove) {
		core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	err := s.remove(r.Context(), actor, target, false)
	if errors.Is(err, errStepUp) {
		if !s.app.Fresh(w, actor) {
			return
		}
		err = s.remove(r.Context(), actor, target, true)
	}
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, map[string]bool{"removed": true})
}

func (s *service) remove(ctx context.Context, actor *core.Actor, target string, fresh bool) error {
	self := target == actor.UserID
	return s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		state, err := lockStanding(ctx, tx, actor, target)
		if err != nil {
			return err
		}
		if state.actor == nil {
			return problem{http.StatusNotFound, "ORGANIZATION_UNKNOWN"}
		}
		granted := state.actor.grants()
		if !self && !granted[core.MemberRemove] {
			return problem{http.StatusForbidden, "PERMISSION_DENIED"}
		}
		if state.target == nil {
			return problem{http.StatusNotFound, "MEMBER_UNKNOWN"}
		}
		if state.target.role == core.RoleOwner {
			if !self && state.actor.role != core.RoleOwner {
				return problem{http.StatusForbidden, "OWNER_REQUIRED"}
			}
			if !self && !fresh {
				return errStepUp
			}
			if state.otherOwners == 0 {
				return problem{http.StatusConflict, "LAST_OWNER"}
			}
		}
		if !self && !covers(granted, state.target.effective()) {
			return problem{http.StatusForbidden, "PERMISSION_ESCALATION"}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM waf.memberships WHERE org_id = $1 AND user_id = $2", actor.OrgID, target); err != nil {
			return err
		}
		keys, err := tx.Exec(ctx, "UPDATE waf.api_keys SET revoked_at = $3 WHERE org_id = $1 AND created_by = $2 AND revoked_at IS NULL", actor.OrgID, target, s.app.Now())
		if err != nil {
			return err
		}
		summary := map[string]any{"role": state.target.role, "self": self, "revoked_keys": keys.RowsAffected()}
		if state.target.customID != nil {
			summary["custom_role_id"] = *state.target.customID
		}
		return s.app.Audit(ctx, tx, actor, "member.remove", "user", target, summary, "")
	})
}
