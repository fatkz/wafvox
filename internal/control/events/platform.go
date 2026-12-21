package events

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

var errNoGrant = errors.New("no active support grant")

func (s *service) staff(next core.Handler) http.HandlerFunc {
	return s.app.Session(func(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
		if actor.StaffRole == "" {
			core.Fail(w, http.StatusNotFound, "NOT_FOUND")
			return
		}
		if !actor.MFAEnabled {
			core.Fail(w, http.StatusForbidden, "MFA_REQUIRED_FOR_STAFF")
			return
		}
		if !s.app.Fresh(w, actor) {
			return
		}
		next(w, r, actor)
	})
}

type organizationView struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	Members   int64     `json:"members"`
	Sites     int64     `json:"sites"`
	Agents    int64     `json:"agents"`
}

func (s *service) platformOrganizations(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	items := []organizationView{}
	err := s.app.AsUser(r.Context(), actor.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), "SELECT id::text, slug, name, status, created_at, members, sites, agents FROM waf.staff_organizations()")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o organizationView
			if err := rows.Scan(&o.ID, &o.Slug, &o.Name, &o.Status, &o.CreatedAt, &o.Members, &o.Sites, &o.Agents); err != nil {
				return err
			}
			o.CreatedAt = o.CreatedAt.UTC()
			items = append(items, o)
		}
		return rows.Err()
	})
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"items": items})
}

type supportEventView struct {
	ID            int64     `json:"id"`
	EnvironmentID string    `json:"environment_id"`
	SiteID        string    `json:"site_id"`
	AgentID       string    `json:"agent_id"`
	RequestID     string    `json:"request_id"`
	DecisionID    string    `json:"decision_id"`
	RouteID       string    `json:"route_id"`
	PolicyVersion string    `json:"policy_version"`
	Mode          string    `json:"mode"`
	Action        string    `json:"action"`
	WouldAction   string    `json:"would_action"`
	Origin        string    `json:"origin"`
	Severity      string    `json:"severity"`
	ReasonCode    string    `json:"reason_code"`
	RuleID        string    `json:"rule_id"`
	Field         string    `json:"field"`
	HTTPStatus    int       `json:"http_status"`
	ClientAddress string    `json:"client_address"`
	At            time.Time `json:"at"`
}

type supportGrantView struct {
	ID               string    `json:"id"`
	OrganizationID   string    `json:"organization_id"`
	StaffUserID      string    `json:"staff_user_id"`
	Reason           string    `json:"reason"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	RemainingSeconds int       `json:"remaining_seconds"`
}

func (s *service) platformEvents(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	org := r.PathValue("org")
	if !core.UUID.MatchString(org) {
		core.Fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	ctx := r.Context()
	now := s.app.Now()
	var grant *string
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.staff_grant($1, $2::uuid)::text", now, org).Scan(&grant)
	})
	if err != nil {
		unavailable(w)
		return
	}
	if grant == nil {
		core.Fail(w, http.StatusForbidden, "SUPPORT_GRANT_REQUIRED")
		return
	}
	items := []supportEventView{}
	access := supportGrantView{OrganizationID: org, StaffUserID: actor.UserID}
	err = s.app.Tx(ctx, org, actor.UserID, func(tx pgx.Tx) error {
		var current *string
		if err := tx.QueryRow(ctx, "SELECT waf.staff_grant($1, $2::uuid)::text", now, org).Scan(&current); err != nil {
			return err
		}
		if current == nil {
			return errNoGrant
		}
		grant = current
		err := tx.QueryRow(ctx, "SELECT g.id::text, g.reason, g.created_at, g.expires_at FROM waf.support_grants g WHERE g.id = $1::uuid AND g.org_id = $2::uuid AND g.staff_user_id = $3::uuid AND g.revoked_at IS NULL",
			*current, org, actor.UserID).Scan(&access.ID, &access.Reason, &access.CreatedAt, &access.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoGrant
		}
		if err != nil {
			return err
		}
		access.CreatedAt, access.ExpiresAt = access.CreatedAt.UTC(), access.ExpiresAt.UTC()
		if left := access.ExpiresAt.Sub(now); left > 0 {
			access.RemainingSeconds = int(left / time.Second)
		}
		rows, err := tx.Query(ctx, "SELECT "+eventColumns+" FROM waf.events WHERE org_id = $1::uuid ORDER BY at DESC, id DESC LIMIT 200", org)
		if err != nil {
			return err
		}
		for rows.Next() {
			e, err := scanEvent(rows)
			if err != nil {
				rows.Close()
				return err
			}
			items = append(items, supportEventView{ID: e.ID, EnvironmentID: e.EnvironmentID, SiteID: e.SiteID, AgentID: e.AgentID, RequestID: e.RequestID, DecisionID: e.DecisionID,
				RouteID: e.RouteID, PolicyVersion: e.PolicyVersion, Mode: e.Mode, Action: e.Action, WouldAction: e.WouldAction, Origin: e.Origin, Severity: e.Severity,
				ReasonCode: e.ReasonCode, RuleID: e.RuleID, Field: e.Field, HTTPStatus: e.HTTPStatus, ClientAddress: maskAddress(e.ClientAddress), At: e.At})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		staff := *actor
		staff.Kind, staff.OrgID = "staff", org
		return s.app.Audit(ctx, tx, &staff, "support.read", "organization", org, map[string]any{"grant_id": *grant, "row_count": len(items)}, "")
	})
	if errors.Is(err, errNoGrant) {
		core.Fail(w, http.StatusForbidden, "SUPPORT_GRANT_REQUIRED")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"grant_id": *grant, "grant": access, "items": items})
}
