package events

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const (
	neighbourSpan     = 30 * time.Minute
	neighboursPerSide = 25
	restrictionSpan   = 24 * time.Hour
	linkedLimit       = 20
	taskLimit         = 20
)

var liveRestriction = map[string]bool{"requested": true, "active": true, "partial": true, "revoking": true}

func permitted(actor *core.Actor, permission string) bool {
	return actor.Can(permission)
}

type siteContext struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Hostname        string `json:"hostname"`
	ProjectID       string `json:"project_id"`
	EnvironmentID   string `json:"environment_id"`
	EnvironmentName string `json:"environment_name"`
	EnvironmentKind string `json:"environment_kind"`
}

type agentContext struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Version       string     `json:"version"`
	Status        string     `json:"status"`
	Health        string     `json:"health"`
	PolicyVersion string     `json:"policy_version"`
	LastSeenAt    *time.Time `json:"last_seen_at"`
}

type versionRef struct {
	ID           string `json:"id"`
	Serial       int64  `json:"serial"`
	Label        string `json:"label"`
	State        string `json:"state"`
	RoutePresent bool   `json:"route_present"`
}

type policyContext struct {
	VersionLabel string      `json:"version_label"`
	RouteID      string      `json:"route_id"`
	RuleID       string      `json:"rule_id"`
	ReasonCode   string      `json:"reason_code"`
	Field        string      `json:"field"`
	Decided      *versionRef `json:"decided"`
	Running      *versionRef `json:"running"`
	RouteExists  bool        `json:"route_exists"`
}

type linkedTask struct {
	ActionID string `json:"action_id"`
	Provider string `json:"provider"`
	Mode     string `json:"mode"`
	State    string `json:"state"`
}

type linkedRestriction struct {
	ID               string       `json:"id"`
	SiteID           string       `json:"site_id"`
	State            string       `json:"state"`
	Address          string       `json:"address"`
	RouteID          string       `json:"route_id"`
	LinkedBy         []string     `json:"linked_by"`
	CreatedAt        time.Time    `json:"created_at"`
	UpdatedAt        time.Time    `json:"updated_at"`
	ExpiresAt        time.Time    `json:"expires_at"`
	RemainingSeconds int          `json:"remaining_seconds"`
	Tasks            []linkedTask `json:"tasks"`
}

type sessionContext struct {
	SessionRef    string      `json:"session_ref"`
	WindowSeconds int         `json:"window_seconds"`
	Before        []eventView `json:"before"`
	After         []eventView `json:"after"`
	MoreBefore    bool        `json:"more_before"`
	MoreAfter     bool        `json:"more_after"`
}

type contextView struct {
	Event        eventView           `json:"event"`
	Dispute      *disputeView        `json:"dispute"`
	Site         *siteContext        `json:"site"`
	Agent        *agentContext       `json:"agent"`
	Policy       *policyContext      `json:"policy"`
	Restrictions []linkedRestriction `json:"restrictions"`
	Session      *sessionContext     `json:"session"`
	Withheld     []string            `json:"withheld"`
}

const linkedColumns = "m.id::text, m.site_id::text, m.state, host(m.address), m.route_id, m.actions, m.created_at, m.updated_at, m.expires_at"

func scanLinked(rows pgx.Rows, now time.Time, extra ...any) (linkedRestriction, error) {
	out := linkedRestriction{LinkedBy: []string{}, Tasks: []linkedTask{}}
	var actions []byte
	targets := append([]any{&out.ID, &out.SiteID, &out.State, &out.Address, &out.RouteID, &actions, &out.CreatedAt, &out.UpdatedAt, &out.ExpiresAt}, extra...)
	if err := rows.Scan(targets...); err != nil {
		return out, err
	}
	if addr, err := netip.ParseAddr(out.Address); err == nil {
		out.Address = addr.Unmap().String()
	}
	out.CreatedAt, out.UpdatedAt, out.ExpiresAt = out.CreatedAt.UTC(), out.UpdatedAt.UTC(), out.ExpiresAt.UTC()
	if left := out.ExpiresAt.Sub(now); liveRestriction[out.State] && left > 0 {
		out.RemainingSeconds = int(left / time.Second)
	}
	var stored []struct {
		ActionID string `json:"action_id"`
		Provider string `json:"provider"`
		Mode     string `json:"mode"`
		State    string `json:"state"`
	}
	if err := json.Unmarshal(actions, &stored); err != nil {
		return out, err
	}
	for _, task := range stored {
		if len(out.Tasks) == taskLimit {
			break
		}
		out.Tasks = append(out.Tasks, linkedTask{ActionID: task.ActionID, Provider: task.Provider, Mode: task.Mode, State: task.State})
	}
	return out, nil
}

func loadSite(ctx context.Context, tx pgx.Tx, org, id string) (*siteContext, error) {
	out := siteContext{ID: id}
	err := tx.QueryRow(ctx, `SELECT s.name, s.hostname, e.project_id::text, e.id::text, e.name, e.kind FROM waf.sites s
		JOIN waf.environments e ON e.org_id = s.org_id AND e.id = s.environment_id WHERE s.org_id = $1::uuid AND s.id = $2::uuid`, org, id).
		Scan(&out.Name, &out.Hostname, &out.ProjectID, &out.EnvironmentID, &out.EnvironmentName, &out.EnvironmentKind)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &out, err
}

func loadAgent(ctx context.Context, tx pgx.Tx, org, id string) (*agentContext, error) {
	out := agentContext{ID: id}
	err := tx.QueryRow(ctx, "SELECT g.name, g.version, g.status, g.health, g.policy_version, g.last_seen_at FROM waf.agents g WHERE g.org_id = $1::uuid AND g.id = $2::uuid", org, id).
		Scan(&out.Name, &out.Version, &out.Status, &out.Health, &out.PolicyVersion, &out.LastSeenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if out.LastSeenAt != nil {
		seen := out.LastSeenAt.UTC()
		out.LastSeenAt = &seen
	}
	return &out, err
}

const versionRefColumns = "v.id::text, v.serial, v.label, v.state, EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(v.bundle->'routes') = 'array' THEN v.bundle->'routes' ELSE '[]'::jsonb END) r WHERE r->>'id' = $3)"

func scanVersionRef(row pgx.Row) (*versionRef, error) {
	var out versionRef
	err := row.Scan(&out.ID, &out.Serial, &out.Label, &out.State, &out.RoutePresent)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &out, err
}

func loadPolicy(ctx context.Context, tx pgx.Tx, org string, event eventView) (*policyContext, error) {
	out := policyContext{VersionLabel: event.PolicyVersion, RouteID: event.RouteID, RuleID: event.RuleID, ReasonCode: event.ReasonCode, Field: event.Field}
	var err error
	out.Decided, err = scanVersionRef(tx.QueryRow(ctx, "SELECT "+versionRefColumns+` FROM waf.policy_versions v
		WHERE v.org_id = $1::uuid AND v.site_id = $2::uuid AND v.label = $4 ORDER BY v.serial DESC LIMIT 1`, org, event.SiteID, event.RouteID, event.PolicyVersion))
	if err != nil {
		return nil, err
	}
	out.Running, err = scanVersionRef(tx.QueryRow(ctx, "SELECT "+versionRefColumns+` FROM waf.policy_rollout o
		JOIN waf.policy_versions v ON v.org_id = o.org_id AND v.id = o.active_version WHERE o.org_id = $1::uuid AND o.site_id = $2::uuid`, org, event.SiteID, event.RouteID))
	if err != nil {
		return nil, err
	}
	out.RouteExists = out.Running != nil && out.Running.RoutePresent
	return &out, nil
}

func sessionAddresses(event eventView, session *sessionContext) []string {
	out := []string{}
	if session == nil {
		return out
	}
	seen := map[string]bool{"": true, event.ClientAddress: true}
	for _, group := range [][]eventView{session.Before, session.After} {
		for _, item := range group {
			if !seen[item.ClientAddress] {
				seen[item.ClientAddress] = true
				out = append(out, item.ClientAddress)
			}
		}
	}
	return out
}

func loadLinked(ctx context.Context, tx pgx.Tx, org string, event eventView, session *sessionContext, now time.Time) ([]linkedRestriction, error) {
	links := []string{strconv.FormatInt(event.ID, 10), event.RequestID, event.DecisionID}
	rows, err := tx.Query(ctx, "SELECT "+linkedColumns+`, coalesce(p.request->>'event_id' = ANY($6::text[]), false), host(m.address) = $5, host(m.address) = ANY($7::text[])
		FROM waf.managed_restrictions m JOIN waf.restriction_previews p ON p.id = m.preview_id AND p.org_id = m.org_id
		WHERE m.org_id = $1::uuid AND m.site_id = $2::uuid AND m.created_at >= $3 AND m.created_at <= $4
			AND (host(m.address) = $5 OR host(m.address) = ANY($7::text[]) OR p.request->>'event_id' = ANY($6::text[]))
		ORDER BY m.created_at DESC, m.id DESC LIMIT `+strconv.Itoa(linkedLimit),
		org, event.SiteID, event.At.Add(-restrictionSpan), event.At.Add(restrictionSpan), event.ClientAddress, links, sessionAddresses(event, session))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []linkedRestriction{}
	for rows.Next() {
		var byEvent, byAddress, bySession bool
		item, err := scanLinked(rows, now, &byEvent, &byAddress, &bySession)
		if err != nil {
			return nil, err
		}
		if byEvent {
			item.LinkedBy = append(item.LinkedBy, "event")
		}
		if byAddress {
			item.LinkedBy = append(item.LinkedBy, "address")
		}
		if bySession {
			item.LinkedBy = append(item.LinkedBy, "session")
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func loadNeighbours(ctx context.Context, tx pgx.Tx, org string, event eventView) (*sessionContext, error) {
	out := sessionContext{SessionRef: event.SessionRef, WindowSeconds: int(neighbourSpan / time.Second), Before: []eventView{}, After: []eventView{}}
	const scope = " FROM waf.events WHERE org_id = $1::uuid AND session_ref = $2 AND session_ref <> '' AND site_id = $3::uuid AND "
	fetch := func(query string, bound time.Time) ([]eventView, bool, error) {
		rows, err := tx.Query(ctx, "SELECT "+eventColumns+scope+query+" LIMIT "+strconv.Itoa(neighboursPerSide+1), org, event.SessionRef, event.SiteID, event.At, event.ID, bound)
		if err != nil {
			return nil, false, err
		}
		defer rows.Close()
		items := make([]eventView, 0, neighboursPerSide+1)
		for rows.Next() {
			item, err := scanEvent(rows)
			if err != nil {
				return nil, false, err
			}
			items = append(items, item)
		}
		if len(items) > neighboursPerSide {
			return items[:neighboursPerSide], true, rows.Err()
		}
		return items, false, rows.Err()
	}
	var err error
	if out.Before, out.MoreBefore, err = fetch("(at, id) < ($4::timestamptz, $5::bigint) AND at >= $6::timestamptz ORDER BY at DESC, id DESC", event.At.Add(-neighbourSpan)); err != nil {
		return nil, err
	}
	if out.After, out.MoreAfter, err = fetch("(at, id) > ($4::timestamptz, $5::bigint) AND at <= $6::timestamptz ORDER BY at ASC, id ASC", event.At.Add(neighbourSpan)); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *service) eventContext(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := eventID(r)
	if !ok {
		core.Fail(w, http.StatusNotFound, "EVENT_UNKNOWN")
		return
	}
	view := contextView{Restrictions: []linkedRestriction{}, Withheld: []string{}}
	found := false
	now := s.app.Now()
	ctx := r.Context()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var err error
		view.Event, found, err = loadEvent(ctx, tx, actor, id)
		if err != nil || !found {
			return err
		}
		event := view.Event
		if view.Dispute, err = loadDispute(ctx, tx, actor.OrgID, id); err != nil {
			return err
		}
		if !permitted(actor, core.ProjectRead) {
			view.Withheld = append(view.Withheld, "site")
		} else if view.Site, err = loadSite(ctx, tx, actor.OrgID, event.SiteID); err != nil {
			return err
		}
		if !permitted(actor, core.AgentRead) {
			view.Withheld = append(view.Withheld, "agent")
		} else if view.Agent, err = loadAgent(ctx, tx, actor.OrgID, event.AgentID); err != nil {
			return err
		}
		if !permitted(actor, core.PolicyRead) {
			view.Withheld = append(view.Withheld, "policy")
		} else if view.Policy, err = loadPolicy(ctx, tx, actor.OrgID, event); err != nil {
			return err
		}
		if event.SessionRef != "" {
			if view.Session, err = loadNeighbours(ctx, tx, actor.OrgID, event); err != nil {
				return err
			}
		}
		if !permitted(actor, core.RestrictionRead) {
			view.Withheld = append(view.Withheld, "restrictions")
		} else if view.Restrictions, err = loadLinked(ctx, tx, actor.OrgID, event, view.Session, now); err != nil {
			return err
		}
		return nil
	})
	switch {
	case err != nil:
		unavailable(w)
	case !found:
		core.Fail(w, http.StatusNotFound, "EVENT_UNKNOWN")
	default:
		core.JSON(w, http.StatusOK, view)
	}
}
