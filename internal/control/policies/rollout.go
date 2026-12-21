package policies

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

type pointers struct {
	active *string
	canary *string
	shadow *string
}

func is(pointer *string, id string) bool {
	return pointer != nil && *pointer == id
}

func (s *service) pointers(ctx context.Context, tx pgx.Tx, org, siteID string) (pointers, error) {
	var out pointers
	if _, err := tx.Exec(ctx, "INSERT INTO waf.policy_rollout (site_id, org_id, updated_at) VALUES ($1, $2, $3) ON CONFLICT (site_id) DO NOTHING", siteID, org, s.app.Now()); err != nil {
		return out, err
	}
	err := tx.QueryRow(ctx, "SELECT r.active_version::text, r.canary_version::text, r.shadow_version::text FROM waf.policy_rollout r WHERE r.site_id = $1", siteID).Scan(&out.active, &out.canary, &out.shadow)
	return out, err
}

func (s *service) point(ctx context.Context, tx pgx.Tx, siteID string, next pointers) error {
	_, err := tx.Exec(ctx, "UPDATE waf.policy_rollout SET active_version = $2, canary_version = $3, shadow_version = $4, updated_at = $5 WHERE site_id = $1", siteID, next.active, next.canary, next.shadow, s.app.Now())
	return err
}

func setState(ctx context.Context, tx pgx.Tx, id *string, from, to string) error {
	if id == nil {
		return nil
	}
	_, err := tx.Exec(ctx, "UPDATE waf.policy_versions SET state = $3 WHERE id = $1 AND state = $2", *id, from, to)
	return err
}

func clearCanary(ctx context.Context, tx pgx.Tx, siteID string) error {
	_, err := tx.Exec(ctx, "DELETE FROM waf.policy_canary_agents WHERE site_id = $1", siteID)
	return err
}

type step struct {
	target  location
	version version
	current pointers
}

func (s *service) transition(w http.ResponseWriter, r *http.Request, actor *core.Actor, action string, apply func(ctx context.Context, tx pgx.Tx, st *step) (version, map[string]any, error)) {
	siteID, versionID, ok := versionPath(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var out version
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var st step
		var err error
		if st.target, err = s.site(ctx, tx, actor, siteID, true); err != nil {
			return err
		}
		if st.version, err = findVersion(ctx, tx, siteID, versionID, ""); err != nil {
			return err
		}
		if st.current, err = s.pointers(ctx, tx, actor.OrgID, siteID); err != nil {
			return err
		}
		moved, extra, err := apply(ctx, tx, &st)
		if err != nil {
			return err
		}
		out = moved
		record := map[string]any{"site_id": siteID, "serial": out.Serial, "label": out.Label}
		for key, value := range extra {
			record[key] = value
		}
		return s.app.Audit(ctx, tx, actor, action, "policy_version", out.ID, record, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) observe(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	s.transition(w, r, actor, "policy.observe", func(ctx context.Context, tx pgx.Tx, st *step) (version, map[string]any, error) {
		if st.version.State != stateTested {
			return version{}, nil, reject(http.StatusConflict, "STATE_INVALID")
		}
		if err := setState(ctx, tx, st.current.shadow, stateObserving, stateTested); err != nil {
			return version{}, nil, err
		}
		st.current.shadow = &st.version.ID
		if err := s.point(ctx, tx, st.target.id, st.current); err != nil {
			return version{}, nil, err
		}
		out, err := move(ctx, tx, st.version.ID, "state = 'observing'")
		return out, nil, err
	})
}

func (s *service) approve(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	s.transition(w, r, actor, "policy.approve", func(ctx context.Context, tx pgx.Tx, st *step) (version, map[string]any, error) {
		if st.version.State != stateTested && st.version.State != stateObserving {
			return version{}, nil, reject(http.StatusConflict, "STATE_INVALID")
		}
		if st.target.kind == "production" && st.version.CreatedBy == actor.UserID {
			return version{}, nil, reject(http.StatusForbidden, "SECOND_APPROVER_REQUIRED")
		}
		if is(st.current.shadow, st.version.ID) {
			st.current.shadow = nil
			if err := s.point(ctx, tx, st.target.id, st.current); err != nil {
				return version{}, nil, err
			}
		}
		out, err := move(ctx, tx, st.version.ID, "state = 'approved', approved_by = $2, approved_at = $3", actor.UserID, s.app.Now())
		return out, nil, err
	})
}

func (s *service) pending(ctx context.Context, tx pgx.Tx, siteID string, serial int64) ([]string, bool, error) {
	rows, err := tx.Query(ctx, `SELECT c.agent_id::text, g.policy_serial = $2 AND g.policy_error = ''
		FROM waf.policy_canary_agents c JOIN waf.agents g ON g.id = c.agent_id AND g.org_id = c.org_id
		WHERE c.site_id = $1 ORDER BY c.agent_id`, siteID, serial)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	waiting := []string{}
	total := 0
	for rows.Next() {
		id, confirmed := "", false
		if err := rows.Scan(&id, &confirmed); err != nil {
			return nil, false, err
		}
		total++
		if !confirmed {
			waiting = append(waiting, id)
		}
	}
	return waiting, total > 0 && len(waiting) == 0, rows.Err()
}

func (s *service) rollout(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		Step *string `json:"step"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Step == nil || *in.Step != "canary" && *in.Step != "full" {
		core.Fail(w, http.StatusBadRequest, "STEP_INVALID")
		return
	}
	full := *in.Step == "full"
	s.transition(w, r, actor, "policy.rollout", func(ctx context.Context, tx pgx.Tx, st *step) (version, map[string]any, error) {
		id, siteID := st.version.ID, st.target.id
		switch st.version.State {
		case stateApproved:
		case stateCanary:
			if !full {
				return version{}, nil, reject(http.StatusConflict, "STATE_INVALID")
			}
		case stateTested, stateObserving:
			if st.target.kind == "production" {
				return version{}, nil, reject(http.StatusConflict, "APPROVAL_REQUIRED")
			}
		case stateBuilt:
			if st.target.kind == "production" {
				return version{}, nil, reject(http.StatusConflict, "APPROVAL_REQUIRED")
			}
			return version{}, nil, reject(http.StatusConflict, "STATE_INVALID")
		default:
			return version{}, nil, reject(http.StatusConflict, "STATE_INVALID")
		}
		if err := enforcementGate(ctx, tx, st.target.kind, siteID, id); err != nil {
			return version{}, nil, err
		}
		if st.current.canary != nil && !is(st.current.canary, id) {
			return version{}, nil, reject(http.StatusConflict, "ROLLOUT_IN_PROGRESS")
		}
		stale := false
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM waf.policy_versions o
			WHERE o.site_id = $1 AND o.serial > $2 AND o.state IN ('active', 'canary', 'superseded', 'failed'))`, siteID, st.version.Serial).Scan(&stale); err != nil {
			return version{}, nil, err
		}
		if stale {
			return version{}, nil, reject(http.StatusConflict, "VERSION_STALE")
		}
		if is(st.current.shadow, id) {
			st.current.shadow = nil
		}
		if !full {
			if err := clearCanary(ctx, tx, siteID); err != nil {
				return version{}, nil, err
			}
			tag, err := tx.Exec(ctx, `INSERT INTO waf.policy_canary_agents (org_id, site_id, agent_id)
				SELECT g.org_id, g.site_id, g.id FROM waf.agents g
				WHERE g.site_id = $1 AND g.status = 'active' AND g.last_seen_at IS NOT NULL
				ORDER BY g.last_seen_at DESC, g.id LIMIT $2`, siteID, s.canary)
			if err != nil {
				return version{}, nil, err
			}
			if tag.RowsAffected() == 0 {
				return version{}, nil, reject(http.StatusConflict, "NO_AGENTS")
			}
			st.current.canary = &id
			if err := s.point(ctx, tx, siteID, st.current); err != nil {
				return version{}, nil, err
			}
			out, err := move(ctx, tx, id, "state = 'canary'")
			return out, map[string]any{"step": "canary", "agents": tag.RowsAffected()}, err
		}
		if st.version.State == stateCanary {
			waiting, confirmed, err := s.pending(ctx, tx, siteID, st.version.Serial)
			if err != nil {
				return version{}, nil, err
			}
			if !confirmed {
				return version{}, nil, rejectWith(http.StatusConflict, "CANARY_NOT_CONFIRMED", map[string]any{"agents": waiting})
			}
		}
		if err := clearCanary(ctx, tx, siteID); err != nil {
			return version{}, nil, err
		}
		if !is(st.current.active, id) {
			if err := setState(ctx, tx, st.current.active, stateActive, stateSuperseded); err != nil {
				return version{}, nil, err
			}
		}
		st.current.active, st.current.canary = &id, nil
		if err := s.point(ctx, tx, siteID, st.current); err != nil {
			return version{}, nil, err
		}
		out, err := move(ctx, tx, id, "state = 'active', activated_at = $2", s.app.Now())
		return out, map[string]any{"step": "full"}, err
	})
}

func (s *service) reissue(ctx context.Context, tx pgx.Tx, siteID string, raw []byte, meta issue) (version, error) {
	var bundle policy.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return version{}, err
	}
	serial, err := nextSerial(ctx, tx, siteID)
	if err != nil {
		return version{}, err
	}
	now := s.app.Now()
	bundle.Serial, bundle.Version, bundle.IssuedAt = serial, versionLabel(serial), now.UTC()
	meta.state, meta.source, meta.activated = stateActive, "rollback", &now
	return s.store(ctx, tx, siteID, &bundle, meta)
}

type cancellation struct {
	Cancelled version  `json:"cancelled"`
	Restored  *version `json:"restored"`
}

func (s *service) cancel(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, versionID, ok := versionPath(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var out cancellation
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, true); err != nil {
			return err
		}
		found, err := findVersion(ctx, tx, siteID, versionID, "")
		if err != nil {
			return err
		}
		current, err := s.pointers(ctx, tx, actor.OrgID, siteID)
		if err != nil {
			return err
		}
		record := map[string]any{"site_id": siteID, "serial": found.Serial, "label": found.Label}
		state := ""
		switch found.State {
		case stateCanary:
			record["step"], state = "canary", stateFailed
			current.canary = nil
			if err := clearCanary(ctx, tx, siteID); err != nil {
				return err
			}
			if current.active == nil {
				break
			}
			if s.signer == nil {
				return reject(http.StatusServiceUnavailable, "SIGNER_UNAVAILABLE")
			}
			var raw []byte
			if err := tx.QueryRow(ctx, "SELECT v.bundle FROM waf.policy_versions v WHERE v.id = $1 AND v.site_id = $2", *current.active, siteID).Scan(&raw); err != nil {
				return err
			}
			user, err := s.author(ctx, tx, actor)
			if err != nil {
				return err
			}
			if err := setState(ctx, tx, current.active, stateActive, stateSuperseded); err != nil {
				return err
			}
			restored, err := s.reissue(ctx, tx, siteID, raw, issue{note: "canary cancel: " + found.Label, user: user, rollbackOf: current.active})
			if err != nil {
				return err
			}
			record["replaced_id"], record["restored_id"], record["restored_serial"], record["restored_label"] = *current.active, restored.ID, restored.Serial, restored.Label
			current.active, out.Restored = &restored.ID, &restored
		case stateObserving:
			record["step"], state = "observe", stateTested
			current.shadow = nil
		default:
			return reject(http.StatusConflict, "NOT_CANCELLABLE")
		}
		if err := s.point(ctx, tx, siteID, current); err != nil {
			return err
		}
		if out.Cancelled, err = move(ctx, tx, found.ID, "state = $2", state); err != nil {
			return err
		}
		return s.app.Audit(ctx, tx, actor, "policy.cancel", "policy_version", found.ID, record, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) rollback(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	if !s.app.Fresh(w, actor) {
		return
	}
	var in struct {
		Reason *string `json:"reason"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Reason == nil {
		core.Fail(w, http.StatusBadRequest, "REASON_INVALID")
		return
	}
	reason, ok := plain(*in.Reason, minReasonLength, maxReasonLength)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "REASON_INVALID")
		return
	}
	if s.signer == nil {
		core.Fail(w, http.StatusServiceUnavailable, "SIGNER_UNAVAILABLE")
		return
	}
	ctx := r.Context()
	var out version
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, true); err != nil {
			return err
		}
		current, err := s.pointers(ctx, tx, actor.OrgID, siteID)
		if err != nil {
			return err
		}
		restored, label := "", ""
		var restoredSerial int64
		var raw []byte
		err = tx.QueryRow(ctx, `SELECT v.id::text, v.serial, v.label, v.bundle FROM waf.policy_versions v
			WHERE v.site_id = $1 AND v.state = 'superseded' AND NOT EXISTS (
				SELECT 1 FROM waf.policy_versions a WHERE a.id = $2 AND a.site_id = v.site_id
				AND a.bundle->'routes' = v.bundle->'routes' AND a.bundle->'security' = v.bundle->'security')
			ORDER BY v.activated_at DESC NULLS LAST, v.serial DESC LIMIT 1`, siteID, current.active).Scan(&restored, &restoredSerial, &label, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusConflict, "NOTHING_TO_ROLL_BACK")
		}
		if err != nil {
			return err
		}
		if err := setState(ctx, tx, current.canary, stateCanary, stateApproved); err != nil {
			return err
		}
		if err := clearCanary(ctx, tx, siteID); err != nil {
			return err
		}
		if err := setState(ctx, tx, current.shadow, stateObserving, stateTested); err != nil {
			return err
		}
		if err := setState(ctx, tx, current.active, stateActive, stateSuperseded); err != nil {
			return err
		}
		if out, err = s.reissue(ctx, tx, siteID, raw, issue{note: reason, user: actor.UserID, rollbackOf: &restored}); err != nil {
			return err
		}
		if err := s.point(ctx, tx, siteID, pointers{active: &out.ID}); err != nil {
			return err
		}
		record := map[string]any{"site_id": siteID, "serial": out.Serial, "label": out.Label, "restored_serial": restoredSerial, "restored_label": label, "canary_cancelled": current.canary != nil}
		return s.app.Audit(ctx, tx, actor, "policy.rollback", "policy_version", out.ID, record, reason)
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, out)
}

type pointer struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Serial int64  `json:"serial"`
}

type agentStatus struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Connected      bool   `json:"connected"`
	PolicyVersion  string `json:"policy_version"`
	PolicySerial   int64  `json:"policy_serial"`
	PolicyError    string `json:"policy_error"`
	AssignedLabel  string `json:"assigned_label"`
	AssignedSerial int64  `json:"assigned_serial"`
	InCanary       bool   `json:"in_canary"`
}

type rolloutStatus struct {
	Active *pointer      `json:"active"`
	Canary *pointer      `json:"canary"`
	Shadow *pointer      `json:"shadow"`
	Agents []agentStatus `json:"agents"`
}

func named(id, label *string, serial *int64) *pointer {
	if id == nil || label == nil || serial == nil {
		return nil
	}
	return &pointer{ID: *id, Label: *label, Serial: *serial}
}

func (s *service) status(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	now := s.app.Now()
	out := rolloutStatus{Agents: []agentStatus{}}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, false); err != nil {
			return err
		}
		var ids, labels [3]*string
		var serials [3]*int64
		err := tx.QueryRow(ctx, `SELECT a.id::text, a.label, a.serial, c.id::text, c.label, c.serial, h.id::text, h.label, h.serial
			FROM waf.policy_rollout r
			LEFT JOIN waf.policy_versions a ON a.org_id = r.org_id AND a.site_id = r.site_id AND a.id = r.active_version
			LEFT JOIN waf.policy_versions c ON c.org_id = r.org_id AND c.site_id = r.site_id AND c.id = r.canary_version
			LEFT JOIN waf.policy_versions h ON h.org_id = r.org_id AND h.site_id = r.site_id AND h.id = r.shadow_version
			WHERE r.site_id = $1`, siteID).Scan(&ids[0], &labels[0], &serials[0], &ids[1], &labels[1], &serials[1], &ids[2], &labels[2], &serials[2])
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		out.Active, out.Canary, out.Shadow = named(ids[0], labels[0], serials[0]), named(ids[1], labels[1], serials[1]), named(ids[2], labels[2], serials[2])
		rows, err := tx.Query(ctx, `SELECT g.id::text, g.name, g.last_seen_at, g.policy_version, g.policy_serial, g.policy_error,
			EXISTS (SELECT 1 FROM waf.policy_canary_agents c WHERE c.site_id = g.site_id AND c.agent_id = g.id)
			FROM waf.agents g WHERE g.site_id = $1 AND g.status = 'active' ORDER BY g.enrolled_at, g.id LIMIT $2`, siteID, maxAgents)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item agentStatus
			var seen *time.Time
			if err := rows.Scan(&item.ID, &item.Name, &seen, &item.PolicyVersion, &item.PolicySerial, &item.PolicyError, &item.InCanary); err != nil {
				return err
			}
			item.Connected = seen != nil && now.Sub(*seen) <= connectedWindow
			assigned := out.Active
			if item.InCanary && out.Canary != nil {
				assigned = out.Canary
			}
			if assigned != nil {
				item.AssignedLabel, item.AssignedSerial = assigned.Label, assigned.Serial
			}
			out.Agents = append(out.Agents, item)
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}
