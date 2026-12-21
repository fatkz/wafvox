package policies

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/engine"
	"wafcore/internal/policy"
)

type simulated struct {
	Name    string   `json:"name"`
	Draft   *verdict `json:"draft"`
	Active  *verdict `json:"active"`
	Changed bool     `json:"changed"`
}

var simulationTargets = map[string]bool{"draft": true, "active": true, "both": true}

func (s *service) simulate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Requests []probe `json:"requests"`
		Against  *string `json:"against"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	against := "both"
	if in.Against != nil {
		against = *in.Against
	}
	if !simulationTargets[against] {
		core.Fail(w, http.StatusBadRequest, "AGAINST_INVALID")
		return
	}
	if len(in.Requests) == 0 || len(in.Requests) > maxProbes {
		core.Fail(w, http.StatusBadRequest, "REQUESTS_INVALID")
		return
	}
	for index := range in.Requests {
		if !in.Requests[index].valid() {
			refuse(w, http.StatusBadRequest, "REQUEST_INVALID", map[string]any{"index": index})
			return
		}
	}
	ctx := r.Context()
	var target location
	var current draft
	var active []byte
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			return err
		}
		found, err := s.site(ctx, tx, actor, siteID, false)
		if err != nil {
			return err
		}
		target = found
		if against != "active" {
			if current, err = loadDraft(ctx, tx, siteID); err != nil {
				return err
			}
		}
		if against == "draft" {
			return nil
		}
		err = tx.QueryRow(ctx, `SELECT v.bundle FROM waf.policy_rollout r
			JOIN waf.policy_versions v ON v.org_id = r.org_id AND v.site_id = r.site_id AND v.id = r.active_version
			WHERE r.site_id = $1`, siteID).Scan(&active)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if failed(w, err) {
		return
	}
	var draftRules, activeRules *engine.Snapshot
	if len(current.Routes) > 0 {
		if draftRules, err = s.compile(target.bundle(actor.OrgID, &current, 0, s.app.Now())); err != nil {
			failed(w, uncompilable(http.StatusConflict, "DRAFT_INVALID", err))
			return
		}
	}
	if active != nil {
		var bundle policy.Bundle
		if err := json.Unmarshal(active, &bundle); err != nil {
			core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
			return
		}
		if activeRules, err = s.compile(&bundle); err != nil {
			failed(w, uncompilable(http.StatusConflict, "VERSION_INVALID", err))
			return
		}
	}
	results := make([]simulated, len(in.Requests))
	for index := range in.Requests {
		item := simulated{Name: in.Requests[index].Name}
		if draftRules != nil {
			item.Draft = judge(draftRules, &in.Requests[index], target.hostname)
		}
		if activeRules != nil {
			item.Active = judge(activeRules, &in.Requests[index], target.hostname)
		}
		item.Changed = item.Draft != nil && item.Active != nil && *item.Draft != *item.Active
		results[index] = item
	}
	core.JSON(w, http.StatusOK, map[string]any{"results": results})
}
