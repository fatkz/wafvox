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

type draft struct {
	Revision         int64          `json:"revision"`
	Routes           []policy.Route `json:"routes"`
	Paranoia         int            `json:"paranoia"`
	AnomalyThreshold int            `json:"anomaly_threshold"`
	Learning         bool           `json:"learning"`
	UpdatedAt        *string        `json:"updated_at"`
	UpdatedBy        *string        `json:"updated_by"`
}

func loadDraft(ctx context.Context, tx pgx.Tx, siteID string) (draft, error) {
	out := draft{Routes: []policy.Route{}, Paranoia: 1, AnomalyThreshold: 5}
	var raw []byte
	var at time.Time
	by := ""
	err := tx.QueryRow(ctx, "SELECT d.routes, d.paranoia, d.anomaly_threshold, d.learning, d.revision, d.updated_at, d.updated_by::text FROM waf.policy_drafts d WHERE d.site_id = $1", siteID).
		Scan(&raw, &out.Paranoia, &out.AnomalyThreshold, &out.Learning, &out.Revision, &at, &by)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out.Routes); err != nil {
		return out, err
	}
	out.UpdatedAt = stampOptional(&at)
	out.UpdatedBy = &by
	return out, nil
}

func (s *service) getDraft(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	var out draft
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, false); err != nil {
			return err
		}
		found, err := loadDraft(ctx, tx, siteID)
		out = found
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) change(ctx context.Context, actor *core.Actor, siteID string, revision *int64, kind, routeID string, extra map[string]any, apply func(d *draft) error) (draft, error) {
	var out draft
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		target, err := s.site(ctx, tx, actor, siteID, true)
		if err != nil {
			return err
		}
		current, err := loadDraft(ctx, tx, siteID)
		if err != nil {
			return err
		}
		if revision != nil && current.Revision != *revision {
			return rejectWith(http.StatusConflict, "DRAFT_CHANGED", map[string]any{"revision": current.Revision})
		}
		if err := apply(&current); err != nil {
			return err
		}
		now := s.app.Now()
		if len(current.Routes) > 0 {
			if _, err := s.compile(target.bundle(actor.OrgID, &current, 0, now)); err != nil {
				return uncompilable(http.StatusBadRequest, "ROUTE_INVALID", err)
			}
		}
		user, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		routes, err := json.Marshal(current.Routes)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO waf.policy_drafts AS d (site_id, org_id, routes, paranoia, anomaly_threshold, revision, updated_by, updated_at, learning)
			VALUES ($1, $2, $3, $4, $5, 1, $6, $7, $8)
			ON CONFLICT (site_id) DO UPDATE SET routes = excluded.routes, paranoia = excluded.paranoia, anomaly_threshold = excluded.anomaly_threshold,
				revision = d.revision + 1, updated_by = excluded.updated_by, updated_at = excluded.updated_at, learning = excluded.learning
			RETURNING d.revision`, siteID, actor.OrgID, routes, current.Paranoia, current.AnomalyThreshold, user, now, current.Learning).Scan(&current.Revision)
		if err != nil {
			return err
		}
		current.UpdatedAt = stampOptional(&now)
		current.UpdatedBy = &user
		out = current
		summary := map[string]any{"change": kind, "revision": current.Revision, "routes": len(current.Routes)}
		if routeID != "" {
			summary["route_id"] = routeID
		}
		for key, value := range extra {
			summary[key] = value
		}
		action := "policy.draft_update"
		if kind == changeLearning {
			action = "policy.learning_update"
			summary["learning"] = current.Learning
		}
		return s.app.Audit(ctx, tx, actor, action, "site", siteID, summary, "")
	})
	return out, err
}

func (s *service) mutate(w http.ResponseWriter, r *http.Request, actor *core.Actor, siteID string, revision int64, kind, routeID string, apply func(d *draft) error) {
	out, err := s.change(r.Context(), actor, siteID, &revision, kind, routeID, nil, apply)
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) putRoute(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Revision *int64        `json:"revision"`
		Route    *policy.Route `json:"route"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Revision == nil || *in.Revision < 0 {
		core.Fail(w, http.StatusBadRequest, "REVISION_INVALID")
		return
	}
	if in.Route == nil {
		core.Fail(w, http.StatusBadRequest, "ROUTE_REQUIRED")
		return
	}
	route := normalised(*in.Route)
	if route.ID != r.PathValue("route") {
		core.Fail(w, http.StatusBadRequest, "ROUTE_ID_MISMATCH")
		return
	}
	s.mutate(w, r, actor, siteID, *in.Revision, "upsert", route.ID, func(d *draft) error {
		for index := range d.Routes {
			if d.Routes[index].ID == route.ID {
				d.Routes[index] = route
				return nil
			}
		}
		if len(d.Routes) >= maxRoutes {
			return reject(http.StatusConflict, "ROUTE_LIMIT")
		}
		d.Routes = append(d.Routes, route)
		return nil
	})
}

func (s *service) deleteRoute(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Revision *int64 `json:"revision"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Revision == nil || *in.Revision < 0 {
		core.Fail(w, http.StatusBadRequest, "REVISION_INVALID")
		return
	}
	routeID := r.PathValue("route")
	s.mutate(w, r, actor, siteID, *in.Revision, "delete", routeID, func(d *draft) error {
		for index := range d.Routes {
			if d.Routes[index].ID == routeID {
				d.Routes = append(d.Routes[:index], d.Routes[index+1:]...)
				return nil
			}
		}
		return reject(http.StatusNotFound, "ROUTE_UNKNOWN")
	})
}

func (s *service) patchSecurity(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Revision         *int64 `json:"revision"`
		Paranoia         *int   `json:"paranoia"`
		AnomalyThreshold *int   `json:"anomaly_threshold"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Revision == nil || *in.Revision < 0 {
		core.Fail(w, http.StatusBadRequest, "REVISION_INVALID")
		return
	}
	if in.Paranoia == nil || *in.Paranoia < 1 || *in.Paranoia > 4 || in.AnomalyThreshold == nil || *in.AnomalyThreshold < 1 || *in.AnomalyThreshold > 100 {
		core.Fail(w, http.StatusBadRequest, "SECURITY_INVALID")
		return
	}
	s.mutate(w, r, actor, siteID, *in.Revision, "security", "", func(d *draft) error {
		d.Paranoia, d.AnomalyThreshold = *in.Paranoia, *in.AnomalyThreshold
		return nil
	})
}

const changeLearning = "learning"

func (s *service) patchLearning(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Revision *int64 `json:"revision"`
		Learning *bool  `json:"learning"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Revision == nil || *in.Revision < 0 {
		core.Fail(w, http.StatusBadRequest, "REVISION_INVALID")
		return
	}
	if in.Learning == nil {
		core.Fail(w, http.StatusBadRequest, "LEARNING_INVALID")
		return
	}
	s.mutate(w, r, actor, siteID, *in.Revision, changeLearning, "", func(d *draft) error {
		d.Learning = *in.Learning
		return nil
	})
}
