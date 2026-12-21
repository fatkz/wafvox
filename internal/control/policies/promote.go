package policies

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

const maxPromoteTargets = 200

type promoteRoute struct {
	ID      string   `json:"id"`
	Method  string   `json:"method"`
	Path    string   `json:"path"`
	Changes []string `json:"changes,omitempty"`
}

type promoteSetting struct {
	Name string `json:"name"`
	From int    `json:"from"`
	To   int    `json:"to"`
}

type promoteDiff struct {
	Added     []promoteRoute   `json:"added"`
	Changed   []promoteRoute   `json:"changed"`
	Removed   []promoteRoute   `json:"removed"`
	Unchanged int              `json:"unchanged"`
	Settings  []promoteSetting `json:"settings"`
}

func (d promoteDiff) empty() bool {
	return len(d.Added) == 0 && len(d.Changed) == 0 && len(d.Removed) == 0 && len(d.Settings) == 0
}

type promoteEnd struct {
	SiteID          string  `json:"site_id"`
	EnvironmentID   string  `json:"environment_id"`
	EnvironmentKind string  `json:"environment_kind"`
	Hostname        string  `json:"hostname"`
	Version         *string `json:"version,omitempty"`
	Revision        *int64  `json:"revision,omitempty"`
}

type promoteView struct {
	Source  promoteEnd  `json:"source"`
	Target  promoteEnd  `json:"target"`
	Diff    promoteDiff `json:"diff"`
	Applied bool        `json:"applied"`
	Draft   *draft      `json:"draft,omitempty"`
}

type promoteTarget struct {
	SiteID          string `json:"site_id"`
	Hostname        string `json:"hostname"`
	EnvironmentID   string `json:"environment_id"`
	EnvironmentName string `json:"environment_name"`
	EnvironmentKind string `json:"environment_kind"`
	ProjectName     string `json:"project_name"`
	SameHostname    bool   `json:"same_hostname"`
}

func routeFields(route policy.Route) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	encoded, err := json.Marshal(route)
	if err == nil {
		json.Unmarshal(encoded, &out)
	}
	return out
}

func routeChanges(from, to policy.Route) []string {
	before, after := routeFields(from), routeFields(to)
	changes := []string{}
	for key, value := range after {
		if !bytes.Equal(before[key], value) {
			changes = append(changes, key)
		}
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			changes = append(changes, key)
		}
	}
	slices.Sort(changes)
	return changes
}

func diffPolicy(source, target draft) promoteDiff {
	out := promoteDiff{Added: []promoteRoute{}, Changed: []promoteRoute{}, Removed: []promoteRoute{}, Settings: []promoteSetting{}}
	existing := map[string]policy.Route{}
	for _, route := range target.Routes {
		existing[route.ID] = route
	}
	kept := map[string]bool{}
	for _, route := range source.Routes {
		kept[route.ID] = true
		item := promoteRoute{ID: route.ID, Method: route.Method, Path: route.Path}
		before, ok := existing[route.ID]
		if !ok {
			out.Added = append(out.Added, item)
			continue
		}
		if item.Changes = routeChanges(before, route); len(item.Changes) > 0 {
			out.Changed = append(out.Changed, item)
			continue
		}
		out.Unchanged++
	}
	for _, route := range target.Routes {
		if !kept[route.ID] {
			out.Removed = append(out.Removed, promoteRoute{ID: route.ID, Method: route.Method, Path: route.Path})
		}
	}
	byID := func(a, b promoteRoute) int { return cmp.Compare(a.ID, b.ID) }
	slices.SortFunc(out.Added, byID)
	slices.SortFunc(out.Changed, byID)
	slices.SortFunc(out.Removed, byID)
	if source.Paranoia != target.Paranoia {
		out.Settings = append(out.Settings, promoteSetting{Name: "paranoia", From: target.Paranoia, To: source.Paranoia})
	}
	if source.AnomalyThreshold != target.AnomalyThreshold {
		out.Settings = append(out.Settings, promoteSetting{Name: "anomaly_threshold", From: target.AnomalyThreshold, To: source.AnomalyThreshold})
	}
	return out
}

func loadVersionPolicy(ctx context.Context, tx pgx.Tx, siteID, versionID string) (draft, string, error) {
	var label string
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT v.label, v.bundle FROM waf.policy_versions v WHERE v.id = $1 AND v.site_id = $2", versionID, siteID).Scan(&label, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return draft{}, "", reject(http.StatusNotFound, "VERSION_UNKNOWN")
	}
	if err != nil {
		return draft{}, "", err
	}
	var bundle policy.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return draft{}, "", err
	}
	return draft{Routes: bundle.Routes, Paranoia: bundle.Security.Paranoia, AnomalyThreshold: bundle.Security.AnomalyThreshold}, label, nil
}

const targetByHostname = `SELECT s.id::text FROM waf.sites s
	WHERE s.environment_id = $1::uuid AND s.hostname = $2 AND ($3 = '' OR s.environment_id = nullif($3, '')::uuid)`

type promoteRequest struct {
	Source            *string `json:"source"`
	TargetSite        *string `json:"target_site_id"`
	TargetEnvironment *string `json:"target_environment_id"`
	Apply             bool    `json:"apply"`
	Revision          *int64  `json:"revision"`
}

type promotePlan struct {
	view   promoteView
	source draft
}

func (s *service) planPromotion(ctx context.Context, actor *core.Actor, siteID string, in promoteRequest) (promotePlan, error) {
	var plan promotePlan
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		from, err := s.site(ctx, tx, actor, siteID, false)
		if err != nil {
			return err
		}
		plan.view.Source = promoteEnd{SiteID: from.id, EnvironmentID: from.environment, EnvironmentKind: from.kind, Hostname: from.hostname}
		if in.Source == nil || *in.Source == "draft" {
			if plan.source, err = loadDraft(ctx, tx, siteID); err != nil {
				return err
			}
		} else {
			source, label, err := loadVersionPolicy(ctx, tx, siteID, *in.Source)
			if err != nil {
				return err
			}
			plan.source, plan.view.Source.Version = source, &label
		}
		if len(plan.source.Routes) == 0 {
			return reject(http.StatusConflict, "PROMOTE_SOURCE_EMPTY")
		}
		targetID := ""
		if in.TargetSite != nil {
			targetID = *in.TargetSite
		} else {
			err := tx.QueryRow(ctx, targetByHostname, *in.TargetEnvironment, from.hostname, actor.Environment).Scan(&targetID)
			if errors.Is(err, pgx.ErrNoRows) {
				return reject(http.StatusNotFound, "PROMOTE_TARGET_UNKNOWN")
			}
			if err != nil {
				return err
			}
		}
		to, err := s.site(ctx, tx, actor, targetID, false)
		var known *problem
		if errors.As(err, &known) {
			return reject(http.StatusNotFound, "PROMOTE_TARGET_UNKNOWN")
		}
		if err != nil {
			return err
		}
		if to.environment == from.environment {
			return reject(http.StatusConflict, "PROMOTE_SAME_ENVIRONMENT")
		}
		current, err := loadDraft(ctx, tx, targetID)
		if err != nil {
			return err
		}
		revision := current.Revision
		plan.view.Target = promoteEnd{SiteID: to.id, EnvironmentID: to.environment, EnvironmentKind: to.kind, Hostname: to.hostname, Revision: &revision}
		plan.view.Diff = diffPolicy(plan.source, current)
		return nil
	})
	return plan, err
}

func (s *service) promote(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in promoteRequest
	if !core.Decode(w, r, &in) {
		return
	}
	if (in.TargetSite == nil) == (in.TargetEnvironment == nil) {
		core.Fail(w, http.StatusBadRequest, "PROMOTE_TARGET_REQUIRED")
		return
	}
	if in.TargetSite != nil && !core.UUID.MatchString(*in.TargetSite) || in.TargetEnvironment != nil && !core.UUID.MatchString(*in.TargetEnvironment) {
		core.Fail(w, http.StatusNotFound, "PROMOTE_TARGET_UNKNOWN")
		return
	}
	if in.Source != nil && *in.Source != "draft" && !core.UUID.MatchString(*in.Source) {
		core.Fail(w, http.StatusBadRequest, "PROMOTE_SOURCE_INVALID")
		return
	}
	if in.Apply && (in.Revision == nil || *in.Revision < 0) {
		core.Fail(w, http.StatusBadRequest, "REVISION_INVALID")
		return
	}
	ctx := r.Context()
	plan, err := s.planPromotion(ctx, actor, siteID, in)
	if failed(w, err) {
		return
	}
	if !in.Apply {
		core.JSON(w, http.StatusOK, plan.view)
		return
	}
	if *in.Revision != *plan.view.Target.Revision {
		refuse(w, http.StatusConflict, "DRAFT_CHANGED", map[string]any{"revision": *plan.view.Target.Revision})
		return
	}
	if plan.view.Diff.empty() {
		core.Fail(w, http.StatusConflict, "PROMOTE_NO_CHANGES")
		return
	}
	source := "draft"
	if plan.view.Source.Version != nil {
		source = *plan.view.Source.Version
	}
	extra := map[string]any{
		"source_site_id": plan.view.Source.SiteID, "source_environment_id": plan.view.Source.EnvironmentID, "source": source,
		"added": len(plan.view.Diff.Added), "changed": len(plan.view.Diff.Changed), "removed": len(plan.view.Diff.Removed), "settings": len(plan.view.Diff.Settings),
	}
	updated, err := s.change(ctx, actor, plan.view.Target.SiteID, in.Revision, "promote", "", extra, func(d *draft) error {
		d.Routes = slices.Clone(plan.source.Routes)
		d.Paranoia, d.AnomalyThreshold = plan.source.Paranoia, plan.source.AnomalyThreshold
		return nil
	})
	if failed(w, err) {
		return
	}
	plan.view.Applied, plan.view.Draft = true, &updated
	revision := updated.Revision
	plan.view.Target.Revision = &revision
	core.JSON(w, http.StatusOK, plan.view)
}

func (s *service) promoteTargets(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	out := []promoteTarget{}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		from, err := s.site(ctx, tx, actor, siteID, false)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT s.id::text, s.hostname, e.id::text, e.name, e.kind, p.name
			FROM waf.sites s JOIN waf.environments e ON e.id = s.environment_id AND e.org_id = s.org_id
			JOIN waf.projects p ON p.id = e.project_id AND p.org_id = e.org_id
			WHERE s.environment_id <> $1::uuid AND ($2 = '' OR s.environment_id = nullif($2, '')::uuid)
			ORDER BY s.hostname = $3 DESC, p.name, e.name, s.hostname LIMIT $4`, from.environment, actor.Environment, from.hostname, maxPromoteTargets)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item promoteTarget
			if err := rows.Scan(&item.SiteID, &item.Hostname, &item.EnvironmentID, &item.EnvironmentName, &item.EnvironmentKind, &item.ProjectName); err != nil {
				return err
			}
			item.SameHostname = item.Hostname == from.hostname
			out = append(out, item)
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"items": out})
}
