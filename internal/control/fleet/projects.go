package fleet

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

type project struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

type environment struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	CreatedAt string `json:"created_at"`
}

var environmentKinds = map[string]bool{"production": true, "staging": true, "test": true}

func (a *api) createProject(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		Name *string `json:"name"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	name, ok := label(in.Name)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return
	}
	ctx := r.Context()
	out := project{Name: name}
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var created time.Time
		err := tx.QueryRow(ctx, "INSERT INTO waf.projects (org_id, name, created_at) VALUES ($1, $2, $3) RETURNING id::text, created_at", actor.OrgID, name, a.app.Now()).Scan(&out.ID, &created)
		if _, exists := duplicate(err); exists {
			return reject(http.StatusConflict, "PROJECT_EXISTS")
		}
		if err != nil {
			return err
		}
		out.CreatedAt = stamp(created)
		return a.app.Audit(ctx, tx, actor, "project.create", "project", out.ID, map[string]any{"name": name}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, out)
}

func (a *api) listProjects(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	limits, ok := paging(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	items := []project{}
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT p.id::text, p.name, p.created_at FROM waf.projects p
			WHERE ($1 = '' OR EXISTS (SELECT 1 FROM waf.environments e WHERE e.project_id = p.id AND e.id = nullif($1, '')::uuid))
			AND ($2 = '' OR (p.created_at, p.id) > (SELECT c.created_at, c.id FROM waf.projects c WHERE c.id = nullif($2, '')::uuid))
			ORDER BY p.created_at, p.id LIMIT $3`, actor.Environment, limits.after, limits.limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item project
			var created time.Time
			if err := rows.Scan(&item.ID, &item.Name, &created); err != nil {
				return err
			}
			item.CreatedAt = stamp(created)
			items = append(items, item)
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, items)
}

func (a *api) projectVisible(r *http.Request, tx pgx.Tx, actor *core.Actor, id string) error {
	visible := false
	err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM waf.projects p WHERE p.id = $1
		AND ($2 = '' OR EXISTS (SELECT 1 FROM waf.environments e WHERE e.project_id = p.id AND e.id = nullif($2, '')::uuid)))`, id, actor.Environment).Scan(&visible)
	if err != nil {
		return err
	}
	if !visible {
		return reject(http.StatusNotFound, "PROJECT_UNKNOWN")
	}
	return nil
}

func (a *api) createEnvironment(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "project", "PROJECT_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Name *string `json:"name"`
		Kind *string `json:"kind"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	name, ok := slug(in.Name)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return
	}
	if in.Kind == nil || !environmentKinds[*in.Kind] {
		core.Fail(w, http.StatusBadRequest, "KIND_INVALID")
		return
	}
	ctx := r.Context()
	out := environment{ProjectID: id, Name: name, Kind: *in.Kind}
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if err := a.projectVisible(r, tx, actor, id); err != nil {
			return err
		}
		var created time.Time
		err := tx.QueryRow(ctx, "INSERT INTO waf.environments (org_id, project_id, name, kind, created_at) VALUES ($1, $2, $3, $4, $5) RETURNING id::text, created_at",
			actor.OrgID, id, name, out.Kind, a.app.Now()).Scan(&out.ID, &created)
		if _, exists := duplicate(err); exists {
			return reject(http.StatusConflict, "ENVIRONMENT_EXISTS")
		}
		if err != nil {
			return err
		}
		out.CreatedAt = stamp(created)
		return a.app.Audit(ctx, tx, actor, "environment.create", "environment", out.ID, map[string]any{"project_id": id, "name": name, "kind": out.Kind}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, out)
}

func (a *api) listEnvironments(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "project", "PROJECT_UNKNOWN")
	if !ok {
		return
	}
	limits, ok := paging(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	items := []environment{}
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if err := a.projectVisible(r, tx, actor, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT e.id::text, e.project_id::text, e.name, e.kind, e.created_at FROM waf.environments e
			WHERE e.project_id = $1 AND ($2 = '' OR e.id = nullif($2, '')::uuid)
			AND ($3 = '' OR (e.created_at, e.id) > (SELECT c.created_at, c.id FROM waf.environments c WHERE c.id = nullif($3, '')::uuid))
			ORDER BY e.created_at, e.id LIMIT $4`, id, actor.Environment, limits.after, limits.limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item environment
			var created time.Time
			if err := rows.Scan(&item.ID, &item.ProjectID, &item.Name, &item.Kind, &created); err != nil {
				return err
			}
			item.CreatedAt = stamp(created)
			items = append(items, item)
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, items)
}
