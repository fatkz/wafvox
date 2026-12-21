package policies

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/nldraft"
	"wafcore/internal/openapi"
	"wafcore/internal/policy"
)

const (
	maxImportBody = 3 << 20
	draftBodySize = 64 << 10
)

type suggestion struct {
	Draft       nldraft.Draft `json:"draft"`
	Route       *policy.Route `json:"route"`
	RouteDetail string        `json:"route_detail,omitempty"`
	Assist      *assistView   `json:"assist,omitempty"`
	Routes      []groupRoute  `json:"routes,omitempty"`
	Params      []groupParam  `json:"params,omitempty"`
}

func permitted(actor *core.Actor, permission string) bool {
	return actor.Can(permission)
}

type assistInput struct {
	Text    *string     `json:"text"`
	ID      *string     `json:"id"`
	Method  *string     `json:"method"`
	Path    *string     `json:"path"`
	Mode    *string     `json:"mode"`
	Methods []string    `json:"methods"`
	Params  []handParam `json:"params"`
	Remove  []paramRef  `json:"remove"`
}

func (s *service) assistText(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in assistInput
	if !core.Decode(w, r, &in) {
		return
	}
	if code := in.problem(); code != "" {
		core.Fail(w, http.StatusBadRequest, code)
		return
	}
	ctx := r.Context()
	var target location
	var existing []policy.Route
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		found, err := s.site(ctx, tx, actor, siteID, false)
		target = found
		if err != nil || in.Methods == nil {
			return err
		}
		current, err := loadDraft(ctx, tx, siteID)
		existing = current.Routes
		return err
	})
	if failed(w, err) {
		return
	}
	out := s.suggest(ctx, actor, target, in)
	out.against(existing)
	core.JSON(w, http.StatusOK, out)
}

func (s *service) suggest(ctx context.Context, actor *core.Actor, target location, in assistInput) suggestion {
	text := in.text()
	out := suggestion{Draft: nldraft.Parse(text)}
	params := merged(out.Draft, in.Params, in.Remove)
	route := policy.Route{ID: "draft-v1", Method: out.Draft.Method, Path: out.Draft.Path, Mode: "enforce", Description: out.Draft.Purpose,
		PathParams: placed(params, "path"), Query: placed(params, "query"), AdditionalQuery: "reject", Headers: placed(params, "header")}
	if in.ID != nil {
		route.ID = *in.ID
	}
	if in.Method != nil {
		route.Method = *in.Method
	}
	if in.Path != nil {
		route.Path = *in.Path
	}
	if in.Mode != nil {
		route.Mode = *in.Mode
	}
	if route.Query == nil {
		route.Query = []policy.Param{}
	}
	if body := placed(params, "body"); len(body) > 0 {
		route.Body = &policy.Body{Kind: "json", MaxBytes: draftBodySize, Required: true, Additional: "reject", Fields: body}
	}
	if len(out.Draft.Response) > 0 {
		route.Response = &policy.Response{Fields: out.Draft.Response}
	}
	switch {
	case in.Methods != nil:
		out.Params = params
		out.Routes = s.group(actor.OrgID, target, route, in.Methods)
		out.Route, out.RouteDetail = out.Routes[0].Route, out.Routes[0].Detail
		route.Method, route.ID = out.Routes[0].Method, out.Routes[0].ID
	case route.Method != "" && route.Path != "":
		out.Route, out.RouteDetail = s.compilable(actor.OrgID, target, route)
	}
	if s.assist != nil && text != "" {
		out.Assist = s.modelRoute(ctx, actor, target, route, text)
	}
	return out
}

func (s *service) compilable(org string, target location, route policy.Route) (*policy.Route, string) {
	candidate := draft{Routes: []policy.Route{route}, Paranoia: 1, AnomalyThreshold: 5}
	if _, err := s.compile(target.bundle(org, &candidate, 0, s.app.Now())); err != nil {
		return nil, detail(err)
	}
	return &route, ""
}

type importResult struct {
	Title         string          `json:"title"`
	Version       string          `json:"version"`
	Format        string          `json:"format"`
	FormatVersion string          `json:"format_version"`
	Routes        []policy.Route  `json:"routes"`
	Unsupported   []openapi.Issue `json:"unsupported"`
	Conflicts     []openapi.Issue `json:"conflicts"`
	Truncated     bool            `json:"truncated"`
	Applied       bool            `json:"applied"`
	Added         []string        `json:"added"`
	Revision      int64           `json:"revision"`
}

func (s *service) importOpenAPI(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxImportBody+1))
	if err != nil || len(data) > maxImportBody {
		core.Fail(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE")
		return
	}
	var in struct {
		Document *string `json:"document"`
		Apply    bool    `json:"apply"`
		Revision *int64  `json:"revision"`
		Mode     *string `json:"mode"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if !utf8.Valid(data) || dec.Decode(&in) != nil || dec.More() {
		core.Fail(w, http.StatusBadRequest, "JSON_INVALID")
		return
	}
	if in.Document == nil || *in.Document == "" {
		core.Fail(w, http.StatusBadRequest, "DOCUMENT_INVALID")
		return
	}
	mode := "observe"
	if in.Mode != nil {
		mode = *in.Mode
	}
	if mode != "observe" && mode != "enforce" {
		core.Fail(w, http.StatusBadRequest, "MODE_INVALID")
		return
	}
	if in.Apply {
		if !permitted(actor, core.PolicyWrite) {
			core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
			return
		}
		if in.Revision == nil || *in.Revision < 0 {
			core.Fail(w, http.StatusBadRequest, "REVISION_INVALID")
			return
		}
	}
	ctx := r.Context()
	var snapshot draft
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, false); err != nil {
			return err
		}
		found, err := loadDraft(ctx, tx, siteID)
		snapshot = found
		return err
	})
	if failed(w, err) {
		return
	}
	if in.Apply && snapshot.Revision != *in.Revision {
		refuse(w, http.StatusConflict, "DRAFT_CHANGED", map[string]any{"revision": snapshot.Revision})
		return
	}
	result, err := openapi.Import([]byte(*in.Document), openapi.Options{Existing: snapshot.Routes, Mode: mode})
	if err != nil {
		refuse(w, http.StatusBadRequest, "DOCUMENT_INVALID", map[string]any{"detail": err.Error()})
		return
	}
	out := importResult{Added: []string{}, Revision: snapshot.Revision}
	out.Title, out.Version, out.Routes, out.Unsupported, out.Conflicts = result.Title, result.Version, result.Routes, result.Unsupported, result.Conflicts
	out.Format, out.FormatVersion, out.Truncated = result.Format, result.FormatVersion, result.Truncated
	if !in.Apply || len(result.Routes) == 0 {
		core.JSON(w, http.StatusOK, out)
		return
	}
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		target, err := s.site(ctx, tx, actor, siteID, true)
		if err != nil {
			return err
		}
		current, err := loadDraft(ctx, tx, siteID)
		if err != nil {
			return err
		}
		if current.Revision != *in.Revision {
			return rejectWith(http.StatusConflict, "DRAFT_CHANGED", map[string]any{"revision": current.Revision})
		}
		if len(current.Routes)+len(result.Routes) > maxRoutes {
			return reject(http.StatusConflict, "ROUTE_LIMIT")
		}
		current.Routes = append(current.Routes, result.Routes...)
		now := s.app.Now()
		if _, err := s.compile(target.bundle(actor.OrgID, &current, 0, now)); err != nil {
			return uncompilable(http.StatusBadRequest, "ROUTE_INVALID", err)
		}
		user, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		routes, err := json.Marshal(current.Routes)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO waf.policy_drafts AS d (site_id, org_id, routes, paranoia, anomaly_threshold, revision, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, 1, $6, $7)
			ON CONFLICT (site_id) DO UPDATE SET routes = excluded.routes, revision = d.revision + 1, updated_by = excluded.updated_by, updated_at = excluded.updated_at
			RETURNING d.revision`, siteID, actor.OrgID, routes, current.Paranoia, current.AnomalyThreshold, user, now).Scan(&out.Revision)
		if err != nil {
			return err
		}
		for _, route := range result.Routes {
			out.Added = append(out.Added, route.ID)
		}
		out.Applied = true
		return s.app.Audit(ctx, tx, actor, "policy.draft_update", "site", siteID, map[string]any{"change": "openapi_import", "revision": out.Revision, "routes": len(current.Routes), "added": len(result.Routes)}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}
