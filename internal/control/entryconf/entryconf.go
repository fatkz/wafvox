package entryconf

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/httpx"
	"wafcore/internal/policy"
)

const (
	connectedWindow  = 90 * time.Second
	keptVersions     = 50
	generateWindow   = 10 * time.Minute
	generateLimit    = 30
	maxSiteAgents    = 200
	storeUnavailable = "STORE_UNAVAILABLE"

	StatePass   = "pass"
	StateFail   = "fail"
	StateManual = "manual"
)

type Agent struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Connected bool   `json:"connected"`
}

type Check struct {
	ID      string   `json:"id"`
	State   string   `json:"state"`
	Count   int      `json:"count"`
	Total   int      `json:"total"`
	Command string   `json:"command"`
	Items   []string `json:"items,omitempty"`
}

type Step struct {
	ID      string `json:"id"`
	Command string `json:"command"`
	Version *int   `json:"version"`
}

type Draft struct {
	Version   int       `json:"version"`
	CreatedAt string    `json:"created_at"`
	Digest    string    `json:"digest"`
	FileName  string    `json:"file_name"`
	Content   string    `json:"content"`
	Settings  *Settings `json:"settings,omitempty"`
}

type View struct {
	SiteID   string   `json:"site_id"`
	Hostname string   `json:"hostname"`
	Profile  string   `json:"profile"`
	Verified bool     `json:"verified"`
	Kind     string   `json:"kind"`
	Kinds    []string `json:"kinds"`
	Agents   []Agent  `json:"agents"`
	Defaults Settings `json:"defaults"`
	Current  *Draft   `json:"current"`
	Previous *Draft   `json:"previous"`
	Diff     string   `json:"diff"`
	Changed  bool     `json:"changed"`
	Checks   []Check  `json:"checks"`
	Ready    bool     `json:"ready"`
	Rollback []Step   `json:"rollback"`
}

type stored struct {
	version  int
	settings Settings
	content  string
	digest   string
	created  time.Time
}

type siteRow struct {
	site     Site
	profile  string
	verified bool
	listener int
	routes   []policy.Route
}

type api struct {
	app *core.App
}

type problem struct {
	status int
	code   string
	field  string
}

func (p *problem) Error() string {
	return p.code
}

func reject(status int, code string) error {
	return &problem{status: status, code: code}
}

func failed(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var known *problem
	if errors.As(err, &known) {
		if known.field != "" {
			httpx.ClientProblem(w, known.status, "invalid_request", known.code, known.field, core.RequestID(w))
			return true
		}
		core.Fail(w, known.status, known.code)
		return true
	}
	core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
	return true
}

func Register(mux *http.ServeMux, app *core.App) {
	a := &api{app: app}
	const path = "/api/v1/orgs/{org}/sites/{site}/entry-drafts"
	mux.HandleFunc("GET "+path, app.Org(core.ProjectRead, a.show))
	mux.HandleFunc("POST "+path, app.Org(core.ProjectWrite, a.generate))
}

func SyntaxCommand(kind string) string {
	if kind == KindApache {
		return "httpd -t"
	}
	return "nginx -t"
}

func ReloadCommand(kind string) string {
	if kind == KindApache {
		return "httpd -k graceful"
	}
	return "nginx -s reload"
}

func Rollback(kind string, previous int) []Step {
	restore := Step{ID: "restore"}
	if previous > 0 {
		restore.Version = &previous
	}
	return []Step{restore, {ID: "check", Command: SyntaxCommand(kind)}, {ID: "reload", Command: ReloadCommand(kind)}}
}

func Checks(kind string, verified bool, settings Settings, agents []Agent) []Check {
	state := func(ok bool) string {
		if ok {
			return StatePass
		}
		return StateFail
	}
	normal, err := Normalize(kind, settings)
	enrolled, connected := 0, 0
	for _, listed := range normal.Agents {
		index := slices.IndexFunc(agents, func(agent Agent) bool { return agent.ID == listed.AgentID })
		if index < 0 {
			continue
		}
		enrolled++
		if agents[index].Connected {
			connected++
		}
	}
	listed := len(normal.Agents)
	paths := 0
	for _, path := range []string{normal.CertificateFile, normal.CertificateKeyFile, normal.AgentCAFile, normal.ClientCertificateFile, normal.ClientCertificateKeyFile} {
		if path != "" {
			paths++
		}
	}
	required := 4
	if kind == KindNginx {
		required = 5
	}
	out := []Check{
		{ID: "fields", State: state(err == nil)},
		{ID: "site_verified", State: state(verified)},
		{ID: "agents_enrolled", State: state(listed > 0 && enrolled == listed), Count: enrolled, Total: listed},
		{ID: "agents_connected", State: state(listed > 0 && connected == listed), Count: connected, Total: listed},
		{ID: "certificate_paths", State: state(paths == required), Count: paths, Total: required},
	}
	out = append(out, streamChecks(kind, normal)...)
	if kind == KindApache {
		out = append(out, Check{ID: "tls_library", State: StateManual, Items: []string{ApacheTLSLibrary}})
	}
	return append(out, Check{ID: "syntax", State: StateManual, Command: SyntaxCommand(kind)})
}

func stamp(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func digest(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func buildView(row siteRow, kind string, agents []Agent, versions []stored, changed bool) View {
	ids := make([]string, 0, len(agents))
	for _, agent := range agents {
		ids = append(ids, agent.ID)
	}
	out := View{SiteID: row.site.ID, Hostname: row.site.Hostname, Profile: row.profile, Verified: row.verified, Kind: kind, Kinds: Kinds, Agents: agents,
		Defaults: Defaults(kind, ids), Changed: changed, Checks: []Check{}, Rollback: Rollback(kind, 0)}
	out.Defaults.ListenPort = row.listener
	out.Defaults.StreamPaths, _ = StreamDefaults(row.routes)
	if len(versions) == 0 {
		return out
	}
	current := versions[0]
	settings := current.settings
	out.Current = &Draft{Version: current.version, CreatedAt: stamp(current.created), Digest: current.digest, FileName: FileName(row.site), Content: current.content, Settings: &settings}
	out.Checks = Checks(kind, row.verified, current.settings, agents)
	if coverage, listed := StreamCoverage(current.settings, row.routes); listed {
		out.Checks = slices.Insert(out.Checks, len(out.Checks)-1, coverage)
	}
	out.Ready = !slices.ContainsFunc(out.Checks, func(check Check) bool { return check.State == StateFail })
	out.Rollback = StreamRollback(out.Rollback, current.settings)
	if len(versions) > 1 {
		previous := versions[1]
		out.Previous = &Draft{Version: previous.version, CreatedAt: stamp(previous.created), Digest: previous.digest, FileName: FileName(row.site), Content: previous.content}
		out.Diff = Unified("version "+strconv.Itoa(previous.version), "version "+strconv.Itoa(current.version), previous.content, current.content)
		out.Rollback = StreamRollback(Rollback(kind, previous.version), current.settings)
	}
	return out
}

func (a *api) loadSite(ctx context.Context, tx pgx.Tx, actor *core.Actor, id string, lock bool) (siteRow, error) {
	out := siteRow{site: Site{ID: id}}
	query := `SELECT s.hostname, s.profile, s.verified_at IS NOT NULL, s.listener_port FROM waf.sites s
		WHERE s.id = $1 AND ($2 = '' OR s.environment_id = nullif($2, '')::uuid)`
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRow(ctx, query, id, actor.Environment).Scan(&out.site.Hostname, &out.profile, &out.verified, &out.listener)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, reject(http.StatusNotFound, "SITE_UNKNOWN")
	}
	if err != nil {
		return out, err
	}
	var raw []byte
	err = tx.QueryRow(ctx, `SELECT v.bundle FROM waf.policy_rollout r JOIN waf.policy_versions v ON v.id = r.active_version WHERE r.site_id = $1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	var bundle struct {
		Routes []policy.Route `json:"routes"`
	}
	if json.Unmarshal(raw, &bundle) == nil {
		out.routes = bundle.Routes
	}
	return out, nil
}

func (a *api) loadAgents(ctx context.Context, tx pgx.Tx, site string) ([]Agent, error) {
	rows, err := tx.Query(ctx, `SELECT g.id::text, g.name, g.last_seen_at FROM waf.agents g
		WHERE g.site_id = $1 AND g.status = 'active' ORDER BY g.enrolled_at, g.id LIMIT $2`, site, maxSiteAgents)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := a.app.Now()
	out := []Agent{}
	for rows.Next() {
		var item Agent
		var seen *time.Time
		if err := rows.Scan(&item.ID, &item.Name, &seen); err != nil {
			return nil, err
		}
		item.Connected = seen != nil && now.Sub(*seen) <= connectedWindow
		out = append(out, item)
	}
	return out, rows.Err()
}

func loadVersions(ctx context.Context, tx pgx.Tx, site, kind string) ([]stored, error) {
	rows, err := tx.Query(ctx, `SELECT d.version, d.settings, d.content, d.digest, d.created_at FROM waf.entry_drafts d
		WHERE d.site_id = $1 AND d.kind = $2 ORDER BY d.version DESC LIMIT 2`, site, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []stored{}
	for rows.Next() {
		var item stored
		var raw []byte
		if err := rows.Scan(&item.version, &raw, &item.content, &item.digest, &item.created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &item.settings); err != nil {
			return nil, err
		}
		if item.settings.StreamPaths == nil {
			item.settings.StreamPaths = []StreamPath{}
		}
		if item.settings.StreamTimeoutSeconds == 0 {
			item.settings.StreamTimeoutSeconds = DefaultStreamTimeout
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func preferred(profile string) string {
	if ValidKind(profile) {
		return profile
	}
	return KindNginx
}

func siteID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("site")
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, "SITE_UNKNOWN")
		return "", false
	}
	return id, true
}

func (a *api) show(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := siteID(w, r)
	if !ok {
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind != "" && !ValidKind(kind) {
		core.Fail(w, http.StatusBadRequest, "ENTRY_KIND_INVALID")
		return
	}
	ctx := r.Context()
	var out View
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		row, err := a.loadSite(ctx, tx, actor, id, false)
		if err != nil {
			return err
		}
		if kind == "" {
			kind = preferred(row.profile)
		}
		agents, err := a.loadAgents(ctx, tx, id)
		if err != nil {
			return err
		}
		versions, err := loadVersions(ctx, tx, id, kind)
		if err != nil {
			return err
		}
		out = buildView(row, kind, agents, versions, false)
		return nil
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (a *api) generate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := siteID(w, r)
	if !ok {
		return
	}
	var in struct {
		Kind     *string   `json:"kind"`
		Settings *Settings `json:"settings"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Kind == nil || !ValidKind(*in.Kind) {
		core.Fail(w, http.StatusBadRequest, "ENTRY_KIND_INVALID")
		return
	}
	kind := *in.Kind
	if in.Settings == nil {
		failed(w, &problem{status: http.StatusBadRequest, code: "ENTRY_SETTINGS_INVALID", field: "settings"})
		return
	}
	settings, err := Normalize(kind, *in.Settings)
	var field *FieldError
	if errors.As(err, &field) {
		failed(w, &problem{status: http.StatusBadRequest, code: "ENTRY_SETTINGS_INVALID", field: field.Field})
		return
	}
	if err != nil {
		core.Fail(w, http.StatusBadRequest, "ENTRY_SETTINGS_INVALID")
		return
	}
	ctx := r.Context()
	allowed, err := a.app.Attempt(ctx, "entry-draft:"+id, generateWindow, generateLimit)
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
		return
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, "ENTRY_DRAFT_RATE_LIMITED")
		return
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		core.Fail(w, http.StatusInternalServerError, "ENCODING_FAILED")
		return
	}
	var out View
	created := false
	err = a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		row, err := a.loadSite(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		agents, err := a.loadAgents(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, listed := range settings.Agents {
			if !slices.ContainsFunc(agents, func(agent Agent) bool { return agent.ID == listed.AgentID }) {
				return reject(http.StatusConflict, "ENTRY_AGENT_NOT_ENROLLED")
			}
		}
		content, err := Render(kind, row.site, settings)
		if errors.As(err, &field) {
			return &problem{status: http.StatusConflict, code: "ENTRY_SETTINGS_INVALID", field: field.Field}
		}
		if err != nil {
			return reject(http.StatusConflict, "ENTRY_DRAFT_REFUSED")
		}
		versions, err := loadVersions(ctx, tx, id, kind)
		if err != nil {
			return err
		}
		sum := digest(content)
		if len(versions) > 0 && versions[0].digest == sum {
			out = buildView(row, kind, agents, versions, false)
			return nil
		}
		next := 1
		if len(versions) > 0 {
			next = versions[0].version + 1
		}
		now := a.app.Now()
		draftID := ""
		if err := tx.QueryRow(ctx, `INSERT INTO waf.entry_drafts (org_id, site_id, kind, version, settings, content, digest, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id::text`, actor.OrgID, id, kind, next, encoded, content, sum, now).Scan(&draftID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM waf.entry_drafts WHERE site_id = $1 AND kind = $2 AND version <= $3", id, kind, next-keptVersions); err != nil {
			return err
		}
		versions = append([]stored{{version: next, settings: settings, content: content, digest: sum, created: now}}, versions...)
		out = buildView(row, kind, agents, versions[:min(len(versions), 2)], true)
		created = true
		return a.app.Audit(ctx, tx, actor, "entry_draft.create", "entry_draft", draftID, map[string]any{"site_id": id, "kind": kind, "version": next, "digest": sum, "agents": len(settings.Agents)}, "")
	})
	if failed(w, err) {
		return
	}
	if created {
		core.JSON(w, http.StatusCreated, out)
		return
	}
	core.JSON(w, http.StatusOK, out)
}
