package manage

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"wafcore/internal/control/core"
	"wafcore/internal/waf"
)

const (
	stateDraft    = "draft"
	stateActive   = "active"
	stateDisabled = "disabled"

	statusTested = "tested"
	statusActive = "active"
	statusFailed = "failed"

	healthOK       = "ok"
	healthDegraded = "degraded"
	healthFailing  = "failing"
)

type connector struct {
	ID            string
	SiteID        string
	Slug          string
	Provider      string
	Name          string
	Region        string
	AgentGroup    string
	LatestVersion int
	ActiveVersion *int
	State         string
	Health        string
	LastTestAt    *time.Time
	CreatedBy     string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	EnvironmentID string
	Environment   string
	Hostname      string
}

type revision struct {
	Connector  string
	Version    int
	Mode       string
	Scope      waf.Scope
	Settings   map[string]string
	Template   []byte
	Automation automation
	Status     string
	Report     *waf.Report
	TestedAt   *time.Time
	TestedBy   *string
	CreatedBy  string
	CreatedAt  time.Time
}

type versionView struct {
	Version     int               `json:"version"`
	Mode        string            `json:"mode"`
	Status      string            `json:"status"`
	NetworkWide bool              `json:"network_wide"`
	Scope       waf.Scope         `json:"scope"`
	Settings    map[string]string `json:"settings"`
	Template    json.RawMessage   `json:"template"`
	Automation  automation        `json:"automation"`
	Report      *waf.Report       `json:"report"`
	TestedAt    *string           `json:"tested_at"`
	TestedBy    *string           `json:"tested_by"`
	CreatedBy   string            `json:"created_by"`
	CreatedAt   string            `json:"created_at"`
}

type connectorView struct {
	ID                  string            `json:"id"`
	SiteID              string            `json:"site_id"`
	EnvironmentID       string            `json:"environment_id"`
	Environment         string            `json:"environment"`
	Slug                string            `json:"slug"`
	Provider            string            `json:"provider"`
	Name                string            `json:"name"`
	Region              string            `json:"region"`
	AgentGroup          string            `json:"agent_group"`
	State               string            `json:"state"`
	Health              string            `json:"health"`
	LatestVersion       int               `json:"latest_version"`
	ActiveVersion       *int              `json:"active_version"`
	Mode                string            `json:"mode"`
	ActiveMode          *string           `json:"active_mode"`
	NetworkWide         bool              `json:"network_wide"`
	Scope               waf.Scope         `json:"scope"`
	Settings            map[string]string `json:"settings"`
	Template            json.RawMessage   `json:"template"`
	Automation          automation        `json:"automation"`
	VerifiedPermissions []string          `json:"verified_permissions"`
	MissingPermissions  []string          `json:"missing_permissions"`
	Plan                string            `json:"plan"`
	Quota               *waf.Quota        `json:"quota"`
	ScopeOK             *bool             `json:"scope_ok"`
	TestedVersion       *int              `json:"tested_version"`
	LastTestAt          *string           `json:"last_test_at"`
	Versions            []versionView     `json:"versions"`
	CreatedBy           string            `json:"created_by"`
	CreatedAt           string            `json:"created_at"`
	UpdatedAt           string            `json:"updated_at"`
}

const connectorQuery = `SELECT c.id::text, c.site_id::text, c.slug, c.provider, c.name, c.region, c.agent_group, c.latest_version, c.active_version,
		c.state, c.health, c.last_test_at, c.created_by::text, c.created_at, c.updated_at, s.environment_id::text, e.name, s.hostname
	FROM waf.connectors c
	JOIN waf.sites s ON s.id = c.site_id AND s.org_id = c.org_id
	JOIN waf.environments e ON e.id = s.environment_id AND e.org_id = s.org_id
	WHERE c.state <> 'deleted' AND ($1 = '' OR s.environment_id = nullif($1, '')::uuid)`

const revisionColumns = "v.connector_id::text, v.version, v.mode, v.scope, v.settings, v.template, v.automation, v.status, v.report, v.tested_at, v.tested_by::text, v.created_by::text, v.created_at"

func scanConnector(row pgx.Row) (connector, error) {
	var c connector
	err := row.Scan(&c.ID, &c.SiteID, &c.Slug, &c.Provider, &c.Name, &c.Region, &c.AgentGroup, &c.LatestVersion, &c.ActiveVersion,
		&c.State, &c.Health, &c.LastTestAt, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt, &c.EnvironmentID, &c.Environment, &c.Hostname)
	return c, err
}

func normalize(report *waf.Report) {
	if report.Granted == nil {
		report.Granted = []string{}
	}
	if report.Missing == nil {
		report.Missing = []string{}
	}
	if report.ScopeIssues == nil {
		report.ScopeIssues = []waf.Limit{}
	}
	if report.Capabilities.Limits == nil {
		report.Capabilities.Limits = []waf.Limit{}
	}
	if report.Capabilities.Permissions == nil {
		report.Capabilities.Permissions = []string{}
	}
}

func scanRevision(row pgx.Row) (revision, error) {
	var v revision
	var scope, settings, template, auto, report []byte
	err := row.Scan(&v.Connector, &v.Version, &v.Mode, &scope, &settings, &template, &auto, &v.Status, &report, &v.TestedAt, &v.TestedBy, &v.CreatedBy, &v.CreatedAt)
	if err != nil {
		return v, err
	}
	v.Template, v.Automation = template, defaultAutomation()
	if err := json.Unmarshal(scope, &v.Scope); err != nil {
		return v, err
	}
	if err := json.Unmarshal(settings, &v.Settings); err != nil {
		return v, err
	}
	if err := json.Unmarshal(auto, &v.Automation); err != nil {
		return v, err
	}
	if v.Automation.Exceptions == nil {
		v.Automation.Exceptions = []string{}
	}
	if len(report) > 0 {
		v.Report = &waf.Report{}
		if err := json.Unmarshal(report, v.Report); err != nil {
			return v, err
		}
		normalize(v.Report)
	}
	return v, nil
}

func (s *service) find(ctx context.Context, tx pgx.Tx, actor *core.Actor, id string, lock bool) (connector, error) {
	query := connectorQuery + " AND c.id = $2"
	if lock {
		query += " FOR UPDATE OF c"
	}
	c, err := scanConnector(tx.QueryRow(ctx, query, actor.Environment, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return c, reject(http.StatusNotFound, "CONNECTOR_UNKNOWN")
	}
	return c, err
}

func (s *service) revision(ctx context.Context, tx pgx.Tx, id string, version int) (revision, error) {
	v, err := scanRevision(tx.QueryRow(ctx, "SELECT "+revisionColumns+" FROM waf.connector_versions v WHERE v.connector_id = $1 AND v.version = $2", id, version))
	if errors.Is(err, pgx.ErrNoRows) {
		return v, reject(http.StatusNotFound, "VERSION_UNKNOWN")
	}
	return v, err
}

func (c connector) config(v revision) waf.Config {
	return waf.Config{ID: c.Slug, Version: v.Version, Provider: c.Provider, Name: c.Name, Mode: v.Mode, Scope: v.Scope, Settings: v.Settings, Template: v.Template}
}

func (v revision) networkWide() bool {
	return v.Report != nil && !v.Report.Capabilities.RouteScope
}

func (v revision) view() versionView {
	out := versionView{Version: v.Version, Mode: v.Mode, Status: v.Status, NetworkWide: v.networkWide(), Scope: v.Scope, Settings: v.Settings, Automation: v.Automation, Report: v.Report,
		TestedAt: stampOptional(v.TestedAt), TestedBy: v.TestedBy, CreatedBy: v.CreatedBy, CreatedAt: stamp(v.CreatedAt)}
	if len(v.Template) > 0 {
		out.Template = v.Template
	}
	return out
}

func (c connector) view(revisions []revision) connectorView {
	out := connectorView{ID: c.ID, SiteID: c.SiteID, EnvironmentID: c.EnvironmentID, Environment: c.Environment, Slug: c.Slug, Provider: c.Provider, Name: c.Name,
		Region: c.Region, AgentGroup: c.AgentGroup, State: c.State, Health: c.Health, LatestVersion: c.LatestVersion, ActiveVersion: c.ActiveVersion,
		Settings: map[string]string{}, Automation: defaultAutomation(), VerifiedPermissions: []string{}, MissingPermissions: []string{}, LastTestAt: stampOptional(c.LastTestAt),
		Versions: []versionView{}, CreatedBy: c.CreatedBy, CreatedAt: stamp(c.CreatedAt), UpdatedAt: stamp(c.UpdatedAt)}
	var tested *revision
	for index := range revisions {
		v := revisions[index]
		item := v.view()
		out.Versions = append(out.Versions, item)
		if v.Version == c.LatestVersion {
			out.Mode, out.Scope, out.Settings, out.Template, out.Automation = item.Mode, item.Scope, item.Settings, item.Template, item.Automation
			if c.ActiveVersion == nil {
				out.NetworkWide = item.NetworkWide
			}
		}
		if c.ActiveVersion != nil && v.Version == *c.ActiveVersion {
			mode := v.Mode
			out.ActiveMode, out.NetworkWide = &mode, item.NetworkWide
		}
		if v.Report != nil && v.TestedAt != nil && (tested == nil || v.TestedAt.After(*tested.TestedAt)) {
			tested = &revisions[index]
		}
	}
	if tested != nil {
		ok, version := tested.Report.ScopeOK, tested.Version
		out.VerifiedPermissions, out.MissingPermissions, out.Plan, out.Quota, out.ScopeOK, out.TestedVersion = tested.Report.Granted, tested.Report.Missing, tested.Report.Plan, tested.Report.Quota, &ok, &version
	}
	return out
}

const revisionsQuery = `SELECT ` + revisionColumns + `
	FROM (SELECT r.*, row_number() OVER (PARTITION BY r.connector_id ORDER BY r.version DESC) AS position
		FROM waf.connector_versions r WHERE r.connector_id = ANY($1::text[]::uuid[])) v
	JOIN waf.connectors c ON c.id = v.connector_id
	WHERE v.position <= $2 OR v.version = c.active_version
	ORDER BY v.connector_id, v.version DESC`

func (s *service) views(ctx context.Context, tx pgx.Tx, list []connector) ([]connectorView, error) {
	out := make([]connectorView, 0, len(list))
	if len(list) == 0 {
		return out, nil
	}
	ids := make([]string, 0, len(list))
	for _, c := range list {
		ids = append(ids, c.ID)
	}
	rows, err := tx.Query(ctx, revisionsQuery, ids, maxVersions)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	grouped := map[string][]revision{}
	for rows.Next() {
		v, err := scanRevision(rows)
		if err != nil {
			return nil, err
		}
		grouped[v.Connector] = append(grouped[v.Connector], v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, c := range list {
		out = append(out, c.view(grouped[c.ID]))
	}
	return out, nil
}

func (s *service) show(ctx context.Context, tx pgx.Tx, actor *core.Actor, id string) (connectorView, error) {
	c, err := s.find(ctx, tx, actor, id, false)
	if err != nil {
		return connectorView{}, err
	}
	views, err := s.views(ctx, tx, []connector{c})
	if err != nil {
		return connectorView{}, err
	}
	return views[0], nil
}

func respond(w http.ResponseWriter, status int, view connectorView) {
	w.Header().Set("ETag", `"`+strconv.Itoa(view.LatestVersion)+`"`)
	core.JSON(w, status, view)
}

type draft struct {
	name       string
	region     string
	group      string
	mode       string
	scope      waf.Scope
	settings   map[string]string
	template   []byte
	automation automation
}

type proposal struct {
	slug       string
	version    int
	name       string
	region     string
	group      string
	mode       string
	scope      *waf.Scope
	settings   map[string]any
	template   json.RawMessage
	automation *automationInput
	carried    *automation
}

func compose(actor *core.Actor, profile Profile, hostname string, in proposal) (draft, error) {
	out := draft{region: in.region, group: in.group, mode: in.mode}
	var err error
	if out.settings, err = checkSettings(profile, in.settings); err != nil {
		return out, err
	}
	if out.template, err = checkTemplate(profile, in.template); err != nil {
		return out, err
	}
	if !slugShape.MatchString(in.slug) {
		return out, detailed("CONNECTOR_INVALID", "slug must start with a lowercase letter and be 3 to 64 characters long")
	}
	name, valid := plain(in.name, 1, 120)
	if !valid {
		return out, detailed("CONNECTOR_INVALID", "connector name must be a single line of 1 to 120 characters")
	}
	out.name = name
	if out.region != "" && !labelShape.MatchString(out.region) || out.group != "" && !labelShape.MatchString(out.group) {
		return out, detailed("CONNECTOR_INVALID", "region and agent group must be labels of at most 64 characters")
	}
	if out.mode == "" {
		out.mode = waf.ModeDryRun
	}
	if in.scope == nil {
		return out, detailed("CONNECTOR_INVALID", "scope is required")
	}
	out.scope = *in.scope
	cfg := waf.Config{ID: in.slug, Version: in.version, Provider: profile.ID, Name: out.name, Mode: out.mode, Scope: out.scope, Settings: out.settings, Template: out.template}
	if err := cfg.Validate(); err != nil {
		return out, detailed("CONNECTOR_INVALID", err.Error())
	}
	if out.scope.Host != hostname {
		return out, detailed("CONNECTOR_INVALID", "scope host must equal the site hostname")
	}
	if in.automation == nil && in.carried != nil {
		out.automation = *in.carried
		return out, nil
	}
	out.automation, err = checkAutomation(actor, in.automation)
	return out, err
}

func (s *service) store(ctx context.Context, tx pgx.Tx, actor *core.Actor, id, author string, version int, d draft) error {
	scope, err := json.Marshal(d.scope)
	if err != nil {
		return err
	}
	settings, err := json.Marshal(d.settings)
	if err != nil {
		return err
	}
	auto, err := json.Marshal(d.automation)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO waf.connector_versions (connector_id, org_id, version, mode, scope, settings, template, automation, created_by, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
		id, actor.OrgID, version, d.mode, scope, settings, d.template, auto, author, s.app.Now())
	return err
}

func str(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func (s *service) createConnector(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		SiteID     *string          `json:"site_id"`
		Slug       *string          `json:"slug"`
		Provider   *string          `json:"provider"`
		Name       *string          `json:"name"`
		Region     *string          `json:"region"`
		AgentGroup *string          `json:"agent_group"`
		Mode       *string          `json:"mode"`
		Scope      *waf.Scope       `json:"scope"`
		Settings   map[string]any   `json:"settings"`
		Template   json.RawMessage  `json:"template"`
		Automation *automationInput `json:"automation"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	profile, known := s.profiles[str(in.Provider)]
	if !known {
		core.Fail(w, http.StatusBadRequest, "PROVIDER_UNKNOWN")
		return
	}
	ctx := r.Context()
	var out connectorView
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		site, err := s.site(ctx, tx, actor, str(in.SiteID))
		if err != nil {
			return err
		}
		d, err := compose(actor, profile, site.hostname, proposal{slug: str(in.Slug), version: 1, name: str(in.Name), region: str(in.Region), group: str(in.AgentGroup),
			mode: str(in.Mode), scope: in.Scope, settings: in.Settings, template: in.Template, automation: in.Automation})
		if err != nil {
			return err
		}
		author, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		taken := false
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM waf.connectors c WHERE c.site_id = $1 AND c.slug = $2)", site.id, str(in.Slug)).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return reject(http.StatusConflict, "SLUG_TAKEN")
		}
		now := s.app.Now()
		id := ""
		err = tx.QueryRow(ctx, "INSERT INTO waf.connectors (org_id, site_id, slug, provider, name, region, agent_group, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9) RETURNING id::text",
			actor.OrgID, site.id, str(in.Slug), profile.ID, d.name, d.region, d.group, author, now).Scan(&id)
		var failure *pgconn.PgError
		if errors.As(err, &failure) && failure.Code == uniqueViolation {
			return reject(http.StatusConflict, "SLUG_TAKEN")
		}
		if err != nil {
			return err
		}
		if err := s.store(ctx, tx, actor, id, author, 1, d); err != nil {
			return err
		}
		summary := map[string]any{"site_id": site.id, "slug": str(in.Slug), "provider": profile.ID, "version": 1, "mode": d.mode, "previous_state": "", "state": stateDraft, "settings": len(d.settings), "automation_enabled": d.automation.Enabled}
		if err := s.app.Audit(ctx, tx, actor, "connector.create", "connector", id, summary, ""); err != nil {
			return err
		}
		out, err = s.show(ctx, tx, actor, id)
		return err
	})
	if failed(w, err) {
		return
	}
	respond(w, http.StatusCreated, out)
}

func (s *service) listConnectors(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	limit, ok := limitOf(w, r)
	if !ok {
		return
	}
	siteID, filtered := r.URL.Query().Get("site_id"), r.URL.Query().Has("site_id")
	ctx := r.Context()
	var out []connectorView
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if filtered {
			if _, err := s.site(ctx, tx, actor, siteID); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, connectorQuery+" AND ($2 = '' OR c.site_id = nullif($2, '')::uuid) ORDER BY c.created_at DESC, c.id LIMIT $3", actor.Environment, siteID, limit)
		if err != nil {
			return err
		}
		var list []connector
		for rows.Next() {
			c, err := scanConnector(rows)
			if err != nil {
				rows.Close()
				return err
			}
			list = append(list, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		out, err = s.views(ctx, tx, list)
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"connectors": out})
}

func (s *service) getConnector(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "CONNECTOR_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	var out connectorView
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var err error
		out, err = s.show(ctx, tx, actor, id)
		return err
	})
	if failed(w, err) {
		return
	}
	respond(w, http.StatusOK, out)
}

func expected(header string) int {
	value := strings.TrimSpace(header)
	value = strings.TrimPrefix(value, "W/")
	if len(value) >= 2 && strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
		value = value[1 : len(value)-1]
	}
	version, err := strconv.Atoi(value)
	if err != nil || version < 1 {
		return 0
	}
	return version
}

func loosen(settings map[string]string) map[string]any {
	out := make(map[string]any, len(settings))
	for key, value := range settings {
		out[key] = value
	}
	return out
}

func (s *service) patchConnector(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "CONNECTOR_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Name       *string          `json:"name"`
		Region     *string          `json:"region"`
		AgentGroup *string          `json:"agent_group"`
		Mode       *string          `json:"mode"`
		Scope      *waf.Scope       `json:"scope"`
		Settings   map[string]any   `json:"settings"`
		Template   json.RawMessage  `json:"template"`
		Automation *automationInput `json:"automation"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	want := expected(r.Header.Get("If-Match"))
	ctx := r.Context()
	var out connectorView
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		c, err := s.find(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		if want != c.LatestVersion {
			return reject(http.StatusPreconditionFailed, "VERSION_MISMATCH")
		}
		profile, known := s.profiles[c.Provider]
		if !known {
			return reject(http.StatusBadRequest, "PROVIDER_UNKNOWN")
		}
		latest, err := s.revision(ctx, tx, id, c.LatestVersion)
		if err != nil {
			return err
		}
		next := proposal{slug: c.Slug, version: c.LatestVersion + 1, name: c.Name, region: c.Region, group: c.AgentGroup, mode: latest.Mode, scope: &latest.Scope,
			settings: loosen(latest.Settings), template: latest.Template, automation: in.Automation, carried: &latest.Automation}
		if in.Name != nil {
			next.name = *in.Name
		}
		if in.Region != nil {
			next.region = *in.Region
		}
		if in.AgentGroup != nil {
			next.group = *in.AgentGroup
		}
		if in.Mode != nil {
			next.mode = *in.Mode
			if next.mode == "" {
				return detailed("CONNECTOR_INVALID", "connector mode must be dry_run or live")
			}
		}
		if in.Scope != nil {
			next.scope = in.Scope
		}
		if in.Settings != nil {
			next.settings = in.Settings
		}
		if len(in.Template) > 0 {
			next.template = in.Template
		}
		d, err := compose(actor, profile, c.Hostname, next)
		if err != nil {
			return err
		}
		author, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		if err := s.store(ctx, tx, actor, id, author, next.version, d); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.connectors SET latest_version = $2, name = $3, region = $4, agent_group = $5, updated_at = $6 WHERE id = $1", id, next.version, d.name, d.region, d.group, s.app.Now()); err != nil {
			return err
		}
		summary := map[string]any{"site_id": c.SiteID, "slug": c.Slug, "provider": c.Provider, "previous_version": c.LatestVersion, "version": next.version, "previous_mode": latest.Mode, "mode": d.mode,
			"active_version": c.ActiveVersion, "state": c.State, "settings": len(d.settings), "automation_enabled": d.automation.Enabled}
		if err := s.app.Audit(ctx, tx, actor, "connector.update", "connector", id, summary, ""); err != nil {
			return err
		}
		out, err = s.show(ctx, tx, actor, id)
		return err
	})
	if failed(w, err) {
		return
	}
	respond(w, http.StatusOK, out)
}

type testResult struct {
	ConnectorID string     `json:"connector_id"`
	Slug        string     `json:"slug"`
	Version     int        `json:"version"`
	Status      string     `json:"status"`
	Health      string     `json:"health"`
	TestedAt    string     `json:"tested_at"`
	Report      waf.Report `json:"report"`
}

func (s *service) testConnector(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "CONNECTOR_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Version *int `json:"version"`
	}
	if !decodeOptional(w, r, &in) {
		return
	}
	if in.Version != nil && *in.Version < 1 {
		core.Fail(w, http.StatusBadRequest, "VERSION_INVALID")
		return
	}
	ctx := r.Context()
	var commandID, author string
	version := 0
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		c, err := s.find(ctx, tx, actor, id, false)
		if err != nil {
			return err
		}
		version = c.LatestVersion
		if in.Version != nil {
			version = *in.Version
		}
		v, err := s.revision(ctx, tx, id, version)
		if err != nil {
			return err
		}
		if author, err = s.author(ctx, tx, actor); err != nil {
			return err
		}
		commandID, err = s.enqueue(ctx, tx, actor, c.SiteID, author, "connector.test", map[string]any{"config": c.config(v)})
		return err
	})
	if failed(w, err) {
		return
	}
	raw, err := s.await(ctx, actor.OrgID, commandID)
	if failed(w, err) {
		return
	}
	var answer struct {
		Report *waf.Report `json:"report"`
	}
	if err := parse(raw, &answer); failed(w, err) {
		return
	}
	if answer.Report == nil {
		core.Fail(w, http.StatusBadGateway, codeInvalid)
		return
	}
	report := *answer.Report
	normalize(&report)
	out := testResult{ConnectorID: id, Version: version, Report: report}
	ctx = context.WithoutCancel(ctx)
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		c, err := s.find(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		v, err := s.revision(ctx, tx, id, version)
		if err != nil {
			return err
		}
		passed := report.Reachable && report.Authorized && len(report.Missing) == 0
		status, health := statusFailed, healthFailing
		if passed {
			status, health = statusTested, healthDegraded
			if report.ScopeOK {
				health = healthOK
			}
		}
		if v.Status == statusActive {
			status = statusActive
		}
		if c.ActiveVersion != nil && *c.ActiveVersion != version {
			health = c.Health
		}
		encoded, err := json.Marshal(report)
		if err != nil {
			return err
		}
		now := s.app.Now()
		if _, err := tx.Exec(ctx, "UPDATE waf.connector_versions SET status = $3, report = $4, tested_at = $5, tested_by = $6 WHERE connector_id = $1 AND version = $2", id, version, status, encoded, now, author); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.connectors SET health = $2, last_test_at = $3, updated_at = $3 WHERE id = $1", id, health, now); err != nil {
			return err
		}
		out.Slug, out.Status, out.Health, out.TestedAt = c.Slug, status, health, stamp(now)
		summary := map[string]any{"site_id": c.SiteID, "slug": c.Slug, "provider": c.Provider, "version": version, "previous_status": v.Status, "status": status, "previous_health": c.Health, "health": health,
			"reachable": report.Reachable, "authorized": report.Authorized, "scope_ok": report.ScopeOK, "granted": len(report.Granted), "missing": len(report.Missing)}
		return s.app.Audit(ctx, tx, actor, "connector.test", "connector", id, summary, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) activateConnector(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	id, ok := pathID(w, r, "CONNECTOR_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Version                *int  `json:"version"`
		AcknowledgeNetworkWide *bool `json:"acknowledge_network_wide"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Version == nil || *in.Version < 1 {
		core.Fail(w, http.StatusBadRequest, "VERSION_INVALID")
		return
	}
	version := *in.Version
	acknowledged := in.AcknowledgeNetworkWide != nil && *in.AcknowledgeNetworkWide
	ctx := r.Context()
	commandID := ""
	unbound := false
	ready := func(tx pgx.Tx, lock bool) (connector, revision, error) {
		c, err := s.find(ctx, tx, actor, id, lock)
		if err != nil {
			return c, revision{}, err
		}
		v, err := s.revision(ctx, tx, id, version)
		if err != nil {
			return c, v, err
		}
		if v.Status != statusTested {
			return c, v, reject(http.StatusConflict, "VERSION_NOT_TESTED")
		}
		unbound = false
		if v.Mode != waf.ModeLive || v.Report != nil && v.Report.ScopeOK {
			return c, v, nil
		}
		switch {
		case !v.networkWide():
			return c, v, reject(http.StatusConflict, "SCOPE_NOT_PROVEN")
		case !acknowledged:
			return c, v, reject(http.StatusConflict, "NETWORK_WIDE_ACK_REQUIRED")
		case !permitted(actor, core.NetworkWide):
			return c, v, reject(http.StatusForbidden, "PERMISSION_DENIED")
		case v.Automation.Enabled:
			return c, v, reject(http.StatusConflict, "AUTOMATION_NOT_SUPPORTED")
		}
		unbound = true
		return c, v, nil
	}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		c, v, err := ready(tx, false)
		if err != nil {
			return err
		}
		author, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		payload := map[string]any{"config": c.config(v), "automation": v.Automation.wire()}
		commandID, err = s.enqueue(ctx, tx, actor, c.SiteID, author, "connector.put", payload)
		return err
	})
	if failed(w, err) {
		return
	}
	if _, err := s.await(ctx, actor.OrgID, commandID); failed(w, err) {
		return
	}
	var out connectorView
	ctx = context.WithoutCancel(ctx)
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		c, v, err := ready(tx, true)
		if err != nil {
			return err
		}
		now := s.app.Now()
		if _, err := tx.Exec(ctx, "UPDATE waf.connector_versions SET status = 'superseded' WHERE connector_id = $1 AND status = 'active'", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.connector_versions SET status = 'active' WHERE connector_id = $1 AND version = $2", id, version); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.connectors SET active_version = $2, state = 'active', updated_at = $3 WHERE id = $1", id, version, now); err != nil {
			return err
		}
		summary := map[string]any{"site_id": c.SiteID, "slug": c.Slug, "provider": c.Provider, "previous_active_version": c.ActiveVersion, "active_version": version, "previous_state": c.State, "state": stateActive, "mode": v.Mode,
			"network_wide": v.networkWide(), "network_wide_acknowledged": unbound}
		if err := s.app.Audit(ctx, tx, actor, "connector.activate", "connector", id, summary, ""); err != nil {
			return err
		}
		out, err = s.show(ctx, tx, actor, id)
		return err
	})
	if failed(w, err) {
		return
	}
	respond(w, http.StatusOK, out)
}

func (s *service) disableConnector(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "CONNECTOR_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Reason *string `json:"reason"`
	}
	if !decodeOptional(w, r, &in) {
		return
	}
	reason := ""
	if in.Reason != nil {
		if reason, ok = reasonOf(in.Reason); !ok {
			core.Fail(w, http.StatusBadRequest, "REASON_INVALID")
			return
		}
	}
	ctx := r.Context()
	var out connectorView
	finish := func(tx pgx.Tx) error {
		c, err := s.find(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		if c.State == stateDisabled {
			return reject(http.StatusConflict, "CONNECTOR_DISABLED")
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.connector_versions SET status = 'superseded' WHERE connector_id = $1 AND status = 'active'", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.connectors SET state = 'disabled', active_version = NULL, updated_at = $2 WHERE id = $1", id, s.app.Now()); err != nil {
			return err
		}
		summary := map[string]any{"site_id": c.SiteID, "slug": c.Slug, "provider": c.Provider, "previous_state": c.State, "state": stateDisabled, "previous_active_version": c.ActiveVersion, "active_version": nil}
		if err := s.app.Audit(ctx, tx, actor, "connector.disable", "connector", id, summary, reason); err != nil {
			return err
		}
		out, err = s.show(ctx, tx, actor, id)
		return err
	}
	commandID := ""
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		c, err := s.find(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		if c.State == stateDisabled {
			return reject(http.StatusConflict, "CONNECTOR_DISABLED")
		}
		if c.ActiveVersion == nil {
			return finish(tx)
		}
		author, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		commandID, err = s.enqueue(ctx, tx, actor, c.SiteID, author, "connector.remove", map[string]any{"id": c.Slug})
		return err
	})
	if failed(w, err) {
		return
	}
	if commandID == "" {
		respond(w, http.StatusOK, out)
		return
	}
	if _, err := s.await(ctx, actor.OrgID, commandID); failed(w, err) {
		return
	}
	ctx = context.WithoutCancel(ctx)
	if err := s.app.AsOrg(ctx, actor, finish); failed(w, err) {
		return
	}
	respond(w, http.StatusOK, out)
}
