package policies

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

const (
	defaultLimit     = 50
	maxLimit         = 200
	maxRoutes        = 2000
	maxTests         = 200
	maxProbes        = 100
	maxAgents        = 200
	maxNameLength    = 120
	maxNoteLength    = 250
	minReasonLength  = 5
	maxReasonLength  = 250
	maxDetailLength  = 200
	connectedWindow  = 90 * time.Second
	storeUnavailable = "STORE_UNAVAILABLE"
)

const (
	stateBuilt      = "built"
	stateTested     = "tested"
	stateObserving  = "observing"
	stateApproved   = "approved"
	stateCanary     = "canary"
	stateActive     = "active"
	stateSuperseded = "superseded"
	stateFailed     = "failed"
)

type Deps struct {
	Signer ed25519.PrivateKey
	Canary int
	Assist Assistant
	Impact ImpactLimits
}

type service struct {
	app    *core.App
	signer ed25519.PrivateKey
	canary int
	cache  *snapshots
	assist Assistant
}

func Register(mux *http.ServeMux, agentMux *http.ServeMux, app *core.App, deps Deps) {
	s := &service{app: app, signer: deps.Signer, canary: max(deps.Canary, 1), cache: newSnapshots(), assist: deps.Assist}
	if mux != nil {
		const base = "/api/v1/orgs/{org}/sites/{site}/policy"
		mux.HandleFunc("GET "+base+"/draft", app.Org(core.PolicyRead, s.getDraft))
		mux.HandleFunc("POST "+base+"/draft/routes", app.Org(core.PolicyWrite, s.putRoutes))
		mux.HandleFunc("PUT "+base+"/draft/routes/{route}", app.Org(core.PolicyWrite, s.putRoute))
		mux.HandleFunc("DELETE "+base+"/draft/routes/{route}", app.Org(core.PolicyWrite, s.deleteRoute))
		mux.HandleFunc("PATCH "+base+"/draft/security", app.Org(core.PolicyWrite, s.patchSecurity))
		mux.HandleFunc("PATCH "+base+"/draft/learning", app.Org(core.PolicyPublish, s.patchLearning))
		mux.HandleFunc("POST "+base+"/draft/modes", app.Org(core.PolicyWrite, s.bulkMode))
		mux.HandleFunc("GET "+base+"/simulate/samples", app.Org(core.AuditRead, s.simulationSamples))
		mux.HandleFunc("POST "+base+"/simulate", app.Org(core.PolicyRead, s.simulate))
		mux.HandleFunc("GET "+base+"/impact", app.Org(core.PolicyRead, s.impact(deps.Impact)))
		mux.HandleFunc("PUT "+base+"/tests/{name}", app.Org(core.PolicyWrite, s.putTest))
		mux.HandleFunc("GET "+base+"/tests", app.Org(core.PolicyRead, s.listTests))
		mux.HandleFunc("DELETE "+base+"/tests/{name}", app.Org(core.PolicyWrite, s.deleteTest))
		mux.HandleFunc("POST "+base+"/versions", app.Org(core.PolicyWrite, s.build))
		mux.HandleFunc("GET "+base+"/versions", app.Org(core.PolicyRead, s.listVersions))
		mux.HandleFunc("GET "+base+"/versions/{version}", app.Org(core.PolicyRead, s.getVersion))
		mux.HandleFunc("POST "+base+"/versions/{version}/test", app.Org(core.PolicyWrite, s.runTests))
		mux.HandleFunc("POST "+base+"/versions/{version}/observe", app.Org(core.PolicyPublish, s.observe))
		mux.HandleFunc("POST "+base+"/versions/{version}/approve", app.Org(core.PolicyApprove, s.approve))
		mux.HandleFunc("POST "+base+"/versions/{version}/rollout", app.Org(core.PolicyPublish, s.rollout))
		mux.HandleFunc("POST "+base+"/versions/{version}/cancel", app.Org(core.PolicyPublish, s.cancel))
		mux.HandleFunc("POST "+base+"/rollback", app.Org(core.PolicyPublish, s.rollback))
		mux.HandleFunc("GET "+base+"/rollout", app.Org(core.PolicyRead, s.status))
		mux.HandleFunc("POST "+base+"/assist/text", app.Org(core.PolicyRead, s.assistText))
		mux.HandleFunc("POST "+base+"/import/openapi", app.Org(core.PolicyRead, s.importOpenAPI))
		mux.HandleFunc("GET "+base+"/export/openapi", app.Org(core.PolicyRead, s.exportOpenAPI))
		mux.HandleFunc("GET /api/v1/orgs/{org}/traffic/markers", app.Org(core.EventRead, s.markers))
		mux.HandleFunc("POST "+base+"/promote", app.Org(core.PolicyWrite, s.promote))
		mux.HandleFunc("GET "+base+"/promote/targets", app.Org(core.PolicyRead, s.promoteTargets))
		mux.HandleFunc("GET "+base+"/unseen", app.Org(core.PolicyRead, s.unseenRoutes))
	}
	if agentMux != nil {
		agentMux.HandleFunc("POST /agent/v1/policy/sync", app.Agent(s.sync))
		agentMux.HandleFunc("POST /agent/v1/policy/unseen", app.Agent(s.unseenIngest))
	}
}

type problem struct {
	status int
	code   string
	extra  map[string]any
}

func (p *problem) Error() string {
	return p.code
}

func reject(status int, code string) error {
	return &problem{status: status, code: code}
}

func rejectWith(status int, code string, extra map[string]any) error {
	return &problem{status: status, code: code, extra: extra}
}

func refuse(w http.ResponseWriter, status int, code string, extra map[string]any) {
	if len(extra) == 0 {
		core.Fail(w, status, code)
		return
	}
	label := "invalid_request"
	switch status {
	case http.StatusForbidden:
		label = "forbidden"
	case http.StatusNotFound:
		label = "not_found"
	case http.StatusConflict:
		label = "conflict"
	}
	body := map[string]any{"error": label, "code": code, "request_id": core.RequestID(w)}
	for key, value := range extra {
		body[key] = value
	}
	core.JSON(w, status, body)
}

func failed(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var known *problem
	if errors.As(err, &known) {
		refuse(w, known.status, known.code, known.extra)
		return true
	}
	core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
	return true
}

func pathID(w http.ResponseWriter, r *http.Request, name, code string) (string, bool) {
	id := r.PathValue(name)
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, code)
		return "", false
	}
	return id, true
}

func versionPath(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return "", "", false
	}
	versionID, ok := pathID(w, r, "version", "VERSION_UNKNOWN")
	return siteID, versionID, ok
}

func decodeOptional(w http.ResponseWriter, r *http.Request, into any) bool {
	if r.ContentLength == 0 {
		return true
	}
	return core.Decode(w, r, into)
}

type page struct {
	limit int
	after string
}

func paging(w http.ResponseWriter, r *http.Request) (page, bool) {
	query := r.URL.Query()
	out := page{limit: defaultLimit, after: query.Get("after")}
	if raw := query.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 {
			core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
			return out, false
		}
		out.limit = min(limit, maxLimit)
	}
	if out.after != "" && !core.UUID.MatchString(out.after) {
		core.Fail(w, http.StatusBadRequest, "CURSOR_INVALID")
		return out, false
	}
	return out, true
}

func stamp(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func stampOptional(at *time.Time) *string {
	if at == nil {
		return nil
	}
	text := stamp(*at)
	return &text
}

func plain(value string, shortest, longest int) (string, bool) {
	if !utf8.ValidString(value) {
		return "", false
	}
	text := strings.TrimSpace(value)
	if length := utf8.RuneCountInString(text); length < shortest || length > longest {
		return "", false
	}
	if strings.ContainsFunc(text, unicode.IsControl) {
		return "", false
	}
	return text, true
}

func versionLabel(serial int64) string {
	return "rev-" + strconv.FormatInt(serial, 10)
}

type location struct {
	id          string
	environment string
	kind        string
	hostname    string
	originURL   string
	serverName  string
}

const siteQuery = `SELECT s.environment_id::text, e.kind, s.hostname, s.origin_url, s.origin_server_name
	FROM waf.sites s JOIN waf.environments e ON e.id = s.environment_id AND e.org_id = s.org_id
	WHERE s.id = $1 AND ($2 = '' OR s.environment_id = nullif($2, '')::uuid)`

func (s *service) site(ctx context.Context, tx pgx.Tx, actor *core.Actor, id string, lock bool) (location, error) {
	query := siteQuery
	if lock {
		query += " FOR NO KEY UPDATE OF s"
	}
	out := location{id: id}
	err := tx.QueryRow(ctx, query, id, actor.Environment).Scan(&out.environment, &out.kind, &out.hostname, &out.originURL, &out.serverName)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, reject(http.StatusNotFound, "SITE_UNKNOWN")
	}
	return out, err
}

func (l location) bundle(org string, d *draft, serial int64, at time.Time) *policy.Bundle {
	server := l.serverName
	if server == "" {
		if target, err := url.Parse(l.originURL); err == nil {
			server = target.Hostname()
		}
	}
	return &policy.Bundle{
		Format:      policy.Format,
		Version:     versionLabel(serial),
		Tenant:      org,
		Environment: l.environment,
		IssuedAt:    at.UTC(),
		Site:        policy.Site{ID: l.id, Hosts: []string{l.hostname}, Origin: policy.Origin{URL: l.originURL, ServerName: server}, Learning: d.Learning},
		Security:    policy.Security{CRSVersion: policy.CRSVersion, Paranoia: d.Paranoia, AnomalyThreshold: d.AnomalyThreshold},
		Routes:      d.Routes,
		Serial:      serial,
	}
}

func (s *service) author(ctx context.Context, tx pgx.Tx, actor *core.Actor) (string, error) {
	if actor.Kind != "api_key" {
		return actor.UserID, nil
	}
	creator := ""
	err := tx.QueryRow(ctx, "SELECT created_by::text FROM waf.api_keys WHERE id = $1::uuid AND org_id = $2::uuid", actor.KeyID, actor.OrgID).Scan(&creator)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", reject(http.StatusUnauthorized, "API_KEY_INVALID")
	}
	return creator, err
}
