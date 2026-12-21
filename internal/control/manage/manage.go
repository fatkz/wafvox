package manage

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const (
	base             = "/management/v1"
	defaultWait      = 8 * time.Second
	defaultPoll      = 150 * time.Millisecond
	commandGrace     = 30 * time.Second
	deliveryTimeout  = 60 * time.Second
	connectedWindow  = 90 * time.Second
	previewLifetime  = 10 * time.Minute
	defaultLimit     = 50
	maxLimit         = 200
	maxVersions      = 50
	minReasonLength  = 5
	maxReasonLength  = 250
	storeUnavailable = "STORE_UNAVAILABLE"
	uniqueViolation  = "23505"
)

type Deps struct {
	Wait      time.Duration
	Poll      time.Duration
	Providers []Profile
}

type service struct {
	app      *core.App
	wait     time.Duration
	poll     time.Duration
	order    []Profile
	profiles map[string]Profile
}

func Register(mux *http.ServeMux, agentMux *http.ServeMux, app *core.App, deps Deps) {
	s := &service{app: app, wait: deps.Wait, poll: deps.Poll, order: deps.Providers, profiles: map[string]Profile{}}
	if s.wait <= 0 {
		s.wait = defaultWait
	}
	if s.poll <= 0 {
		s.poll = defaultPoll
	}
	if len(s.order) == 0 {
		s.order = Catalogue()
	}
	for _, profile := range s.order {
		s.profiles[profile.ID] = profile
	}
	if mux != nil {
		mux.HandleFunc("GET "+base+"/providers", app.Scoped(core.ConnectorRead, s.providers))
		mux.HandleFunc("POST "+base+"/connectors", app.Scoped(core.ConnectorWrite, s.createConnector))
		mux.HandleFunc("GET "+base+"/connectors", app.Scoped(core.ConnectorRead, s.listConnectors))
		mux.HandleFunc("GET "+base+"/connectors/{id}", app.Scoped(core.ConnectorRead, s.getConnector))
		mux.HandleFunc("PATCH "+base+"/connectors/{id}", app.Scoped(core.ConnectorWrite, s.patchConnector))
		mux.HandleFunc("POST "+base+"/connectors/{id}/test", app.Scoped(core.ConnectorWrite, s.testConnector))
		mux.HandleFunc("POST "+base+"/connectors/{id}/activate", app.Scoped(core.ConnectorWrite, s.activateConnector))
		mux.HandleFunc("POST "+base+"/connectors/{id}/disable", app.Scoped(core.ConnectorWrite, s.disableConnector))
		mux.HandleFunc("POST "+base+"/restrictions/preview", app.Scoped(core.RestrictionApprove, s.previewRestriction))
		mux.HandleFunc("POST "+base+"/restrictions/{id}/approve", app.Scoped(core.RestrictionApprove, s.approveRestriction))
		mux.HandleFunc("GET "+base+"/restrictions", app.Scoped(core.RestrictionRead, s.listRestrictions))
		mux.HandleFunc("GET "+base+"/restrictions/{id}", app.Scoped(core.RestrictionRead, s.getRestriction))
		mux.HandleFunc("POST "+base+"/restrictions/{id}/revoke", app.Scoped(core.RestrictionApprove, s.revokeRestriction))
		mux.HandleFunc("POST "+base+"/enforcement/halt", app.Scoped(core.EnforcementHalt, s.haltEnforcement))
		mux.HandleFunc("POST "+base+"/enforcement/resume", app.Scoped(core.EnforcementHalt, s.resumeEnforcement))
		mux.HandleFunc("GET "+base+"/enforcement/status", app.Scoped(core.RestrictionRead, s.enforcementStatus))
	}
	s.registerDesigner(mux)
	if agentMux != nil {
		agentMux.HandleFunc("POST /agent/v1/commands/sync", app.Agent(s.sync))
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

func detailed(code, detail string) error {
	return &problem{status: http.StatusBadRequest, code: code, extra: map[string]any{"detail": detail}}
}

func extend(err error, key string, value any) error {
	var known *problem
	if !errors.As(err, &known) {
		return err
	}
	extra := map[string]any{key: value}
	for name, kept := range known.extra {
		extra[name] = kept
	}
	return &problem{status: known.status, code: known.code, extra: extra}
}

func refuse(w http.ResponseWriter, status int, code string, extra map[string]any) {
	if len(extra) == 0 {
		core.Fail(w, status, code)
		return
	}
	label := "invalid_request"
	switch {
	case status == http.StatusForbidden:
		label = "forbidden"
	case status == http.StatusNotFound:
		label = "not_found"
	case status == http.StatusConflict:
		label = "conflict"
	case status >= 500:
		label = "unavailable"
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

func pathID(w http.ResponseWriter, r *http.Request, code string) (string, bool) {
	id := r.PathValue("id")
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, code)
		return "", false
	}
	return id, true
}

func decodeOptional(w http.ResponseWriter, r *http.Request, into any) bool {
	if r.ContentLength == 0 {
		return true
	}
	return core.Decode(w, r, into)
}

func limitOf(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return defaultLimit, true
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < 1 {
		core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
		return 0, false
	}
	return min(limit, maxLimit), true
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

func reasonOf(value *string) (string, bool) {
	if value == nil {
		return "", false
	}
	return plain(*value, minReasonLength, maxReasonLength)
}

var machineCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,99}$`)

type location struct {
	id       string
	hostname string
}

const siteQuery = "SELECT s.hostname FROM waf.sites s WHERE s.id = $1 AND ($2 = '' OR s.environment_id = nullif($2, '')::uuid)"

func (s *service) site(ctx context.Context, tx pgx.Tx, actor *core.Actor, id string) (location, error) {
	out := location{id: id}
	if !core.UUID.MatchString(id) {
		return out, reject(http.StatusNotFound, "SITE_UNKNOWN")
	}
	err := tx.QueryRow(ctx, siteQuery, id, actor.Environment).Scan(&out.hostname)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, reject(http.StatusNotFound, "SITE_UNKNOWN")
	}
	return out, err
}

func permitted(actor *core.Actor, permission string) bool {
	return actor.Can(permission)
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
