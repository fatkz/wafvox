package events

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/control/core"
)

const (
	maxBatchBody   = 1 << 20
	maxBatchEvents = 500
	maxExportRows  = 100000
	maxExportRange = 31 * 24 * time.Hour
	exportLifetime = 24 * time.Hour
	summaryTTL     = 5 * time.Second
	summaryEntries = 1024
	futureSkew     = 5 * time.Minute
	maxEventAge    = 7 * 24 * time.Hour
)

var (
	idPattern     = regexp.MustCompile(`^[a-zA-Z0-9_-]{12,80}$`)
	refPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	originPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	reasonPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	modes         = map[string]bool{"observe": true, "enforce": true}
	actions       = map[string]bool{"allow": true, "block": true, "rate_limit": true}
	severities    = map[string]bool{"NONE": true, "LOW": true, "MEDIUM": true, "HIGH": true}
)

type EventRecord struct {
	RequestID, DecisionID, RouteID, PolicyVersion           string
	Mode, Action, WouldAction, Origin, Severity, ReasonCode string
	RuleID, Field, ClientAddress, SessionRef, SubjectRef    string
	HTTPStatus                                              int
	At                                                      time.Time
}

type EventHook func(orgID, envID, siteID, agentID string, records []EventRecord, receivedAt time.Time)

type service struct {
	app       *core.App
	cache     *Cache
	exportMax int
	health    healthCache
	hook      EventHook
}

func Register(mux *http.ServeMux, agentMux *http.ServeMux, app *core.App) {
	RegisterWithHook(mux, agentMux, app, nil)
}

func RegisterWithHook(mux *http.ServeMux, agentMux *http.ServeMux, app *core.App, hook EventHook) {
	register(mux, agentMux, &service{app: app, cache: NewCache(summaryTTL, summaryEntries), exportMax: maxExportRows, hook: hook})
}

func register(mux *http.ServeMux, agentMux *http.ServeMux, s *service) {
	app := s.app
	agentMux.HandleFunc("POST /agent/v1/events", app.Agent(s.ingest))
	mux.HandleFunc("GET /api/v1/orgs/{org}/events", app.Org(core.EventRead, s.list))
	mux.HandleFunc("GET /api/v1/orgs/{org}/events/summary", app.Org(core.EventRead, s.summary))
	mux.HandleFunc("GET /api/v1/orgs/{org}/events/{id}", app.Org(core.EventRead, s.detail))
	mux.HandleFunc("GET /api/v1/orgs/{org}/events/{id}/context", app.Org(core.EventRead, s.eventContext))
	mux.HandleFunc("GET /api/v1/orgs/{org}/sessions/{session_ref}", app.Org(core.EventRead, s.sessionHistory))
	mux.HandleFunc("GET /api/v1/orgs/{org}/traffic/restrictions", app.Org(core.EventRead, s.refusedSessions))
	mux.HandleFunc("POST /api/v1/orgs/{org}/events/{id}/dispute", app.Org(core.AuditRead, s.dispute))
	mux.HandleFunc("POST /api/v1/orgs/{org}/exports", app.Org(core.EventExport, s.exportCreate))
	mux.HandleFunc("GET /api/v1/orgs/{org}/exports/{id}", app.Org(core.EventExport, s.exportDownload))
	mux.HandleFunc("POST /api/v1/orgs/{org}/support-grants", app.Org(core.SupportGrant, s.grantCreate))
	mux.HandleFunc("GET /api/v1/orgs/{org}/support-grants", app.Org(core.SupportGrant, s.grantList))
	mux.HandleFunc("DELETE /api/v1/orgs/{org}/support-grants/{id}", app.Org(core.SupportGrant, s.grantRevoke))
	mux.HandleFunc("GET /api/v1/platform/organizations", s.staff(s.platformOrganizations))
	mux.HandleFunc("GET /api/v1/platform/health", s.staff(s.platformHealth))
	mux.HandleFunc("GET /api/v1/platform/organizations/{org}/events", s.staff(s.platformEvents))
}

func unavailable(w http.ResponseWriter) {
	core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
}

func decodeLarge(w http.ResponseWriter, r *http.Request, into any) bool {
	media := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])
	if !strings.EqualFold(media, "application/json") {
		core.Fail(w, http.StatusUnsupportedMediaType, "CONTENT_TYPE_INVALID")
		return false
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBatchBody+1))
	if err != nil || len(data) > maxBatchBody {
		core.Fail(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE")
		return false
	}
	if !utf8.Valid(data) {
		core.Fail(w, http.StatusBadRequest, "JSON_INVALID")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.More() {
		core.Fail(w, http.StatusBadRequest, "JSON_INVALID")
		return false
	}
	return true
}

func plain(value string, least, most int) bool {
	count := utf8.RuneCountInString(value)
	if count < least || count > most {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func address(value string) (string, bool) {
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}

func maskAddress(value string) string {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return prefix.String()
}
