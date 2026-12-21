package review

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/modelwire"
)

const (
	base          = "/api/v1/orgs/{org}/ai"
	IntakePath    = "/agent/v1/ai/samples"
	maxIntakeBody = 512 << 10
)

func (s *Service) Register(mux, agentMux *http.ServeMux, gate Gate) {
	if mux != nil {
		mux.HandleFunc("GET "+base+"/settings", gate.OrgWide(core.AuditRead, s.getSettings))
		mux.HandleFunc("PUT "+base+"/settings", gate.OrgWide(core.OrgUpdate, s.putSettings))
		mux.HandleFunc("GET "+base+"/status", gate.OrgWide(core.AuditRead, s.getStatus))
		mux.HandleFunc("GET "+base+"/samples", gate.OrgWide(core.AuditRead, s.listSamples))
		mux.HandleFunc("GET "+base+"/comparison", gate.Org(core.AuditRead, s.getComparison))
		mux.HandleFunc("GET "+base+"/missed", gate.Org(core.AuditRead, s.getMissed))
		mux.HandleFunc("GET "+base+"/recommendations", gate.OrgWide(core.PolicyRead, s.listRecommendations))
		mux.HandleFunc("POST "+base+"/recommendations/{id}/feedback", gate.OrgWide(core.PolicyRead, s.postFeedback))
		mux.HandleFunc("POST "+base+"/recommendations/{id}/dismiss", gate.OrgWide(core.OrgUpdate, s.postDismiss))
		mux.HandleFunc("POST "+base+"/recommendations/{id}/approve", gate.OrgWide(core.PolicyWrite, s.postApprove))
		mux.HandleFunc("POST "+base+"/test", gate.OrgWide(core.OrgUpdate, s.postTest))
		mux.HandleFunc("GET "+base+"/connections", gate.OrgWide(core.AuditRead, s.getConnections))
		mux.HandleFunc("PUT "+base+"/connections/{kind}", gate.OrgWide(core.OrgUpdate, interactive(recent(gate, s.putConnection))))
		mux.HandleFunc("DELETE "+base+"/connections/{kind}/key", gate.OrgWide(core.OrgUpdate, interactive(recent(gate, s.deleteConnectionKey))))
		mux.HandleFunc("DELETE "+base+"/connections/{kind}", gate.OrgWide(core.OrgUpdate, interactive(recent(gate, s.deleteConnection))))
	}
	if agentMux != nil {
		agentMux.HandleFunc("POST "+IntakePath, gate.Agent(s.postSamples))
		agentMux.HandleFunc("POST "+modelwire.Path, gate.Agent(s.postDecisions))
	}
}

func (s *Service) failed(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var known *Problem
	if !errors.As(err, &known) {
		s.logger.Warn("ai request failed in the store")
		core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		return true
	}
	if len(known.Extra) == 0 {
		core.Fail(w, known.Status, known.Code)
		return true
	}
	label := "invalid_request"
	switch {
	case known.Status == http.StatusForbidden:
		label = "forbidden"
	case known.Status == http.StatusNotFound:
		label = "not_found"
	case known.Status == http.StatusConflict:
		label = "conflict"
	case known.Status >= 500:
		label = "unavailable"
	}
	body := map[string]any{"error": label, "code": known.Code, "request_id": core.RequestID(w)}
	for key, value := range known.Extra {
		body[key] = value
	}
	core.JSON(w, known.Status, body)
	return true
}

func decodeOptional(w http.ResponseWriter, r *http.Request, into any) bool {
	if r.ContentLength == 0 {
		return true
	}
	return core.Decode(w, r, into)
}

func paging(w http.ResponseWriter, r *http.Request) (string, string, int, bool) {
	query := r.URL.Query()
	limit := defaultLimit
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
			return "", "", 0, false
		}
		limit = min(parsed, maxLimit)
	}
	return query.Get("state"), query.Get("after"), limit, true
}

func (s *Service) getSettings(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	view, err := s.Settings(r.Context(), actor)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) putSettings(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in SettingsInput
	if !core.Decode(w, r, &in) {
		return
	}
	view, err := s.UpdateSettings(r.Context(), actor, in)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getStatus(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	view, err := s.Status(r.Context(), actor)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) listSamples(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	state, after, limit, ok := paging(w, r)
	if !ok {
		return
	}
	page, err := s.Samples(r.Context(), actor, SampleQuery{State: state, After: after, Limit: limit})
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, page)
}

func (s *Service) listRecommendations(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	state, after, limit, ok := paging(w, r)
	if !ok {
		return
	}
	page, err := s.Recommendations(r.Context(), actor, RecommendationQuery{State: state, After: after, Limit: limit})
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, page)
}

func (s *Service) postFeedback(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !canView(actor) {
		core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	var in struct {
		Verdict *string `json:"verdict"`
		Note    *string `json:"note"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	feedback := FeedbackInput{}
	if in.Verdict != nil {
		feedback.Verdict = *in.Verdict
	}
	if in.Note != nil {
		feedback.Note = *in.Note
	}
	view, err := s.Feedback(r.Context(), actor, r.PathValue("id"), feedback)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) postDismiss(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		Note *string `json:"note"`
	}
	if !decodeOptional(w, r, &in) {
		return
	}
	note := ""
	if in.Note != nil {
		note = *in.Note
	}
	view, err := s.Dismiss(r.Context(), actor, r.PathValue("id"), note)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) postApprove(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct{}
	if !decodeOptional(w, r, &in) {
		return
	}
	view, err := s.Approve(r.Context(), actor, r.PathValue("id"))
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) postTest(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct{}
	if !decodeOptional(w, r, &in) {
		return
	}
	result, err := s.Test(r.Context(), actor)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, result)
}

func interactive(next core.Handler) core.Handler {
	return func(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
		w.Header().Set("Cache-Control", "no-store")
		if actor.Kind != "user" {
			core.Fail(w, http.StatusForbidden, "SESSION_REQUIRED")
			return
		}
		next(w, r, actor)
	}
}

func recent(gate Gate, next core.Handler) core.Handler {
	return func(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
		if !canManage(actor) {
			core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
			return
		}
		if !gate.Fresh(w, actor) {
			return
		}
		next(w, r, actor)
	}
}

func (s *Service) getConnections(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	w.Header().Set("Cache-Control", "no-store")
	view, err := s.Connections(r.Context(), actor)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) putConnection(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in ConnectionInput
	if !core.Decode(w, r, &in) {
		return
	}
	view, err := s.SaveConnection(r.Context(), actor, r.PathValue("kind"), in)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) deleteConnectionKey(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	view, err := s.RemoveConnectionKey(r.Context(), actor, r.PathValue("kind"))
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) deleteConnection(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	view, err := s.RemoveConnection(r.Context(), actor, r.PathValue("kind"))
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func agentBody(w http.ResponseWriter, r *http.Request, limit int, into any) bool {
	media := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])
	if !strings.EqualFold(media, "application/json") {
		core.Fail(w, http.StatusUnsupportedMediaType, "CONTENT_TYPE_INVALID")
		return false
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil || len(data) > limit {
		core.Fail(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if !utf8.Valid(data) || decoder.Decode(into) != nil || decoder.More() {
		core.Fail(w, http.StatusBadRequest, "JSON_INVALID")
		return false
	}
	return true
}

func (s *Service) postSamples(w http.ResponseWriter, r *http.Request, agent *core.AgentIdentity) {
	var in struct {
		Samples []aisample.Sample `json:"samples"`
	}
	if !agentBody(w, r, maxIntakeBody, &in) {
		return
	}
	reply, err := s.Intake(r.Context(), agent, in.Samples)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, reply)
}

func (s *Service) postDecisions(w http.ResponseWriter, r *http.Request, agent *core.AgentIdentity) {
	var in modelwire.Request
	if !agentBody(w, r, modelwire.MaxBody, &in) {
		return
	}
	reply, err := s.Decide(r.Context(), agent, in)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, reply)
}
