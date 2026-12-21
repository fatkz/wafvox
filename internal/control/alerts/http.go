package alerts

import (
	"errors"
	"net/http"
	"strconv"

	"wafcore/internal/control/core"
)

const basePath = "/api/v1/orgs/{org}"

func (s *Service) Register(mux *http.ServeMux, gate Gate) {
	mux.HandleFunc("GET "+basePath+"/alert-rules", gate.OrgWide(core.AuditRead, s.listRules))
	mux.HandleFunc("POST "+basePath+"/alert-rules", gate.OrgWide(core.OrgUpdate, s.postRule))
	mux.HandleFunc("PATCH "+basePath+"/alert-rules/{id}", gate.OrgWide(core.OrgUpdate, s.patchRule))
	mux.HandleFunc("DELETE "+basePath+"/alert-rules/{id}", gate.OrgWide(core.OrgUpdate, s.deleteRule))
	mux.HandleFunc("GET "+basePath+"/alerts", gate.OrgWide(core.AuditRead, s.listAlerts))
	mux.HandleFunc("POST "+basePath+"/alerts/{id}/mute", gate.OrgWide(core.OrgUpdate, s.postMute))
	mux.HandleFunc("POST "+basePath+"/alerts/{id}/unmute", gate.OrgWide(core.OrgUpdate, s.postUnmute))
	mux.HandleFunc("GET "+basePath+"/alert-webhooks", gate.OrgWide(core.AuditRead, s.listEndpoints))
	mux.HandleFunc("POST "+basePath+"/alert-webhooks", gate.OrgWide(core.OrgUpdate, s.postEndpoint))
	mux.HandleFunc("PATCH "+basePath+"/alert-webhooks/{id}", gate.OrgWide(core.OrgUpdate, s.patchEndpoint))
	mux.HandleFunc("DELETE "+basePath+"/alert-webhooks/{id}", gate.OrgWide(core.OrgUpdate, s.deleteEndpoint))
	mux.HandleFunc("POST "+basePath+"/alert-webhooks/{id}/test", gate.OrgWide(core.OrgUpdate, s.postTest))
	mux.HandleFunc("POST "+basePath+"/alert-webhooks/{id}/secret", gate.OrgWide(core.OrgUpdate, s.postRotate))
	mux.HandleFunc("GET "+basePath+"/alert-deliveries", gate.OrgWide(core.AuditRead, s.listDeliveries))
}

func (s *Service) declined(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var known *Problem
	if !errors.As(err, &known) {
		s.logger.Warn("alert request failed in the store")
		core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		return true
	}
	core.Fail(w, known.Status, known.Code)
	return true
}

func decodeOptional(w http.ResponseWriter, r *http.Request, into any) bool {
	if r.ContentLength == 0 {
		return true
	}
	return core.Decode(w, r, into)
}

func pageSize(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return defaultLimit, true
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed < 1 {
		core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
		return 0, false
	}
	return min(parsed, maxLimit), true
}

func (s *Service) listRules(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	found, err := s.Rules(r.Context(), actor)
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, found)
}

func (s *Service) postRule(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in RuleInput
	if !core.Decode(w, r, &in) {
		return
	}
	view, err := s.CreateRule(r.Context(), actor, in)
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, view)
}

func (s *Service) patchRule(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in RulePatch
	if !core.Decode(w, r, &in) {
		return
	}
	view, err := s.UpdateRule(r.Context(), actor, r.PathValue("id"), in)
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) deleteRule(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if s.declined(w, s.DeleteRule(r.Context(), actor, r.PathValue("id"))) {
		return
	}
	core.RequestID(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) listAlerts(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	limit, ok := pageSize(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	found, err := s.Alerts(r.Context(), actor, AlertQuery{
		State: query.Get("state"), Kind: query.Get("kind"), Severity: query.Get("severity"), SiteID: query.Get("site_id"), RuleID: query.Get("rule_id"),
		After: query.Get("after"), Limit: limit,
	})
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, found)
}

func (s *Service) postMute(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in MuteInput
	if !core.Decode(w, r, &in) {
		return
	}
	view, err := s.Mute(r.Context(), actor, r.PathValue("id"), in)
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) postUnmute(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct{}
	if !decodeOptional(w, r, &in) {
		return
	}
	view, err := s.Unmute(r.Context(), actor, r.PathValue("id"))
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) listEndpoints(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	found, err := s.Endpoints(r.Context(), actor)
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, found)
}

func (s *Service) postEndpoint(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in EndpointInput
	if !core.Decode(w, r, &in) {
		return
	}
	created, err := s.CreateEndpoint(r.Context(), actor, in)
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, created)
}

func (s *Service) patchEndpoint(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in EndpointPatch
	if !core.Decode(w, r, &in) {
		return
	}
	view, err := s.UpdateEndpoint(r.Context(), actor, r.PathValue("id"), in)
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) deleteEndpoint(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if s.declined(w, s.DeleteEndpoint(r.Context(), actor, r.PathValue("id"))) {
		return
	}
	core.RequestID(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) postTest(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct{}
	if !decodeOptional(w, r, &in) {
		return
	}
	result, err := s.TestEndpoint(r.Context(), actor, r.PathValue("id"))
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, result)
}

func (s *Service) postRotate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct{}
	if !decodeOptional(w, r, &in) {
		return
	}
	created, err := s.RotateSecret(r.Context(), actor, r.PathValue("id"))
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, created)
}

func (s *Service) listDeliveries(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	limit, ok := pageSize(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	found, err := s.Deliveries(r.Context(), actor, DeliveryQuery{
		AlertID: query.Get("alert_id"), EndpointID: query.Get("endpoint_id"), Channel: query.Get("channel"), State: query.Get("state"), After: query.Get("after"), Limit: limit,
	})
	if s.declined(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, found)
}
