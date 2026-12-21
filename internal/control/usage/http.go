package usage

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

const (
	base        = "/api/v1/orgs/{org}/usage"
	trafficBase = "/api/v1/orgs/{org}/traffic"
)

func (s *Service) Register(mux, agentMux *http.ServeMux, gate Gate) {
	if mux != nil {
		mux.HandleFunc("GET "+base+"/summary", gate.Org(core.EventRead, s.getSummary))
		mux.HandleFunc("GET "+base+"/routes", gate.Org(core.EventRead, s.getRoutes))
		mux.HandleFunc("GET "+base+"/gaps", gate.Org(core.EventRead, s.getGaps))
		mux.HandleFunc("POST "+base+"/reconcile", gate.Org(core.EventRead, s.postReconcile))
		mux.HandleFunc("GET "+base+"/retention", gate.Org(core.EventRead, s.getRetention))
		mux.HandleFunc("PUT "+base+"/retention", gate.Org(core.OrgUpdate, s.putRetention))
		mux.HandleFunc("GET "+trafficBase+"/summary", gate.Org(core.EventRead, s.getTrafficSummary))
		mux.HandleFunc("GET "+trafficBase+"/series", gate.Org(core.EventRead, s.getTrafficSeries))
		mux.HandleFunc("GET "+trafficBase+"/reasons", gate.Org(core.EventRead, s.getTrafficReasons))
		mux.HandleFunc("GET "+trafficBase+"/latency", gate.Org(core.EventRead, s.getTrafficLatency))
		s.registerAnalytics(mux, gate)
	}
	if agentMux != nil {
		agentMux.HandleFunc("POST "+IntakePath, gate.Agent(s.postUsage))
	}
}

func (s *Service) failed(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var known *Problem
	if !errors.As(err, &known) {
		s.logger.Warn("usage request failed in the store")
		core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		return true
	}
	core.Fail(w, known.Status, known.Code)
	return true
}

func moment(values url.Values, name string) (time.Time, bool) {
	raw := values.Get(name)
	if raw == "" {
		return time.Time{}, true
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

func timeRange(w http.ResponseWriter, values url.Values) (time.Time, time.Time, bool) {
	from, fromOK := moment(values, "from")
	to, toOK := moment(values, "to")
	if !fromOK || !toOK {
		core.Fail(w, http.StatusBadRequest, "RANGE_INVALID")
		return from, to, false
	}
	return from, to, true
}

func (s *Service) getSummary(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	values := r.URL.Query()
	from, to, ok := timeRange(w, values)
	if !ok {
		return
	}
	view, err := s.Summary(r.Context(), actor, SummaryQuery{
		Site: values.Get("site"), Environment: values.Get("environment"), Period: values.Get("period"), Granularity: values.Get("granularity"), From: from, To: to,
	})
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getRoutes(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	values := r.URL.Query()
	from, to, ok := timeRange(w, values)
	if !ok {
		return
	}
	limit := 0
	if raw := values.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
			return
		}
		limit = parsed
	}
	view, err := s.Routes(r.Context(), actor, RoutesQuery{Site: values.Get("site"), Environment: values.Get("environment"), From: from, To: to, Limit: limit})
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getGaps(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	values := r.URL.Query()
	view, err := s.Gaps(r.Context(), actor, GapsQuery{Site: values.Get("site"), Environment: values.Get("environment"), Agent: values.Get("agent")})
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) postReconcile(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		SiteID *string `json:"site_id"`
		From   *string `json:"from"`
		To     *string `json:"to"`
		Origin *struct {
			Requests *uint64 `json:"requests"`
		} `json:"origin"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	parse := func(raw *string) (time.Time, bool) {
		if raw == nil {
			return time.Time{}, false
		}
		parsed, err := time.Parse(time.RFC3339, *raw)
		return parsed.UTC(), err == nil
	}
	from, fromOK := parse(in.From)
	to, toOK := parse(in.To)
	if !fromOK || !toOK {
		core.Fail(w, http.StatusBadRequest, "RANGE_INVALID")
		return
	}
	input := ReconcileInput{From: from, To: to}
	if in.SiteID != nil {
		input.Site = *in.SiteID
	}
	if in.Origin != nil {
		if in.Origin.Requests == nil {
			core.Fail(w, http.StatusBadRequest, "ORIGIN_INVALID")
			return
		}
		input.Origin = &OriginFigures{Requests: *in.Origin.Requests}
	}
	verdict, err := s.Reconcile(r.Context(), actor, input)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, verdict)
}

func trafficQuery(w http.ResponseWriter, r *http.Request) (TrafficQuery, bool) {
	values := r.URL.Query()
	from, to, ok := timeRange(w, values)
	if !ok {
		return TrafficQuery{}, false
	}
	query := TrafficQuery{Site: values.Get("site"), Environment: values.Get("environment"), Step: values.Get("step"), From: from, To: to}
	if raw := values.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
			return TrafficQuery{}, false
		}
		query.Limit = parsed
	}
	return query, true
}

func (s *Service) getTrafficSummary(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query, ok := trafficQuery(w, r)
	if !ok {
		return
	}
	view, err := s.TrafficSummary(r.Context(), actor, query)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getTrafficSeries(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query, ok := trafficQuery(w, r)
	if !ok {
		return
	}
	view, err := s.TrafficSeries(r.Context(), actor, query)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getTrafficReasons(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query, ok := trafficQuery(w, r)
	if !ok {
		return
	}
	view, err := s.TrafficReasons(r.Context(), actor, query)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getTrafficLatency(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query, ok := trafficQuery(w, r)
	if !ok {
		return
	}
	view, err := s.TrafficLatency(r.Context(), actor, query)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getRetention(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	view, err := s.Retention(r.Context(), actor)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) putRetention(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in RetentionInput
	if !core.Decode(w, r, &in) {
		return
	}
	view, err := s.UpdateRetention(r.Context(), actor, in)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) postUsage(w http.ResponseWriter, r *http.Request, agent *core.AgentIdentity) {
	media := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])
	if !strings.EqualFold(media, "application/json") {
		core.Fail(w, http.StatusUnsupportedMediaType, "CONTENT_TYPE_INVALID")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, usagewire.MaxBody+1))
	if err != nil || len(data) > usagewire.MaxBody {
		core.Fail(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE")
		return
	}
	var batch usagewire.Batch
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if !utf8.Valid(data) || decoder.Decode(&batch) != nil || decoder.More() {
		core.Fail(w, http.StatusBadRequest, "JSON_INVALID")
		return
	}
	reply, err := s.Intake(r.Context(), agent, batch)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, reply)
}
