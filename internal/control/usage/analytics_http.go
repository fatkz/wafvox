package usage

import (
	"bytes"
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"

	"wafcore/internal/control/core"
	"wafcore/internal/control/events"
)

const analyticsBase = "/api/v1/orgs/{org}/analytics"

func (s *Service) registerAnalytics(mux *http.ServeMux, gate Gate) {
	mux.HandleFunc("GET "+analyticsBase+"/breakdown", gate.Org(core.EventRead, s.getBreakdown))
	mux.HandleFunc("GET "+analyticsBase+"/series", gate.Org(core.EventRead, s.getOutcomeSeries))
	mux.HandleFunc("GET "+analyticsBase+"/refusals/{table}", gate.Org(core.EventRead, s.getRefusalTable))
}

func analyticsQuery(w http.ResponseWriter, r *http.Request, actor *core.Actor, tabular bool) (AnalyticsQuery, bool, bool) {
	values := r.URL.Query()
	from, to, ok := timeRange(w, values)
	if !ok {
		return AnalyticsQuery{}, false, false
	}
	query := AnalyticsQuery{Site: values.Get("site"), Environment: values.Get("environment"), Step: values.Get("step"), Dimension: values.Get("dimension"), From: from, To: to}
	if raw := values.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
			return query, false, false
		}
		query.Limit = parsed
	}
	switch values.Get("compare") {
	case "", "false":
	case "true":
		query.Compare = true
	default:
		core.Fail(w, http.StatusBadRequest, "COMPARE_INVALID")
		return query, false, false
	}
	asCSV := false
	switch values.Get("format") {
	case "", "json":
	case "csv":
		if !tabular {
			core.Fail(w, http.StatusBadRequest, "FORMAT_INVALID")
			return query, false, false
		}
		if !permitted(actor, core.EventExport) {
			core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
			return query, false, false
		}
		asCSV = true
	default:
		core.Fail(w, http.StatusBadRequest, "FORMAT_INVALID")
		return query, false, false
	}
	return query, asCSV, true
}

func integer(value uint64) string {
	return strconv.FormatUint(value, 10)
}

func decimal(value float64) string {
	return strconv.FormatFloat(value, 'f', 6, 64)
}

func milliseconds(value *Percentiles, pick func(Percentiles) float64) string {
	if value == nil {
		return ""
	}
	return strconv.FormatFloat(pick(*value), 'f', 3, 64)
}

func writeCSV(w http.ResponseWriter, name, from string, header []string, rows [][]string) {
	var content bytes.Buffer
	table := csv.NewWriter(&content)
	_ = table.Write(header)
	for _, row := range rows {
		cells := make([]string, len(row))
		for index, cell := range row {
			cells[index] = events.CSVCell(cell)
		}
		_ = table.Write(cells)
	}
	table.Flush()
	stamp := strings.NewReplacer(":", "", "-", "").Replace(from)
	core.RequestID(w)
	headers := w.Header()
	headers.Set("Content-Type", "text/csv; charset=utf-8")
	headers.Set("Content-Disposition", `attachment; filename="analytics-`+name+"-"+stamp+`.csv"`)
	headers.Set("Cache-Control", "no-store")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("Content-Length", strconv.Itoa(content.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content.Bytes())
}

var breakdownColumns = []string{"requests", "refusals", "refusal_rate", "share", "allowed", "observed", "blocked_validation", "blocked_security", "blocked_policy",
	"blocked_restriction", "unavailable", "latency_p50_ms", "latency_p95_ms", "latency_p99_ms", "latency_samples"}

func breakdownCells(item BreakdownItem) []string {
	return []string{integer(item.Requests), integer(item.Refusals), decimal(item.RefusalRate), decimal(item.Share), integer(item.Allowed), integer(item.Observed),
		integer(item.BlockedValidation), integer(item.BlockedSecurity), integer(item.BlockedPolicy), integer(item.BlockedRestriction), integer(item.Unavailable),
		milliseconds(item.LatencyMS, func(p Percentiles) float64 { return p.P50 }), milliseconds(item.LatencyMS, func(p Percentiles) float64 { return p.P95 }),
		milliseconds(item.LatencyMS, func(p Percentiles) float64 { return p.P99 }), integer(item.LatencySamples)}
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func breakdownCSV(w http.ResponseWriter, view BreakdownView) {
	keys := map[string][]string{DimensionRoute: {"site_id", "route_id"}, DimensionSite: {"site_id"}, DimensionOutcome: {"outcome"}}[view.Dimension]
	rows := [][]string{}
	for _, item := range view.Items {
		lead := map[string][]string{DimensionRoute: {text(item.SiteID), text(item.RouteID)}, DimensionSite: {text(item.SiteID)}, DimensionOutcome: {text(item.Outcome)}}[view.Dimension]
		rows = append(rows, append(lead, breakdownCells(item)...))
	}
	if view.Dimension != DimensionOutcome {
		lead := make([]string, len(keys))
		lead[len(lead)-1] = "unlisted"
		rows = append(rows, append(lead, breakdownCells(BreakdownItem{Figures: view.Unlisted, Share: rate(view.Unlisted.Requests, view.Totals.Requests)})...))
	}
	writeCSV(w, view.Dimension, view.From, append(append([]string{}, keys...), breakdownColumns...), rows)
}

var refusalColumns = map[string][]string{
	RefusalsByReason: {"reason_code", "origin"},
	RefusalsByFamily: {"family", "top_rule"},
	RefusalsByRoute:  {"site_id", "route_id"},
	RefusalsBySource: {"client_address"},
}

func refusalCSV(w http.ResponseWriter, view RefusalTableView) {
	header := append(append([]string{}, refusalColumns[view.Table]...), "refusals", "share", "security", "validation", "policy", "restriction", "sources", "routes", "rules", "first_at", "last_at")
	rows := [][]string{}
	for _, item := range view.Items {
		lead := map[string][]string{
			RefusalsByReason: {item.ReasonCode, item.Origin}, RefusalsByFamily: {item.Family, item.TopRule},
			RefusalsByRoute: {item.SiteID, item.RouteID}, RefusalsBySource: {item.ClientAddress},
		}[view.Table]
		rows = append(rows, append(lead, integer(item.Refusals), decimal(item.Share), integer(item.Security), integer(item.Validation), integer(item.Policy),
			integer(item.Restriction), integer(item.Sources), integer(item.Routes), integer(item.Rules), item.FirstAt, item.LastAt))
	}
	writeCSV(w, view.Table, view.From, header, rows)
}

func (s *Service) getBreakdown(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query, asCSV, ok := analyticsQuery(w, r, actor, true)
	if !ok {
		return
	}
	view, err := s.Breakdown(r.Context(), actor, query)
	if s.failed(w, err) {
		return
	}
	if asCSV {
		breakdownCSV(w, view)
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getOutcomeSeries(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query, _, ok := analyticsQuery(w, r, actor, false)
	if !ok {
		return
	}
	view, err := s.OutcomeSeries(r.Context(), actor, query)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getRefusalTable(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query, asCSV, ok := analyticsQuery(w, r, actor, true)
	if !ok {
		return
	}
	view, err := s.RefusalTable(r.Context(), actor, r.PathValue("table"), query)
	if s.failed(w, err) {
		return
	}
	if asCSV {
		refusalCSV(w, view)
		return
	}
	core.JSON(w, http.StatusOK, view)
}
