package usage

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

const (
	DimensionRoute     = "route"
	DimensionSite      = "site"
	DimensionOutcome   = "outcome"
	RefusalsByReason   = "reason"
	RefusalsByFamily   = "family"
	RefusalsByRoute    = "route"
	RefusalsBySource   = "source"
	RefusalsTotal      = "total"
	DefaultRefusalRows = 10
	MaxRefusalRows     = 100
	MaxRefusalRange    = 31 * Day
	EventSource        = "events"
)

const (
	OutcomeAllowed            = "allowed"
	OutcomeObserved           = "observed"
	OutcomeBlockedValidation  = "blocked_validation"
	OutcomeBlockedSecurity    = "blocked_security"
	OutcomeBlockedPolicy      = "blocked_policy"
	OutcomeBlockedRestriction = "blocked_restriction"
	OutcomeUnavailable        = "unavailable"
)

var Outcomes = []string{OutcomeAllowed, OutcomeObserved, OutcomeBlockedValidation, OutcomeBlockedSecurity, OutcomeBlockedPolicy, OutcomeBlockedRestriction, OutcomeUnavailable}

type FamilyRange struct {
	From   int    `json:"from"`
	To     int    `json:"to"`
	Family string `json:"family"`
}

var CRSFamilies = []FamilyRange{
	{911, 911, "protocol"},
	{913, 913, "scanner"},
	{920, 922, "protocol"},
	{930, 931, "file_path"},
	{932, 932, "command"},
	{933, 933, "php"},
	{934, 934, "node"},
	{941, 941, "xss"},
	{942, 942, "sql_injection"},
	{943, 943, "session_fixation"},
	{944, 944, "java"},
	{949, 949, "anomaly"},
	{950, 956, "data_leakage"},
	{959, 959, "anomaly"},
	{980, 980, "anomaly"},
}

const (
	FamilyOtherCRS    = "crs_other"
	FamilyContract    = "contract"
	FamilyRestriction = "restriction"
	FamilySecurity    = "security_other"
	FamilyPolicy      = "policy"
)

func crsCategory(rule string) (int, bool) {
	digits := strings.TrimPrefix(rule, "crs-")
	if len(digits) != 6 {
		return 0, false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	category, err := strconv.Atoi(digits[:3])
	return category, err == nil
}

func RuleFamily(origin, rule string) string {
	if category, ok := crsCategory(rule); ok {
		for _, item := range CRSFamilies {
			if category >= item.From && category <= item.To {
				return item.Family
			}
		}
		return FamilyOtherCRS
	}
	switch origin {
	case "validation":
		return FamilyContract
	case "active_restriction":
		return FamilyRestriction
	case "security":
		return FamilySecurity
	}
	return FamilyPolicy
}

type AnalyticsQuery struct {
	Site        string
	Environment string
	Step        string
	Dimension   string
	From        time.Time
	To          time.Time
	Limit       int
	Compare     bool
}

type OutcomeCounts struct {
	Allowed            uint64 `json:"allowed"`
	Observed           uint64 `json:"observed"`
	BlockedValidation  uint64 `json:"blocked_validation"`
	BlockedSecurity    uint64 `json:"blocked_security"`
	BlockedPolicy      uint64 `json:"blocked_policy"`
	BlockedRestriction uint64 `json:"blocked_restriction"`
	Unavailable        uint64 `json:"unavailable"`
}

type Figures struct {
	Requests    uint64  `json:"requests"`
	Refusals    uint64  `json:"refusals"`
	RefusalRate float64 `json:"refusal_rate"`
	OutcomeCounts
}

type AnalyticsState struct {
	Settled  bool   `json:"settled"`
	OpenGaps int    `json:"open_gaps"`
	Partial  bool   `json:"partial"`
	Complete bool   `json:"complete"`
	DataFrom string `json:"data_from"`
}

type BreakdownItem struct {
	Key     string  `json:"key"`
	SiteID  *string `json:"site_id"`
	RouteID *string `json:"route_id"`
	Outcome *string `json:"outcome"`
	Figures
	Share          float64           `json:"share"`
	LatencyMS      *Percentiles      `json:"latency_ms"`
	LatencySamples uint64            `json:"latency_samples"`
	Filters        map[string]string `json:"filters"`
}

type BreakdownView struct {
	Dimension      string          `json:"dimension"`
	From           string          `json:"from"`
	To             string          `json:"to"`
	SiteID         *string         `json:"site_id"`
	Source         string          `json:"source"`
	Items          []BreakdownItem `json:"items"`
	Unlisted       Figures         `json:"unlisted"`
	Totals         Figures         `json:"totals"`
	LatencyMS      *Percentiles    `json:"latency_ms"`
	LatencySamples uint64          `json:"latency_samples"`
	Truncated      bool            `json:"truncated"`
	State          AnalyticsState  `json:"state"`
	GeneratedAt    string          `json:"generated_at"`
}

type SeriesPoint struct {
	At string `json:"at"`
	Figures
	LatencyMS      Percentiles `json:"latency_ms"`
	LatencySamples uint64      `json:"latency_samples"`
}

type SeriesWindow struct {
	From           string         `json:"from"`
	To             string         `json:"to"`
	Points         []SeriesPoint  `json:"points"`
	Totals         Figures        `json:"totals"`
	LatencyMS      Percentiles    `json:"latency_ms"`
	LatencySamples uint64         `json:"latency_samples"`
	State          AnalyticsState `json:"state"`
}

type Delta struct {
	Current  float64  `json:"current"`
	Previous float64  `json:"previous"`
	Change   float64  `json:"change"`
	Ratio    *float64 `json:"ratio"`
}

type OutcomeSeriesView struct {
	Step        string           `json:"step"`
	StepSeconds int              `json:"step_seconds"`
	Source      string           `json:"source"`
	Current     SeriesWindow     `json:"current"`
	Previous    *SeriesWindow    `json:"previous"`
	Deltas      map[string]Delta `json:"deltas"`
	GeneratedAt string           `json:"generated_at"`
}

type RefusalRow struct {
	ReasonCode  string
	Origin      string
	Family      string
	SiteID      string
	RouteID     string
	Address     string
	TopRule     string
	OnlyReason  string
	OnlyOrigin  string
	Refusals    uint64
	Security    uint64
	Validation  uint64
	Policy      uint64
	Restriction uint64
	Sources     uint64
	Routes      uint64
	Rules       uint64
	Groups      uint64
	FirstAt     time.Time
	LastAt      time.Time
}

type RefusalItem struct {
	Key           string            `json:"key"`
	ReasonCode    string            `json:"reason_code,omitempty"`
	Origin        string            `json:"origin,omitempty"`
	Family        string            `json:"family,omitempty"`
	SiteID        string            `json:"site_id,omitempty"`
	RouteID       string            `json:"route_id,omitempty"`
	ClientAddress string            `json:"client_address,omitempty"`
	TopRule       string            `json:"top_rule,omitempty"`
	Refusals      uint64            `json:"refusals"`
	Share         float64           `json:"share"`
	Security      uint64            `json:"security"`
	Validation    uint64            `json:"validation"`
	Policy        uint64            `json:"policy"`
	Restriction   uint64            `json:"restriction"`
	Sources       uint64            `json:"sources"`
	Routes        uint64            `json:"routes"`
	Rules         uint64            `json:"rules"`
	FirstAt       string            `json:"first_at"`
	LastAt        string            `json:"last_at"`
	Filters       map[string]string `json:"filters"`
}

type RefusalTotals struct {
	Refusals    uint64  `json:"refusals"`
	Security    uint64  `json:"security"`
	Validation  uint64  `json:"validation"`
	Policy      uint64  `json:"policy"`
	Restriction uint64  `json:"restriction"`
	Sources     *uint64 `json:"sources"`
	Routes      uint64  `json:"routes"`
}

type RefusalTableView struct {
	Table       string         `json:"table"`
	From        string         `json:"from"`
	To          string         `json:"to"`
	SiteID      *string        `json:"site_id"`
	Source      string         `json:"source"`
	Items       []RefusalItem  `json:"items"`
	Totals      RefusalTotals  `json:"totals"`
	Rows        uint64         `json:"rows"`
	Unlisted    uint64         `json:"unlisted"`
	Truncated   bool           `json:"truncated"`
	Families    []FamilyRange  `json:"families,omitempty"`
	State       AnalyticsState `json:"state"`
	GeneratedAt string         `json:"generated_at"`
}

func outcomeOf(c usagewire.Counts) OutcomeCounts {
	return OutcomeCounts{
		Allowed: c.Allowed, Observed: c.Observed, BlockedValidation: c.BlockedValidation, BlockedSecurity: c.BlockedSecurity,
		BlockedPolicy: c.BlockedPolicy, BlockedRestriction: c.BlockedRestriction, Unavailable: c.Unavailable,
	}
}

func rate(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) / float64(whole)
}

func figuresOf(c usagewire.Counts) Figures {
	return Figures{Requests: c.Requests(), Refusals: c.Blocked(), RefusalRate: rate(c.Blocked(), c.Requests()), OutcomeCounts: outcomeOf(c)}
}

func less(total, part uint64) uint64 {
	if part > total {
		return 0
	}
	return total - part
}

func remainder(total, listed usagewire.Counts) usagewire.Counts {
	return usagewire.Counts{
		Allowed: less(total.Allowed, listed.Allowed), Observed: less(total.Observed, listed.Observed),
		BlockedValidation: less(total.BlockedValidation, listed.BlockedValidation), BlockedSecurity: less(total.BlockedSecurity, listed.BlockedSecurity),
		BlockedPolicy: less(total.BlockedPolicy, listed.BlockedPolicy), BlockedRestriction: less(total.BlockedRestriction, listed.BlockedRestriction),
		Unavailable: less(total.Unavailable, listed.Unavailable),
	}
}

func outcomeCount(c usagewire.Counts, outcome string) uint64 {
	switch outcome {
	case OutcomeAllowed:
		return c.Allowed
	case OutcomeObserved:
		return c.Observed
	case OutcomeBlockedValidation:
		return c.BlockedValidation
	case OutcomeBlockedSecurity:
		return c.BlockedSecurity
	case OutcomeBlockedPolicy:
		return c.BlockedPolicy
	case OutcomeBlockedRestriction:
		return c.BlockedRestriction
	}
	return c.Unavailable
}

var outcomeFilters = map[string][]string{
	OutcomeAllowed:            {"action", "allow"},
	OutcomeBlockedValidation:  {"origin", "validation"},
	OutcomeBlockedSecurity:    {"origin", "security"},
	OutcomeBlockedPolicy:      {"origin", "policy"},
	OutcomeBlockedRestriction: {"origin", "active_restriction"},
}

func links(query Query, pairs ...string) map[string]string {
	out := map[string]string{"from": stamp(query.From), "to": stamp(query.To)}
	if query.Site != "" {
		out["site"] = query.Site
	}
	for index := 0; index+1 < len(pairs); index += 2 {
		if pairs[index+1] != "" {
			out[pairs[index]] = pairs[index+1]
		}
	}
	return out
}

func latencyOf(l Latency) (*Percentiles, uint64) {
	if l.Count() == 0 {
		return nil, 0
	}
	at := percentiles(l)
	return &at, l.Count()
}

func (s *Service) analyticsWindow(ctx context.Context, actor *core.Actor, query AnalyticsQuery) (trafficWindow, Retention, error) {
	window, err := s.traffic(ctx, actor, TrafficQuery{Site: query.Site, Environment: query.Environment, Step: query.Step, From: query.From, To: query.To}, true)
	if err != nil {
		return window, Retention{}, err
	}
	keep, err := s.store.Retention(ctx, window.org)
	return window, keep, err
}

func (s *Service) analyticsState(ctx context.Context, org string, query Query, now, cutoff time.Time) (AnalyticsState, error) {
	gaps, err := s.store.Gaps(ctx, org, Scope{Site: query.Site, Environment: query.Environment, From: query.From, To: query.To, Limit: MaxGapRows})
	if err != nil {
		return AnalyticsState{}, err
	}
	state := AnalyticsState{Settled: !query.To.After(now.Add(-s.settle)), OpenGaps: len(gaps), Partial: query.From.Before(cutoff), DataFrom: stamp(cutoff)}
	state.Complete = state.Settled && state.OpenGaps == 0 && !state.Partial
	return state, nil
}

func ledgerCutoff(query Query, keep Retention, now time.Time) time.Time {
	if query.Days {
		return keep.SummaryCutoff(now)
	}
	return keep.MinuteCutoff(now)
}

func rowLimit(limit, fallback, most int) (int, error) {
	if limit < 0 || limit > most {
		return 0, invalid("LIMIT_INVALID")
	}
	if limit == 0 {
		return fallback, nil
	}
	return limit, nil
}

func (s *Service) Breakdown(ctx context.Context, actor *core.Actor, query AnalyticsQuery) (BreakdownView, error) {
	view := BreakdownView{Dimension: query.Dimension, Source: TrafficSource, Items: []BreakdownItem{}}
	window, keep, err := s.analyticsWindow(ctx, actor, query)
	if err != nil {
		return view, err
	}
	fallback, most := 0, 0
	switch query.Dimension {
	case DimensionRoute:
		fallback, most = DefaultRoutes, MaxRoutes
	case DimensionSite:
		fallback, most = MaxSites, MaxSites
	case DimensionOutcome:
		fallback, most = len(Outcomes), MaxSites
	default:
		return view, invalid("DIMENSION_INVALID")
	}
	limit, err := rowLimit(query.Limit, fallback, most)
	if err != nil {
		return view, err
	}
	plain := window.query
	plain.Step = ""
	if query.Dimension == DimensionRoute && plain.To.Sub(plain.From) > MaxRouteRange {
		return view, invalid("RANGE_TOO_LARGE")
	}
	buckets, err := s.store.Totals(ctx, window.org, plain)
	if err != nil {
		return view, err
	}
	var totals Totals
	for _, bucket := range buckets {
		totals.Merge(bucket.Totals)
	}
	view.Totals = figuresOf(totals.Counts)
	view.LatencyMS, view.LatencySamples = latencyOf(totals.Total)
	var listed usagewire.Counts
	share := func(item *BreakdownItem) {
		item.Share = rate(item.Requests, view.Totals.Requests)
	}
	switch query.Dimension {
	case DimensionOutcome:
		for _, outcome := range Outcomes {
			count := outcomeCount(totals.Counts, outcome)
			name := outcome
			item := BreakdownItem{Key: outcome, Outcome: &name, Figures: Figures{Requests: count}}
			if strings.HasPrefix(outcome, "blocked_") {
				item.Refusals = count
			}
			item.RefusalRate = rate(item.Refusals, item.Requests)
			switch outcome {
			case OutcomeAllowed:
				item.Allowed = count
			case OutcomeObserved:
				item.Observed = count
			case OutcomeBlockedValidation:
				item.BlockedValidation = count
			case OutcomeBlockedSecurity:
				item.BlockedSecurity = count
			case OutcomeBlockedPolicy:
				item.BlockedPolicy = count
			case OutcomeBlockedRestriction:
				item.BlockedRestriction = count
			case OutcomeUnavailable:
				item.Unavailable = count
			}
			if pair, found := outcomeFilters[outcome]; found {
				item.Filters = links(plain, pair...)
			}
			share(&item)
			view.Items = append(view.Items, item)
		}
		listed = totals.Counts
	case DimensionSite:
		perSite := plain
		perSite.BySite = true
		sites, err := s.store.Totals(ctx, window.org, perSite)
		if err != nil {
			return view, err
		}
		sort.Slice(sites, func(i, j int) bool {
			left, right := sites[i].Totals.Requests(), sites[j].Totals.Requests()
			if left != right {
				return left > right
			}
			return sites[i].SiteID < sites[j].SiteID
		})
		if len(sites) > limit {
			sites, view.Truncated = sites[:limit], true
		}
		for _, bucket := range sites {
			site := bucket.SiteID
			item := BreakdownItem{Key: site, SiteID: &site, Figures: figuresOf(bucket.Totals.Counts), Filters: links(plain, "site", site)}
			item.LatencyMS, item.LatencySamples = latencyOf(bucket.Totals.Total)
			share(&item)
			view.Items = append(view.Items, item)
			listed = listed.Add(bucket.Totals.Counts)
		}
	case DimensionRoute:
		routes, err := s.store.Routes(ctx, window.org, Query{Site: plain.Site, Environment: plain.Environment, From: plain.From, To: plain.To}, limit+1)
		if err != nil {
			return view, err
		}
		if len(routes) > limit {
			routes, view.Truncated = routes[:limit], true
		}
		for _, route := range routes {
			site, name := route.SiteID, route.RouteID
			item := BreakdownItem{Key: site + "/" + name, SiteID: &site, RouteID: &name, Figures: figuresOf(route.Counts), Filters: links(plain, "site", site, "route_id", name)}
			share(&item)
			view.Items = append(view.Items, item)
			listed = listed.Add(route.Counts)
		}
	}
	view.Unlisted = figuresOf(remainder(totals.Counts, listed))
	cutoff := ledgerCutoff(plain, keep, window.now)
	if query.Dimension == DimensionRoute {
		cutoff = keep.MinuteCutoff(window.now)
	}
	view.State, err = s.analyticsState(ctx, window.org, plain, window.now, cutoff)
	if err != nil {
		return view, err
	}
	view.From, view.To, view.SiteID, view.GeneratedAt = stamp(plain.From), stamp(plain.To), textOptional(plain.Site), stamp(window.now)
	return view, nil
}

func (s *Service) seriesWindow(ctx context.Context, org string, query Query, now time.Time, keep Retention) (SeriesWindow, error) {
	out := SeriesWindow{From: stamp(query.From), To: stamp(query.To), Points: []SeriesPoint{}}
	buckets, err := s.store.Totals(ctx, org, query)
	if err != nil {
		return out, err
	}
	found := map[int64]Totals{}
	var all Totals
	for _, bucket := range buckets {
		found[bucket.Start.Unix()] = bucket.Totals
		all.Merge(bucket.Totals)
	}
	size := stepSize(query.Step)
	for at := query.From; at.Before(query.To); at = at.Add(size) {
		totals := found[at.Unix()]
		out.Points = append(out.Points, SeriesPoint{At: stamp(at), Figures: figuresOf(totals.Counts), LatencyMS: percentiles(totals.Total), LatencySamples: totals.Total.Count()})
	}
	out.Totals = figuresOf(all.Counts)
	out.LatencyMS, out.LatencySamples = percentiles(all.Total), all.Total.Count()
	out.State, err = s.analyticsState(ctx, org, query, now, ledgerCutoff(query, keep, now))
	return out, err
}

func delta(current, previous float64) Delta {
	out := Delta{Current: current, Previous: previous, Change: current - previous}
	if previous != 0 {
		ratio := out.Change / previous
		out.Ratio = &ratio
	}
	return out
}

func deltas(current, previous SeriesWindow) map[string]Delta {
	out := map[string]Delta{
		"requests":       delta(float64(current.Totals.Requests), float64(previous.Totals.Requests)),
		"refusals":       delta(float64(current.Totals.Refusals), float64(previous.Totals.Refusals)),
		"refusal_rate":   delta(current.Totals.RefusalRate, previous.Totals.RefusalRate),
		"latency_p50_ms": delta(current.LatencyMS.P50, previous.LatencyMS.P50),
		"latency_p95_ms": delta(current.LatencyMS.P95, previous.LatencyMS.P95),
		"latency_p99_ms": delta(current.LatencyMS.P99, previous.LatencyMS.P99),
	}
	now, before := current.Totals.OutcomeCounts, previous.Totals.OutcomeCounts
	pick := func(counts OutcomeCounts) usagewire.Counts {
		return usagewire.Counts{Allowed: counts.Allowed, Observed: counts.Observed, BlockedValidation: counts.BlockedValidation, BlockedSecurity: counts.BlockedSecurity,
			BlockedPolicy: counts.BlockedPolicy, BlockedRestriction: counts.BlockedRestriction, Unavailable: counts.Unavailable}
	}
	for _, outcome := range Outcomes {
		out[outcome] = delta(float64(outcomeCount(pick(now), outcome)), float64(outcomeCount(pick(before), outcome)))
	}
	return out
}

func (s *Service) OutcomeSeries(ctx context.Context, actor *core.Actor, query AnalyticsQuery) (OutcomeSeriesView, error) {
	view := OutcomeSeriesView{Source: TrafficSource, Deltas: map[string]Delta{}}
	window, keep, err := s.analyticsWindow(ctx, actor, query)
	if err != nil {
		return view, err
	}
	view.Step, view.StepSeconds, view.GeneratedAt = window.query.Step, int(stepSize(window.query.Step)/time.Second), stamp(window.now)
	view.Current, err = s.seriesWindow(ctx, window.org, window.query, window.now, keep)
	if err != nil || !query.Compare {
		return view, err
	}
	earlier := window.query
	earlier.From, earlier.To = window.query.From.Add(-window.query.To.Sub(window.query.From)), window.query.From
	previous, err := s.seriesWindow(ctx, window.org, earlier, window.now, keep)
	if err != nil {
		return view, err
	}
	view.Previous, view.Deltas = &previous, deltas(view.Current, previous)
	return view, nil
}

func trimRefusal(table string, row RefusalRow) RefusalRow {
	if table != RefusalsByFamily {
		row.OnlyReason, row.OnlyOrigin = "", ""
	}
	switch table {
	case RefusalsTotal:
		row.Sources, row.Rules, row.TopRule = 0, 0, ""
	case RefusalsByReason:
		row.Sources, row.TopRule = 0, ""
	case RefusalsByFamily:
		row.Sources = 0
	case RefusalsByRoute:
		row.Sources, row.Routes, row.TopRule = 0, 0, ""
	case RefusalsBySource:
		row.Sources, row.Routes, row.Rules, row.TopRule = 0, 0, 0, ""
	}
	return row
}

func refusalItem(table string, row RefusalRow, query Query, total uint64) RefusalItem {
	row = trimRefusal(table, row)
	item := RefusalItem{
		ReasonCode: row.ReasonCode, Origin: row.Origin, Family: row.Family, SiteID: row.SiteID, RouteID: row.RouteID, ClientAddress: row.Address, TopRule: row.TopRule,
		Refusals: row.Refusals, Share: rate(row.Refusals, total), Security: row.Security, Validation: row.Validation, Policy: row.Policy, Restriction: row.Restriction,
		Sources: row.Sources, Routes: row.Routes, Rules: row.Rules, FirstAt: stamp(row.FirstAt), LastAt: stamp(row.LastAt),
	}
	switch table {
	case RefusalsByReason:
		item.Key, item.Filters = row.ReasonCode+"/"+row.Origin, links(query, "reason", row.ReasonCode, "origin", row.Origin)
	case RefusalsByFamily:
		item.Key, item.Filters = row.Family, links(query, "origin", row.OnlyOrigin, "reason", row.OnlyReason)
	case RefusalsByRoute:
		item.Key, item.Filters = row.SiteID+"/"+row.RouteID, links(query, "site", row.SiteID, "route_id", row.RouteID)
	case RefusalsBySource:
		item.Key, item.Filters = row.Address, links(query, "client_address", row.Address)
	}
	return item
}

func (s *Service) RefusalTable(ctx context.Context, actor *core.Actor, table string, query AnalyticsQuery) (RefusalTableView, error) {
	view := RefusalTableView{Table: table, Source: EventSource, Items: []RefusalItem{}}
	window, keep, err := s.analyticsWindow(ctx, actor, query)
	if err != nil {
		return view, err
	}
	switch table {
	case RefusalsByReason, RefusalsByFamily, RefusalsByRoute, RefusalsBySource:
	default:
		return view, reject(http.StatusNotFound, "TABLE_UNKNOWN")
	}
	limit, err := rowLimit(query.Limit, DefaultRefusalRows, MaxRefusalRows)
	if err != nil {
		return view, err
	}
	plain := Query{Site: window.query.Site, Environment: window.query.Environment, From: window.query.From, To: window.query.To}
	if plain.To.Sub(plain.From) > MaxRefusalRange {
		return view, invalid("RANGE_TOO_LARGE")
	}
	whole, err := s.store.Refusals(ctx, window.org, plain, RefusalsTotal, 1)
	if err != nil {
		return view, err
	}
	if len(whole) == 1 {
		row := whole[0]
		view.Totals = RefusalTotals{Refusals: row.Refusals, Security: row.Security, Validation: row.Validation, Policy: row.Policy, Restriction: row.Restriction, Routes: row.Routes}
	}
	rows, err := s.store.Refusals(ctx, window.org, plain, table, limit+1)
	if err != nil {
		return view, err
	}
	if len(rows) > 0 {
		view.Rows = rows[0].Groups
	}
	if table == RefusalsBySource {
		sources := view.Rows
		view.Totals.Sources = &sources
	}
	if len(rows) > limit {
		rows, view.Truncated = rows[:limit], true
	}
	var listed uint64
	for _, row := range rows {
		view.Items = append(view.Items, refusalItem(table, row, plain, view.Totals.Refusals))
		listed += row.Refusals
	}
	view.Unlisted = less(view.Totals.Refusals, listed)
	if table == RefusalsByFamily {
		view.Families = CRSFamilies
	}
	view.State, err = s.analyticsState(ctx, window.org, plain, window.now, keep.EventCutoff(window.now))
	if err != nil {
		return view, err
	}
	view.From, view.To, view.SiteID, view.GeneratedAt = stamp(plain.From), stamp(plain.To), textOptional(plain.Site), stamp(window.now)
	return view, nil
}
