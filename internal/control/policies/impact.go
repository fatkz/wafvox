package policies

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/enforce"
	"wafcore/internal/engine"
	"wafcore/internal/ids"
	"wafcore/internal/policy"
)

const (
	maxImpactEvents    = 5000
	maxImpactSamples   = 300
	maxImpactVersions  = 6
	maxImpactRoutes    = 50
	maxImpactHours     = 168
	defaultImpactHours = 24
	impactBudget       = 2 * time.Second
)

const (
	impactReady       = "ready"
	impactNoBaseline  = "no_baseline"
	impactNoCandidate = "no_candidate"

	impactContent      = "content_not_stored"
	impactRestriction  = "restriction"
	impactVersion      = "version_unknown"
	impactRedacted     = "redacted"
	impactTruncated    = "truncated"
	impactOtherFields  = "other_fields"
	impactUnreproduced = "not_reproduced"
)

type ImpactLimits struct {
	Events  int
	Samples int
	Budget  time.Duration
}

func (l ImpactLimits) normalized() ImpactLimits {
	if l.Events < 1 || l.Events > maxImpactEvents {
		l.Events = maxImpactEvents
	}
	if l.Samples < 1 || l.Samples > maxImpactSamples {
		l.Samples = maxImpactSamples
	}
	if l.Budget <= 0 || l.Budget > impactBudget {
		l.Budget = impactBudget
	}
	return l
}

type impactTally struct {
	Evaluated int `json:"evaluated"`
	Reliable  int `json:"reliable"`
	Masked    int `json:"masked"`
}

type impactRouteRow struct {
	RouteID string `json:"route_id"`
	impactTally
	AllowedToRefused int `json:"allowed_to_refused"`
	RefusedToAllowed int `json:"refused_to_allowed"`
	ObservedOnly     int `json:"observed_only"`
}

type impactCandidate struct {
	Kind     string  `json:"kind"`
	ID       *string `json:"id"`
	Label    *string `json:"label"`
	Revision *int64  `json:"revision"`
}

type impactBaseline struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type impactWindow struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Hours int    `json:"hours"`
}

type impactSamples struct {
	impactTally
	Events  impactTally    `json:"events"`
	Fields  impactTally    `json:"field_samples"`
	Reasons map[string]int `json:"masked_reasons"`
}

type impactDecisions struct {
	Changed          int              `json:"changed"`
	AllowedToRefused int              `json:"allowed_to_refused"`
	RefusedToAllowed int              `json:"refused_to_allowed"`
	ObservedOnly     int              `json:"observed_only"`
	Routes           []impactRouteRow `json:"routes"`
	RoutesOmitted    int              `json:"routes_omitted"`
}

type impactSessions struct {
	Affected     int `json:"affected"`
	NewlyRefused int `json:"newly_refused"`
	NewlyAllowed int `json:"newly_allowed"`
	Unverified   int `json:"unverified"`
}

type impactThresholds struct {
	Severity        string `json:"severity"`
	Count           int    `json:"count"`
	WindowSeconds   int    `json:"window_seconds"`
	DurationSeconds int    `json:"duration_seconds"`
}

type impactTasks struct {
	Estimate         bool             `json:"estimate"`
	EligibleRefusals int              `json:"eligible_refusals"`
	Addresses        int              `json:"addresses"`
	Sessions         int              `json:"sessions"`
	TemporaryTasks   int              `json:"temporary_tasks"`
	Thresholds       impactThresholds `json:"thresholds"`
}

type impactCaps struct {
	MaxEvents   int   `json:"max_events"`
	MaxSamples  int   `json:"max_samples"`
	MaxVersions int   `json:"max_versions"`
	TimeLimitMS int64 `json:"time_limit_ms"`
}

type impactPartial struct {
	EventsCapped     bool `json:"events_capped"`
	SamplesCapped    bool `json:"samples_capped"`
	TimeLimitReached bool `json:"time_limit_reached"`
	Skipped          int  `json:"skipped"`
}

type impactReport struct {
	State       string          `json:"state"`
	Candidate   impactCandidate `json:"candidate"`
	Baseline    *impactBaseline `json:"baseline"`
	Window      impactWindow    `json:"window"`
	Samples     impactSamples   `json:"samples"`
	Decisions   impactDecisions `json:"decisions"`
	Sessions    impactSessions  `json:"sessions"`
	Tasks       impactTasks     `json:"tasks"`
	Limits      impactCaps      `json:"limits"`
	Partial     impactPartial   `json:"partial"`
	GeneratedAt string          `json:"generated_at"`
}

type impactEvent struct {
	route, version, mode, action, would, origin, severity, address, session string
	at                                                                      time.Time
}

type impactRoute struct {
	shape, mode, method string
	template            bool
}

type impactTable struct {
	security policy.Security
	routes   map[string]*impactRoute
	methods  map[string]string
	all      string
}

func impactIndex(bundle *policy.Bundle) *impactTable {
	table := &impactTable{security: bundle.Security, routes: make(map[string]*impactRoute, len(bundle.Routes)), methods: map[string]string{}}
	var all strings.Builder
	for _, route := range bundle.Routes {
		mode := route.Mode
		route.Mode, route.Description = "", ""
		shape, _ := json.Marshal(route)
		table.routes[route.ID] = &impactRoute{shape: string(shape), mode: mode, method: route.Method, template: strings.Contains(route.Path, "{")}
		table.methods[route.Method] += route.ID + " " + route.Path + "\n"
		all.WriteString(route.Method + " " + route.Path + "\n")
	}
	table.all = all.String()
	return table
}

func (from *impactTable) carry(route string, to *impactTable) (string, bool) {
	if route == engine.RouteUnmatched {
		return engine.ModeEnforce, from == to || from.security == to.security && from.all == to.all
	}
	source := from.routes[route]
	if source == nil {
		return "", false
	}
	if from == to {
		return source.mode, true
	}
	target := to.routes[route]
	if target == nil || from.security != to.security || source.shape != target.shape {
		return "", false
	}
	if source.template && from.methods[source.method] != to.methods[source.method] {
		return "", false
	}
	return target.mode, true
}

func impactApplied(mode, would string) string {
	if mode == engine.ModeEnforce {
		return would
	}
	return engine.ActionAllow
}

func impactEligible(mode, origin, action, severity string) bool {
	return enforce.Ineligible(enforce.Event{Scope: enforce.Scope{Severity: severity}, Mode: mode, Origin: origin, Action: action, Applied: action, ApprovedRule: true}, nil) == ""
}

func impactCrosses(times []time.Time, limits enforce.Limits) bool {
	if len(times) < limits.BlockCount {
		return false
	}
	slices.SortFunc(times, func(a, b time.Time) int { return a.Compare(b) })
	for last := limits.BlockCount - 1; last < len(times); last++ {
		if times[last].Sub(times[last-limits.BlockCount+1]) < limits.BlockWindow {
			return true
		}
	}
	return false
}

type impactSubject struct {
	route, kind, id string
}

type impactTimes struct {
	before, after []time.Time
}

type impactRun struct {
	report     *impactReport
	rows       map[string]*impactRouteRow
	affected   map[string]struct{}
	refused    map[string]struct{}
	allowed    map[string]struct{}
	unverified map[string]struct{}
	subjects   map[impactSubject]*impactTimes
	deadline   time.Time
}

func newImpactRun(report *impactReport, deadline time.Time) *impactRun {
	return &impactRun{
		report: report, rows: map[string]*impactRouteRow{}, affected: map[string]struct{}{}, refused: map[string]struct{}{}, allowed: map[string]struct{}{},
		unverified: map[string]struct{}{}, subjects: map[impactSubject]*impactTimes{}, deadline: deadline,
	}
}

func (run *impactRun) row(route string) *impactRouteRow {
	found := run.rows[route]
	if found == nil {
		found = &impactRouteRow{RouteID: route}
		run.rows[route] = found
	}
	return found
}

func (run *impactRun) expired() bool {
	return !time.Now().Before(run.deadline)
}

func (run *impactRun) mask(source *impactTally, route, reason string) {
	tallies := []*impactTally{&run.report.Samples.impactTally, source}
	if route != "" {
		tallies = append(tallies, &run.row(route).impactTally)
	}
	for _, tally := range tallies {
		tally.Evaluated++
		tally.Masked++
	}
	run.report.Samples.Reasons[reason]++
}

func (run *impactRun) settle(source *impactTally, route string, before, after, wouldBefore, wouldAfter string) int {
	row := run.row(route)
	for _, tally := range []*impactTally{&run.report.Samples.impactTally, source, &row.impactTally} {
		tally.Evaluated++
		tally.Reliable++
	}
	wasAllowed, isAllowed := before == engine.ActionAllow, after == engine.ActionAllow
	decisions := &run.report.Decisions
	switch {
	case wasAllowed && !isAllowed:
		decisions.Changed++
		decisions.AllowedToRefused++
		row.AllowedToRefused++
		return 1
	case !wasAllowed && isAllowed:
		decisions.Changed++
		decisions.RefusedToAllowed++
		row.RefusedToAllowed++
		return -1
	case wasAllowed && wouldBefore == engine.ActionAllow && wouldAfter != engine.ActionAllow:
		decisions.ObservedOnly++
		row.ObservedOnly++
	}
	return 0
}

func (run *impactRun) events(events []impactEvent, recorded map[string]*impactTable, active, candidate *impactTable) {
	source := &run.report.Samples.Events
	for index := range events {
		if run.expired() {
			run.report.Partial.TimeLimitReached = true
			run.report.Partial.Skipped += len(events) - index
			return
		}
		event := &events[index]
		reason := ""
		var modeBefore, modeAfter string
		table := recorded[event.version]
		switch {
		case event.origin == engine.OriginRestriction:
			reason = impactRestriction
		case table == nil:
			reason = impactVersion
		default:
			seen, ok := table.carry(event.route, table)
			before, okBefore := table.carry(event.route, active)
			after, okAfter := table.carry(event.route, candidate)
			switch {
			case !ok || seen != event.mode:
				reason = impactUnreproduced
			case !okBefore || !okAfter:
				reason = impactContent
			}
			modeBefore, modeAfter = before, after
		}
		if reason != "" {
			run.mask(source, event.route, reason)
			if event.session != "" && reason != impactRestriction {
				run.unverified[event.session] = struct{}{}
			}
			continue
		}
		before, after := impactApplied(modeBefore, event.would), impactApplied(modeAfter, event.would)
		direction := run.settle(source, event.route, before, after, event.would, event.would)
		if direction != 0 && event.session != "" {
			run.affected[event.session] = struct{}{}
			if direction > 0 {
				run.refused[event.session] = struct{}{}
			} else {
				run.allowed[event.session] = struct{}{}
			}
		}
		was := impactEligible(modeBefore, event.origin, before, event.severity)
		is := impactEligible(modeAfter, event.origin, after, event.severity)
		if is && !was {
			run.report.Tasks.EligibleRefusals++
		}
		if !is && !was {
			continue
		}
		for _, subject := range []impactSubject{{event.route, enforce.KindSession, event.session}, {event.route, enforce.KindIP, event.address}} {
			if subject.id == "" {
				continue
			}
			times := run.subjects[subject]
			if times == nil {
				times = &impactTimes{}
				run.subjects[subject] = times
			}
			if was {
				times.before = append(times.before, event.at)
			}
			if is {
				times.after = append(times.after, event.at)
			}
		}
	}
}

func impactPictured(text string) bool {
	for _, r := range text {
		if r >= 0x2400 && r <= 0x243f {
			return true
		}
	}
	return false
}

func impactReplay(sample *aisample.Sample, host string) (func() *engine.Request, string) {
	field, outline := sample.Field, sample.Outline
	switch {
	case sample.Redactions > 0 || impactPictured(sample.Excerpt):
		return nil, impactRedacted
	case sample.Truncated || utf8.RuneCountInString(sample.Excerpt) != field.Length:
		return nil, impactTruncated
	case len(outline.Files) > 0 || outline.BodyKind == policy.BodyMultipart:
		return nil, impactOtherFields
	case field.Location != "body" && outline.BodyBytes > 0:
		return nil, impactOtherFields
	case field.Location == "body" && strings.ContainsAny(field.Name, ".[]"):
		return nil, impactOtherFields
	}
	for _, shape := range outline.Params {
		if shape.Name != field.Name || shape.Location != field.Location {
			return nil, impactOtherFields
		}
	}
	var path strings.Builder
	placed := false
	for index, part := range strings.Split(outline.Route, "/") {
		if index > 0 {
			path.WriteByte('/')
		}
		if !strings.HasPrefix(part, "{") || !strings.HasSuffix(part, "}") {
			path.WriteString(part)
			continue
		}
		if field.Location != "path" || part != "{"+field.Name+"}" {
			return nil, impactOtherFields
		}
		path.WriteString(url.PathEscape(sample.Excerpt))
		placed = true
	}
	query, media := "", ""
	var body []byte
	switch field.Location {
	case "path":
		if !placed {
			return nil, impactUnreproduced
		}
	case "query":
		query = url.QueryEscape(field.Name) + "=" + url.QueryEscape(sample.Excerpt)
	case "body":
		switch outline.BodyKind {
		case "json":
			body, _ = json.Marshal(map[string]string{field.Name: sample.Excerpt})
			media = jsonMedia
		case "form":
			body = []byte(url.QueryEscape(field.Name) + "=" + url.QueryEscape(sample.Excerpt))
			media = formMedia
		default:
			return nil, impactUnreproduced
		}
	default:
		return nil, impactUnreproduced
	}
	method, raw := outline.Method, path.String()
	return func() *engine.Request {
		req := &engine.Request{ID: ids.New("req_"), Host: host, Method: method, RawPath: raw, RawQuery: query, Proto: "HTTP/1.1", Header: http.Header{}}
		if body != nil {
			req.HasBody, req.BodyState, req.Body = true, engine.BodyComplete, body
			req.Header.Set("Content-Type", media)
		}
		return req
	}, ""
}

func (run *impactRun) samples(samples []aisample.Sample, host string, recorded func(label string) *engine.Snapshot, active, candidate *engine.Snapshot) {
	source := &run.report.Samples.Fields
	for index := range samples {
		if run.expired() {
			run.report.Partial.TimeLimitReached = true
			run.report.Partial.Skipped += len(samples) - index
			return
		}
		sample := &samples[index]
		build, reason := impactReplay(sample, host)
		if reason != "" {
			run.mask(source, sample.RouteID, reason)
			continue
		}
		origin := recorded(sample.PolicyVersion)
		if origin == nil {
			run.mask(source, sample.RouteID, impactVersion)
			continue
		}
		seen := origin.Decide(build())
		if seen.RouteID != sample.RouteID || seen.ReasonCode != sample.Outline.Reason || (seen.Action == engine.ActionBlock) != (sample.Outline.Action == engine.ActionBlock) {
			run.mask(source, sample.RouteID, impactUnreproduced)
			continue
		}
		before, after := active.Decide(build()), candidate.Decide(build())
		run.settle(source, sample.RouteID, before.Action, after.Action, before.WouldAction, after.WouldAction)
	}
}

func (run *impactRun) finish(limits enforce.Limits) {
	report := run.report
	report.Sessions = impactSessions{Affected: len(run.affected), NewlyRefused: len(run.refused), NewlyAllowed: len(run.allowed), Unverified: len(run.unverified)}
	for subject, times := range run.subjects {
		if !impactCrosses(times.after, limits) || impactCrosses(times.before, limits) {
			continue
		}
		if subject.kind == enforce.KindIP {
			report.Tasks.Addresses++
		} else {
			report.Tasks.Sessions++
		}
	}
	report.Tasks.TemporaryTasks = report.Tasks.Addresses
	rows := make([]impactRouteRow, 0, len(run.rows))
	for _, row := range run.rows {
		rows = append(rows, *row)
	}
	slices.SortFunc(rows, func(a, b impactRouteRow) int {
		return cmp.Or(
			cmp.Compare(b.AllowedToRefused+b.RefusedToAllowed, a.AllowedToRefused+a.RefusedToAllowed),
			cmp.Compare(b.Masked, a.Masked),
			cmp.Compare(a.RouteID, b.RouteID),
		)
	})
	if len(rows) > maxImpactRoutes {
		report.Decisions.RoutesOmitted = len(rows) - maxImpactRoutes
		rows = rows[:maxImpactRoutes]
	}
	report.Decisions.Routes = rows
}

type impactStored struct {
	target    location
	draft     draft
	candidate []byte
	label     string
	active    []byte
	baseline  *impactBaseline
	events    []impactEvent
	samples   []aisample.Sample
	damaged   int
	bundles   map[string][]byte
}

func impactLabels(stored *impactStored, skip string) []string {
	seen := map[string]int{}
	for index := range stored.events {
		seen[stored.events[index].version]++
	}
	for index := range stored.samples {
		seen[stored.samples[index].PolicyVersion]++
	}
	delete(seen, skip)
	labels := make([]string, 0, len(seen))
	for label := range seen {
		labels = append(labels, label)
	}
	slices.SortFunc(labels, func(a, b string) int { return cmp.Or(cmp.Compare(seen[b], seen[a]), cmp.Compare(a, b)) })
	return labels[:min(len(labels), maxImpactVersions)]
}

func (s *service) impactLoad(ctx context.Context, tx pgx.Tx, actor *core.Actor, siteID, versionID string, from time.Time, limits ImpactLimits, report *impactReport) (*impactStored, error) {
	if _, err := tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
		return nil, err
	}
	out := &impactStored{bundles: map[string][]byte{}}
	var err error
	if out.target, err = s.site(ctx, tx, actor, siteID, false); err != nil {
		return nil, err
	}
	if versionID == "" {
		if out.draft, err = loadDraft(ctx, tx, siteID); err != nil {
			return nil, err
		}
	} else {
		err = tx.QueryRow(ctx, "SELECT v.label, v.bundle FROM waf.policy_versions v WHERE v.site_id = $1 AND v.id = $2", siteID, versionID).Scan(&out.label, &out.candidate)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, reject(http.StatusNotFound, "VERSION_UNKNOWN")
		}
		if err != nil {
			return nil, err
		}
	}
	baseline := impactBaseline{}
	err = tx.QueryRow(ctx, `SELECT v.id::text, v.label, v.bundle FROM waf.policy_rollout r
		JOIN waf.policy_versions v ON v.org_id = r.org_id AND v.site_id = r.site_id AND v.id = r.active_version
		WHERE r.site_id = $1`, siteID).Scan(&baseline.ID, &baseline.Label, &out.active)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.baseline = &baseline
	if versionID == "" && len(out.draft.Routes) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT e.route_id, e.policy_version, e.mode, e.action, e.would_action, e.origin, e.severity, coalesce(host(e.client_address), ''), e.session_ref, e.at
		FROM waf.events e WHERE e.org_id = $1::uuid AND e.site_id = $2 AND e.at >= $3 ORDER BY e.at DESC, e.id DESC LIMIT $4`, actor.OrgID, siteID, from, limits.Events+1)
	if err != nil {
		return nil, err
	}
	out.events, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (impactEvent, error) {
		var event impactEvent
		err := row.Scan(&event.route, &event.version, &event.mode, &event.action, &event.would, &event.origin, &event.severity, &event.address, &event.session, &event.at)
		return event, err
	})
	if err != nil {
		return nil, err
	}
	if len(out.events) > limits.Events {
		out.events, report.Partial.EventsCapped = out.events[:limits.Events], true
	}
	rows, err = tx.Query(ctx, `SELECT a.sample FROM waf.ai_samples a WHERE a.org_id = $1::uuid AND a.site_id = $2 AND a.received_at >= $3
		ORDER BY a.seq DESC LIMIT $4`, actor.OrgID, siteID, from, limits.Samples+1)
	if err != nil {
		return nil, err
	}
	raws, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, err
	}
	if len(raws) > limits.Samples {
		raws, report.Partial.SamplesCapped = raws[:limits.Samples], true
	}
	for _, raw := range raws {
		var sample aisample.Sample
		if json.Unmarshal(raw, &sample) != nil || sample.RouteID == "" {
			out.damaged++
			continue
		}
		out.samples = append(out.samples, sample)
	}
	labels := impactLabels(out, baseline.Label)
	if len(labels) == 0 {
		return out, nil
	}
	rows, err = tx.Query(ctx, "SELECT v.label, v.bundle FROM waf.policy_versions v WHERE v.site_id = $1 AND v.label = ANY($2)", siteID, labels)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var label string
		var bundle []byte
		if err := rows.Scan(&label, &bundle); err != nil {
			return nil, err
		}
		out.bundles[label] = bundle
	}
	return out, rows.Err()
}

func (s *service) impact(configured ImpactLimits) core.Handler {
	limits := configured.normalized()
	return func(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
		siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
		if !ok {
			return
		}
		query := r.URL.Query()
		versionID := query.Get("version")
		if versionID != "" && !core.UUID.MatchString(versionID) {
			core.Fail(w, http.StatusNotFound, "VERSION_UNKNOWN")
			return
		}
		hours := defaultImpactHours
		if raw := query.Get("hours"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > maxImpactHours {
				core.Fail(w, http.StatusBadRequest, "WINDOW_INVALID")
				return
			}
			hours = parsed
		}
		now := s.app.Now().UTC()
		from := now.Add(-time.Duration(hours) * time.Hour)
		rules := enforce.DefaultLimits()
		report := &impactReport{
			State:     impactReady,
			Candidate: impactCandidate{Kind: "draft"},
			Window:    impactWindow{From: stamp(from), To: stamp(now), Hours: hours},
			Samples:   impactSamples{Reasons: map[string]int{}},
			Decisions: impactDecisions{Routes: []impactRouteRow{}},
			Tasks: impactTasks{Estimate: true, Thresholds: impactThresholds{
				Severity: enforce.SeverityHigh, Count: rules.BlockCount, WindowSeconds: int(rules.BlockWindow / time.Second), DurationSeconds: int(rules.Duration / time.Second),
			}},
			Limits:      impactCaps{MaxEvents: limits.Events, MaxSamples: limits.Samples, MaxVersions: maxImpactVersions, TimeLimitMS: limits.Budget.Milliseconds()},
			GeneratedAt: stamp(now),
		}
		ctx := r.Context()
		var stored *impactStored
		err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
			found, err := s.impactLoad(ctx, tx, actor, siteID, versionID, from, limits, report)
			stored = found
			return err
		})
		if failed(w, err) {
			return
		}
		report.Baseline = stored.baseline
		var candidate *policy.Bundle
		if versionID == "" {
			report.Candidate.Revision = &stored.draft.Revision
			if len(stored.draft.Routes) > 0 {
				candidate = stored.target.bundle(actor.OrgID, &stored.draft, 0, s.app.Now())
			}
		} else {
			report.Candidate = impactCandidate{Kind: "version", ID: &versionID, Label: &stored.label}
			candidate = &policy.Bundle{}
			if json.Unmarshal(stored.candidate, candidate) != nil {
				core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
				return
			}
		}
		switch {
		case stored.baseline == nil:
			report.State = impactNoBaseline
		case candidate == nil:
			report.State = impactNoCandidate
		}
		if report.State != impactReady {
			core.JSON(w, http.StatusOK, report)
			return
		}
		active := &policy.Bundle{}
		if json.Unmarshal(stored.active, active) != nil {
			core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
			return
		}
		run := newImpactRun(report, time.Now().Add(limits.Budget))
		bundles := map[string]*policy.Bundle{stored.baseline.Label: active}
		tables := map[string]*impactTable{stored.baseline.Label: impactIndex(active)}
		for label, raw := range stored.bundles {
			bundle := &policy.Bundle{}
			if json.Unmarshal(raw, bundle) == nil {
				bundles[label], tables[label] = bundle, impactIndex(bundle)
			}
		}
		run.events(stored.events, tables, tables[stored.baseline.Label], impactIndex(candidate))
		for range stored.damaged {
			run.mask(&report.Samples.Fields, "", impactUnreproduced)
		}
		if len(stored.samples) > 0 && !run.expired() {
			candidateRules, err := s.compile(candidate)
			if err != nil {
				code := "DRAFT_INVALID"
				if versionID != "" {
					code = "VERSION_INVALID"
				}
				failed(w, uncompilable(http.StatusConflict, code, err))
				return
			}
			activeRules, err := s.compile(active)
			if err != nil {
				failed(w, uncompilable(http.StatusConflict, "VERSION_INVALID", err))
				return
			}
			compiled := map[string]*engine.Snapshot{stored.baseline.Label: activeRules}
			recorded := func(label string) *engine.Snapshot {
				if found, known := compiled[label]; known {
					return found
				}
				var fresh *engine.Snapshot
				if bundle := bundles[label]; bundle != nil {
					fresh, _ = s.compile(bundle)
				}
				compiled[label] = fresh
				return fresh
			}
			run.samples(stored.samples, stored.target.hostname, recorded, activeRules, candidateRules)
		} else if len(stored.samples) > 0 {
			report.Partial.TimeLimitReached = true
			report.Partial.Skipped += len(stored.samples)
		}
		run.finish(rules)
		core.JSON(w, http.StatusOK, report)
	}
}
