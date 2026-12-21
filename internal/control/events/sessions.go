package events

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const (
	sessionDefaultSpan  = maxEventAge
	sessionMaxSpan      = maxExportRange
	sessionScanLimit    = 100000
	sessionGroupLimit   = 50
	sessionAddressScan  = 1000
	sessionAddressLimit = 20
	refusalScanLimit    = 100000
	restrictionOrigin   = "active_restriction"
)

type reasonCount struct {
	ReasonCode string `json:"reason_code"`
	Events     int64  `json:"events"`
}

type routeCount struct {
	RouteID string `json:"route_id"`
	Events  int64  `json:"events"`
	Blocked int64  `json:"blocked"`
}

type siteCount struct {
	SiteID string `json:"site_id"`
	Events int64  `json:"events"`
}

type sessionRestriction struct {
	State                string              `json:"state"`
	RefusedEvents        int64               `json:"refused_events"`
	LastRefusedAt        *time.Time          `json:"last_refused_at"`
	OperatorRestrictions []linkedRestriction `json:"operator_restrictions"`
}

type sessionView struct {
	SessionRef  string             `json:"session_ref"`
	From        time.Time          `json:"from"`
	To          time.Time          `json:"to"`
	FirstSeenAt time.Time          `json:"first_seen_at"`
	LastSeenAt  time.Time          `json:"last_seen_at"`
	Events      int64              `json:"events"`
	Truncated   bool               `json:"truncated"`
	ByAction    map[string]int64   `json:"by_action"`
	ByReason    []reasonCount      `json:"by_reason"`
	Routes      []routeCount       `json:"routes"`
	Sites       []siteCount        `json:"sites"`
	Restricted  bool               `json:"restricted"`
	Restriction sessionRestriction `json:"restriction"`
	Items       []eventView        `json:"items"`
	NextBefore  *int64             `json:"next_before"`
}

func siteFilter(c *conditions, values url.Values) bool {
	site := values.Get("site")
	if site == "" {
		return true
	}
	if !core.UUID.MatchString(site) {
		return false
	}
	c.add("site_id = ?::uuid", site)
	return true
}

func sessionRange(values url.Values, now time.Time) (time.Time, time.Time, string) {
	var from, to time.Time
	var err error
	if raw := values.Get("from"); raw != "" {
		if from, err = time.Parse(time.RFC3339, raw); err != nil {
			return from, to, "FILTER_INVALID"
		}
	}
	if raw := values.Get("to"); raw != "" {
		if to, err = time.Parse(time.RFC3339, raw); err != nil {
			return from, to, "FILTER_INVALID"
		}
	}
	switch {
	case from.IsZero() && to.IsZero():
		from, to = now.Add(-sessionDefaultSpan), now.Add(futureSkew)
	case to.IsZero():
		to = now.Add(futureSkew)
	case from.IsZero():
		from = to.Add(-sessionDefaultSpan)
	}
	from, to = from.UTC(), to.UTC()
	if !from.Before(to) {
		return from, to, "FILTER_INVALID"
	}
	if to.Sub(from) > sessionMaxSpan {
		return from, to, "RANGE_TOO_LARGE"
	}
	return from, to, ""
}

func (v *sessionView) summarise(ctx context.Context, tx pgx.Tx, c *conditions) error {
	rows, err := tx.Query(ctx, `WITH scope AS MATERIALIZED (
			SELECT site_id, route_id, action, origin, reason_code, at FROM waf.events WHERE `+c.sql()+` ORDER BY at DESC, id DESC LIMIT `+strconv.Itoa(sessionScanLimit)+`)
		SELECT grouping(action, reason_code, route_id, site_id)::int, coalesce(action, ''), coalesce(reason_code, ''), coalesce(route_id, ''), coalesce(site_id::text, ''),
			count(*), min(at), max(at), count(*) FILTER (WHERE action = 'block'),
			count(*) FILTER (WHERE origin = '`+restrictionOrigin+`'), max(at) FILTER (WHERE origin = '`+restrictionOrigin+`')
		FROM scope GROUP BY GROUPING SETS ((), (action), (reason_code), (route_id), (site_id))`, c.args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var set int
		var action, reason, route, site string
		var count, blocked, refused int64
		var first, last, lastRefused *time.Time
		if err := rows.Scan(&set, &action, &reason, &route, &site, &count, &first, &last, &blocked, &refused, &lastRefused); err != nil {
			return err
		}
		switch set {
		case 15:
			v.Events, v.Restriction.RefusedEvents = count, refused
			if first != nil && last != nil {
				v.FirstSeenAt, v.LastSeenAt = first.UTC(), last.UTC()
			}
			if lastRefused != nil {
				at := lastRefused.UTC()
				v.Restriction.LastRefusedAt = &at
			}
		case 7:
			v.ByAction[action] = count
		case 11:
			v.ByReason = append(v.ByReason, reasonCount{ReasonCode: reason, Events: count})
		case 13:
			v.Routes = append(v.Routes, routeCount{RouteID: route, Events: count, Blocked: blocked})
		case 14:
			v.Sites = append(v.Sites, siteCount{SiteID: site, Events: count})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	sort.Slice(v.ByReason, func(i, j int) bool {
		if v.ByReason[i].Events != v.ByReason[j].Events {
			return v.ByReason[i].Events > v.ByReason[j].Events
		}
		return v.ByReason[i].ReasonCode < v.ByReason[j].ReasonCode
	})
	sort.Slice(v.Routes, func(i, j int) bool {
		if v.Routes[i].Events != v.Routes[j].Events {
			return v.Routes[i].Events > v.Routes[j].Events
		}
		return v.Routes[i].RouteID < v.Routes[j].RouteID
	})
	sort.Slice(v.Sites, func(i, j int) bool {
		if v.Sites[i].Events != v.Sites[j].Events {
			return v.Sites[i].Events > v.Sites[j].Events
		}
		return v.Sites[i].SiteID < v.Sites[j].SiteID
	})
	v.ByReason, v.Routes, v.Sites = v.ByReason[:min(len(v.ByReason), sessionGroupLimit)], v.Routes[:min(len(v.Routes), sessionGroupLimit)], v.Sites[:min(len(v.Sites), sessionGroupLimit)]
	v.Truncated = v.Events >= sessionScanLimit
	return nil
}

func operatorRestrictions(ctx context.Context, tx pgx.Tx, org string, c *conditions, now time.Time) ([]linkedRestriction, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT x.site_id::text, host(x.client_address) FROM (
			SELECT site_id, client_address FROM waf.events WHERE `+c.sql()+` AND client_address IS NOT NULL ORDER BY at DESC, id DESC LIMIT `+strconv.Itoa(sessionAddressScan)+`) x
		LIMIT `+strconv.Itoa(sessionAddressLimit), c.args...)
	if err != nil {
		return nil, err
	}
	sites, addresses := []string{}, []string{}
	for rows.Next() {
		var site, address string
		if err := rows.Scan(&site, &address); err != nil {
			rows.Close()
			return nil, err
		}
		sites, addresses = append(sites, site), append(addresses, address)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []linkedRestriction{}
	if len(sites) == 0 {
		return out, nil
	}
	rows, err = tx.Query(ctx, "SELECT "+linkedColumns+` FROM waf.managed_restrictions m
		JOIN unnest($2::text[], $3::text[]) AS seen(site, address) ON m.site_id = seen.site::uuid AND m.address = seen.address::inet
		WHERE m.org_id = $1::uuid AND m.state IN ('requested', 'active', 'partial', 'revoking') AND m.expires_at > $4 AND m.created_at >= $5
		ORDER BY m.created_at DESC, m.id DESC LIMIT `+strconv.Itoa(linkedLimit), org, sites, addresses, now, now.Add(-restrictionSpan))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanLinked(rows, now)
		if err != nil {
			return nil, err
		}
		item.LinkedBy = []string{"address"}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *service) sessionHistory(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	ref := r.PathValue("session_ref")
	if !refPattern.MatchString(ref) {
		core.Fail(w, http.StatusNotFound, "SESSION_UNKNOWN")
		return
	}
	q := r.URL.Query()
	c, _, ok := scoped(actor, q.Get("environment"))
	if !ok || !siteFilter(c, q) {
		core.Fail(w, http.StatusBadRequest, "FILTER_INVALID")
		return
	}
	now := s.app.Now().UTC()
	from, to, code := sessionRange(q, now)
	if code != "" {
		core.Fail(w, http.StatusBadRequest, code)
		return
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 1 {
			core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
			return
		}
		limit = min(parsed, 200)
	}
	var before int64
	if v := q.Get("before"); v != "" {
		parsed, err := strconv.ParseInt(v, 10, 64)
		if err != nil || parsed < 1 {
			core.Fail(w, http.StatusBadRequest, "CURSOR_INVALID")
			return
		}
		before = parsed
	}
	c.add("session_ref = ?", ref)
	c.where = append(c.where, "session_ref <> ''")
	c.add("at >= ?::timestamptz", from)
	c.add("at < ?::timestamptz", to)
	view := sessionView{SessionRef: ref, From: from, To: to, ByAction: map[string]int64{"allow": 0, "block": 0, "rate_limit": 0}, ByReason: []reasonCount{}, Routes: []routeCount{}, Sites: []siteCount{},
		Restriction: sessionRestriction{State: "unknown"}, Items: make([]eventView, 0, limit+1)}
	ctx := r.Context()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if err := view.summarise(ctx, tx, c); err != nil || view.Events == 0 {
			return err
		}
		if permitted(actor, core.RestrictionRead) {
			found, err := operatorRestrictions(ctx, tx, actor.OrgID, c, now)
			if err != nil {
				return err
			}
			view.Restriction.OperatorRestrictions, view.Restriction.State = found, "none"
			if len(found) > 0 {
				view.Restriction.State, view.Restricted = "active", true
			}
		}
		page := &conditions{where: append([]string(nil), c.where...), args: append([]any(nil), c.args...)}
		if before > 0 {
			page.add("(at, id) < (SELECT c.at, c.id FROM waf.events c WHERE c.id = ? AND c.org_id = $1::uuid)", before)
		}
		rows, err := tx.Query(ctx, "SELECT "+eventColumns+" FROM waf.events WHERE "+page.sql()+" ORDER BY at DESC, id DESC LIMIT "+strconv.Itoa(limit+1), page.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanEvent(rows)
			if err != nil {
				return err
			}
			view.Items = append(view.Items, e)
		}
		return rows.Err()
	})
	if err != nil {
		unavailable(w)
		return
	}
	if view.Events == 0 {
		core.Fail(w, http.StatusNotFound, "SESSION_UNKNOWN")
		return
	}
	if len(view.Items) > limit {
		view.Items = view.Items[:limit]
		view.NextBefore = &view.Items[limit-1].ID
	}
	core.JSON(w, http.StatusOK, view)
}

type operatorCount struct {
	Active int64  `json:"active"`
	Source string `json:"source"`
}

type refusedView struct {
	Window           string         `json:"window"`
	From             time.Time      `json:"from"`
	To               time.Time      `json:"to"`
	Source           string         `json:"source"`
	RefusedSessions  int64          `json:"refused_sessions"`
	RefusedAddresses int64          `json:"refused_addresses"`
	Refusals         int64          `json:"refusals"`
	LastRefusedAt    *time.Time     `json:"last_refused_at"`
	Truncated        bool           `json:"truncated"`
	Operator         *operatorCount `json:"operator_restrictions"`
}

var refusalWindows = map[string]time.Duration{"5m": 5 * time.Minute, "15m": 15 * time.Minute, "1h": time.Hour}

func (s *service) refusedSessions(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	q := r.URL.Query()
	window := q.Get("window")
	if window == "" {
		window = "15m"
	}
	span, ok := refusalWindows[window]
	if !ok {
		core.Fail(w, http.StatusBadRequest, "WINDOW_INVALID")
		return
	}
	c, environment, ok := scoped(actor, q.Get("environment"))
	if !ok || !siteFilter(c, q) {
		core.Fail(w, http.StatusBadRequest, "FILTER_INVALID")
		return
	}
	now := s.app.Now().UTC()
	view := refusedView{Window: window, From: now.Add(-span), To: now, Source: "events"}
	c.add("at >= ?::timestamptz", view.From)
	c.add("at <= ?::timestamptz", view.To)
	c.add("origin = ?", restrictionOrigin)
	ctx := r.Context()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var last *time.Time
		err := tx.QueryRow(ctx, `SELECT count(*), count(DISTINCT x.session_ref) FILTER (WHERE x.session_ref <> ''), count(DISTINCT x.client_address), max(x.at) FROM (
				SELECT session_ref, client_address, at FROM waf.events WHERE `+c.sql()+` ORDER BY at DESC, id DESC LIMIT `+strconv.Itoa(refusalScanLimit)+`) x`, c.args...).
			Scan(&view.Refusals, &view.RefusedSessions, &view.RefusedAddresses, &last)
		if err != nil {
			return err
		}
		if last != nil {
			at := last.UTC()
			view.LastRefusedAt = &at
		}
		view.Truncated = view.Refusals >= refusalScanLimit
		if !permitted(actor, core.RestrictionRead) {
			return nil
		}
		view.Operator = &operatorCount{Source: "managed_restrictions"}
		return tx.QueryRow(ctx, `SELECT count(*) FROM waf.managed_restrictions m JOIN waf.sites s ON s.org_id = m.org_id AND s.id = m.site_id
			WHERE m.org_id = $1::uuid AND m.state IN ('requested', 'active', 'partial', 'revoking') AND m.expires_at > $2 AND m.created_at >= $3
				AND ($4 = '' OR m.site_id = nullif($4, '')::uuid) AND ($5 = '' OR s.environment_id = nullif($5, '')::uuid)`,
			actor.OrgID, now, now.Add(-restrictionSpan), q.Get("site"), environment).Scan(&view.Operator.Active)
	})
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusOK, view)
}
