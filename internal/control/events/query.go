package events

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const eventColumns = "id, environment_id::text, site_id::text, agent_id::text, request_id, decision_id, route_id, policy_version, mode, action, would_action, origin, severity, reason_code, rule_id, field, http_status, coalesce(host(client_address), ''), session_ref, subject_ref, at, received_at"

type eventView struct {
	ID            int64     `json:"id"`
	EnvironmentID string    `json:"environment_id"`
	SiteID        string    `json:"site_id"`
	AgentID       string    `json:"agent_id"`
	RequestID     string    `json:"request_id"`
	DecisionID    string    `json:"decision_id"`
	RouteID       string    `json:"route_id"`
	PolicyVersion string    `json:"policy_version"`
	Mode          string    `json:"mode"`
	Action        string    `json:"action"`
	WouldAction   string    `json:"would_action"`
	Origin        string    `json:"origin"`
	Severity      string    `json:"severity"`
	ReasonCode    string    `json:"reason_code"`
	RuleID        string    `json:"rule_id"`
	Field         string    `json:"field"`
	HTTPStatus    int       `json:"http_status"`
	ClientAddress string    `json:"client_address"`
	SessionRef    string    `json:"session_ref"`
	SubjectRef    string    `json:"subject_ref"`
	At            time.Time `json:"at"`
	ReceivedAt    time.Time `json:"received_at"`
}

func scanEvent(rows pgx.Rows) (eventView, error) {
	var e eventView
	err := rows.Scan(&e.ID, &e.EnvironmentID, &e.SiteID, &e.AgentID, &e.RequestID, &e.DecisionID, &e.RouteID, &e.PolicyVersion, &e.Mode, &e.Action, &e.WouldAction,
		&e.Origin, &e.Severity, &e.ReasonCode, &e.RuleID, &e.Field, &e.HTTPStatus, &e.ClientAddress, &e.SessionRef, &e.SubjectRef, &e.At, &e.ReceivedAt)
	e.At, e.ReceivedAt = e.At.UTC(), e.ReceivedAt.UTC()
	return e, err
}

type conditions struct {
	where []string
	args  []any
}

func (c *conditions) add(condition string, value any) {
	c.args = append(c.args, value)
	c.where = append(c.where, strings.ReplaceAll(condition, "?", "$"+strconv.Itoa(len(c.args))))
}

func (c *conditions) sql() string {
	return strings.Join(c.where, " AND ")
}

func scoped(actor *core.Actor, environment string) (*conditions, string, bool) {
	c := &conditions{}
	c.add("org_id = ?::uuid", actor.OrgID)
	if environment != "" && !core.UUID.MatchString(environment) {
		return nil, "", false
	}
	if actor.Environment != "" {
		environment = actor.Environment
	}
	if environment != "" {
		c.add("environment_id = ?::uuid", environment)
	}
	return c, environment, true
}

func listConditions(q url.Values, actor *core.Actor) (*conditions, bool) {
	c, _, ok := scoped(actor, q.Get("environment"))
	if !ok {
		return nil, false
	}
	if v := q.Get("site"); v != "" {
		if !core.UUID.MatchString(v) {
			return nil, false
		}
		c.add("site_id = ?::uuid", v)
	}
	if v := q.Get("route_id"); v != "" {
		if !plain(v, 1, 100) {
			return nil, false
		}
		c.add("route_id = ?", v)
	}
	if v := q.Get("action"); v != "" {
		if !actions[v] {
			return nil, false
		}
		c.add("action = ?", v)
	}
	if v := q.Get("origin"); v != "" {
		if !originPattern.MatchString(v) {
			return nil, false
		}
		c.add("origin = ?", v)
	}
	if v := q.Get("reason"); v != "" {
		if !reasonPattern.MatchString(v) {
			return nil, false
		}
		c.add("reason_code = ?", v)
	}
	if v := q.Get("client_address"); v != "" {
		parsed, ok := address(v)
		if !ok {
			return nil, false
		}
		c.add("client_address = ?::inet", parsed)
	}
	if v := q.Get("subject_ref"); v != "" {
		if !refPattern.MatchString(v) {
			return nil, false
		}
		c.add("subject_ref = ?", v)
	}
	if v := q.Get("session_ref"); v != "" {
		if !refPattern.MatchString(v) {
			return nil, false
		}
		c.add("session_ref = ?", v)
	}
	var from, to time.Time
	if v := q.Get("from"); v != "" {
		parsed, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return nil, false
		}
		from = parsed
		c.add("at >= ?::timestamptz", parsed)
	}
	if v := q.Get("to"); v != "" {
		parsed, err := time.Parse(time.RFC3339, v)
		if err != nil || !from.IsZero() && !from.Before(parsed) {
			return nil, false
		}
		to = parsed
		c.add("at < ?::timestamptz", to)
	}
	return c, true
}

func (s *service) list(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	q := r.URL.Query()
	c, ok := listConditions(q, actor)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "FILTER_INVALID")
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
	if v := q.Get("before"); v != "" {
		parsed, err := strconv.ParseInt(v, 10, 64)
		if err != nil || parsed < 1 {
			core.Fail(w, http.StatusBadRequest, "CURSOR_INVALID")
			return
		}
		c.add("(at, id) < (SELECT c.at, c.id FROM waf.events c WHERE c.id = ? AND c.org_id = $1::uuid)", parsed)
	}
	items := make([]eventView, 0, limit+1)
	err := s.app.AsOrg(r.Context(), actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), "SELECT "+eventColumns+" FROM waf.events WHERE "+c.sql()+" ORDER BY at DESC, id DESC LIMIT "+strconv.Itoa(limit+1), c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanEvent(rows)
			if err != nil {
				return err
			}
			items = append(items, e)
		}
		return rows.Err()
	})
	if err != nil {
		unavailable(w)
		return
	}
	var next *int64
	if len(items) > limit {
		items = items[:limit]
		next = &items[limit-1].ID
	}
	core.JSON(w, http.StatusOK, map[string]any{"items": items, "next_before": next})
}

type routeTotal struct {
	RouteID string `json:"route_id"`
	Total   int64  `json:"total"`
	Blocked int64  `json:"blocked"`
}

type summaryView struct {
	Window      string           `json:"window"`
	From        time.Time        `json:"from"`
	To          time.Time        `json:"to"`
	Total       int64            `json:"total"`
	ByAction    map[string]int64 `json:"by_action"`
	ByOrigin    map[string]int64 `json:"by_origin"`
	TopRoutes   []routeTotal     `json:"top_routes"`
	GeneratedAt time.Time        `json:"generated_at"`
	Cached      bool             `json:"cached"`
}

var windows = map[string]time.Duration{"15m": 15 * time.Minute, "1h": time.Hour, "24h": 24 * time.Hour}

func (s *service) summary(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	q := r.URL.Query()
	window := q.Get("window")
	span, ok := windows[window]
	if !ok {
		core.Fail(w, http.StatusBadRequest, "WINDOW_INVALID")
		return
	}
	c, environment, ok := scoped(actor, q.Get("environment"))
	if !ok {
		core.Fail(w, http.StatusBadRequest, "FILTER_INVALID")
		return
	}
	now := s.app.Now().UTC()
	key := cacheKey{org: actor.OrgID, environment: environment, window: window}
	if view, hit := s.cache.get(key, now); hit {
		view.Cached = true
		core.JSON(w, http.StatusOK, view)
		return
	}
	view := summaryView{Window: window, From: now.Add(-span), To: now, ByAction: map[string]int64{"allow": 0, "block": 0, "rate_limit": 0}, ByOrigin: map[string]int64{}, TopRoutes: []routeTotal{}, GeneratedAt: now}
	c.add("at >= ?::timestamptz", view.From)
	c.add("at <= ?::timestamptz", view.To)
	err := s.app.AsOrg(r.Context(), actor, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), "SELECT action, count(*) FROM waf.events WHERE "+c.sql()+" GROUP BY action", c.args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var name string
			var count int64
			if err := rows.Scan(&name, &count); err != nil {
				rows.Close()
				return err
			}
			view.ByAction[name] = count
			view.Total += count
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(r.Context(), "SELECT origin, count(*) FROM waf.events WHERE "+c.sql()+" GROUP BY origin ORDER BY 2 DESC, 1 LIMIT 20", c.args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var name string
			var count int64
			if err := rows.Scan(&name, &count); err != nil {
				rows.Close()
				return err
			}
			view.ByOrigin[name] = count
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(r.Context(), "SELECT route_id, count(*), count(*) FILTER (WHERE action = 'block') FROM waf.events WHERE "+c.sql()+" GROUP BY route_id ORDER BY 2 DESC, 1 LIMIT 10", c.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var route routeTotal
			if err := rows.Scan(&route.RouteID, &route.Total, &route.Blocked); err != nil {
				return err
			}
			view.TopRoutes = append(view.TopRoutes, route)
		}
		return rows.Err()
	})
	if err != nil {
		unavailable(w)
		return
	}
	s.cache.put(key, view, now)
	core.JSON(w, http.StatusOK, view)
}
