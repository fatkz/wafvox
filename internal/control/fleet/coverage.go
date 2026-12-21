package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/agentcmd/probe"
	"wafcore/internal/control/core"
)

const coverageWindow = 24 * time.Hour

type sourceView struct {
	Entry     string `json:"entry"`
	AgentID   string `json:"agent_id"`
	AgentName string `json:"agent_name"`
	Requests  int64  `json:"requests"`
}

type routeView struct {
	ID        string `json:"id"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Mode      string `json:"mode"`
	Stream    string `json:"stream"`
	Requests  int64  `json:"requests"`
	Inspected bool   `json:"inspected"`
}

type routeCounts struct {
	Defined     int         `json:"defined"`
	WithTraffic int         `json:"with_traffic"`
	NoTraffic   int         `json:"without_traffic"`
	Streamed    int         `json:"streamed_uninspected"`
	Items       []routeView `json:"items"`
}

type unseenView struct {
	Reason   string   `json:"reason"`
	Declared bool     `json:"declared"`
	Measured bool     `json:"measured"`
	Source   string   `json:"source"`
	Evidence []string `json:"evidence"`
}

type coverageView struct {
	SiteID        string           `json:"site_id"`
	WindowHours   int              `json:"window_hours"`
	From          string           `json:"from"`
	To            string           `json:"to"`
	PolicyVersion *string          `json:"policy_version"`
	Sources       []sourceView     `json:"sources"`
	Entries       map[string]int64 `json:"entries"`
	Routes        routeCounts      `json:"routes"`
	Unseen        []unseenView     `json:"unseen"`
	MeasuredAt    *string          `json:"measured_at"`
}

func activeRoutes(ctx context.Context, tx pgx.Tx, siteID string) (*string, []routeView, error) {
	var label *string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT v.label, v.bundle FROM waf.policy_rollout r JOIN waf.policy_versions v ON v.id = r.active_version AND v.org_id = r.org_id WHERE r.site_id = $1`, siteID).Scan(&label, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, []routeView{}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var bundle struct {
		Routes []struct {
			ID     string `json:"id"`
			Method string `json:"method"`
			Path   string `json:"path"`
			Mode   string `json:"mode"`
			Stream string `json:"stream"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, nil, err
	}
	out := make([]routeView, 0, len(bundle.Routes))
	for _, route := range bundle.Routes {
		out = append(out, routeView{ID: route.ID, Method: route.Method, Path: route.Path, Mode: route.Mode, Stream: route.Stream, Inspected: route.Stream == ""})
	}
	return label, out, nil
}

func (c *connections) coverage(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	now := c.app.Now().UTC()
	from := now.Add(-coverageWindow).Truncate(time.Hour)
	out := coverageView{SiteID: id, WindowHours: int(coverageWindow / time.Hour), From: stamp(from), To: stamp(now), Sources: []sourceView{}, Entries: map[string]int64{}, Unseen: []unseenView{}}
	err := c.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		site, err := findEntrySite(ctx, tx, actor, id, false)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT h.entry, h.agent_id::text, coalesce(g.name, ''), sum(h.requests)::bigint
			FROM waf.entry_traffic_hours h LEFT JOIN waf.agents g ON g.id = h.agent_id AND g.org_id = h.org_id
			WHERE h.site_id = $1 AND h.hour >= $2 GROUP BY h.entry, h.agent_id, g.name ORDER BY h.entry, g.name, h.agent_id`, id, from)
		if err != nil {
			return err
		}
		for rows.Next() {
			var item sourceView
			if err := rows.Scan(&item.Entry, &item.AgentID, &item.AgentName, &item.Requests); err != nil {
				rows.Close()
				return err
			}
			out.Sources = append(out.Sources, item)
			out.Entries[item.Entry] += item.Requests
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		label, routes, err := activeRoutes(ctx, tx, id)
		if err != nil {
			return err
		}
		out.PolicyVersion = label
		counts := map[string]int64{}
		traffic, err := tx.Query(ctx, `SELECT h.route_id, sum(h.allowed + h.observed + h.blocked_validation + h.blocked_security + h.blocked_policy + h.blocked_restriction + h.unavailable)::bigint
			FROM waf.usage_route_hours h WHERE h.site_id = $1 AND h.hour >= $2 GROUP BY h.route_id`, id, from)
		if err != nil {
			return err
		}
		for traffic.Next() {
			route, total := "", int64(0)
			if err := traffic.Scan(&route, &total); err != nil {
				traffic.Close()
				return err
			}
			counts[route] = total
		}
		traffic.Close()
		if err := traffic.Err(); err != nil {
			return err
		}
		out.Routes.Items = routes
		for index := range out.Routes.Items {
			item := &out.Routes.Items[index]
			item.Requests = counts[item.ID]
			out.Routes.Defined++
			if item.Requests > 0 {
				out.Routes.WithTraffic++
			} else {
				out.Routes.NoTraffic++
			}
			if !item.Inspected {
				out.Routes.Streamed++
			}
		}
		settings, err := loadSettings(ctx, tx, site)
		if err != nil {
			return err
		}
		measured := map[string]bool{}
		evidence := map[string][]string{}
		var raw []byte
		var finished *time.Time
		err = tx.QueryRow(ctx, "SELECT t.result, t.finished_at FROM waf.connection_tests t WHERE t.site_id = $1 AND t.result IS NOT NULL ORDER BY t.created_at DESC, t.id DESC LIMIT 1", id).Scan(&raw, &finished)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if len(raw) > 0 {
			var result struct {
				Measured map[string]bool     `json:"measured"`
				Evidence map[string][]string `json:"evidence"`
			}
			if err := json.Unmarshal(raw, &result); err != nil {
				return err
			}
			measured, evidence = result.Measured, result.Evidence
			out.MeasuredAt = stampOptional(finished)
		}
		for _, reason := range unseenReasons {
			item := unseenView{Reason: reason, Declared: slices.Contains(settings.Declared, reason), Measured: measured[reason], Source: "none", Evidence: []string{}}
			item.Evidence = append(item.Evidence, evidence[reason]...)
			switch {
			case item.Declared && item.Measured:
				item.Source = "declared_and_measured"
			case item.Declared:
				item.Source = "declared"
			case item.Measured:
				item.Source = "measured"
			}
			out.Unseen = append(out.Unseen, item)
		}
		return nil
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (c *connections) arrive(w http.ResponseWriter, r *http.Request, identity *core.AgentIdentity) {
	allowed, err := c.app.Attempt(r.Context(), "connection-arrival:"+identity.AgentID, arrivalWindow, arrivalLimit)
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
		return
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, "ARRIVAL_RATE_LIMITED")
		return
	}
	var in probe.Arrival
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Token == "" || len(in.Token) > probe.MaxToken || !slices.Contains(probe.Entries, in.Entry) || len(in.Markers) > 16 || len(in.RequestID) > 64 ||
		len(in.ReasonCode) > 100 || len(in.RuleID) > 100 || len(in.RouteID) > 100 || len(in.PolicyVersion) > 100 || len(in.Applied) > 20 || len(in.Action) > 20 || len(in.WouldAction) > 20 || len(in.Mode) > 20 {
		core.Fail(w, http.StatusBadRequest, "ARRIVAL_INVALID")
		return
	}
	for _, marker := range in.Markers {
		if len(marker) > 40 {
			core.Fail(w, http.StatusBadRequest, "ARRIVAL_INVALID")
			return
		}
	}
	ctx := r.Context()
	digest := probe.Hash(in.Token)
	in.Token = ""
	err = c.app.AsAgent(ctx, identity, func(tx pgx.Tx) error {
		siteID, state := "", ""
		var arrivedAt *time.Time
		var expires time.Time
		err := tx.QueryRow(ctx, `SELECT p.site_id::text, p.arrived_at, t.state, t.expires_at
			FROM waf.connection_probes p JOIN waf.connection_tests t ON t.id = p.test_id AND t.org_id = p.org_id
			WHERE p.token_hash = $1 FOR UPDATE OF p`, digest).Scan(&siteID, &arrivedAt, &state, &expires)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && siteID != identity.SiteID {
			return reject(http.StatusNotFound, "PROBE_UNKNOWN")
		}
		if err != nil {
			return err
		}
		now := c.app.Now()
		if arrivedAt != nil {
			return reject(http.StatusConflict, "PROBE_USED")
		}
		if state != testRunning || !expires.After(now) {
			return reject(http.StatusConflict, "PROBE_EXPIRED")
		}
		encoded, err := json.Marshal(in)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE waf.connection_probes SET arrived_at = $2, agent_id = $3, arrival = $4 WHERE token_hash = $1 AND arrived_at IS NULL", digest, now, identity.AgentID, encoded)
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, map[string]bool{"recorded": true})
}

func (c *connections) traffic(w http.ResponseWriter, r *http.Request, identity *core.AgentIdentity) {
	allowed, err := c.app.Attempt(r.Context(), "connection-traffic:"+identity.AgentID, trafficWindow, trafficLimit)
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
		return
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, "TRAFFIC_RATE_LIMITED")
		return
	}
	var in struct {
		Epoch  string            `json:"epoch"`
		Counts map[string]uint64 `json:"counts"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Epoch == "" || len(in.Epoch) > 64 || len(in.Counts) > len(probe.Entries) {
		core.Fail(w, http.StatusBadRequest, "TRAFFIC_INVALID")
		return
	}
	for entry, value := range in.Counts {
		if !slices.Contains(probe.Entries, entry) || value > maxEntryCount {
			core.Fail(w, http.StatusBadRequest, "TRAFFIC_INVALID")
			return
		}
	}
	ctx := r.Context()
	err = c.app.AsAgent(ctx, identity, func(tx pgx.Tx) error {
		now := c.app.Now()
		previous := map[string]uint64{}
		epoch := ""
		var raw []byte
		err := tx.QueryRow(ctx, "SELECT c.epoch, c.counts FROM waf.entry_traffic_cursors c WHERE c.agent_id = $1 FOR UPDATE", identity.AgentID).Scan(&epoch, &raw)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil && epoch == in.Epoch {
			if err := json.Unmarshal(raw, &previous); err != nil {
				previous = map[string]uint64{}
			}
		}
		hour := now.UTC().Truncate(time.Hour)
		for entry, value := range in.Counts {
			delta := value
			if before, known := previous[entry]; known {
				if value < before {
					continue
				}
				delta = value - before
			}
			if delta == 0 {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO waf.entry_traffic_hours (org_id, site_id, hour, agent_id, entry, requests) VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (org_id, site_id, hour, agent_id, entry) DO UPDATE SET requests = waf.entry_traffic_hours.requests + EXCLUDED.requests`,
				identity.OrgID, identity.SiteID, hour, identity.AgentID, entry, int64(delta)); err != nil {
				return err
			}
		}
		encoded, err := json.Marshal(in.Counts)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO waf.entry_traffic_cursors (agent_id, org_id, epoch, counts, updated_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (agent_id) DO UPDATE SET epoch = EXCLUDED.epoch, counts = EXCLUDED.counts, updated_at = EXCLUDED.updated_at`, identity.AgentID, identity.OrgID, in.Epoch, encoded, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM waf.entry_traffic_hours WHERE site_id = $1 AND hour < $2", identity.SiteID, now.Add(-trafficRetention))
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, map[string]bool{"recorded": true})
}
