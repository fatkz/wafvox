//go:build analyticsload

package usage

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type loadStatement struct {
	sql  string
	args []any
}

type loadTracer struct {
	mu      sync.Mutex
	enabled bool
	seen    []loadStatement
}

func (l *loadTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.enabled && !strings.Contains(data.SQL, "set_config") {
		l.seen = append(l.seen, loadStatement{sql: data.SQL, args: data.Args})
	}
	return ctx
}

func (l *loadTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (l *loadTracer) capture(run func()) []loadStatement {
	l.mu.Lock()
	l.enabled, l.seen = true, nil
	l.mu.Unlock()
	run()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.enabled = false
	return l.seen
}

func loadApp(t *testing.T, tracer *loadTracer) *core.App {
	t.Helper()
	password, err := os.ReadFile(filepath.Join(os.Getenv("SECRETS_DIR"), "app_password"))
	if err != nil {
		t.Fatalf("the application secret is needed: %v", err)
	}
	cfg, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Database = os.Getenv("PGHOST"), 5432, os.Getenv("PGDATABASE")
	cfg.ConnConfig.User, cfg.ConnConfig.Password = "waf_app", strings.TrimSpace(string(password))
	cfg.ConnConfig.TLSConfig, cfg.ConnConfig.Fallbacks, cfg.ConnConfig.Tracer = nil, nil, tracer
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	app, err := core.New(pool, core.Config{PublicURL: coretest.PublicURL, Origins: []string{coretest.PanelOrigin}, Product: "wafvox", MFAKey: bytes.Repeat([]byte{42}, 32)}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return app
}

var loadPlanLine = []string{"Scan", "Aggregate", "Sort Method", "Execution Time", "Planning Time", "Buffers: shared", "Join", "Window", "Limit"}

func loadPlans(t *testing.T, app *core.App, org string, name string, statements []loadStatement) []string {
	t.Helper()
	out := []string{"== " + name}
	ctx := context.Background()
	for _, statement := range statements {
		head := strings.ToUpper(strings.TrimSpace(statement.sql))
		if !strings.HasPrefix(head, "SELECT") && !strings.HasPrefix(head, "WITH") {
			continue
		}
		lines := []string{}
		err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) "+statement.sql, statement.args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					return err
				}
				for _, key := range loadPlanLine {
					if strings.Contains(line, key) {
						if len(line) > 200 {
							line = line[:200] + "…"
						}
						lines = append(lines, line)
						break
					}
				}
			}
			return rows.Err()
		})
		if err != nil {
			t.Fatalf("explain %s: %v", name, err)
		}
		query := strings.Join(strings.Fields(statement.sql), " ")
		if len(query) > 160 {
			query = query[:160] + "…"
		}
		out = append(out, "-- "+query)
		out = append(out, lines...)
	}
	return out
}

type loadOrg struct {
	name   string
	tenant coretest.Tenant
	site   coretest.Site
	agent  string
}

func loadExec(t *testing.T, app *core.App, org, statement string, args ...any) {
	t.Helper()
	ctx := context.Background()
	err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, statement, args...)
		return err
	})
	if err != nil {
		t.Fatalf("seeding failed: %v", err)
	}
}

const loadCells = "(SELECT array_agg(CASE WHEN i = 4 THEN x - x / 10 WHEN i = 6 THEN x / 10 ELSE 0 END ORDER BY i) FROM generate_series(1, 33) i)"

func loadMinutes(t *testing.T, app *core.App, org loadOrg, end time.Time, minutes int) {
	t.Helper()
	loadExec(t, app, org.tenant.OrgID, `INSERT INTO waf.usage_site_minutes (org_id, site_id, minute, records, allowed, observed, blocked_validation, blocked_security, blocked_policy,
			blocked_restriction, unavailable, forwarded, decisions, engine_cells, engine_sum_ns, total_cells, total_sum_ns, upstream_cells, upstream_sum_ns)
		SELECT $1::uuid, $2::uuid, $3::timestamptz - make_interval(mins => g + 1), 1, s.x - s.x / 5, g % 5, g % 7, g % 3, g % 2, g % 13 / 12, g % 17 / 16, s.x - s.x / 5, s.x,
			`+strings.ReplaceAll(loadCells, "x", "s.x")+`, s.x * 400000, `+strings.ReplaceAll(loadCells, "x", "s.x")+`, s.x * 9000000, `+strings.ReplaceAll(loadCells, "x", "s.x")+`, s.x * 8000000
		FROM generate_series(0, $4::int - 1) g, LATERAL (SELECT 100 + g % 50 AS x) s`, org.tenant.OrgID, org.site.SiteID, end, minutes)
}

func loadRoutes(t *testing.T, app *core.App, org loadOrg, end time.Time, minutes, routes int) {
	t.Helper()
	loadExec(t, app, org.tenant.OrgID, `INSERT INTO waf.usage_route_minutes (org_id, site_id, minute, route_id, allowed, observed, blocked_validation, blocked_security, blocked_policy,
			blocked_restriction, unavailable, forwarded)
		SELECT $1::uuid, $2::uuid, $3::timestamptz - make_interval(mins => g + 1), 'route-' || r, 2 + (g + r) % 3, (g + r) % 2, (g * r) % 3 / 2, (g + r) % 5 / 4, 0, 0, 0, 2 + (g + r) % 3
		FROM generate_series(0, $4::int - 1) g, generate_series(1, $5::int) r`, org.tenant.OrgID, org.site.SiteID, end, minutes, routes)
}

func loadEvents(t *testing.T, app *core.App, org loadOrg, end time.Time, count int, span time.Duration) {
	t.Helper()
	loadExec(t, app, org.tenant.OrgID, `INSERT INTO waf.events (org_id, environment_id, site_id, agent_id, request_id, decision_id, route_id, policy_version, mode, action, would_action, origin,
			severity, reason_code, rule_id, http_status, client_address, at)
		SELECT $1::uuid, $2::uuid, $3::uuid, $4::uuid, 'req_load_' || lpad(g::text, 9, '0'), 'dec_load_' || lpad(g::text, 9, '0'), 'route-' || k.route, 'rev-1', 'enforce',
			CASE WHEN g % 10 = 0 THEN 'allow' WHEN g % 10 = 1 THEN 'rate_limit' ELSE 'block' END, 'block',
			(ARRAY['security', 'security', 'validation', 'validation', 'validation', 'policy', 'active_restriction'])[1 + k.kind], 'HIGH',
			(ARRAY['SECURITY_XSS', 'SECURITY_SQLI', 'PAGE_RANGE', 'Q_TYPE', 'BODY_REQUIRED', 'ROUTE_UNKNOWN', 'RESTRICTION_ACTIVE'])[1 + k.kind],
			(ARRAY['crs-941100', 'crs-942100', 'page-range-v1', 'q-type-v1', 'body-required-v1', '', ''])[1 + k.kind],
			403, ('10.' || (k.source / 250) || '.' || (k.source % 250) || '.1')::inet, $5::timestamptz - make_interval(secs => (g::double precision * $6::double precision / $7::double precision))
		FROM generate_series(1, $7::int) g,
			LATERAL (SELECT 1 + g % 50 AS route, (g % 50 + g % 3) % 7 AS kind, floor(2000 * power(((g::bigint * 7919) % 10007)::double precision / 10007, 3))::int AS source) k`,
		org.tenant.OrgID, org.site.EnvironmentID, org.site.SiteID, org.agent, end, span.Seconds(), count)
}

func loadAnalyze(t *testing.T) {
	t.Helper()
	password, err := os.ReadFile(filepath.Join(os.Getenv("SECRETS_DIR"), "owner_password"))
	if err != nil {
		t.Fatalf("the owner secret is needed to analyse the seeded tables: %v", err)
	}
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = os.Getenv("PGHOST"), 5432, os.Getenv("PGDATABASE"), "waf_owner", strings.TrimSpace(string(password))
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("owner connection: %v", err)
	}
	defer conn.Close(context.Background())
	for _, table := range loadTables {
		if _, err := conn.Exec(context.Background(), "VACUUM ANALYZE "+table); err != nil {
			t.Fatalf("analyse %s: %v", table, err)
		}
	}
}

var loadTables = []string{"waf.usage_site_minutes", "waf.usage_route_minutes", "waf.events", "waf.usage_site_hours", "waf.usage_route_hours", "waf.refusal_hours", "waf.refusal_source_hours"}

type loadCase struct {
	name    string
	path    string
	most    time.Duration
	tabular bool
}

type loadResult struct {
	name          string
	p50, p95, max time.Duration
	most          time.Duration
}

func loadMeasure(t *testing.T, mux *http.ServeMux, org string, item loadCase, rounds int) loadResult {
	t.Helper()
	took := make([]time.Duration, 0, rounds)
	for range rounds + 1 {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+org+"/analytics"+item.path, nil)
		request.Header.Set("X-Test-Org", org)
		request.Header.Set("X-Test-Role", core.RoleOwner)
		recorder := httptest.NewRecorder()
		started := time.Now()
		mux.ServeHTTP(recorder, request)
		elapsed := time.Since(started)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", item.name, recorder.Code, recorder.Body.String())
		}
		took = append(took, elapsed)
	}
	took = took[1:]
	sort.Slice(took, func(i, j int) bool { return took[i] < took[j] })
	at := func(q float64) time.Duration { return took[int(q*float64(len(took)-1)+0.5)] }
	return loadResult{name: item.name, p50: at(0.5), p95: at(0.95), max: took[len(took)-1], most: item.most}
}

func loadCases(end time.Time) []loadCase {
	spans := []struct {
		name string
		span time.Duration
	}{{"1h", time.Hour}, {"24h", 24 * time.Hour}, {"7d", 7 * Day}, {"30d", 30 * Day}}
	target := func(span time.Duration) time.Duration {
		if span > 7*Day {
			return 400 * time.Millisecond
		}
		return 150 * time.Millisecond
	}
	out := []loadCase{}
	for _, item := range spans {
		window := "?" + between(end.Add(-item.span), end)
		for _, dimension := range []string{DimensionRoute, DimensionSite, DimensionOutcome} {
			out = append(out, loadCase{name: "breakdown " + dimension + " " + item.name, path: "/breakdown" + window + "&dimension=" + dimension, most: target(item.span)})
		}
		steps := []string{StepHour, StepDay}
		if item.span <= Day {
			steps = append([]string{StepMinute}, steps...)
		}
		for _, step := range steps {
			out = append(out, loadCase{name: "series " + step + " compare " + item.name, path: "/series" + window + "&compare=true&step=" + step, most: target(item.span)})
		}
		for _, table := range []string{RefusalsByReason, RefusalsByFamily, RefusalsByRoute, RefusalsBySource} {
			out = append(out, loadCase{name: "refusals " + table + " " + item.name, path: "/refusals/" + table + window, most: target(item.span)})
		}
	}
	week := "?" + between(end.Add(-7*Day), end)
	out = append(out,
		loadCase{name: "csv breakdown route 7d", path: "/breakdown" + week + "&dimension=route&limit=500&format=csv", most: 150 * time.Millisecond, tabular: true},
		loadCase{name: "csv refusals source 7d", path: "/refusals/source" + week + "&limit=100&format=csv", most: 150 * time.Millisecond, tabular: true},
		loadCase{name: "csv refusals family 30d", path: "/refusals/family" + "?" + between(end.Add(-30*Day), end) + "&format=csv", most: 400 * time.Millisecond, tabular: true},
	)
	return out
}

func TestAnalyticsLoad(t *testing.T) {
	tracer := &loadTracer{}
	app := loadApp(t, tracer)
	end := time.Now().UTC().Truncate(time.Minute)
	orgs := []loadOrg{}
	for _, name := range []string{"large", "medium", "small"} {
		tenant := coretest.NewTenant(t, app)
		site := coretest.NewSite(t, app, tenant, name+".example.com")
		agent := coretest.NewAgent(t, app, tenant, site)
		orgs = append(orgs, loadOrg{name: name, tenant: tenant, site: site, agent: agent.AgentID})
	}
	large, medium, small := orgs[0], orgs[1], orgs[2]
	started := time.Now()
	loadMinutes(t, app, large, end, 30*24*60)
	loadRoutes(t, app, large, end, 7*24*60, 50)
	loadEvents(t, app, large, end, 200000, 7*Day)
	loadMinutes(t, app, medium, end, 7*24*60)
	loadRoutes(t, app, medium, end, 24*60, 20)
	loadEvents(t, app, medium, end, 20000, 7*Day)
	loadMinutes(t, app, small, end, 24*60)
	loadRoutes(t, app, small, end, 24*60, 3)
	loadEvents(t, app, small, end, 500, Day)
	loadAnalyze(t)
	seeded := time.Since(started)
	svc, err := New(Deps{Store: NewPostgres(app), Now: func() time.Time { return end.Add(30 * time.Second) }})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc.Register(mux, nil, testGate{})
	report := []string{fmt.Sprintf("dataset: large org 43200 site minute rows (30 days), 504000 route minute rows (50 routes, 7 days), 200000 events (7 days, each route drawing from 3 of 7 reasons, client addresses from a pool of 2000 with a cubic skew towards a few heavy sources); medium org 10080 site minute rows, 28800 route minute rows, 20000 events; small org 1440 site minute rows, 4320 route minute rows, 500 events; seeded in %s", seeded.Round(time.Millisecond))}
	failures := []string{}
	for _, org := range []loadOrg{large, small} {
		for _, item := range loadCases(end) {
			if only := os.Getenv("WAF_ANALYTICS_LOAD_ONLY"); only != "" && !strings.Contains(item.name, only) {
				continue
			}
			result := loadMeasure(t, mux, org.tenant.OrgID, item, 20)
			line := fmt.Sprintf("%-7s %-34s p50 %7.1f ms  p95 %7.1f ms  max %7.1f ms  target p95 <= %d ms", org.name, result.name,
				float64(result.p50.Microseconds())/1000, float64(result.p95.Microseconds())/1000, float64(result.max.Microseconds())/1000, result.most.Milliseconds())
			report = append(report, line)
			if result.p95 > result.most {
				failures = append(failures, line)
			}
		}
	}
	if path := os.Getenv("WAF_ANALYTICS_PLANS"); path != "" {
		plans := []string{"EXPLAIN (ANALYZE, BUFFERS) key lines on the large organisation, PostgreSQL on the host"}
		for _, item := range loadCases(end) {
			if !strings.HasSuffix(item.name, "7d") && !strings.HasSuffix(item.name, "30d") {
				continue
			}
			statements := tracer.capture(func() { loadMeasure(t, mux, large.tenant.OrgID, item, 1) })
			plans = append(plans, loadPlans(t, app, large.tenant.OrgID, item.name, statements)...)
		}
		if err := os.WriteFile(path, []byte(strings.Join(plans, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	text := strings.Join(report, "\n") + "\n"
	t.Log("\n" + text)
	if path := os.Getenv("WAF_ANALYTICS_LOAD_REPORT"); path != "" {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if len(failures) > 0 {
		t.Fatalf("queries above their target:\n%s", strings.Join(failures, "\n"))
	}
}
