package fleet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/agentcmd/probe"
	"wafcore/internal/control/core"
)

const (
	probeLifetime    = 60 * time.Second
	testLifetime     = 90 * time.Second
	defaultSettle    = 4 * time.Second
	testWindow       = 10 * time.Minute
	testLimit        = 30
	arrivalWindow    = time.Minute
	arrivalLimit     = 60
	trafficWindow    = time.Minute
	trafficLimit     = 12
	trafficRetention = 8 * 24 * time.Hour
	maxEntryCount    = uint64(1) << 62

	testRunning = "running"
	testPassed  = "passed"
	testFailed  = "failed"

	reasonEdgeCache      = "edge_cache"
	reasonStaticFiles    = "static_files"
	reasonCDN            = "cdn"
	reasonProxyRefusals  = "proxy_refusals"
	defaultProbeMedia    = "application/json"
	codeProbeUnavailable = "PROBE_UNAVAILABLE"
)

var unseenReasons = []string{reasonEdgeCache, reasonStaticFiles, reasonCDN, reasonProxyRefusals}

type ConnectionDeps struct {
	Signer ed25519.PrivateKey
	Settle time.Duration
}

type connections struct {
	app    *core.App
	signer ed25519.PrivateKey
	settle time.Duration
}

func RegisterConnection(mux *http.ServeMux, agentMux *http.ServeMux, app *core.App, deps ConnectionDeps) {
	c := &connections{app: app, signer: deps.Signer, settle: deps.Settle}
	if c.settle <= 0 {
		c.settle = defaultSettle
	}
	if mux != nil {
		const base = "/api/v1/orgs/{org}/sites/{site}"
		mux.HandleFunc("GET "+base+"/connection", app.Org(core.ProjectRead, c.show))
		mux.HandleFunc("PUT "+base+"/connection", app.Org(core.ProjectWrite, c.configure))
		mux.HandleFunc("POST "+base+"/connection-tests", app.Org(core.SiteVerify, c.start))
		mux.HandleFunc("GET "+base+"/connection-tests/{test}", app.Org(core.ProjectRead, c.read))
		mux.HandleFunc("GET "+base+"/coverage", app.Org(core.ProjectRead, c.coverage))
	}
	if agentMux != nil {
		agentMux.HandleFunc("POST /agent/v1/connection/arrivals", app.Agent(c.arrive))
		agentMux.HandleFunc("POST /agent/v1/connection/traffic", app.Agent(c.traffic))
	}
}

type entrySite struct {
	id        string
	hostname  string
	profile   string
	originURL string
	kind      string
	port      int
	verified  bool
	proven    bool
}

func (s entrySite) entry() string {
	return net.JoinHostPort(s.hostname, strconv.Itoa(s.port))
}

func (s entrySite) originHost() string {
	target, err := url.Parse(s.originURL)
	if err != nil {
		return ""
	}
	return target.Hostname()
}

func findEntrySite(ctx context.Context, tx pgx.Tx, actor *core.Actor, id string, lock bool) (entrySite, error) {
	query := `SELECT s.hostname, s.profile, s.origin_url, e.kind, s.listener_port, s.verified_at IS NOT NULL, s.enforcement_ready
		FROM waf.sites s JOIN waf.environments e ON e.id = s.environment_id AND e.org_id = s.org_id
		WHERE s.id = $1 AND ($2 = '' OR s.environment_id = nullif($2, '')::uuid)`
	if lock {
		query += " FOR NO KEY UPDATE OF s"
	}
	out := entrySite{id: id}
	err := tx.QueryRow(ctx, query, id, actor.Environment).Scan(&out.hostname, &out.profile, &out.originURL, &out.kind, &out.port, &out.verified, &out.proven)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, reject(http.StatusNotFound, "SITE_UNKNOWN")
	}
	return out, err
}

type connectionSettings struct {
	ListenerPort     int      `json:"listener_port"`
	ProbePath        string   `json:"probe_path"`
	ProbeContentType string   `json:"probe_content_type"`
	ProbeBody        string   `json:"probe_body"`
	CounterURL       string   `json:"counter_url"`
	Declared         []string `json:"declared"`
	UpdatedAt        *string  `json:"updated_at"`
}

func loadSettings(ctx context.Context, tx pgx.Tx, site entrySite) (connectionSettings, error) {
	out := connectionSettings{ListenerPort: site.port, ProbeContentType: defaultProbeMedia, Declared: []string{}}
	var updated time.Time
	var declared []string
	err := tx.QueryRow(ctx, "SELECT c.probe_path, c.probe_content_type, c.probe_body, c.counter_url, c.declared, c.updated_at FROM waf.site_connection c WHERE c.site_id = $1", site.id).
		Scan(&out.ProbePath, &out.ProbeContentType, &out.ProbeBody, &out.CounterURL, &declared, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.Declared = append(out.Declared, declared...)
	out.UpdatedAt = stampOptional(&updated)
	return out, nil
}

type readiness struct {
	Ready      bool `json:"ready"`
	Connection bool `json:"connection"`
	Connectors bool `json:"connectors"`
	Count      int  `json:"connector_count"`
	Required   bool `json:"required"`
}

func loadReadiness(ctx context.Context, tx pgx.Tx, site entrySite) (readiness, error) {
	out := readiness{Connection: site.proven, Required: site.kind == "production"}
	err := tx.QueryRow(ctx, "SELECT waf.site_connectors_ready($1), (SELECT count(*) FROM waf.connectors c WHERE c.site_id = $1 AND c.state IN ('draft', 'active'))", site.id).Scan(&out.Connectors, &out.Count)
	out.Ready = out.Connection && out.Connectors
	return out, err
}

type originEvidence struct {
	Kind      string `json:"kind"`
	Expected  int64  `json:"expected_delta"`
	Delta     *int64 `json:"delta"`
	Forwarded *bool  `json:"forwarded"`
	OK        bool   `json:"ok"`
}

type requestEvidence struct {
	Kind          string         `json:"kind"`
	Sent          bool           `json:"sent"`
	Arrived       bool           `json:"arrived"`
	AgentID       string         `json:"agent_id"`
	AgentName     string         `json:"agent_name"`
	Entry         string         `json:"entry"`
	BodyIntact    bool           `json:"body_intact"`
	Applied       string         `json:"applied"`
	Action        string         `json:"action"`
	WouldAction   string         `json:"would_action"`
	ReasonCode    string         `json:"reason_code"`
	RuleID        string         `json:"rule_id"`
	RouteID       string         `json:"route_id"`
	Mode          string         `json:"mode"`
	PolicyVersion string         `json:"policy_version"`
	AgentStatus   int            `json:"agent_status"`
	ClientStatus  int            `json:"client_status"`
	ClientCode    string         `json:"client_code"`
	RequestID     string         `json:"request_id"`
	Origin        originEvidence `json:"origin"`
	Problems      []string       `json:"problems"`
	Passed        bool           `json:"passed"`
	seen          []string
	answered      []string
}

type testResult struct {
	Entry    string            `json:"entry"`
	Dialed   string            `json:"dialed"`
	Counter  string            `json:"counter"`
	Requests []requestEvidence `json:"requests"`
	Measured map[string]bool   `json:"measured"`
	Evidence map[string]any    `json:"evidence"`
}

type arrived struct {
	agentID   string
	agentName string
	arrival   probe.Arrival
}

const (
	originCounter = "counter"
	originForward = "forward_record"

	problemNotArrived      = "NOT_ARRIVED"
	problemBodyAltered     = "BODY_ALTERED"
	problemPolicyInactive  = "POLICY_NOT_ACTIVE"
	problemNotAllowed      = "DECISION_NOT_ALLOWED"
	problemNotRefused      = "DECISION_NOT_REFUSED"
	problemClientMismatch  = "CLIENT_STATUS_MISMATCH"
	problemCounterUnread   = "ORIGIN_COUNTER_UNREADABLE"
	problemCounterSame     = "ORIGIN_COUNTER_UNCHANGED"
	problemCounterOdd      = "ORIGIN_COUNTER_UNEXPECTED"
	problemCounterMoved    = "ORIGIN_COUNTER_MOVED"
	problemOriginUnreached = "ORIGIN_NOT_REACHED"
	problemOriginReached   = "ORIGIN_REACHED"
)

func judge(kind string, seen probe.Seen, found *arrived, counter bool, counterRead bool) requestEvidence {
	out := requestEvidence{Kind: kind, Sent: seen.Error == "", ClientStatus: seen.Status, ClientCode: seen.Code, Problems: []string{}, answered: seen.Markers}
	expected := int64(0)
	if kind == probe.KindAllow {
		expected = 1
	}
	out.Origin = originEvidence{Kind: originForward, Expected: expected}
	if counter {
		out.Origin.Kind = originCounter
	}
	if !out.Sent {
		out.Problems = append(out.Problems, seen.Error)
		return out
	}
	if found == nil {
		out.Problems = append(out.Problems, problemNotArrived)
	} else {
		a := found.arrival
		out.Arrived, out.AgentID, out.AgentName, out.Entry, out.BodyIntact = true, found.agentID, found.agentName, a.Entry, a.BodyIntact
		out.Applied, out.Action, out.WouldAction, out.ReasonCode, out.RuleID = a.Applied, a.Action, a.WouldAction, a.ReasonCode, a.RuleID
		out.RouteID, out.Mode, out.PolicyVersion, out.AgentStatus, out.RequestID, out.seen = a.RouteID, a.Mode, a.PolicyVersion, a.Status, a.RequestID, a.Markers
		if !a.BodyIntact {
			out.Problems = append(out.Problems, problemBodyAltered)
		}
		switch {
		case kind == probe.KindAllow && a.Applied == "" && a.Status == http.StatusServiceUnavailable:
			out.Problems = append(out.Problems, problemPolicyInactive)
		case kind == probe.KindAllow && a.Applied != "allow":
			out.Problems = append(out.Problems, problemNotAllowed)
		case kind == probe.KindRefuse && (a.Applied != "block" || a.ReasonCode != probe.ReasonRefused):
			out.Problems = append(out.Problems, problemNotRefused)
		}
		if seen.Status != a.Status || kind == probe.KindRefuse && seen.Code != probe.ReasonRefused {
			out.Problems = append(out.Problems, problemClientMismatch)
		}
	}
	switch {
	case counter && (!counterRead || seen.CounterBefore == nil || seen.CounterAfter == nil):
		out.Problems = append(out.Problems, problemCounterUnread)
	case counter:
		delta := *seen.CounterAfter - *seen.CounterBefore
		out.Origin.Delta, out.Origin.OK = &delta, delta == expected
		switch {
		case out.Origin.OK:
		case kind == probe.KindRefuse:
			out.Problems = append(out.Problems, problemCounterMoved)
		case delta == 0:
			out.Problems = append(out.Problems, problemCounterSame)
		default:
			out.Problems = append(out.Problems, problemCounterOdd)
		}
	case found != nil:
		forwarded := found.arrival.Forwarded
		out.Origin.Forwarded, out.Origin.OK = &forwarded, forwarded == (kind == probe.KindAllow)
		switch {
		case out.Origin.OK:
		case kind == probe.KindAllow:
			out.Problems = append(out.Problems, problemOriginUnreached)
		default:
			out.Problems = append(out.Problems, problemOriginReached)
		}
	}
	out.Passed = len(out.Problems) == 0
	return out
}

var cdnMarkers = []string{"Cdn-Loop", "Cf-Ray", "X-Amz-Cf-Id", "Fastly-Client-Ip", "True-Client-Ip", "X-Azure-Fdid", "X-Served-By", "X-Azure-Ref"}

var cacheMarkers = []string{"Age", "X-Cache", "X-Cache-Status", "Cf-Cache-Status"}

func pick(found []string, wanted []string) []string {
	out := []string{}
	for _, name := range found {
		if slices.Contains(wanted, name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

func evaluate(report probe.Report, arrivals map[string]*arrived, counter bool) (testResult, bool, string) {
	read := report.Counter == "read"
	out := testResult{Entry: report.Entry, Dialed: report.Dialed, Counter: "none", Measured: map[string]bool{}, Evidence: map[string]any{}}
	if counter {
		out.Counter = "unreadable"
		if read {
			out.Counter = "read"
		}
	}
	out.Requests = []requestEvidence{
		judge(probe.KindAllow, report.Allow, arrivals[probe.KindAllow], counter, read),
		judge(probe.KindRefuse, report.Refuse, arrivals[probe.KindRefuse], counter, read),
	}
	code := ""
	headers := []string{}
	refused, answered := []string{}, false
	for _, item := range out.Requests {
		if !item.Passed && code == "" {
			code = item.Problems[0]
		}
		headers = append(append(headers, item.seen...), item.answered...)
		if item.Sent {
			answered = true
			if !item.Arrived && item.ClientStatus >= 400 {
				refused = append(refused, item.Kind+":"+strconv.Itoa(item.ClientStatus))
			}
		}
	}
	if answered {
		cdn, cache := pick(headers, cdnMarkers), pick(headers, cacheMarkers)
		out.Measured[reasonCDN], out.Measured[reasonEdgeCache], out.Measured[reasonProxyRefusals] = len(cdn) > 0, len(cache) > 0, len(refused) > 0
		out.Evidence[reasonCDN], out.Evidence[reasonEdgeCache], out.Evidence[reasonProxyRefusals] = cdn, cache, refused
	}
	return out, code == "", code
}

type testView struct {
	ID          string      `json:"id"`
	State       string      `json:"state"`
	FailureCode string      `json:"failure_code"`
	Entry       string      `json:"entry"`
	Path        string      `json:"path"`
	Counter     bool        `json:"counter"`
	CreatedAt   string      `json:"created_at"`
	ExpiresAt   string      `json:"expires_at"`
	FinishedAt  *string     `json:"finished_at"`
	Result      *testResult `json:"result"`
}

type testRequest struct {
	Entry   string `json:"entry"`
	Path    string `json:"path"`
	Counter bool   `json:"counter"`
}

const testColumns = "t.id::text, t.command_id::text, t.state, t.failure_code, t.request, t.result, t.created_at, t.expires_at, t.finished_at"

type testRow struct {
	view    testView
	command string
	expires time.Time
}

func scanTest(row pgx.Row) (testRow, error) {
	var out testRow
	var request, result []byte
	var created time.Time
	var finished *time.Time
	if err := row.Scan(&out.view.ID, &out.command, &out.view.State, &out.view.FailureCode, &request, &result, &created, &out.expires, &finished); err != nil {
		return out, err
	}
	var asked testRequest
	if err := json.Unmarshal(request, &asked); err != nil {
		return out, err
	}
	out.view.Entry, out.view.Path, out.view.Counter = asked.Entry, asked.Path, asked.Counter
	out.view.CreatedAt, out.view.ExpiresAt, out.view.FinishedAt = stamp(created), stamp(out.expires), stampOptional(finished)
	if len(result) > 0 {
		var parsed testResult
		if err := json.Unmarshal(result, &parsed); err != nil {
			return out, err
		}
		out.view.Result = &parsed
	}
	return out, nil
}

func (c *connections) arrivals(ctx context.Context, tx pgx.Tx, testID string) (map[string]*arrived, error) {
	rows, err := tx.Query(ctx, `SELECT p.kind, p.agent_id::text, coalesce(g.name, ''), p.arrival
		FROM waf.connection_probes p LEFT JOIN waf.agents g ON g.id = p.agent_id AND g.org_id = p.org_id
		WHERE p.test_id = $1 AND p.arrived_at IS NOT NULL`, testID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*arrived{}
	for rows.Next() {
		kind, item := "", arrived{}
		var raw []byte
		if err := rows.Scan(&kind, &item.agentID, &item.agentName, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &item.arrival); err != nil {
			return nil, err
		}
		out[kind] = &item
	}
	return out, rows.Err()
}

func (c *connections) settleTest(ctx context.Context, tx pgx.Tx, org string, site entrySite, current testRow) (testRow, error) {
	if current.view.State != testRunning {
		return current, nil
	}
	locked, err := scanTest(tx.QueryRow(ctx, "SELECT "+testColumns+" FROM waf.connection_tests t WHERE t.id = $1 FOR UPDATE", current.view.ID))
	if err != nil || locked.view.State != testRunning {
		return locked, err
	}
	now := c.app.Now()
	var state, code string
	var raw []byte
	var finished *time.Time
	err = tx.QueryRow(ctx, "SELECT q.state, q.error_code, q.result, q.finished_at FROM waf.agent_commands q WHERE q.id = $1 AND q.site_id = $2", locked.command, site.id).Scan(&state, &code, &raw, &finished)
	if errors.Is(err, pgx.ErrNoRows) {
		state, code = "failed", "AGENT_FAILED"
	} else if err != nil {
		return locked, err
	}
	var result *testResult
	verdict, failure := testFailed, ""
	switch state {
	case "queued", "delivered":
		if locked.expires.After(now) {
			return locked, nil
		}
		failure = "AGENT_TIMEOUT"
	case "expired":
		failure = "AGENT_TIMEOUT"
	case "failed":
		failure = code
		if failure == "" {
			failure = "AGENT_FAILED"
		}
	default:
		var report probe.Report
		if json.Unmarshal(raw, &report) != nil {
			failure = "AGENT_RESULT_INVALID"
			break
		}
		found, err := c.arrivals(ctx, tx, locked.view.ID)
		if err != nil {
			return locked, err
		}
		waiting := report.Allow.Error == "" && found[probe.KindAllow] == nil || report.Refuse.Error == "" && found[probe.KindRefuse] == nil
		if waiting && finished != nil && now.Before(finished.Add(c.settle)) && locked.expires.After(now) {
			return locked, nil
		}
		judged, passed, problem := evaluate(report, found, locked.view.Counter)
		result, failure = &judged, problem
		if passed {
			verdict = testPassed
		}
	}
	var encoded []byte
	if result != nil {
		if encoded, err = json.Marshal(result); err != nil {
			return locked, err
		}
	}
	if _, err := tx.Exec(ctx, "UPDATE waf.connection_tests SET state = $2, failure_code = $3, result = $4, finished_at = $5 WHERE id = $1", locked.view.ID, verdict, failure, encoded, now); err != nil {
		return locked, err
	}
	if _, err := tx.Exec(ctx, "UPDATE waf.sites SET enforcement_ready = $2 WHERE id = $1", site.id, verdict == testPassed); err != nil {
		return locked, err
	}
	locked.view.State, locked.view.FailureCode, locked.view.Result, locked.view.FinishedAt = verdict, failure, result, stampOptional(&now)
	system := &core.Actor{Kind: "system", UserID: "connection-test", OrgID: org}
	return locked, c.app.Audit(ctx, tx, system, "site.connection_result", "connection_test", locked.view.ID, map[string]any{"site_id": site.id, "state": verdict, "failure_code": failure, "connection_proven": verdict == testPassed}, "")
}

func (c *connections) latest(ctx context.Context, tx pgx.Tx, org string, site entrySite) (*testView, entrySite, error) {
	found, err := scanTest(tx.QueryRow(ctx, "SELECT "+testColumns+" FROM waf.connection_tests t WHERE t.site_id = $1 ORDER BY t.created_at DESC, t.id DESC LIMIT 1", site.id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, site, nil
	}
	if err != nil {
		return nil, site, err
	}
	settled, err := c.settleTest(ctx, tx, org, site, found)
	if err != nil {
		return nil, site, err
	}
	if found.view.State == testRunning && settled.view.State != testRunning {
		site.proven = settled.view.State == testPassed
	}
	return &settled.view, site, nil
}

type connectionView struct {
	Entry     string             `json:"entry"`
	Profile   string             `json:"profile"`
	Settings  connectionSettings `json:"settings"`
	Latest    *testView          `json:"latest_test"`
	Readiness readiness          `json:"readiness"`
}

func (c *connections) view(ctx context.Context, tx pgx.Tx, org string, site entrySite) (connectionView, error) {
	out := connectionView{Entry: site.entry(), Profile: site.profile}
	var err error
	if out.Latest, site, err = c.latest(ctx, tx, org, site); err != nil {
		return out, err
	}
	if out.Settings, err = loadSettings(ctx, tx, site); err != nil {
		return out, err
	}
	out.Readiness, err = loadReadiness(ctx, tx, site)
	return out, err
}

func (c *connections) show(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	var out connectionView
	err := c.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		site, err := findEntrySite(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		out, err = c.view(ctx, tx, actor.OrgID, site)
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func counterAllowed(raw, originHost string) bool {
	target, ok := probe.CounterTarget(raw, originHost)
	if !ok {
		return false
	}
	if port := target.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return false
		}
	}
	for _, c := range raw {
		if c <= ' ' || c == 0x7f || c == '\\' {
			return false
		}
	}
	return true
}

func (c *connections) configure(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		ListenerPort     *int      `json:"listener_port"`
		ProbePath        *string   `json:"probe_path"`
		ProbeContentType *string   `json:"probe_content_type"`
		ProbeBody        *string   `json:"probe_body"`
		CounterURL       *string   `json:"counter_url"`
		Declared         *[]string `json:"declared"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	switch {
	case in.ListenerPort != nil && !probe.ValidPort(*in.ListenerPort):
		core.Fail(w, http.StatusBadRequest, "LISTENER_INVALID")
		return
	case in.ProbePath != nil && *in.ProbePath != "" && !probe.ValidPath(*in.ProbePath):
		core.Fail(w, http.StatusBadRequest, "PROBE_PATH_INVALID")
		return
	case in.ProbeContentType != nil && !probe.ValidContentType(*in.ProbeContentType):
		core.Fail(w, http.StatusBadRequest, "PROBE_CONTENT_TYPE_INVALID")
		return
	case in.ProbeBody != nil && (len(*in.ProbeBody) > probe.MaxBody || !utf8.ValidString(*in.ProbeBody)):
		core.Fail(w, http.StatusBadRequest, "PROBE_BODY_INVALID")
		return
	}
	if in.Declared != nil {
		seen := map[string]bool{}
		for _, reason := range *in.Declared {
			if !slices.Contains(unseenReasons, reason) || seen[reason] {
				core.Fail(w, http.StatusBadRequest, "DECLARED_INVALID")
				return
			}
			seen[reason] = true
		}
	}
	ctx := r.Context()
	var out connectionView
	err := c.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		site, err := findEntrySite(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		next, err := loadSettings(ctx, tx, site)
		if err != nil {
			return err
		}
		if in.ListenerPort != nil {
			next.ListenerPort = *in.ListenerPort
		}
		if in.ProbePath != nil {
			next.ProbePath = *in.ProbePath
		}
		if in.ProbeContentType != nil {
			next.ProbeContentType = *in.ProbeContentType
		}
		if in.ProbeBody != nil {
			next.ProbeBody = *in.ProbeBody
		}
		if in.CounterURL != nil {
			next.CounterURL = *in.CounterURL
		}
		if in.Declared != nil {
			next.Declared = append([]string{}, *in.Declared...)
		}
		if next.CounterURL != "" && !counterAllowed(next.CounterURL, site.originHost()) {
			return reject(http.StatusBadRequest, "COUNTER_URL_INVALID")
		}
		now := c.app.Now()
		if _, err := tx.Exec(ctx, `INSERT INTO waf.site_connection (site_id, org_id, probe_path, probe_content_type, probe_body, counter_url, declared, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (site_id) DO UPDATE SET probe_path = EXCLUDED.probe_path, probe_content_type = EXCLUDED.probe_content_type, probe_body = EXCLUDED.probe_body,
				counter_url = EXCLUDED.counter_url, declared = EXCLUDED.declared, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
			id, actor.OrgID, next.ProbePath, next.ProbeContentType, next.ProbeBody, next.CounterURL, next.Declared, author(actor), now); err != nil {
			return err
		}
		moved := next.ListenerPort != site.port
		if moved {
			if _, err := tx.Exec(ctx, "UPDATE waf.sites SET listener_port = $2, enforcement_ready = false WHERE id = $1", id, next.ListenerPort); err != nil {
				return err
			}
			site.port, site.proven = next.ListenerPort, false
		}
		if out, err = c.view(ctx, tx, actor.OrgID, site); err != nil {
			return err
		}
		if moved {
			out.Readiness.Connection, out.Readiness.Ready = false, false
		}
		return c.app.Audit(ctx, tx, actor, "site.connection_update", "site", id, map[string]any{
			"listener_port": next.ListenerPort, "listener_changed": moved, "probe_path": next.ProbePath, "counter": next.CounterURL != "", "declared": next.Declared,
		}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func author(actor *core.Actor) string {
	if actor.Kind == "api_key" {
		return "api_key:" + actor.KeyID
	}
	return actor.UserID
}

func nonce() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func (c *connections) start(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	if r.ContentLength != 0 {
		var in struct{}
		if !core.Decode(w, r, &in) {
			return
		}
	}
	if len(c.signer) != ed25519.PrivateKeySize {
		core.Fail(w, http.StatusServiceUnavailable, codeProbeUnavailable)
		return
	}
	ctx := r.Context()
	allowed, err := c.app.Attempt(ctx, "connection-test:"+id, testWindow, testLimit)
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
		return
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, "CONNECTION_TEST_RATE_LIMITED")
		return
	}
	var out testView
	err = c.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		site, err := findEntrySite(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		if !site.verified {
			return reject(http.StatusConflict, "SITE_NOT_VERIFIED")
		}
		if _, site, err = c.latest(ctx, tx, actor.OrgID, site); err != nil {
			return err
		}
		now := c.app.Now()
		busy := false
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM waf.connection_tests t WHERE t.site_id = $1 AND t.state = 'running')", id).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return reject(http.StatusConflict, "CONNECTION_TEST_RUNNING")
		}
		settings, err := loadSettings(ctx, tx, site)
		if err != nil {
			return err
		}
		if settings.ProbePath == "" || settings.ProbeBody == "" {
			return reject(http.StatusConflict, "PROBE_NOT_CONFIGURED")
		}
		if settings.CounterURL != "" && !counterAllowed(settings.CounterURL, site.originHost()) {
			return reject(http.StatusConflict, "COUNTER_URL_INVALID")
		}
		connected := false
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM waf.agents g WHERE g.site_id = $1 AND g.status = 'active' AND g.last_seen_at > $2)", id, now.Add(-connectedWindow)).Scan(&connected); err != nil {
			return err
		}
		if !connected {
			return reject(http.StatusServiceUnavailable, "AGENT_UNAVAILABLE")
		}
		testID := ""
		if err := tx.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&testID); err != nil {
			return err
		}
		refusal, err := json.Marshal(map[string]string{"connection_probe": probe.KindRefuse, "test": testID})
		if err != nil {
			return err
		}
		order := probe.Order{TestID: testID, Port: site.port, Path: settings.ProbePath, ContentType: settings.ProbeContentType, CounterURL: settings.CounterURL,
			Allow: probe.Shot{Body: settings.ProbeBody}, Refuse: probe.Shot{Body: string(refusal)}}
		expires := now.Add(probeLifetime)
		for _, shot := range []struct {
			kind string
			into *probe.Shot
		}{{probe.KindAllow, &order.Allow}, {probe.KindRefuse, &order.Refuse}} {
			random, err := nonce()
			if err != nil {
				return reject(http.StatusServiceUnavailable, "TOKEN_UNAVAILABLE")
			}
			shot.into.Token, err = probe.Issue(c.signer, probe.Claims{Test: testID, Kind: shot.kind, Site: id, Digest: probe.Digest([]byte(shot.into.Body)), Expires: expires.Unix(), Nonce: random})
			if err != nil {
				return reject(http.StatusServiceUnavailable, "TOKEN_UNAVAILABLE")
			}
		}
		payload, err := json.Marshal(order)
		if err != nil {
			return err
		}
		creator := ""
		if actor.Kind == "user" {
			creator = actor.UserID
		}
		command := ""
		if err := tx.QueryRow(ctx, `INSERT INTO waf.agent_commands (org_id, site_id, kind, payload, created_by, created_at, expires_at)
			VALUES ($1, $2, $3, $4, nullif($5, '')::uuid, $6, $7) RETURNING id::text`, actor.OrgID, id, probe.CommandKind, payload, creator, now, expires).Scan(&command); err != nil {
			return err
		}
		request, err := json.Marshal(testRequest{Entry: site.entry(), Path: settings.ProbePath, Counter: settings.CounterURL != ""})
		if err != nil {
			return err
		}
		created, err := scanTest(tx.QueryRow(ctx, `INSERT INTO waf.connection_tests AS t (id, org_id, site_id, command_id, request, created_by, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING `+testColumns, testID, actor.OrgID, id, command, request, author(actor), now, now.Add(testLifetime)))
		if err != nil {
			return err
		}
		for _, shot := range []struct {
			kind  string
			token string
		}{{probe.KindAllow, order.Allow.Token}, {probe.KindRefuse, order.Refuse.Token}} {
			if _, err := tx.Exec(ctx, "INSERT INTO waf.connection_probes (token_hash, org_id, site_id, test_id, kind) VALUES ($1, $2, $3, $4, $5)", probe.Hash(shot.token), actor.OrgID, id, testID, shot.kind); err != nil {
				return err
			}
		}
		out = created.view
		return c.app.Audit(ctx, tx, actor, "site.connection_test", "connection_test", testID, map[string]any{"site_id": id, "entry": out.Entry, "path": out.Path, "counter": out.Counter}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusAccepted, out)
}

func (c *connections) read(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	testID, ok := pathID(w, r, "test", "CONNECTION_TEST_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	var out testView
	err := c.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		site, err := findEntrySite(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		found, err := scanTest(tx.QueryRow(ctx, "SELECT "+testColumns+" FROM waf.connection_tests t WHERE t.id = $1 AND t.site_id = $2", testID, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusNotFound, "CONNECTION_TEST_UNKNOWN")
		}
		if err != nil {
			return err
		}
		settled, err := c.settleTest(ctx, tx, actor.OrgID, site, found)
		out = settled.view
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}
