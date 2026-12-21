package usage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/ids"
	"wafcore/internal/telemetry"
	"wafcore/internal/usagewire"
)

const (
	orgA    = "0a000000-0000-4000-8000-00000000000a"
	orgB    = "0b000000-0000-4000-8000-00000000000b"
	siteOne = "5a000000-0000-4000-8000-000000000001"
	siteTwo = "5a000000-0000-4000-8000-000000000002"
	envOne  = "e0000000-0000-4000-8000-000000000001"
	envTwo  = "e0000000-0000-4000-8000-000000000002"
	agent1  = "a1000000-0000-4000-8000-000000000001"
	agent2  = "a1000000-0000-4000-8000-000000000002"
	agent3  = "a1000000-0000-4000-8000-000000000003"
	userOne = "c1000000-0000-4000-8000-000000000001"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type harness struct {
	t     *testing.T
	store *Memory
	svc   *Service
	clock *fakeClock
}

func newHarness(t *testing.T, mutate ...func(*Deps)) *harness {
	t.Helper()
	clock := &fakeClock{now: time.Date(2027, 3, 10, 10, 0, 30, 0, time.UTC)}
	store := NewMemory()
	deps := Deps{Store: store, Now: clock.Now, Limits: Limits{RequestsPerMinute: 100000, InFlight: 256, StoredRows: 1_000_000}}
	for _, change := range mutate {
		change(&deps)
	}
	svc, err := New(deps)
	if err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{orgA, orgB} {
		store.AddSite(org, siteOne, envOne)
		store.AddSite(org, siteTwo, envTwo)
	}
	return &harness{t: t, store: store, svc: svc, clock: clock}
}

func member(org, role string) *core.Actor {
	return &core.Actor{Kind: "user", UserID: userOne, OrgID: org, Role: role}
}

func agentOf(org, site, agent string) *core.AgentIdentity {
	environment := envOne
	if site == siteTwo {
		environment = envTwo
	}
	return &core.AgentIdentity{AgentID: agent, OrgID: org, SiteID: site, EnvironmentID: environment}
}

func newEpoch() string {
	return ids.New("ep_")
}

func cellsAt(cell int, count uint64) []uint64 {
	out := make([]uint64, usagewire.LatencyCells)
	out[cell] = count
	return out
}

func histogram(cell int, count uint64) usagewire.Histogram {
	if count == 0 {
		return usagewire.Histogram{}
	}
	return usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cellsAt(cell, count), SumNS: count * 1000}
}

func route(id string, counts usagewire.Counts) usagewire.Route {
	return usagewire.Route{RouteID: id, Counts: counts}
}

func passed(count uint64) usagewire.Counts {
	return usagewire.Counts{Allowed: count, Forwarded: count}
}

func record(epoch string, seq uint64, at time.Time, routes ...usagewire.Route) usagewire.Minute {
	var totals usagewire.Counts
	for _, item := range routes {
		totals = totals.Add(item.Counts)
	}
	return usagewire.Minute{
		Epoch: epoch, Seq: seq, Minute: at.UTC().Truncate(time.Minute), PolicyVersion: "rev-1", Totals: totals, Routes: routes,
		Engine: histogram(1, totals.Requests()), Total: histogram(3, totals.Requests()), Upstream: histogram(5, totals.Forwarded),
	}
}

func simple(epoch string, seq uint64, at time.Time, allowed uint64) usagewire.Minute {
	return record(epoch, seq, at, route("search-v1", passed(allowed)))
}

func (h *harness) minuteAt(back int) time.Time {
	return h.clock.Now().Truncate(time.Minute).Add(-time.Duration(back) * time.Minute)
}

func (h *harness) send(agent *core.AgentIdentity, minutes ...usagewire.Minute) usagewire.Reply {
	h.t.Helper()
	reply, err := h.svc.Intake(context.Background(), agent, usagewire.Batch{Minutes: minutes})
	if err != nil {
		h.t.Fatalf("intake failed: %v", err)
	}
	return reply
}

func (h *harness) refused(agent *core.AgentIdentity, code string, minutes ...usagewire.Minute) {
	h.t.Helper()
	_, err := h.svc.Intake(context.Background(), agent, usagewire.Batch{Minutes: minutes})
	wantCode(h.t, err, code)
}

func (h *harness) range24(org, site string) SummaryView {
	h.t.Helper()
	to := h.clock.Now().Truncate(time.Hour).Add(time.Hour)
	view, err := h.svc.Summary(context.Background(), member(org, core.RoleOwner), SummaryQuery{Site: site, From: to.Add(-24 * time.Hour), To: to, Granularity: StepHour})
	if err != nil {
		h.t.Fatalf("summary failed: %v", err)
	}
	return view
}

func (h *harness) gaps(org string) GapsView {
	h.t.Helper()
	view, err := h.svc.Gaps(context.Background(), member(org, core.RoleOwner), GapsQuery{})
	if err != nil {
		h.t.Fatalf("gaps view failed: %v", err)
	}
	return view
}

func (h *harness) signals(org string, rules Rules) map[string]Finding {
	h.t.Helper()
	found, err := h.svc.Signals(context.Background(), org, h.clock.Now(), rules)
	if err != nil {
		h.t.Fatalf("signals failed: %v", err)
	}
	out := map[string]Finding{}
	for _, item := range found {
		if _, twice := out[item.Key]; twice {
			h.t.Fatalf("finding key %q returned twice", item.Key)
		}
		out[item.Key] = item
	}
	return out
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected refusal %s, the call succeeded", code)
	}
	if got := CodeOf(err); got != code {
		t.Fatalf("expected refusal %s, got %q (%v)", code, got, err)
	}
}

func directQuantile(cells []uint64, q float64) float64 {
	bounds := telemetry.LatencyBounds
	var count uint64
	for _, cell := range cells {
		count += cell
	}
	if count == 0 {
		return 0
	}
	rank, seen := q*float64(count), 0.0
	for index, cell := range cells {
		if cell == 0 {
			continue
		}
		if seen+float64(cell) >= rank {
			if index >= len(bounds) {
				return bounds[len(bounds)-1]
			}
			lower := 0.0
			if index > 0 {
				lower = bounds[index-1]
			}
			return lower + (bounds[index]-lower)*((rank-seen)/float64(cell))
		}
		seen += float64(cell)
	}
	return bounds[len(bounds)-1]
}

func near(left, right float64) bool {
	delta := left - right
	if delta < 0 {
		delta = -delta
	}
	scale := right
	if scale < 0 {
		scale = -scale
	}
	return delta <= 1e-9*(1+scale)
}

type testGate struct{}

func (testGate) Org(permission string, next core.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, role := r.PathValue("org"), r.Header.Get("X-Test-Role")
		if !core.UUID.MatchString(org) || r.Header.Get("X-Test-Org") != org {
			core.Fail(w, http.StatusNotFound, "ORGANIZATION_UNKNOWN")
			return
		}
		if !core.Allowed(role, permission) {
			core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
			return
		}
		next(w, r, member(org, role))
	}
}

func (testGate) Agent(next core.AgentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := r.Header.Get("X-Test-Agent-Org")
		if org == "" {
			core.Fail(w, http.StatusUnauthorized, "AGENT_CERTIFICATE_REQUIRED")
			return
		}
		next(w, r, agentOf(org, r.Header.Get("X-Test-Agent-Site"), r.Header.Get("X-Test-Agent")))
	}
}

type reply struct {
	status int
	header http.Header
	body   []byte
}

func (r reply) code() string {
	var out struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.body, &out)
	return out.Code
}

type web struct {
	mux      *http.ServeMux
	agentMux *http.ServeMux
}

func (h *harness) serve() web {
	out := web{mux: http.NewServeMux(), agentMux: http.NewServeMux()}
	h.svc.Register(out.mux, out.agentMux, testGate{})
	return out
}

func (s web) call(method, path, org, role, body string) reply {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("X-Test-Org", org)
	request.Header.Set("X-Test-Role", role)
	recorder := httptest.NewRecorder()
	s.mux.ServeHTTP(recorder, request)
	return reply{status: recorder.Code, header: recorder.Header(), body: recorder.Body.Bytes()}
}

func (s web) agent(org, site, agent, body string) reply {
	request := httptest.NewRequest(http.MethodPost, IntakePath, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if org != "" {
		request.Header.Set("X-Test-Agent-Org", org)
		request.Header.Set("X-Test-Agent-Site", site)
		request.Header.Set("X-Test-Agent", agent)
	}
	recorder := httptest.NewRecorder()
	s.agentMux.ServeHTTP(recorder, request)
	return reply{status: recorder.Code, header: recorder.Header(), body: recorder.Body.Bytes()}
}

func encoded(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
