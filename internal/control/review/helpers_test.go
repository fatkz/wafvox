package review

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/local"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/ids"
)

const (
	orgA          = "0a000000-0000-4000-8000-00000000000a"
	orgB          = "0b000000-0000-4000-8000-00000000000b"
	siteA         = "5a000000-0000-4000-8000-00000000000a"
	siteB         = "5b000000-0000-4000-8000-00000000000b"
	userOne       = "c1000000-0000-4000-8000-000000000001"
	decisionModel = "celeris-1.1-decision"
	draftModel    = "celeris-1"
	estimateNano  = int64(1_000_000)

	draftEstimateNano = int64(5_000_000)
)

type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	slept   []time.Duration
	onSleep func()
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.onSleep != nil {
		c.onSleep()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if d > 0 {
		c.now = c.now.Add(d)
		c.slept = append(c.slept, d)
	}
	return nil
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) Slept() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	var total time.Duration
	for _, d := range c.slept {
		total += d
	}
	return total
}

type step func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error)

type fakeClassifier struct {
	mu       sync.Mutex
	calls    []ai.ClassifyRequest
	steps    []step
	fallback step
	queue    func(ctx context.Context) error
}

func (f *fakeClassifier) Classify(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
	f.mu.Lock()
	queue := f.queue
	f.mu.Unlock()
	if queue != nil {
		if err := queue(ctx); err != nil {
			return ai.Classification{}, err
		}
	}
	if !ai.EnterSend(ctx) {
		return ai.Classification{}, ai.ErrNotSent
	}
	f.mu.Lock()
	f.calls = append(f.calls, req)
	next := f.fallback
	if len(f.steps) > 0 {
		next, f.steps = f.steps[0], f.steps[1:]
	}
	f.mu.Unlock()
	return next(ctx, req)
}

func (f *fakeClassifier) queued(queue func(ctx context.Context) error) {
	f.mu.Lock()
	f.queue = queue
	f.mu.Unlock()
}

func (f *fakeClassifier) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeClassifier) seen() []ai.ClassifyRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ai.ClassifyRequest(nil), f.calls...)
}

func (f *fakeClassifier) script(steps ...step) {
	f.mu.Lock()
	f.steps = append(f.steps, steps...)
	f.mu.Unlock()
}

func (f *fakeClassifier) always(next step) {
	f.mu.Lock()
	f.fallback = next
	f.mu.Unlock()
}

func scored(provider, model string, score float64, cost int64) step {
	return func(_ context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		scores := map[string]float64{}
		for _, question := range req.Questions {
			scores[question.Name] = score
		}
		return ai.Classification{Scores: scores, Usage: ai.Usage{Provider: provider, Model: model, InputTokens: 150, OutputTokens: 4, CostNanoUSD: cost, Latency: 180 * time.Millisecond, Attempts: 1}}, nil
	}
}

func failing(err error) step {
	return func(context.Context, ai.ClassifyRequest) (ai.Classification, error) {
		return ai.Classification{}, err
	}
}

func status(kind error, code int) error {
	return &ai.ProviderError{Kind: kind, Status: code}
}

type draftStep func(ctx context.Context, req ai.DraftRequest) (ai.DraftResult, error)

type fakeDrafter struct {
	mu       sync.Mutex
	calls    []ai.DraftRequest
	steps    []draftStep
	fallback draftStep
}

func (f *fakeDrafter) Draft(ctx context.Context, req ai.DraftRequest) (ai.DraftResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	next := f.fallback
	if len(f.steps) > 0 {
		next, f.steps = f.steps[0], f.steps[1:]
	}
	f.mu.Unlock()
	return next(ctx, req)
}

func (f *fakeDrafter) seen() []ai.DraftRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ai.DraftRequest(nil), f.calls...)
}

func (f *fakeDrafter) script(steps ...draftStep) {
	f.mu.Lock()
	f.steps = append(f.steps, steps...)
	f.mu.Unlock()
}

func drafted(draft ai.PolicyDraft, cost int64) draftStep {
	return func(context.Context, ai.DraftRequest) (ai.DraftResult, error) {
		return ai.DraftResult{Draft: draft, Usage: ai.Usage{Provider: ProviderCeleris, Model: draftModel, InputTokens: 900, OutputTokens: 300, CostNanoUSD: cost, Latency: 1200 * time.Millisecond, Attempts: 1}}, nil
	}
}

func draftFailing(err error) draftStep {
	return func(context.Context, ai.DraftRequest) (ai.DraftResult, error) {
		return ai.DraftResult{}, err
	}
}

func searchDraft() ai.PolicyDraft {
	longest := 100
	return ai.PolicyDraft{
		Parameters: []ai.ParameterDraft{{
			Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Required: true, MaxLength: &longest,
			ForbiddenContent: []ai.ContentClass{ai.ContentXSS}, PositiveExamples: []string{"garden chairs"}, NegativeExamples: []string{"<b>x</b>"},
		}},
		Ambiguities: []string{"the page size is not stated"},
	}
}

type fakeExternal struct {
	classifier    *fakeClassifier
	estimate      int64
	drafter       *fakeDrafter
	draftEstimate int64
}

func (f *fakeExternal) Drafter() ai.Drafter {
	return f.drafter
}

func (f *fakeExternal) EstimateDraft(ai.DraftRequest) (int64, error) {
	return f.draftEstimate, nil
}

func (f *fakeExternal) Classifier() ai.Classifier {
	return f.classifier
}

func (f *fakeExternal) EstimateClassify(ai.ClassifyRequest) (int64, error) {
	return f.estimate, nil
}

type fakeDrafts struct {
	mu        sync.Mutex
	applied   []Proposal
	actors    []string
	publishes int
	revision  int64
	err       error
}

func (f *fakeDrafts) Apply(_ context.Context, actor *core.Actor, change Proposal) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.applied = append(f.applied, change)
	f.actors = append(f.actors, actor.OrgID)
	f.revision++
	return f.revision, nil
}

func (f *fakeDrafts) Publish() {
	f.mu.Lock()
	f.publishes++
	f.mu.Unlock()
}

func (f *fakeDrafts) snapshot() ([]Proposal, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Proposal(nil), f.applied...), f.publishes
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type harness struct {
	t        *testing.T
	store    *Memory
	clock    *fakeClock
	local    *fakeClassifier
	external *fakeExternal
	drafts   *fakeDrafts
	logs     *lockedBuffer
	resumed  atomic.Int64
	svc      *Service
}

func withoutKey(deps *Deps) {
	deps.External = nil
	deps.KeyID = ""
}

func newHarness(t *testing.T, options ...func(*Deps)) *harness {
	t.Helper()
	real := local.New()
	h := &harness{
		t:      t,
		store:  NewMemory(),
		clock:  &fakeClock{now: time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)},
		local:  &fakeClassifier{fallback: real.Classify},
		drafts: &fakeDrafts{},
		logs:   &lockedBuffer{},
	}
	h.external = &fakeExternal{
		classifier: &fakeClassifier{fallback: scored(ProviderCeleris, decisionModel, 0.1, 600_000)}, estimate: estimateNano,
		drafter: &fakeDrafter{fallback: drafted(searchDraft(), 2_000_000)}, draftEstimate: draftEstimateNano,
	}
	deps := Deps{
		Store: h.store, Clock: h.clock, Local: h.local, External: h.external, KeyID: "key-one", Drafts: h.drafts,
		Logger: slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Retry:  ai.RetryPolicy{MaxAttempts: 3, BaseDelay: 100 * time.Millisecond, MaxDelay: time.Second, Jitter: func() float64 { return 0 }},
		Resume: func() { h.resumed.Add(1) },
	}
	for _, option := range options {
		option(&deps)
	}
	svc, err := New(deps)
	if err != nil {
		t.Fatalf("service could not be built: %v", err)
	}
	h.svc = svc
	return h
}

func member(org, role string) *core.Actor {
	return &core.Actor{Kind: "user", UserID: userOne, OrgID: org, Role: role}
}

func keyActor(org string, permissions ...string) *core.Actor {
	actor := &core.Actor{Kind: "api_key", KeyID: "d1000000-0000-4000-8000-000000000001", OrgID: org, Permissions: map[string]bool{}}
	for _, permission := range permissions {
		actor.Permissions[permission] = true
	}
	return actor
}

func agentOf(org, site string) *core.AgentIdentity {
	return &core.AgentIdentity{AgentID: "a1000000-0000-4000-8000-000000000001", OrgID: org, SiteID: site, EnvironmentID: "e1000000-0000-4000-8000-000000000001"}
}

func ptr[T any](value T) *T {
	return &value
}

func sampling() *aisample.Sampling {
	return &aisample.Sampling{Enabled: true, RandomPerMillion: 1000, UncertainPerMillion: 1_000_000, PerMinute: 600, Queue: 256}
}

func localOn() SettingsInput {
	return SettingsInput{TrafficReview: ptr(true), Sampling: sampling()}
}

func celerisOn(limit string) SettingsInput {
	return SettingsInput{
		Provider: ptr(ProviderCeleris), ExternalCalls: ptr(true), Acknowledgement: ptr(ExternalAcknowledgement), PrivacyConfirmed: ptr(true),
		MonthlyCap: ptr(limit), TrafficReview: ptr(true), Sampling: sampling(),
	}
}

func (h *harness) put(org string, in SettingsInput) SettingsView {
	h.t.Helper()
	view, err := h.svc.UpdateSettings(context.Background(), member(org, core.RoleOwner), in)
	if err != nil {
		h.t.Fatalf("settings change was refused: %v", err)
	}
	return view
}

func (h *harness) sample(mutate ...func(*aisample.Sample)) aisample.Sample {
	now := h.clock.Now()
	sample := aisample.Sample{
		ID: ids.NewAt("smp_", now), At: now, RouteID: "search-v1", PolicyVersion: "rev-1", Trigger: aisample.TriggerUncertain,
		Field:   aisample.Field{Name: "q", Location: "query", Type: "string", Length: 13, Purpose: "Free text product search"},
		Excerpt: "garden chairs",
		Outline: aisample.Outline{
			Method: "GET", Route: "/search", Action: "allow", Reason: "POLICY_OK",
			Params: []aisample.Shape{{Name: "q", Location: "query", Type: "string", Length: 13}, {Name: "page", Location: "query", Type: "integer", Length: 1}},
		},
	}
	for _, change := range mutate {
		change(&sample)
	}
	return sample
}

func (h *harness) send(org, site string, samples ...aisample.Sample) IntakeReply {
	h.t.Helper()
	reply, err := h.svc.Intake(context.Background(), agentOf(org, site), samples)
	if err != nil {
		h.t.Fatalf("intake failed: %v", err)
	}
	return reply
}

func (h *harness) accept(org, site string, samples ...aisample.Sample) {
	h.t.Helper()
	reply := h.send(org, site, samples...)
	if reply.Accepted != len(samples) {
		h.t.Fatalf("intake accepted %d of %d samples: %+v", reply.Accepted, len(samples), reply)
	}
}

func (h *harness) drain() int {
	h.t.Helper()
	handled := 0
	for handled < 2000 {
		found, err := h.svc.ProcessNext(context.Background())
		if err != nil {
			h.t.Fatalf("worker step failed: %v", err)
		}
		if !found {
			return handled
		}
		handled++
	}
	h.t.Fatalf("worker did not finish after %d steps", handled)
	return handled
}

func (h *harness) reviews(org string) []Review {
	h.t.Helper()
	found, err := h.store.Reviews(context.Background(), org, ReviewFilter{})
	if err != nil {
		h.t.Fatal(err)
	}
	return found
}

func (h *harness) states(org string) map[string]int {
	out := map[string]int{}
	for _, review := range h.reviews(org) {
		out[review.State]++
	}
	return out
}

func (h *harness) status(org string) StatusView {
	h.t.Helper()
	view, err := h.svc.Status(context.Background(), member(org, core.RoleOwner))
	if err != nil {
		h.t.Fatalf("status failed: %v", err)
	}
	return view
}

func (h *harness) recommendations(org string) []RecommendationView {
	h.t.Helper()
	page, err := h.svc.Recommendations(context.Background(), member(org, core.RoleOwner), RecommendationQuery{})
	if err != nil {
		h.t.Fatalf("recommendation list failed: %v", err)
	}
	return page.Items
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

type testGate struct{}

const reauthWindow = 10 * time.Minute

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
		actor := member(org, role)
		if r.Header.Get("X-Test-Key") != "" {
			actor = keyActor(org, permission)
		}
		if age := r.Header.Get("X-Test-Reauth-Age"); age != "" {
			passed, _ := time.ParseDuration(age)
			actor.ReauthAt = time.Now().Add(-passed)
		} else {
			actor.ReauthAt = time.Now()
		}
		next(w, r, actor)
	}
}

func (testGate) Fresh(w http.ResponseWriter, actor *core.Actor) bool {
	if actor.Kind == "api_key" {
		core.Fail(w, http.StatusForbidden, "SESSION_REQUIRED")
		return false
	}
	if time.Since(actor.ReauthAt) > reauthWindow {
		core.Fail(w, http.StatusForbidden, "REAUTH_REQUIRED")
		return false
	}
	return true
}

func (g testGate) OrgWide(permission string, next core.Handler) http.HandlerFunc {
	return g.Org(permission, func(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
		if actor.Environment != "" {
			core.Fail(w, http.StatusForbidden, "ENVIRONMENT_SCOPE_DENIED")
			return
		}
		next(w, r, actor)
	})
}

func (testGate) Agent(next core.AgentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := r.Header.Get("X-Test-Agent-Org")
		if org == "" {
			core.Fail(w, http.StatusUnauthorized, "AGENT_CERTIFICATE_REQUIRED")
			return
		}
		next(w, r, agentOf(org, r.Header.Get("X-Test-Agent-Site")))
	}
}

type reply struct {
	status int
	body   []byte
}

func (r reply) code() string {
	var out struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.body, &out)
	return out.Code
}

type site struct {
	mux      *http.ServeMux
	agentMux *http.ServeMux
}

func (h *harness) serve() site {
	out := site{mux: http.NewServeMux(), agentMux: http.NewServeMux()}
	h.svc.Register(out.mux, out.agentMux, testGate{})
	return out
}

func (s site) call(method, path, org, role, body string) reply {
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, path, reader)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("X-Test-Org", org)
	request.Header.Set("X-Test-Role", role)
	recorder := httptest.NewRecorder()
	s.mux.ServeHTTP(recorder, request)
	return reply{status: recorder.Code, body: recorder.Body.Bytes()}
}

func (s site) agent(org, siteID, body string) reply {
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/ai/samples", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if org != "" {
		request.Header.Set("X-Test-Agent-Org", org)
		request.Header.Set("X-Test-Agent-Site", siteID)
	}
	recorder := httptest.NewRecorder()
	s.agentMux.ServeHTTP(recorder, request)
	return reply{status: recorder.Code, body: recorder.Body.Bytes()}
}
