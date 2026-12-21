package alerts

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/tests/cmd/hooksim/sim"
)

const (
	orgA     = "0a000000-0000-4000-8000-00000000000a"
	orgB     = "0b000000-0000-4000-8000-00000000000b"
	siteA    = "5a000000-0000-4000-8000-00000000000a"
	siteB    = "5b000000-0000-4000-8000-00000000000b"
	agentOne = "a1000000-0000-4000-8000-000000000001"
	agentTwo = "a1000000-0000-4000-8000-000000000002"
	userOne  = "c1000000-0000-4000-8000-000000000001"

	ownerA   = "owner-a@example.com"
	adminA   = "admin-a@example.com"
	analystA = "analyst-a@example.com"
	devA     = "developer-a@example.com"
	ownerB   = "owner-b@example.com"

	interval = time.Minute
)

var base = time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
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
	c.Advance(d)
	return nil
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type feedFake struct {
	mu    sync.Mutex
	items map[string][]Finding
	errs  map[string]error
	calls int
	seen  map[string]int
}

func (f *feedFake) asked(org string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[org]
}

func (f *feedFake) Findings(_ context.Context, org string, _ time.Time) ([]Finding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.seen == nil {
		f.seen = map[string]int{}
	}
	f.seen[org]++
	if err := f.errs[org]; err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(f.items[org]))
	for _, item := range f.items[org] {
		copied := item
		copied.Numbers = map[string]float64{}
		for name, value := range item.Numbers {
			copied.Numbers[name] = value
		}
		out = append(out, copied)
	}
	return out, nil
}

func (f *feedFake) set(org string, items ...Finding) {
	f.mu.Lock()
	f.items[org] = items
	f.mu.Unlock()
}

func (f *feedFake) fail(org string, err error) {
	f.mu.Lock()
	f.errs[org] = err
	f.mu.Unlock()
}

type fakeResolver struct {
	mu     sync.Mutex
	hosts  map[string][]netip.Addr
	script map[string][][]netip.Addr
	calls  map[string]int
}

func (r *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls[host]++
	if queue := r.script[host]; len(queue) > 0 {
		r.script[host] = queue[1:]
		return queue[0], nil
	}
	if found, ok := r.hosts[host]; ok {
		return found, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (r *fakeResolver) point(host string, addrs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hosts[host] = nil
	for _, text := range addrs {
		r.hosts[host] = append(r.hosts[host], netip.MustParseAddr(text))
	}
}

func (r *fakeResolver) sequence(host string, answers ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, text := range answers {
		r.script[host] = append(r.script[host], []netip.Addr{netip.MustParseAddr(text)})
	}
}

func (r *fakeResolver) asked(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

type dialLog struct {
	mu      sync.Mutex
	addrs   []string
	refuse  bool
	network net.Dialer
}

func (d *dialLog) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, address)
	refuse := d.refuse
	d.mu.Unlock()
	if refuse {
		return nil, errors.New("test dialer refuses every connection")
	}
	return d.network.DialContext(ctx, network, address)
}

func (d *dialLog) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.addrs)
}

func (d *dialLog) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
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

type receiver struct {
	t        *testing.T
	sim      *sim.Sim
	server   *httptest.Server
	url      string
	hostport string
}

func newReceiver(t *testing.T, now func() time.Time) *receiver {
	t.Helper()
	made, err := sim.New(sim.Options{Now: now})
	if err != nil {
		t.Fatalf("receiver could not be built: %v", err)
	}
	server := httptest.NewUnstartedServer(made.Handler())
	server.Config.ConnContext = made.ConnContext
	server.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(&lockedBuffer{}, nil), slog.LevelError)
	server.StartTLS()
	t.Cleanup(server.Close)
	return &receiver{t: t, sim: made, server: server, url: server.URL + sim.PathHook, hostport: strings.TrimPrefix(server.URL, "https://")}
}

func (r *receiver) state() sim.State {
	return r.sim.State(-1)
}

func (r *receiver) accepted() []sim.Record {
	out := []sim.Record{}
	for _, record := range r.state().Deliveries {
		if record.Outcome == sim.OutcomeAccepted {
			out = append(out, record)
		}
	}
	return out
}

type harness struct {
	t        *testing.T
	store    *Memory
	clock    *fakeClock
	feed     *feedFake
	fleet    *MemoryFleet
	logs     *lockedBuffer
	resolver *fakeResolver
	dials    *dialLog
	rcv      []*receiver
	deps     Deps
	svc      *Service
}

type setup struct {
	receivers int
	limits    func(*Limits)
	deps      func(*Deps)
	store     *Memory
	clock     *fakeClock
}

func receivers(count int) func(*setup) {
	return func(s *setup) { s.receivers = count }
}

func limited(change func(*Limits)) func(*setup) {
	return func(s *setup) { s.limits = change }
}

func keyMaterial() []byte {
	return bytes.Repeat([]byte{7, 11}, 16)
}

func newHarness(t *testing.T, options ...func(*setup)) *harness {
	t.Helper()
	plan := setup{}
	for _, option := range options {
		option(&plan)
	}
	h := &harness{
		t: t, store: plan.store, clock: plan.clock, fleet: NewMemoryFleet(), logs: &lockedBuffer{},
		feed:     &feedFake{items: map[string][]Finding{}, errs: map[string]error{}},
		resolver: &fakeResolver{hosts: map[string][]netip.Addr{}, script: map[string][][]netip.Addr{}, calls: map[string]int{}},
		dials:    &dialLog{},
	}
	if h.clock == nil {
		h.clock = &fakeClock{now: base}
	}
	if h.store == nil {
		h.store = NewMemory()
		h.store.SetOrganisation(orgA, true)
		h.store.SetOrganisation(orgB, true)
		h.store.SetMember(orgA, ownerA, core.RoleOwner, true)
		h.store.SetMember(orgA, adminA, core.RoleAdmin, true)
		h.store.SetMember(orgA, analystA, core.RoleAnalyst, true)
		h.store.SetMember(orgA, devA, core.RoleDeveloper, true)
		h.store.SetMember(orgB, ownerB, core.RoleOwner, true)
	}
	pool := x509.NewCertPool()
	allow := []string{}
	for index := 0; index < plan.receivers; index++ {
		made := newReceiver(t, h.clock.Now)
		pool.AddCert(made.server.Certificate())
		allow = append(allow, made.hostport)
		h.rcv = append(h.rcv, made)
	}
	if plan.receivers == 0 {
		spare := httptest.NewUnstartedServer(http.NotFoundHandler())
		spare.StartTLS()
		pool.AddCert(spare.Certificate())
		spare.Close()
	}
	generic := []string{}
	for _, spec := range Kinds() {
		if spec.Kind != KindAgentSilent && spec.Kind != KindAgentCertificate {
			generic = append(generic, spec.Kind)
		}
	}
	h.deps = Deps{
		Store: h.store, Clock: h.clock, Logger: slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Feeds:     []Feed{{Name: "signals", Kinds: generic, Source: h.feed}, AgentSilent(h.fleet), CertificateExpiry(h.fleet)},
		SecretKey: keyMaterial(), Product: "wafvox", PublicURL: "https://panel.test.invalid", Allow: allow, RootCAs: pool,
		Resolver: h.resolver, Dial: h.dials.dial, Interval: interval, Poll: time.Second, Limits: DefaultLimits(),
	}
	h.deps.Limits.AttemptTimeout = 3 * time.Second
	if plan.limits != nil {
		plan.limits(&h.deps.Limits)
	}
	if plan.deps != nil {
		plan.deps(&h.deps)
	}
	svc, err := New(h.deps)
	if err != nil {
		t.Fatalf("service could not be built: %v", err)
	}
	h.svc = svc
	return h
}

func member(org, role string) *core.Actor {
	return &core.Actor{Kind: "user", UserID: userOne, OrgID: org, Role: role}
}

func owner(org string) *core.Actor {
	return member(org, core.RoleOwner)
}

func keyActor(org string, permissions ...string) *core.Actor {
	actor := &core.Actor{Kind: "api_key", KeyID: "d1000000-0000-4000-8000-000000000001", OrgID: org, Permissions: map[string]bool{}}
	for _, permission := range permissions {
		actor.Permissions[permission] = true
	}
	return actor
}

func ptr[T any](value T) *T {
	return &value
}

func refusal(name string, count float64) Finding {
	return Finding{
		Key: "refusal_series:" + name, Kind: KindRefusalSeries, Severity: SeverityCritical, SiteID: siteA,
		Numbers: map[string]float64{"blocked_security": count}, Codes: map[string]string{"reason": "POLICY_BLOCK"},
	}
}

func (h *harness) tick() {
	h.t.Helper()
	h.clock.Advance(interval)
	if _, err := h.svc.EvaluateDue(context.Background()); err != nil {
		h.t.Fatalf("evaluation failed: %v", err)
	}
}

func (h *harness) ticks(count int) {
	h.t.Helper()
	for round := 0; round < count; round++ {
		h.tick()
	}
}

func (h *harness) alerts(org string) []AlertView {
	h.t.Helper()
	found, err := h.svc.Alerts(context.Background(), owner(org), AlertQuery{})
	if err != nil {
		h.t.Fatalf("alert list failed: %v", err)
	}
	return found
}

func (h *harness) only(org string) AlertView {
	h.t.Helper()
	found := h.alerts(org)
	if len(found) != 1 {
		h.t.Fatalf("exactly one alert was expected, got %d: %+v", len(found), found)
	}
	return found[0]
}

func (h *harness) rules(org string) []RuleView {
	h.t.Helper()
	found, err := h.svc.Rules(context.Background(), owner(org))
	if err != nil {
		h.t.Fatalf("rule list failed: %v", err)
	}
	return found
}

func (h *harness) rule(org, kind string) RuleView {
	h.t.Helper()
	for _, rule := range h.rules(org) {
		if rule.Kind == kind {
			return rule
		}
	}
	h.t.Fatalf("no rule of kind %s exists", kind)
	return RuleView{}
}

func (h *harness) patch(org, kind string, in RulePatch) RuleView {
	h.t.Helper()
	view, err := h.svc.UpdateRule(context.Background(), owner(org), h.rule(org, kind).ID, in)
	if err != nil {
		h.t.Fatalf("rule change was refused: %v", err)
	}
	return view
}

func (h *harness) endpoint(org string, target *receiver) EndpointCreated {
	h.t.Helper()
	created, err := h.svc.CreateEndpoint(context.Background(), owner(org), EndpointInput{URL: target.url})
	if err != nil {
		h.t.Fatalf("endpoint was refused: %v", err)
	}
	if err := target.sim.SetSecret(created.Secret); err != nil {
		h.t.Fatalf("receiver refused the shown signing value: %v", err)
	}
	return created
}

func (h *harness) named(org, address string) EndpointCreated {
	h.t.Helper()
	created, err := h.svc.CreateEndpoint(context.Background(), owner(org), EndpointInput{URL: address})
	if err != nil {
		h.t.Fatalf("endpoint %s was refused: %v", address, err)
	}
	return created
}

func (h *harness) drain() int {
	h.t.Helper()
	handled := 0
	for handled < 500 {
		found, err := h.svc.DeliverNext(context.Background())
		if err != nil {
			h.t.Fatalf("delivery step failed: %v", err)
		}
		if !found {
			return handled
		}
		handled++
	}
	h.t.Fatalf("delivery did not finish after %d steps", handled)
	return handled
}

func (h *harness) deliveries(org string, query DeliveryQuery) []DeliveryView {
	h.t.Helper()
	found, err := h.svc.Deliveries(context.Background(), owner(org), query)
	if err != nil {
		h.t.Fatalf("delivery log failed: %v", err)
	}
	return found
}

func (h *harness) notices(org, event string) int {
	h.t.Helper()
	total := 0
	for _, item := range h.deliveries(org, DeliveryQuery{Channel: ChannelEmail, Limit: 200}) {
		if item.Event == event && item.State == DeliveryDelivered {
			total++
		}
	}
	return total
}

func (h *harness) mails(recipient string) []Mail {
	return h.store.Mailbox(recipient)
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

func (g testGate) OrgWide(permission string, next core.Handler) http.HandlerFunc {
	return g.Org(permission, func(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
		if actor.Environment != "" {
			core.Fail(w, http.StatusForbidden, "ENVIRONMENT_SCOPE_DENIED")
			return
		}
		next(w, r, actor)
	})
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

func (r reply) into(t *testing.T, target any) {
	t.Helper()
	if err := json.Unmarshal(r.body, target); err != nil {
		t.Fatalf("answer is not the expected JSON (status %d): %s", r.status, r.body)
	}
}

type site struct {
	mux *http.ServeMux
}

func (h *harness) serve() site {
	out := site{mux: http.NewServeMux()}
	h.svc.Register(out.mux, testGate{})
	return out
}

func (s site) call(method, path, org, role, body string) reply {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("X-Test-Org", org)
	request.Header.Set("X-Test-Role", role)
	recorder := httptest.NewRecorder()
	s.mux.ServeHTTP(recorder, request)
	return reply{status: recorder.Code, body: recorder.Body.Bytes()}
}

func api(org, rest string) string {
	return "/api/v1/orgs/" + org + rest
}
