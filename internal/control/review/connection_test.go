package review

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/compat"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/modelwire"
	"wafcore/tests/cmd/aisim/sim"
)

const (
	publicAddress  = "93.184.216.34"
	privateAddress = "10.0.0.7"
)

func keyOf(mark string) string {
	return "sk-" + strings.Repeat(mark, 30)
}

type lookup struct {
	mu      sync.Mutex
	answers map[string][][]netip.Addr
	asked   map[string]int
}

func (l *lookup) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	answers := l.answers[host]
	if len(answers) == 0 {
		return nil, errors.New("no such host")
	}
	index := min(l.asked[host], len(answers)-1)
	l.asked[host]++
	return answers[index], nil
}

func (l *lookup) set(host string, answers ...[]string) {
	parsed := make([][]netip.Addr, 0, len(answers))
	for _, answer := range answers {
		addrs := make([]netip.Addr, 0, len(answer))
		for _, text := range answer {
			addrs = append(addrs, netip.MustParseAddr(text))
		}
		parsed = append(parsed, addrs)
	}
	l.mu.Lock()
	l.answers[host], l.asked[host] = parsed, 0
	l.mu.Unlock()
}

type endpoint struct {
	sim    *sim.Sim
	server *httptest.Server
	key    string
	host   string
	port   string
	base   string
}

func newEndpoint(t *testing.T, key string) *endpoint {
	t.Helper()
	made, err := sim.New(sim.Options{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(made.Handler())
	server.Config.ConnContext = made.ConnContext
	server.StartTLS()
	t.Cleanup(server.Close)
	host := strings.TrimPrefix(server.URL, "https://")
	_, port, _ := net.SplitHostPort(host)
	return &endpoint{sim: made, server: server, key: key, host: host, port: port, base: server.URL + "/compatible/v1"}
}

type linked struct {
	*harness
	web      site
	lookup   *lookup
	outbound *Outbound
	mu       sync.Mutex
	dialed   []string
	keys     map[string][]string
	celeris  map[string][]*fakeExternal
	resumes  int
}

func (l *linked) connect(spec ConnectionSpec, logger *slog.Logger) (Connected, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys[spec.Org] = append(l.keys[spec.Org], spec.Key.Reveal())
	if spec.Kind == ProviderCompatible {
		transport := l.outbound.Transport()
		client, err := compat.New(compat.Config{
			BaseURL: spec.Address, APIKey: spec.Key, DecisionModel: spec.DecisionModel, DraftModel: spec.DraftModel, Price: spec.Price,
			Transport: transport, Logger: logger,
		})
		if err != nil {
			return Connected{}, err
		}
		return Connected{External: client, Close: transport.CloseIdleConnections}, nil
	}
	fake := &fakeExternal{
		classifier: &fakeClassifier{fallback: scored(ProviderCeleris, decisionModel, 0.2, 500_000)}, estimate: estimateNano,
		drafter: &fakeDrafter{fallback: drafted(searchDraft(), 2_000_000)}, draftEstimate: draftEstimateNano,
	}
	l.celeris[spec.Org] = append(l.celeris[spec.Org], fake)
	return Connected{External: fake, Resume: func() { l.mu.Lock(); l.resumes++; l.mu.Unlock() }}, nil
}

func (l *linked) built(org string) ([]*fakeExternal, []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]*fakeExternal(nil), l.celeris[org]...), append([]string(nil), l.keys[org]...)
}

func (l *linked) dials() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.dialed...)
}

func (l *linked) redirectDials(to string) {
	l.outbound.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		l.mu.Lock()
		l.dialed = append(l.dialed, address)
		l.mu.Unlock()
		target := to
		if target == "" {
			target = address
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, target)
	}
}

func newLinked(t *testing.T, endpoints []*endpoint, allowed bool, options ...func(*Deps)) *linked {
	t.Helper()
	l := &linked{lookup: &lookup{answers: map[string][][]netip.Addr{}, asked: map[string]int{}}, keys: map[string][]string{}, celeris: map[string][]*fakeExternal{}}
	roots := x509.NewCertPool()
	allow := []string{}
	for _, end := range endpoints {
		roots.AddCert(end.server.Certificate())
		if allowed {
			allow = append(allow, end.host)
		}
	}
	outbound, err := NewOutbound(allow, l.lookup, roots)
	if err != nil {
		t.Fatal(err)
	}
	l.outbound = outbound
	wire := func(deps *Deps) {
		logger := deps.Logger
		deps.SealKey, deps.Outbound = bytes.Repeat([]byte{7}, 32), outbound
		deps.Connect = func(spec ConnectionSpec) (Connected, error) { return l.connect(spec, logger) }
	}
	l.harness = newHarness(t, append([]func(*Deps){wire}, options...)...)
	l.web = l.serve()
	return l
}

func at(org, path string) string {
	return "/api/v1/orgs/" + org + "/ai" + path
}

func (s site) send(method, path, org, role, body string, headers ...string) reply {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("X-Test-Org", org)
	request.Header.Set("X-Test-Role", role)
	for index := 0; index+1 < len(headers); index += 2 {
		request.Header.Set(headers[index], headers[index+1])
	}
	recorder := httptest.NewRecorder()
	s.mux.ServeHTTP(recorder, request)
	return reply{status: recorder.Code, body: recorder.Body.Bytes()}
}

func (r reply) refusal() string {
	var out struct {
		Refusal string `json:"refusal"`
	}
	_ = json.Unmarshal(r.body, &out)
	return out.Refusal
}

func (r reply) view(t *testing.T) ConnectionView {
	t.Helper()
	var out ConnectionView
	if err := json.Unmarshal(r.body, &out); err != nil || r.status != http.StatusOK {
		t.Fatalf("connection answer: %d %s", r.status, r.body)
	}
	return out
}

func (r reply) tested(t *testing.T) TestResult {
	t.Helper()
	var out TestResult
	if err := json.Unmarshal(r.body, &out); err != nil || r.status != http.StatusOK {
		t.Fatalf("provider test answer: %d %s", r.status, r.body)
	}
	return out
}

func body(fields map[string]string) string {
	encoded, _ := json.Marshal(fields)
	return string(encoded)
}

func (l *linked) save(org, kind string, fields map[string]string) reply {
	return l.web.send(http.MethodPut, at(org, "/connections/"+kind), org, core.RoleOwner, body(fields))
}

func (l *linked) probe(org string) reply {
	return l.web.send(http.MethodPost, at(org, "/test"), org, core.RoleOwner, "")
}

func (l *linked) kind(t *testing.T, org, role, kind string) ConnectionView {
	t.Helper()
	got := l.web.send(http.MethodGet, at(org, "/connections"), org, role, "")
	var out ConnectionsView
	if err := json.Unmarshal(got.body, &out); err != nil || got.status != http.StatusOK {
		t.Fatalf("connection list: %d %s", got.status, got.body)
	}
	for _, item := range out.Items {
		if item.Kind == kind {
			return item
		}
	}
	t.Fatalf("connection list has no %s entry: %s", kind, got.body)
	return ConnectionView{}
}

func compatibleOn(limit string) SettingsInput {
	in := celerisOn(limit)
	in.Provider = ptr(ProviderCompatible)
	return in
}

func (l *linked) link(t *testing.T, org string, end *endpoint, extra ...string) {
	t.Helper()
	fields := map[string]string{"address": end.base, "decision_model": sim.ModelCompatible, "api_key": end.key}
	for index := 0; index+1 < len(extra); index += 2 {
		fields[extra[index]] = extra[index+1]
	}
	if got := l.save(org, ProviderCompatible, fields); got.status != http.StatusOK {
		t.Fatalf("connection could not be stored: %d %s", got.status, got.body)
	}
	l.put(org, compatibleOn("5.00"))
}

func actions(trail []AuditRecord, action string) []AuditRecord {
	out := []AuditRecord{}
	for _, record := range trail {
		if record.Action == action {
			out = append(out, record)
		}
	}
	return out
}

func TestProviderKeyIsWriteOnlyEverywhere(t *testing.T) {
	first, second := keyOf("a"), keyOf("b")
	end := newEndpoint(t, first)
	l := newLinked(t, []*endpoint{end}, true)
	ctx := context.Background()
	created := l.save(orgA, ProviderCompatible, map[string]string{"address": end.base + "/", "decision_model": sim.ModelCompatible, "api_key": first})
	view := created.view(t)
	if !view.Configured || view.Source != SourcePanel || !view.KeyStored || view.KeyUpdatedAt == nil || view.Address != end.base || view.DecisionModel != sim.ModelCompatible || view.DraftModel != sim.ModelCompatible || view.Revision != 1 {
		t.Fatalf("a stored connection should show its settings and that a key is stored: %s", created.body)
	}
	answers := []reply{created}
	stored, found, err := l.store.Connection(ctx, orgA, ProviderCompatible)
	if err != nil || !found || len(stored.SealedKey) < len(first)+28 || bytes.Contains(stored.SealedKey, []byte(first)) || strings.Contains(fmt.Sprintf("%s %x %+v", stored.SealedKey, stored.SealedKey, stored), first) {
		t.Fatalf("the stored column must hold a sealed value, never the key: %+v %v", stored, err)
	}
	l.put(orgA, compatibleOn("5.00"))
	ok := l.probe(orgA)
	if result := ok.tested(t); result.Outcome != "ok" || result.Provider != ProviderCompatible || result.Model != sim.ModelCompatible {
		t.Fatalf("the provider test should reach the endpoint with the stored key: %s", ok.body)
	}
	if state := end.sim.State(-1); state.Authorized != 1 || state.Unauthorized != 0 || state.KeyLeaks != 0 {
		t.Fatalf("the endpoint should have seen the key once and only as a credential: %+v", state)
	}
	l.clock.Advance(time.Hour)
	replaced := l.save(orgA, ProviderCompatible, map[string]string{"api_key": second})
	next := replaced.view(t)
	if !next.KeyStored || next.Revision != 2 || next.Address != end.base || *next.KeyUpdatedAt == *view.KeyUpdatedAt {
		t.Fatalf("replacing the key should keep the address and move the change time: %s", replaced.body)
	}
	wrong := l.probe(orgA)
	if result := wrong.tested(t); result.Outcome != ConnectionUnauthorized || end.sim.State(-1).Unauthorized != 1 {
		t.Fatalf("after the replacement the new key should be the one in use: %s", wrong.body)
	}
	back := l.save(orgA, ProviderCompatible, map[string]string{"api_key": first})
	again := l.probe(orgA)
	if result := again.tested(t); result.Outcome != "ok" || end.sim.State(-1).Authorized != 2 {
		t.Fatalf("a corrected key should be used at once, without saving the settings again: %s", again.body)
	}
	kept := l.save(orgA, ProviderCompatible, map[string]string{"draft_model": sim.ModelCompatible, "input_price": "0.50"})
	if view := kept.view(t); !view.KeyStored || view.InputPrice != "0.500000000" {
		t.Fatalf("a change without a key should keep the stored key: %s", kept.body)
	}
	still := l.probe(orgA)
	if result := still.tested(t); result.Outcome != "ok" {
		t.Fatalf("the kept key should still work: %s", still.body)
	}
	removed := l.web.send(http.MethodDelete, at(orgA, "/connections/"+ProviderCompatible+"/key"), orgA, core.RoleOwner, "")
	if view := removed.view(t); view.KeyStored || view.KeyUpdatedAt != nil || !view.Configured || view.Address != end.base {
		t.Fatalf("removing the key should leave the address and no key: %s", removed.body)
	}
	if after, _, _ := l.store.Connection(ctx, orgA, ProviderCompatible); len(after.SealedKey) != 0 {
		t.Fatalf("the sealed key was not removed from the store")
	}
	keyless := l.probe(orgA)
	if result := keyless.tested(t); result.Outcome != ConnectionUnauthorized {
		t.Fatalf("without a key the endpoint of the test refuses the call: %s", keyless.body)
	}
	if last := end.sim.State(1).Requests; len(last) != 1 || last[0].KeyPresent {
		t.Fatalf("after the removal no credential may be sent: %+v", last)
	}
	twice := l.web.send(http.MethodDelete, at(orgA, "/connections/"+ProviderCompatible+"/key"), orgA, core.RoleOwner, "")
	gone := l.web.send(http.MethodDelete, at(orgA, "/connections/"+ProviderCompatible), orgA, core.RoleOwner, "")
	if twice.status != http.StatusNotFound || twice.code() != "PROVIDER_KEY_NOT_STORED" || gone.status != http.StatusOK || gone.view(t).Source != SourceNone {
		t.Fatalf("removal answers: %d %s / %d %s", twice.status, twice.body, gone.status, gone.body)
	}
	missing := l.probe(orgA)
	absent := l.web.send(http.MethodDelete, at(orgA, "/connections/"+ProviderCompatible), orgA, core.RoleOwner, "")
	if missing.status != http.StatusConflict || missing.code() != "PROVIDER_CONNECTION_MISSING" || absent.code() != "CONNECTION_NOT_STORED" {
		t.Fatalf("without a connection the provider must not be called: %d %s / %s", missing.status, missing.body, absent.body)
	}
	answers = append(answers, ok, replaced, wrong, back, again, kept, still, removed, keyless, twice, gone, missing, absent)
	for _, role := range []string{core.RoleOwner, core.RoleAdmin, core.RoleAnalyst} {
		for _, path := range []string{"/connections", "/settings", "/status"} {
			answers = append(answers, l.web.send(http.MethodGet, at(orgA, path), orgA, role, ""))
		}
	}
	trail := l.store.AuditTrail(orgA)
	encoded, err := json.Marshal(trail)
	if err != nil {
		t.Fatal(err)
	}
	everything := l.logs.String() + string(encoded)
	for _, answer := range answers {
		everything += string(answer.body)
	}
	for _, secret := range []string{first, second} {
		if strings.Contains(everything, secret) {
			t.Fatalf("a key appeared in an answer, the log or the audit trail")
		}
	}
	changes := actions(trail, "ai.connection_update")
	seen := []string{}
	for _, change := range changes {
		seen = append(seen, fmt.Sprint(change.Summary["key"]))
		if change.ActorID != userOne || change.TargetID != orgA || change.Summary["kind"] != ProviderCompatible || change.Summary["address"] != end.base {
			t.Fatalf("audit entry of a connection change: %+v", change)
		}
	}
	if strings.Join(seen, ",") != "replaced,replaced,replaced,kept,removed" || len(actions(trail, "ai.connection_delete")) != 1 {
		t.Fatalf("the audit trail should name what happened to the key without the key: %v", seen)
	}
}

func TestSealedKeyIsBoundToItsOrganisationAndKind(t *testing.T) {
	secret := keyOf("c")
	end := newEndpoint(t, secret)
	l := newLinked(t, []*endpoint{end}, true)
	ctx := context.Background()
	l.link(t, orgA, end)
	taken, _, err := l.store.Connection(ctx, orgA, ProviderCompatible)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.store.SaveConnection(ctx, orgB, ProviderCompatible, func(Connection, bool) (Connection, AuditEntry, error) {
		return taken, AuditEntry{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	l.put(orgB, compatibleOn("5.00"))
	moved := l.probe(orgB)
	if moved.status != http.StatusConflict || moved.code() != "PROVIDER_KEY_UNREADABLE" || end.sim.State(-1).Calls[sim.EndpointCompatible] != 0 {
		t.Fatalf("a sealed key copied to another organisation must not be usable: %d %s", moved.status, moved.body)
	}
	if view := l.kind(t, orgB, core.RoleOwner, ProviderCompatible); !view.KeyStored {
		t.Fatalf("the copied row is still shown as stored: %+v", view)
	}
	if strings.Contains(l.logs.String(), secret) || !strings.Contains(l.logs.String(), "could not be opened") {
		t.Fatalf("the refusal should be logged without the key: %s", l.logs.String())
	}
	own, err := newSealer(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := newSealer(bytes.Repeat([]byte{8}, 32))
	if opened, err := own.open(orgA, ProviderCompatible, taken.SealedKey); err != nil || opened.Reveal() != secret {
		t.Fatalf("the owning organisation should open its key: %v", err)
	}
	for name, attempt := range map[string]func() (ai.Secret, error){
		"another organisation": func() (ai.Secret, error) { return own.open(orgB, ProviderCompatible, taken.SealedKey) },
		"another kind":         func() (ai.Secret, error) { return own.open(orgA, ProviderCeleris, taken.SealedKey) },
		"another installation": func() (ai.Secret, error) { return other.open(orgA, ProviderCompatible, taken.SealedKey) },
		"a cut value":          func() (ai.Secret, error) { return own.open(orgA, ProviderCompatible, taken.SealedKey[:20]) },
	} {
		if opened, err := attempt(); err == nil || !opened.Empty() || strings.Contains(err.Error(), secret) {
			t.Fatalf("%s opened the sealed key", name)
		}
	}
	one, _ := own.seal(orgA, ProviderCompatible, secret)
	two, _ := own.seal(orgA, ProviderCompatible, secret)
	if bytes.Equal(one, two) || bytes.Contains(one, []byte(secret)) {
		t.Fatal("sealing must be randomised and must not keep the key readable")
	}
	if _, err := newSealer([]byte("short")); err == nil {
		t.Fatal("a sealing key of the wrong size was accepted")
	}
}

func TestPanelKeyTakesPrecedenceAndTheInstallationKeyIsTheFallback(t *testing.T) {
	l := newLinked(t, nil, false)
	mine := "ck_" + strings.Repeat("m", 24)
	l.put(orgA, celerisOn("5.00"))
	l.put(orgB, celerisOn("5.00"))
	if view := l.kind(t, orgA, core.RoleOwner, ProviderCeleris); !view.Configured || view.Source != SourceInstallation || view.KeyStored || !view.Active {
		t.Fatalf("without a panel key the installation key is the source: %+v", view)
	}
	if result := l.probe(orgA).tested(t); result.Outcome != "ok" || l.external.classifier.count() != 1 {
		t.Fatalf("with nothing set in the panel the installation key must keep working: %+v", result)
	}
	for name, fields := range map[string]map[string]string{
		"PROVIDER_KEY_REQUIRED":  {},
		"PROVIDER_KEY_INVALID":   {"api_key": "has spaces in it"},
		"CONNECTION_FIELD_FIXED": {"api_key": mine, "address": "https://models.example.net/v1"},
	} {
		if got := l.save(orgA, ProviderCeleris, fields); got.status != http.StatusBadRequest || got.code() != name {
			t.Fatalf("%s expected: %d %s", name, got.status, got.body)
		}
	}
	if got := l.save(orgA, ProviderCeleris, map[string]string{"api_key": mine}); got.view(t).Source != SourcePanel || !got.view(t).KeyStored {
		t.Fatalf("panel key: %s", got.body)
	}
	if got := l.probe(orgA); got.status != http.StatusConflict || got.code() != "PRIVACY_CONFIRMATION_REQUIRED" {
		t.Fatalf("calls move to the key of the organisation, the declaration must be made again first: %d %s", got.status, got.body)
	}
	l.put(orgA, SettingsInput{PrivacyConfirmed: ptr(true)})
	if result := l.probe(orgA).tested(t); result.Outcome != "ok" {
		t.Fatalf("test with the panel key: %+v", result)
	}
	clients, keys := l.built(orgA)
	if len(clients) != 1 || len(keys) != 1 || keys[0] != mine || clients[0].classifier.count() != 1 || l.external.classifier.count() != 1 {
		t.Fatalf("the panel key of the organisation must take precedence over the installation key: built %d, installation calls %d", len(clients), l.external.classifier.count())
	}
	if result := l.probe(orgB).tested(t); result.Outcome != "ok" || l.external.classifier.count() != 2 {
		t.Fatalf("another organisation keeps using the installation key: %+v", result)
	}
	if clients, keys := l.built(orgB); len(clients) != 0 || len(keys) != 0 {
		t.Fatalf("the key of one organisation was used to build a client for another: %v", keys)
	}
	if got := l.web.send(http.MethodDelete, at(orgA, "/connections/"+ProviderCeleris+"/key"), orgA, core.RoleOwner, ""); got.view(t).Source != SourceInstallation {
		t.Fatalf("removing the panel key should fall back to the installation key: %s", got.body)
	}
	if got := l.probe(orgA); got.status != http.StatusConflict || got.code() != "PRIVACY_CONFIRMATION_REQUIRED" {
		t.Fatalf("calls move to the key of the installation, the declaration must be made again first: %d %s", got.status, got.body)
	}
	l.put(orgA, SettingsInput{PrivacyConfirmed: ptr(true)})
	if result := l.probe(orgA).tested(t); result.Outcome != "ok" || l.external.classifier.count() != 3 || clients[0].classifier.count() != 1 {
		t.Fatalf("after the removal the installation key is used again: %+v", result)
	}
}

func TestWithoutAnInstallationKeyThePanelKeyIsEnough(t *testing.T) {
	l := newLinked(t, nil, false, withoutKey)
	ctx := context.Background()
	mine := "ck_" + strings.Repeat("p", 24)
	_, err := l.svc.UpdateSettings(ctx, member(orgA, core.RoleOwner), celerisOn("5.00"))
	wantCode(t, err, "PROVIDER_KEY_MISSING")
	if view := l.kind(t, orgA, core.RoleOwner, ProviderCeleris); view.Configured || view.Source != SourceNone {
		t.Fatalf("no key anywhere: %+v", view)
	}
	if got := l.save(orgA, ProviderCeleris, map[string]string{"api_key": mine}); got.status != http.StatusOK {
		t.Fatalf("panel key: %d %s", got.status, got.body)
	}
	if view := l.put(orgA, celerisOn("5.00")); !view.KeyInstalled || view.Provider != ProviderCeleris {
		t.Fatalf("with a panel key the provider can be selected: %+v", view)
	}
	if result := l.probe(orgA).tested(t); result.Outcome != "ok" {
		t.Fatalf("test with the panel key only: %+v", result)
	}
	_, err = l.svc.UpdateSettings(ctx, member(orgB, core.RoleOwner), celerisOn("5.00"))
	wantCode(t, err, "PROVIDER_KEY_MISSING")
	if clients, _ := l.built(orgB); len(clients) != 0 {
		t.Fatal("a client was built for an organisation without a key")
	}
}

func TestOrganisationsNeverShareAnEndpointOrAKey(t *testing.T) {
	endA, endB := newEndpoint(t, keyOf("d")), newEndpoint(t, keyOf("e"))
	l := newLinked(t, []*endpoint{endA, endB}, true)
	l.link(t, orgA, endA)
	_, err := l.svc.UpdateSettings(context.Background(), member(orgB, core.RoleOwner), compatibleOn("5.00"))
	wantCode(t, err, "PROVIDER_CONNECTION_MISSING")
	l.link(t, orgB, endB)
	for _, org := range []string{orgA, orgB} {
		if result := l.probe(org).tested(t); result.Outcome != "ok" {
			t.Fatalf("provider test: %+v", result)
		}
	}
	l.accept(orgA, siteA, l.sample())
	l.accept(orgB, siteB, l.sample())
	l.drain()
	for org, site := range map[string]string{orgA: siteA, orgB: siteB} {
		if got := l.decide(org, site, l.inline()); len(got.Verdicts) != 1 || got.Verdicts[0].State != modelwire.StateScored || got.Provider != ProviderCompatible {
			t.Fatalf("decision through the connection of the organisation: %+v", got)
		}
	}
	for name, end := range map[string]*endpoint{"first": endA, "second": endB} {
		state := end.sim.State(-1)
		if state.Authorized != 3 || state.Unauthorized != 0 || state.KeyLeaks != 0 || len(state.Requests) != 3 {
			t.Fatalf("the %s endpoint should have seen only the calls and the key of its own organisation: authorized %d unauthorized %d", name, state.Authorized, state.Unauthorized)
		}
	}
	listed := l.web.send(http.MethodGet, at(orgB, "/connections"), orgB, core.RoleOwner, "")
	if strings.Contains(string(listed.body), endA.host) || !strings.Contains(string(listed.body), endB.host) {
		t.Fatalf("an organisation sees the address of another: %s", listed.body)
	}
	if err := endA.sim.Fail(sim.EndpointCompatible, http.StatusServiceUnavailable, "", 50); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if result := l.probe(orgA).tested(t); result.Outcome != ConnectionUnavailable {
			t.Fatalf("a failing endpoint: %+v", result)
		}
	}
	if state := l.status(orgA); state.Connection != ConnectionUnavailable {
		t.Fatalf("the failing connection should be paused: %+v", state)
	}
	if result := l.probe(orgB).tested(t); result.Outcome != "ok" || l.status(orgB).Connection != ConnectionReady {
		t.Fatalf("a failing endpoint of one organisation must not pause another: %+v", result)
	}
}

func TestAddressGuardRefusesEveryForbiddenClassWhenItIsStored(t *testing.T) {
	l := newLinked(t, nil, false)
	l.lookup.set("models.example.net", []string{publicAddress})
	l.lookup.set("rebind.example.net", []string{privateAddress})
	l.lookup.set("mixed.example.net", []string{publicAddress, privateAddress})
	l.lookup.set("meta.example.net", []string{"169.254.169.254"})
	l.lookup.set("loop.example.net", []string{"127.0.0.1"})
	l.lookup.set("six.example.net", []string{"fd12:3456::9"})
	cases := []struct {
		address, code, refusal string
	}{
		{"http://models.example.net/v1", "ENDPOINT_URL_INVALID", "scheme"},
		{"ftp://models.example.net/v1", "ENDPOINT_URL_INVALID", "scheme"},
		{"//models.example.net/v1", "ENDPOINT_URL_INVALID", "scheme"},
		{"https://user:pass@models.example.net/v1", "ENDPOINT_URL_INVALID", "userinfo"},
		{"https://token@models.example.net/v1", "ENDPOINT_URL_INVALID", "userinfo"},
		{"https://models.example.net/v1?key=1", "ENDPOINT_URL_INVALID", "syntax"},
		{"https://models.example.net/v1#part", "ENDPOINT_URL_INVALID", "syntax"},
		{"https://models.example.net:22/v1", "ENDPOINT_URL_INVALID", "port"},
		{"https://2130706433/v1", "ENDPOINT_URL_INVALID", "syntax"},
		{"https://" + strings.Repeat("a", 600) + ".example.net/v1", "ENDPOINT_URL_INVALID", "syntax"},
		{"", "ENDPOINT_URL_INVALID", "syntax"},
		{"https://127.0.0.1/v1", "ENDPOINT_TARGET_FORBIDDEN", "loopback"},
		{"https://127.8.9.10:8443/v1", "ENDPOINT_TARGET_FORBIDDEN", "loopback"},
		{"https://[::1]:8443/v1", "ENDPOINT_TARGET_FORBIDDEN", "loopback"},
		{"https://10.1.2.3/v1", "ENDPOINT_TARGET_FORBIDDEN", "private"},
		{"https://172.16.0.9/v1", "ENDPOINT_TARGET_FORBIDDEN", "private"},
		{"https://192.168.1.10:8443/v1", "ENDPOINT_TARGET_FORBIDDEN", "private"},
		{"https://[::ffff:10.0.0.1]/v1", "ENDPOINT_TARGET_FORBIDDEN", "private"},
		{"https://[fd12:3456::1]/v1", "ENDPOINT_TARGET_FORBIDDEN", "private"},
		{"https://[fec0::1]/v1", "ENDPOINT_TARGET_FORBIDDEN", "private"},
		{"https://169.254.10.10/v1", "ENDPOINT_TARGET_FORBIDDEN", "link_local"},
		{"https://[fe80::1]/v1", "ENDPOINT_TARGET_FORBIDDEN", "link_local"},
		{"https://169.254.169.254/latest/meta-data", "ENDPOINT_TARGET_FORBIDDEN", "metadata"},
		{"https://100.100.100.200/v1", "ENDPOINT_TARGET_FORBIDDEN", "metadata"},
		{"https://[fd00:ec2::254]/v1", "ENDPOINT_TARGET_FORBIDDEN", "metadata"},
		{"https://100.64.1.1/v1", "ENDPOINT_TARGET_FORBIDDEN", "shared"},
		{"https://0.0.0.0/v1", "ENDPOINT_TARGET_FORBIDDEN", "unspecified"},
		{"https://224.0.0.1/v1", "ENDPOINT_TARGET_FORBIDDEN", "multicast"},
		{"https://192.0.2.1/v1", "ENDPOINT_TARGET_FORBIDDEN", "reserved"},
		{"https://localhost/v1", "ENDPOINT_TARGET_FORBIDDEN", "name"},
		{"https://models/v1", "ENDPOINT_TARGET_FORBIDDEN", "name"},
		{"https://models.internal/v1", "ENDPOINT_TARGET_FORBIDDEN", "name"},
		{"https://model.svc.cluster.local/v1", "ENDPOINT_TARGET_FORBIDDEN", "name"},
		{"https://rebind.example.net/v1", "ENDPOINT_TARGET_FORBIDDEN", "private"},
		{"https://mixed.example.net/v1", "ENDPOINT_TARGET_FORBIDDEN", "private"},
		{"https://meta.example.net/v1", "ENDPOINT_TARGET_FORBIDDEN", "metadata"},
		{"https://loop.example.net/v1", "ENDPOINT_TARGET_FORBIDDEN", "loopback"},
		{"https://six.example.net/v1", "ENDPOINT_TARGET_FORBIDDEN", "private"},
		{"https://nowhere.example.net/v1", "ENDPOINT_TARGET_FORBIDDEN", "unresolved"},
	}
	for _, tc := range cases {
		got := l.save(orgA, ProviderCompatible, map[string]string{"address": tc.address, "decision_model": "judge-small", "api_key": keyOf("f")})
		told := tc.refusal
		if tc.code == "ENDPOINT_TARGET_FORBIDDEN" {
			told = "forbidden"
			if !strings.Contains(l.logs.String(), "class="+tc.refusal) {
				t.Errorf("%q: the server log should name the class %s", tc.address, tc.refusal)
			}
		}
		if got.status != http.StatusBadRequest || got.code() != tc.code || got.refusal() != told {
			t.Errorf("%q: expected %s (%s), got %d %s", tc.address, tc.code, told, got.status, got.body)
		}
		for _, resolved := range []string{privateAddress, "169.254.169.254", "fd12:3456::9", "127.0.0.1"} {
			if !strings.Contains(tc.address, resolved) && strings.Contains(string(got.body), resolved) {
				t.Errorf("%q: the refusal names the resolved internal address: %s", tc.address, got.body)
			}
		}
	}
	if _, found, _ := l.store.Connection(context.Background(), orgA, ProviderCompatible); found {
		t.Fatal("a refused address was stored")
	}
	if len(actions(l.store.AuditTrail(orgA), "ai.connection_update")) != 0 {
		t.Fatal("a refused change was written to the audit trail")
	}
	accepted := map[string]string{
		"https://models.example.net/v1/":            "https://models.example.net/v1",
		"HTTPS://Models.Example.NET:8443":           "https://models.example.net:8443",
		" https://models.example.net/openai/v1 ":    "https://models.example.net/openai/v1",
		"https://models.example.net.:443/v1":        "https://models.example.net/v1",
		"https://" + publicAddress + ":11434/v1///": "https://" + publicAddress + ":11434/v1",
	}
	for raw, want := range accepted {
		got := l.save(orgA, ProviderCompatible, map[string]string{"address": raw, "decision_model": "judge-small"})
		if got.status != http.StatusOK || got.view(t).Address != want {
			t.Errorf("%q should be stored as %q: %d %s", raw, want, got.status, got.body)
		}
	}
	for name, fields := range map[string]map[string]string{
		"MODEL_INVALID":        {"address": "https://models.example.net/v1", "decision_model": "two words"},
		"PRICE_INVALID":        {"input_price": "-1"},
		"PROVIDER_KEY_INVALID": {"api_key": "short"},
	} {
		if got := l.save(orgA, ProviderCompatible, fields); got.status != http.StatusBadRequest || got.code() != name {
			t.Errorf("%s expected: %d %s", name, got.status, got.body)
		}
	}
	if got := l.save(orgA, "azure", map[string]string{}); got.status != http.StatusNotFound || got.code() != "CONNECTION_KIND_UNKNOWN" {
		t.Errorf("an unknown kind: %d %s", got.status, got.body)
	}
}

func TestPrivateAddressNeedsTheInstallationAllowList(t *testing.T) {
	end := newEndpoint(t, keyOf("g"))
	closed := newLinked(t, []*endpoint{end}, false)
	if got := closed.save(orgA, ProviderCompatible, map[string]string{"address": end.base, "decision_model": sim.ModelCompatible, "api_key": end.key}); got.code() != "ENDPOINT_TARGET_FORBIDDEN" || got.refusal() != "forbidden" || !strings.Contains(closed.logs.String(), "class=loopback") {
		t.Fatalf("without the allow list a private address is refused: %d %s", got.status, got.body)
	}
	open := newLinked(t, []*endpoint{end}, true)
	open.link(t, orgA, end)
	if result := open.probe(orgA).tested(t); result.Outcome != "ok" {
		t.Fatalf("an allow-listed private address should be reachable: %+v", result)
	}
	if got := open.save(orgA, ProviderCompatible, map[string]string{"address": "https://127.0.0.1:65000/v1"}); got.code() != "ENDPOINT_TARGET_FORBIDDEN" || got.refusal() != "forbidden" || !strings.Contains(open.logs.String(), "class=loopback") {
		t.Fatalf("the exception covers one host and port only: %d %s", got.status, got.body)
	}
	if _, err := NewOutbound([]string{"not-an-entry"}, nil, nil); err == nil {
		t.Fatal("a malformed allow-list entry was accepted")
	}
}

func TestAddressIsCheckedAgainWhenTheConnectionIsDialled(t *testing.T) {
	end := newEndpoint(t, keyOf("h"))
	l := newLinked(t, []*endpoint{end}, false)
	l.redirectDials(end.host)
	address := "https://example.com:" + end.port + "/compatible/v1"
	l.lookup.set("example.com", []string{publicAddress}, []string{privateAddress})
	if got := l.save(orgA, ProviderCompatible, map[string]string{"address": address, "decision_model": sim.ModelCompatible, "api_key": end.key}); got.status != http.StatusOK {
		t.Fatalf("a public address should be stored: %d %s", got.status, got.body)
	}
	l.put(orgA, compatibleOn("5.00"))
	rebound := l.probe(orgA)
	if result := rebound.tested(t); result.Outcome != classAddressRefused || len(result.Scores) != 0 {
		t.Fatalf("a name that now resolves to a private address must be refused when dialled: %s", rebound.body)
	}
	if len(l.dials()) != 0 || end.sim.State(-1).Calls[sim.EndpointCompatible] != 0 {
		t.Fatalf("a refused address was dialled: %v", l.dials())
	}
	if state := l.status(orgA); state.LastErrorClass == nil || *state.LastErrorClass != classAddressRefused || state.Spent != "0.000000000" || state.Unreconciled != "0.000000000" {
		t.Fatalf("a refused address should be visible in the status and cost nothing: %+v", state)
	}
	l.lookup.set("example.com", []string{publicAddress, privateAddress})
	mixed := l.probe(orgA)
	if result := mixed.tested(t); result.Outcome != classAddressRefused || len(l.dials()) != 0 {
		t.Fatalf("a name with one private address among its answers must be refused: %s", mixed.body)
	}
	l.lookup.set("example.com")
	unresolved := l.probe(orgA)
	if result := unresolved.tested(t); result.Outcome != classAddressRefused {
		t.Fatalf("a name that no longer resolves must not be dialled: %s", unresolved.body)
	}
	l.lookup.set("example.com", []string{publicAddress})
	fine := l.probe(orgA)
	if result := fine.tested(t); result.Outcome != "ok" {
		t.Fatalf("with a public answer the call should pass: %s", fine.body)
	}
	if dials := l.dials(); len(dials) != 1 || dials[0] != publicAddress+":"+end.port {
		t.Fatalf("the connection must go to the address that was checked, not to a second lookup: %v", dials)
	}
	shown := string(rebound.body) + string(mixed.body) + string(unresolved.body) + l.logs.String()
	if strings.Contains(shown, privateAddress) {
		t.Fatalf("the refusal leaks the internal address: %s", shown)
	}
}

func TestRedirectToAPrivateHostIsNotFollowed(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Location", "https://"+privateAddress+"/v1/chat/completions")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	end := &endpoint{server: server, host: strings.TrimPrefix(server.URL, "https://"), base: server.URL + "/v1", key: keyOf("i")}
	l := newLinked(t, []*endpoint{end}, true)
	l.redirectDials("")
	if got := l.save(orgA, ProviderCompatible, map[string]string{"address": end.base, "decision_model": "judge-small", "api_key": end.key}); got.status != http.StatusOK {
		t.Fatalf("connection: %d %s", got.status, got.body)
	}
	l.put(orgA, compatibleOn("5.00"))
	got := l.probe(orgA)
	if result := got.tested(t); result.Outcome != "invalid_response" || len(result.Scores) != 0 || hits.Load() != 1 {
		t.Fatalf("a redirect must end the call as a provider fault: %s (hits %d)", got.body, hits.Load())
	}
	for _, dialled := range l.dials() {
		if dialled != end.host {
			t.Fatalf("the control plane followed a redirect to %s", dialled)
		}
	}
	if strings.Contains(string(got.body), privateAddress) {
		t.Fatalf("the answer names the redirect target: %s", got.body)
	}
}

func TestProviderTestNamesTheOutcomeWithoutSecretsOrAddresses(t *testing.T) {
	end := newEndpoint(t, keyOf("j"))
	l := newLinked(t, []*endpoint{end}, true)
	l.link(t, orgA, end, "decision_model", "no-such-model")
	answers := []reply{l.probe(orgA)}
	if result := answers[0].tested(t); result.Outcome != classModelNotFound || len(result.Scores) != 0 {
		t.Fatalf("an unknown model should be named: %s", answers[0].body)
	}
	if got := l.save(orgA, ProviderCompatible, map[string]string{"decision_model": sim.ModelCompatible}); got.status != http.StatusOK {
		t.Fatal(string(got.body))
	}
	reachable := l.probe(orgA)
	if result := reachable.tested(t); result.Outcome != "ok" || result.Model != sim.ModelCompatible || result.Provider != ProviderCompatible || result.Cost != "0.000000000" || len(result.Scores) != 1 || result.Connection != ConnectionReady {
		t.Fatalf("a reachable endpoint: %s", reachable.body)
	}
	answers = append(answers, reachable)
	for _, kind := range []string{sim.KindNotJSON, sim.KindOutOfRange, sim.KindMissingAnswers, sim.KindSchemaInvalid, sim.KindTruncated, sim.KindWrongShape} {
		before := end.sim.State(0).Calls[sim.EndpointCompatible]
		if err := end.sim.Malformed(sim.EndpointCompatible, kind, 1); err != nil {
			t.Fatal(err)
		}
		got := l.probe(orgA)
		if result := got.tested(t); result.Outcome != "invalid_response" || len(result.Scores) != 0 {
			t.Fatalf("%s: an unparseable answer must be a fault and never a score: %s", kind, got.body)
		}
		if after := end.sim.State(0).Calls[sim.EndpointCompatible]; after != before+1 {
			t.Fatalf("%s: an unparseable answer was retried %d times", kind, after-before-1)
		}
		answers = append(answers, got)
	}
	if err := end.sim.Drop(sim.EndpointCompatible, 3); err != nil {
		t.Fatal(err)
	}
	dropped := l.probe(orgA)
	if result := dropped.tested(t); result.Outcome != ConnectionUnavailable {
		t.Fatalf("a dropped connection: %s", dropped.body)
	}
	if got := l.save(orgA, ProviderCompatible, map[string]string{"api_key": keyOf("w")}); got.status != http.StatusOK {
		t.Fatal(string(got.body))
	}
	refused := l.probe(orgA)
	halted := l.probe(orgA)
	calls := end.sim.State(0).Calls[sim.EndpointCompatible]
	if refused.tested(t).Outcome != ConnectionUnauthorized || halted.tested(t).Outcome != ConnectionUnauthorized || halted.tested(t).Connection != ConnectionUnauthorized {
		t.Fatalf("a rejected key: %s / %s", refused.body, halted.body)
	}
	if again := l.probe(orgA); end.sim.State(0).Calls[sim.EndpointCompatible] != calls || again.tested(t).Outcome != ConnectionUnauthorized {
		t.Fatal("after a rejected key no further call may be made until the key is replaced")
	}
	if got := l.save(orgA, ProviderCompatible, map[string]string{"api_key": end.key}); got.status != http.StatusOK {
		t.Fatal(string(got.body))
	}
	recovered := l.probe(orgA)
	if result := recovered.tested(t); result.Outcome != "ok" {
		t.Fatalf("a replaced key should be tried at once: %s", recovered.body)
	}
	answers = append(answers, dropped, refused, halted, recovered)
	for _, answer := range answers {
		for _, hidden := range []string{end.key, keyOf("w"), end.host, "127.0.0.1"} {
			if strings.Contains(string(answer.body), hidden) {
				t.Fatalf("a provider test answer carries %q: %s", hidden, answer.body)
			}
		}
	}
	runs := actions(l.store.AuditTrail(orgA), "ai.test_run")
	if len(runs) != len(answers)+1 || runs[0].Summary["outcome"] != classModelNotFound || runs[1].Summary["outcome"] != "ok" {
		t.Fatalf("every provider test should be in the audit trail with its outcome: %d entries", len(runs))
	}
}

func TestOnlyOwnerAndAdminChangeTheConnectionAfterRecentSignIn(t *testing.T) {
	end := newEndpoint(t, keyOf("k"))
	l := newLinked(t, []*endpoint{end}, true)
	fields := body(map[string]string{"address": end.base, "decision_model": sim.ModelCompatible, "api_key": end.key})
	path := at(orgA, "/connections/"+ProviderCompatible)
	for _, role := range []string{core.RoleAnalyst, core.RoleDeveloper, core.RolePublisher, core.RoleReadOnly} {
		for _, method := range []string{http.MethodPut, http.MethodDelete} {
			if got := l.web.send(method, path, orgA, role, fields); got.status != http.StatusForbidden || got.code() != "PERMISSION_DENIED" {
				t.Fatalf("%s as %s: %d %s", method, role, got.status, got.body)
			}
		}
	}
	stale := l.web.send(http.MethodPut, path, orgA, core.RoleOwner, fields, "X-Test-Reauth-Age", "11m")
	withKey := l.web.send(http.MethodPut, path, orgA, core.RoleOwner, fields, "X-Test-Key", "1")
	foreign := l.web.send(http.MethodPut, path, orgB, core.RoleOwner, fields)
	if stale.status != http.StatusForbidden || stale.code() != "REAUTH_REQUIRED" || withKey.code() != "SESSION_REQUIRED" || foreign.status != http.StatusNotFound {
		t.Fatalf("a stale session, a management key and a foreign organisation must be refused: %s / %s / %s", stale.body, withKey.body, foreign.body)
	}
	if _, found, _ := l.store.Connection(context.Background(), orgA, ProviderCompatible); found || len(l.store.AuditTrail(orgA)) != 0 {
		t.Fatal("a refused request changed the connection")
	}
	for _, role := range []string{core.RoleOwner, core.RoleAdmin} {
		if got := l.web.send(http.MethodPut, path, orgA, role, fields); got.status != http.StatusOK {
			t.Fatalf("%s should be allowed: %d %s", role, got.status, got.body)
		}
	}
	for _, suffix := range []string{"", "/key"} {
		if got := l.web.send(http.MethodDelete, path+suffix, orgA, core.RoleAdmin, "", "X-Test-Reauth-Age", "1h"); got.code() != "REAUTH_REQUIRED" {
			t.Fatalf("removal after an old sign-in: %d %s", got.status, got.body)
		}
	}
	reader := l.web.send(http.MethodGet, at(orgA, "/connections"), orgA, core.RoleAnalyst, "")
	var listed ConnectionsView
	if err := json.Unmarshal(reader.body, &listed); err != nil || reader.status != http.StatusOK || listed.Editable || len(listed.Items) != 2 {
		t.Fatalf("a reader should get the state as read-only: %d %s", reader.status, reader.body)
	}
	if view := l.kind(t, orgA, core.RoleAnalyst, ProviderCompatible); !view.KeyStored || view.Address != end.base || strings.Contains(string(reader.body), end.key) {
		t.Fatalf("a reader sees that a key is stored, never the key: %s", reader.body)
	}
	if got := l.web.send(http.MethodGet, at(orgA, "/connections"), orgA, core.RoleReadOnly, ""); got.status != http.StatusForbidden {
		t.Fatalf("a role without the audit right: %d", got.status)
	}
	var owner ConnectionsView
	_ = json.Unmarshal(l.web.send(http.MethodGet, at(orgA, "/connections"), orgA, core.RoleOwner, "").body, &owner)
	if !owner.Editable || !owner.InstallationKey {
		t.Fatalf("the owner view: %+v", owner)
	}
	if _, err := l.svc.SaveConnection(context.Background(), keyActor(orgA, core.OrgUpdate), ProviderCompatible, ConnectionInput{}); CodeOf(err) != "PERMISSION_DENIED" {
		t.Fatalf("a management key reached the service: %v", err)
	}
}

func TestSwitchingBetweenExternalProvidersNeedsANewConsent(t *testing.T) {
	end := newEndpoint(t, keyOf("l"))
	l := newLinked(t, []*endpoint{end}, true)
	ctx := context.Background()
	owner := member(orgA, core.RoleOwner)
	l.put(orgA, celerisOn("5.00"))
	_, err := l.svc.UpdateSettings(ctx, owner, SettingsInput{Provider: ptr(ProviderCompatible), Acknowledgement: ptr(ExternalAcknowledgement), PrivacyConfirmed: ptr(true)})
	wantCode(t, err, "PROVIDER_CONNECTION_MISSING")
	if got := l.save(orgA, ProviderCompatible, map[string]string{"address": end.base, "decision_model": sim.ModelCompatible, "api_key": end.key}); got.status != http.StatusOK {
		t.Fatal(string(got.body))
	}
	_, err = l.svc.UpdateSettings(ctx, owner, SettingsInput{Provider: ptr(ProviderCompatible), PrivacyConfirmed: ptr(true)})
	wantCode(t, err, "ACKNOWLEDGEMENT_REQUIRED")
	_, err = l.svc.UpdateSettings(ctx, owner, SettingsInput{Provider: ptr(ProviderCompatible), Acknowledgement: ptr(ExternalAcknowledgement)})
	wantCode(t, err, "PRIVACY_CONFIRMATION_REQUIRED")
	before := l.put(orgA, SettingsInput{})
	l.clock.Advance(time.Hour)
	after := l.put(orgA, SettingsInput{Provider: ptr(ProviderCompatible), Acknowledgement: ptr(ExternalAcknowledgement), PrivacyConfirmed: ptr(true)})
	if after.Provider != ProviderCompatible || !after.KeyInstalled || after.PrivacyConfirmedAt == nil || *after.PrivacyConfirmedAt == *before.PrivacyConfirmedAt {
		t.Fatalf("the declaration should be stamped again for the new provider: %+v", after)
	}
	_, err = l.svc.UpdateSettings(ctx, owner, SettingsInput{Provider: ptr("azure")})
	wantCode(t, err, "PROVIDER_INVALID")
	if view := l.kind(t, orgA, core.RoleOwner, ProviderCompatible); !view.Active || l.kind(t, orgA, core.RoleOwner, ProviderCeleris).Active {
		t.Fatalf("the selected provider should be marked: %+v", view)
	}
}

func TestReviewDraftAndDecisionUseTheConnectionAndItsPrices(t *testing.T) {
	end := newEndpoint(t, keyOf("n"))
	l := newLinked(t, []*endpoint{end}, true)
	ctx := context.Background()
	l.link(t, orgA, end, "input_price", "2", "output_price", "6.5")
	l.put(orgA, SettingsInput{DraftAssist: ptr(true)})
	hostile := l.sample(func(s *aisample.Sample) { s.Excerpt = "chairs " + sim.MarkerHostile; s.Field.Length = len(s.Excerpt) })
	l.accept(orgA, siteA, hostile)
	l.drain()
	stored := l.reviews(orgA)
	if len(stored) != 1 || stored[0].State != StateReviewed || stored[0].Scores[ai.QuestionContradictsUse] != sim.ScoreHostile || stored[0].Provider != ProviderCompatible || stored[0].Model != sim.ModelCompatible || stored[0].CostNanoUSD <= 0 {
		t.Fatalf("background review through the connection: %+v", stored)
	}
	price := ai.Price{InputNanoUSDPerMTok: 2_000_000_000, OutputNanoUSDPerMTok: 6_500_000_000}
	if want := price.Cost(stored[0].InputTokens, 0, stored[0].OutputTokens); stored[0].CostNanoUSD != want || l.status(orgA).Spent != ai.FormatUSD(want) {
		t.Fatalf("the cost should follow the entered prices and the reported usage: %d, want %d, status %s", stored[0].CostNanoUSD, want, l.status(orgA).Spent)
	}
	got := l.decide(orgA, siteA, l.inline(func(s *aisample.Sample) {
		s.Excerpt = "chairs " + sim.MarkerScore + "85"
		s.Field.Length = len(s.Excerpt)
	}))
	if len(got.Verdicts) != 1 || got.Verdicts[0].State != modelwire.StateScored || got.Verdicts[0].Score != 0.85 || got.Provider != ProviderCompatible || got.Model != sim.ModelCompatible {
		t.Fatalf("model decision through the connection: %+v", got)
	}
	assisted, err := l.svc.DraftAssist(ctx, member(orgA, core.RoleOwner), ai.DraftRequest{Method: "GET", Path: "/search", Description: "Product search. The `q` parameter is required free text of at most 100 characters."})
	if err != nil || !assisted.Used || assisted.Provider != ProviderCompatible || assisted.Model != sim.ModelCompatible || len(assisted.Draft.Parameters) == 0 {
		t.Fatalf("draft assistance through the connection: %+v %v", assisted, err)
	}
	if err := end.sim.Malformed(sim.EndpointCompatible, sim.KindNotJSON, 1); err != nil {
		t.Fatal(err)
	}
	l.accept(orgA, siteA, l.sample())
	l.drain()
	failed := l.reviews(orgA)[0]
	if failed.State != StateFailed || failed.ErrorClass != "invalid_response" || len(failed.Scores) != 0 {
		t.Fatalf("an unparseable answer must fail the review and store no score: %+v", failed)
	}
	if err := end.sim.Malformed(sim.EndpointCompatible, sim.KindOutOfRange, 1); err != nil {
		t.Fatal(err)
	}
	unjudged := l.decide(orgA, siteA, l.inline())
	if len(unjudged.Verdicts) != 1 || unjudged.Verdicts[0].State != modelwire.StateUnavailable || unjudged.Verdicts[0].Class != modelwire.ClassProvider || unjudged.Verdicts[0].Score != 0 {
		t.Fatalf("an unparseable answer in decision mode is a provider fault, not a score: %+v", unjudged)
	}
	state := end.sim.State(-1)
	if state.KeyLeaks != 0 || state.Unauthorized != 0 {
		t.Fatalf("simulator state: %+v", state)
	}
	for _, call := range state.Requests {
		var sent struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(call.Body), &sent); err != nil || len(sent.Messages) != 2 || strings.Contains(sent.Messages[0].Content, sim.MarkerHostile) || strings.Contains(sent.Messages[0].Content, "chairs") {
			t.Fatalf("sampled text must stay in the data message: %s", call.Body)
		}
	}
	tight := SettingsInput{MonthlyCap: ptr("0.000000001")}
	l.put(orgA, tight)
	l.accept(orgA, siteA, l.sample())
	l.drain()
	if capped := l.reviews(orgA)[0]; capped.State != StateSkippedBudget {
		t.Fatalf("the monthly cap of the organisation must stop calls to a custom endpoint: %+v", capped)
	}
}

func TestFreeEndpointStillObeysTheCapSwitch(t *testing.T) {
	end := newEndpoint(t, keyOf("o"))
	l := newLinked(t, []*endpoint{end}, true)
	l.link(t, orgA, end)
	for range 3 {
		l.accept(orgA, siteA, l.sample())
	}
	l.drain()
	if states := l.states(orgA); states[StateReviewed] != 3 {
		t.Fatalf("reviews through a free endpoint: %v", states)
	}
	if state := l.status(orgA); state.Spent != "0.000000000" || state.Reserved != "0.000000000" || state.Unreconciled != "0.000000000" {
		t.Fatalf("an endpoint without prices books no spending: %+v", state)
	}
	_, err := l.svc.UpdateSettings(context.Background(), member(orgA, core.RoleOwner), SettingsInput{MonthlyCap: ptr("0")})
	if err != nil {
		t.Fatal(err)
	}
	before := end.sim.State(0).Calls[sim.EndpointCompatible]
	if got := l.probe(orgA); got.status != http.StatusConflict || got.code() != "MONTHLY_CAP_REQUIRED" || end.sim.State(0).Calls[sim.EndpointCompatible] != before {
		t.Fatalf("a cap of 0 must stop every call, also to a free endpoint: %d %s", got.status, got.body)
	}
}

func TestOperatorCanForbidConnectionsSetInThePanel(t *testing.T) {
	end := newEndpoint(t, keyOf("r"))
	l := newLinked(t, []*endpoint{end}, true, func(deps *Deps) { deps.PanelForbidden = true })
	ctx := context.Background()
	own, err := newSealer(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for kind, conn := range map[string]Connection{
		ProviderCompatible: {Address: end.base, DecisionModel: sim.ModelCompatible, DraftModel: sim.ModelCompatible},
		ProviderCeleris:    {},
	} {
		sealed, err := own.seal(orgA, kind, end.key)
		if err != nil {
			t.Fatal(err)
		}
		conn.SealedKey, conn.KeyUpdatedAt, conn.UpdatedAt = sealed, l.clock.Now(), l.clock.Now()
		if _, err := l.store.SaveConnection(ctx, orgA, kind, func(Connection, bool) (Connection, AuditEntry, error) { return conn, AuditEntry{}, nil }); err != nil {
			t.Fatal(err)
		}
	}
	for _, attempt := range []reply{
		l.save(orgA, ProviderCompatible, map[string]string{"address": end.base, "decision_model": sim.ModelCompatible}),
		l.save(orgA, ProviderCeleris, map[string]string{"api_key": "ck_" + strings.Repeat("f", 24)}),
		l.web.send(http.MethodDelete, at(orgA, "/connections/"+ProviderCompatible+"/key"), orgA, core.RoleOwner, ""),
		l.web.send(http.MethodDelete, at(orgA, "/connections/"+ProviderCompatible), orgA, core.RoleOwner, ""),
	} {
		if attempt.status != http.StatusForbidden || attempt.code() != "PANEL_CONNECTIONS_FORBIDDEN" {
			t.Fatalf("every connection route must be refused: %d %s", attempt.status, attempt.body)
		}
	}
	if kept, found, _ := l.store.Connection(ctx, orgA, ProviderCompatible); !found || kept.Address != end.base {
		t.Fatal("a refused request changed a stored row")
	}
	var listed ConnectionsView
	got := l.web.send(http.MethodGet, at(orgA, "/connections"), orgA, core.RoleOwner, "")
	if err := json.Unmarshal(got.body, &listed); err != nil || listed.Allowed || listed.Editable || len(listed.Items) != 2 {
		t.Fatalf("the list should say that panel connections are not allowed: %s", got.body)
	}
	for _, item := range listed.Items {
		if item.KeyStored || item.Source == SourcePanel || item.Kind == ProviderCompatible && item.Configured {
			t.Fatalf("a stored row must not be shown as in use: %+v", item)
		}
	}
	_, err = l.svc.UpdateSettings(ctx, member(orgA, core.RoleOwner), compatibleOn("5.00"))
	wantCode(t, err, "PROVIDER_CONNECTION_MISSING")
	l.put(orgA, celerisOn("5.00"))
	if result := l.probe(orgA).tested(t); result.Outcome != "ok" || l.external.classifier.count() != 1 {
		t.Fatalf("with panel connections forbidden the installation key is used: %+v", result)
	}
	if clients, keys := l.built(orgA); len(clients) != 0 || len(keys) != 0 {
		t.Fatalf("a stored panel key was opened although panel connections are forbidden: %d", len(keys))
	}
	if _, err := l.store.UpdateSettings(ctx, orgB, func(current Settings) (Settings, AuditEntry, error) {
		current.Provider, current.ExternalCalls, current.PrivacyConfirmed, current.TrafficReview, current.MonthlyCapNanoUSD = ProviderCompatible, true, true, true, 5_000_000_000
		current.PrivacyConfirmedBy, current.PrivacyConfirmedAt = userOne, l.clock.Now()
		return current, AuditEntry{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.store.SaveConnection(ctx, orgB, ProviderCompatible, func(Connection, bool) (Connection, AuditEntry, error) {
		return Connection{Address: end.base, DecisionModel: sim.ModelCompatible, DraftModel: sim.ModelCompatible, UpdatedAt: l.clock.Now()}, AuditEntry{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	stopped := l.probe(orgB)
	if stopped.status != http.StatusConflict || stopped.code() != "PROVIDER_CONNECTION_MISSING" || end.sim.State(0).Calls[sim.EndpointCompatible] != 0 {
		t.Fatalf("an organisation that selected a custom endpoint earlier must make no call: %d %s", stopped.status, stopped.body)
	}
	if state, err := l.svc.ProviderState(ctx, orgB); err != nil || state != ConnectionDisabled {
		t.Fatalf("provider state: %q %v", state, err)
	}
}

func TestConnectionAnswersAreNotCached(t *testing.T) {
	l := newLinked(t, nil, false)
	request := httptest.NewRequest(http.MethodGet, at(orgA, "/connections"), io.NopCloser(strings.NewReader("")))
	request.Header.Set("X-Test-Org", orgA)
	request.Header.Set("X-Test-Role", core.RoleOwner)
	recorder := httptest.NewRecorder()
	l.web.mux.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("connection state must not be cached: %d %q", recorder.Code, recorder.Header().Get("Cache-Control"))
	}
}
