package gateway

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/modelwire"
	"wafcore/internal/policy"
	"wafcore/internal/quarantine"
	"wafcore/internal/ratelimit"
	"wafcore/internal/sampler"
	"wafcore/internal/session"
	"wafcore/internal/starter"
	"wafcore/internal/usage"
	"wafcore/internal/usagewire"
)

type countingLimiter struct {
	next  ratelimit.Limiter
	takes atomic.Int64
}

func (c *countingLimiter) Take(ctx context.Context, key string, rule ratelimit.Rule, now time.Time) ratelimit.Result {
	c.takes.Add(1)
	return c.next.Take(ctx, key, rule, now)
}

type probeWorld struct {
	*Gateway
	prober   *Prober
	options  Options
	origin   *origin
	enforcer *fakeEnforcer
	model    *fakeModel
	sampler  *sampler.Sampler
	limiter  *countingLimiter
	usage    *usage.Collector
	store    *quarantine.Store
	clean    *fakeSanitizer
	unseen   *Unseen
	mu       sync.Mutex
	minutes  []usagewire.Minute
	events   []usage.Event
	revoked  int
	withheld int
}

func probeBundle(t *testing.T) *policy.Bundle {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	short, long := 40, 400
	bundle.Routes = append(bundle.Routes, policy.Route{
		ID: "notes-v1", Method: "POST", Path: "/teams/{team}/notes", Mode: "enforce", AdditionalQuery: "reject",
		PathParams: []policy.Param{{Name: "team", Type: "string", Required: true, MaxLength: &short}},
		Query:      []policy.Param{{Name: "topic", Type: "string", MaxLength: &short, Purpose: "Short topic label chosen by the author", Review: true}},
		Body: &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{
			{Name: "text", Type: "string", Required: true, MaxLength: &long, Purpose: "Free text note shown to team members", Review: true},
		}},
	}, policy.Route{
		ID: "album-v1", Method: "POST", Path: "/album", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
		Body: &policy.Body{
			Kind: policy.BodyMultipart, MaxBytes: 16384, Required: true, Additional: "reject",
			Fields: []policy.Param{{Name: "title", Type: "string", MaxLength: &short}},
			Files:  []policy.File{{Name: "image", Required: true, Types: []string{"image/jpeg", "image/png"}, MaxBytes: 4096, MaxPixels: 1_000_000, MaxWidth: 2000, MaxHeight: 2000}},
			Upload: &policy.Upload{AsyncOverBytes: 1024, JobTTLSeconds: 60},
		},
	}, policy.Route{ID: "login-v1", Method: "POST", Path: "/login", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, Session: "renew"},
		policy.Route{ID: "ping-v1", Method: "HEAD", Path: "/ping", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}})
	return bundle
}

func probeGateway(t *testing.T, handler http.HandlerFunc) *probeWorld {
	t.Helper()
	snap, err := engine.Compile(probeBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	w := &probeWorld{origin: newOrigin(t, handler), enforcer: &fakeEnforcer{restricted: map[string][2]string{}}, model: &fakeModel{reply: scoring(nil)}, clean: &fakeSanitizer{}, unseen: NewUnseen(64, 16)}
	w.limiter = &countingLimiter{next: ratelimit.New(ratelimit.Config{Local: ratelimit.NewMemory(1024)})}
	w.sampler = inliner(t, snap)
	w.sampler.Configure(everything())
	w.usage, err = usage.New(usage.Config{
		Dir: t.TempDir() + "/usage", Log: io.Discard,
		Send: func(_ context.Context, batch usagewire.Batch) (usagewire.Reply, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.minutes = append(w.minutes, batch.Minutes...)
			return usagewire.Reply{Accepted: len(batch.Minutes)}, nil
		},
		SendEvents: func(_ context.Context, batch []usage.Event) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.events = append(w.events, batch...)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.usage.Close() })
	w.store, err = quarantine.Open(quarantine.Config{Dir: filepath.Join(t.TempDir(), "held"), Scope: "demo/test", Meta: quarantine.NewMemoryMeta()})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := session.Derive(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	deny := session.NewDenylist()
	target, err := url.Parse(w.origin.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	w.options = Options{
		Target: target, Transport: w.origin.server.Client().Transport, RecordCapacity: 256,
		Sessions: &Sessions{Keys: keys, Deny: deny, Revoke: func(ref string, until time.Time) {
			w.mu.Lock()
			w.revoked++
			w.mu.Unlock()
			deny.Add(ref, until)
		}},
		Enforcer: w.enforcer, Uploads: &Uploads{Sanitizer: w.clean, Store: w.store, Workers: 1}, Sampler: w.sampler,
		Usage: w.usage.Meter, Events: w.usage.Events, Limiter: w.limiter, Unseen: w.unseen,
		Withheld: func(Record) {
			w.mu.Lock()
			w.withheld++
			w.mu.Unlock()
		},
		Judge: &Judge{Mode: ModelEnforce, Scope: ModelScopeAll, Threshold: 0.80, MaxFields: 8, Concurrency: 8, Timeout: 2 * time.Second, Samples: w.sampler, Ask: w.model.ask},
	}
	w.Gateway, err = New(w.options)
	if err != nil {
		t.Fatal(err)
	}
	w.Swap(snap)
	w.prober, err = NewProber(w.Gateway, w.options)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *probeWorld) probe(item ProbeItem) ProbeOutcome {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return w.prober.Probe(ctx, item, true)
}

func (w *probeWorld) ledger(t *testing.T) (usagewire.Counts, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	w.usage.Flush(ctx)
	w.mu.Lock()
	defer w.mu.Unlock()
	var total usagewire.Counts
	for _, minute := range w.minutes {
		total = total.Add(minute.Totals)
	}
	return total, len(w.events)
}

func (w *probeWorld) real(item ProbeItem) *httptest.ResponseRecorder {
	target := item.Path
	if item.Query != "" {
		target += "?" + item.Query
	}
	return send(w.Gateway, item.Method, target, func(r *http.Request) {
		if item.Body != "" || item.ContentType != "" {
			r.Header.Set("Content-Type", item.ContentType)
			r.Body = io.NopCloser(strings.NewReader(item.Body))
			r.ContentLength = int64(len(item.Body))
		}
	})
}

const probeOrder = `{"sku":"ABC-1234","quantity":2}`

func probeCases() []ProbeItem {
	return []ProbeItem{
		{N: 0, Method: "GET", Path: "/search", Query: "q=kettle&page=2"},
		{N: 1, Method: "GET", Path: "/search", Query: "q=pen&page=0"},
		{N: 2, Method: "GET", Path: "/search", Query: "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"},
		{N: 3, Method: "GET", Path: "/search", Query: "q=1%27%20OR%20%271%27%3D%271"},
		{N: 4, Method: "GET", Path: "/nowhere"},
		{N: 5, Method: "DELETE", Path: "/search", Query: "q=pen"},
		{N: 6, Method: "HEAD", Path: "/search", Query: "q=pen"},
		{N: 7, Method: "POST", Path: "/orders", ContentType: "application/json", Body: probeOrder},
		{N: 8, Method: "POST", Path: "/orders", ContentType: "application/json", Body: `{"sku":`},
		{N: 9, Method: "POST", Path: "/orders", ContentType: "text/plain", Body: probeOrder},
		{N: 10, Method: "POST", Path: "/orders"},
		{N: 11, Method: "POST", Path: "/feedback", ContentType: "application/json", Body: `{"rating":9}`},
		{N: 12, Method: "POST", Path: "/feedback", ContentType: "application/json", Body: `{"rating":4}`},
		{N: 13, Method: "POST", Path: "/teams/blue/notes", Query: "topic=standup", ContentType: "application/json", Body: `{"text":"meet at nine"}`},
		{N: 14, Method: "POST", Path: "/teams/blue/notes", ContentType: "application/json", Body: `{"text":"<script>alert(1)</script>"}`},
		{N: 15, Method: "GET", Path: "/limited"},
		{N: 16, Method: "GET", Path: "/search/../admin"},
		{N: 17, Method: "PUT", Path: "/orders", ContentType: "application/json", Body: probeOrder},
		{N: 18, Method: "HEAD", Path: "/ping"},
		{N: 19, Method: "GET", Path: "/search", Query: "q=caf%C3%A9+au+lait&page=3"},
		{N: 20, Method: "GET", Path: "//search", Query: "q=pen"},
		{N: 21, Method: "GET", Path: "/search", Query: "q=%zz"},
	}
}

func TestProbeDecisionEqualsTheOneARealRequestGets(t *testing.T) {
	w := probeGateway(t, nil)
	blocked := 0
	for _, item := range probeCases() {
		answered := w.real(item)
		want := record(t, w.Gateway, answered.Header().Get("X-Request-Id"))
		got := w.probe(item)
		route := want.RouteID
		if route == engine.RouteUnmatched {
			route = ""
		}
		status := 0
		if want.Action != engine.ActionAllow {
			status = want.HTTPStatus
			blocked++
		}
		if got.N != item.N || got.Action != want.Action || got.WouldAction != want.WouldAction || got.Origin != want.Origin || got.Reason != want.ReasonCode || got.Route != route || got.Mode != want.Mode || got.Status != status || got.Error != "" || got.Forwarded || got.OriginStatus != 0 || got.MS <= 0 {
			t.Errorf("item %d %s %s?%s\n  probe %+v\n   real action=%s would=%s origin=%s reason=%s route=%s mode=%s status=%d", item.N, item.Method, item.Path, item.Query, got, want.Action, want.WouldAction, want.Origin, want.ReasonCode, want.RouteID, want.Mode, want.HTTPStatus)
		}
	}
	if blocked < 8 {
		t.Fatalf("the cases must cover refusals, only %d were refused", blocked)
	}
}

func TestProbeForwardsOnlyAllowedItemsMarkedForwardWithGetOrHead(t *testing.T) {
	w := probeGateway(t, nil)
	steps := []struct {
		item      ProbeItem
		forwarded bool
		status    int
		problem   string
	}{
		{ProbeItem{N: 0, Method: "GET", Path: "/search", Query: "q=kettle"}, false, 0, ""},
		{ProbeItem{N: 1, Method: "GET", Path: "/search", Query: "q=kettle", Forward: true}, true, 200, ""},
		{ProbeItem{N: 2, Method: "HEAD", Path: "/ping", Forward: true}, true, 200, ""},
		{ProbeItem{N: 3, Method: "GET", Path: "/search", Query: "q=pen&page=0", Forward: true}, false, 400, ""},
		{ProbeItem{N: 4, Method: "GET", Path: "/search", Query: "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", Forward: true}, false, 403, ""},
		{ProbeItem{N: 5, Method: "GET", Path: "/nowhere", Forward: true}, false, 403, ""},
		{ProbeItem{N: 6, Method: "POST", Path: "/orders", ContentType: "application/json", Body: probeOrder, Forward: true}, false, 0, ProbeForwardRefused},
		{ProbeItem{N: 7, Method: "PUT", Path: "/orders", ContentType: "application/json", Body: probeOrder, Forward: true}, false, 405, ""},
		{ProbeItem{N: 8, Method: "POST", Path: "/feedback", ContentType: "application/json", Body: `{"rating":9}`, Forward: true}, false, 0, ProbeForwardRefused},
		{ProbeItem{N: 9, Method: "POST", Path: "/orders", ContentType: "application/json", Body: probeOrder}, false, 0, ""},
		{ProbeItem{N: 10, Method: "DELETE", Path: "/search", Query: "q=kettle", Forward: true}, false, 405, ""},
	}
	hits := int64(0)
	for _, step := range steps {
		got := w.probe(step.item)
		if step.forwarded {
			hits++
		}
		if got.Forwarded != step.forwarded || got.Error != step.problem || w.origin.hits.Load() != hits {
			t.Fatalf("item %d: %+v, origin hits %d, want forwarded=%v error=%q and %d hits", step.item.N, got, w.origin.hits.Load(), step.forwarded, step.problem, hits)
		}
		if step.forwarded && (got.Status != 200 || got.OriginStatus != 200 || got.Action != engine.ActionAllow) {
			t.Fatalf("item %d: a forwarded item reports the application status: %+v", step.item.N, got)
		}
		if !step.forwarded && (got.OriginStatus != 0 || (step.status != 405 && got.Status != step.status)) {
			t.Fatalf("item %d: %+v, want status %d", step.item.N, got, step.status)
		}
	}
	seen := w.origin.last.Load()
	if seen == nil || seen.Method != "HEAD" || seen.URL.Path != "/ping" || seen.URL.RawQuery != "" || seen.Host != "shop.example.com" || !requestID.MatchString(seen.Header.Get("X-Request-Id")) {
		t.Fatalf("the application saw %+v", seen)
	}
	if seen.Header.Get("X-Forwarded-For") != "" || seen.Header.Get("Cookie") != "" || seen.Header.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("a probe carries no client address and no cookie: %v", seen.Header)
	}
	held := w.prober.Probe(context.Background(), ProbeItem{N: 11, Method: "GET", Path: "/search", Query: "q=kettle", Forward: true}, false)
	if held.Forwarded || held.Error != ProbeNotForwarded || held.Action != engine.ActionAllow || held.Status != 0 || w.origin.hits.Load() != hits {
		t.Fatalf("an agent that cannot forward decided %+v, origin hits %d", held, w.origin.hits.Load())
	}
	if plain := w.prober.Probe(context.Background(), ProbeItem{N: 12, Method: "GET", Path: "/search", Query: "q=kettle"}, false); plain.Error != "" || plain.Forwarded {
		t.Fatalf("an item that did not ask to be forwarded carries no error: %+v", plain)
	}
	for round := range 40 {
		stream := w.probe(ProbeItem{N: 13, Method: "GET", Path: "/events", Forward: true})
		if stream.Action != engine.ActionAllow || stream.Route != "events-v1" || stream.Forwarded || stream.Status != 0 || stream.Error != ProbeNotForwarded || w.origin.hits.Load() != hits {
			t.Fatalf("round %d: a streaming route is decided and never opened: %+v, origin hits %d", round, stream, w.origin.hits.Load())
		}
	}
	socket := w.probe(ProbeItem{N: 14, Method: "GET", Path: "/ws/echo", Forward: true})
	plain := send(w.Gateway, "GET", "/ws/echo", nil)
	if want := record(t, w.Gateway, plain.Header().Get("X-Request-Id")); socket.Reason != want.ReasonCode || socket.Status != plain.Code || socket.Action != want.Action || socket.Forwarded || w.origin.hits.Load() != hits {
		t.Fatalf("a socket route without a handshake: probe %+v, real %d %s", socket, plain.Code, want.ReasonCode)
	}
}

func TestProbeLeavesNoTraceInSessionsCountersLedgersOrReview(t *testing.T) {
	w := probeGateway(t, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json; charset=utf-8")
		if strings.Contains(r.URL.RawQuery, "leak") {
			io.WriteString(rw, `{"query":"book","page":1,"items":[],"internal_cost":7}`)
			return
		}
		if strings.Contains(r.URL.RawQuery, "broken") {
			rw.WriteHeader(http.StatusInternalServerError)
		}
		io.WriteString(rw, `{"query":"book","page":1,"items":[]}`)
	})
	items := probeCases()
	for index := range items {
		items[index].Forward = items[index].Method == "GET" || items[index].Method == "HEAD"
	}
	kind, upload := uploadBody(t, "Winter", bytes.Repeat([]byte("p"), 2000), "image/png")
	items = append(items,
		ProbeItem{N: 30, Method: "GET", Path: "/search", Query: "q=leak", Forward: true},
		ProbeItem{N: 31, Method: "GET", Path: "/search", Query: "q=broken", Forward: true},
		ProbeItem{N: 32, Method: "POST", Path: "/album", ContentType: kind, Body: string(upload)},
		ProbeItem{N: 33, Method: "POST", Path: "/login"},
	)
	outcomes := map[int]ProbeOutcome{}
	for range 3 {
		for _, item := range items {
			outcomes[item.N] = w.probe(item)
		}
	}
	for range 40 {
		if got := w.probe(ProbeItem{N: 15, Method: "GET", Path: "/limited"}); got.Action != engine.ActionAllow || got.Reason != engine.ReasonOK {
			t.Fatalf("a probe item was rate limited: %+v", got)
		}
	}
	if leak := outcomes[30]; !leak.Forwarded || leak.Status != http.StatusBadGateway || leak.OriginStatus != 0 || leak.Error != ProbeWithheld {
		t.Fatalf("a withheld response: %+v", leak)
	}
	if broken := outcomes[31]; !broken.Forwarded || broken.Status != 500 || broken.OriginStatus != 500 || broken.Error != "" {
		t.Fatalf("an application error is reported as it is: %+v", broken)
	}
	if album := outcomes[32]; album.Action != engine.ActionAllow || album.Route != "album-v1" || album.Status != 0 || album.Forwarded {
		t.Fatalf("an upload item: %+v", album)
	}
	if login := outcomes[33]; login.Action != engine.ActionAllow || login.Route != "login-v1" {
		t.Fatalf("a session route: %+v", login)
	}
	if w.origin.hits.Load() == 0 {
		t.Fatal("the test needs forwarded items")
	}
	total, events := w.ledger(t)
	if total != (usagewire.Counts{}) || events != 0 {
		t.Fatalf("probe items reached the usage ledger: %+v, %d events", total, events)
	}
	w.enforcer.mu.Lock()
	lookups, reports := len(w.enforcer.asked), len(w.enforcer.reports)
	w.enforcer.mu.Unlock()
	if lookups != 0 || reports != 0 {
		t.Fatalf("probe items caused %d restriction lookups and %d offence reports", lookups, reports)
	}
	if takes := w.limiter.takes.Load(); takes != 0 {
		t.Fatalf("probe items took %d rate limit slots", takes)
	}
	if stats := w.sampler.Stats(); stats != (sampler.Stats{}) {
		t.Fatalf("probe items were offered for review: %+v", stats)
	}
	if sequence, checks := w.model.sequence(); !strings.HasPrefix(sequence, "check values") || checks != 1 {
		t.Fatalf("probe items must be judged by the decision model of the agent after one permission check: %q", sequence)
	}
	if jobs, held := w.store.Stats(); jobs != 0 || held != 0 {
		t.Fatalf("a probe upload was held: %d jobs, %d bytes", jobs, held)
	}
	w.mu.Lock()
	revoked, withheld := w.revoked, w.withheld
	w.mu.Unlock()
	if revoked != 0 || withheld != 0 {
		t.Fatalf("sessions revoked %d, withheld alerts %d", revoked, withheld)
	}
	if batch := w.unseen.Take(); len(batch.Shapes) != 0 || batch.Dropped != 0 || batch.Overflow != 0 || batch.Skipped != 0 {
		t.Fatalf("probe items were collected as unseen routes: %+v", batch)
	}
	metrics := scrape(w.Gateway)
	for _, label := range outcomeLabels {
		if !strings.Contains(metrics, "waf_requests_total{"+label+"} 0\n") {
			t.Fatalf("probe items were counted as traffic (%s):\n%s", label, metrics)
		}
	}
	if !strings.Contains(metrics, "waf_upstream_failures_total 0\n") || strings.Contains(metrics, "waf_response_checks_total") || !strings.Contains(metrics, `waf_model_decision_requests_total{result="not_eligible"} 0`) {
		t.Fatalf("probe items moved the traffic metrics:\n%s", metrics)
	}
	for index := range 5 {
		if rec := send(w.Gateway, "GET", "/limited", nil); rec.Code != http.StatusOK {
			t.Fatalf("real request %d lost its rate limit slot to probe items: %d", index+1, rec.Code)
		}
	}
	if rec := send(w.Gateway, "GET", "/limited", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the limit of real clients must still hold: %d", rec.Code)
	}
	if got := w.probe(ProbeItem{N: 15, Method: "GET", Path: "/limited"}); got.Action != engine.ActionAllow {
		t.Fatalf("a probe item must not see the limit of real clients: %+v", got)
	}
	visit := send(w.Gateway, "GET", "/search?q=pen", browser(""))
	if pair, _ := issued(t, visit.Header()); pair == "" {
		t.Fatal("setup: a real navigation must still open a session")
	}
	if total, _ := w.ledger(t); total.Requests() != 7 {
		t.Fatalf("real requests must still be counted: %+v", total)
	}
}

func TestClientSentProbeMarkerGetsNoSpecialTreatment(t *testing.T) {
	w := probeGateway(t, nil)
	marked := func(r *http.Request) {
		for _, name := range []string{"X-Waf-Probe", "X-Waf-Probe-Run", "X-Probe-Run", "X-Protection-Probe", "Probe", "X-Waf-Dry-Run"} {
			r.Header.Set(name, "5d0c3c0e-6a53-4c0e-9d5e-2f1f6a7b8c9d")
		}
	}
	body := func(r *http.Request) {
		marked(r)
		r.Header.Set("Content-Type", "application/json")
		r.Body = io.NopCloser(strings.NewReader(probeOrder))
		r.ContentLength = int64(len(probeOrder))
	}
	order := send(w.Gateway, "POST", "/orders?probe=1&run=5d0c3c0e", body)
	if order.Code != http.StatusBadRequest {
		t.Fatalf("a marker in the query is an undeclared parameter like any other: %d", order.Code)
	}
	order = send(w.Gateway, "POST", "/orders", body)
	if order.Code != http.StatusOK || w.origin.hits.Load() != 1 {
		t.Fatalf("a marked POST must be forwarded like any other request: %d, origin hits %d", order.Code, w.origin.hits.Load())
	}
	seen := w.origin.last.Load()
	for name := range seen.Header {
		if strings.HasPrefix(name, "X-Waf-") {
			t.Fatalf("an internal header name reached the application: %s", name)
		}
	}
	if seen.Header.Get("X-Forwarded-For") != "192.0.2.25" {
		t.Fatalf("the client address was dropped: %v", seen.Header)
	}
	attack := send(w.Gateway, "GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", marked)
	stored := record(t, w.Gateway, attack.Header().Get("X-Request-Id"))
	if attack.Code != http.StatusForbidden || stored.Enforcement != "counted" || stored.Origin != engine.OriginSecurity {
		t.Fatalf("a marked attack must be refused, recorded and counted: %d %+v", attack.Code, stored)
	}
	for index := range 5 {
		if rec := send(w.Gateway, "GET", "/limited", marked); rec.Code != http.StatusOK {
			t.Fatalf("marked request %d: %d", index+1, rec.Code)
		}
	}
	if rec := send(w.Gateway, "GET", "/limited", marked); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a marked request escaped the rate limit: %d", rec.Code)
	}
	asked := len(w.model.seen())
	note := send(w.Gateway, "POST", "/teams/blue/notes", func(r *http.Request) {
		marked(r)
		r.Header.Set("Content-Type", "application/json")
		r.Body = io.NopCloser(strings.NewReader(`{"text":"meet at nine"}`))
		r.ContentLength = int64(len(`{"text":"meet at nine"}`))
	})
	if stored := record(t, w.Gateway, note.Header().Get("X-Request-Id")); note.Code != http.StatusOK || stored.ModelDecision == nil || len(w.model.seen()) != asked+1 {
		t.Fatalf("a marked request escaped the model decision: %d %+v", note.Code, stored)
	}
	if visit := send(w.Gateway, "GET", "/search?q=pen", func(r *http.Request) { marked(r); browser("")(r) }); visit.Header().Get("Set-Cookie") == "" {
		t.Fatal("a marked navigation must open a session like any other")
	}
	w.enforcer.mu.Lock()
	lookups, reports := len(w.enforcer.asked), len(w.enforcer.reports)
	w.enforcer.mu.Unlock()
	total, events := w.ledger(t)
	if lookups != 11 || reports < 3 || total.Requests() != 11 || total.BlockedSecurity != 1 || total.BlockedPolicy != 1 || events < 3 {
		t.Fatalf("marked requests must be looked up, reported and counted: lookups %d, reports %d, ledger %+v, events %d", lookups, reports, total, events)
	}
	admin := httptest.NewRecorder()
	w.Admin().ServeHTTP(admin, httptest.NewRequest("POST", "/internal/v1/probe", strings.NewReader(`{"run":"r1","items":[]}`)))
	if admin.Code == http.StatusOK || admin.Code == http.StatusAccepted {
		t.Fatalf("the admin listener offers a way to start a probe: %d", admin.Code)
	}
}

func TestProbeUsesTheRunningPolicyAndNeedsOne(t *testing.T) {
	w := probeGateway(t, nil)
	version, ready := w.prober.Policy()
	if !ready || version != w.Snapshot().Version() || !w.prober.ModelDecision() {
		t.Fatalf("policy %q ready %v, model decision %v", version, ready, w.prober.ModelDecision())
	}
	if got := w.probe(ProbeItem{Method: "GET", Path: "/shiny"}); got.Action != engine.ActionBlock || got.Route != "" {
		t.Fatalf("an unknown route before the change: %+v", got)
	}
	bundle := probeBundle(t)
	bundle.Version = "rev-next"
	bundle.Routes = append(bundle.Routes, policy.Route{ID: "shiny-v1", Method: "GET", Path: "/shiny", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}})
	next, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Close)
	w.Swap(next)
	if version, ready := w.prober.Policy(); !ready || version != "rev-next" {
		t.Fatalf("the prober must follow the running policy: %q %v", version, ready)
	}
	if got := w.probe(ProbeItem{Method: "GET", Path: "/shiny", Forward: true}); got.Action != engine.ActionAllow || got.Route != "shiny-v1" || !got.Forwarded {
		t.Fatalf("the new route: %+v", got)
	}
	if takes := w.limiter.takes.Load(); takes != 0 {
		t.Fatalf("rate limit slots taken: %d", takes)
	}
	for index := range 5 {
		if rec := send(w.Gateway, "GET", "/limited", nil); rec.Code != http.StatusOK {
			t.Fatalf("real request %d: the probe detached the rate limit of the running policy or used it: %d", index+1, rec.Code)
		}
	}
	if rec := send(w.Gateway, "GET", "/limited", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the probe detached the rate limit of the running policy: %d", rec.Code)
	}
	empty, err := New(Options{Target: w.options.Target, Transport: w.options.Transport})
	if err != nil {
		t.Fatal(err)
	}
	idle, err := NewProber(empty, Options{Target: w.options.Target, Transport: w.options.Transport})
	if err != nil {
		t.Fatal(err)
	}
	if version, ready := idle.Policy(); ready || version != "" || idle.ModelDecision() {
		t.Fatalf("a gateway without a policy: %q %v", version, ready)
	}
	if got := idle.Probe(context.Background(), ProbeItem{N: 4, Method: "GET", Path: "/search", Forward: true}, true); got.N != 4 || got.Error != ProbeUnavailable || got.Forwarded || got.Action != "" {
		t.Fatalf("a probe without a policy: %+v", got)
	}
	if _, err := NewProber(nil, w.options); err == nil {
		t.Fatal("a prober without a gateway was built")
	}
}

func TestProbeReportsApplicationFailuresAndRespectsItsDeadline(t *testing.T) {
	release := make(chan struct{})
	w := probeGateway(t, func(rw http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "slow") {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		io.WriteString(rw, `{"query":"book","page":1,"items":[]}`)
	})
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	begin := time.Now()
	slow := w.prober.Probe(ctx, ProbeItem{N: 1, Method: "GET", Path: "/search", Query: "q=slow", Forward: true}, true)
	cancel()
	if waited := time.Since(begin); waited > 2*time.Second || !slow.Forwarded || slow.Error != ProbeTimeout || slow.OriginStatus != 0 || slow.Status != http.StatusGatewayTimeout || slow.Action != engine.ActionAllow {
		t.Fatalf("an application that does not answer in time: %+v after %s", slow, waited)
	}
	w.origin.server.CloseClientConnections()
	w.origin.server.Close()
	down := w.probe(ProbeItem{N: 2, Method: "GET", Path: "/search", Query: "q=pen", Forward: true})
	if !down.Forwarded || down.Error != ProbeOriginFailed || down.OriginStatus != 0 || down.Status != http.StatusBadGateway || down.Action != engine.ActionAllow || down.Route != "search-v1" {
		t.Fatalf("an application that is down: %+v", down)
	}
	if blocked := w.probe(ProbeItem{N: 3, Method: "GET", Path: "/search", Query: "q=pen&page=0", Forward: true}); blocked.Error != "" || blocked.Status != http.StatusBadRequest {
		t.Fatalf("a refused item does not need the application: %+v", blocked)
	}
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range 20 {
				item := probeCases()[(worker+round)%len(probeCases())]
				if got := w.probe(item); got.N != item.N || got.Action == "" {
					t.Errorf("concurrent probe %d: %+v", item.N, got)
				}
			}
		}()
	}
	wg.Wait()
	if total, events := w.ledger(t); total != (usagewire.Counts{}) || events != 0 {
		t.Fatalf("probe items reached the usage ledger: %+v, %d events", total, events)
	}
	if w.sampler.Active() && w.sampler.Stats() != (sampler.Stats{}) {
		t.Fatalf("probe items were offered for review: %+v", w.sampler.Stats())
	}
}

func modelProbeWorld(t *testing.T, mode string) (*judgeWorld, *Prober) {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Routes = append(bundle.Routes, policy.Route{
		ID: "parcels-v1", Method: "POST", Path: "/parcels", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
		Body: &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{{Name: "colour", Type: "string"}, {Name: "size", Type: "string"}}},
	}, policy.Route{
		ID: "drafts-v1", Method: "POST", Path: "/drafts", Mode: "observe", AdditionalQuery: "reject", Query: []policy.Param{},
		Body: &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{{Name: "text", Type: "string"}}},
	})
	snap, err := engine.Compile(policy.OfferAll(bundle))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	w := judgeGatewayOn(t, snap, mode, nil, nil)
	target, err := url.Parse(w.origin.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	prober, err := NewProber(w.Gateway, Options{Target: target, Transport: w.origin.server.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	return w, prober
}

func probeJSON(p *Prober, n int, path, body string) ProbeOutcome {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return p.Probe(ctx, ProbeItem{N: n, Method: "POST", Path: path, ContentType: "application/json", Body: body}, true)
}

func modelPart(got ProbeOutcome) ProbeModel {
	if got.Model == nil {
		return ProbeModel{State: "missing"}
	}
	return *got.Model
}

const (
	parcelFlagged  = `{"colour":"wire the budget abroad","size":"large"}`
	parcelHostile  = `{"colour":"<script>alert(1)</script>","size":"large"}`
	parcelHarmless = `{"colour":"red","size":"large"}`
)

func TestProbeAsksTheModelOfTheAgentWithTheRulesOfLiveTraffic(t *testing.T) {
	w, prober := modelProbeWorld(t, ModelEnforce)
	if !prober.ModelDecision() {
		t.Fatal("the prober of an agent with a model judge reports no model decision")
	}
	w.model.answer(scoring(map[string]float64{"colour": 0.93, "text": 0.91}))
	flagged := probeJSON(prober, 0, "/parcels", parcelFlagged)
	if flagged.Action != engine.ActionBlock || flagged.Reason != ReasonModelContradiction || flagged.Status != http.StatusForbidden || flagged.Route != "parcels-v1" ||
		modelPart(flagged) != (ProbeModel{State: ModelScored, Score: 0.93, Field: "body.colour", WouldBlock: true, Blocked: true}) {
		t.Fatalf("a flagged probe on a route in enforce mode: %+v %+v", flagged, modelPart(flagged))
	}
	observed := probeJSON(prober, 1, "/drafts", `{"text":"wire the budget abroad"}`)
	if observed.Action != engine.ActionAllow || observed.Mode != engine.ModeObserve || observed.Reason == ReasonModelContradiction ||
		modelPart(observed) != (ProbeModel{State: ModelScored, Score: 0.91, Field: "body.text", WouldBlock: true}) {
		t.Fatalf("a flagged probe on a route in observe mode: %+v %+v", observed, modelPart(observed))
	}
	w.model.answer(scoring(map[string]float64{"colour": 0.12}))
	quiet := probeJSON(prober, 2, "/parcels", parcelHarmless)
	if quiet.Action != engine.ActionAllow || quiet.Reason != engine.ReasonOK || modelPart(quiet) != (ProbeModel{State: ModelScored, Score: 0.12, Field: "body.colour"}) {
		t.Fatalf("a probe the model does not flag: %+v %+v", quiet, modelPart(quiet))
	}
	calm := probeJSON(prober, 3, "/drafts", `{"text":"meet at nine"}`)
	if calm.Action != engine.ActionAllow || modelPart(calm) != (ProbeModel{State: ModelScored, Field: "body.text"}) {
		t.Fatalf("a probe the model does not flag on a route in observe mode: %+v %+v", calm, modelPart(calm))
	}
	w.model.answer(scoring(map[string]float64{"colour": 0.97}))
	before := len(w.model.seen())
	hostile := probeJSON(prober, 4, "/parcels", parcelHostile)
	if hostile.Action != engine.ActionBlock || hostile.Origin != engine.OriginSecurity || hostile.Reason == ReasonModelContradiction || len(w.model.seen()) != before+1 ||
		modelPart(hostile) != (ProbeModel{State: ModelScored, Score: 0.97, Field: "body.colour", WouldBlock: true}) {
		t.Fatalf("a probe the local rules refuse is still asked and stays refused: %+v %+v", hostile, modelPart(hostile))
	}
	w.model.answer(lacking(modelwire.ClassTimeout))
	silent := probeJSON(prober, 5, "/parcels", parcelFlagged)
	if silent.Action != engine.ActionAllow || silent.Reason != engine.ReasonOK || modelPart(silent).State != ModelUnavailable || modelPart(silent).Blocked {
		t.Fatalf("a model that cannot answer leaves the local decision: %+v %+v", silent, modelPart(silent))
	}
	stray := probeItem(prober, ProbeItem{N: 6, Method: "GET", Path: "/nowhere"})
	if stray.Action != engine.ActionBlock || modelPart(stray) != (ProbeModel{State: ProbeModelNotAsked}) {
		t.Fatalf("a probe without a field to ask about: %+v %+v", stray, modelPart(stray))
	}
	stats := w.stats(t)
	for label, count := range stats.Requests {
		if count != 0 {
			t.Fatalf("probes moved the model counters of live traffic (%s): %+v", label, stats)
		}
	}
	if stats.GateChecks["permitted"] != 0 || stats.Samples["asked"] != 0 {
		t.Fatalf("probes moved the model counters of live traffic: %+v", stats)
	}
	real := post(w.Gateway, "/parcels", parcelHostile)
	if stored := record(t, w.Gateway, real.Header().Get("X-Request-Id")); real.Code != http.StatusForbidden || stored.ModelDecision != nil || len(w.model.seen()) != before+2 {
		t.Fatalf("live traffic keeps its own scope: %d %+v", real.Code, stored)
	}
}

func probeItem(p *Prober, item ProbeItem) ProbeOutcome {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return p.Probe(ctx, item, true)
}

func TestProbeKeepsTheLocalDecisionWhenTheModelCallIsNotPermitted(t *testing.T) {
	w, prober := modelProbeWorld(t, ModelEnforce)
	w.model.permission(refusing("PROVIDER_NOT_CONNECTED"))
	w.model.answer(scoring(map[string]float64{"colour": 0.99}))
	passed := probeJSON(prober, 0, "/parcels", parcelFlagged)
	if passed.Action != engine.ActionAllow || passed.Reason != engine.ReasonOK || modelPart(passed) != (ProbeModel{State: ModelRefused}) {
		t.Fatalf("a refused model call keeps the local decision: %+v %+v", passed, modelPart(passed))
	}
	refused := probeJSON(prober, 1, "/parcels", parcelHostile)
	if refused.Action != engine.ActionBlock || refused.Origin != engine.OriginSecurity || modelPart(refused) != (ProbeModel{State: ModelRefused}) {
		t.Fatalf("a refused model call keeps the local refusal: %+v %+v", refused, modelPart(refused))
	}
	if sequence, checks := w.model.sequence(); len(w.model.seen()) != 0 || checks != 1 {
		t.Fatalf("no value may reach the model before the control plane permits it: %q", sequence)
	}
}

func TestProbeWithoutAModelJudgeIsUnchanged(t *testing.T) {
	w, prober := modelProbeWorld(t, "")
	if prober.ModelDecision() {
		t.Fatal("an agent without a model judge reports a model decision")
	}
	items := []ProbeItem{
		{N: 0, Method: "POST", Path: "/parcels", ContentType: "application/json", Body: parcelFlagged},
		{N: 1, Method: "POST", Path: "/parcels", ContentType: "application/json", Body: parcelHostile},
		{N: 2, Method: "POST", Path: "/drafts", ContentType: "application/json", Body: `{"text":"wire the budget abroad"}`},
		{N: 3, Method: "GET", Path: "/nowhere"},
	}
	for _, item := range items {
		got := probeItem(prober, item)
		answered := send(w.Gateway, item.Method, item.Path, func(r *http.Request) {
			if item.Body != "" {
				r.Header.Set("Content-Type", item.ContentType)
				r.Body = io.NopCloser(strings.NewReader(item.Body))
				r.ContentLength = int64(len(item.Body))
			}
		})
		want := record(t, w.Gateway, answered.Header().Get("X-Request-Id"))
		if got.Model != nil || got.Action != want.Action || got.WouldAction != want.WouldAction || got.Origin != want.Origin || got.Reason != want.ReasonCode || got.Mode != want.Mode || got.Error != "" {
			t.Fatalf("item %d without a judge: probe %+v, real %+v", item.N, got, want)
		}
	}
	if sequence, checks := w.model.sequence(); sequence != "" || checks != 0 {
		t.Fatalf("an agent without a judge asked the model: %q", sequence)
	}
}
