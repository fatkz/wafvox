package gateway

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"wafcore/internal/engine"
	"wafcore/internal/starter"
)

var (
	compileOnce sync.Once
	compiled    *engine.Snapshot
	compileErr  error
	requestID   = regexp.MustCompile(`^req_[0-9A-HJKMNP-TV-Z]{26}$`)
)

func orderNote(t testing.TB) string {
	t.Helper()
	data, err := os.ReadFile("testdata/unicode_samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var samples struct {
		OrderNote string `json:"order_note"`
	}
	if err := json.Unmarshal(data, &samples); err != nil || samples.OrderNote == "" {
		t.Fatalf("unicode samples could not be read: %v", err)
	}
	quoted, err := json.Marshal(samples.OrderNote)
	if err != nil {
		t.Fatal(err)
	}
	return string(quoted)
}

func snapshot(t testing.TB) *engine.Snapshot {
	t.Helper()
	compileOnce.Do(func() {
		bundle, err := starter.Bundle()
		if err != nil {
			compileErr = err
			return
		}
		compiled, compileErr = engine.Compile(bundle)
	})
	if compileErr != nil {
		t.Fatal(compileErr)
	}
	return compiled
}

type origin struct {
	server *httptest.Server
	hits   atomic.Int64
	last   atomic.Pointer[http.Request]
}

func newOrigin(t *testing.T, handler http.HandlerFunc) *origin {
	t.Helper()
	o := &origin{}
	o.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.hits.Add(1)
		o.last.Store(r.Clone(r.Context()))
		if handler != nil {
			handler(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		io.WriteString(w, `{"query":"book","page":1,"items":[]}`)
	}))
	t.Cleanup(o.server.Close)
	return o
}

func build(t *testing.T, o *origin) *Gateway {
	t.Helper()
	return buildWith(t, o, 64)
}

func buildWith(t *testing.T, o *origin, capacity int) *Gateway {
	t.Helper()
	target, err := url.Parse(o.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Options{Target: target, Transport: o.server.Client().Transport, RecordCapacity: capacity})
	if err != nil {
		t.Fatal(err)
	}
	g.Swap(snapshot(t))
	return g
}

func send(g http.Handler, method, target string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = "shop.example.com"
	req.TLS = &tls.ConnectionState{}
	req.RemoteAddr = "192.0.2.25:44321"
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func record(t *testing.T, g *Gateway, id string) Record {
	t.Helper()
	rec := httptest.NewRecorder()
	g.Admin().ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/decisions/"+id, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("record could not be read: %d", rec.Code)
	}
	var out Record
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAllowedRequestReachesOriginExactlyOnce(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	rec := send(g, "GET", "/search?q=C%2B%2B+caf%C3%A9&page=2", nil)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"query":"book","page":1,"items":[]}` {
		t.Fatalf("unexpected response: %d %s", rec.Code, rec.Body.String())
	}
	if o.hits.Load() != 1 {
		t.Fatalf("origin hits %d", o.hits.Load())
	}
	id := rec.Header().Get("X-Request-Id")
	if !requestID.MatchString(id) {
		t.Fatalf("request ID %q", id)
	}
	seen := o.last.Load()
	if seen.URL.RawQuery != "q=C%2B%2B+caf%C3%A9&page=2" || seen.URL.Path != "/search" || seen.Host != "shop.example.com" {
		t.Fatalf("request sent to the origin was altered: %s %s %s", seen.Host, seen.URL.Path, seen.URL.RawQuery)
	}
	r := record(t, g, id)
	if r.Action != "allow" || r.Applied != "allow" || r.HTTPStatus != 200 || r.RouteID != "search-v1" || r.EngineNS <= 0 || r.UpstreamNS <= 0 || r.TotalNS < r.EngineNS+r.UpstreamNS {
		t.Fatalf("unexpected record: %+v", r)
	}
}

func TestBlockedRequestsNeverReachOrigin(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	cases := map[string]int{
		"/search?q=book&page=0": 400,
		"/search?page=1":        400,
		"/search?q=%zz":         400,
		"/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E": 403,
		"/search?q=admin%27--":                          403,
		"/admin":                                        403,
		"/search/../admin":                              400,
		"/internal/v1/decisions/req_x":                  403,
		"/metrics":                                      403,
	}
	for target, status := range cases {
		rec := send(g, "GET", target, nil)
		if rec.Code != status {
			t.Errorf("status for %s is %d, want %d", target, rec.Code, status)
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json; charset=utf-8" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("rejection headers are missing for %s: %v", target, rec.Header())
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["request_id"] != rec.Header().Get("X-Request-Id") {
			t.Errorf("unexpected rejection body for %s: %s", target, rec.Body.String())
		}
		r := record(t, g, body["request_id"])
		if r.Action != "block" || r.Applied != "block" || r.HTTPStatus != status || r.UpstreamNS != 0 {
			t.Errorf("unexpected record for %s: %+v", target, r)
		}
	}
	if o.hits.Load() != 0 {
		t.Fatalf("rejected request reached the origin: %d", o.hits.Load())
	}
}

func TestValidationBodyNamesFieldAndSecurityBodyStaysGeneric(t *testing.T) {
	g := build(t, newOrigin(t, nil))
	rec := send(g, "GET", "/search?q=book&page=0", nil)
	var invalid map[string]string
	json.Unmarshal(rec.Body.Bytes(), &invalid)
	if invalid["error"] != "invalid_request" || invalid["code"] != "PAGE_RANGE" || invalid["field"] != "query.page" || len(invalid) != 4 {
		t.Fatalf("unexpected validation body: %v", invalid)
	}
	rec = send(g, "GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil)
	var forbidden map[string]string
	json.Unmarshal(rec.Body.Bytes(), &forbidden)
	if forbidden["error"] != "forbidden" || len(forbidden) != 2 {
		t.Fatalf("security body carries details: %v", forbidden)
	}
}

func TestClientCannotChooseForwardedIdentity(t *testing.T) {
	o := newOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "origin-choice")
		w.WriteHeader(http.StatusNoContent)
	})
	g := build(t, o)
	rec := send(g, "GET", "/search?q=pencil", func(r *http.Request) {
		r.Header.Set("X-Request-Id", "req_client")
		r.Header.Set("X-Forwarded-For", "203.0.113.77, 198.51.100.9")
		r.Header.Set("X-Forwarded-Host", "evil.example.net")
		r.Header.Set("X-Forwarded-Proto", "http")
		r.Header.Set("X-Real-Ip", "203.0.113.77")
		r.Header.Set("Forwarded", "for=203.0.113.77")
		r.Header.Set("X-Decision-Id", "dec_client")
		r.Header.Set("X-Waf-Tenant", "another")
		r.Header.Set("Connection", "X-Secret-Hop")
		r.Header.Set("X-Secret-Hop", "1")
		r.Header.Set("X-Application", "preserved")
	})
	ids := rec.Header().Values("X-Request-Id")
	if len(ids) != 1 || !requestID.MatchString(ids[0]) {
		t.Fatalf("unexpected response request ID: %v", ids)
	}
	seen := o.last.Load().Header
	if seen.Get("X-Request-Id") != ids[0] || seen.Get("X-Forwarded-For") != "192.0.2.25" || seen.Get("X-Forwarded-Host") != "shop.example.com" || seen.Get("X-Forwarded-Proto") != "https" || seen.Get("X-Application") != "preserved" {
		t.Fatalf("unexpected forwarded headers: %v", seen)
	}
	for _, name := range []string{"X-Real-Ip", "Forwarded", "X-Decision-Id", "X-Waf-Tenant", "X-Secret-Hop"} {
		if seen.Get(name) != "" {
			t.Errorf("%s was forwarded to the origin", name)
		}
	}
}

func TestOriginResponseHeadersArePreserved(t *testing.T) {
	o := newOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "a=1; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "b=2; Path=/; Secure")
		w.Header().Set("Location", "/search?q=new")
		w.Header().Set("Cache-Control", "private, max-age=60")
		w.Header().Set("Vary", "Accept-Encoding, Cookie")
		w.WriteHeader(http.StatusFound)
	})
	rec := send(build(t, o), "GET", "/search?q=pencil", nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/search?q=new" || rec.Header().Get("Cache-Control") != "private, max-age=60" || rec.Header().Get("Vary") != "Accept-Encoding, Cookie" {
		t.Fatalf("response headers were altered: %d %v", rec.Code, rec.Header())
	}
	if cookies := rec.Header().Values("Set-Cookie"); len(cookies) != 2 || cookies[0] != "a=1; Path=/; HttpOnly" || cookies[1] != "b=2; Path=/; Secure" {
		t.Fatalf("cookies were merged or lost: %v", cookies)
	}
}

func TestOriginFailureIsRecordedSeparatelyFromDecision(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	o.server.Close()
	rec := send(g, "GET", "/search?q=pencil", nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("origin failure status %d", rec.Code)
	}
	var body map[string]string
	json.Unmarshal(rec.Body.Bytes(), &body)
	if body["error"] != "bad_gateway" || strings.Contains(rec.Body.String(), "127.0.0.1") || strings.Contains(rec.Body.String(), "connect") {
		t.Fatalf("error body carries internal details: %s", rec.Body.String())
	}
	r := record(t, g, rec.Header().Get("X-Request-Id"))
	if r.Action != "allow" || r.Applied != "failed" || r.HTTPStatus != http.StatusBadGateway {
		t.Fatalf("record does not separate decision from enforcement: %+v", r)
	}
}

func TestUnknownHostAndMissingPolicyFailClosed(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	rec := send(g, "GET", "/search?q=pencil", func(r *http.Request) { r.Host = "other.example.net" })
	if rec.Code != http.StatusMisdirectedRequest || !requestID.MatchString(rec.Header().Get("X-Request-Id")) {
		t.Fatalf("undefined hostname status %d", rec.Code)
	}
	target, _ := url.Parse(o.server.URL)
	empty, err := New(Options{Target: target, Transport: o.server.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	if empty.Ready() == nil {
		t.Fatal("gateway without a policy was reported ready")
	}
	rec = send(empty, "GET", "/search?q=pencil", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("gateway without a policy returned status %d", rec.Code)
	}
	if g.Ready() != nil {
		t.Fatal("gateway with a policy is not ready")
	}
	if o.hits.Load() != 0 {
		t.Fatalf("uninspected request reached the origin: %d", o.hits.Load())
	}
}

func TestRecordsAreBoundedAndLookupIsExact(t *testing.T) {
	g := build(t, newOrigin(t, nil))
	first := send(g, "GET", "/search?q=pencil", nil).Header().Get("X-Request-Id")
	for i := 0; i < 400; i++ {
		send(g, "GET", "/search?q=pencil&page=0", nil)
	}
	last := send(g, "GET", "/search?q=notebook", nil).Header().Get("X-Request-Id")
	if r := record(t, g, last); r.RequestID != last {
		t.Fatalf("latest record was not found")
	}
	rec := httptest.NewRecorder()
	g.Admin().ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/decisions/"+first, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("old record was not evicted when the limit was exceeded: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	g.Admin().ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/decisions/..%2F..%2Fetc", nil))
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid ID status %d", rec.Code)
	}
}

func TestScanMemoFollowsTheOptionAndReportsItsCounters(t *testing.T) {
	o := newOrigin(t, nil)
	target, err := url.Parse(o.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		snap, err := engine.Compile(bundle)
		if err != nil {
			t.Fatal(err)
		}
		defer snap.Close()
		g, err := New(Options{Target: target, Transport: o.server.Client().Transport, ScanMemo: on})
		if err != nil {
			t.Fatal(err)
		}
		g.Swap(snap)
		for range 3 {
			if rec := send(g, "GET", "/search?q=pencil", nil); rec.Code != http.StatusOK {
				t.Fatalf("status %d", rec.Code)
			}
		}
		for range 2 {
			if rec := send(g, "GET", "/search?q=admin%27%20or%201%3D1--", nil); rec.Code != http.StatusForbidden {
				t.Fatalf("hostile request answered %d", rec.Code)
			}
		}
		rec := httptest.NewRecorder()
		g.Admin().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		want := []string{"waf_scan_memo_hits_total 2", "waf_scan_memo_misses_total 3", "waf_scan_memo_stored_total 1"}
		if !on {
			want = []string{"waf_scan_memo_hits_total 0", "waf_scan_memo_misses_total 0", "waf_scan_memo_stored_total 0"}
		}
		for _, line := range want {
			if !strings.Contains(rec.Body.String(), line+"\n") {
				t.Errorf("memo %v: metrics are missing %q", on, line)
			}
		}
	}
}

func TestMetricsReportCountsWithoutHighCardinalityLabels(t *testing.T) {
	g := build(t, newOrigin(t, nil))
	for i := 0; i < 5; i++ {
		send(g, "GET", "/search?q=pencil", nil)
	}
	for i := 0; i < 3; i++ {
		send(g, "GET", "/search?q=pencil&page=0", nil)
	}
	send(g, "GET", "/search?q=%3Cscript%3E", nil)
	rec := httptest.NewRecorder()
	g.Admin().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	text := rec.Body.String()
	for _, line := range []string{
		`waf_requests_total{action="allow",origin="policy"} 5`,
		`waf_requests_total{action="block",origin="validation"} 3`,
		`waf_requests_total{action="block",origin="security"} 1`,
		`waf_engine_duration_seconds_count 9`,
		`waf_request_duration_seconds_count 9`,
		`waf_overhead_duration_seconds_count 9`,
		`waf_upstream_duration_seconds_count 5`,
		`waf_policy_info{version="rev-1"} 1`,
	} {
		if !strings.Contains(text, line+"\n") {
			t.Errorf("metrics are missing %q", line)
		}
	}
	for _, forbidden := range []string{"req_", "192.0.2.25", "pencil", "search-v1"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("metric label contains %q", forbidden)
		}
	}
}

func TestConcurrentTrafficKeepsCountsExact(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				send(g, "GET", "/search?q=pencil", nil)
				send(g, "GET", "/search?q=pencil&page=0", nil)
			}
		}()
	}
	wg.Wait()
	if o.hits.Load() != 400 {
		t.Fatalf("origin hits %d, want 400", o.hits.Load())
	}
}

func sendBody(g http.Handler, method, target, contentType string, body io.Reader, length int64, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	req.Host = "shop.example.com"
	req.TLS = &tls.ConnectionState{}
	req.RemoteAddr = "192.0.2.25:44321"
	req.ContentLength = length
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func TestBodyIsValidatedBeforeForwardingAndForwardedUnchanged(t *testing.T) {
	var received atomic.Pointer[[]byte]
	var length atomic.Int64
	o := newOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		received.Store(&data)
		length.Store(r.ContentLength)
		w.WriteHeader(http.StatusCreated)
	})
	g := build(t, o)
	payload := `{"sku":"ABC-1234","quantity":2,"note":` + orderNote(t) + `}`
	for name, declared := range map[string]int64{"known length": int64(len(payload)), "chunked transfer": -1} {
		rec := sendBody(g, "POST", "/orders", "application/json", strings.NewReader(payload), declared, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: status %d %s", name, rec.Code, rec.Body.String())
		}
		if got := received.Load(); got == nil || string(*got) != payload || length.Load() != int64(len(payload)) {
			t.Fatalf("%s: body sent to the origin was altered (length %d)", name, length.Load())
		}
	}
	if o.hits.Load() != 2 {
		t.Fatalf("origin hits %d", o.hits.Load())
	}
}

func TestInvalidBodiesNeverReachOrigin(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	large := `{"sku":"ABC-1234","quantity":2,"note":"` + strings.Repeat("a", 5000) + `"}`
	cases := []struct {
		name        string
		contentType string
		body        string
		length      int64
		status      int
		code        string
	}{
		{"field range", "application/json", `{"sku":"ABC-1234","quantity":0}`, 31, 400, "QUANTITY_RANGE"},
		{"malformed JSON", "application/json", `{"sku":`, 7, 400, "BODY_MALFORMED"},
		{"declared length over the limit", "application/json", large, int64(len(large)), 413, "BODY_TOO_LARGE"},
		{"streamed length over the limit", "application/json", large, -1, 413, "BODY_TOO_LARGE"},
		{"content type", "text/plain", `{"sku":"ABC-1234","quantity":2}`, 31, 415, "CONTENT_TYPE_UNSUPPORTED"},
		{"empty body", "application/json", "", 0, 400, "BODY_REQUIRED"},
	}
	for _, tc := range cases {
		rec := sendBody(g, "POST", "/orders", tc.contentType, strings.NewReader(tc.body), tc.length, nil)
		var body map[string]string
		json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != tc.status || body["code"] != tc.code {
			t.Errorf("%s: status %d code %q", tc.name, rec.Code, body["code"])
		}
	}
	rec := sendBody(g, "GET", "/search?q=book", "application/json", strings.NewReader(`{"x":1}`), 7, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("search with body status %d", rec.Code)
	}
	if o.hits.Load() != 0 {
		t.Fatalf("invalid body reached the origin: %d", o.hits.Load())
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestInterruptedBodyIsNotForwarded(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	rec := sendBody(g, "POST", "/orders", "application/json", io.MultiReader(strings.NewReader(`{"sku":"ABC`), failingReader{}), -1, nil)
	var body map[string]string
	json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusBadRequest || body["code"] != "BODY_INCOMPLETE" || o.hits.Load() != 0 {
		t.Fatalf("unexpected truncated body: %d %v hits %d", rec.Code, body, o.hits.Load())
	}
}

func TestTrustedProxyAssertsClientAddressOnlyOnTrustedHandler(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	behind := g.Behind()
	forwarded := func(handler http.Handler, chain, proto string) (Record, http.Header) {
		rec := send(handler, "GET", "/search?q=pencil", func(r *http.Request) {
			r.RemoteAddr = "10.9.8.7:5555"
			if chain != "" {
				r.Header.Set("X-Forwarded-For", chain)
			}
			if proto != "" {
				r.Header.Set("X-Forwarded-Proto", proto)
			}
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
		return record(t, g, rec.Header().Get("X-Request-Id")), o.last.Load().Header
	}
	r, seen := forwarded(behind, "198.51.100.7", "https")
	if r.ClientSource != "trusted_proxy" || r.ClientAddress != "198.51.100.7" || seen.Get("X-Forwarded-For") != "198.51.100.7" || seen.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("trusted proxy declaration was not used: %+v %v", r, seen)
	}
	r, seen = forwarded(behind, "2001:0db8::000c", "http")
	if r.ClientAddress != "2001:db8::c" || seen.Get("X-Forwarded-For") != "2001:db8::c" || seen.Get("X-Forwarded-Proto") != "http" {
		t.Fatalf("IPv6 address was not canonicalized: %+v %v", r, seen)
	}
	for _, chain := range []string{"", "unknown", "203.0.113.5, 198.51.100.7", "198.51.100.7:8080", "999.1.1.1", " "} {
		r, seen = forwarded(behind, chain, "ftp")
		if r.ClientSource != "unverified" || r.ClientAddress != "" || seen.Get("X-Forwarded-For") != "" || seen.Get("X-Forwarded-Proto") != "https" {
			t.Fatalf("invalid declaration %q was accepted: %+v %v", chain, r, seen)
		}
	}
	r, seen = forwarded(g, "198.51.100.7", "http")
	if r.ClientSource != "socket" || r.ClientAddress != "10.9.8.7" || seen.Get("X-Forwarded-For") != "10.9.8.7" || seen.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("direct listener trusted a client-supplied header: %+v %v", r, seen)
	}
}

func TestRedirectToOriginAuthorityIsRewrittenToPublicHost(t *testing.T) {
	var location atomic.Pointer[string]
	o := newOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", *location.Load())
		w.WriteHeader(http.StatusFound)
	})
	g := build(t, o)
	cases := map[string]string{
		o.server.URL + "/search?q=new":                  "https://shop.example.com/search?q=new",
		o.server.URL:                                    "https://shop.example.com",
		"/search?q=new":                                 "/search?q=new",
		"https://other.example.net/search?q=1":          "https://other.example.net/search?q=1",
		"//" + o.server.Listener.Addr().String() + "/x": "https://shop.example.com/x",
	}
	for origin, want := range cases {
		location.Store(&origin)
		rec := send(g, "GET", "/redirect?kind=internal", nil)
		if got := rec.Header().Get("Location"); got != want {
			t.Errorf("redirect %q -> %q, want %q", origin, got, want)
		}
	}
}

type countingReader struct {
	source io.Reader
	read   *int64
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.source.Read(p)
	*c.read += int64(n)
	return n, err
}

func TestRejectedBodyIsDrainedOnlyBehindTrustedProxy(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	forwarded := func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.10") }
	medium := `{"sku":"ABC-1234","quantity":1,"note":"` + strings.Repeat("a", 600<<10) + `"}`
	huge := strings.Repeat("a", 3<<20)
	cases := []struct {
		name    string
		handler http.Handler
		body    string
		min     int64
		max     int64
	}{
		{"direct listener does not read the body", g, medium, 0, 0},
		{"proxy listener drains a body within the limit", g.Behind(), medium, int64(len(medium)), int64(len(medium))},
		{"proxy listener bounds the drain", g.Behind(), huge, 1 << 20, 1<<20 + 64<<10},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var read int64
			rec := sendBody(c.handler, http.MethodPost, "/orders", "application/json", countingReader{strings.NewReader(c.body), &read}, int64(len(c.body)), forwarded)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status %d", rec.Code)
			}
			if read < c.min || read > c.max {
				t.Fatalf("read %d bytes, want between %d and %d", read, c.min, c.max)
			}
		})
	}
	if o.hits.Load() != 0 {
		t.Fatalf("origin received %d requests", o.hits.Load())
	}
}
