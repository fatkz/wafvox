package decisionapi_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"wafcore/internal/decisionapi"
	"wafcore/internal/engine"
	"wafcore/internal/starter"
)

type fixture struct {
	clock   *clock
	store   *decisionapi.MemoryStore
	service *decisionapi.Service
	snap    *engine.Snapshot
	live    *engine.Snapshot
}

func compile(t testing.TB) *engine.Snapshot {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	return snap
}

func build(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{clock: newClock()}
	f.store = decisionapi.NewMemoryStore(f.clock.Now)
	f.snap = compile(t)
	f.live = f.snap
	service, err := decisionapi.New(decisionapi.Config{
		Scope: decisionapi.Scope{Tenant: "demo", Environment: "test"}, Snapshot: func() *engine.Snapshot { return f.live }, Store: f.store,
		Deciders: []string{"adapter", "tight"}, Managers: []string{"operator"}, Rate: 1000, Quotas: map[string]float64{"tight": 2}, Now: f.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.service = service
	return f
}

type reply struct {
	status int
	header http.Header
	body   []byte
}

func (r reply) decode(t testing.TB, into any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(r.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		t.Fatalf("response could not be decoded: %v: %s", err, r.body)
	}
}

func (r reply) fields(t testing.TB) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(r.body, &out); err != nil {
		t.Fatalf("response is not JSON: %s", r.body)
	}
	return out
}

func call(handler http.Handler, identity, method, path, body string) reply {
	var reader *strings.Reader
	req := httptest.NewRequest(method, path, nil)
	if body != "" {
		reader = strings.NewReader(body)
		req = httptest.NewRequest(method, path, reader)
		req.Header.Set("Content-Type", "application/json")
	}
	req.TLS = &tls.ConnectionState{}
	if identity != "" {
		req.TLS.VerifiedChains = [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: identity}}}}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return reply{status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
}

type problem struct {
	TraceID   string `json:"trace_id"`
	Code      string `json:"code"`
	Retryable *bool  `json:"retryable"`
}

var traceShape = regexp.MustCompile(`^[a-zA-Z0-9_-]{12,80}$`)

func expectProblem(t testing.TB, r reply, status int, code string, retryable bool) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status %d, want %d: %s", r.status, status, r.body)
	}
	var p problem
	r.decode(t, &p)
	if p.Code != code || p.Retryable == nil || *p.Retryable != retryable || !traceShape.MatchString(p.TraceID) {
		t.Fatalf("unexpected error body: %s", r.body)
	}
	if r.header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") {
		t.Fatalf("unexpected error headers: %v", r.header)
	}
	if retryable != (r.header.Get("Retry-After") != "") {
		t.Fatalf("Retry-After header does not match the retry information: %q", r.header.Get("Retry-After"))
	}
}

func check(id, method, path string, query [][2]string, extra string) string {
	pairs := []map[string]string{}
	for _, item := range query {
		pairs = append(pairs, map[string]string{"name": item[0], "value": item[1]})
	}
	encoded, _ := json.Marshal(pairs)
	if extra == "" {
		extra = `"coverage":"no_body"`
	}
	return `{"request_id":"` + id + `","host":"shop.example.com","method":"` + method + `","path":"` + path + `","query":` + string(encoded) + `,"client":{"source":"trusted_proxy","address":"192.0.2.25"},` + extra + `}`
}

func decide(t testing.TB, f *fixture, body string) engine.Decision {
	t.Helper()
	r := call(f.service, "adapter", "POST", "/v1/decide", body)
	if r.status != http.StatusOK {
		t.Fatalf("decision could not be obtained: %d %s", r.status, r.body)
	}
	var d engine.Decision
	r.decode(t, &d)
	return d
}

func TestIdentityAndPermissionAreCheckedBeforeAnythingElse(t *testing.T) {
	f := build(t)
	operations := []struct {
		method string
		path   string
		body   string
		role   string
		other  string
	}{
		{"POST", "/v1/decide", check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}}, ""), "adapter", "operator"},
		{"POST", "/v1/check-response", `{}`, "adapter", "operator"},
		{"POST", "/v1/outcomes", `{}`, "adapter", "operator"},
		{"GET", "/v1/actions/act_000000000001", "", "operator", "adapter"},
		{"POST", "/v1/actions/act_000000000001/revoke", `{}`, "operator", "adapter"},
	}
	for _, op := range operations {
		t.Run(op.method+" "+op.path, func(t *testing.T) {
			expectProblem(t, call(f.service, "", op.method, op.path, op.body), 401, "SERVICE_IDENTITY_REQUIRED", false)
			expectProblem(t, call(f.service, "stranger", op.method, op.path, op.body), 403, "PERMISSION_DENIED", false)
			expectProblem(t, call(f.service, op.other, op.method, op.path, op.body), 403, "PERMISSION_DENIED", false)
			if got := call(f.service, op.role, op.method, op.path, op.body); got.status == 401 || got.status == 403 {
				t.Fatalf("authorized identity was rejected: %d %s", got.status, got.body)
			}
			wrong := "PUT"
			got := call(f.service, op.role, wrong, op.path, op.body)
			expectProblem(t, got, 405, "METHOD_NOT_ALLOWED", false)
			if got.header.Get("Allow") != op.method {
				t.Fatalf("Allow header %q", got.header.Get("Allow"))
			}
		})
	}
	expectProblem(t, call(f.service, "", "GET", "/v1/unknown", ""), 401, "SERVICE_IDENTITY_REQUIRED", false)
	for _, path := range []string{"/v1/unknown", "/v1/actions/", "/v1/actions/a/b/revoke", "/v1/actions/act_000000000001/delete", "/", "/v2/decide"} {
		expectProblem(t, call(f.service, "adapter", "GET", path, ""), 404, "NOT_FOUND", false)
	}
	if items, _ := f.store.Outcomes(context.Background(), decisionapi.Scope{Tenant: "demo", Environment: "test"}, 10); len(items) != 0 {
		t.Fatalf("rejected calls wrote to the queue: %d", len(items))
	}
}

func TestDecideMatchesContractExamples(t *testing.T) {
	f := build(t)
	allowed := decide(t, f, check("req_01KCA0010025", "GET", "/search", [][2]string{{"q", "C++ book"}, {"page", "2"}}, ""))
	want := engine.Decision{DecisionID: allowed.DecisionID, RequestID: "req_01KCA0010025", RouteID: "search-v1", PolicyVersion: "rev-1", Mode: "enforce", Action: "allow", WouldAction: "allow", Origin: "policy", Severity: "NONE", ReasonCode: "POLICY_OK", ModelState: "disabled"}
	if allowed != want || !traceShape.MatchString(allowed.DecisionID) || !strings.HasPrefix(allowed.DecisionID, "dec_") {
		t.Fatalf("unexpected allow decision: %+v", allowed)
	}
	blocked := decide(t, f, check("req_01KCA0010027", "GET", "/search", [][2]string{{"q", "C++ book"}, {"page", "0"}}, ""))
	want = engine.Decision{DecisionID: blocked.DecisionID, RequestID: "req_01KCA0010027", RouteID: "search-v1", PolicyVersion: "rev-1", Mode: "enforce", Action: "block", WouldAction: "block", Origin: "validation", Severity: "LOW", ReasonCode: "PAGE_RANGE", RuleID: "page-range-v1", Field: "query.page", ClientStatus: 400, ModelState: "disabled"}
	if blocked != want {
		t.Fatalf("unexpected block decision: %+v", blocked)
	}
	raw := call(f.service, "adapter", "POST", "/v1/decide", check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}}, "")).fields(t)
	for _, absent := range []string{"client_status", "retry_after_seconds", "rule_id", "field"} {
		if _, present := raw[absent]; present {
			t.Fatalf("allow decision contains field %s: %v", absent, raw)
		}
	}
}

func TestDecideRejectsRequestsOutsideTheContract(t *testing.T) {
	f := build(t)
	id := "req_rejected_0001"
	base := func(mutate func(map[string]any)) string {
		doc := map[string]any{
			"request_id": id, "host": "shop.example.com", "method": "GET", "path": "/search",
			"query":  []any{map[string]any{"name": "q", "value": "pen"}},
			"client": map[string]any{"source": "socket", "address": "192.0.2.25"}, "coverage": "no_body",
		}
		mutate(doc)
		out, _ := json.Marshal(doc)
		return string(out)
	}
	long := strings.Repeat("a", 2049)
	many := []any{}
	for range 65 {
		many = append(many, map[string]any{"name": "q", "value": "a"})
	}
	wide := map[string]any{}
	for i := range 129 {
		wide["field"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26))] = 1
	}
	cases := []struct {
		name string
		body string
		code string
	}{
		{"empty body", ``, "CONTENT_TYPE_INVALID"},
		{"malformed JSON", `{"request_id":`, "JSON_INVALID"},
		{"root array", `[]`, "REQUEST_INVALID"},
		{"trailing data", base(func(map[string]any) {}) + `{}`, "JSON_INVALID"},
		{"duplicate top-level key", `{"request_id":"` + id + `","request_id":"` + id + `","host":"shop.example.com","method":"GET","path":"/search","query":[],"client":{"source":"socket","address":"192.0.2.25"},"coverage":"no_body"}`, "JSON_INVALID"},
		{"duplicate body key", `{"request_id":"` + id + `","host":"shop.example.com","method":"POST","path":"/orders","query":[],"client":{"source":"socket","address":"192.0.2.25"},"coverage":"complete_json","body":{"sku":"ABC-1234","quantity":1,"quantity":2}}`, "JSON_INVALID"},
		{"unknown field", base(func(d map[string]any) { d["headers"] = map[string]any{} }), "REQUEST_INVALID"},
		{"ID missing", base(func(d map[string]any) { delete(d, "request_id") }), "REQUEST_ID_INVALID"},
		{"ID too short", base(func(d map[string]any) { d["request_id"] = "short" }), "REQUEST_ID_INVALID"},
		{"ID character", base(func(d map[string]any) { d["request_id"] = "req 0000000000001" }), "REQUEST_ID_INVALID"},
		{"ID type", base(func(d map[string]any) { d["request_id"] = 12 }), "REQUEST_INVALID"},
		{"hostname missing", base(func(d map[string]any) { delete(d, "host") }), "HOST_INVALID"},
		{"hostname format", base(func(d map[string]any) { d["host"] = "shop_example!com" }), "HOST_INVALID"},
		{"method", base(func(d map[string]any) { d["method"] = "TRACE" }), "METHOD_INVALID"},
		{"path contains a query", base(func(d map[string]any) { d["path"] = "/search?q=1" }), "PATH_INVALID"},
		{"relative path", base(func(d map[string]any) { d["path"] = "search" }), "PATH_INVALID"},
		{"path too long", base(func(d map[string]any) { d["path"] = "/" + long }), "PATH_INVALID"},
		{"query missing", base(func(d map[string]any) { delete(d, "query") }), "QUERY_INVALID"},
		{"query too long", base(func(d map[string]any) { d["query"] = many }), "QUERY_INVALID"},
		{"empty query name", base(func(d map[string]any) { d["query"] = []any{map[string]any{"name": "", "value": "a"}} }), "QUERY_INVALID"},
		{"query value missing", base(func(d map[string]any) { d["query"] = []any{map[string]any{"name": "q"}} }), "QUERY_INVALID"},
		{"query value too long", base(func(d map[string]any) { d["query"] = []any{map[string]any{"name": "q", "value": long}} }), "QUERY_INVALID"},
		{"extra field in query pair", base(func(d map[string]any) { d["query"] = []any{map[string]any{"name": "q", "value": "a", "raw": "q=a"}} }), "REQUEST_INVALID"},
		{"client missing", base(func(d map[string]any) { delete(d, "client") }), "CLIENT_INVALID"},
		{"client source", base(func(d map[string]any) { d["client"] = map[string]any{"source": "header", "address": "192.0.2.25"} }), "CLIENT_INVALID"},
		{"address missing", base(func(d map[string]any) { d["client"] = map[string]any{"source": "trusted_proxy"} }), "CLIENT_INVALID"},
		{"invalid address", base(func(d map[string]any) { d["client"] = map[string]any{"source": "socket", "address": "999.1.1.1"} }), "CLIENT_INVALID"},
		{"address with unverified source", base(func(d map[string]any) { d["client"] = map[string]any{"source": "unverified", "address": "192.0.2.25"} }), "CLIENT_INVALID"},
		{"raw session ID", base(func(d map[string]any) {
			d["client"] = map[string]any{"source": "socket", "address": "192.0.2.25", "session_ref": "session-123"}
		}), "CLIENT_INVALID"},
		{"coverage value", base(func(d map[string]any) { d["coverage"] = "partial" }), "COVERAGE_INVALID"},
		{"complete coverage without body", base(func(d map[string]any) { d["coverage"] = "complete_json" }), "BODY_INVALID"},
		{"no-body coverage with body", base(func(d map[string]any) { d["body"] = map[string]any{} }), "BODY_INVALID"},
		{"incomplete coverage with body", base(func(d map[string]any) { d["coverage"] = "incomplete"; d["body"] = map[string]any{} }), "BODY_INVALID"},
		{"array body", base(func(d map[string]any) { d["coverage"] = "complete_json"; d["body"] = []any{1} }), "BODY_INVALID"},
		{"body with too many fields", base(func(d map[string]any) { d["coverage"] = "complete_json"; d["body"] = wide }), "BODY_INVALID"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", c.body), 400, c.code, false)
		})
	}
	if _, stored, _ := f.store.Replay(context.Background(), decisionapi.Scope{Tenant: "demo", Environment: "test"}, id); stored {
		t.Fatal("invalid request produced a decision record")
	}
	req := httptest.NewRequest("POST", "/v1/decide", strings.NewReader(base(func(map[string]any) {})))
	req.Header.Set("Content-Type", "text/plain")
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "adapter"}}}}}
	rec := httptest.NewRecorder()
	f.service.ServeHTTP(rec, req)
	expectProblem(t, reply{rec.Code, rec.Header(), rec.Body.Bytes()}, 400, "CONTENT_TYPE_INVALID", false)
	huge := base(func(d map[string]any) {
		d["coverage"] = "complete_json"
		d["body"] = map[string]any{"note": strings.Repeat("a", 64<<10)}
	})
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", huge), 413, "BODY_TOO_LARGE", false)
}

func TestDecideReplaysWithinWindowAndRejectsChangedContent(t *testing.T) {
	f := build(t)
	id := unique("req")
	body := check(id, "GET", "/search", [][2]string{{"q", "pen"}, {"page", "0"}}, "")
	first := call(f.service, "adapter", "POST", "/v1/decide", body)
	spaced := strings.Replace(body, `"coverage"`, ` "coverage"`, 1)
	for _, again := range []string{body, spaced} {
		second := call(f.service, "adapter", "POST", "/v1/decide", again)
		if second.status != 200 || !bytes.Equal(first.body, second.body) {
			t.Fatalf("replay returned a different response:\n%s\n%s", first.body, second.body)
		}
	}
	changed := []string{
		check(id, "GET", "/search", [][2]string{{"q", "pen"}, {"page", "1"}}, ""),
		check(id, "GET", "/search", [][2]string{{"page", "0"}, {"q", "pen"}}, ""),
		check(id, "POST", "/search", [][2]string{{"q", "pen"}, {"page", "0"}}, ""),
		strings.Replace(body, "192.0.2.25", "192.0.2.26", 1),
		strings.Replace(body, `"coverage":"no_body"`, `"coverage":"incomplete"`, 1),
	}
	for _, other := range changed {
		expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", other), 409, "REQUEST_ID_CONFLICT", false)
	}
	f.clock.Advance(119 * time.Second)
	if late := call(f.service, "adapter", "POST", "/v1/decide", body); !bytes.Equal(first.body, late.body) {
		t.Fatal("decision changed at second 119")
	}
	f.clock.Advance(2 * time.Second)
	fresh := call(f.service, "adapter", "POST", "/v1/decide", changed[0])
	var before, after engine.Decision
	first.decode(t, &before)
	fresh.decode(t, &after)
	if fresh.status != 200 || after.DecisionID == before.DecisionID || after.Action != "allow" {
		t.Fatalf("no new decision was produced after expiry: %d %s", fresh.status, fresh.body)
	}
	var metrics bytes.Buffer
	f.service.WriteMetrics(&metrics)
	if !strings.Contains(metrics.String(), "waf_api_replays_total 3\n") || !strings.Contains(metrics.String(), `waf_api_requests_total{operation="decide",status="409"} 5`) {
		t.Fatalf("unexpected metrics:\n%s", metrics.String())
	}
}

func TestDecideFailsClosedWithoutPolicyOrForUnknownSite(t *testing.T) {
	f := build(t)
	unknown := strings.Replace(check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}}, ""), "shop.example.com", "other.example.net", 1)
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", unknown), 404, "SITE_UNKNOWN", false)
	f.live = nil
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/decide", check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}}, "")), 503, "POLICY_UNAVAILABLE", true)
}

func TestDecideUsesBodyCoverage(t *testing.T) {
	f := build(t)
	order := func(extra string) engine.Decision {
		return decide(t, f, check(unique("req"), "POST", "/orders", nil, extra))
	}
	if d := order(`"coverage":"complete_json","body":{"sku":"ABC-1234","quantity":2,"note":"leave at the door"}`); d.Action != "allow" || d.RouteID != "orders-create-v1" {
		t.Fatalf("valid order: %+v", d)
	}
	cases := []struct {
		name   string
		extra  string
		status int
		origin string
		reason string
		field  string
	}{
		{"quantity range", `"coverage":"complete_json","body":{"sku":"ABC-1234","quantity":0}`, 400, "validation", "QUANTITY_RANGE", "body.quantity"},
		{"undefined field", `"coverage":"complete_json","body":{"sku":"ABC-1234","quantity":1,"admin":true}`, 400, "validation", "BODY_UNEXPECTED", "body.admin"},
		{"incomplete coverage", `"coverage":"incomplete"`, 400, "validation", "BODY_INCOMPLETE", "body"},
		{"no body", `"coverage":"no_body"`, 400, "validation", "BODY_REQUIRED", "body"},
		{"route limit", `"coverage":"complete_json","body":{"sku":"ABC-1234","quantity":1,"note":"` + strings.Repeat("a", 5000) + `"}`, 413, "validation", "BODY_TOO_LARGE", "body"},
		{"script", `"coverage":"complete_json","body":{"sku":"ABC-1234","quantity":1,"note":"<script>alert(1)</script>"}`, 403, "security", "SECURITY_XSS", "body.note"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := order(c.extra)
			if d.Action != "block" || d.ClientStatus != c.status || d.Origin != c.origin || d.ReasonCode != c.reason || d.Field != c.field || d.RuleID == "" {
				t.Fatalf("unexpected decision: %+v", d)
			}
		})
	}
	if d := decide(t, f, check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}}, `"coverage":"complete_json","body":{"a":1}`)); d.Action != "block" || d.ReasonCode != "BODY_UNEXPECTED" || d.ClientStatus != 400 {
		t.Fatalf("body on a route without a body definition: %+v", d)
	}
}

func TestObserveRouteReturnsAllowWithWouldBlock(t *testing.T) {
	f := build(t)
	raw := call(f.service, "adapter", "POST", "/v1/decide", check(unique("req"), "POST", "/feedback", nil, `"coverage":"complete_json","body":{"rating":9}`))
	var d engine.Decision
	raw.decode(t, &d)
	if d.Mode != "observe" || d.Action != "allow" || d.WouldAction != "block" || d.Origin != "validation" || d.ReasonCode != "RATING_RANGE" || d.RuleID == "" {
		t.Fatalf("observe decision: %+v", d)
	}
	fields := raw.fields(t)
	if _, present := fields["client_status"]; present {
		t.Fatalf("observe decision contains client_status: %s", raw.body)
	}
}

func TestAdapterInputAndRawRequestReachTheSameDecision(t *testing.T) {
	f := build(t)
	cases := []struct {
		method string
		path   string
		query  string
		body   string
	}{
		{"GET", "/search", "q=C%2B%2B+caf%C3%A9&page=2", ""},
		{"GET", "/search", "q=pen&page=0", ""},
		{"GET", "/search", "q=pen&page=abc", ""},
		{"GET", "/search", "page=2", ""},
		{"GET", "/search", "q=pen&q=notebook", ""},
		{"GET", "/search", "q=pen&debug=1", ""},
		{"GET", "/search", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ""},
		{"GET", "/search", "q=1%27+OR+%271%27%3D%271", ""},
		{"GET", "/search", "q=..%2F..%2Fetc%2Fpasswd", ""},
		{"GET", "/search", "q=" + strings.Repeat("a", 101), ""},
		{"GET", "/search", "q=", ""},
		{"GET", "/search", "q=a%00b", ""},
		{"GET", "/admin", "", ""},
		{"DELETE", "/search", "q=pen", ""},
		{"GET", "/redirect", "kind=external", ""},
		{"GET", "/catalog.json", "", ""},
		{"POST", "/orders", "", `{"sku":"ABC-1234","quantity":2}`},
		{"POST", "/orders", "", `{"sku":"abc","quantity":2}`},
		{"POST", "/orders", "", `{"sku":"ABC-1234","quantity":"2"}`},
		{"POST", "/orders", "", `{"sku":"ABC-1234","quantity":2,"note":"1' OR '1'='1' -- "}`},
		{"POST", "/orders", "", `{"sku":"ABC-1234","quantity":2,"extra":1}`},
		{"POST", "/orders", "debug=1", `{"sku":"ABC-1234","quantity":2}`},
		{"POST", "/feedback", "", `{"rating":5,"comment":"good"}`},
		{"POST", "/feedback", "", `{"rating":0}`},
		{"POST", "/search", "", `{"q":"pen"}`},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path+"?"+c.query+" "+c.body, func(t *testing.T) {
			raw := &engine.Request{ID: unique("req"), Host: "shop.example.com", Method: c.method, RawPath: c.path, RawQuery: c.query, Proto: "HTTP/1.1", RemoteAddr: "192.0.2.25", Header: http.Header{}}
			if c.body != "" {
				raw.Header.Set("Content-Type", "application/json")
				raw.HasBody, raw.Body, raw.BodyState = true, []byte(c.body), engine.BodyComplete
			}
			direct := f.snap.Decide(raw)
			values, err := url.ParseQuery(c.query)
			if err != nil {
				t.Fatal(err)
			}
			pairs := [][2]string{}
			for _, segment := range strings.Split(c.query, "&") {
				if segment == "" {
					continue
				}
				name, _, _ := strings.Cut(segment, "=")
				decoded, _ := url.QueryUnescape(name)
				index := 0
				for _, seen := range pairs {
					if seen[0] == decoded {
						index++
					}
				}
				pairs = append(pairs, [2]string{decoded, values[decoded][index]})
			}
			extra := ""
			if c.body != "" {
				extra = `"coverage":"complete_json","body":` + c.body
			}
			remote := decide(t, f, check(unique("req"), c.method, c.path, pairs, extra))
			direct.DecisionID, direct.RequestID, direct.Family, remote.DecisionID, remote.RequestID = "", "", "", "", ""
			if direct != remote {
				t.Fatalf("in-process and HTTP decisions differ\nin-process %+v\nHTTP       %+v", direct, remote)
			}
		})
	}
}

func allowedDecision(t testing.TB, f *fixture) engine.Decision {
	t.Helper()
	d := decide(t, f, check(unique("req"), "GET", "/search", [][2]string{{"q", "book"}}, ""))
	if d.Action != "allow" {
		t.Fatalf("allow decision could not be obtained: %+v", d)
	}
	return d
}

func TestCheckResponseHoldsUndeclaredFields(t *testing.T) {
	f := build(t)
	parent := allowedDecision(t, f)
	ask := func(request, decision, body string) reply {
		return call(f.service, "adapter", "POST", "/v1/check-response", `{"request_id":"`+request+`","parent_decision_id":"`+decision+`","status":200,"media_type":"application/json","body":`+body+`}`)
	}
	ok := ask(parent.RequestID, parent.DecisionID, `{"query":"book","page":1,"items":[{"id":"p-7","name":"C++ book","price":175}]}`)
	var forward decisionapi.ResponseDecision
	ok.decode(t, &forward)
	if ok.status != 200 || forward.Action != "forward" || forward.WouldAction != "forward" || forward.ReasonCode != "RESPONSE_OK" || forward.ParentID != parent.DecisionID || forward.RequestID != parent.RequestID || forward.PolicyVersion != "rev-1" || forward.Mode != "enforce" || !strings.HasPrefix(forward.DecisionID, "rsp_") {
		t.Fatalf("valid response: %d %s", ok.status, ok.body)
	}
	leak := ask(parent.RequestID, parent.DecisionID, `{"query":"book","page":1,"items":[{"id":"p-7","name":"a","price":1,"cost":90417263}]}`)
	var hold decisionapi.ResponseDecision
	leak.decode(t, &hold)
	if hold.Action != "hold" || hold.WouldAction != "hold" || hold.ReasonCode != "RESPONSE_FIELD_UNEXPECTED" {
		t.Fatalf("response with a private field: %s", leak.body)
	}
	if strings.Contains(string(leak.body), "cost") || strings.Contains(string(leak.body), "90417263") {
		t.Fatalf("decision response leaks content: %s", leak.body)
	}
	expectProblem(t, ask(parent.RequestID, "dec_unknown_0000001", `{}`), 404, "DECISION_UNKNOWN", false)
	expectProblem(t, ask("req_other_request1", parent.DecisionID, `{}`), 409, "DECISION_MISMATCH", false)
	expectProblem(t, ask(parent.RequestID, forward.DecisionID, `{}`), 409, "DECISION_MISMATCH", false)
	blocked := decide(t, f, check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}, {"page", "0"}}, ""))
	expectProblem(t, ask(blocked.RequestID, blocked.DecisionID, `{}`), 409, "DECISION_NOT_ALLOWED", false)
	for name, body := range map[string]string{
		"status":       `{"request_id":"` + parent.RequestID + `","parent_decision_id":"` + parent.DecisionID + `","status":99,"media_type":"application/json","body":{}}`,
		"media type":   `{"request_id":"` + parent.RequestID + `","parent_decision_id":"` + parent.DecisionID + `","status":200,"media_type":"text/html","body":{}}`,
		"array body":   `{"request_id":"` + parent.RequestID + `","parent_decision_id":"` + parent.DecisionID + `","status":200,"media_type":"application/json","body":[]}`,
		"body missing": `{"request_id":"` + parent.RequestID + `","parent_decision_id":"` + parent.DecisionID + `","status":200,"media_type":"application/json"}`,
		"extra field":  `{"request_id":"` + parent.RequestID + `","parent_decision_id":"` + parent.DecisionID + `","status":200,"media_type":"application/json","body":{},"headers":{}}`,
	} {
		if got := call(f.service, "adapter", "POST", "/v1/check-response", body); got.status != 400 {
			t.Fatalf("%s was accepted: %d %s", name, got.status, got.body)
		}
	}
	observed := decide(t, f, check(unique("req"), "POST", "/feedback", nil, `"coverage":"complete_json","body":{"rating":5}`))
	free := ask(observed.RequestID, observed.DecisionID, `{"anything":true}`)
	var unchecked decisionapi.ResponseDecision
	free.decode(t, &unchecked)
	if unchecked.Action != "forward" || unchecked.ReasonCode != "RESPONSE_NOT_INSPECTED" || unchecked.Mode != "observe" {
		t.Fatalf("route without a response definition: %s", free.body)
	}
	f.clock.Advance(decisionapi.RecordTTL + time.Second)
	expectProblem(t, ask(parent.RequestID, parent.DecisionID, `{}`), 404, "DECISION_UNKNOWN", false)
}

func TestCheckResponseRequiresSamePolicyVersion(t *testing.T) {
	f := build(t)
	parent := allowedDecision(t, f)
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Version = "rev-2"
	next, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	f.live = next
	body := `{"request_id":"` + parent.RequestID + `","parent_decision_id":"` + parent.DecisionID + `","status":200,"media_type":"application/json","body":{"query":"a"}}`
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/check-response", body), 409, "POLICY_VERSION_CHANGED", false)
}

func report(event string, d engine.Decision, applied string, status int, at string) string {
	body := `{"event_id":"` + event + `","decision_id":"` + d.DecisionID + `","request_id":"` + d.RequestID + `","applied":"` + applied + `","observed_at":"` + at + `"`
	if status != 0 {
		body += `,"http_status":` + string(rune('0'+status/100)) + string(rune('0'+status/10%10)) + string(rune('0'+status%10))
	}
	return body + `}`
}

func TestOutcomesAreQueuedOnceWithTrustedDecisionData(t *testing.T) {
	f := build(t)
	scope := decisionapi.Scope{Tenant: "demo", Environment: "test"}
	at := "2026-12-18T09:00:01Z"
	blocked := decide(t, f, check(unique("req"), "GET", "/search", [][2]string{{"q", "<script>alert(1)</script>"}}, ""))
	event := unique("evt")
	f.clock.Advance(3 * time.Second)
	first := call(f.service, "adapter", "POST", "/v1/outcomes", report(event, blocked, "block", 403, at))
	var accepted decisionapi.Receipt
	first.decode(t, &accepted)
	if first.status != 202 || accepted.Status != "accepted" || !strings.HasPrefix(accepted.ReceiptID, "rcp_") {
		t.Fatalf("first delivery: %d %s", first.status, first.body)
	}
	var again decisionapi.Receipt
	call(f.service, "adapter", "POST", "/v1/outcomes", report(event, blocked, "block", 403, at)).decode(t, &again)
	if again.Status != "duplicate" || again.ReceiptID != accepted.ReceiptID {
		t.Fatalf("second delivery: %+v", again)
	}
	var retried decisionapi.Receipt
	call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), blocked, "block", 403, "2026-12-18T09:00:09Z")).decode(t, &retried)
	if retried.Status != "duplicate" || retried.ReceiptID != accepted.ReceiptID {
		t.Fatalf("new event ID for the same decision: %+v", retried)
	}
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/outcomes", report(event, blocked, "block", 403, "2026-12-18T09:00:02Z")), 409, "EVENT_CONFLICT", false)
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), blocked, "failed", 0, at)), 409, "EVENT_CONFLICT", false)
	items, _ := f.store.Outcomes(context.Background(), scope, 10)
	if len(items) != 1 {
		t.Fatalf("queue length %d", len(items))
	}
	var queued decisionapi.QueuedOutcome
	if err := json.Unmarshal(items[0], &queued); err != nil {
		t.Fatal(err)
	}
	if queued.Class != "waf_block" || queued.Origin != "security" || queued.Family != "xss" || queued.Severity == "" || queued.RuleID != blocked.RuleID || queued.RouteID != "search-v1" || queued.Applied != "block" || queued.HTTPStatus != 403 || queued.Caller != "adapter" || queued.ReceiptID != accepted.ReceiptID {
		t.Fatalf("unexpected queue entry: %+v", queued)
	}
	if !queued.DecidedAt.Equal(time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)) || !queued.ReceivedAt.Equal(queued.DecidedAt.Add(3*time.Second)) || !queued.ObservedAt.Equal(queued.DecidedAt.Add(time.Second)) {
		t.Fatalf("unexpected times: decided %s received %s observed %s", queued.DecidedAt, queued.ReceivedAt, queued.ObservedAt)
	}

	allowed := allowedDecision(t, f)
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), allowed, "block", 403, at)), 409, "OUTCOME_MISMATCH", false)
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), blocked, "allow", 200, at)), 409, "OUTCOME_MISMATCH", false)
	wrongStatus := decide(t, f, check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}, {"page", "0"}}, ""))
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), wrongStatus, "block", 403, at)), 409, "OUTCOME_MISMATCH", false)
	other := allowed
	other.RequestID = "req_other_request1"
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), other, "allow", 200, at)), 409, "DECISION_MISMATCH", false)
	ghost := allowed
	ghost.DecisionID = "dec_unknown_0000001"
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), ghost, "allow", 200, at)), 404, "DECISION_UNKNOWN", false)

	denied := call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), allowed, "allow", 403, at))
	if denied.status != 202 {
		t.Fatalf("application rejection delivery: %d %s", denied.status, denied.body)
	}
	validation := call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), wrongStatus, "block", 400, at))
	if validation.status != 202 {
		t.Fatalf("validation rejection delivery: %d %s", validation.status, validation.body)
	}
	lost := allowedDecision(t, f)
	if got := call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), lost, "failed", 0, at)); got.status != 202 {
		t.Fatalf("failed enforcement delivery: %d %s", got.status, got.body)
	}
	items, _ = f.store.Outcomes(context.Background(), scope, 10)
	classes := []string{}
	for _, item := range items {
		var entry decisionapi.QueuedOutcome
		json.Unmarshal(item, &entry)
		classes = append(classes, entry.Class+"/"+entry.Origin)
	}
	if strings.Join(classes, " ") != "waf_block/security application_denied/policy waf_block/validation failed/policy" {
		t.Fatalf("queue classes: %v", classes)
	}

	for name, body := range map[string]string{
		"status missing":      report(unique("evt"), allowed, "allow", 0, at),
		"rate limit status":   report(unique("evt"), allowed, "rate_limit", 503, at),
		"invalid enforcement": report(unique("evt"), allowed, "drop", 200, at),
		"invalid time":        report(unique("evt"), allowed, "allow", 200, "yesterday"),
		"invalid event ID":    report("short", allowed, "allow", 200, at),
		"extra field":         strings.Replace(report(unique("evt"), allowed, "allow", 200, at), `{"event_id"`, `{"severity":"HIGH","event_id"`, 1),
	} {
		if got := call(f.service, "adapter", "POST", "/v1/outcomes", body); got.status != 400 {
			t.Fatalf("%s was accepted: %d %s", name, got.status, got.body)
		}
	}
	if items, _ := f.store.Outcomes(context.Background(), scope, 10); len(items) != 4 {
		t.Fatalf("invalid deliveries were written to the queue: %d", len(items))
	}
}

func TestResponseDecisionOutcomeIsLinkedToItsOwnDecision(t *testing.T) {
	f := build(t)
	parent := allowedDecision(t, f)
	raw := call(f.service, "adapter", "POST", "/v1/check-response", `{"request_id":"`+parent.RequestID+`","parent_decision_id":"`+parent.DecisionID+`","status":200,"media_type":"application/json","body":{"debug":true}}`)
	var held decisionapi.ResponseDecision
	raw.decode(t, &held)
	link := engine.Decision{DecisionID: held.DecisionID, RequestID: held.RequestID}
	at := "2026-12-18T09:00:00Z"
	expectProblem(t, call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), link, "forward", 200, at)), 409, "OUTCOME_MISMATCH", false)
	if got := call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), link, "hold", 502, at)); got.status != 202 {
		t.Fatalf("held response delivery: %d %s", got.status, got.body)
	}
	items, _ := f.store.Outcomes(context.Background(), decisionapi.Scope{Tenant: "demo", Environment: "test"}, 10)
	var entry decisionapi.QueuedOutcome
	json.Unmarshal(items[len(items)-1], &entry)
	if entry.Class != "response_held" || entry.Kind != "response" || entry.RouteID != "search-v1" {
		t.Fatalf("response entry: %+v", entry)
	}
}

func seedAction(t testing.TB, f *fixture, ttl string) decisionapi.Action {
	t.Helper()
	req := httptest.NewRequest("POST", "/internal/v1/actions", strings.NewReader(`{"route_id":"search-v1","reason_code":"MANUAL","ttl_seconds":`+ttl+`}`))
	rec := httptest.NewRecorder()
	f.service.Admin().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("action could not be created: %d %s", rec.Code, rec.Body)
	}
	var action decisionapi.Action
	if err := json.Unmarshal(rec.Body.Bytes(), &action); err != nil {
		t.Fatal(err)
	}
	return action
}

func TestActionStatusAndRevocationLifecycle(t *testing.T) {
	f := build(t)
	seeded := seedAction(t, f, "600")
	read := func(id string) reply {
		return call(f.service, "operator", "GET", "/v1/actions/"+id, "")
	}
	got := read(seeded.ActionID)
	var action decisionapi.Action
	got.decode(t, &action)
	if got.status != 200 || action.State != "pending" || action.Provider != "local" || action.RouteID != "search-v1" || action.VerificationLevel != "none" || !action.ExpiresAt.Equal(f.clock.Now().Add(10*time.Minute)) || action.CheckedAt != nil {
		t.Fatalf("action status: %d %s", got.status, got.body)
	}
	expectProblem(t, read("act_unknown_0000001"), 404, "ACTION_UNKNOWN", false)
	expectProblem(t, read("short"), 400, "ACTION_ID_INVALID", false)
	revoke := func(id, op, reason string) reply {
		return call(f.service, "operator", "POST", "/v1/actions/"+id+"/revoke", `{"operation_id":"`+op+`","reason":"`+reason+`"}`)
	}
	op := unique("op")
	first := revoke(seeded.ActionID, op, "Shared network verified")
	var accepted decisionapi.Receipt
	first.decode(t, &accepted)
	if first.status != 202 || accepted.Status != "accepted" {
		t.Fatalf("revoke: %d %s", first.status, first.body)
	}
	read(seeded.ActionID).decode(t, &action)
	if action.State != "revoking" {
		t.Fatalf("state after revocation is %s", action.State)
	}
	var again decisionapi.Receipt
	revoke(seeded.ActionID, op, "Shared network verified").decode(t, &again)
	if again.Status != "duplicate" || again.ReceiptID != accepted.ReceiptID {
		t.Fatalf("same operation ID: %+v", again)
	}
	expectProblem(t, revoke(seeded.ActionID, op, "Another reason"), 409, "OPERATION_CONFLICT", false)
	expectProblem(t, revoke(seeded.ActionID, unique("op"), "Second request"), 409, "OPERATION_CONFLICT", false)
	expectProblem(t, revoke("act_unknown_0000001", unique("op"), "Reason"), 404, "ACTION_UNKNOWN", false)
	for name, body := range map[string]string{
		"reason missing":  `{"operation_id":"` + unique("op") + `"}`,
		"reason empty":    `{"operation_id":"` + unique("op") + `","reason":""}`,
		"reason too long": `{"operation_id":"` + unique("op") + `","reason":"` + strings.Repeat("é", 251) + `"}`,
		"invalid ID":      `{"operation_id":"short","reason":"Reason"}`,
		"extra field":     `{"operation_id":"` + unique("op") + `","reason":"Reason","force":true}`,
	} {
		if got := call(f.service, "operator", "POST", "/v1/actions/"+seeded.ActionID+"/revoke", body); got.status != 400 {
			t.Fatalf("%s was accepted: %d %s", name, got.status, got.body)
		}
	}
	f.clock.Advance(time.Second)
	if done, err := f.store.Settle(context.Background(), decisionapi.Scope{Tenant: "demo", Environment: "test"}, f.clock.Now()); err != nil || done != 1 {
		t.Fatalf("local revocation was not completed: %d %v", done, err)
	}
	read(seeded.ActionID).decode(t, &action)
	if action.State != "revoked" || action.CheckedAt == nil || !action.CheckedAt.Equal(f.clock.Now()) || action.VerificationLevel != "removal_checked" || !action.ExpiresAt.Equal(seeded.ExpiresAt) {
		t.Fatalf("revoked action: %+v", action)
	}
	expectProblem(t, revoke(seeded.ActionID, unique("op"), "Again"), 409, "OPERATION_CONFLICT", false)

	short := seedAction(t, f, "30")
	f.clock.Advance(31 * time.Second)
	action = decisionapi.Action{}
	read(short.ActionID).decode(t, &action)
	if action.State != "expired" || action.CheckedAt != nil || action.VerificationLevel != "none" || !action.ExpiresAt.Equal(short.ExpiresAt) {
		t.Fatalf("expired action: %+v", action)
	}
	expectProblem(t, revoke(short.ActionID, unique("op"), "Too late"), 409, "OPERATION_CONFLICT", false)
}

func TestQuotaIsPerIdentityAndRetryable(t *testing.T) {
	f := build(t)
	send := func(identity string) reply {
		return call(f.service, identity, "POST", "/v1/decide", check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}}, ""))
	}
	for i := range 2 {
		if got := send("tight"); got.status != 200 {
			t.Fatalf("request %d: %d", i, got.status)
		}
	}
	expectProblem(t, send("tight"), 429, "QUOTA_EXCEEDED", true)
	for range 50 {
		if got := send("adapter"); got.status != 200 {
			t.Fatalf("another ID was affected: %d", got.status)
		}
	}
	f.clock.Advance(500 * time.Millisecond)
	if got := send("tight"); got.status != 200 {
		t.Fatalf("after half a second: %d", got.status)
	}
	expectProblem(t, send("tight"), 429, "QUOTA_EXCEEDED", true)
}

type brokenStore struct {
	decisionapi.Store
}

var errStore = errors.New("store unavailable")

func (brokenStore) Reserve(context.Context, decisionapi.Scope, string, string, []byte, []byte, string) (decisionapi.Reservation, error) {
	return decisionapi.Reservation{}, errStore
}

func (brokenStore) Record(context.Context, decisionapi.Scope, string) ([]byte, bool, error) {
	return nil, false, errStore
}

func (brokenStore) Action(context.Context, decisionapi.Scope, string, time.Time) (decisionapi.Action, bool, error) {
	return decisionapi.Action{}, false, errStore
}

func (brokenStore) Revoke(context.Context, decisionapi.Scope, decisionapi.RevokeRequest) (string, decisionapi.Status, error) {
	return "", 0, errStore
}

func TestStoreOutageIsReportedAsRetryableUnavailable(t *testing.T) {
	snap := compile(t)
	service, err := decisionapi.New(decisionapi.Config{Scope: decisionapi.Scope{Tenant: "demo", Environment: "test"}, Snapshot: func() *engine.Snapshot { return snap }, Store: brokenStore{}, Deciders: []string{"adapter"}, Managers: []string{"operator"}})
	if err != nil {
		t.Fatal(err)
	}
	got := call(service, "adapter", "POST", "/v1/decide", check(unique("req"), "GET", "/search", [][2]string{{"q", "pen"}}, ""))
	expectProblem(t, got, 503, "STORE_UNAVAILABLE", true)
	if strings.Contains(string(got.body), "allow") || strings.Contains(string(got.body), "dec_") {
		t.Fatalf("a decision leaked without the store: %s", got.body)
	}
	d := engine.Decision{DecisionID: "dec_000000000001", RequestID: "req_000000000001"}
	expectProblem(t, call(service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), d, "allow", 200, "2026-12-18T09:00:00Z")), 503, "STORE_UNAVAILABLE", true)
	expectProblem(t, call(service, "adapter", "POST", "/v1/check-response", `{"request_id":"req_000000000001","parent_decision_id":"dec_000000000001","status":200,"media_type":"application/json","body":{}}`), 503, "STORE_UNAVAILABLE", true)
	expectProblem(t, call(service, "operator", "GET", "/v1/actions/act_000000000001", ""), 503, "STORE_UNAVAILABLE", true)
	expectProblem(t, call(service, "operator", "POST", "/v1/actions/act_000000000001/revoke", `{"operation_id":"op_000000000001","reason":"Reason"}`), 503, "STORE_UNAVAILABLE", true)
}

func TestServiceRequiresScopeStoreAndPolicySource(t *testing.T) {
	snap := func() *engine.Snapshot { return nil }
	for name, cfg := range map[string]decisionapi.Config{
		"scope":  {Snapshot: snap, Store: decisionapi.NewMemoryStore(nil)},
		"store":  {Scope: decisionapi.Scope{Tenant: "demo", Environment: "test"}, Snapshot: snap},
		"policy": {Scope: decisionapi.Scope{Tenant: "demo", Environment: "test"}, Store: decisionapi.NewMemoryStore(nil)},
	} {
		if _, err := decisionapi.New(cfg); err == nil {
			t.Errorf("service was built without %s", name)
		}
	}
}
