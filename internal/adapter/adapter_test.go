package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type wirePair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type wireClient struct {
	Source  string `json:"source"`
	Address string `json:"address,omitempty"`
}

type wireCheck struct {
	RequestID string          `json:"request_id"`
	Host      string          `json:"host"`
	Method    string          `json:"method"`
	Path      string          `json:"path"`
	Query     []wirePair      `json:"query"`
	Client    wireClient      `json:"client"`
	Coverage  string          `json:"coverage"`
	Body      json.RawMessage `json:"body,omitempty"`
}

type call struct {
	path string
	body []byte
}

type api struct {
	t       *testing.T
	server  *httptest.Server
	mu      sync.Mutex
	calls   []call
	decide  func(w http.ResponseWriter, req wireCheck)
	check   func(w http.ResponseWriter, body []byte)
	outcome func(w http.ResponseWriter, body []byte)
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, body)
}

func decisionJSON(id, tail string) string {
	return `{"decision_id":"dec_` + id[4:] + `","request_id":"` + id + `","route_id":"r","policy_version":"v1","origin":"policy","severity":"NONE","reason_code":"POLICY_OK","model_state":"disabled",` + tail + `}`
}

func allowJSON(id string) string {
	return decisionJSON(id, `"mode":"enforce","action":"allow","would_action":"allow"`)
}

func responseJSON(body []byte, action string) string {
	var req struct {
		RequestID string `json:"request_id"`
		Parent    string `json:"parent_decision_id"`
	}
	json.Unmarshal(body, &req)
	return `{"request_id":"` + req.RequestID + `","decision_id":"rsp_` + req.RequestID[4:] + `","parent_decision_id":"` + req.Parent + `","policy_version":"v1","mode":"enforce","action":"` + action + `","would_action":"` + action + `","reason_code":"R"}`
}

func newAPI(t *testing.T) *api {
	t.Helper()
	f := &api{t: t}
	f.decide = func(w http.ResponseWriter, req wireCheck) { writeJSON(w, 200, allowJSON(req.RequestID)) }
	f.check = func(w http.ResponseWriter, body []byte) { writeJSON(w, 200, responseJSON(body, "forward")) }
	f.outcome = func(w http.ResponseWriter, _ []byte) {
		writeJSON(w, 202, `{"receipt_id":"rcp_000000000001","status":"accepted"}`)
	}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			writeJSON(w, 400, `{}`)
			return
		}
		f.mu.Lock()
		f.calls = append(f.calls, call{path: r.URL.Path, body: body})
		f.mu.Unlock()
		switch r.URL.Path {
		case "/v1/decide":
			var req wireCheck
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				writeJSON(w, 400, `{}`)
				return
			}
			f.decide(w, req)
		case "/v1/check-response":
			f.check(w, body)
		case "/v1/outcomes":
			f.outcome(w, body)
		default:
			writeJSON(w, 404, `{}`)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *api) bodies(path string) [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]byte
	for _, c := range f.calls {
		if c.path == path {
			out = append(out, c.body)
		}
	}
	return out
}

func (f *api) lastCheck() wireCheck {
	f.t.Helper()
	bodies := f.bodies("/v1/decide")
	if len(bodies) == 0 {
		f.t.Fatal("no decision call was made")
	}
	var req wireCheck
	if err := json.Unmarshal(bodies[len(bodies)-1], &req); err != nil {
		f.t.Fatalf("decision request could not be decoded: %v", err)
	}
	return req
}

type origin struct {
	calls   atomic.Int64
	mu      sync.Mutex
	uri     string
	body    []byte
	length  int64
	chunked bool
	handler http.HandlerFunc
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.calls.Add(1)
	body, _ := io.ReadAll(r.Body)
	o.mu.Lock()
	o.uri, o.body, o.length, o.chunked = r.URL.RequestURI(), body, r.ContentLength, len(r.TransferEncoding) != 0
	o.mu.Unlock()
	if o.handler != nil {
		o.handler(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, "ok")
}

type sequence struct {
	n atomic.Uint64
}

func (s *sequence) next(prefix string) string {
	return fmt.Sprintf("%s%026d", prefix, s.n.Add(1))
}

var fixedNow = time.Date(2026, 12, 16, 13, 21, 23, 0, time.FixedZone("x", 3*3600))

func build(t *testing.T, up http.Handler, mutate func(*Config), bases ...string) *Adapter {
	t.Helper()
	seq := &sequence{}
	cfg := Config{DecisionURLs: bases, Next: up, NewID: seq.next, Now: func() time.Time { return fixedNow }}
	if mutate != nil {
		mutate(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatalf("adapter could not be built: %v", err)
	}
	t.Cleanup(func() { shut(t, a) })
	return a
}

func shut(t *testing.T, a *Adapter) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.Close(ctx); err != nil {
		t.Fatalf("close failed: %v", err)
	}
}

func newRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.RequestURI = r.URL.RequestURI()
	return r
}

func do(a *Adapter, method, target, contentType string, body []byte) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	r := newRequest(method, target, reader)
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, w *httptest.ResponseRecorder, status int, body string) {
	t.Helper()
	if w.Code != status || w.Body.String() != body {
		t.Fatalf("unexpected response: %d %q", w.Code, w.Body.String())
	}
	if w.Header().Get("X-Request-Id") == "" {
		t.Fatal("request ID header is missing")
	}
}

const firstID = "req_00000000000000000000000001"

func TestNewRejectsInvalidConfig(t *testing.T) {
	next := http.NotFoundHandler()
	cases := map[string]Config{
		"no handler":  {DecisionURLs: []string{"http://a"}},
		"no URL":      {Next: next},
		"invalid URL": {Next: next, DecisionURLs: []string{"a/b"}},
		"policy":      {Next: next, DecisionURLs: []string{"http://a"}, Routes: []RouteRule{{Method: "GET", Path: "/a", OnFailure: "open"}}},
		"method":      {Next: next, DecisionURLs: []string{"http://a"}, Routes: []RouteRule{{Method: "TRACE", Path: "/a"}}},
		"path":        {Next: next, DecisionURLs: []string{"http://a"}, Routes: []RouteRule{{Method: "GET", Path: "a"}}},
		"duplicate":   {Next: next, DecisionURLs: []string{"http://a"}, Routes: []RouteRule{{Method: "GET", Path: "/a"}, {Method: "GET", Path: "/a"}}},
	}
	for name, cfg := range cases {
		if a, err := New(cfg); err == nil {
			a.Close(context.Background())
			t.Fatalf("%s: want an error", name)
		}
	}
}

func TestAllowForwardsOnceWithVerbatimBodyAndQuery(t *testing.T) {
	f := newAPI(t)
	up := &origin{}
	a := build(t, up, nil, f.server.URL)
	body := []byte("{ \"a\" : 1,\n \"b\":\"<x>\\u00e7\" }")
	w := do(a, "POST", "http://Shop.Example.com:8443/orders?b=2&a=%31&b=x+y", "application/json; charset=utf-8", body)
	expect(t, w, 200, "ok")
	if up.calls.Load() != 1 || !bytes.Equal(up.body, body) || up.uri != "/orders?b=2&a=%31&b=x+y" || up.length != int64(len(body)) {
		t.Fatalf("unexpected origin request: %d %q %q %d", up.calls.Load(), up.body, up.uri, up.length)
	}
	req := f.lastCheck()
	if req.RequestID != firstID || w.Header().Get("X-Request-Id") != firstID {
		t.Fatalf("unexpected request ID: %q", req.RequestID)
	}
	if req.Host != "shop.example.com" || req.Method != "POST" || req.Path != "/orders" || req.Coverage != "complete_json" {
		t.Fatalf("unexpected decision request: %+v", req)
	}
	if req.Client.Source != "socket" || req.Client.Address != "192.0.2.1" {
		t.Fatalf("unexpected client: %+v", req.Client)
	}
	raw := f.bodies("/v1/decide")[0]
	if !bytes.Contains(raw, append([]byte(`"body":`), body...)) {
		t.Fatalf("body was not passed through verbatim: %s", raw)
	}
	m := a.Metrics()
	if m.Requests != 1 || m.Allowed != 1 || m.Blocked != 0 || m.DecisionFailures != 0 {
		t.Fatalf("unexpected counters: %+v", m)
	}
}

func TestBlockAndRateLimitNeverReachUpstream(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		tail    string
		origin  string
		body    string
		retry   string
		blocked uint64
		limited uint64
	}{
		{"validation", 400, `"mode":"enforce","action":"block","would_action":"block","client_status":400,"rule_id":"p","field":"query.page"`, "validation", `{"error":"invalid_request","code":"PAGE_RANGE","field":"query.page","request_id":"` + firstID + `"}` + "\n", "", 1, 0},
		{"security", 403, `"mode":"enforce","action":"block","would_action":"block","client_status":403,"rule_id":"p","field":"query.q"`, "security", `{"error":"forbidden","request_id":"` + firstID + `"}` + "\n", "", 1, 0},
		{"rate limit", 429, `"mode":"enforce","action":"rate_limit","would_action":"rate_limit","client_status":429,"retry_after_seconds":17`, "quota", `{"error":"rate_limited","request_id":"` + firstID + `"}` + "\n", "17", 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAPI(t)
			f.decide = func(w http.ResponseWriter, req wireCheck) {
				body := decisionJSON(req.RequestID, tc.tail)
				body = strings.Replace(body, `"origin":"policy"`, `"origin":"`+tc.origin+`"`, 1)
				body = strings.Replace(body, "POLICY_OK", "PAGE_RANGE", 1)
				writeJSON(w, 200, body)
			}
			up := &origin{}
			a := build(t, up, nil, f.server.URL)
			w := do(a, "GET", "http://shop.example.com/search?page=0", "", nil)
			expect(t, w, tc.status, tc.body)
			if w.Header().Get("Retry-After") != tc.retry {
				t.Fatalf("unexpected Retry-After: %q", w.Header().Get("Retry-After"))
			}
			if up.calls.Load() != 0 {
				t.Fatal("blocked request reached the origin")
			}
			m := a.Metrics()
			if m.Blocked != tc.blocked || m.RateLimited != tc.limited || m.Allowed != 0 {
				t.Fatalf("unexpected counters: %+v", m)
			}
		})
	}
}

func TestLocalBlocksSkipDecisionAndUpstream(t *testing.T) {
	long := strings.Repeat("a", 2049)
	manyPairs := strings.TrimSuffix(strings.Repeat("a=1&", 65), "&")
	cases := []struct {
		name   string
		method string
		uri    string
		status int
		body   string
	}{
		{"method", "TRACE", "/a", 403, `{"error":"forbidden","request_id":"` + firstID + `"}`},
		{"custom method", "PURGE", "/a", 403, `{"error":"forbidden","request_id":"` + firstID + `"}`},
		{"asterisk path", "OPTIONS", "*", 400, `{"error":"invalid_request","code":"PATH_MALFORMED","field":"path","request_id":"` + firstID + `"}`},
		{"long path", "GET", "/" + long, 400, `{"error":"invalid_request","code":"PATH_MALFORMED","field":"path","request_id":"` + firstID + `"}`},
		{"hash sign", "GET", "/a#b?x=1", 400, `{"error":"invalid_request","code":"PATH_MALFORMED","field":"path","request_id":"` + firstID + `"}`},
		{"invalid path byte", "GET", "/a\xff", 400, `{"error":"invalid_request","code":"PATH_MALFORMED","field":"path","request_id":"` + firstID + `"}`},
		{"empty segment", "GET", "/a?x=1&&y=2", 400, ""},
		{"trailing separator", "GET", "/a?x=1&", 400, ""},
		{"leading separator", "GET", "/a?&x=1", 400, ""},
		{"decoding", "GET", "/a?x=%zz", 400, ""},
		{"truncated escape", "GET", "/a?x=%4", 400, ""},
		{"invalid utf8", "GET", "/a?x=%ff", 400, ""},
		{"invalid utf8 name", "GET", "/a?%c3=1", 400, ""},
		{"empty name", "GET", "/a?=1", 400, ""},
		{"too many fields", "GET", "/a?" + manyPairs, 400, ""},
		{"long name", "GET", "/a?" + strings.Repeat("n", 129) + "=1", 400, ""},
		{"long value", "GET", "/a?v=" + long, 400, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAPI(t)
			up := &origin{}
			a := build(t, up, nil, f.server.URL)
			r := httptest.NewRequest("GET", "/", nil)
			r.Method, r.RequestURI = tc.method, tc.uri
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			want := tc.body
			if want == "" {
				want = `{"error":"invalid_request","code":"QUERY_MALFORMED","field":"query","request_id":"` + firstID + `"}`
			}
			expect(t, w, tc.status, want+"\n")
			if len(f.bodies("/v1/decide")) != 0 || up.calls.Load() != 0 {
				t.Fatal("local rejection reached the decision service or the origin")
			}
			if m := a.Metrics(); m.LocalBlocks != 1 || m.Requests != 1 {
				t.Fatalf("unexpected counters: %+v", m)
			}
		})
	}
}

func TestQueryOrderAndDuplicatesPreserved(t *testing.T) {
	f := newAPI(t)
	up := &origin{}
	a := build(t, up, nil, f.server.URL)
	limit := strings.TrimSuffix(strings.Repeat("k=v&", 64), "&")
	cases := []struct {
		uri  string
		want []wirePair
	}{
		{"/s", []wirePair{}},
		{"/s?", []wirePair{}},
		{"/s?q=C%2B%2B+caf%C3%A9&page=2&q=&flag&q=a=b&%71=%22\\%0a", []wirePair{{"q", "C++ café"}, {"page", "2"}, {"q", ""}, {"flag", ""}, {"q", "a=b"}, {"q", "\"\\\n"}}},
		{"/s?" + strings.Repeat("n", 128) + "=" + strings.Repeat("v", 2048), []wirePair{{strings.Repeat("n", 128), strings.Repeat("v", 2048)}}},
	}
	for _, tc := range cases {
		expect(t, do(a, "GET", "http://shop.example.com"+tc.uri, "", nil), 200, "ok")
		req := f.lastCheck()
		if req.Coverage != "no_body" || req.Body != nil || req.Query == nil || len(req.Query) != len(tc.want) {
			t.Fatalf("%s: unexpected decision request: %+v", tc.uri, req)
		}
		for i := range tc.want {
			if req.Query[i] != tc.want[i] {
				t.Fatalf("%s: unexpected field %d: %+v", tc.uri, i, req.Query[i])
			}
		}
		if up.uri != tc.uri {
			t.Fatalf("raw query was altered: %q", up.uri)
		}
	}
	expect(t, do(a, "GET", "http://shop.example.com/s?"+limit, "", nil), 200, "ok")
	if got := len(f.lastCheck().Query); got != 64 {
		t.Fatalf("unexpected field count: %d", got)
	}
}

func TestClientSource(t *testing.T) {
	f := newAPI(t)
	a := build(t, &origin{}, nil, f.server.URL)
	cases := []struct {
		remote  string
		source  string
		address string
	}{
		{"203.0.113.9:4000", "socket", "203.0.113.9"},
		{"[2001:db8::1]:4000", "socket", "2001:db8::1"},
		{"[::ffff:192.0.2.7]:1", "socket", "192.0.2.7"},
		{"@", "unverified", ""},
		{"", "unverified", ""},
	}
	for _, tc := range cases {
		r := newRequest("GET", "http://shop.example.com/a", nil)
		r.RemoteAddr = tc.remote
		a.ServeHTTP(httptest.NewRecorder(), r)
		raw := f.bodies("/v1/decide")
		got := f.lastCheck().Client
		if got.Source != tc.source || got.Address != tc.address {
			t.Fatalf("%q: unexpected client: %+v", tc.remote, got)
		}
		if tc.address == "" && bytes.Contains(raw[len(raw)-1], []byte(`"address"`)) {
			t.Fatal("an address was sent for an unverified client")
		}
	}
}

type chunked struct {
	io.Reader
}

func TestBodyCoverage(t *testing.T) {
	big := []byte(`{"a":"` + strings.Repeat("x", 300) + `"}`)
	cases := []struct {
		name        string
		contentType string
		body        string
		encoding    string
		chunked     bool
		coverage    string
	}{
		{"no body", "", "", "", false, "no_body"},
		{"json type without body", "application/json", "", "", false, "no_body"},
		{"object", "application/json", `{"a":{"b":[1,{"c":null}]},"d":"e"}`, "", false, "complete_json"},
		{"type with parameters", "Application/JSON; charset=utf-8", ` {"a":1} ` + "\n", "", false, "complete_json"},
		{"empty object", "application/json", `{}`, "", false, "complete_json"},
		{"same name at different levels", "application/json", `{"a":{"a":1},"b":{"a":2}}`, "", false, "complete_json"},
		{"chunked json", "application/json", `{"a":1}`, "", true, "complete_json"},
		{"array", "application/json", `[{"a":1}]`, "", false, "incomplete"},
		{"number", "application/json", `1`, "", false, "incomplete"},
		{"duplicate key", "application/json", `{"a":1,"a":2}`, "", false, "incomplete"},
		{"escaped duplicate key", "application/json", `{"a":1,"\u0061":2}`, "", false, "incomplete"},
		{"nested duplicate key", "application/json", `{"a":{"b":[{"c":1,"c":2}]}}`, "", false, "incomplete"},
		{"invalid utf8", "application/json", "{\"a\":\"\xff\"}", "", false, "incomplete"},
		{"trailing data", "application/json", `{"a":1}{"b":2}`, "", false, "incomplete"},
		{"trailing garbage", "application/json", `{"a":1} x`, "", false, "incomplete"},
		{"malformed", "application/json", `{"a":`, "", false, "incomplete"},
		{"form", "application/x-www-form-urlencoded", `a=1&b=2`, "", false, "incomplete"},
		{"no type", "", `{"a":1}`, "", false, "incomplete"},
		{"large json", "application/json", string(big), "", false, "incomplete"},
		{"large chunked json", "application/json", string(big), "", true, "incomplete"},
		{"empty chunked", "application/json", "", "", true, "incomplete"},
		{"encoded", "application/json", `{"a":1}`, "gzip", false, "incomplete"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAPI(t)
			up := &origin{}
			a := build(t, up, func(c *Config) { c.MaxBody = 256 }, f.server.URL)
			var reader io.Reader = strings.NewReader(tc.body)
			if tc.chunked {
				reader = chunked{reader}
			}
			r := newRequest("POST", "http://shop.example.com/orders", reader)
			if tc.chunked {
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
			}
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			if tc.encoding != "" {
				r.Header.Set("Content-Encoding", tc.encoding)
			}
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			expect(t, w, 200, "ok")
			req := f.lastCheck()
			if req.Coverage != tc.coverage {
				t.Fatalf("unexpected coverage: %q", req.Coverage)
			}
			raw := f.bodies("/v1/decide")[0]
			if tc.coverage == "complete_json" {
				if !bytes.HasSuffix(raw, []byte(`,"body":`+tc.body+`}`)) {
					t.Fatalf("body is not verbatim: %s", raw)
				}
				if up.length != int64(len(tc.body)) || up.chunked {
					t.Fatalf("unexpected origin length: %d %v", up.length, up.chunked)
				}
			} else if bytes.Contains(raw, []byte(`"body"`)) {
				t.Fatalf("a body was sent with incomplete coverage: %s", raw)
			}
			if up.calls.Load() != 1 || string(up.body) != tc.body {
				t.Fatalf("origin body is not verbatim: %d %q", up.calls.Load(), up.body)
			}
		})
	}
}

type brokenBody struct {
	data []byte
	done bool
}

func (b *brokenBody) Read(p []byte) (int, error) {
	if b.done {
		return 0, io.ErrUnexpectedEOF
	}
	b.done = true
	return copy(p, b.data), nil
}

func TestBodyReadErrorIsIncomplete(t *testing.T) {
	f := newAPI(t)
	up := &origin{}
	a := build(t, up, nil, f.server.URL)
	r := newRequest("POST", "http://shop.example.com/orders", &brokenBody{data: []byte(`{"a":`)})
	r.ContentLength = 20
	r.Header.Set("Content-Type", "application/json")
	a.ServeHTTP(httptest.NewRecorder(), r)
	if got := f.lastCheck().Coverage; got != "incomplete" {
		t.Fatalf("unexpected coverage: %q", got)
	}
	if up.calls.Load() != 1 || string(up.body) != `{"a":` {
		t.Fatalf("unexpected origin body: %q", up.body)
	}
}

func TestStatusOKWithBlockActionNeverForwards(t *testing.T) {
	f := newAPI(t)
	f.decide = func(w http.ResponseWriter, req wireCheck) {
		writeJSON(w, 200, decisionJSON(req.RequestID, `"mode":"enforce","action":"block","would_action":"block","client_status":403,"rule_id":"x"`))
	}
	up := &origin{}
	a := build(t, up, nil, f.server.URL)
	w := do(a, "POST", "http://shop.example.com/orders", "application/json", []byte(`{"a":1}`))
	expect(t, w, 403, `{"error":"forbidden","request_id":"`+firstID+`"}`+"\n")
	if up.calls.Load() != 0 {
		t.Fatal("block decision inside HTTP 200 reached the origin")
	}
}

func TestDecisionRetryMovesToNextBase(t *testing.T) {
	for _, mode := range []string{"503", "429", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			first, second := newAPI(t), newAPI(t)
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			first.decide = func(w http.ResponseWriter, _ wireCheck) {
				switch mode {
				case "503":
					writeJSON(w, 503, `{"trace_id":"trc_000000000001","code":"X","retryable":true}`)
				case "429":
					writeJSON(w, 429, `{"trace_id":"trc_000000000001","code":"X","retryable":true}`)
				default:
					<-release
				}
			}
			up := &origin{}
			a := build(t, up, func(c *Config) { c.DecideTimeout = 80 * time.Millisecond }, first.server.URL, second.server.URL+"/")
			w := do(a, "POST", "http://shop.example.com/orders?x=1", "application/json", []byte(`{"a":1}`))
			expect(t, w, 200, "ok")
			one, two := first.bodies("/v1/decide"), second.bodies("/v1/decide")
			if len(one) != 1 || len(two) != 1 || !bytes.Equal(one[0], two[0]) {
				t.Fatalf("unexpected retry: %d %d", len(one), len(two))
			}
			if second.lastCheck().RequestID != firstID || up.calls.Load() != 1 {
				t.Fatal("request ID changed or the origin call is wrong")
			}
			if m := a.Metrics(); m.DecisionFailures != 0 || m.Allowed != 1 {
				t.Fatalf("unexpected counters: %+v", m)
			}
		})
	}
}

func TestDecisionAttemptsAreBoundedAndRotate(t *testing.T) {
	var servers []*api
	var bases []string
	for range 4 {
		f := newAPI(t)
		f.decide = func(w http.ResponseWriter, _ wireCheck) { writeJSON(w, 503, `{}`) }
		servers = append(servers, f)
		bases = append(bases, f.server.URL)
	}
	up := &origin{}
	a := build(t, up, nil, bases...)
	expect(t, do(a, "GET", "http://shop.example.com/a", "", nil), 503, `{"error":"unavailable","request_id":"`+firstID+`"}`+"\n")
	counts := func() [4]int {
		var out [4]int
		for i, f := range servers {
			out[i] = len(f.bodies("/v1/decide"))
		}
		return out
	}
	if got := counts(); got != [4]int{1, 1, 1, 0} {
		t.Fatalf("unexpected attempt distribution: %v", got)
	}
	do(a, "GET", "http://shop.example.com/a", "", nil)
	if got := counts(); got != [4]int{1, 2, 2, 1} {
		t.Fatalf("unexpected rotating start: %v", got)
	}
	if up.calls.Load() != 0 {
		t.Fatal("origin was called without a decision")
	}
}

func TestDecisionFailuresApplyClosedPolicy(t *testing.T) {
	valid := func(id string) string { return allowJSON(id) }
	cases := []struct {
		name   string
		status int
		answer func(id string) string
		calls  int
	}{
		{"409 is not retried", 409, func(string) string { return `{"trace_id":"trc_000000000001","code":"CONFLICT","retryable":false}` }, 1},
		{"400 is not retried", 400, func(string) string { return `{}` }, 1},
		{"404 is not retried", 404, func(string) string { return `{}` }, 1},
		{"201 is not accepted", 201, valid, 1},
		{"unknown field", 200, func(id string) string { return strings.Replace(valid(id), `{`, `{"extra":1,`, 1) }, 1},
		{"wrong request ID", 200, func(string) string { return valid("req_99999999999999999999999999") }, 1},
		{"no decision ID", 200, func(id string) string { return strings.Replace(valid(id), `"dec_`+id[4:]+`"`, `""`, 1) }, 1},
		{"block without status", 200, func(id string) string {
			return decisionJSON(id, `"mode":"enforce","action":"block","would_action":"block","rule_id":"x"`)
		}, 1},
		{"429 on block", 200, func(id string) string {
			return decisionJSON(id, `"mode":"enforce","action":"block","would_action":"block","rule_id":"x","client_status":429`)
		}, 1},
		{"block in observe mode", 200, func(id string) string {
			return decisionJSON(id, `"mode":"observe","action":"block","would_action":"block","rule_id":"x","client_status":403`)
		}, 1},
		{"status on allow", 200, func(id string) string {
			return decisionJSON(id, `"mode":"enforce","action":"allow","would_action":"allow","client_status":403`)
		}, 1},
		{"rate limit without duration", 200, func(id string) string {
			return decisionJSON(id, `"mode":"enforce","action":"rate_limit","would_action":"rate_limit","client_status":429`)
		}, 1},
		{"excessive duration", 200, func(id string) string {
			return decisionJSON(id, `"mode":"enforce","action":"rate_limit","would_action":"rate_limit","client_status":429,"retry_after_seconds":86401`)
		}, 1},
		{"unknown action", 200, func(id string) string {
			return decisionJSON(id, `"mode":"enforce","action":"forward","would_action":"allow"`)
		}, 1},
		{"unknown mode", 200, func(id string) string {
			return decisionJSON(id, `"mode":"shadow","action":"allow","would_action":"allow"`)
		}, 1},
		{"not json", 200, func(string) string { return `allow` }, 1},
		{"trailing data", 200, func(id string) string { return valid(id) + `{}` }, 1},
		{"503 single URL", 503, func(string) string { return `{}` }, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAPI(t)
			f.decide = func(w http.ResponseWriter, req wireCheck) { writeJSON(w, tc.status, tc.answer(req.RequestID)) }
			up := &origin{}
			a := build(t, up, nil, f.server.URL)
			w := do(a, "POST", "http://shop.example.com/orders", "application/json", []byte(`{"a":1}`))
			expect(t, w, 503, `{"error":"unavailable","request_id":"`+firstID+`"}`+"\n")
			if w.Header().Get("Retry-After") != "2" {
				t.Fatalf("unexpected Retry-After: %q", w.Header().Get("Retry-After"))
			}
			if up.calls.Load() != 0 {
				t.Fatal("origin was called under the fail-closed policy")
			}
			if got := len(f.bodies("/v1/decide")); got != tc.calls {
				t.Fatalf("unexpected decision call count: %d", got)
			}
			shut(t, a)
			m := a.Metrics()
			if m.DecisionFailures != 1 || m.FailClosed != 1 || m.Allowed != 0 || m.LocalBlocks != 0 {
				t.Fatalf("unexpected counters: %+v", m)
			}
			if len(f.bodies("/v1/outcomes")) != 0 {
				t.Fatal("an outcome was sent for a decision failure")
			}
		})
	}
}

func TestMinimalPolicy(t *testing.T) {
	f := newAPI(t)
	f.decide = func(w http.ResponseWriter, _ wireCheck) { writeJSON(w, 503, `{}`) }
	up := &origin{}
	routes := []RouteRule{{Method: "GET", Path: "/search", OnFailure: "minimal"}, {Method: "POST", Path: "/search", OnFailure: "minimal"}}
	a := build(t, up, func(c *Config) { c.Routes = routes }, f.server.URL)
	guard := func(id int) string {
		return fmt.Sprintf(`{"error":"invalid_request","code":"DEGRADED_GUARD","field":"query","request_id":"req_%026d"}`, id) + "\n"
	}
	w := do(a, "GET", "http://shop.example.com/search?q=book&page=2", "", nil)
	expect(t, w, 200, "ok")
	if w.Header().Get("X-Waf-Degraded") != "1" || up.calls.Load() != 1 {
		t.Fatal("clean request was not forwarded in minimal mode")
	}
	rejected := []struct {
		method string
		uri    string
		body   []byte
	}{
		{"GET", "/search?q=%3Cscript", nil},
		{"GET", "/search?q=a%27b", nil},
		{"GET", "/search?q%22=a", nil},
		{"GET", "/search?q=a;b", nil},
		{"GET", "/search?q=a%60", nil},
		{"GET", "/search?q=a%5C", nil},
		{"GET", "/search?q=a%00", nil},
		{"GET", "/search?q=a%7f", nil},
		{"GET", "/search?q=a%3e", nil},
		{"GET", "/search?q=" + strings.Repeat("a", 511), nil},
		{"GET", "/search?" + strings.TrimSuffix(strings.Repeat("a=1&", 17), "&"), nil},
		{"POST", "/search?q=a", []byte(`{"a":1}`)},
	}
	for i, tc := range rejected {
		w := do(a, tc.method, "http://shop.example.com"+tc.uri, "application/json", tc.body)
		expect(t, w, 400, guard(i+2))
		if w.Header().Get("X-Waf-Degraded") != "" {
			t.Fatal("rejected response carries the degraded header")
		}
	}
	expect(t, do(a, "GET", "http://shop.example.com/search?"+strings.TrimSuffix(strings.Repeat("a=1&", 16), "&"), "", nil), 200, "ok")
	w = do(a, "GET", "http://shop.example.com/other?q=book", "", nil)
	if w.Code != 503 {
		t.Fatalf("unlisted route must stay closed: %d", w.Code)
	}
	if up.calls.Load() != 2 {
		t.Fatalf("unexpected origin call count: %d", up.calls.Load())
	}
	shut(t, a)
	m := a.Metrics()
	want := Metrics{Requests: 15, LocalBlocks: 12, DecisionFailures: 15, FailClosed: 1, Degraded: 2}
	if m != want {
		t.Fatalf("unexpected counters: %+v", m)
	}
	if len(f.bodies("/v1/outcomes")) != 0 {
		t.Fatal("an outcome was sent for a decision failure")
	}
}

func TestUpstreamIsNeverCalledTwice(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"500": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"502": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) },
		"503": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) },
		"slow": func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(504)
		},
		"silent": func(http.ResponseWriter, *http.Request) {},
		"panic":  func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	}
	for name, handler := range cases {
		for _, method := range []string{"GET", "POST"} {
			for _, check := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s %s %v", name, method, check), func(t *testing.T) {
					f := newAPI(t)
					up := &origin{handler: handler}
					a := build(t, up, func(c *Config) {
						c.Routes = []RouteRule{{Method: method, Path: "/orders", CheckResponse: check}}
					}, f.server.URL)
					func() {
						defer func() {
							if v := recover(); v != nil && v != http.ErrAbortHandler {
								t.Fatalf("unexpected panic: %v", v)
							} else if (v != nil) != (name == "panic") {
								t.Fatalf("unexpected panic propagation: %v", v)
							}
						}()
						do(a, method, "http://shop.example.com/orders", "", nil)
					}()
					if up.calls.Load() != 1 {
						t.Fatalf("origin was called %d times", up.calls.Load())
					}
				})
			}
		}
	}
}

func TestConcurrentRequestsKeepExactCounters(t *testing.T) {
	f := newAPI(t)
	f.decide = func(w http.ResponseWriter, req wireCheck) {
		switch req.Path {
		case "/block":
			writeJSON(w, 200, decisionJSON(req.RequestID, `"mode":"enforce","action":"block","would_action":"block","client_status":403,"rule_id":"x"`))
		case "/limit":
			writeJSON(w, 200, decisionJSON(req.RequestID, `"mode":"enforce","action":"rate_limit","would_action":"rate_limit","client_status":429,"retry_after_seconds":3`))
		case "/down":
			writeJSON(w, 409, `{}`)
		default:
			writeJSON(w, 200, allowJSON(req.RequestID))
		}
	}
	up := &origin{handler: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}}
	a := build(t, up, func(c *Config) {
		c.Routes = []RouteRule{{Method: "POST", Path: "/checked", CheckResponse: true}}
		c.DecideTimeout = 5 * time.Second
	}, f.server.URL)
	front := httptest.NewServer(a)
	defer front.Close()
	paths := []string{"/allow", "/block", "/limit", "/down", "/checked", "/allow?x=%zz", "/allow", "/checked"}
	want := []int{200, 403, 429, 503, 200, 400, 200, 200}
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Post(front.URL+paths[i%8], "application/json", strings.NewReader(`{"n":1}`))
			if err != nil {
				errs <- err.Error()
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != want[i%8] {
				errs <- fmt.Sprintf("%s: %d", paths[i%8], resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatalf("concurrent request failed: %s", msg)
	}
	shut(t, a)
	got := a.Metrics()
	wantMetrics := Metrics{Requests: 64, Allowed: 32, Blocked: 8, RateLimited: 8, LocalBlocks: 8, DecisionFailures: 8, FailClosed: 8, OutcomeSent: 64}
	if got != wantMetrics {
		t.Fatalf("unexpected counters: %+v", got)
	}
	if up.calls.Load() != 32 || len(f.bodies("/v1/outcomes")) != 64 || len(f.bodies("/v1/check-response")) != 16 {
		t.Fatalf("unexpected call counts: %d %d", up.calls.Load(), len(f.bodies("/v1/outcomes")))
	}
}

func TestTopLevelMemberLimit(t *testing.T) {
	object := func(n int) []byte {
		var b strings.Builder
		b.WriteString("{")
		for i := range n {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `"k%d":{"k%d":[%d]}`, i, i, i)
		}
		b.WriteString("}")
		return []byte(b.String())
	}
	f := newAPI(t)
	up := &origin{}
	a := build(t, up, nil, f.server.URL)
	for n, want := range map[int]string{128: "complete_json", 129: "incomplete"} {
		expect(t, do(a, "POST", "http://shop.example.com/orders", "application/json", object(n)), 200, "ok")
		if got := f.lastCheck().Coverage; got != want {
			t.Fatalf("unexpected coverage for %d members: %q", n, got)
		}
		if !bytes.Equal(up.body, object(n)) {
			t.Fatal("origin body is not verbatim")
		}
	}
}
