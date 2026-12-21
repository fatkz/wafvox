package gateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/offence"
	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

const privateMarker = "PRIVATE-MARKER-5512"

func replyGateway(t *testing.T, handler http.HandlerFunc) (*Gateway, *origin) {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	get := func(id, path, mode string, reply *policy.Response) policy.Route {
		return policy.Route{ID: id, Method: "GET", Path: path, Mode: mode, AdditionalQuery: "reject", Query: []policy.Param{}, Response: reply}
	}
	fields := []string{"id", "name", "locale"}
	bundle.Routes = append(bundle.Routes,
		get("strict-v1", "/strict", "enforce", &policy.Response{Fields: fields, Statuses: []int{200}, MaxBytes: 256, Unchecked: policy.UncheckedHold}),
		get("lenient-v1", "/lenient", "enforce", &policy.Response{Fields: fields, MaxBytes: 256}),
		get("watched-v1", "/watched", "observe", &policy.Response{Fields: fields, Statuses: []int{200}, MaxBytes: 256, Unchecked: policy.UncheckedHold}),
		get("plain-v1", "/plain", "enforce", nil),
	)
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	o := newOrigin(t, handler)
	target, err := url.Parse(o.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := o.server.Client().Transport.(*http.Transport).Clone()
	transport.DisableCompression = true
	g, err := New(Options{Target: target, Transport: transport, RecordCapacity: 64})
	if err != nil {
		t.Fatal(err)
	}
	g.Swap(snap)
	return g, o
}

func answer(status int, media, body string, extra map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if media != "" {
			w.Header().Set("Content-Type", media)
		}
		for name, value := range extra {
			w.Header().Set(name, value)
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

func withheld(t *testing.T, g *Gateway, rec *httptest.ResponseRecorder, reason, field string) {
	t.Helper()
	id := rec.Header().Get("X-Request-Id")
	want := `{"error":"response_withheld","request_id":"` + id + `"}` + "\n"
	if rec.Code != http.StatusBadGateway || rec.Body.String() != want {
		t.Fatalf("withheld response: %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("X-Origin-Secret") != "" || rec.Header().Get("Etag") != "" {
		t.Fatalf("origin headers reached the client of a withheld response: %v", rec.Header())
	}
	if strings.Contains(rec.Body.String(), privateMarker) {
		t.Fatal("private content reached the client")
	}
	record, ok := g.records.get(id)
	if !ok || record.ResponseAction != "hold" || record.ResponseReason != reason || record.ResponseField != field || record.Applied != "allow" || record.HTTPStatus != http.StatusBadGateway || record.Enforcement != "" {
		t.Fatalf("decision record of a withheld response: %+v", record)
	}
}

func forwarded(t *testing.T, g *Gateway, rec *httptest.ResponseRecorder, status int, body, action, reason string) {
	t.Helper()
	if rec.Code != status || rec.Body.String() != body {
		t.Fatalf("forwarded response: %d %q", rec.Code, rec.Body.String())
	}
	record, ok := g.records.get(rec.Header().Get("X-Request-Id"))
	if !ok || record.ResponseAction != action || record.ResponseReason != reason {
		t.Fatalf("decision record: %+v", record)
	}
}

func TestConformingResponseIsForwardedUnchanged(t *testing.T) {
	body := `{"id":"u-1","name":"Test User","locale":"en"}`
	g, _ := replyGateway(t, answer(200, "application/json; charset=utf-8", body, map[string]string{"Etag": `"v1"`, "Cache-Control": "private"}))
	rec := send(g, "GET", "/strict", nil)
	forwarded(t, g, rec, 200, body, "forward", engine.ResponseOK)
	if rec.Header().Get("Etag") != `"v1"` || rec.Header().Get("Content-Type") != "application/json; charset=utf-8" || rec.Header().Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Fatalf("headers of a forwarded response changed: %v", rec.Header())
	}
	plain := send(g, "GET", "/plain", nil)
	forwarded(t, g, plain, 200, body, "", "")
}

func TestUndeclaredFieldIsWithheldWithoutASingleByte(t *testing.T) {
	leak := `{"id":"u-1","name":"Test User","locale":"en","internal_note":"` + privateMarker + `"}`
	g, o := replyGateway(t, answer(200, "application/json", leak, map[string]string{"Set-Cookie": "origin=1", "X-Origin-Secret": privateMarker, "Etag": `"v1"`}))
	rec := send(g, "GET", "/strict", nil)
	withheld(t, g, rec, engine.ResponseUnexpected, "internal_note")
	for name, values := range rec.Header() {
		if strings.Contains(strings.Join(values, ","), privateMarker) {
			t.Fatalf("private content in header %s", name)
		}
	}
	if o.hits.Load() != 1 {
		t.Fatalf("origin was called %d times", o.hits.Load())
	}
	metrics := scrape(g)
	if !strings.Contains(metrics, `waf_response_checks_total{result="hold",reason="RESPONSE_FIELD_UNEXPECTED"} 1`) {
		t.Fatalf("withheld response is not counted:\n%s", metrics)
	}
	lenient := send(g, "GET", "/lenient", nil)
	withheld(t, g, lenient, engine.ResponseUnexpected, "internal_note")
	nested := `{"id":"u-1","name":{"first":"` + privateMarker + `"},"locale":"en"}`
	g, _ = replyGateway(t, answer(200, "application/json", nested, nil))
	withheld(t, g, send(g, "GET", "/strict", nil), engine.ResponseUnexpected, "name.first")
	g, _ = replyGateway(t, answer(200, "application/json", `{"id":"u-1","name":"`+privateMarker, nil))
	withheld(t, g, send(g, "GET", "/strict", nil), engine.ResponseMalformed, "")
}

func TestObserveModeRecordsButNeverWithholds(t *testing.T) {
	leak := `{"id":"u-1","debug":"` + privateMarker + `"}`
	g, _ := replyGateway(t, answer(200, "application/json", leak, nil))
	rec := send(g, "GET", "/watched", nil)
	forwarded(t, g, rec, 200, leak, "forward", engine.ResponseUnexpected)
	record, _ := g.records.get(rec.Header().Get("X-Request-Id"))
	if record.ResponseWould != "hold" || record.ResponseField != "debug" {
		t.Fatalf("observe mode did not record the would-be hold: %+v", record)
	}
	if !strings.Contains(scrape(g), `waf_response_checks_total{result="would_hold",reason="RESPONSE_FIELD_UNEXPECTED"} 1`) {
		t.Fatal("would-be hold is not counted")
	}
}

func TestResponsesThatCannotBeInspectedFollowTheRoutePolicy(t *testing.T) {
	large := `{"id":"u-1","name":"` + strings.Repeat("a", 400) + `","locale":"en"}`
	cases := []struct {
		name    string
		handler http.HandlerFunc
		reason  string
		body    string
		status  int
	}{
		{"larger than the limit with a declared length", answer(200, "application/json", large, nil), "RESPONSE_TOO_LARGE", large, 200},
		{"other media type", answer(200, "text/html; charset=utf-8", "<h1>"+privateMarker+"</h1>", nil), "RESPONSE_MEDIA_UNEXPECTED", "<h1>" + privateMarker + "</h1>", 200},
		{"status outside the list", answer(500, "application/json", `{"error":"`+privateMarker+`"}`, nil), "RESPONSE_STATUS_UNEXPECTED", `{"error":"` + privateMarker + `"}`, 500},
		{"encoded body", answer(200, "application/json", "\x1f\x8b\x08"+privateMarker, map[string]string{"Content-Encoding": "gzip"}), "RESPONSE_ENCODED", "\x1f\x8b\x08" + privateMarker, 200},
		{"stream without a length", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			flusher := w.(http.Flusher)
			io.WriteString(w, `{"id":"u-1","name":"`)
			for range 6 {
				io.WriteString(w, strings.Repeat("s", 100))
				flusher.Flush()
			}
			io.WriteString(w, `","internal_note":"`+privateMarker+`"}`)
		}, "RESPONSE_TOO_LARGE", `{"id":"u-1","name":"` + strings.Repeat("s", 600) + `","internal_note":"` + privateMarker + `"}`, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, _ := replyGateway(t, tc.handler)
			withheld(t, g, send(g, "GET", "/strict", nil), tc.reason, "")
			passed := send(g, "GET", "/lenient", nil)
			if tc.reason == "RESPONSE_STATUS_UNEXPECTED" {
				forwarded(t, g, passed, tc.status, tc.body, "", "")
				return
			}
			forwarded(t, g, passed, tc.status, tc.body, "forward", tc.reason)
			if !strings.Contains(scrape(g), `waf_response_checks_total{result="uninspected",reason="`+tc.reason+`"} 1`) {
				t.Fatal("an uninspected response is not counted")
			}
		})
	}
}

func TestResponsesWithoutABodyAndOtherStatusesPassByDefault(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"no content":   answer(204, "", "", nil),
		"redirect":     answer(302, "", "", map[string]string{"Location": "/login"}),
		"not modified": answer(304, "", "", nil),
		"origin error": answer(503, "application/json", `{"error":"busy"}`, nil),
	} {
		t.Run(name, func(t *testing.T) {
			g, _ := replyGateway(t, handler)
			rec := send(g, "GET", "/lenient", nil)
			record, _ := g.records.get(rec.Header().Get("X-Request-Id"))
			if rec.Code == http.StatusBadGateway || record.ResponseAction == "hold" {
				t.Fatalf("a response outside the inspected set was withheld: %d %+v", rec.Code, record)
			}
		})
	}
	g, _ := replyGateway(t, answer(200, "application/json", `{"internal_note":"`+privateMarker+`"}`, nil))
	head := send(g, "HEAD", "/strict", nil)
	if head.Code == http.StatusBadGateway {
		t.Fatalf("a HEAD request without a route was treated as an inspected response: %d", head.Code)
	}
}

func TestWithheldResponseDoesNotCountAgainstTheClient(t *testing.T) {
	leak := `{"id":"u-1","internal_note":"` + privateMarker + `"}`
	reports := &recordingEnforcer{}
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Routes = append(bundle.Routes, policy.Route{ID: "strict-v1", Method: "GET", Path: "/strict", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, Response: &policy.Response{Fields: []string{"id"}, Unchecked: policy.UncheckedHold}})
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	o := newOrigin(t, answer(200, "application/json", leak, nil))
	target, _ := url.Parse(o.server.URL)
	g, err := New(Options{Target: target, Transport: o.server.Client().Transport, RecordCapacity: 64, Enforcer: reports})
	if err != nil {
		t.Fatal(err)
	}
	g.Swap(snap)
	for range 8 {
		if rec := send(g, "GET", "/strict", nil); rec.Code != http.StatusBadGateway {
			t.Fatalf("leak was not withheld: %d", rec.Code)
		}
	}
	if reports.count != 0 {
		t.Fatalf("withheld responses were reported as client offences %d times", reports.count)
	}
}

type recordingEnforcer struct {
	mu    sync.Mutex
	count int
	last  offence.Event
}

func (r *recordingEnforcer) Restricted(string, string, string, string, string, time.Time) (string, string, bool) {
	return "", "", false
}

func (r *recordingEnforcer) Report(_ context.Context, event offence.Event) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.count++
	r.last = event
	return "counted"
}

func (r *recordingEnforcer) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

func scrape(g *Gateway) string {
	rec := httptest.NewRecorder()
	g.Admin().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}
