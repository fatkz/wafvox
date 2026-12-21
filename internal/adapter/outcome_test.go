package adapter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const observed = `"observed_at":"2026-12-16T10:21:23Z"}`

func seqID(prefix string, n int) string {
	return fmt.Sprintf("%s%026d", prefix, n)
}

func outcomeJSON(event int, decision, applied string, status int) string {
	out := `{"event_id":"` + seqID("evt_", event) + `","decision_id":"` + decision + `","request_id":"` + firstID + `","applied":"` + applied + `",`
	if status != 0 {
		out += fmt.Sprintf(`"http_status":%d,`, status)
	}
	return out + observed
}

func jsonUpstream(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Set-Cookie", "s=secret")
		w.Header().Set("X-Custom", "1")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

func TestOutcomeShapes(t *testing.T) {
	dec := seqID("dec_", 1)
	rsp := seqID("rsp_", 1)
	checked := []RouteRule{{Method: "GET", Path: "/a", CheckResponse: true}}
	cases := []struct {
		name     string
		tail     string
		upstream http.HandlerFunc
		routes   []RouteRule
		verdict  string
		want     []string
	}{
		{"allow", "", nil, nil, "", []string{outcomeJSON(2, dec, "allow", 200)}},
		{"allow 404", "", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, nil, "", []string{outcomeJSON(2, dec, "allow", 404)}},
		{"observe", `"mode":"observe","action":"allow","would_action":"block"`, nil, nil, "", []string{outcomeJSON(2, dec, "allow", 200)}},
		{"silent origin", "", func(http.ResponseWriter, *http.Request) {}, nil, "", []string{outcomeJSON(2, dec, "failed", 0)}},
		{"panic", "", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, nil, "", []string{outcomeJSON(2, dec, "failed", 0)}},
		{"checked silent origin", "", func(http.ResponseWriter, *http.Request) {}, checked, "", []string{outcomeJSON(2, dec, "failed", 0)}},
		{"checked panic", "", func(w http.ResponseWriter, _ *http.Request) {
			jsonUpstream(200, `{"a":1}`)(w, nil)
			panic(http.ErrAbortHandler)
		}, checked, "", []string{outcomeJSON(2, dec, "failed", 0)}},
		{"block", `"mode":"enforce","action":"block","would_action":"block","client_status":415,"rule_id":"x"`, nil, nil, "", []string{outcomeJSON(2, dec, "block", 415)}},
		{"rate limit", `"mode":"enforce","action":"rate_limit","would_action":"rate_limit","client_status":429,"retry_after_seconds":5`, nil, nil, "", []string{outcomeJSON(2, dec, "rate_limit", 429)}},
		{"response forwarded", "", jsonUpstream(201, `{"a":1}`), checked, "forward", []string{outcomeJSON(2, dec, "allow", 201), outcomeJSON(3, rsp, "forward", 201)}},
		{"response held", "", jsonUpstream(200, `{"a":1}`), checked, "hold", []string{outcomeJSON(2, dec, "allow", 502), outcomeJSON(3, rsp, "hold", 502)}},
		{"response check failure", "", jsonUpstream(200, `{"a":1}`), checked, "error", []string{outcomeJSON(2, dec, "allow", 502)}},
		{"uninspected response", "", jsonUpstream(404, `{"a":1}`), checked, "", []string{outcomeJSON(2, dec, "allow", 404)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAPI(t)
			if tc.tail != "" {
				f.decide = func(w http.ResponseWriter, req wireCheck) { writeJSON(w, 200, decisionJSON(req.RequestID, tc.tail)) }
			}
			f.check = func(w http.ResponseWriter, body []byte) {
				if tc.verdict == "error" {
					writeJSON(w, 503, `{}`)
					return
				}
				writeJSON(w, 200, responseJSON(body, tc.verdict))
			}
			up := &origin{handler: tc.upstream}
			a := build(t, up, func(c *Config) { c.Routes = tc.routes }, f.server.URL)
			func() {
				defer func() { recover() }()
				do(a, "GET", "http://shop.example.com/a", "", nil)
			}()
			shut(t, a)
			got := f.bodies("/v1/outcomes")
			if len(got) != len(tc.want) {
				t.Fatalf("unexpected outcome count: %d %s", len(got), got)
			}
			for i := range got {
				if string(got[i]) != tc.want[i] {
					t.Fatalf("unexpected outcome %d:\n%s\n%s", i, got[i], tc.want[i])
				}
			}
			if m := a.Metrics(); m.OutcomeSent != uint64(len(tc.want)) || m.OutcomeDropped != 0 || m.OutcomeRejected != 0 {
				t.Fatalf("unexpected counters: %+v", m)
			}
		})
	}
}

func TestOutcomeDelivery(t *testing.T) {
	cases := []struct {
		name     string
		statuses []int
		calls    int
		want     Metrics
	}{
		{"accepted after 503", []int{503, 202}, 2, Metrics{OutcomeSent: 1}},
		{"accepted after 429", []int{429, 503, 202}, 3, Metrics{OutcomeSent: 1}},
		{"409 is dropped", []int{409, 202}, 1, Metrics{OutcomeRejected: 1}},
		{"400 is dropped", []int{400, 202}, 1, Metrics{OutcomeRejected: 1}},
		{"attempts are exhausted", []int{503, 503, 503, 202}, 3, Metrics{OutcomeDropped: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAPI(t)
			var n atomic.Int64
			f.outcome = func(w http.ResponseWriter, _ []byte) { writeJSON(w, tc.statuses[n.Add(1)-1], `{}`) }
			a := build(t, &origin{}, nil, f.server.URL)
			expect(t, do(a, "GET", "http://shop.example.com/a", "", nil), 200, "ok")
			shut(t, a)
			got := f.bodies("/v1/outcomes")
			if len(got) != tc.calls {
				t.Fatalf("unexpected send count: %d", len(got))
			}
			for i := range got {
				if !bytes.Equal(got[i], got[0]) || string(got[i]) != outcomeJSON(2, seqID("dec_", 1), "allow", 200) {
					t.Fatalf("resend differs: %s", got[i])
				}
			}
			m := a.Metrics()
			tc.want.Requests, tc.want.Allowed = 1, 1
			if m != tc.want {
				t.Fatalf("unexpected counters: %+v", m)
			}
		})
	}
}

func TestOutcomeRetryMovesToNextBase(t *testing.T) {
	first, second := newAPI(t), newAPI(t)
	first.outcome = func(w http.ResponseWriter, _ []byte) { writeJSON(w, 503, `{}`) }
	a := build(t, &origin{}, nil, first.server.URL, second.server.URL)
	a.enqueue("dec_000000000001", "req_000000000001", "block", 403)
	shut(t, a)
	one, two := first.bodies("/v1/outcomes"), second.bodies("/v1/outcomes")
	if len(one) != 1 || len(two) != 1 || !bytes.Equal(one[0], two[0]) {
		t.Fatalf("unexpected resend: %d %d", len(one), len(two))
	}
}

func TestFullQueueDropsWithoutBlocking(t *testing.T) {
	f := newAPI(t)
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	f.outcome = func(w http.ResponseWriter, _ []byte) {
		entered <- struct{}{}
		<-release
		writeJSON(w, 202, `{}`)
	}
	up := &origin{}
	a := build(t, up, func(c *Config) { c.OutcomeQueue = 1 }, f.server.URL)
	expect(t, do(a, "GET", "http://shop.example.com/a", "", nil), 200, "ok")
	<-entered
	begin := time.Now()
	for range 4 {
		if w := do(a, "GET", "http://shop.example.com/a", "", nil); w.Code != 200 {
			t.Fatalf("unexpected response: %d", w.Code)
		}
	}
	if elapsed := time.Since(begin); elapsed > time.Second {
		t.Fatalf("full queue delayed the request: %s", elapsed)
	}
	if m := a.Metrics(); m.OutcomeDropped != 3 || m.OutcomeSent != 0 {
		t.Fatalf("unexpected counters: %+v", m)
	}
	close(release)
	shut(t, a)
	if m := a.Metrics(); m.OutcomeDropped != 3 || m.OutcomeSent != 2 || m.Allowed != 5 || up.calls.Load() != 5 {
		t.Fatalf("unexpected counters: %+v", m)
	}
}

func TestCloseDrainsQueue(t *testing.T) {
	f := newAPI(t)
	f.outcome = func(w http.ResponseWriter, _ []byte) {
		time.Sleep(5 * time.Millisecond)
		writeJSON(w, 202, `{}`)
	}
	a := build(t, &origin{}, nil, f.server.URL)
	for range 20 {
		do(a, "GET", "http://shop.example.com/a", "", nil)
	}
	shut(t, a)
	if m := a.Metrics(); m.OutcomeSent != 20 || m.OutcomeDropped != 0 || len(f.bodies("/v1/outcomes")) != 20 {
		t.Fatalf("queue was not drained: %+v", m)
	}
	a.enqueue("dec_000000000001", "req_000000000001", "allow", 200)
	if m := a.Metrics(); m.OutcomeDropped != 1 {
		t.Fatalf("closed queue was written to: %+v", m)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatalf("second close failed: %v", err)
	}
}

func TestCloseStopsWhenContextEnds(t *testing.T) {
	f := newAPI(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.outcome = func(http.ResponseWriter, []byte) { <-release }
	a := build(t, &origin{}, nil, f.server.URL)
	for range 5 {
		do(a, "GET", "http://shop.example.com/a", "", nil)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	begin := time.Now()
	if err := a.Close(ctx); err != context.DeadlineExceeded {
		t.Fatalf("want a context error: %v", err)
	}
	if elapsed := time.Since(begin); elapsed > time.Second {
		t.Fatalf("close waited past the context: %s", elapsed)
	}
	if m := a.Metrics(); m.OutcomeSent != 0 || m.OutcomeDropped != 5 {
		t.Fatalf("unexpected counters: %+v", m)
	}
}

func TestResponseCheckForwardKeepsResponse(t *testing.T) {
	f := newAPI(t)
	body := "{ \"items\":[{\"id\":\"p-7\"}],\n\"a\":\"<b>\" }"
	up := &origin{handler: jsonUpstream(201, body)}
	a := build(t, up, func(c *Config) { c.Routes = []RouteRule{{Method: "GET", Path: "/list", CheckResponse: true}} }, f.server.URL)
	w := do(a, "GET", "http://shop.example.com/list?x=1", "", nil)
	expect(t, w, 201, body)
	h := w.Header()
	if h.Get("Content-Type") != "application/json; charset=utf-8" || h.Get("Set-Cookie") != "s=secret" || h.Get("X-Custom") != "1" || h.Get("X-Request-Id") != firstID {
		t.Fatalf("unexpected headers: %v", h)
	}
	checks := f.bodies("/v1/check-response")
	want := `{"request_id":"` + firstID + `","parent_decision_id":"` + seqID("dec_", 1) + `","status":201,"media_type":"application/json","body":` + body + `}`
	if len(checks) != 1 || string(checks[0]) != want {
		t.Fatalf("unexpected response check request: %s", checks)
	}
	if m := a.Metrics(); m.ResponseHeld != 0 || m.ResponseUnchecked != 0 || m.Allowed != 1 {
		t.Fatalf("unexpected counters: %+v", m)
	}
}

func TestResponseCheckHoldLeaksNothing(t *testing.T) {
	f := newAPI(t)
	f.check = func(w http.ResponseWriter, body []byte) { writeJSON(w, 200, responseJSON(body, "hold")) }
	up := &origin{handler: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "origin")
		jsonUpstream(200, `{"card":"4111111111111111"}`)(w, r)
	}}
	a := build(t, up, func(c *Config) { c.Routes = []RouteRule{{Method: "GET", Path: "/list", CheckResponse: true}} }, f.server.URL)
	w := do(a, "GET", "http://shop.example.com/list", "", nil)
	expect(t, w, 502, `{"error":"response_withheld","request_id":"`+firstID+`"}`+"\n")
	h := w.Header()
	if h.Get("Set-Cookie") != "" || h.Get("X-Custom") != "" || h.Get("X-Request-Id") != firstID || strings.Contains(w.Body.String(), "4111") {
		t.Fatalf("data leaked from the held response: %v %s", h, w.Body.String())
	}
	if m := a.Metrics(); m.ResponseHeld != 1 || m.ResponseUnchecked != 0 || up.calls.Load() != 1 {
		t.Fatalf("unexpected counters: %+v", m)
	}
}

func TestResponseCheckFailureFollowsRoutePolicy(t *testing.T) {
	answers := map[string]func(w http.ResponseWriter, body []byte){
		"503": func(w http.ResponseWriter, _ []byte) { writeJSON(w, 503, `{}`) },
		"409": func(w http.ResponseWriter, _ []byte) { writeJSON(w, 409, `{}`) },
		"unknown field": func(w http.ResponseWriter, body []byte) {
			writeJSON(w, 200, strings.Replace(responseJSON(body, "forward"), `{`, `{"x":1,`, 1))
		},
		"wrong parent decision": func(w http.ResponseWriter, body []byte) {
			writeJSON(w, 200, strings.Replace(responseJSON(body, "forward"), `"parent_decision_id":"dec_`, `"parent_decision_id":"dec_9`, 1))
		},
		"hold in observe mode": func(w http.ResponseWriter, body []byte) {
			writeJSON(w, 200, strings.Replace(responseJSON(body, "hold"), `"mode":"enforce"`, `"mode":"observe"`, 1))
		},
		"unknown action": func(w http.ResponseWriter, body []byte) { writeJSON(w, 200, responseJSON(body, "allow")) },
	}
	for name, answer := range answers {
		for _, policy := range []string{"closed", "minimal", ""} {
			t.Run(name+" "+policy, func(t *testing.T) {
				f, spare := newAPI(t), newAPI(t)
				f.check = answer
				spare.check = answer
				up := &origin{handler: jsonUpstream(200, `{"a":1}`)}
				a := build(t, up, func(c *Config) {
					c.Routes = []RouteRule{{Method: "GET", Path: "/list", OnFailure: policy, CheckResponse: true}}
				}, f.server.URL, spare.server.URL)
				w := do(a, "GET", "http://shop.example.com/list", "", nil)
				m := a.Metrics()
				if policy == "minimal" {
					expect(t, w, 200, `{"a":1}`)
					if w.Header().Get("Set-Cookie") != "s=secret" || m.ResponseHeld != 0 {
						t.Fatalf("response was not forwarded in minimal mode: %+v", m)
					}
				} else {
					expect(t, w, 502, `{"error":"response_withheld","request_id":"`+firstID+`"}`+"\n")
					if w.Header().Get("Set-Cookie") != "" || m.ResponseHeld != 1 {
						t.Fatalf("response was not held in closed mode: %+v", m)
					}
				}
				if got := len(f.bodies("/v1/check-response")) + len(spare.bodies("/v1/check-response")); got != 1 {
					t.Fatalf("response check was called %d times", got)
				}
				if m.DecisionFailures != 1 || m.FailClosed != 0 || up.calls.Load() != 1 {
					t.Fatalf("unexpected counters: %+v", m)
				}
			})
		}
	}
}

func TestIneligibleResponsesPassThrough(t *testing.T) {
	large := `{"a":"` + strings.Repeat("x", 61<<10) + `"}`
	exact := `{"a":"` + strings.Repeat("x", responseLimit-8) + `"}`
	plain := func(status int, contentType, encoding, body string, length bool) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
			}
			if encoding != "" {
				w.Header().Set("Content-Encoding", encoding)
			}
			if length {
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			}
			w.Header().Set("X-Custom", "1")
			w.WriteHeader(status)
			for len(body) > 0 {
				n := min(len(body), 1000)
				io.WriteString(w, body[:n])
				body = body[n:]
			}
		}
	}
	cases := []struct {
		name      string
		handler   http.HandlerFunc
		status    int
		body      string
		checks    int
		unchecked uint64
	}{
		{"plain text", plain(200, "text/plain", "", "hello", false), 200, "hello", 0, 1},
		{"no type", plain(200, "", "", `{"a":1}`, false), 200, `{"a":1}`, 0, 1},
		{"404 json", plain(404, "application/json", "", `{"a":1}`, false), 404, `{"a":1}`, 0, 1},
		{"302", plain(302, "application/json", "", `{"a":1}`, false), 302, `{"a":1}`, 0, 1},
		{"encoded", plain(200, "application/json", "gzip", `{"a":1}`, false), 200, `{"a":1}`, 0, 1},
		{"large stream", plain(200, "application/json", "", large, false), 200, large, 0, 1},
		{"large length", plain(200, "application/json", "", large, true), 200, large, 0, 1},
		{"array", plain(200, "application/json", "", `[1,2]`, false), 200, `[1,2]`, 0, 1},
		{"malformed json", plain(200, "application/json", "", `{"a":`, false), 200, `{"a":`, 0, 1},
		{"empty body", plain(204, "application/json", "", "", false), 204, "", 0, 1},
		{"at the limit", plain(200, "application/json", "", exact, false), 200, exact, 1, 0},
		{"implicit status", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"a":1}`)
		}, 200, `{"a":1}`, 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(exact) != responseLimit {
				t.Fatalf("limit body is wrong: %d", len(exact))
			}
			f := newAPI(t)
			up := &origin{handler: tc.handler}
			a := build(t, up, func(c *Config) { c.Routes = []RouteRule{{Method: "GET", Path: "/list", CheckResponse: true}} }, f.server.URL)
			w := do(a, "GET", "http://shop.example.com/list", "", nil)
			expect(t, w, tc.status, tc.body)
			if got := len(f.bodies("/v1/check-response")); got != tc.checks {
				t.Fatalf("response check was called %d times", got)
			}
			if m := a.Metrics(); m.ResponseUnchecked != tc.unchecked || m.ResponseHeld != 0 {
				t.Fatalf("unexpected counters: %+v", m)
			}
		})
	}
}

func TestUncheckedRouteSkipsResponseCheck(t *testing.T) {
	f := newAPI(t)
	up := &origin{handler: jsonUpstream(200, `{"a":1}`)}
	a := build(t, up, func(c *Config) { c.Routes = []RouteRule{{Method: "POST", Path: "/list", CheckResponse: true}} }, f.server.URL)
	expect(t, do(a, "GET", "http://shop.example.com/list", "", nil), 200, `{"a":1}`)
	if m := a.Metrics(); len(f.bodies("/v1/check-response")) != 0 || m.ResponseUnchecked != 0 {
		t.Fatalf("response was checked on an uninspected route: %+v", m)
	}
}

func TestDecisionsAndResponseChecksAreSpreadOverEveryAgent(t *testing.T) {
	first, second := newAPI(t), newAPI(t)
	up := &origin{handler: jsonUpstream(200, `{"a":1}`)}
	a := build(t, up, func(c *Config) { c.Routes = []RouteRule{{Method: "GET", Path: "/a", CheckResponse: true}} }, first.server.URL, second.server.URL)
	const rounds = 12
	for i := range rounds {
		expect(t, do(a, "GET", "http://shop.example.com/a", "", nil), 200, `{"a":1}`)
		deadline := time.Now().Add(5 * time.Second)
		for len(first.bodies("/v1/outcomes"))+len(second.bodies("/v1/outcomes")) < 2*(i+1) {
			if time.Now().After(deadline) {
				t.Fatalf("outcomes of request %d were not delivered", i+1)
			}
			time.Sleep(time.Millisecond)
		}
	}
	for _, path := range []string{"/v1/decide", "/v1/check-response", "/v1/outcomes"} {
		one, two := len(first.bodies(path)), len(second.bodies(path))
		share := rounds / 2
		if path == "/v1/outcomes" {
			share = rounds
		}
		if one != share || two != share {
			t.Fatalf("%s was not shared evenly between two agents: %d and %d", path, one, two)
		}
	}
}
