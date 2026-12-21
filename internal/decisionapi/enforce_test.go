package decisionapi_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/decisionapi"
	"wafcore/internal/engine"
	"wafcore/internal/offence"
)

type watcher struct {
	mu         sync.Mutex
	asked      [][5]string
	reports    []offence.Event
	restricted map[string][2]string
	answer     string
}

func (w *watcher) Restricted(host, method, route, session, ip string, at time.Time) (string, string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, [5]string{host, method, route, session, ip})
	for _, subject := range []string{session, ip} {
		if hit, ok := w.restricted[method+" "+route+" "+subject]; ok && subject != "" {
			return hit[0], hit[1], true
		}
	}
	return "", "", false
}

func (w *watcher) Report(_ context.Context, event offence.Event) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reports = append(w.reports, event)
	if w.answer != "" {
		return w.answer
	}
	return offence.Counted
}

func watched(t *testing.T) (*fixture, *watcher) {
	t.Helper()
	f := &fixture{clock: newClock()}
	f.store = decisionapi.NewMemoryStore(f.clock.Now)
	f.snap = compile(t)
	f.live = f.snap
	w := &watcher{restricted: map[string][2]string{}}
	service, err := decisionapi.New(decisionapi.Config{
		Scope: decisionapi.Scope{Tenant: "demo", Environment: "test"}, Snapshot: func() *engine.Snapshot { return f.live }, Store: f.store,
		Deciders: []string{"adapter"}, Managers: []string{"operator"}, Rate: 1000, Now: f.clock.Now, Enforcer: w,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.service = service
	return f, w
}

var sessionRef = strings.Repeat("e5", 32)

func client(source, address, session string) string {
	out := `"client":{"source":"` + source + `"`
	if address != "" {
		out += `,"address":"` + address + `"`
	}
	if session != "" {
		out += `,"session_ref":"` + session + `"`
	}
	return out + `}`
}

func ask(id, query, who string) string {
	return `{"request_id":"` + id + `","host":"shop.example.com","method":"GET","path":"/search","query":[{"name":"q","value":"` + query + `"}],` + who + `,"coverage":"no_body"}`
}

func TestRestrictedSessionGetsActiveRestrictionDecisionWithoutEvaluation(t *testing.T) {
	f, w := watched(t)
	w.restricted["GET /search "+sessionRef] = [2]string{"rst_01HZX0000000000000000000A1", "session"}
	id := unique("req")
	body := ask(id, "<script>alert(1)</script>", client("trusted_proxy", "192.0.2.25", sessionRef))
	d := decide(t, f, body)
	if d.Action != "block" || d.WouldAction != "block" || d.Origin != "active_restriction" || d.ReasonCode != "RESTRICTION_ACTIVE" || d.RuleID != "session-restriction-v1" || d.ClientStatus != 403 || d.RouteID != "search-v1" || d.Severity != "HIGH" || d.Mode != "enforce" || d.RequestID != id {
		t.Fatalf("unexpected decision for restricted session: %+v", d)
	}
	if last := w.asked[len(w.asked)-1]; last != [5]string{"shop.example.com", "GET", "/search", sessionRef, "192.0.2.25"} {
		t.Fatalf("unexpected restriction lookup: %v", last)
	}
	if again := decide(t, f, body); again != d {
		t.Fatalf("repeated request received a different decision: %+v", again)
	}
	other := decide(t, f, ask(unique("req"), "pen", client("trusted_proxy", "192.0.2.25", strings.Repeat("a1", 32))))
	if other.Action != "allow" {
		t.Fatalf("another session was restricted: %+v", other)
	}
	w.restricted["GET /search 192.0.2.77"] = [2]string{"rst_01HZX0000000000000000000B2", "ip"}
	byAddress := decide(t, f, ask(unique("req"), "pen", client("socket", "192.0.2.77", "")))
	if byAddress.Origin != "active_restriction" || byAddress.RuleID != "ip-restriction-v1" {
		t.Fatalf("address restriction was not enforced: %+v", byAddress)
	}
	decide(t, f, ask(unique("req"), "pen", client("unverified", "", sessionRef)))
	if last := w.asked[len(w.asked)-1]; last[4] != "" {
		t.Fatalf("an address was looked up for an unverified source: %v", last)
	}
	decide(t, f, `{"request_id":"`+unique("req")+`","host":"shop.example.com","method":"GET","path":"/missing","query":[],`+client("socket", "192.0.2.77", "")+`,"coverage":"no_body"}`)
	if last := w.asked[len(w.asked)-1]; last[2] == "/missing" {
		t.Fatal("a restriction was looked up for an undefined route")
	}
}

func TestConfirmedOutcomeIsReportedWithTrustedDecisionData(t *testing.T) {
	f, w := watched(t)
	decidedAt := f.clock.Now().UTC()
	blocked := decide(t, f, ask(unique("req"), "<script>alert(1)</script>", client("trusted_proxy", "192.0.2.25", sessionRef)))
	if len(w.reports) != 0 {
		t.Fatal("decision was reported before the confirmation arrived")
	}
	f.clock.Advance(4 * time.Second)
	event := unique("evt")
	first := call(f.service, "adapter", "POST", "/v1/outcomes", report(event, blocked, "block", 403, "2031-01-01T00:00:00Z"))
	if first.status != 202 || len(w.reports) != 1 {
		t.Fatalf("confirmation was not reported: %d %s %+v", first.status, first.body, w.reports)
	}
	got := w.reports[0]
	want := offence.Event{EventID: event, RequestID: blocked.RequestID, DecisionID: blocked.DecisionID, At: decidedAt, Host: "shop.example.com", Method: "GET", Route: "/search",
		Family: got.Family, Severity: "HIGH", Session: sessionRef, IP: "192.0.2.25", IPVerified: true, Mode: "enforce", Origin: "security", Action: "block", Applied: "block"}
	if got != want || got.Family == "" {
		t.Fatalf("report does not carry the trusted decision data:\n%+v\n%+v", got, want)
	}
	again := call(f.service, "adapter", "POST", "/v1/outcomes", report(event, blocked, "block", 403, "2031-01-01T00:00:00Z"))
	if again.status != 202 || len(w.reports) != 2 || w.reports[1] != want {
		t.Fatalf("repeated confirmation was not reported as the same event: %d %+v", again.status, w.reports)
	}
	failed := decide(t, f, ask(unique("req"), "<script>alert(2)</script>", client("unverified", "", "")))
	call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), failed, "failed", 0, "2026-12-18T09:00:01Z"))
	if last := w.reports[len(w.reports)-1]; last.Applied != "failed" || last.IPVerified || last.IP != "" || last.Session != "" {
		t.Fatalf("unenforced decision was reported incorrectly: %+v", last)
	}
	allowed := decide(t, f, ask(unique("req"), "pen", client("socket", "192.0.2.25", sessionRef)))
	call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), allowed, "allow", 403, "2026-12-18T09:00:01Z"))
	if last := w.reports[len(w.reports)-1]; last.Action != "allow" || last.Applied != "allow" || last.Origin != "policy" {
		t.Fatalf("403 from the application was reported incorrectly: %+v", last)
	}
}

func TestOutcomeIsRetryableWhenCountersAreUnavailable(t *testing.T) {
	f, w := watched(t)
	blocked := decide(t, f, ask(unique("req"), "<script>alert(1)</script>", client("socket", "192.0.2.25", sessionRef)))
	event := unique("evt")
	w.answer = offence.StoreUnavailable
	down := call(f.service, "adapter", "POST", "/v1/outcomes", report(event, blocked, "block", 403, "2026-12-18T09:00:01Z"))
	expectProblem(t, down, 503, "STORE_UNAVAILABLE", true)
	w.answer = ""
	up := call(f.service, "adapter", "POST", "/v1/outcomes", report(event, blocked, "block", 403, "2026-12-18T09:00:01Z"))
	var receipt decisionapi.Receipt
	up.decode(t, &receipt)
	if up.status != 202 || receipt.Status != "duplicate" || len(w.reports) != 2 || w.reports[1].EventID != event {
		t.Fatalf("retry did not reach the counter: %d %s %+v", up.status, up.body, w.reports)
	}
}

func TestResponseOutcomesAndMismatchesAreNeverReported(t *testing.T) {
	f, w := watched(t)
	parent := allowedDecision(t, f)
	checked := call(f.service, "adapter", "POST", "/v1/check-response", `{"request_id":"`+parent.RequestID+`","parent_decision_id":"`+parent.DecisionID+`","status":200,"media_type":"application/json","body":{"query":"book","page":1,"items":[]}}`)
	var response decisionapi.ResponseDecision
	checked.decode(t, &response)
	if checked.status != 200 || response.DecisionID == "" {
		t.Fatalf("response check: %d %s", checked.status, checked.body)
	}
	sent := call(f.service, "adapter", "POST", "/v1/outcomes", `{"event_id":"`+unique("evt")+`","decision_id":"`+response.DecisionID+`","request_id":"`+response.RequestID+`","applied":"forward","http_status":200,"observed_at":"2026-12-18T09:00:01Z"}`)
	if sent.status != 202 || len(w.reports) != 0 {
		t.Fatalf("response decision was reported to the counter: %d %s %+v", sent.status, sent.body, w.reports)
	}
	blocked := decide(t, f, ask(unique("req"), "<script>alert(1)</script>", client("socket", "192.0.2.25", "")))
	mismatch := call(f.service, "adapter", "POST", "/v1/outcomes", report(unique("evt"), blocked, "allow", 200, "2026-12-18T09:00:01Z"))
	if mismatch.status != 409 || len(w.reports) != 0 {
		t.Fatalf("confirmation that does not match the decision was reported: %d %+v", mismatch.status, w.reports)
	}
}
