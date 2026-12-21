package gateway

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/offence"
	"wafcore/internal/policy"
	"wafcore/internal/session"
	"wafcore/internal/starter"
)

type fakeEnforcer struct {
	mu         sync.Mutex
	reports    []offence.Event
	answer     string
	restricted map[string][2]string
	asked      [][5]string
}

func (f *fakeEnforcer) Restricted(host, method, route, sessionRef, ip string, at time.Time) (string, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, [5]string{host, method, route, sessionRef, ip})
	if hit, ok := f.restricted[method+" "+route+" "+sessionRef]; ok && sessionRef != "" {
		return hit[0], hit[1], true
	}
	if hit, ok := f.restricted[method+" "+route+" "+ip]; ok && ip != "" {
		return hit[0], hit[1], true
	}
	return "", "", false
}

func (f *fakeEnforcer) Report(_ context.Context, event offence.Event) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, event)
	if f.answer != "" {
		return f.answer
	}
	return "counted"
}

type world struct {
	t        *testing.T
	origin   *origin
	gateway  *Gateway
	keys     session.Keys
	deny     *session.Denylist
	enforcer *fakeEnforcer
	clock    time.Time
	revoked  map[string]time.Time
}

func sessionSnapshot(t testing.TB) *engine.Snapshot {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Routes = append(bundle.Routes,
		policy.Route{ID: "login-v1", Method: "POST", Path: "/login", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, Session: "renew"},
		policy.Route{ID: "logout-v1", Method: "POST", Path: "/logout", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, Session: "revoke"},
		policy.Route{ID: "product-v1", Method: "GET", Path: "/products/{id}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, PathParams: []policy.Param{{Name: "id", Type: "integer"}}},
	)
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	return snap
}

func newWorld(t *testing.T, handler http.HandlerFunc) *world {
	t.Helper()
	keys, err := session.Derive(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, origin: newOrigin(t, handler), keys: keys, deny: session.NewDenylist(), enforcer: &fakeEnforcer{restricted: map[string][2]string{}},
		clock: time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC), revoked: map[string]time.Time{}}
	target, _ := url.Parse(w.origin.server.URL)
	g, err := New(Options{Target: target, Transport: w.origin.server.Client().Transport, RecordCapacity: 256, Enforcer: w.enforcer, Now: func() time.Time { return w.clock },
		Sessions: &Sessions{Keys: keys, Deny: w.deny, Revoke: func(ref string, until time.Time) {
			w.revoked[ref] = until
			w.deny.Add(ref, until)
		}}})
	if err != nil {
		t.Fatal(err)
	}
	g.Swap(sessionSnapshot(t))
	w.gateway = g
	return w
}

func browser(cookie string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Accept", "text/html,application/xhtml+xml")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
	}
}

var cookieShape = regexp.MustCompile(`^__Host-wafsid=([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+); Path=/; Secure; HttpOnly; SameSite=Lax$`)

func issued(t *testing.T, header http.Header) (pair string, all []string) {
	t.Helper()
	for _, line := range header.Values("Set-Cookie") {
		if match := cookieShape.FindStringSubmatch(line); match != nil {
			if pair != "" {
				t.Fatalf("two security session cookies were issued: %v", header.Values("Set-Cookie"))
			}
			pair = "__Host-wafsid=" + match[1]
		} else if strings.HasPrefix(line, "__Host-wafsid") {
			t.Fatalf("unexpected cookie attributes: %q", line)
		}
	}
	return pair, header.Values("Set-Cookie")
}

func TestFirstNavigationOpensSessionWithoutChangingOtherTraffic(t *testing.T) {
	w := newWorld(t, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Add("Set-Cookie", "cart=3; Path=/; Secure")
		rw.Header().Set("Cache-Control", "public, max-age=300")
		rw.Write([]byte("ok"))
	})
	api := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", "theme=dark") })
	if pair, all := issued(t, api.Header()); pair != "" || len(all) != 1 || api.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("non-navigation request received a session or its headers changed: %v %q", all, api.Header().Get("Cache-Control"))
	}
	if rec := record(t, w.gateway, api.Header().Get("X-Request-Id")); rec.SessionRef != "" {
		t.Fatalf("request without a cookie carries a session alias: %+v", rec)
	}
	first := send(w.gateway, "GET", "/search?q=pencil", browser("theme=dark"))
	pair, all := issued(t, first.Header())
	if pair == "" || len(all) != 2 || all[0] != "cart=3; Path=/; Secure" {
		t.Fatalf("first navigation did not open a session or the origin cookie was corrupted: %v", all)
	}
	if got := first.Header().Get("Cache-Control"); got != "private, max-age=300" {
		t.Fatalf("response carrying a session cookie can enter a shared cache: %q", got)
	}
	if got := w.origin.last.Load().Header.Get("Cookie"); got != "theme=dark" {
		t.Fatalf("cookie header sent to the origin: %q", got)
	}
	rec := record(t, w.gateway, first.Header().Get("X-Request-Id"))
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(rec.SessionRef) || strings.Contains(pair, rec.SessionRef) {
		t.Fatalf("unexpected session alias: %q", rec.SessionRef)
	}
	second := send(w.gateway, "GET", "/search?q=notebook", browser("theme=dark; "+pair))
	if again, all := issued(t, second.Header()); again != "" || len(all) != 1 || second.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("a cookie was reissued while the session was valid: %v", all)
	}
	if got := w.origin.last.Load().Header.Get("Cookie"); got != "theme=dark" {
		t.Fatalf("security cookie leaked to the origin: %q", got)
	}
	if next := record(t, w.gateway, second.Header().Get("X-Request-Id")); next.SessionRef != rec.SessionRef {
		t.Fatalf("the same session received a different alias: %q / %q", next.SessionRef, rec.SessionRef)
	}
	xhr := send(w.gateway, "GET", "/search?q=eraser", func(r *http.Request) { r.Header.Set("Cookie", pair) })
	if next := record(t, w.gateway, xhr.Header().Get("X-Request-Id")); next.SessionRef != rec.SessionRef {
		t.Fatalf("background request carrying the cookie was not bound to the session: %+v", next)
	}
	if w.origin.last.Load().Header.Get("Cookie") != "" {
		t.Fatal("a cookie header was sent to the origin for a request carrying only the security cookie")
	}
}

func TestInvalidExpiredOrRevokedCookieNeverBecomesASession(t *testing.T) {
	w := newWorld(t, nil)
	first := send(w.gateway, "GET", "/search?q=pencil", browser(""))
	pair, _ := issued(t, first.Header())
	ref := record(t, w.gateway, first.Header().Get("X-Request-Id")).SessionRef
	other, _ := session.Derive(bytes.Repeat([]byte{9}, 32))
	_, foreign, _ := other.Mint(w.clock)
	swapped := byte('A')
	if pair[len(pair)-12] == swapped {
		swapped = 'B'
	}
	cases := map[string]string{
		"other key":   "__Host-wafsid=" + foreign,
		"malformed":   pair[:len(pair)-12] + string(swapped) + pair[len(pair)-11:],
		"empty":       "__Host-wafsid=",
		"twice":       pair + "; " + pair,
		"random text": "__Host-wafsid=hello",
	}
	for name, cookie := range cases {
		reply := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", cookie) })
		if rec := record(t, w.gateway, reply.Header().Get("X-Request-Id")); rec.SessionRef != "" || reply.Code != 200 {
			t.Errorf("%s: invalid cookie was treated as a session: %+v", name, rec)
		}
		if strings.Contains(w.origin.last.Load().Header.Get("Cookie"), "wafsid") {
			t.Errorf("%s: invalid security cookie was forwarded to the origin", name)
		}
	}
	w.clock = w.clock.Add(session.Idle)
	idle := send(w.gateway, "GET", "/search?q=pencil", browser(pair))
	fresh, _ := issued(t, idle.Header())
	if fresh == "" || fresh == pair || record(t, w.gateway, idle.Header().Get("X-Request-Id")).SessionRef == ref {
		t.Fatal("session past its idle timeout was continued")
	}
	freshRef := record(t, w.gateway, idle.Header().Get("X-Request-Id")).SessionRef
	w.deny.Add(freshRef, w.clock.Add(time.Hour))
	revoked := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", fresh) })
	if rec := record(t, w.gateway, revoked.Header().Get("X-Request-Id")); rec.SessionRef != "" {
		t.Fatalf("revoked session was accepted: %+v", rec)
	}
}

func TestIdleSessionIsRefreshedOnlyWhereItCannotBeCached(t *testing.T) {
	cache := "public, max-age=60"
	w := newWorld(t, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", cache)
		rw.Write([]byte("ok"))
	})
	first := send(w.gateway, "GET", "/search?q=pencil", browser(""))
	pair, _ := issued(t, first.Header())
	ref := record(t, w.gateway, first.Header().Get("X-Request-Id")).SessionRef
	w.clock = w.clock.Add(session.RefreshAfter + time.Second)
	shared := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", pair) })
	if again, _ := issued(t, shared.Header()); again != "" || shared.Header().Get("Cache-Control") != cache {
		t.Fatal("a cookie was added to a response that can enter a shared cache")
	}
	cache = "private, no-store"
	private := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", pair) })
	renewed, _ := issued(t, private.Header())
	if renewed == "" || renewed == pair || private.Header().Get("Cache-Control") != cache {
		t.Fatalf("session was not renewed on a private response: %q", renewed)
	}
	w.clock = w.clock.Add(session.Idle - time.Minute)
	later := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", renewed) })
	if rec := record(t, w.gateway, later.Header().Get("X-Request-Id")); rec.SessionRef != ref {
		t.Fatalf("renewed session did not keep the same alias: %q / %q", rec.SessionRef, ref)
	}
	stale := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", pair) })
	if rec := record(t, w.gateway, stale.Header().Get("X-Request-Id")); rec.SessionRef != "" {
		t.Fatal("unrenewed old cookie was accepted after the idle timeout")
	}
	cache = "public, max-age=60"
	w.clock = w.clock.Add(session.RefreshAfter)
	navigation := send(w.gateway, "GET", "/search?q=pencil", browser(renewed))
	if again, _ := issued(t, navigation.Header()); again == "" || navigation.Header().Get("Cache-Control") != "private, max-age=60" {
		t.Fatal("session was not renewed on navigation or the response stayed open to shared caches")
	}
}

func TestLoginRenewsAndLogoutRevokesTheSession(t *testing.T) {
	status := http.StatusOK
	w := newWorld(t, func(rw http.ResponseWriter, r *http.Request) { rw.WriteHeader(status) })
	first := send(w.gateway, "GET", "/search?q=pencil", browser(""))
	pair, _ := issued(t, first.Header())
	ref := record(t, w.gateway, first.Header().Get("X-Request-Id")).SessionRef
	post := func(path, cookie string) (*http.Response, Record) {
		reply := send(w.gateway, "POST", path, func(r *http.Request) {
			r.ContentLength = 0
			if cookie != "" {
				r.Header.Set("Cookie", cookie)
			}
		})
		return reply.Result(), record(t, w.gateway, reply.Header().Get("X-Request-Id"))
	}
	status = http.StatusUnauthorized
	failed, _ := post("/login", pair)
	if again, _ := issued(t, failed.Header); again != "" || len(w.revoked) != 0 {
		t.Fatal("session was rotated on a failed login")
	}
	status = http.StatusSeeOther
	login, rec := post("/login", pair)
	renewed, _ := issued(t, login.Header)
	if renewed == "" || renewed == pair || rec.SessionRef != ref {
		t.Fatalf("session was not rotated on login: %q", renewed)
	}
	if until, ok := w.revoked[ref]; !ok || !until.Equal(w.clock.Add(session.Absolute)) {
		t.Fatalf("old session was not revoked until its absolute lifetime: %v", w.revoked)
	}
	old := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", pair) })
	if stale := record(t, w.gateway, old.Header().Get("X-Request-Id")); stale.SessionRef != "" {
		t.Fatal("old cookie is still valid after login")
	}
	current := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", renewed) })
	newRef := record(t, w.gateway, current.Header().Get("X-Request-Id")).SessionRef
	if newRef == "" || newRef == ref {
		t.Fatalf("unexpected alias for the rotated session: %q", newRef)
	}
	status = http.StatusOK
	logout, _ := post("/logout", renewed)
	cleared := logout.Header.Values("Set-Cookie")
	if len(cleared) != 1 || cleared[0] != session.ClearCookie() || logout.Header.Get("Cache-Control") != "private" {
		t.Fatalf("cookie was not cleared on logout: %v %q", cleared, logout.Header.Get("Cache-Control"))
	}
	if _, ok := w.revoked[newRef]; !ok {
		t.Fatal("session was not revoked on logout")
	}
	after := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", renewed) })
	if gone := record(t, w.gateway, after.Header().Get("X-Request-Id")); gone.SessionRef != "" {
		t.Fatal("session cookie is still valid after logout")
	}
	anonymous, _ := post("/logout", "")
	if len(anonymous.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("a cookie was written for a logout request without a session")
	}
}

func TestSecurityBlocksAreReportedOnceWithScopeAndIdentity(t *testing.T) {
	w := newWorld(t, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "banned" {
			rw.WriteHeader(http.StatusForbidden)
		}
	})
	first := send(w.gateway, "GET", "/search?q=pencil", browser(""))
	pair, _ := issued(t, first.Header())
	ref := record(t, w.gateway, first.Header().Get("X-Request-Id")).SessionRef
	if len(w.enforcer.reports) != 0 {
		t.Fatalf("allowed request was reported: %+v", w.enforcer.reports)
	}
	blocked := send(w.gateway, "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", func(r *http.Request) { r.Header.Set("Cookie", pair) })
	if blocked.Code != 403 || len(w.enforcer.reports) != 1 {
		t.Fatalf("security rejection was not reported: %d %+v", blocked.Code, w.enforcer.reports)
	}
	got := w.enforcer.reports[0]
	rec := record(t, w.gateway, blocked.Header().Get("X-Request-Id"))
	want := offence.Event{EventID: "evt_" + strings.TrimPrefix(rec.DecisionID, "dec_"), RequestID: rec.RequestID, DecisionID: rec.DecisionID, At: w.clock, Host: "shop.example.com", Method: "GET", Route: "/search", Family: got.Family, Severity: "HIGH",
		Session: ref, IP: "192.0.2.25", IPVerified: true, Mode: "enforce", Origin: "security", Action: "block", Applied: "block"}
	if got != want || got.Family == "" || rec.Enforcement != "counted" {
		t.Fatalf("unexpected report:\n%+v\n%+v\nrecord %+v", got, want, rec)
	}
	w.enforcer.answer = "ORIGIN_NOT_SECURITY"
	invalid := send(w.gateway, "GET", "/search?q=pencil&page=0", nil)
	if rec := record(t, w.gateway, invalid.Header().Get("X-Request-Id")); rec.Enforcement != "ORIGIN_NOT_SECURITY" || w.enforcer.reports[1].Origin != "validation" || w.enforcer.reports[1].Session != "" {
		t.Fatalf("record is missing the reason the validation rejection was not counted: %+v", rec)
	}
	w.enforcer.answer = "ACTION_NOT_BLOCK"
	upstream := send(w.gateway, "GET", "/search?q=banned", nil)
	if rec := record(t, w.gateway, upstream.Header().Get("X-Request-Id")); upstream.Code != 403 || rec.Enforcement != "ACTION_NOT_BLOCK" || w.enforcer.reports[2].Action != "allow" || w.enforcer.reports[2].Applied != "allow" {
		t.Fatalf("record is missing the reason for the 403 from the application: %+v", rec)
	}
	templated := send(w.gateway, "GET", "/products/abc", nil)
	if templated.Code != 400 || w.enforcer.reports[3].Route != "/products/{id}" {
		t.Fatalf("unexpected templated route scope: %+v", w.enforcer.reports[3])
	}
	unknown := send(w.gateway, "GET", "/missing", nil)
	if unknown.Code != 403 || len(w.enforcer.reports) != 4 {
		t.Fatal("undefined route was reported")
	}
	behind := httptestRequest(w, "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
	if len(w.enforcer.reports) != 5 || w.enforcer.reports[4].IPVerified || w.enforcer.reports[4].IP != "" || behind != 403 {
		t.Fatalf("unverified address was reported as verified: %+v", w.enforcer.reports[4])
	}
}

func httptestRequest(w *world, method, target string) int {
	rec := sendVia(w.gateway.Behind(), method, target)
	return rec
}

func TestActiveRestrictionBlocksBeforeEvaluationAndIsNeverCounted(t *testing.T) {
	w := newWorld(t, nil)
	first := send(w.gateway, "GET", "/search?q=pencil", browser(""))
	pair, _ := issued(t, first.Header())
	ref := record(t, w.gateway, first.Header().Get("X-Request-Id")).SessionRef
	hits := w.origin.hits.Load()
	w.enforcer.restricted["GET /search "+ref] = [2]string{"rst_01HZX0000000000000000000A1", "session"}
	w.enforcer.answer = "ACTIVE_RESTRICTION"
	blocked := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", pair) })
	rec := record(t, w.gateway, blocked.Header().Get("X-Request-Id"))
	if blocked.Code != 403 || w.origin.hits.Load() != hits || rec.Origin != "active_restriction" || rec.ReasonCode != "RESTRICTION_ACTIVE" || rec.RuleID != "session-restriction-v1" || rec.RestrictionID != "rst_01HZX0000000000000000000A1" || rec.Action != "block" || rec.Applied != "block" || rec.RouteID != "search-v1" || rec.Enforcement != "ACTIVE_RESTRICTION" {
		t.Fatalf("unexpected decision for restricted session: %d %+v", blocked.Code, rec)
	}
	if strings.Contains(blocked.Body.String(), "RESTRICTION") || blocked.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("restriction response leaks details: %s", blocked.Body.String())
	}
	if last := w.enforcer.reports[len(w.enforcer.reports)-1]; last.Origin != "active_restriction" || last.Applied != "block" {
		t.Fatalf("restriction rejection was reported incorrectly: %+v", last)
	}
	attack := send(w.gateway, "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", func(r *http.Request) { r.Header.Set("Cookie", pair) })
	if rec := record(t, w.gateway, attack.Header().Get("X-Request-Id")); rec.Origin != "active_restriction" || rec.EngineNS > int64(time.Millisecond) {
		t.Fatalf("attack request from a restricted session was counted as a security rejection: %+v", rec)
	}
	w.enforcer.answer = ""
	otherRoute := send(w.gateway, "GET", "/catalog.json", func(r *http.Request) { r.Header.Set("Cookie", pair) })
	otherSession := send(w.gateway, "GET", "/search?q=pencil", nil)
	if otherRoute.Code != 200 || otherSession.Code != 200 {
		t.Fatalf("restriction spilled over to another route or session: %d %d", otherRoute.Code, otherSession.Code)
	}
	delete(w.enforcer.restricted, "GET /search "+ref)
	if again := send(w.gateway, "GET", "/search?q=pencil", func(r *http.Request) { r.Header.Set("Cookie", pair) }); again.Code != 200 {
		t.Fatalf("request did not pass after the restriction was lifted: %d", again.Code)
	}
	w.enforcer.restricted["POST /orders 192.0.2.25"] = [2]string{"rst_01HZX0000000000000000000B2", "ip"}
	order := sendBody(w.gateway, "POST", "/orders", "application/json", strings.NewReader(`{"sku":"ABC-1234","quantity":1}`), 31, nil)
	if rec := record(t, w.gateway, order.Header().Get("X-Request-Id")); order.Code != 403 || rec.RuleID != "ip-restriction-v1" || rec.RestrictionID != "rst_01HZX0000000000000000000B2" {
		t.Fatalf("address restriction was not enforced: %d %+v", order.Code, rec)
	}
	if !metricLine(t, w.gateway, `waf_requests_total{action="block",origin="active_restriction"} 3`) {
		t.Fatal("restriction rejections were not counted separately")
	}
	for _, asked := range w.enforcer.asked {
		if asked[0] != "shop.example.com" {
			t.Fatalf("restriction lookup carried the wrong hostname: %v", asked)
		}
	}
}

func TestBlockedNavigationStillOpensSessionOnOurOwnResponse(t *testing.T) {
	w := newWorld(t, nil)
	blocked := send(w.gateway, "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", browser(""))
	pair, all := issued(t, blocked.Header())
	if blocked.Code != 403 || pair == "" || len(all) != 1 || blocked.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("blocked navigation did not open a session: %d %v", blocked.Code, all)
	}
	if len(w.enforcer.reports) != 1 || w.enforcer.reports[0].Session == "" {
		t.Fatalf("first rejection was not bound to the new session: %+v", w.enforcer.reports)
	}
	plain := send(w.gateway, "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", nil)
	if again, all := issued(t, plain.Header()); again != "" || len(all) != 0 {
		t.Fatalf("a cookie was written for a blocked non-navigation request: %v", all)
	}
}

func sendVia(handler http.Handler, method, target string) int {
	rec := send(handler, method, target, func(r *http.Request) {
		r.TLS = nil
	})
	return rec.Code
}

func metricLine(t *testing.T, g *Gateway, line string) bool {
	t.Helper()
	return metric(t, g, line)
}
