package stage08

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/tests/contract"
	"wafcore/tests/kit"
)

func route(id, method, path, mode, session string) map[string]any {
	out := map[string]any{"id": id, "method": method, "path": path, "mode": mode, "additional_query": "reject", "query": []any{}}
	if session != "" {
		out["session"] = session
	}
	return out
}

func searchRoute(mode string) map[string]any {
	out := route("search-v1", "GET", "/search", mode, "")
	out["query"] = []map[string]any{
		{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}},
		{"name": "page", "type": "integer", "minimum": 1, "maximum": 100},
	}
	return out
}

func publish(t *testing.T, lab *kit.Lab, routes ...map[string]any) string {
	t.Helper()
	for _, item := range routes {
		reply := lab.Panel.Do("GET", lab.Policy("/draft"), nil)
		var draft struct {
			Revision int64 `json:"revision"`
		}
		kit.JSON(t, reply, &draft)
		if saved := lab.Panel.Do("PUT", lab.Policy("/draft/routes/"+item["id"].(string)), map[string]any{"revision": draft.Revision, "route": item}); saved.Status != 200 {
			t.Fatalf("could not save the route: %d %s", saved.Status, saved.Body)
		}
	}
	body := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	if reply := lab.Panel.Do("PUT", lab.Policy("/tests/product"), body); reply.Status != 200 {
		t.Fatalf("saving the test: %d %s", reply.Status, reply.Body)
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "enforcement test"})
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	kit.JSON(t, built, &version)
	if built.Status != 201 {
		t.Fatalf("version: %d %s", built.Status, built.Body)
	}
	for _, step := range []struct {
		name string
		body any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		if reply := lab.Panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.name), step.body); reply.Status != 200 {
			t.Fatalf("%s: %d %s", step.name, reply.Status, reply.Body)
		}
	}
	lab.Running(version.Label)
	return version.Label
}

func start(t *testing.T, routes ...map[string]any) *kit.Lab {
	t.Helper()
	lab := kit.NewLab(t, "test").Attach()
	lab.ResetEnforcement()
	t.Cleanup(lab.ResetEnforcement)
	if len(routes) == 0 {
		routes = []map[string]any{searchRoute("enforce"), route("catalog-v1", "GET", "/catalog.json", "enforce", "")}
	}
	publish(t, lab, routes...)
	return lab
}

func attack(n int) string {
	return "/search?q=" + url.QueryEscape(fmt.Sprintf("<script>alert(%d)</script>", n))
}

func strike(t *testing.T, lab *kit.Lab, v *kit.Visitor, count int) {
	t.Helper()
	for i := range count {
		reply := lab.Visit(v, attack(i), false)
		rec := lab.Record(reply.Header.Get("X-Request-Id"))
		if reply.Status != 403 || rec.Origin != "security" || rec.Enforcement != "counted" {
			t.Fatalf("attack request %d was not counted as a qualifying block: %d %+v", i+1, reply.Status, rec)
		}
	}
}

type restriction struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Subject   string    `json:"subject"`
	Host      string    `json:"host"`
	Method    string    `json:"method"`
	Route     string    `json:"route"`
	State     string    `json:"state"`
	StartsAt  time.Time `json:"starts_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Reason    string    `json:"reason"`
}

func listed(t *testing.T, reply kit.Reply) []restriction {
	t.Helper()
	if reply.Status != 200 {
		t.Fatalf("could not read the restriction list: %d %s", reply.Status, reply.Body)
	}
	var page struct {
		Items []restriction `json:"items"`
	}
	kit.JSON(t, reply, &page)
	return page.Items
}

func restrictions(t *testing.T, lab *kit.Lab) []restriction {
	t.Helper()
	return listed(t, lab.Admin("GET", "/internal/v1/enforcement/restrictions", nil))
}

var refShape = regexp.MustCompile(`^[a-f0-9]{64}$`)

func TestFiveConfirmedBlocksRestrictOnlyThatSessionOnThatRouteForTenMinutes(t *testing.T) {
	lab := start(t)
	visitor, other := &kit.Visitor{}, &kit.Visitor{}
	first := lab.Visit(visitor, "/search?q=book", true)
	lab.Visit(other, "/search?q=book", true)
	if first.Status != 200 || visitor.Cookie == "" || other.Cookie == "" || visitor.Cookie == other.Cookie {
		t.Fatalf("navigation did not open a session: %d %q %q", first.Status, visitor.Cookie, other.Cookie)
	}
	ref := lab.Record(first.Header.Get("X-Request-Id")).SessionRef
	if !refShape.MatchString(ref) || strings.Contains(visitor.Cookie, ref) {
		t.Fatalf("unexpected session alias: %q", ref)
	}
	strike(t, lab, visitor, 4)
	if reply := lab.Visit(visitor, "/search?q=book", false); reply.Status != 200 {
		t.Fatalf("session was restricted after four blocks: %d", reply.Status)
	}
	strike(t, lab, visitor, 1)
	shop := kit.ShopCounter(t).Total
	blocked := lab.Visit(visitor, "/search?q=book", false)
	rec := lab.Record(blocked.Header.Get("X-Request-Id"))
	if blocked.Status != 403 || rec.Origin != "active_restriction" || rec.ReasonCode != "RESTRICTION_ACTIVE" || rec.RuleID != "session-restriction-v1" || rec.Action != "block" || rec.Enforcement != "ACTIVE_RESTRICTION" || !strings.HasPrefix(rec.RestrictionID, "rst_") || rec.SessionRef != ref {
		t.Fatalf("session was not restricted after the fifth block: %d %+v", blocked.Status, rec)
	}
	if strings.Contains(string(blocked.Body), "RESTRICTION") || strings.Contains(string(blocked.Body), "rst_") || kit.ShopCounter(t).Total != shop {
		t.Fatalf("restriction response leaked details or the request reached the origin: %s", blocked.Body)
	}
	for name, reply := range map[string]kit.Reply{
		"another route":                  lab.Visit(visitor, "/catalog.json", false),
		"another session":                lab.Visit(other, "/search?q=book", false),
		"same address without a cookie":  lab.Visit(&kit.Visitor{}, "/search?q=book", false),
		"another route, another session": lab.Visit(other, "/catalog.json", false),
	} {
		if reply.Status != 200 {
			t.Errorf("restriction was also applied to %s: %d", name, reply.Status)
		}
	}
	items := restrictions(t, lab)
	if len(items) != 1 || items[0].Kind != "session" || items[0].Subject != ref || items[0].Route != "/search" || items[0].Method != "GET" || items[0].Host != lab.Hostname || items[0].State != "active" || items[0].ID != rec.RestrictionID {
		t.Fatalf("unexpected restriction record: %+v", items)
	}
	if got := items[0].ExpiresAt.Sub(items[0].StartsAt); got != 10*time.Minute {
		t.Fatalf("restriction lasts %s, want 10 minutes", got)
	}
	for i := range 6 {
		lab.Visit(visitor, attack(100+i), false)
		lab.Visit(visitor, "/search?q=book", false)
	}
	after := restrictions(t, lab)
	if len(after) != 1 || !after[0].ExpiresAt.Equal(items[0].ExpiresAt) || after[0].ID != items[0].ID {
		t.Fatalf("requests blocked by the restriction extended it or created a new one: %+v", after)
	}
	counts := lab.Admin("GET", "/internal/v1/enforcement/counts?host="+lab.Hostname+"&method=GET&route=/search&family=xss&severity=HIGH&session="+ref+"&ip="+rec.ClientAddress, nil)
	var count struct {
		Session int `json:"session"`
		IP      int `json:"ip"`
	}
	kit.JSON(t, counts, &count)
	if count.Session != 5 || count.IP != 5 {
		t.Fatalf("requests under the restriction were counted: %s", counts.Body)
	}
	metrics := lab.Metrics()
	for _, line := range []string{`waf_enforcement_events_total{result="active_restriction"}`, `waf_enforcement_events_total{result="counted"}`, `waf_requests_total{action="block",origin="active_restriction"}`} {
		if !strings.Contains(metrics, line) {
			t.Errorf("metrics are missing %s", line)
		}
	}
	remaining := int(time.Until(items[0].ExpiresAt).Seconds())
	lab.Clock(remaining - 20)
	if reply := lab.Visit(visitor, "/search?q=book", false); reply.Status != 403 {
		t.Fatalf("restriction was lifted before its end: %d", reply.Status)
	}
	lab.Clock(remaining + 2)
	freed := lab.Visit(visitor, "/search?q=book", true)
	if freed.Status != 200 {
		t.Fatalf("restriction was not lifted when it expired: %d", freed.Status)
	}
	if final := restrictions(t, lab); len(final) != 1 || final[0].State != "expired" {
		t.Fatalf("unexpected state of the expired restriction: %+v", final)
	}
}

func TestOnlyEnforcedSecurityBlocksCountAndTheReasonIsVisible(t *testing.T) {
	watch := route("watch-v1", "GET", "/cookies", "observe", "")
	watch["query"] = []map[string]any{{"name": "q", "type": "string", "deny": []string{"html_tag"}}}
	product := route("product-v1", "GET", "/products/{id}", "enforce", "")
	product["path_params"] = []map[string]any{{"name": "id", "type": "string", "pattern": "p-[0-9]{1,6}"}}
	lab := start(t, searchRoute("enforce"), watch, product)
	visitor := &kit.Visitor{}
	lab.Visit(visitor, "/search?q=book", true)
	cases := []struct {
		name   string
		target string
		status int
		want   string
	}{
		{"validation failure", "/search?q=book&page=0", 400, "ORIGIN_NOT_SECURITY"},
		{"match in observe mode", "/cookies?q=" + url.QueryEscape("<script>alert(1)</script>"), 200, "NOT_ENFORCED"},
		{"404 from the application", "/products/p-999999", 404, "ORIGIN_NOT_SECURITY"},
		{"type failure", "/products/abc", 400, "ORIGIN_NOT_SECURITY"},
	}
	for _, c := range cases {
		for range 7 {
			reply := lab.Visit(visitor, c.target, false)
			rec := lab.Record(reply.Header.Get("X-Request-Id"))
			if reply.Status != c.status || rec.Enforcement != c.want {
				t.Fatalf("%s: status %d, not-counted reason %q, want %d %q", c.name, reply.Status, rec.Enforcement, c.status, c.want)
			}
		}
	}
	if reply := lab.Visit(visitor, "/search?q=book", false); reply.Status != 200 {
		t.Fatalf("non-qualifying blocks restricted the session: %d", reply.Status)
	}
	if items := restrictions(t, lab); len(items) != 0 {
		t.Fatalf("non-qualifying blocks created a restriction: %+v", items)
	}
	allowed := lab.Visit(visitor, "/search?q=book", false)
	if rec := lab.Record(allowed.Header.Get("X-Request-Id")); rec.Enforcement != "" {
		t.Fatalf("allowed request carries a counter record: %+v", rec)
	}
}

func own(t *testing.T, lab *kit.Lab) string {
	t.Helper()
	reply := lab.Visit(&kit.Visitor{}, "/search?q=book", false)
	address := lab.Record(reply.Header.Get("X-Request-Id")).ClientAddress
	if address == "" {
		t.Fatalf("test client address is missing from the record")
	}
	return address
}

func TestAddressRestrictionNeedsAnalystEvidenceAndPlansExactlyOneJob(t *testing.T) {
	lab := start(t)
	address := own(t, lab)
	strike(t, lab, &kit.Visitor{}, 5)
	if reply := lab.Visit(&kit.Visitor{}, "/search?q=book", false); reply.Status != 200 {
		t.Fatalf("address was restricted without independent evidence: %d", reply.Status)
	}
	for name, body := range map[string]any{
		"no note":        map[string]any{"ip": address, "dedicated": true, "ttl_seconds": 600},
		"no expiry":      map[string]any{"ip": address, "dedicated": true, "note": "Analyst confirmed"},
		"not an address": map[string]any{"ip": "everyone", "dedicated": true, "ttl_seconds": 600, "note": "Analyst confirmed"},
	} {
		if reply := lab.Admin("PUT", "/internal/v1/enforcement/evidence", body); reply.Status != 400 {
			t.Errorf("evidence with %s was accepted: %d", name, reply.Status)
		}
	}
	if reply := lab.Admin("PUT", "/internal/v1/enforcement/evidence", map[string]any{"ip": address, "dedicated": true, "ttl_seconds": 600, "note": "Analyst confirmed the abuse"}); reply.Status != 200 {
		t.Fatalf("could not save the evidence: %d %s", reply.Status, reply.Body)
	}
	strike(t, lab, &kit.Visitor{}, 1)
	fresh := &kit.Visitor{}
	blocked := lab.Visit(fresh, "/search?q=book", true)
	rec := lab.Record(blocked.Header.Get("X-Request-Id"))
	if blocked.Status != 403 || rec.RuleID != "ip-restriction-v1" || rec.Origin != "active_restriction" {
		t.Fatalf("address was not restricted after the evidence: %d %+v", blocked.Status, rec)
	}
	if reply := lab.Visit(fresh, "/catalog.json", false); reply.Status != 200 {
		t.Fatalf("address restriction spilled over to another route: %d", reply.Status)
	}
	items := restrictions(t, lab)
	if len(items) != 1 || items[0].Kind != "ip" || items[0].Subject != address || items[0].Route != "/search" {
		t.Fatalf("unexpected address restriction record: %+v", items)
	}
	jobs := lab.Admin("GET", "/internal/v1/enforcement/jobs", nil)
	var page struct {
		Items []struct {
			RestrictionID string `json:"restriction_id"`
			Target        string `json:"target"`
			Kind          string `json:"kind"`
		} `json:"items"`
	}
	kit.JSON(t, jobs, &page)
	if len(page.Items) != 1 || page.Items[0].RestrictionID != items[0].ID || page.Items[0].Target != "sim-waf" || page.Items[0].Kind != "add" {
		t.Fatalf("expected exactly one add job: %s", jobs.Body)
	}
	for i := range 4 {
		lab.Visit(&kit.Visitor{}, attack(200+i), false)
	}
	kit.JSON(t, lab.Admin("GET", "/internal/v1/enforcement/jobs", nil), &page)
	if again := restrictions(t, lab); len(again) != 1 || !again[0].ExpiresAt.Equal(items[0].ExpiresAt) || len(page.Items) != 1 {
		t.Fatalf("repeated reports created a second job or restriction: %+v %+v", again, page.Items)
	}
	if reply := lab.Admin("POST", "/internal/v1/enforcement/restrictions/"+items[0].ID+"/revoke", map[string]string{"reason": "x"}); reply.Status != 400 {
		t.Fatalf("revoke without a reason was accepted: %d", reply.Status)
	}
	revoked := lab.Admin("POST", "/internal/v1/enforcement/restrictions/"+items[0].ID+"/revoke", map[string]string{"reason": "Customer verified, false alarm"})
	if revoked.Status != 200 {
		t.Fatalf("revoke: %d %s", revoked.Status, revoked.Body)
	}
	if reply := lab.Visit(fresh, "/search?q=book", false); reply.Status != 200 {
		t.Fatalf("revoked restriction is still applied: %d", reply.Status)
	}
	strike(t, lab, &kit.Visitor{}, 4)
	if reply := lab.Visit(fresh, "/search?q=book", false); reply.Status != 200 {
		t.Fatalf("the same records created a restriction again right after the revoke: %d", reply.Status)
	}
	final := restrictions(t, lab)
	if len(final) != 1 || final[0].State != "revoked" || final[0].Reason != "Customer verified, false alarm" {
		t.Fatalf("unexpected revoke record: %+v", final)
	}
}

func TestRestartKeepsSessionAndRestrictionWithoutWaitingForSync(t *testing.T) {
	lab := start(t)
	visitor := &kit.Visitor{}
	first := lab.Visit(visitor, "/search?q=book", true)
	ref := lab.Record(first.Header.Get("X-Request-Id")).SessionRef
	strike(t, lab, visitor, 5)
	before := restrictions(t, lab)
	lab.Restart()
	lab.Await("policy after restart", func(s kit.PolicyStatus) bool { return s.Running != "" })
	blocked := lab.Visit(visitor, "/search?q=book", false)
	rec := lab.Record(blocked.Header.Get("X-Request-Id"))
	if blocked.Status != 403 || rec.Origin != "active_restriction" || rec.SessionRef != ref {
		t.Fatalf("restriction or session was lost after restart: %d %+v", blocked.Status, rec)
	}
	after := restrictions(t, lab)
	if len(after) != 1 || after[0].ID != before[0].ID || !after[0].ExpiresAt.Equal(before[0].ExpiresAt) {
		t.Fatalf("restart changed the restriction record: %+v / %+v", before, after)
	}
	if reply := lab.Visit(visitor, "/catalog.json", false); reply.Status != 200 {
		t.Fatalf("another route was affected after restart: %d", reply.Status)
	}
}

func TestLoginRouteRenewsAndLogoutRouteRevokesTheSession(t *testing.T) {
	lab := start(t, searchRoute("enforce"), route("login-v1", "GET", "/cookies", "enforce", "renew"), route("logout-v1", "GET", "/catalog.json", "enforce", "revoke"))
	visitor := &kit.Visitor{}
	first := lab.Visit(visitor, "/search?q=book", true)
	before, ref := visitor.Cookie, lab.Record(first.Header.Get("X-Request-Id")).SessionRef
	login := lab.Visit(visitor, "/cookies", false)
	if login.Status != 200 || visitor.Cookie == before || visitor.Cookie == "" {
		t.Fatalf("login route did not renew the session: %d %q", login.Status, visitor.Cookie)
	}
	cookies := login.Header.Values("Set-Cookie")
	if len(cookies) != 3 || !strings.HasPrefix(cookies[0], "cart=3") || !strings.HasPrefix(cookies[2], "__Host-wafsid=") {
		t.Fatalf("unexpected cookies in the login response: %v", cookies)
	}
	stale := lab.Visit(&kit.Visitor{Cookie: before}, "/search?q=book", false)
	if got := lab.Record(stale.Header.Get("X-Request-Id")).SessionRef; got != "" {
		t.Fatalf("old cookie is still valid after renewal: %q", got)
	}
	current := lab.Visit(visitor, "/search?q=book", false)
	renewed := lab.Record(current.Header.Get("X-Request-Id")).SessionRef
	if renewed == "" || renewed == ref {
		t.Fatalf("unexpected renewed session alias: %q", renewed)
	}
	kept := visitor.Cookie
	logout := lab.Visit(visitor, "/catalog.json", false)
	cleared := ""
	for _, line := range logout.Header.Values("Set-Cookie") {
		if strings.HasPrefix(line, "__Host-wafsid=;") {
			cleared = line
		}
	}
	if logout.Status != 200 || !strings.Contains(cleared, "Max-Age=0") || !strings.Contains(cleared, "Secure") || !strings.HasPrefix(logout.Header.Get("Cache-Control"), "private") {
		t.Fatalf("logout route did not clear the cookie: %v %q", logout.Header.Values("Set-Cookie"), logout.Header.Get("Cache-Control"))
	}
	gone := lab.Visit(&kit.Visitor{Cookie: kept}, "/search?q=book", false)
	if got := lab.Record(gone.Header.Get("X-Request-Id")).SessionRef; got != "" {
		t.Fatalf("session is still valid after logout: %q", got)
	}
}

func front(t *testing.T, base, target string, headers map[string]string) kit.Reply {
	t.Helper()
	req := kit.Request(t, http.MethodGet, base+target, nil)
	req.Host = kit.Env(t, "GATEWAY_HOST")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return kit.Do(t, kit.Client(kit.TLS(t, kit.Env(t, "GATEWAY_HOST"), false)), req)
}

func TestSessionCookieIsHostBoundPrivateAndSharedByAllAgents(t *testing.T) {
	fronts := map[string]string{"direct": kit.Env(t, "GATEWAY_URL"), "nginx": kit.Env(t, "NGINX_URL"), "apache": kit.Env(t, "APACHE_URL")}
	for name, base := range fronts {
		t.Run(name, func(t *testing.T) {
			visitor := &kit.Visitor{}
			first := front(t, base, "/catalog.json", visitor.Headers(true))
			lines := []string{}
			for _, line := range first.Header.Values("Set-Cookie") {
				if strings.HasPrefix(line, "__Host-wafsid") {
					lines = append(lines, line)
				}
			}
			if first.Status != 200 || len(lines) != 1 || !regexp.MustCompile(`^__Host-wafsid=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+; Path=/; Secure; HttpOnly; SameSite=Lax$`).MatchString(lines[0]) {
				t.Fatalf("unexpected session cookie: %d %v", first.Status, first.Header.Values("Set-Cookie"))
			}
			if got := first.Header.Get("Cache-Control"); got != "private, max-age=300" {
				t.Fatalf("response carrying a cookie is open to shared caches: %q", got)
			}
			visitor.Cookie = kit.SessionCookie(first)
			ref := kit.AgentRecord(t, first.Header.Get("X-Request-Id")).SessionRef
			if !refShape.MatchString(ref) || strings.Contains(visitor.Cookie, ref) {
				t.Fatalf("unexpected alias: %q", ref)
			}
			kit.ResetShopCounter(t)
			headers := visitor.Headers(false)
			headers["Cookie"] = "theme=dark; " + visitor.Cookie
			second := front(t, base, "/catalog.json", headers)
			if second.Status != 200 || kit.SessionCookie(second) != "" || second.Header.Get("Cache-Control") != "public, max-age=300" {
				t.Fatalf("response changed on a valid session: %d %q %v", second.Status, second.Header.Get("Cache-Control"), second.Header.Values("Set-Cookie"))
			}
			if seen := kit.ShopLast(t); len(seen.Headers["Cookie"]) != 1 || seen.Headers["Cookie"][0] != "theme=dark" {
				t.Fatalf("security cookie was forwarded to the origin: %v", seen.Headers["Cookie"])
			}
			if got := kit.AgentRecord(t, second.Header.Get("X-Request-Id")).SessionRef; got != ref {
				t.Fatalf("session alias changed: %q / %q", got, ref)
			}
			seenRefs := map[string]bool{}
			for range 6 {
				reply := front(t, base, "/search?q=book", visitor.Headers(false))
				seenRefs[kit.AgentRecord(t, reply.Header.Get("X-Request-Id")).SessionRef] = true
			}
			if len(seenRefs) != 1 || !seenRefs[ref] {
				t.Fatalf("agents derived different sessions from the same cookie: %v", seenRefs)
			}
		})
	}
}

func created(t *testing.T) float64 {
	t.Helper()
	total := 0.0
	for index := range 2 {
		reply := kit.Admin(t, index, "GET", "/metrics", nil)
		for _, line := range strings.Split(string(reply.Body), "\n") {
			if strings.HasPrefix(line, `waf_enforcement_restrictions_created_total{kind="session"} `) {
				var value float64
				fmt.Sscanf(strings.TrimPrefix(line, `waf_enforcement_restrictions_created_total{kind="session"} `), "%g", &value)
				total += value
			}
		}
	}
	return total
}

func TestTwoAgentsReportingTogetherProduceOneRestrictionWithOneEndTime(t *testing.T) {
	nginx := kit.Env(t, "NGINX_URL")
	visitor := &kit.Visitor{}
	first := front(t, nginx, "/search?q=book", visitor.Headers(true))
	visitor.Cookie = kit.SessionCookie(first)
	ref := kit.AgentRecord(t, first.Header.Get("X-Request-Id")).SessionRef
	if visitor.Cookie == "" || ref == "" {
		t.Fatalf("could not open a session: %d", first.Status)
	}
	before := created(t)
	var wg sync.WaitGroup
	statuses := make(chan int, 10)
	for i := range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- front(t, nginx, attack(i), visitor.Headers(false)).Status
		}()
	}
	wg.Wait()
	close(statuses)
	for status := range statuses {
		if status != 403 {
			t.Fatalf("attack request was not blocked: %d", status)
		}
	}
	mine := func(index int) []restriction {
		out := []restriction{}
		for _, item := range listed(t, kit.Admin(t, index, "GET", "/internal/v1/enforcement/restrictions?limit=500", nil)) {
			if item.Subject == ref {
				out = append(out, item)
			}
		}
		return out
	}
	left, right := mine(0), mine(1)
	if len(left) != 1 || len(right) != 1 || left[0].ID != right[0].ID || !left[0].ExpiresAt.Equal(right[0].ExpiresAt) || left[0].ExpiresAt.Sub(left[0].StartsAt) != 10*time.Minute {
		t.Fatalf("the two agents did not produce a single restriction: %+v / %+v", left, right)
	}
	if delta := created(t) - before; delta != 1 {
		t.Fatalf("restrictions created %v, want 1", delta)
	}
	deadline := time.Now().Add(5 * time.Second)
	for _, base := range []string{kit.Env(t, "GATEWAY_URL"), strings.Replace(kit.Env(t, "GATEWAY_URL"), "//agent:", "//agent2:", 1)} {
		for {
			reply := front(t, base, "/search?q=book", visitor.Headers(false))
			rec := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
			if reply.Status == 403 && rec.Origin == "active_restriction" && rec.RestrictionID == left[0].ID {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s does not apply the restriction: %d %+v", base, reply.Status, rec)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if reply := front(t, nginx, "/catalog.json", visitor.Headers(false)); reply.Status != 200 {
		t.Fatalf("restriction spilled over to another route: %d", reply.Status)
	}
	for range 5 {
		front(t, nginx, attack(50), visitor.Headers(false))
	}
	if again := mine(0); len(again) != 1 || !again[0].ExpiresAt.Equal(left[0].ExpiresAt) {
		t.Fatalf("end time changed: %+v", again)
	}
}

func apiDecide(t *testing.T, base, id, query, session string) (map[string]any, []byte) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"request_id": id, "host": "shop.example.com", "method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": query}},
		"client": map[string]string{"source": "trusted_proxy", "address": "198.51.100.23", "session_ref": session}, "coverage": "no_body",
	})
	reply := kit.API(t, "decider", base, http.MethodPost, "/v1/decide", body)
	if reply.Status != 200 {
		t.Fatalf("could not get a decision: %d %s", reply.Status, reply.Body)
	}
	var out map[string]any
	kit.JSON(t, reply, &out)
	return out, reply.Body
}

func TestAdapterSessionsAreRestrictedOnlyAfterConfirmedOutcomes(t *testing.T) {
	bases := kit.APIURLs(t)
	doc := contract.Load(t)
	stamp := strings.ToLower(strings.ReplaceAll(kit.UniqueEmail("s"), "@example.com", ""))
	session := fmt.Sprintf("%064x", []byte(stamp))[:64]
	unconfirmed := []map[string]any{}
	for i := range 6 {
		d, _ := apiDecide(t, bases[i%len(bases)], fmt.Sprintf("req_%s_u%02d", strings.ReplaceAll(stamp, "-", "_"), i), fmt.Sprintf("<script>alert(%d)</script>", i), session)
		if d["action"] != "block" || d["origin"] != "security" {
			t.Fatalf("unexpected attack decision: %v", d)
		}
		unconfirmed = append(unconfirmed, d)
	}
	if d, _ := apiDecide(t, bases[0], fmt.Sprintf("req_%s_ok01", strings.ReplaceAll(stamp, "-", "_")), "book", session); d["action"] != "allow" {
		t.Fatalf("unconfirmed decisions restricted the session: %v", d)
	}
	for i, d := range unconfirmed[:5] {
		outcome, _ := json.Marshal(map[string]any{"event_id": fmt.Sprintf("evt_%s_%02d", strings.ReplaceAll(stamp, "-", "_"), i), "decision_id": d["decision_id"], "request_id": d["request_id"], "applied": "block", "http_status": 403, "observed_at": time.Now().UTC().Format(time.RFC3339)})
		reply := kit.API(t, "decider", bases[i%len(bases)], http.MethodPost, "/v1/outcomes", outcome)
		if reply.Status != 202 {
			t.Fatalf("confirmation was not accepted: %d %s", reply.Status, reply.Body)
		}
		again := kit.API(t, "decider", bases[(i+1)%len(bases)], http.MethodPost, "/v1/outcomes", outcome)
		if again.Status != 202 {
			t.Fatalf("repeated confirmation: %d %s", again.Status, again.Body)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for index, base := range bases {
		for {
			d, raw := apiDecide(t, base, fmt.Sprintf("req_%s_r%02d_%d", strings.ReplaceAll(stamp, "-", "_"), index, time.Now().UnixNano()%1000000), "book", session)
			if d["origin"] == "active_restriction" {
				if d["action"] != "block" || d["rule_id"] != "session-restriction-v1" || d["reason_code"] != "RESTRICTION_ACTIVE" || d["client_status"] != float64(403) {
					t.Fatalf("unexpected restriction decision: %v", d)
				}
				doc.Validate(t, "Decision", raw)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s did not restrict the session after five confirmed blocks: %v", base, d)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	other := fmt.Sprintf("%064x", []byte("x"+stamp))[:64]
	if d, _ := apiDecide(t, bases[0], fmt.Sprintf("req_%s_o001", strings.ReplaceAll(stamp, "-", "_")), "book", other); d["action"] != "allow" {
		t.Fatalf("another session was restricted: %v", d)
	}
	total := 0
	for index := range bases {
		for _, item := range listed(t, kit.Admin(t, index, "GET", "/internal/v1/enforcement/restrictions?limit=500", nil)) {
			if item.Subject == session {
				total++
			}
		}
		break
	}
	if total != 1 {
		t.Fatalf("session has %d restrictions, want 1", total)
	}
}
