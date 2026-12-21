package stage07

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/tests/kit"
)

type version struct {
	ID     string `json:"id"`
	Serial int64  `json:"serial"`
	Label  string `json:"label"`
	State  string `json:"state"`
	Source string `json:"source"`
}

func searchRoute(pageMax int) map[string]any {
	return map[string]any{
		"id": "search-v1", "method": "GET", "path": "/search", "mode": "enforce", "additional_query": "reject",
		"query": []map[string]any{
			{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}, "purpose": "Product name search"},
			{"name": "page", "type": "integer", "minimum": 1, "maximum": pageMax},
		},
		"response": map[string]any{"fields": []string{"query", "page", "items[].id", "items[].name", "items[].price"}},
	}
}

func productRoute() map[string]any {
	return map[string]any{
		"id": "product-v1", "method": "GET", "path": "/products/{id}", "mode": "enforce", "additional_query": "reject", "query": []any{},
		"path_params": []map[string]any{{"name": "id", "type": "string", "pattern": "p-[0-9]{1,6}"}},
		"headers":     []map[string]any{{"name": "X-Api-Version", "type": "integer", "minimum": 1, "maximum": 3}},
	}
}

func draft(t *testing.T, lab *kit.Lab) (int64, []map[string]any) {
	t.Helper()
	reply := lab.Panel.Do("GET", lab.Policy("/draft"), nil)
	if reply.Status != 200 {
		t.Fatalf("could not read the draft: %d %s", reply.Status, reply.Body)
	}
	var body struct {
		Revision int64            `json:"revision"`
		Routes   []map[string]any `json:"routes"`
	}
	kit.JSON(t, reply, &body)
	return body.Revision, body.Routes
}

func putRoute(t *testing.T, lab *kit.Lab, route map[string]any) kit.Reply {
	t.Helper()
	revision, _ := draft(t, lab)
	return lab.Panel.Do("PUT", lab.Policy("/draft/routes/"+route["id"].(string)), map[string]any{"revision": revision, "route": route})
}

func mustPut(t *testing.T, lab *kit.Lab, route map[string]any) {
	t.Helper()
	if reply := putRoute(t, lab, route); reply.Status != 200 {
		t.Fatalf("could not save the route: %d %s", reply.Status, reply.Body)
	}
}

func pairs(values ...string) []map[string]string {
	out := []map[string]string{}
	for i := 0; i+1 < len(values); i += 2 {
		out = append(out, map[string]string{"name": values[i], "value": values[i+1]})
	}
	return out
}

func saveTest(t *testing.T, lab *kit.Lab, name, action, reason string, query []map[string]string) {
	t.Helper()
	body := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": query}, "expect_action": action, "expect_reason": reason}
	if reply := lab.Panel.Do("PUT", lab.Policy("/tests/"+name), body); reply.Status != 200 && reply.Status != 201 {
		t.Fatalf("saving the test: %d %s", reply.Status, reply.Body)
	}
}

func step(t *testing.T, lab *kit.Lab, id, action string, body any, want int) kit.Reply {
	t.Helper()
	reply := lab.Panel.Do("POST", lab.Policy("/versions/"+id+"/"+action), body)
	if reply.Status != want {
		t.Fatalf("step %s: status %d, want %d: %s", action, reply.Status, want, reply.Body)
	}
	return reply
}

func build(t *testing.T, lab *kit.Lab, note string) version {
	t.Helper()
	reply := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": note})
	if reply.Status != 201 {
		t.Fatalf("could not build the version: %d %s", reply.Status, reply.Body)
	}
	var v version
	kit.JSON(t, reply, &v)
	if v.ID == "" || v.State != "built" || v.Label != fmt.Sprintf("rev-%d", v.Serial) {
		t.Fatalf("unexpected version summary: %s", reply.Body)
	}
	return v
}

func basicTests(t *testing.T, lab *kit.Lab) {
	t.Helper()
	saveTest(t, lab, "product-name", "allow", "", pairs("q", "C++ book"))
	saveTest(t, lab, "script", "block", "", pairs("q", "<script>alert(1)</script>"))
	saveTest(t, lab, "page-zero", "block", "PAGE_RANGE", pairs("q", "book", "page", "0"))
}

func publish(t *testing.T, lab *kit.Lab, note string) version {
	t.Helper()
	v := build(t, lab, note)
	step(t, lab, v.ID, "test", nil, 200)
	step(t, lab, v.ID, "rollout", map[string]string{"step": "full"}, 200)
	lab.Running(v.Label)
	return v
}

func start(t *testing.T, pageMax int) (*kit.Lab, version) {
	t.Helper()
	lab := kit.NewLab(t, "test").Attach()
	mustPut(t, lab, searchRoute(pageMax))
	basicTests(t, lab)
	return lab, publish(t, lab, "first release")
}

func search(lab *kit.Lab, raw string) kit.Reply {
	return lab.Send("GET", "/search?"+raw, nil, nil)
}

func TestManagedAgentFailsClosedUntilAPolicyIsPublished(t *testing.T) {
	lab := kit.NewLab(t, "test").Attach()
	status := lab.Await("state without a policy", func(s kit.PolicyStatus) bool { return s.Running == "" })
	if status.Report.AppliedSerial != 0 || status.Shadow != "" {
		t.Fatalf("agent attached to a new site still carries the old policy: %+v", status)
	}
	before := kit.ShopCounter(t).Total
	reply := search(lab, "q=book")
	if reply.Status != http.StatusServiceUnavailable || kit.ShopCounter(t).Total != before {
		t.Fatalf("agent without a policy let the request through: %d", reply.Status)
	}
	mustPut(t, lab, searchRoute(100))
	basicTests(t, lab)
	v := publish(t, lab, "first release")
	if v.Serial != 1 || v.Label != "rev-1" {
		t.Fatalf("unexpected first version number: %+v", v)
	}
	if reply := search(lab, "q=book"); reply.Status != 200 {
		t.Fatalf("search after publishing: %d %s", reply.Status, reply.Body)
	}
}

func TestProductNamesPassAndViolationsAreRejectedOnThePublishedPolicy(t *testing.T) {
	lab, v := start(t, 100)
	mustPut(t, lab, productRoute())
	v = publish(t, lab, "product route")
	var samples struct {
		ProductNames []string `json:"product_names"`
		BoldMarkup   string   `json:"bold_markup"`
	}
	kit.Samples(t, "unicode_samples.json", &samples)
	if len(samples.ProductNames) != 6 || samples.BoldMarkup == "" {
		t.Fatalf("unexpected unicode samples: %+v", samples)
	}
	names := append([]string{"A+B", "50% discount", strings.Repeat("a", 100)}, samples.ProductNames...)
	for _, name := range names {
		reply := search(lab, "q="+url.QueryEscape(name)+"&page=2")
		if reply.Status != 200 {
			t.Errorf("%q was rejected: %d %s", name, reply.Status, reply.Body)
			continue
		}
		rec := lab.Record(reply.Header.Get("X-Request-Id"))
		if rec.PolicyVersion != v.Label || rec.Action != "allow" || rec.RouteID != "search-v1" {
			t.Errorf("unexpected record for %q: %+v", name, rec)
		}
	}
	rejected := []struct {
		raw    string
		status int
		reason string
		field  string
	}{
		{"q=" + url.QueryEscape("<script>alert(1)</script>"), 403, "SECURITY_XSS", ""},
		{"q=" + url.QueryEscape(samples.BoldMarkup), 403, "SECURITY_XSS", "query.q"},
		{"q=book&page=0", 400, "PAGE_RANGE", "query.page"},
		{"q=book&page=101", 400, "PAGE_RANGE", "query.page"},
		{"q=book&page=two", 400, "PAGE_TYPE", "query.page"},
		{"q=book&page=1.5", 400, "PAGE_TYPE", "query.page"},
		{"page=2", 400, "Q_REQUIRED", "query.q"},
		{"q=a&q=b", 400, "Q_SINGLE", "query.q"},
		{"q=" + strings.Repeat("a", 101), 400, "Q_LENGTH", "query.q"},
		{"q=book&debug=1", 400, "QUERY_UNEXPECTED", "query.debug"},
	}
	for _, c := range rejected {
		reply := search(lab, c.raw)
		rec := lab.Record(reply.Header.Get("X-Request-Id"))
		if reply.Status != c.status || rec.ReasonCode != c.reason || rec.Field != c.field && c.field != "" || rec.Action != "block" {
			t.Errorf("%s: status %d, record %+v", c.raw, reply.Status, rec)
		}
	}
	typed := []struct {
		target  string
		headers map[string]string
		status  int
		reason  string
	}{
		{"/products/p-7", nil, 200, "POLICY_OK"},
		{"/products/p-7", map[string]string{"X-Api-Version": "2"}, 200, "POLICY_OK"},
		{"/products/7", nil, 400, "ID_PATTERN"},
		{"/products/p-7/x", nil, 403, "ROUTE_UNKNOWN"},
		{"/products/p-7", map[string]string{"X-Api-Version": "9"}, 400, "X_API_VERSION_RANGE"},
		{"/products/p-7", map[string]string{"X-Api-Version": "v2"}, 400, "X_API_VERSION_TYPE"},
		{"/products/p-%37", nil, 400, "PATH_MALFORMED"},
	}
	for _, c := range typed {
		reply := lab.Send("GET", c.target, nil, c.headers)
		rec := lab.Record(reply.Header.Get("X-Request-Id"))
		if reply.Status != c.status || rec.ReasonCode != c.reason {
			t.Errorf("%s %v: status %d, record %+v", c.target, c.headers, reply.Status, rec)
		}
	}
}

func TestTypeMismatchesAreRejectedWhenTheDraftIsSaved(t *testing.T) {
	lab := kit.NewLab(t, "test")
	mustPut(t, lab, searchRoute(100))
	revision, routes := draft(t, lab)
	bad := map[string]func(map[string]any){
		"length on an integer":      func(r map[string]any) { r["query"].([]map[string]any)[1]["max_length"] = 5 },
		"numeric range on a string": func(r map[string]any) { r["query"].([]map[string]any)[0]["minimum"] = 1 },
		"inverted range":            func(r map[string]any) { r["query"].([]map[string]any)[1]["minimum"] = 200 },
		"unknown type":              func(r map[string]any) { r["query"].([]map[string]any)[1]["type"] = "date" },
		"enum on a boolean": func(r map[string]any) {
			r["query"].([]map[string]any)[1] = map[string]any{"name": "page", "type": "boolean", "enum": []string{"a"}}
		},
		"duplicate parameter": func(r map[string]any) {
			r["query"] = append(r["query"].([]map[string]any), map[string]any{"name": "q", "type": "string"})
		},
		"path field missing from the template": func(r map[string]any) { r["path_params"] = []map[string]any{{"name": "id", "type": "integer"}} },
		"undefined path field":                 func(r map[string]any) { r["path"] = "/search/{term}" },
		"pattern that does not compile":        func(r map[string]any) { r["query"].([]map[string]any)[0]["pattern"] = "([a-z" },
		"forbidden header":                     func(r map[string]any) { r["headers"] = []map[string]any{{"name": "Cookie", "type": "string"}} },
	}
	for name, mutate := range bad {
		route := searchRoute(100)
		mutate(route)
		reply := lab.Panel.Do("PUT", lab.Policy("/draft/routes/search-v1"), map[string]any{"revision": revision, "route": route})
		if reply.Status != 400 || reply.Code() != "ROUTE_INVALID" {
			t.Errorf("%s was accepted: %d %s", name, reply.Status, reply.Body)
		}
		var problem struct {
			Detail string `json:"detail"`
		}
		kit.JSON(t, reply, &problem)
		if problem.Detail == "" || strings.Contains(problem.Detail, "\n") {
			t.Errorf("no detail for %s: %s", name, reply.Body)
		}
	}
	scripted := searchRoute(100)
	scripted["script"] = "os.Exit(1)"
	if reply := lab.Panel.Do("PUT", lab.Policy("/draft/routes/search-v1"), map[string]any{"revision": revision, "route": scripted}); reply.Status != 400 || reply.Code() != "JSON_INVALID" {
		t.Errorf("unknown field was accepted: %d %s", reply.Status, reply.Body)
	}
	clash := productRoute()
	mustPut(t, lab, clash)
	twin := productRoute()
	twin["id"], twin["path"] = "product-by-sku-v1", "/products/{sku}"
	twin["path_params"] = []map[string]any{{"name": "sku", "type": "string"}}
	if reply := putRoute(t, lab, twin); reply.Status != 400 || reply.Code() != "ROUTE_INVALID" {
		t.Errorf("conflicting route was accepted: %d %s", reply.Status, reply.Body)
	}
	after, kept := draft(t, lab)
	if after != revision+1 || len(kept) != len(routes)+1 {
		t.Fatalf("rejected changes affected the draft: revision %d→%d, routes %d→%d", revision, after, len(routes), len(kept))
	}
	stale := lab.Panel.Do("PUT", lab.Policy("/draft/routes/search-v1"), map[string]any{"revision": revision, "route": searchRoute(50)})
	if stale.Status != 409 || stale.Code() != "DRAFT_CHANGED" {
		t.Fatalf("write with a stale revision was accepted: %d %s", stale.Status, stale.Body)
	}
}

func auditCount(t *testing.T, lab *kit.Lab) int {
	t.Helper()
	reply := lab.Panel.Do("GET", lab.Panel.Org("/audit?limit=200"), nil)
	if reply.Status != 200 {
		t.Fatalf("could not read the audit log: %d %s", reply.Status, reply.Body)
	}
	var page struct {
		Items []json.RawMessage `json:"items"`
	}
	if json.Unmarshal(reply.Body, &page) != nil || page.Items == nil {
		var list []json.RawMessage
		kit.JSON(t, reply, &list)
		return len(list)
	}
	return len(page.Items)
}

func metricValue(metrics, prefix string) string {
	total := ""
	for _, line := range strings.Split(metrics, "\n") {
		if strings.HasPrefix(line, prefix) {
			total += line + "\n"
		}
	}
	return total
}

func TestPreviewShowsBeforeAndAfterWithoutAnySideEffect(t *testing.T) {
	lab, v := start(t, 100)
	mustPut(t, lab, searchRoute(50))
	revision, _ := draft(t, lab)
	shop := kit.ShopCounter(t).Total
	audits := auditCount(t, lab)
	traffic := metricValue(lab.Metrics(), "waf_requests_total")
	versions := lab.Panel.Do("GET", lab.Policy("/versions"), nil)
	secret := "secret-search-term-4711"
	body := map[string]any{"requests": []map[string]any{
		{"name": "wide page", "method": "GET", "path": "/search", "query": pairs("q", secret, "page", "75")},
		{"name": "product name", "method": "GET", "path": "/search", "query": pairs("q", "C++ book")},
		{"name": "script", "method": "GET", "path": "/search", "query": pairs("q", "<script>alert(1)</script>")},
		{"name": "unknown", "method": "GET", "path": "/missing", "query": pairs()},
	}}
	reply := lab.Panel.Do("POST", lab.Policy("/simulate"), body)
	if reply.Status != 200 {
		t.Fatalf("preview: %d %s", reply.Status, reply.Body)
	}
	if strings.Contains(string(reply.Body), secret) || strings.Contains(string(reply.Body), "alert(1)") {
		t.Fatalf("preview response reflects a request value: %s", reply.Body)
	}
	var out struct {
		Results []struct {
			Name  string `json:"name"`
			Draft *struct {
				Action     string `json:"action"`
				ReasonCode string `json:"reason_code"`
				RouteID    string `json:"route_id"`
				Field      string `json:"field"`
			} `json:"draft"`
			Active *struct {
				Action     string `json:"action"`
				ReasonCode string `json:"reason_code"`
			} `json:"active"`
			Changed bool `json:"changed"`
		} `json:"results"`
	}
	kit.JSON(t, reply, &out)
	if len(out.Results) != 4 {
		t.Fatalf("preview result count %d: %s", len(out.Results), reply.Body)
	}
	want := []struct {
		draft, draftReason, active string
		changed                    bool
	}{
		{"block", "PAGE_RANGE", "allow", true},
		{"allow", "POLICY_OK", "allow", false},
		{"block", "SECURITY_XSS", "block", false},
		{"block", "ROUTE_UNKNOWN", "block", false},
	}
	for i, w := range want {
		got := out.Results[i]
		if got.Draft == nil || got.Active == nil || got.Draft.Action != w.draft || got.Draft.ReasonCode != w.draftReason || got.Active.Action != w.active || got.Changed != w.changed {
			t.Errorf("unexpected preview for %s: %s", got.Name, reply.Body)
		}
	}
	if after, _ := draft(t, lab); after != revision {
		t.Errorf("preview changed the draft revision: %d→%d", revision, after)
	}
	if got := kit.ShopCounter(t).Total; got != shop {
		t.Errorf("preview sent a request to the origin: %d→%d", shop, got)
	}
	if got := auditCount(t, lab); got != audits {
		t.Errorf("preview wrote an audit entry: %d→%d", audits, got)
	}
	if got := metricValue(lab.Metrics(), "waf_requests_total"); got != traffic {
		t.Errorf("preview changed the agent counters")
	}
	if again := lab.Panel.Do("GET", lab.Policy("/versions"), nil); string(again.Body) != string(versions.Body) {
		t.Errorf("preview changed the version list")
	}
	if status := lab.Status(); status.Running != v.Label || status.Shadow != "" {
		t.Errorf("preview changed the agent policy: %+v", status)
	}
	if reply := search(lab, "q=book&page=75"); reply.Status != 200 {
		t.Errorf("published policy changed after the preview: %d", reply.Status)
	}
}

func rollout(t *testing.T, lab *kit.Lab) map[string]any {
	t.Helper()
	reply := lab.Panel.Do("GET", lab.Policy("/rollout"), nil)
	if reply.Status != 200 {
		t.Fatalf("rollout state: %d %s", reply.Status, reply.Body)
	}
	var out map[string]any
	kit.JSON(t, reply, &out)
	return out
}

func agentField(t *testing.T, lab *kit.Lab, name string) any {
	t.Helper()
	agents, _ := rollout(t, lab)["agents"].([]any)
	for _, item := range agents {
		agent, _ := item.(map[string]any)
		if agent["id"] == lab.AgentID {
			return agent[name]
		}
	}
	t.Fatalf("agent missing from the rollout state: %v", agents)
	return nil
}

func TestTamperedPackageKeepsLastVerifiedVersionAndStopsTheRollout(t *testing.T) {
	lab, first := start(t, 100)
	mustPut(t, lab, searchRoute(50))
	second := build(t, lab, "narrow page range")
	step(t, lab, second.ID, "test", nil, 200)
	lab.Tamper(second.ID)
	step(t, lab, second.ID, "rollout", map[string]string{"step": "canary"}, 200)
	status := lab.Await("signature error report", func(s kit.PolicyStatus) bool { return s.Report.Error == "SIGNATURE_INVALID" })
	if status.Running != first.Label || status.Report.AppliedSerial != first.Serial {
		t.Fatalf("tampered bundle changed the running version: %+v", status)
	}
	for range 5 {
		reply := search(lab, "q=book&page=75")
		rec := lab.Record(reply.Header.Get("X-Request-Id"))
		if reply.Status != 200 || rec.PolicyVersion != first.Label {
			t.Fatalf("decision after the tampered bundle: %d %+v", reply.Status, rec)
		}
	}
	deadline := time.Now().Add(15 * time.Second)
	for agentField(t, lab, "policy_error") != "SIGNATURE_INVALID" {
		if time.Now().After(deadline) {
			t.Fatalf("control service does not show the agent error: %v", rollout(t, lab))
		}
		time.Sleep(200 * time.Millisecond)
	}
	refused := lab.Panel.Do("POST", lab.Policy("/versions/"+second.ID+"/rollout"), map[string]string{"step": "full"})
	if refused.Status != 409 || refused.Code() != "CANARY_NOT_CONFIRMED" {
		t.Fatalf("unconfirmed canary was promoted to full rollout: %d %s", refused.Status, refused.Body)
	}
	lab.Restart()
	if status := lab.Await("version after restart", func(s kit.PolicyStatus) bool { return s.AgentID == lab.AgentID && s.Running != "" }); status.Running != first.Label {
		t.Fatalf("last verified version was not loaded after restart: %+v", status)
	}
	if reply := search(lab, "q=book&page=75"); reply.Status != 200 {
		t.Fatalf("request after restart: %d", reply.Status)
	}
	step(t, lab, second.ID, "cancel", nil, 200)
	third := build(t, lab, "rebuild")
	step(t, lab, third.ID, "test", nil, 200)
	step(t, lab, third.ID, "rollout", map[string]string{"step": "canary"}, 200)
	lab.Running(third.Label)
	if status := lab.Await("error cleared", func(s kit.PolicyStatus) bool { return s.Report.Error == "" }); status.Report.AppliedSerial != third.Serial {
		t.Fatalf("valid bundle was not applied: %+v", status)
	}
	if reply := search(lab, "q=book&page=75"); reply.Status != 400 {
		t.Fatalf("new version was not applied: %d", reply.Status)
	}
}

func TestStagedRolloutPromotionAndAuditedRollback(t *testing.T) {
	lab, first := start(t, 100)
	mustPut(t, lab, searchRoute(50))
	second := build(t, lab, "narrow page range")
	early := lab.Panel.Do("POST", lab.Policy("/versions/"+second.ID+"/rollout"), map[string]string{"step": "canary"})
	if early.Status != 409 {
		t.Fatalf("untested version was rolled out: %d %s", early.Status, early.Body)
	}
	step(t, lab, second.ID, "test", nil, 200)
	step(t, lab, second.ID, "rollout", map[string]string{"step": "canary"}, 200)
	state := rollout(t, lab)
	if canary, _ := state["canary"].(map[string]any); canary == nil || canary["label"] != second.Label {
		t.Fatalf("unexpected canary state: %v", state)
	}
	if active, _ := state["active"].(map[string]any); active == nil || active["label"] != first.Label {
		t.Fatalf("active version changed during the canary: %v", state)
	}
	lab.Running(second.Label)
	deadline := time.Now().Add(15 * time.Second)
	for {
		reply := lab.Panel.Do("POST", lab.Policy("/versions/"+second.ID+"/rollout"), map[string]string{"step": "full"})
		if reply.Status == 200 {
			break
		}
		if reply.Code() != "CANARY_NOT_CONFIRMED" || time.Now().After(deadline) {
			t.Fatalf("full rollout: %d %s", reply.Status, reply.Body)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if reply := search(lab, "q=book&page=75"); reply.Status != 400 {
		t.Fatalf("new version was not applied: %d", reply.Status)
	}
	short := lab.Panel.Do("POST", lab.Policy("/rollback"), map[string]string{"reason": "x"})
	if short.Status != 400 {
		t.Fatalf("rollback without a reason was accepted: %d %s", short.Status, short.Body)
	}
	back := lab.Panel.Do("POST", lab.Policy("/rollback"), map[string]string{"reason": "Page limit cut off customer searches"})
	if back.Status != 200 && back.Status != 201 {
		t.Fatalf("rollback: %d %s", back.Status, back.Body)
	}
	var third version
	kit.JSON(t, back, &third)
	if third.Serial != second.Serial+1 || third.Source != "rollback" || third.State != "active" {
		t.Fatalf("rollback did not produce a new release: %s", back.Body)
	}
	lab.Running(third.Label)
	reply := search(lab, "q=book&page=75")
	rec := lab.Record(reply.Header.Get("X-Request-Id"))
	if reply.Status != 200 || rec.PolicyVersion != third.Label {
		t.Fatalf("rolled-back rules were not applied: %d %+v", reply.Status, rec)
	}
	audit := lab.Panel.Do("GET", lab.Panel.Org("/audit?limit=200"), nil)
	for _, want := range []string{"policy.build", "policy.test", "policy.rollout", "policy.rollback", "Page limit cut off customer searches"} {
		if !strings.Contains(string(audit.Body), want) {
			t.Errorf("audit log is missing %q", want)
		}
	}
	list := lab.Panel.Do("GET", lab.Policy("/versions"), nil)
	if strings.Contains(string(list.Body), "envelope") || strings.Contains(string(list.Body), "signature") {
		t.Errorf("version list exposes the signed bundle")
	}
	states := map[string]string{}
	var items []version
	if json.Unmarshal(list.Body, &items) != nil {
		var page struct {
			Items []version `json:"items"`
		}
		kit.JSON(t, list, &page)
		items = page.Items
	}
	for _, item := range items {
		states[item.Label] = item.State
	}
	if states[first.Label] != "superseded" || states[second.Label] != "superseded" || states[third.Label] != "active" {
		t.Fatalf("unexpected version states: %v", states)
	}
}

func TestObservationRunsNewPolicyInShadowWithZeroEnforcement(t *testing.T) {
	lab, first := start(t, 100)
	mustPut(t, lab, searchRoute(50))
	second := build(t, lab, "observation candidate")
	step(t, lab, second.ID, "test", nil, 200)
	step(t, lab, second.ID, "observe", nil, 200)
	lab.Await("shadow version", func(s kit.PolicyStatus) bool { return s.Shadow == second.Label })
	shop := kit.ShopCounter(t)
	for i := range 6 {
		reply := search(lab, fmt.Sprintf("q=book&page=%d", 70+i))
		rec := lab.Record(reply.Header.Get("X-Request-Id"))
		if reply.Status != 200 || rec.PolicyVersion != first.Label || rec.Action != "allow" {
			t.Fatalf("enforcement happened during observation: %d %+v", reply.Status, rec)
		}
		if rec.ShadowVersion != second.Label || rec.ShadowAction != "block" || rec.ShadowReason != "PAGE_RANGE" {
			t.Fatalf("shadow decision was not recorded: %+v", rec)
		}
	}
	if got := kit.ShopCounter(t); got.Total-shop.Total != 6 {
		t.Fatalf("%d requests reached the origin during observation, want 6", got.Total-shop.Total)
	}
	metrics := lab.Metrics()
	if !strings.Contains(metrics, `waf_shadow_policy_info{version="`+second.Label+`"} 1`) || strings.Contains(metricValue(metrics, `waf_shadow_decisions_total{result="differs"}`), "} 0\n") {
		t.Fatalf("unexpected shadow metrics:\n%s", metricValue(metrics, "waf_shadow"))
	}
	step(t, lab, second.ID, "cancel", nil, 200)
	lab.Await("shadow removed", func(s kit.PolicyStatus) bool { return s.Shadow == "" })
	reply := search(lab, "q=book&page=75")
	if rec := lab.Record(reply.Header.Get("X-Request-Id")); rec.ShadowVersion != "" || reply.Status != 200 {
		t.Fatalf("shadow records continue after observation was removed: %+v", rec)
	}
}

func TestEveryRequestSeesExactlyOneVersionWhileRolloutHappens(t *testing.T) {
	lab, first := start(t, 100)
	mustPut(t, lab, searchRoute(50))
	second := build(t, lab, "narrow page range")
	step(t, lab, second.ID, "test", nil, 200)
	type seen struct {
		status  int
		version string
		reason  string
	}
	results := make(chan seen, 4000)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				reply := search(lab, "q=book&page=75")
				rec := lab.Record(reply.Header.Get("X-Request-Id"))
				results <- seen{reply.Status, rec.PolicyVersion, rec.ReasonCode}
			}
		}()
	}
	time.Sleep(400 * time.Millisecond)
	step(t, lab, second.ID, "rollout", map[string]string{"step": "full"}, 200)
	lab.Running(second.Label)
	time.Sleep(400 * time.Millisecond)
	close(stop)
	wg.Wait()
	close(results)
	counts := map[string]int{}
	for r := range results {
		counts[r.version]++
		switch r.version {
		case first.Label:
			if r.status != 200 || r.reason != "POLICY_OK" {
				t.Fatalf("old version record ended with the new rule: %+v", r)
			}
		case second.Label:
			if r.status != 400 || r.reason != "PAGE_RANGE" {
				t.Fatalf("new version record ended with the old rule: %+v", r)
			}
		default:
			t.Fatalf("unknown version: %+v", r)
		}
	}
	if counts[first.Label] == 0 || counts[second.Label] == 0 {
		t.Fatalf("both versions were not observed during the transition: %v", counts)
	}
}

func TestProductionNeedsASecondApproverBeforeRollout(t *testing.T) {
	lab := kit.NewLab(t, "production")
	mustPut(t, lab, searchRoute(100))
	basicTests(t, lab)
	v := build(t, lab, "production candidate")
	step(t, lab, v.ID, "test", nil, 200)
	blocked := lab.Panel.Do("POST", lab.Policy("/versions/"+v.ID+"/rollout"), map[string]string{"step": "full"})
	if blocked.Status != 409 || blocked.Code() != "APPROVAL_REQUIRED" {
		t.Fatalf("production rollout without approval: %d %s", blocked.Status, blocked.Body)
	}
	own := lab.Panel.Do("POST", lab.Policy("/versions/"+v.ID+"/approve"), nil)
	if own.Status != 403 || own.Code() != "SECOND_APPROVER_REQUIRED" {
		t.Fatalf("builder approved their own version: %d %s", own.Status, own.Body)
	}
	viewer := lab.Panel.Invite("read_only")
	if reply := viewer.Do("POST", lab.Policy("/versions/"+v.ID+"/approve"), nil); reply.Status != 403 {
		t.Fatalf("read-only member approved: %d %s", reply.Status, reply.Body)
	}
	approver := lab.Panel.Invite("admin")
	if reply := approver.Do("POST", lab.Policy("/versions/"+v.ID+"/approve"), nil); reply.Status != 200 {
		t.Fatalf("second approval: %d %s", reply.Status, reply.Body)
	}
	done := lab.Panel.Do("POST", lab.Policy("/versions/"+v.ID+"/rollout"), map[string]string{"step": "full"})
	if done.Status != 409 || done.Code() != "SITE_NOT_READY" {
		t.Fatalf("approved production rollout before a green connection test: %d %s", done.Status, done.Body)
	}
	stranger := kit.SignUp(t, "Foreign Organization")
	for _, path := range []string{"/draft", "/versions", "/versions/" + v.ID, "/rollout", "/tests"} {
		if reply := stranger.Do("GET", "/api/v1/orgs/"+stranger.OrgID+"/sites/"+lab.Site+"/policy"+path, nil); reply.Status != 404 {
			t.Errorf("another tenant saw path %s: %d", path, reply.Status)
		}
		if reply := stranger.Do("GET", lab.Policy(path), nil); reply.Status != 404 && reply.Status != 403 {
			t.Errorf("another tenant reached path %s directly: %d", path, reply.Status)
		}
	}
}
