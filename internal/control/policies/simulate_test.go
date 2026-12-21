package policies_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func named(name string, request map[string]any) map[string]any {
	request["name"] = name
	return request
}

func TestSimulateProductNamesAgainstDraftAndActive(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.put(searchRoute(t, 100))
	for _, item := range k.simulate("", probe("q", "book")) {
		if item.Draft == nil || item.Draft.Action != "allow" || item.Active != nil || item.Changed {
			t.Fatalf("only the draft should be evaluated without an active version: %+v", item)
		}
	}
	k.record("search", probe("q", "book"), "allow", "POLICY_OK")
	k.activated()
	k.put(searchRoute(t, 5))
	requests := []map[string]any{
		named("product with plus", probe("q", samples["product"])),
		named("name with apostrophe", probe("q", samples["person"])),
		named("quoted title", probe("q", `"Quoted" title`)),
		named("plus sign", probe("q", "A+B")),
		named("script tag", probe("q", "<script>alert(1)</script>")),
		named("page zero", probe("q", "book", "page", "0")),
		named("fiftieth page", probe("q", "book", "page", "50")),
		named("unknown path", map[string]any{"method": "GET", "path": "/missing", "query": []any{}}),
	}
	results := k.simulate("", requests...)
	for index, item := range results[:4] {
		if item.Name != requests[index]["name"] || item.Draft == nil || item.Active == nil || item.Changed {
			t.Fatalf("legitimate product name result appears missing or changed: %+v", item)
		}
		for side, got := range map[string]*verdictView{"draft": item.Draft, "active": item.Active} {
			want := verdictView{Action: "allow", WouldAction: "allow", RouteID: "search-v1", Origin: "policy", Severity: "NONE", ReasonCode: "POLICY_OK"}
			if *got != want {
				t.Fatalf("for %s the %s decision should be allow: %+v", item.Name, side, *got)
			}
		}
	}
	script := verdictView{Action: "block", WouldAction: "block", RouteID: "search-v1", Origin: "security", Severity: "HIGH", ReasonCode: "SECURITY_XSS", RuleID: "q-html-v1", Field: "query.q", ClientStatus: 403}
	if got := results[4]; got.Draft == nil || got.Active == nil || *got.Draft != script || *got.Active != script || got.Changed {
		t.Fatalf("script tag should be blocked in both versions: %+v %+v", got.Draft, got.Active)
	}
	page := verdictView{Action: "block", WouldAction: "block", RouteID: "search-v1", Origin: "validation", Severity: "LOW", ReasonCode: "PAGE_RANGE", RuleID: "page-range-v1", Field: "query.page", ClientStatus: 400}
	if got := results[5]; got.Draft == nil || got.Active == nil || *got.Draft != page || *got.Active != page || got.Changed {
		t.Fatalf("page zero should be rejected in both versions: %+v %+v", got.Draft, got.Active)
	}
	if got := results[6]; got.Draft == nil || got.Active == nil || *got.Draft != page || got.Active.Action != "allow" || got.Active.ReasonCode != "POLICY_OK" || !got.Changed {
		t.Fatalf("page limit narrowed in the draft should be reported as a change: %+v %+v", got.Draft, got.Active)
	}
	if got := results[7]; got.Draft == nil || got.Draft.Action != "block" || got.Draft.ReasonCode != "ROUTE_UNKNOWN" || got.Draft.RouteID != "unmatched" || got.Changed {
		t.Fatalf("unknown path decision: %+v", got.Draft)
	}
	for _, item := range k.simulate("draft", probe("q", "book", "page", "50")) {
		if item.Draft == nil || item.Draft.ReasonCode != "PAGE_RANGE" || item.Active != nil || item.Changed {
			t.Fatalf("active version should not be evaluated when only the draft is requested: %+v", item)
		}
	}
	for _, item := range k.simulate("active", probe("q", "book", "page", "50")) {
		if item.Active == nil || item.Active.Action != "allow" || item.Draft != nil || item.Changed {
			t.Fatalf("draft should not be evaluated when only the active version is requested: %+v", item)
		}
	}
}

func TestSimulateBodiesFormsHeadersAndPaths(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.put(starterRoute(t, "orders-create-v1"))
	k.put(starterRoute(t, "contact-v1"))
	k.put(itemsRoute("items-v1", "id"))
	order := func(body any) map[string]any {
		return map[string]any{"method": "POST", "path": "/orders", "query": []any{}, "body": body}
	}
	contact := func(body any) map[string]any {
		return map[string]any{"method": "POST", "path": "/contact", "body": body, "content_type": "application/x-www-form-urlencoded"}
	}
	results := k.simulate("draft",
		order(map[string]any{"sku": "ABC-1234", "quantity": 2, "gift": true}),
		order(map[string]any{"sku": "ABC-1234", "quantity": 11}),
		order(map[string]any{"sku": "ABC-1234", "quantity": 2, "note": "<img src=x>"}),
		map[string]any{"method": "POST", "path": "/orders"},
		map[string]any{"method": "POST", "path": "/orders", "body": map[string]any{"sku": "ABC-1234", "quantity": 2}, "content_type": "text/plain"},
		contact(map[string]any{"name": samples["person"], "email": "casey@example.com", "message": samples["question"]}),
		contact(map[string]any{"name": samples["given_name"], "message": "Hello"}),
		map[string]any{"method": "GET", "path": "/items/42", "headers": map[string]string{"User-Agent": "tester/1.0", "Accept": "application/json"}},
		map[string]any{"method": "GET", "path": "/items/zero"},
	)
	want := []struct {
		action string
		reason string
		field  string
	}{
		{"allow", "POLICY_OK", ""},
		{"block", "QUANTITY_RANGE", "body.quantity"},
		{"block", "SECURITY_XSS", "body.note"},
		{"block", "BODY_REQUIRED", "body"},
		{"block", "CONTENT_TYPE_UNSUPPORTED", "header.content-type"},
		{"allow", "POLICY_OK", ""},
		{"block", "EMAIL_REQUIRED", "body.email"},
		{"allow", "POLICY_OK", ""},
		{"block", "ID_TYPE", "path.id"},
	}
	for index, item := range results {
		if item.Draft == nil || item.Draft.Action != want[index].action || item.Draft.ReasonCode != want[index].reason || item.Draft.Field != want[index].field {
			t.Errorf("request %d: expected %+v, got %+v", index+1, want[index], item.Draft)
		}
	}
}

func TestSimulateIsSideEffectFreeAndDoesNotEchoValues(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.seed()
	k.activated()
	reader, _ := k.member(core.RoleReadOnly)
	tables := []string{"audit_log", "policy_drafts", "policy_versions", "policy_tests", "policy_rollout", "policy_canary_agents"}
	before := map[string]int{}
	for _, table := range tables {
		before[table] = h.count(k.tenant, table)
	}
	revision := k.draft().Revision
	const marker = "very-secret-value-4711"
	body := map[string]any{"requests": []map[string]any{
		named("secret query", probe("q", marker)),
		named("secret markup", probe("q", "<script>"+marker+"</script>")),
		named("secret header", map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}, "headers": map[string]string{"X-Trial": marker}}),
		named("secret body", map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}, "body": map[string]any{"password": marker}}),
		named("secret path", map[string]any{"method": "GET", "path": "/" + marker}),
	}}
	for who, client := range map[string]*coretest.Client{"owner": k.owner, "read-only member": reader} {
		got := expect(t, client.Do("POST", k.base+"/simulate", body), 200, "", who+" simulation")
		if strings.Contains(string(got.Body), marker) || strings.Contains(string(got.Body), "script") {
			t.Fatalf("simulation response for %s reflects request values: %s", who, got.Body)
		}
		for _, name := range []string{"secret query", "secret markup", "secret header", "secret body", "secret path"} {
			if !strings.Contains(string(got.Body), name) {
				t.Fatalf("simulation response for %s should carry the name %q: %s", who, name, got.Body)
			}
		}
	}
	for _, table := range tables {
		if after := h.count(k.tenant, table); after != before[table] {
			t.Fatalf("simulation changed the %s table: %d -> %d", table, before[table], after)
		}
	}
	if after := k.draft().Revision; after != revision {
		t.Fatalf("simulation changed the draft version number: %d -> %d", revision, after)
	}
	many := make([]map[string]any, 101)
	for index := range many {
		many[index] = probe("q", "book")
	}
	invalid := []struct {
		name string
		body any
		code string
	}{
		{"more than a hundred requests", map[string]any{"requests": many}, "REQUESTS_INVALID"},
		{"body without requests", map[string]any{"requests": []any{}}, "REQUESTS_INVALID"},
		{"unknown target", map[string]any{"requests": many[:1], "against": "all"}, "AGAINST_INVALID"},
		{"unknown method", map[string]any{"requests": []any{map[string]any{"method": "FETCH", "path": "/search"}}}, "REQUEST_INVALID"},
		{"relative path", map[string]any{"requests": []any{map[string]any{"method": "GET", "path": "search"}}}, "REQUEST_INVALID"},
		{"path with query", map[string]any{"requests": []any{map[string]any{"method": "GET", "path": "/search?q=1"}}}, "REQUEST_INVALID"},
		{"array body", map[string]any{"requests": []any{map[string]any{"method": "POST", "path": "/orders", "body": []int{1}}}}, "REQUEST_INVALID"},
		{"reserved header", map[string]any{"requests": []any{map[string]any{"method": "GET", "path": "/search", "headers": map[string]string{"Host": "other.example.com"}}}}, "REQUEST_INVALID"},
		{"nested form field", map[string]any{"requests": []any{map[string]any{"method": "POST", "path": "/contact", "content_type": "application/x-www-form-urlencoded", "body": map[string]any{"name": map[string]any{"inner": 1}}}}}, "REQUEST_INVALID"},
		{"unknown field", map[string]any{"requests": []any{map[string]any{"method": "GET", "path": "/search", "host": "x"}}}, "JSON_INVALID"},
	}
	for _, tc := range invalid {
		expect(t, k.owner.Do("POST", k.base+"/simulate", tc.body), 400, tc.code, tc.name)
	}
	second := expect(t, k.owner.Do("POST", k.base+"/simulate", map[string]any{"requests": []any{probe("q", "book"), map[string]any{"method": "TRACE", "path": "/search"}}}), 400, "REQUEST_INVALID", "second request invalid")
	if index := problemOf(t, second).Index; index == nil || *index != 1 {
		t.Fatalf("position of the invalid request should be reported: %s", second.Body)
	}
	large := map[string]any{"requests": []any{probe("q", strings.Repeat("a", 70<<10))}}
	expect(t, k.owner.Do("POST", k.base+"/simulate", large), 413, "BODY_TOO_LARGE", "body over 64 KiB")
	for _, table := range tables {
		if after := h.count(k.tenant, table); after != before[table] {
			t.Fatalf("rejected simulation changed the %s table: %d -> %d", table, before[table], after)
		}
	}
}

func TestTestsOfRecordAreStoredPerSite(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	path := k.base + "/tests/"
	var saved recordView
	body := map[string]any{"request": named("is ignored", probe("q", "book")), "expect_action": "allow", "expect_reason": "POLICY_OK"}
	expect(t, k.owner.Do("PUT", path+"search", body), 200, "", "test record").JSON(t, &saved)
	if saved.Name != "search" || saved.ExpectAction != "allow" || saved.ExpectReason != "POLICY_OK" || saved.CreatedBy != k.tenant.UserID || saved.CreatedAt == "" || saved.Request["path"] != "/search" || saved.Request["name"] != nil {
		t.Fatalf("saved test: %+v", saved)
	}
	expect(t, k.owner.Do("PUT", path+"xss", map[string]any{"request": probe("q", "<script>"), "expect_action": "block"}), 200, "", "test record without reason").JSON(t, &saved)
	if saved.ExpectReason != "" {
		t.Fatalf("test saved without a reason should carry an empty reason: %+v", saved)
	}
	expect(t, k.owner.Do("PUT", path+"search", map[string]any{"request": probe("q", "pen"), "expect_action": "block", "expect_reason": "Q_LENGTH"}), 200, "", "test update")
	var listed []recordView
	expect(t, k.owner.Do("GET", k.base+"/tests", nil), 200, "", "test list").JSON(t, &listed)
	if len(listed) != 2 || listed[0].Name != "search" || listed[0].ExpectAction != "block" || listed[0].ExpectReason != "Q_LENGTH" || listed[1].Name != "xss" {
		t.Fatalf("test list should be sorted by name and current: %+v", listed)
	}
	invalid := []struct {
		name string
		at   string
		body map[string]any
		code string
	}{
		{"without requests", "missing", map[string]any{"expect_action": "allow"}, "REQUEST_INVALID"},
		{"invalid request", "missing", map[string]any{"request": map[string]any{"method": "GET", "path": "search"}, "expect_action": "allow"}, "REQUEST_INVALID"},
		{"without expectation", "missing", map[string]any{"request": probe("q", "book")}, "EXPECT_ACTION_INVALID"},
		{"unknown expectation", "missing", map[string]any{"request": probe("q", "book"), "expect_action": "rate_limit"}, "EXPECT_ACTION_INVALID"},
		{"invalid reason", "missing", map[string]any{"request": probe("q", "book"), "expect_action": "block", "expect_reason": "lowercase"}, "EXPECT_REASON_INVALID"},
		{"long name", strings.Repeat("a", 121), map[string]any{"request": probe("q", "book"), "expect_action": "allow"}, "NAME_INVALID"},
		{"name with spaces", "%20space", map[string]any{"request": probe("q", "book"), "expect_action": "allow"}, "NAME_INVALID"},
	}
	for _, tc := range invalid {
		expect(t, k.owner.Do("PUT", path+tc.at, tc.body), 400, tc.code, tc.name)
	}
	expect(t, k.owner.Do("DELETE", path+"missing", nil), 404, "TEST_UNKNOWN", "deleting a missing test")
	expect(t, k.owner.Do("DELETE", path+"xss", nil), 200, "", "test deletion")
	expect(t, k.owner.Do("DELETE", path+"xss", nil), 404, "TEST_UNKNOWN", "deleting a deleted test again")
	other := k.sibling("test")
	expect(t, k.owner.Do("GET", other.base+"/tests", nil), 200, "", "sibling site list").JSON(t, &listed)
	if len(listed) != 0 {
		t.Fatalf("tests should be specific to the site: %+v", listed)
	}
	ctx := context.Background()
	err := h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO waf.policy_tests (org_id, site_id, name, request, expect_action, created_by, created_at)
			SELECT $1, $2, 'bulk-' || n, '{"method":"GET","path":"/search","query":[]}'::jsonb, 'block', $3, $4 FROM generate_series(1, 199) AS n`, k.tenant.OrgID, k.site.SiteID, k.tenant.UserID, h.app.Now())
		return err
	})
	if err != nil {
		t.Fatalf("could not add tests in bulk: %v", err)
	}
	expect(t, k.owner.Do("PUT", path+"extra", map[string]any{"request": probe("q", "book"), "expect_action": "allow"}), 409, "TEST_LIMIT", "two hundred and first test")
	expect(t, k.owner.Do("PUT", path+"search", map[string]any{"request": probe("q", "book"), "expect_action": "allow"}), 200, "", "updating an existing test at the limit")
	expect(t, k.owner.Do("GET", k.base+"/tests", nil), 200, "", "full test list").JSON(t, &listed)
	if len(listed) != 200 {
		t.Fatalf("at most 200 tests should be kept per site: %d", len(listed))
	}
	rows := h.audit(k.tenant)
	if saves, deletes := actions(rows, "policy.test_save"), actions(rows, "policy.test_delete"); len(saves) != 4 || len(deletes) != 1 || !strings.Contains(deletes[0].Summary, `"name": "xss"`) {
		t.Fatalf("test records should leave audit rows: %+v", rows)
	}
}
