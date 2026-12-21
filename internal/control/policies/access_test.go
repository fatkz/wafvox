package policies_test

import (
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type call struct {
	name   string
	method string
	path   string
	body   any
}

func siteCalls(t *testing.T) []call {
	t.Helper()
	search := searchRoute(t, 100)
	return []call{
		{"draft read", "GET", "/draft", nil},
		{"route write", "PUT", "/draft/routes/search-v1", map[string]any{"revision": 0, "route": search}},
		{"route deletion", "DELETE", "/draft/routes/search-v1", map[string]any{"revision": 0}},
		{"security setting", "PATCH", "/draft/security", map[string]any{"revision": 0, "paranoia": 2, "anomaly_threshold": 5}},
		{"simulation", "POST", "/simulate", map[string]any{"requests": []any{probe("q", "book")}}},
		{"test record", "PUT", "/tests/intrusion", map[string]any{"request": probe("q", "book"), "expect_action": "allow"}},
		{"test list", "GET", "/tests", nil},
		{"test deletion", "DELETE", "/tests/search", nil},
		{"version creation", "POST", "/versions", nil},
		{"version list", "GET", "/versions", nil},
		{"rollback", "POST", "/rollback", map[string]string{"reason": "Tenant boundary test"}},
		{"rollout status", "GET", "/rollout", nil},
		{"draft from text", "POST", "/assist/text", map[string]string{"text": samples["required"]}},
		{"openapi preview", "POST", "/import/openapi", map[string]any{"document": minimalAPI}},
		{"openapi import", "POST", "/import/openapi", map[string]any{"document": minimalAPI, "apply": true, "revision": 0}},
	}
}

const minimalAPI = "openapi: 3.0.3\ninfo: {title: Trial, version: \"1\"}\npaths:\n  /status:\n    get:\n      operationId: getStatus\n      responses: {\"200\": {description: ok}}\n"

func versionCalls(id string) []call {
	base := "/versions/" + id
	return []call{
		{"version read", "GET", base, nil},
		{"version test", "POST", base + "/test", nil},
		{"shadow", "POST", base + "/observe", nil},
		{"approval", "POST", base + "/approve", nil},
		{"rollout", "POST", base + "/rollout", map[string]string{"step": "full"}},
		{"cancel", "POST", base + "/cancel", nil},
	}
}

type snapshot struct {
	draft    draftView
	versions []versionView
	tests    []recordView
	rollout  rolloutView
	audit    int
}

func (k *kit) snapshot() snapshot {
	k.h.t.Helper()
	out := snapshot{draft: k.draft(), rollout: k.rollout(), audit: k.h.count(k.tenant, "audit_log")}
	expect(k.h.t, k.owner.Do("GET", k.base+"/versions", nil), 200, "", "version list").JSON(k.h.t, &out.versions)
	expect(k.h.t, k.owner.Do("GET", k.base+"/tests", nil), 200, "", "test list").JSON(k.h.t, &out.tests)
	return out
}

func (s snapshot) same(other snapshot) bool {
	if s.draft.Revision != other.draft.Revision || len(s.draft.Routes) != len(other.draft.Routes) || s.audit != other.audit || len(s.versions) != len(other.versions) || len(s.tests) != len(other.tests) {
		return false
	}
	for index := range s.versions {
		if s.versions[index].ID != other.versions[index].ID || s.versions[index].State != other.versions[index].State {
			return false
		}
	}
	pointers := func(view rolloutView) [3]string {
		var out [3]string
		for index, item := range []*pointerView{view.Active, view.Canary, view.Shadow} {
			if item != nil {
				out[index] = item.ID
			}
		}
		return out
	}
	return pointers(s.rollout) == pointers(other.rollout)
}

func TestTenantIsolationOnEveryRoute(t *testing.T) {
	h := setup(t)
	a, b := h.tenant("test"), h.tenant("test")
	for _, each := range []*kit{a, b} {
		each.seed()
		each.activated()
	}
	ready := map[*kit]versionView{a: a.tested(), b: b.tested()}
	agents := map[*kit]core.AgentIdentity{a: a.agent(), b: b.agent()}
	for _, pair := range [][2]*kit{{a, b}, {b, a}} {
		own, other := pair[0], pair[1]
		before, untouched := other.snapshot(), own.snapshot()
		foreignSite := own.org + "/sites/" + other.site.SiteID + "/policy"
		absentSite := own.org + "/sites/" + unknownID + "/policy"
		calls := append(siteCalls(t), versionCalls(ready[other].ID)...)
		for _, c := range calls {
			got := expect(t, own.owner.Do(c.method, foreignSite+c.path, c.body), 404, "SITE_UNKNOWN", "with another organization's site "+c.name)
			missing := own.owner.Do(c.method, absentSite+c.path, c.body)
			if missing.Status != got.Status || missing.Code() != got.Code() {
				t.Fatalf("%s: an existing foreign site can be told apart from a missing site: %d %s", c.name, missing.Status, missing.Body)
			}
			if strings.Contains(string(got.Body), "rev-") || strings.Contains(string(got.Body), "search-v1") {
				t.Fatalf("%s: response leaks another organization's data: %s", c.name, got.Body)
			}
			expect(t, own.owner.Do(c.method, other.base+c.path, c.body), 404, "ORGANIZATION_UNKNOWN", "on another organization's path "+c.name)
		}
		for _, c := range versionCalls(ready[other].ID) {
			got := expect(t, own.owner.Do(c.method, own.base+c.path, c.body), 404, "VERSION_UNKNOWN", "with another organization's version "+c.name)
			missing := own.owner.Do(c.method, own.base+strings.Replace(c.path, ready[other].ID, unknownID, 1), c.body)
			if missing.Status != got.Status || missing.Code() != got.Code() {
				t.Fatalf("%s: an existing foreign version can be told apart from a missing version: %d %s", c.name, missing.Status, missing.Body)
			}
		}
		other.record("theirs-only", probe("q", "book"), "allow", "")
		expect(t, own.owner.Do("DELETE", own.base+"/tests/theirs-only", nil), 404, "TEST_UNKNOWN", "deletion with another organization's test name")
		expect(t, other.owner.Do("DELETE", other.base+"/tests/theirs-only", nil), 200, "", "deleting its own test")
		expect(t, own.owner.Do("GET", own.base+"/versions?after="+ready[other].ID, nil), 200, "", "pointing the cursor at another organization's version")
		var listed []versionView
		expect(t, own.owner.Do("GET", own.base+"/versions", nil), 200, "", "own version list").JSON(t, &listed)
		for _, item := range listed {
			if item.ID == ready[other].ID || item.CreatedBy != own.tenant.UserID {
				t.Fatalf("version list contains another organization's row: %+v", item)
			}
		}
		if seen := own.rollout().Agents; len(seen) != 1 || seen[0].ID != agents[own].AgentID {
			t.Fatalf("rollout status contains another organization's agent: %+v", seen)
		}
		after := other.snapshot()
		after.audit -= 2
		if !before.same(after) {
			t.Fatalf("foreign requests changed another organization's state: %+v -> %+v", before, after)
		}
		if now := own.snapshot(); !untouched.same(now) {
			t.Fatalf("rejected requests changed the organization's own state: %+v -> %+v", untouched, now)
		}
	}
	for _, each := range []*kit{a, b} {
		for _, row := range h.audit(each.tenant) {
			if row.ActorID != each.tenant.UserID {
				t.Fatalf("another organization's actor in the audit record: %+v", row)
			}
		}
	}
}

func TestEnvironmentScopedKeyReachesOnlyItsEnvironment(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	elsewhere := k.sibling("staging")
	k.seed()
	elsewhere.seed()
	inside, outside := k.tested(), elsewhere.tested()
	scoped := h.apiKey(k.tenant, k.site.EnvironmentID, core.PolicyRead, core.PolicyWrite)
	wide := h.apiKey(k.tenant, "", core.PolicyRead)
	var seen draftView
	expect(t, scoped.Do("GET", k.base+"/draft", nil), 200, "", "own environment with a scoped key").JSON(t, &seen)
	if seen.Revision != 1 || len(seen.Routes) != 1 {
		t.Fatalf("scoped key should read its own environment's draft: %+v", seen)
	}
	expect(t, wide.Do("GET", elsewhere.base+"/draft", nil), 200, "", "another environment with an unscoped key")
	calls := append(siteCalls(t), versionCalls(outside.ID)...)
	before := elsewhere.snapshot()
	for _, c := range calls {
		if c.method != "GET" && c.path != "/simulate" && !strings.HasPrefix(c.path, "/draft") && !strings.HasPrefix(c.path, "/tests") && c.path != "/versions" && !strings.HasSuffix(c.path, "/test") {
			continue
		}
		expect(t, scoped.Do(c.method, elsewhere.base+c.path, c.body), 404, "SITE_UNKNOWN", "in an out-of-scope environment "+c.name)
	}
	if after := elsewhere.snapshot(); !before.same(after) {
		t.Fatalf("out-of-scope key changed another environment: %+v -> %+v", before, after)
	}
	var saved draftView
	expect(t, scoped.Do("PUT", k.base+"/draft/routes/catalog-v1", map[string]any{"revision": 1, "route": starterRoute(t, "catalog-v1")}), 200, "", "route write with a scoped key").JSON(t, &saved)
	if saved.Revision != 2 || saved.UpdatedBy == nil || *saved.UpdatedBy != k.tenant.UserID {
		t.Fatalf("draft written with a key should be attributed to the key's creator: %+v", saved)
	}
	var built versionView
	expect(t, scoped.Do("POST", k.base+"/versions", nil), 201, "", "version creation with a scoped key").JSON(t, &built)
	if built.CreatedBy != k.tenant.UserID || built.Routes != 2 || built.Serial != inside.Serial+1 {
		t.Fatalf("version created with a key: %+v", built)
	}
	expect(t, scoped.Do("POST", k.base+"/versions/"+built.ID+"/test", nil), 200, "", "test with a scoped key")
	expect(t, scoped.Do("POST", k.base+"/versions/"+built.ID+"/observe", nil), 403, "PERMISSION_DENIED", "shadow with a key lacking rollout permission")
	expect(t, wide.Do("POST", k.base+"/versions", nil), 403, "PERMISSION_DENIED", "version creation with a read-only key")
	expect(t, wide.Do("PUT", k.base+"/draft/routes/catalog-v1", map[string]any{"revision": 2, "route": starterRoute(t, "catalog-v1")}), 403, "PERMISSION_DENIED", "route write with a read-only key")
	rows := h.audit(k.tenant)
	byKey := 0
	for _, row := range rows {
		if row.ActorType == "api_key" {
			byKey++
			if row.ActorID == k.tenant.UserID || !core.UUID.MatchString(row.ActorID) {
				t.Fatalf("action performed with a key should be recorded with the key ID: %+v", row)
			}
		}
	}
	if byKey != 3 {
		t.Fatalf("three changes made with a key should leave audit rows: %d %+v", byKey, rows)
	}
}

func TestPermissionMatrixMatchesRoles(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	outsider := h.tenant("test")
	anonymous := &coretest.Client{T: t, Handler: h.handler}
	catalog := starterRoute(t, "catalog-v1")
	for _, role := range core.Roles {
		client, _ := k.member(role)
		s := k.sibling("test")
		s.put(searchRoute(t, 50))
		s.record("search", probe("q", "book"), "allow", "POLICY_OK")
		s.activated()
		s.put(searchRoute(t, 100))
		s.activated()
		untested := s.build()
		watched, signed, shipped := s.tested(), s.tested(), s.tested()
		revision := func() int64 { return s.draft().Revision }
		steps := []struct {
			name       string
			permission string
			method     string
			path       string
			body       func() any
			success    int
			audited    int
		}{
			{"draft read", core.PolicyRead, "GET", "/draft", func() any { return nil }, 200, 0},
			{"route write", core.PolicyWrite, "PUT", "/draft/routes/search-v1", func() any {
				return map[string]any{"revision": revision(), "route": searchRoute(t, 100)}
			}, 200, 1},
			{"route deletion", core.PolicyWrite, "DELETE", "/draft/routes/catalog-v1", func() any {
				s.put(catalog)
				return map[string]any{"revision": revision()}
			}, 200, 1},
			{"security setting", core.PolicyWrite, "PATCH", "/draft/security", func() any {
				return map[string]any{"revision": revision(), "paranoia": 1, "anomaly_threshold": 5}
			}, 200, 1},
			{"simulation", core.PolicyRead, "POST", "/simulate", func() any { return map[string]any{"requests": []any{probe("q", "book")}} }, 200, 0},
			{"test record", core.PolicyWrite, "PUT", "/tests/role", func() any {
				return map[string]any{"request": probe("q", "pen"), "expect_action": "allow"}
			}, 200, 1},
			{"test list", core.PolicyRead, "GET", "/tests", func() any { return nil }, 200, 0},
			{"test deletion", core.PolicyWrite, "DELETE", "/tests/doomed", func() any {
				s.record("doomed", probe("q", "pen"), "allow", "")
				return nil
			}, 200, 1},
			{"version creation", core.PolicyWrite, "POST", "/versions", func() any { return map[string]string{"note": "Authorization matrix"} }, 201, 1},
			{"version list", core.PolicyRead, "GET", "/versions", func() any { return nil }, 200, 0},
			{"version read", core.PolicyRead, "GET", "/versions/" + untested.ID, func() any { return nil }, 200, 0},
			{"version test", core.PolicyWrite, "POST", "/versions/" + untested.ID + "/test", func() any { return nil }, 200, 1},
			{"shadow", core.PolicyPublish, "POST", "/versions/" + watched.ID + "/observe", func() any { return nil }, 200, 1},
			{"cancel", core.PolicyPublish, "POST", "/versions/" + watched.ID + "/cancel", func() any { return nil }, 200, 1},
			{"approval", core.PolicyApprove, "POST", "/versions/" + signed.ID + "/approve", func() any { return nil }, 200, 1},
			{"rollout", core.PolicyPublish, "POST", "/versions/" + shipped.ID + "/rollout", func() any { return map[string]string{"step": "full"} }, 200, 1},
			{"rollback", core.PolicyPublish, "POST", "/rollback", func() any { return map[string]string{"reason": "Authorization matrix test"} }, 201, 1},
			{"rollout status", core.PolicyRead, "GET", "/rollout", func() any { return nil }, 200, 0},
			{"draft from text", core.PolicyRead, "POST", "/assist/text", func() any { return map[string]string{"text": samples["required"]} }, 200, 0},
			{"openapi preview", core.PolicyRead, "POST", "/import/openapi", func() any { return map[string]any{"document": minimalAPI} }, 200, 0},
			{"openapi import", core.PolicyWrite, "POST", "/import/openapi", func() any {
				return map[string]any{"document": strings.Replace(minimalAPI, "/status", "/status-"+role, 1), "apply": true, "revision": revision()}
			}, 200, 1},
		}
		for _, step := range steps {
			body := step.body()
			before := h.count(k.tenant, "audit_log")
			got := client.Do(step.method, s.base+step.path, body)
			written := h.count(k.tenant, "audit_log") - before
			if core.Allowed(role, step.permission) {
				if got.Status != step.success || written != step.audited {
					t.Fatalf("role %s should be able to do %s: expected %d and %d audit rows, got %d and %d rows %s", role, step.name, step.success, step.audited, got.Status, written, got.Body)
				}
				continue
			}
			if got.Status != 403 || got.Code() != "PERMISSION_DENIED" || written != 0 {
				t.Fatalf("role %s should not be able to do %s: %d %s, %d audit rows", role, step.name, got.Status, got.Body, written)
			}
		}
		if role != core.RoleOwner {
			continue
		}
		for _, step := range steps {
			body := step.body()
			expect(t, anonymous.Do(step.method, s.base+step.path, body), 401, "SESSION_REQUIRED", "without session "+step.name)
			expect(t, outsider.owner.Do(step.method, s.base+step.path, body), 404, "ORGANIZATION_UNKNOWN", "non-member "+step.name)
		}
	}
}
