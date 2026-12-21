package manage_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type step struct {
	name       string
	permission string
	method     string
	path       func() string
	body       func() any
	version    int
	success    int
	audited    int
}

func fixed(value string) func() string {
	return func() string { return value }
}

func none() any {
	return nil
}

func TestPermissionMatrixMatchesRoles(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	k.serving()
	outsider := h.tenant()
	anonymous := with(&coretest.Client{T: t, Handler: h.handler}, core.OrganizationHeader, k.tenant.OrgID)
	stranger := with(outsider.owner, core.OrganizationHeader, k.tenant.OrgID)
	shared := k.live("cf-shared")
	site := k.site.SiteID
	outcomes := map[string]map[string]int{}
	for index, role := range core.Roles {
		client, _ := k.member(role)
		tag := fmt.Sprintf("r%d", index)
		editable := k.create(k.cloudflare("cf-edit-" + tag))
		testable := k.create(k.cloudflare("cf-test-" + tag))
		ready := k.create(k.cloudflare("cf-ready-" + tag))
		k.probe(ready.ID, 1)
		doomed := k.live("cf-doomed-" + tag)
		kept := k.approve(k.preview(shared.ID))
		var pending previewView
		approval := func(actor *coretest.Client, allowed bool) string {
			author := k
			if allowed {
				author = k.as(actor)
			}
			pending = author.preview(shared.ID)
			return "/restrictions/" + pending.PreviewID + "/approve"
		}
		build := func(actor *coretest.Client, allowed bool, suffix string) []step {
			return []step{
				{"catalogue", core.ConnectorRead, "GET", fixed("/providers"), none, 0, 200, 0},
				{"create connector", core.ConnectorWrite, "POST", fixed("/connectors"), func() any { return k.cloudflare("cf-new-" + tag + suffix) }, 0, 201, 1},
				{"list connectors", core.ConnectorRead, "GET", fixed("/connectors?site_id=" + site), none, 0, 200, 0},
				{"read connector", core.ConnectorRead, "GET", fixed("/connectors/" + editable.ID), none, 0, 200, 0},
				{"update connector", core.ConnectorWrite, "PATCH", fixed("/connectors/" + editable.ID), func() any { return map[string]string{"region": "eu-west"} }, 1, 200, 1},
				{"test connector", core.ConnectorWrite, "POST", fixed("/connectors/" + testable.ID + "/test"), none, 0, 200, 1},
				{"activate connector", core.ConnectorWrite, "POST", fixed("/connectors/" + ready.ID + "/activate"), func() any { return map[string]int{"version": 1} }, 0, 200, 1},
				{"disable connector", core.ConnectorWrite, "POST", fixed("/connectors/" + doomed.ID + "/disable"), none, 0, 200, 1},
				{"preview restriction", core.RestrictionApprove, "POST", fixed("/restrictions/preview"), func() any { return k.previewBody(shared.ID) }, 0, 201, 1},
				{"approve restriction", core.RestrictionApprove, "POST", func() string { return approval(actor, allowed) }, func() any { return token(pending) }, 0, 202, 1},
				{"read restriction", core.RestrictionRead, "GET", fixed("/restrictions/" + kept.RestrictionID), none, 0, 200, 0},
				{"list restrictions", core.RestrictionRead, "GET", fixed("/restrictions?site_id=" + site), none, 0, 200, 0},
				{"revoke restriction", core.RestrictionApprove, "POST", fixed("/restrictions/" + kept.RestrictionID + "/revoke"), func() any { return map[string]string{"reason": "Permission matrix test"} }, 0, 202, 1},
				{"halt", core.EnforcementHalt, "POST", fixed("/enforcement/halt"), func() any {
					return map[string]string{"site_id": site, "level": "adds", "reason": "Permission matrix test"}
				}, 0, 200, 1},
				{"resume", core.EnforcementHalt, "POST", fixed("/enforcement/resume"), func() any { return map[string]string{"site_id": site, "reason": "Permission matrix test"} }, 0, 200, 1},
				{"status", core.RestrictionRead, "GET", fixed("/enforcement/status?site_id=" + site), none, 0, 200, 0},
			}
		}
		outcomes[role] = map[string]int{}
		for _, s := range build(client, core.Allowed(role, core.RestrictionApprove), "") {
			path, body := api+s.path(), s.body()
			actor := client
			if s.version > 0 {
				actor = match(client, s.version)
			}
			audited, queued := h.count(k.tenant, "audit_log"), h.count(k.tenant, "agent_commands")
			got := actor.Do(s.method, path, body)
			written := h.count(k.tenant, "audit_log") - audited
			outcomes[role][s.name] = got.Status
			if core.Allowed(role, s.permission) {
				if got.Status != s.success || written != s.audited {
					t.Fatalf("role %s must be able to %s: want %d and %d audit rows, got %d and %d rows %s", role, s.name, s.success, s.audited, got.Status, written, got.Body)
				}
				continue
			}
			if got.Status != 403 || got.Code() != "PERMISSION_DENIED" || written != 0 || h.count(k.tenant, "agent_commands") != queued {
				t.Fatalf("role %s must not be able to %s: %d %s, %d audit rows", role, s.name, got.Status, got.Body, written)
			}
		}
		if role != core.RoleOwner {
			continue
		}
		for _, s := range build(client, false, "-x") {
			path, body := api+s.path(), s.body()
			expect(t, anonymous.Do(s.method, path, body), 401, "SESSION_REQUIRED", "without a session: "+s.name)
			expect(t, stranger.Do(s.method, path, body), 404, "ORGANIZATION_UNKNOWN", "non-member: "+s.name)
			expect(t, with(client, core.OrganizationHeader, "org").Do(s.method, path, body), 404, "ORGANIZATION_UNKNOWN", "with a malformed organization header: "+s.name)
		}
	}
	mutating := []string{"create connector", "update connector", "test connector", "activate connector", "disable connector", "preview restriction", "approve restriction", "revoke restriction", "halt", "resume"}
	reading := []string{"catalogue", "list connectors", "read connector", "read restriction", "list restrictions", "status"}
	developer, publisher := outcomes[core.RoleDeveloper], outcomes[core.RolePublisher]
	if developer["update connector"] != 200 || developer["activate connector"] != 200 || developer["preview restriction"] != 403 || developer["approve restriction"] != 403 || developer["revoke restriction"] != 403 || developer["halt"] != 403 {
		t.Fatalf("a connector manager must not approve restrictions: %+v", developer)
	}
	if publisher["preview restriction"] != 201 || publisher["approve restriction"] != 202 || publisher["revoke restriction"] != 202 || publisher["create connector"] != 403 || publisher["update connector"] != 403 || publisher["activate connector"] != 403 || publisher["disable connector"] != 403 || publisher["halt"] != 403 {
		t.Fatalf("an approver must not edit connectors: %+v", publisher)
	}
	for _, role := range []string{core.RoleAnalyst, core.RoleReadOnly} {
		for _, name := range mutating {
			if outcomes[role][name] != 403 {
				t.Fatalf("%s may only read and must not %s: %d", role, name, outcomes[role][name])
			}
		}
		for _, name := range reading {
			if outcomes[role][name] != 200 {
				t.Fatalf("%s must be able to read %s: %d", role, name, outcomes[role][name])
			}
		}
	}
	for _, name := range append(mutating, reading...) {
		if status := outcomes[core.RoleAdmin][name]; status < 200 || status > 202 {
			t.Fatalf("an admin must be able to %s: %d", name, status)
		}
	}
}

type call struct {
	name    string
	method  string
	path    string
	body    any
	version int
	code    string
}

type fixture struct {
	connector   connectorView
	restriction approvalView
	pending     previewView
}

type tenantState struct {
	connectors   []connectorView
	restrictions []restrictionView
	counts       map[string]int
}

func (k *kit) state() tenantState {
	k.h.t.Helper()
	out := tenantState{connectors: k.listed(""), restrictions: k.restrictions(""), counts: map[string]int{}}
	for _, table := range []string{"audit_log", "agent_commands", "restriction_previews", "managed_restrictions", "connectors", "connector_versions"} {
		out.counts[table] = k.h.count(k.tenant, table)
	}
	return out
}

func isolationCalls(own *kit, site, connector, preview, restriction, approval string) []call {
	create := own.cloudflare("cf-intruder")
	create["site_id"] = site
	bySite := own.previewBody()
	bySite["site_id"] = site
	reason := "Tenant boundary test"
	return []call{
		{"read connector", "GET", "/connectors/" + connector, nil, 0, "CONNECTOR_UNKNOWN"},
		{"update connector", "PATCH", "/connectors/" + connector, map[string]string{"region": "eu-west"}, 1, "CONNECTOR_UNKNOWN"},
		{"test connector", "POST", "/connectors/" + connector + "/test", nil, 0, "CONNECTOR_UNKNOWN"},
		{"activate connector", "POST", "/connectors/" + connector + "/activate", map[string]int{"version": 1}, 0, "CONNECTOR_UNKNOWN"},
		{"disable connector", "POST", "/connectors/" + connector + "/disable", nil, 0, "CONNECTOR_UNKNOWN"},
		{"list connectors", "GET", "/connectors?site_id=" + site, nil, 0, "SITE_UNKNOWN"},
		{"create connector", "POST", "/connectors", create, 0, "SITE_UNKNOWN"},
		{"preview by site", "POST", "/restrictions/preview", bySite, 0, "SITE_UNKNOWN"},
		{"preview by connector", "POST", "/restrictions/preview", own.previewBody(connector), 0, "CONNECTOR_UNKNOWN"},
		{"approve restriction", "POST", "/restrictions/" + preview + "/approve", map[string]string{"approval_token": approval}, 0, "PREVIEW_UNKNOWN"},
		{"read restriction", "GET", "/restrictions/" + restriction, nil, 0, "RESTRICTION_UNKNOWN"},
		{"revoke restriction", "POST", "/restrictions/" + restriction + "/revoke", map[string]string{"reason": reason}, 0, "RESTRICTION_UNKNOWN"},
		{"list restrictions", "GET", "/restrictions?site_id=" + site, nil, 0, "SITE_UNKNOWN"},
		{"halt", "POST", "/enforcement/halt", map[string]string{"site_id": site, "level": "all", "reason": reason}, 0, "SITE_UNKNOWN"},
		{"resume", "POST", "/enforcement/resume", map[string]string{"site_id": site, "reason": reason}, 0, "SITE_UNKNOWN"},
		{"status", "GET", "/enforcement/status?site_id=" + site, nil, 0, "SITE_UNKNOWN"},
	}
}

func TestTenantIsolationOnEveryRoute(t *testing.T) {
	h := setup(t)
	a, b := h.tenant(), h.tenant()
	fixtures := map[*kit]fixture{}
	agents := map[*kit]*fakeAgent{}
	for _, each := range []*kit{a, b} {
		agents[each] = each.serving()
		connector := each.live("cf-main")
		fixtures[each] = fixture{connector: connector, restriction: each.approve(each.preview(connector.ID)), pending: each.preview(connector.ID)}
	}
	for _, pair := range [][2]*kit{{a, b}, {b, a}} {
		own, other := pair[0], pair[1]
		theirs := fixtures[other]
		before, untouched := other.state(), own.state()
		seen := len(agents[other].received("restriction.get")) + len(agents[other].received("connector.test"))
		foreign := isolationCalls(own, other.site.SiteID, theirs.connector.ID, theirs.pending.PreviewID, theirs.restriction.RestrictionID, theirs.pending.ApprovalToken)
		absent := isolationCalls(own, unknownID, unknownID, unknownID, unknownID, theirs.pending.ApprovalToken)
		for index, c := range foreign {
			actor := own.owner
			if c.version > 0 {
				actor = match(actor, c.version)
			}
			got := expect(t, actor.Do(c.method, api+c.path, c.body), 404, c.code, "with a record of another organization: "+c.name)
			missing := actor.Do(absent[index].method, api+absent[index].path, absent[index].body)
			if missing.Status != got.Status || missing.Code() != got.Code() || len(missing.Body) != len(got.Body) {
				t.Fatalf("%s: an existing foreign record is distinguishable from an unknown one: %s / %s", c.name, got.Body, missing.Body)
			}
			if strings.Contains(string(got.Body), "cloudflare") || strings.Contains(string(got.Body), "203.0.113.25") {
				t.Fatalf("%s: response leaks data of another organization: %s", c.name, got.Body)
			}
			expect(t, with(actor, core.OrganizationHeader, other.tenant.OrgID).Do(c.method, api+c.path, c.body), 404, "ORGANIZATION_UNKNOWN", "with the header of another organization: "+c.name)
		}
		if listed := own.listed(""); len(listed) != 1 || listed[0].ID != fixtures[own].connector.ID {
			t.Fatalf("connector list contains a row of another organization: %+v", listed)
		}
		if listed := own.restrictions(""); len(listed) != 1 || listed[0].ID != fixtures[own].restriction.RestrictionID {
			t.Fatalf("restriction list contains a row of another organization: %+v", listed)
		}
		if after := other.state(); !reflect.DeepEqual(before, after) {
			t.Fatalf("foreign requests changed the state of another organization: %+v -> %+v", before, after)
		}
		if now := own.state(); !reflect.DeepEqual(untouched, now) {
			t.Fatalf("rejected requests changed the state of the own organization: %+v -> %+v", untouched, now)
		}
		if after := len(agents[other].received("restriction.get")) + len(agents[other].received("connector.test")); after != seen {
			t.Fatalf("foreign requests sent a command to the agent of another organization")
		}
	}
	for _, each := range []*kit{a, b} {
		for _, row := range h.audit(each.tenant) {
			if row.ActorID != each.tenant.UserID {
				t.Fatalf("audit row carries an actor of another organization: %+v", row)
			}
		}
		if approved := each.approve(fixtures[each].pending); approved.State != "active" {
			t.Fatalf("foreign attempts must not consume the preview: %+v", approved)
		}
	}
}

func TestAPIKeysAreScopedToOrganizationAndEnvironment(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	elsewhere := k.sibling("api.example.com")
	elsewhere.serving()
	inside, outside := k.live("cf-main"), elsewhere.live("cf-main")
	mine := k.approve(k.preview(inside.ID))
	theirs := elsewhere.approve(elsewhere.preview(outside.ID))
	scoped := h.apiKey(k, k.site.EnvironmentID, core.ConnectorRead, core.ConnectorWrite, core.RestrictionRead, core.RestrictionApprove)
	wide := h.apiKey(k, "", core.ConnectorRead, core.RestrictionRead)
	if listed := k.as(scoped).listed(""); len(listed) != 1 || listed[0].ID != inside.ID {
		t.Fatalf("a scoped key must see only the connectors of its own environment: %+v", listed)
	}
	if listed := k.as(scoped).restrictions(""); len(listed) != 1 || listed[0].ID != mine.RestrictionID {
		t.Fatalf("a scoped key must see only the restrictions of its own environment: %+v", listed)
	}
	if listed := k.as(wide).listed(""); len(listed) != 2 {
		t.Fatalf("an unscoped key must see every connector of the organization: %+v", listed)
	}
	expect(t, wide.Do("GET", api+"/connectors/"+outside.ID, nil), 200, "", "another environment with an unscoped key")
	expect(t, wide.Do("GET", api+"/restrictions/"+theirs.RestrictionID, nil), 200, "", "restriction of another environment with an unscoped key")
	before := elsewhere.state()
	for _, c := range isolationCalls(k, elsewhere.site.SiteID, outside.ID, unknownID, theirs.RestrictionID, "none") {
		if c.name == "approve restriction" || c.name == "activate connector" || c.name == "halt" || c.name == "resume" {
			continue
		}
		actor := scoped
		if c.version > 0 {
			actor = match(actor, c.version)
		}
		expect(t, actor.Do(c.method, api+c.path, c.body), 404, c.code, "in an out-of-scope environment: "+c.name)
	}
	if after := elsewhere.state(); !reflect.DeepEqual(before, after) {
		t.Fatalf("an out-of-scope key changed another environment: %+v -> %+v", before, after)
	}
	expect(t, wide.Do("POST", api+"/connectors", k.cloudflare("cf-wide")), 403, "PERMISSION_DENIED", "create with a read-only key")
	expect(t, wide.Do("POST", api+"/restrictions/preview", k.previewBody(inside.ID)), 403, "PERMISSION_DENIED", "preview with a read-only key")
	expect(t, scoped.Do("POST", api+"/enforcement/halt", map[string]string{"site_id": k.site.SiteID, "level": "all", "reason": "Halt with a key"}), 403, "PERMISSION_DENIED", "key without the halt permission")
	halting := h.apiKey(k, "", core.EnforcementHalt)
	expect(t, halting.Do("POST", api+"/enforcement/halt", map[string]string{"site_id": k.site.SiteID, "level": "all", "reason": "Halt with a key"}), 403, "SESSION_REQUIRED", "halt with a key")
	other := h.tenant()
	trespass := with(h.apiKey(other, "", core.ConnectorRead, core.ConnectorWrite), core.OrganizationHeader, k.tenant.OrgID)
	expect(t, trespass.Do("GET", api+"/connectors", nil), 404, "ORGANIZATION_UNKNOWN", "with the key of another organization")
	expect(t, trespass.Do("POST", api+"/connectors", k.cloudflare("cf-trespass")), 404, "ORGANIZATION_UNKNOWN", "create with the key of another organization")
	var created connectorView
	expect(t, scoped.Do("POST", api+"/connectors", k.cloudflare("cf-key")), 201, "", "create with a scoped key").JSON(t, &created)
	if created.CreatedBy != k.tenant.UserID || created.Versions[0].CreatedBy != k.tenant.UserID {
		t.Fatalf("a connector created with a key must be attributed to the key creator: %+v", created)
	}
	var tested testView
	expect(t, scoped.Do("POST", api+"/connectors/"+created.ID+"/test", nil), 200, "", "test with a scoped key").JSON(t, &tested)
	expect(t, match(scoped, 1).Do("PATCH", api+"/connectors/"+created.ID, map[string]string{"region": "eu-west"}), 200, "", "update with a scoped key")
	expect(t, scoped.Do("POST", api+"/connectors/"+created.ID+"/activate", map[string]int{"version": 1}), 403, "SESSION_REQUIRED", "activate with a key")
	if seen := k.view(created.ID); seen.version(t, 1).TestedBy == nil || *seen.version(t, 1).TestedBy != k.tenant.UserID || seen.State != "draft" {
		t.Fatalf("a test with a key must be attributed to the key creator: %+v", seen)
	}
	var p previewView
	expect(t, scoped.Do("POST", api+"/restrictions/preview", k.previewBody(inside.ID)), 201, "", "preview with a scoped key").JSON(t, &p)
	expect(t, scoped.Do("POST", approvePath(p.PreviewID), token(p)), 403, "SESSION_REQUIRED", "approve with a key")
	var revoked revokeView
	expect(t, scoped.Do("POST", api+"/restrictions/"+mine.RestrictionID+"/revoke", map[string]string{"reason": "Revoke with a key"}), 202, "", "revoke with a scoped key").JSON(t, &revoked)
	if sent := agent.last("restriction.revoke").fields(t); sent["actor"] != k.tenant.UserID {
		t.Fatalf("the actor of a revoke with a key must be the key creator: %+v", sent)
	}
	byKey := 0
	for _, row := range h.audit(k.tenant) {
		if row.ActorType != "api_key" {
			continue
		}
		byKey++
		if row.ActorID == k.tenant.UserID || !core.UUID.MatchString(row.ActorID) {
			t.Fatalf("an action made with a key must be recorded under the key id: %+v", row)
		}
	}
	if byKey != 5 {
		t.Fatalf("the five changes made with a key must write audit rows: %d", byKey)
	}
}
