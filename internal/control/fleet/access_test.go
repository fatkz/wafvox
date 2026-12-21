package fleet_test

import (
	"slices"
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

type estate struct {
	k           *kit
	project     string
	environment string
	site        siteView
	agent       enrolled
}

func (h *harness) estate() estate {
	h.t.Helper()
	k := h.tenant()
	out := estate{k: k}
	out.project = k.project("web")
	out.environment = k.environment(out.project, "test", "test")
	out.site = k.site(out.environment, "shop", "shop.example.com")
	k.verify(out.site)
	out.agent = h.enroll(k.code(out.site.ID), "edge")
	return out
}

func TestTenantIsolation(t *testing.T) {
	h := setup(t)
	a, b := h.estate(), h.estate()
	if a.site.Verification.DNSValue == b.site.Verification.DNSValue {
		t.Fatal("two organizations received the same ownership token")
	}
	for _, pair := range [][2]estate{{a, b}, {b, a}} {
		own, other := pair[0], pair[1]
		k := own.k
		var projects, environments []named
		var sites []siteView
		expect(t, k.client.Do("GET", k.base+"/projects", nil), 200, "", "project list").JSON(t, &projects)
		expect(t, k.client.Do("GET", k.base+"/projects/"+own.project+"/environments", nil), 200, "", "environment list").JSON(t, &environments)
		expect(t, k.client.Do("GET", k.base+"/environments/"+own.environment+"/sites", nil), 200, "", "site list").JSON(t, &sites)
		agents := k.agents("")
		if len(projects) != 1 || projects[0].ID != own.project || projects[0].Name != "web" {
			t.Fatalf("project list should contain only its own row: %+v", projects)
		}
		if len(environments) != 1 || environments[0].ID != own.environment || environments[0].Name != "test" {
			t.Fatalf("environment list should contain only its own row: %+v", environments)
		}
		if len(sites) != 1 || sites[0].ID != own.site.ID || sites[0].Hostname != "shop.example.com" || sites[0].Verification.DNSValue != own.site.Verification.DNSValue {
			t.Fatalf("site list should contain only its own row: %+v", sites)
		}
		if len(agents) != 1 || agents[0].ID != own.agent.AgentID || agents[0].SiteID != own.site.ID {
			t.Fatalf("agent list should contain only its own row: %+v", agents)
		}
		if filtered := k.agents("?site=" + other.site.ID); len(filtered) != 0 {
			t.Fatalf("list filtered by another organization's site is not empty: %+v", filtered)
		}
		reason := map[string]string{"reason": "Tenant boundary test"}
		foreign := []struct {
			name   string
			method string
			path   string
			body   any
			code   string
		}{
			{"environment list", "GET", "/projects/" + other.project + "/environments", nil, "PROJECT_UNKNOWN"},
			{"environment creation", "POST", "/projects/" + other.project + "/environments", map[string]string{"name": "intrusion", "kind": "test"}, "PROJECT_UNKNOWN"},
			{"site list", "GET", "/environments/" + other.environment + "/sites", nil, "ENVIRONMENT_UNKNOWN"},
			{"site creation", "POST", "/environments/" + other.environment + "/sites", siteBody("intrusion", "intrusion.example.com"), "ENVIRONMENT_UNKNOWN"},
			{"site read", "GET", "/sites/" + other.site.ID, nil, "SITE_UNKNOWN"},
			{"site verification", "POST", "/sites/" + other.site.ID + "/verify", map[string]string{"method": "dns_txt"}, "SITE_UNKNOWN"},
			{"demo verification", "POST", "/sites/" + other.site.ID + "/verify", map[string]string{"method": "local_demo"}, "SITE_UNKNOWN"},
			{"enrollment code", "POST", "/sites/" + other.site.ID + "/enrollment-codes", nil, "SITE_UNKNOWN"},
			{"agent revocation", "POST", "/agents/" + other.agent.AgentID + "/revoke", reason, "AGENT_UNKNOWN"},
		}
		unknown := "00000000-0000-4000-8000-000000000000"
		for _, tc := range foreign {
			got := expect(t, k.client.Do(tc.method, k.base+tc.path, tc.body), 404, tc.code, "with another organization's ID "+tc.name)
			absent := strings.NewReplacer(other.project, unknown, other.environment, unknown, other.site.ID, unknown, other.agent.AgentID, unknown).Replace(tc.path)
			missing := k.client.Do(tc.method, k.base+absent, tc.body)
			if missing.Status != got.Status || missing.Code() != got.Code() {
				t.Fatalf("%s: an existing foreign record can be told apart from a missing one: %d %s", tc.name, missing.Status, missing.Body)
			}
		}
		for _, path := range []string{"/projects", "/projects/" + other.project + "/environments", "/environments/" + other.environment + "/sites", "/sites/" + other.site.ID, "/agents"} {
			expect(t, k.client.Do("GET", other.k.base+path, nil), 404, "ORGANIZATION_UNKNOWN", "another organization's path "+path)
		}
		expect(t, k.client.Do("POST", other.k.base+"/agents/"+other.agent.AgentID+"/revoke", reason), 404, "ORGANIZATION_UNKNOWN", "revocation on another organization's path")
		expect(t, k.client.Do("POST", other.k.base+"/sites/"+other.site.ID+"/enrollment-codes", nil), 404, "ORGANIZATION_UNKNOWN", "code on another organization's path")
	}
	for _, each := range []estate{a, b} {
		expect(t, h.withCertificate(each.agent.Serial).Do("POST", "/agent/v1/heartbeat", heartbeatBody("ok")), 200, "", "heartbeat after foreign revocation attempts")
		listed := each.k.agents("")
		if len(listed) != 1 || listed[0].Status != "active" || listed[0].Certificate.Revoked {
			t.Fatalf("foreign revocation attempt affected the agent: %+v", listed)
		}
		var environments []named
		expect(t, each.k.client.Do("GET", each.k.base+"/projects/"+each.project+"/environments", nil), 200, "", "environment list").JSON(t, &environments)
		if len(environments) != 1 {
			t.Fatalf("foreign request created an environment: %+v", environments)
		}
		rows := h.audit(each.k.tenant)
		if len(actions(rows, "agent.revoke")) != 0 || len(actions(rows, "enrollment_code.create")) != 1 || len(actions(rows, "site.verify")) != 1 {
			t.Fatalf("foreign requests left an audit record: %+v", rows)
		}
		for _, row := range rows {
			if row.ActorID != each.k.tenant.UserID && row.ActorID != each.agent.AgentID {
				t.Fatalf("another organization's actor in the audit record: %+v", row)
			}
		}
	}
	renewed := h.credential(expect(t, h.withCertificate(a.agent.Serial).Do("POST", "/agent/v1/renew", map[string]string{"csr": csr(t)}), 201, "", "agent A renewal"))
	if renewed.OrganizationID != a.k.tenant.OrgID || renewed.AgentID != a.agent.AgentID {
		t.Fatalf("renewal changed the organization: %+v", renewed.credentialView)
	}
	if listed := b.k.agents(""); len(listed) != 1 || listed[0].Certificate.Serial != b.agent.Serial {
		t.Fatalf("renewal of A affected agent B: %+v", listed)
	}
}

func TestEnvironmentScopedKeySeesOnlyItsEnvironment(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	first := k.verifiedSite("shop.example.com")
	second := k.verifiedSite("blog.example.com")
	agentOne := h.enroll(k.code(first.ID), "edge-1")
	agentTwo := h.enroll(k.code(second.ID), "edge-2")
	scoped := &coretest.Client{T: t, Handler: h.handler, Bearer: h.apiKey(k.tenant, first.EnvironmentID, core.ProjectRead, core.AgentRead)}
	wide := &coretest.Client{T: t, Handler: h.handler, Bearer: h.apiKey(k.tenant, "", core.ProjectRead, core.AgentRead)}
	var projects []named
	expect(t, wide.Do("GET", k.base+"/projects", nil), 200, "", "project list with an unscoped key").JSON(t, &projects)
	if len(projects) != 2 {
		t.Fatalf("unscoped key should see two projects: %+v", projects)
	}
	var agents []agentView
	expect(t, wide.Do("GET", k.base+"/agents", nil), 200, "", "agent list with an unscoped key").JSON(t, &agents)
	if len(agents) != 2 {
		t.Fatalf("unscoped key should see two agents: %+v", agents)
	}
	expect(t, scoped.Do("GET", k.base+"/projects", nil), 200, "", "project list with a scoped key").JSON(t, &projects)
	if len(projects) != 1 {
		t.Fatalf("scoped key should see only its own project: %+v", projects)
	}
	mine, theirs := projects[0].ID, ""
	var environments []named
	expect(t, scoped.Do("GET", k.base+"/projects/"+mine+"/environments", nil), 200, "", "environment list with a scoped key").JSON(t, &environments)
	if len(environments) != 1 || environments[0].ID != first.EnvironmentID {
		t.Fatalf("scoped key should see only its own environment: %+v", environments)
	}
	expect(t, wide.Do("GET", k.base+"/projects", nil), 200, "", "project list").JSON(t, &projects)
	for _, item := range projects {
		if item.ID != mine {
			theirs = item.ID
		}
	}
	var sites []siteView
	expect(t, scoped.Do("GET", k.base+"/environments/"+first.EnvironmentID+"/sites", nil), 200, "", "site list with a scoped key").JSON(t, &sites)
	if len(sites) != 1 || sites[0].ID != first.ID {
		t.Fatalf("scoped key's site list: %+v", sites)
	}
	expect(t, scoped.Do("GET", k.base+"/sites/"+first.ID, nil), 200, "", "own site with a scoped key")
	expect(t, scoped.Do("GET", k.base+"/projects/"+theirs+"/environments", nil), 404, "PROJECT_UNKNOWN", "out-of-scope project")
	expect(t, scoped.Do("GET", k.base+"/environments/"+second.EnvironmentID+"/sites", nil), 404, "ENVIRONMENT_UNKNOWN", "out-of-scope environment")
	expect(t, scoped.Do("GET", k.base+"/sites/"+second.ID, nil), 404, "SITE_UNKNOWN", "out-of-scope site")
	expect(t, scoped.Do("GET", k.base+"/agents", nil), 200, "", "agent list with a scoped key").JSON(t, &agents)
	if len(agents) != 1 || agents[0].ID != agentOne.AgentID {
		t.Fatalf("scoped key should see only its own environment's agent: %+v (other %s)", agents, agentTwo.AgentID)
	}
	expect(t, scoped.Do("GET", k.base+"/agents?site="+second.ID, nil), 200, "", "out-of-scope site filter").JSON(t, &agents)
	if len(agents) != 0 {
		t.Fatalf("out-of-scope site filter returned agents: %+v", agents)
	}
	expect(t, scoped.Do("POST", k.base+"/projects", map[string]string{"name": "key"}), 403, "PERMISSION_DENIED", "write with a read key")
	writer := &coretest.Client{T: t, Handler: h.handler, Bearer: h.apiKey(k.tenant, "", core.AgentEnroll)}
	expect(t, writer.Do("POST", k.base+"/sites/"+first.ID+"/enrollment-codes", nil), 403, "SESSION_REQUIRED", "enrollment code with an API key")
}

var grants = map[string][]string{
	core.ProjectRead:  {"owner", "admin", "security_analyst", "developer", "publisher", "read_only"},
	core.ProjectWrite: {"owner", "admin", "developer"},
	core.SiteVerify:   {"owner", "admin"},
	core.AgentEnroll:  {"owner", "admin", "developer"},
	core.AgentRead:    {"owner", "admin", "security_analyst", "developer", "publisher", "read_only"},
	core.AgentRevoke:  {"owner", "admin"},
}

func TestPermissionMatrix(t *testing.T) {
	h := setup(t)
	base := h.estate()
	k := base.k
	if len(core.Roles) != 6 {
		t.Fatalf("role list changed, the matrix must be updated: %v", core.Roles)
	}
	type route struct {
		name       string
		permission string
		method     string
		path       string
		body       func(role string) any
		success    int
	}
	none := func(string) any { return nil }
	tag := func(role string) string { return strings.ReplaceAll(role, "_", "-") }
	routes := []route{
		{"project creation", core.ProjectWrite, "POST", "/projects", func(role string) any { return map[string]string{"name": "matrix " + role} }, 201},
		{"project list", core.ProjectRead, "GET", "/projects", none, 200},
		{"environment creation", core.ProjectWrite, "POST", "/projects/" + base.project + "/environments", func(role string) any { return map[string]string{"name": tag(role), "kind": "staging"} }, 201},
		{"environment list", core.ProjectRead, "GET", "/projects/" + base.project + "/environments", none, 200},
		{"site creation", core.ProjectWrite, "POST", "/environments/" + base.environment + "/sites", func(role string) any { return siteBody(tag(role), tag(role)+".example.com") }, 201},
		{"site list", core.ProjectRead, "GET", "/environments/" + base.environment + "/sites", none, 200},
		{"site read", core.ProjectRead, "GET", "/sites/" + base.site.ID, none, 200},
		{"site verification", core.SiteVerify, "POST", "/sites/" + base.site.ID + "/verify", func(string) any { return map[string]string{"method": "dns_txt"} }, 200},
		{"enrollment code", core.AgentEnroll, "POST", "/sites/" + base.site.ID + "/enrollment-codes", none, 201},
		{"agent list", core.AgentRead, "GET", "/agents", none, 200},
		{"agent revocation", core.AgentRevoke, "POST", "/agents/" + base.agent.AgentID + "/revoke", func(string) any { return map[string]string{"reason": "Authorization matrix test"} }, 200},
	}
	anonymous := &coretest.Client{T: t, Handler: h.handler}
	outsider := h.tenant()
	for _, r := range routes {
		expect(t, anonymous.Do(r.method, k.base+r.path, r.body("anonymous")), 401, "SESSION_REQUIRED", "without session "+r.name)
		expect(t, outsider.client.Do(r.method, k.base+r.path, r.body("foreign")), 404, "ORGANIZATION_UNKNOWN", "non-member "+r.name)
	}
	for _, role := range core.Roles {
		client := k.member(role)
		for _, r := range routes {
			allowed, known := grants[r.permission]
			if !known {
				t.Fatalf("expected roles are not defined for %s", r.permission)
			}
			got := client.Do(r.method, k.base+r.path, r.body(role))
			if slices.Contains(allowed, role) {
				if got.Status != r.success {
					t.Fatalf("role %s should be able to do %s: %d %s", role, r.name, got.Status, got.Body)
				}
				continue
			}
			if got.Status != 403 || got.Code() != "PERMISSION_DENIED" {
				t.Fatalf("role %s should not be able to do %s: %d %s", role, r.name, got.Status, got.Body)
			}
		}
	}
	var projects []named
	expect(t, k.client.Do("GET", k.base+"/projects", nil), 200, "", "project list").JSON(t, &projects)
	if len(projects) != 1+len(grants[core.ProjectWrite]) {
		t.Fatalf("only authorized roles should create projects: %+v", projects)
	}
	var sites []siteView
	expect(t, k.client.Do("GET", k.base+"/environments/"+base.environment+"/sites", nil), 200, "", "site list").JSON(t, &sites)
	if len(sites) != 1+len(grants[core.ProjectWrite]) {
		t.Fatalf("only authorized roles should create sites: %+v", sites)
	}
	rows := h.audit(k.tenant)
	if len(actions(rows, "site.verify")) != 1+len(grants[core.SiteVerify]) || len(actions(rows, "enrollment_code.create")) != 1+len(grants[core.AgentEnroll]) || len(actions(rows, "agent.revoke")) != 1 {
		t.Fatalf("unauthorized roles changed state: %+v", rows)
	}
}
