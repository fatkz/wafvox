package fleet_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/fleet"
)

func TestOwnershipProofFailuresLeaveSiteUnverified(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	project := k.project("web")
	environment := k.environment(project, "prod", "production")
	created := k.site(environment, "shop", "shop.example.com")
	want := created.Verification.DNSValue
	path := k.base + "/sites/" + created.ID + "/verify"
	other := k.site(environment, "blog", "blog.example.com")
	cases := []struct {
		name    string
		method  string
		prepare func()
	}{
		{"no record", "dns_txt", func() {}},
		{"wrong TXT value", "dns_txt", func() { h.proofs.publish(created.Verification.DNSName, "own_wrong", want+"x", "x"+want) }},
		{"another site's value", "dns_txt", func() { h.proofs.publish(created.Verification.DNSName, other.Verification.DNSValue) }},
		{"record under another name", "dns_txt", func() {
			h.proofs.publish(created.Verification.DNSName)
			h.proofs.publish("shop.example.com", want)
		}},
		{"resolver error", "dns_txt", func() {
			h.proofs.publish(created.Verification.DNSName, want)
			h.proofs.failLookup(errLookup)
		}},
		{"HTTP 404", "http_file", func() { h.proofs.serve(http.StatusNotFound, want, nil) }},
		{"HTTP 500 with correct body", "http_file", func() { h.proofs.serve(http.StatusInternalServerError, want, nil) }},
		{"HTTP redirect", "http_file", func() { h.proofs.serve(http.StatusFound, want, nil) }},
		{"mismatching body", "http_file", func() { h.proofs.serve(http.StatusOK, "own_wrong", nil) }},
		{"extra field in body", "http_file", func() { h.proofs.serve(http.StatusOK, want+" extra", nil) }},
		{"empty body", "http_file", func() { h.proofs.serve(http.StatusOK, "", nil) }},
		{"body exceeding the limit", "http_file", func() { h.proofs.serve(http.StatusOK, want+strings.Repeat("\n", 4097-len(want)), nil) }},
		{"connection error", "http_file", func() { h.proofs.serve(http.StatusOK, want, errors.New("could not connect")) }},
	}
	for _, tc := range cases {
		tc.prepare()
		expect(t, k.client.Do("POST", path, map[string]string{"method": tc.method}), 409, "OWNERSHIP_NOT_PROVEN", tc.name)
		if stored := k.lookup(created.ID); stored.Verified || stored.VerifiedAt != nil || stored.Verification.Method != "none" || stored.Verification.DNSValue != want {
			t.Fatalf("%s: failed proof changed the site: %+v", tc.name, stored)
		}
		expect(t, k.client.Do("POST", k.base+"/sites/"+created.ID+"/enrollment-codes", nil), 409, "SITE_NOT_VERIFIED", tc.name+": code for an unverified site")
	}
	if rows := actions(h.audit(k.tenant), "site.verify"); len(rows) != 0 {
		t.Fatalf("failed proof left an audit record: %+v", rows)
	}
	for name, body := range map[string]any{"unknown method": map[string]string{"method": "email"}, "missing method": map[string]string{}, "none method": map[string]string{"method": "none"}} {
		expect(t, k.client.Do("POST", path, body), 400, "METHOD_INVALID", name)
	}
	expect(t, k.client.Do("POST", path, map[string]string{"method": "http_file", "token": want}), 400, "JSON_INVALID", "token in body")
	names, urls := h.proofs.seen()
	for _, name := range names {
		if name != "_waf-challenge.shop.example.com" {
			t.Fatalf("unexpected name query: %v", names)
		}
	}
	for _, target := range urls {
		if target != "https://shop.example.com/.well-known/waf-challenge.txt" {
			t.Fatalf("unexpected address request: %v", urls)
		}
	}
	if len(names) != 5 || len(urls) != 8 {
		t.Fatalf("proof call counts: %d names, %d addresses", len(names), len(urls))
	}
	h.proofs.serve(http.StatusOK, "\n  "+want+"\r\n", nil)
	var verified siteView
	expect(t, k.client.Do("POST", path, map[string]string{"method": "http_file"}), 200, "", "verification by file").JSON(t, &verified)
	if !verified.Verified || verified.Verification.Method != "http_file" {
		t.Fatalf("file verification was not recorded: %+v", verified)
	}
	if stored := k.lookup(other.ID); stored.Verified {
		t.Fatalf("neighboring site was verified too: %+v", stored)
	}
	k.code(created.ID)
	h.proofs.serve(http.StatusNotFound, "", nil)
	expect(t, k.client.Do("POST", path, map[string]string{"method": "http_file"}), 409, "OWNERSHIP_NOT_PROVEN", "failed repeat on a verified site")
	if stored := k.lookup(created.ID); !stored.Verified || stored.Verification.Method != "http_file" || *stored.VerifiedAt != *verified.VerifiedAt {
		t.Fatalf("failed repeat changed the verification: %+v", stored)
	}
	if rows := actions(h.audit(k.tenant), "site.verify"); len(rows) != 1 || !strings.Contains(rows[0].Summary, "http_file") || strings.Contains(rows[0].Summary, want) {
		t.Fatalf("verification audit record: %+v", rows)
	}
}

func TestLocalDemoVerification(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	project := k.project("web")
	test := k.environment(project, "test", "test")
	staging := k.environment(project, "staging", "staging")
	production := k.environment(project, "prod", "production")
	demo := map[string]string{"method": "local_demo"}
	foreign := k.site(test, "shop", "shop.example.com")
	expect(t, k.client.Do("POST", k.base+"/sites/"+foreign.ID+"/verify", demo), 403, "DEMO_VERIFICATION_DISABLED", "name not in the demo list")
	lookalike := k.site(test, "sub", "x."+demoHost)
	expect(t, k.client.Do("POST", k.base+"/sites/"+lookalike.ID+"/verify", demo), 403, "DEMO_VERIFICATION_DISABLED", "subdomain of the demo name")
	live := k.site(production, "demo", demoHost)
	expect(t, k.client.Do("POST", k.base+"/sites/"+live.ID+"/verify", demo), 403, "DEMO_VERIFICATION_DISABLED", "demo in the production environment")
	for _, id := range []string{foreign.ID, lookalike.ID, live.ID} {
		if stored := k.lookup(id); stored.Verified || stored.Verification.Method != "none" {
			t.Fatalf("rejected demo verification changed the site: %+v", stored)
		}
	}
	for _, environment := range []string{test, staging} {
		local := k.site(environment, "demo", strings.ToUpper(demoHost))
		var verified siteView
		expect(t, k.client.Do("POST", k.base+"/sites/"+local.ID+"/verify", demo), 200, "", "demo verification").JSON(t, &verified)
		if !verified.Verified || verified.Verification.Method != "local_demo" {
			t.Fatalf("demo verification was not recorded: %+v", verified)
		}
		k.code(local.ID)
	}
	if names, urls := h.proofs.seen(); len(names) != 0 || len(urls) != 0 {
		t.Fatalf("demo verification made an external query: %v %v", names, urls)
	}
}

func TestLocalDemoNeedsDemoMode(t *testing.T) {
	h := setup(t, func(app *core.App, _ *fleet.Deps) { app.Config.Demo = false })
	k := h.tenant()
	environment := k.environment(k.project("web"), "test", "test")
	local := k.site(environment, "demo", demoHost)
	expect(t, k.client.Do("POST", k.base+"/sites/"+local.ID+"/verify", map[string]string{"method": "local_demo"}), 403, "DEMO_VERIFICATION_DISABLED", "while demo mode is off")
	if stored := k.lookup(local.ID); stored.Verified {
		t.Fatalf("site was verified while demo mode is off: %+v", stored)
	}
	k.verify(local)
}

func TestVerificationUnavailableWithoutBackends(t *testing.T) {
	h := setup(t, func(_ *core.App, deps *fleet.Deps) { deps.Resolver, deps.Fetch = nil, nil })
	k := h.tenant()
	environment := k.environment(k.project("web"), "test", "test")
	created := k.site(environment, "shop", "shop.example.com")
	for _, method := range []string{"dns_txt", "http_file"} {
		expect(t, k.client.Do("POST", k.base+"/sites/"+created.ID+"/verify", map[string]string{"method": method}), 503, "VERIFICATION_UNAVAILABLE", method)
	}
	if stored := k.lookup(created.ID); stored.Verified {
		t.Fatalf("site was verified without a backend: %+v", stored)
	}
}

func TestOriginURLValidation(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	environment := k.environment(k.project("web"), "test", "test")
	path := k.base + "/environments/" + environment + "/sites"
	accepted := map[string]string{
		"https://origin.internal:8443": "https://origin.internal:8443",
		"https://10.0.5.7":             "https://10.0.5.7",
		"https://192.168.1.20:9443":    "https://192.168.1.20:9443",
		"https://origin":               "https://origin",
		"https://[fd12:3456::7]:9443":  "https://[fd12:3456::7]:9443",
		"HTTPS://Origin.Internal:0443": "https://origin.internal:443",
		"https://203.0.113.9":          "https://203.0.113.9",
		"http://origin.internal":       "http://origin.internal",
		"http://origin.internal:8443":  "http://origin.internal:8443",
		"http://10.0.5.7:8080":         "http://10.0.5.7:8080",
		"HTTP://App:080":               "http://app:80",
		"http://[fd12:3456::7]:8080":   "http://[fd12:3456::7]:8080",
	}
	for raw, want := range accepted {
		body := siteBody(coretest.Unique("accept"), coretest.Unique("accept")+".example.com")
		body["origin_url"] = raw
		var created siteView
		expect(t, k.client.Do("POST", path, body), 201, "", "valid origin "+raw).JSON(t, &created)
		if created.OriginURL != want {
			t.Fatalf("origin address was stored as %q, expected %q", created.OriginURL, want)
		}
	}
	rejected := []string{
		"http://203.0.113.9", "http://203.0.113.9:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "http://169.254.169.254", "http://localhost:8080", "http://origin.internal/path", "http://user@origin.internal",
		"ftp://origin.internal", "origin.internal", "//origin.internal", "https:origin.internal",
		"https://origin.internal/", "https://origin.internal/path", "https://origin.internal:8443/path", "https://origin.internal/..%2f",
		"https://origin.internal?x=1", "https://origin.internal?", "https://origin.internal#fragment", "https://origin.internal#",
		"https://user:password@origin.internal", "https://user@origin.internal", "https://@origin.internal",
		"https://127.0.0.1", "https://127.0.0.1:8443", "https://127.8.9.10", "https://[::1]", "https://[::1]:8443", "https://[::ffff:127.0.0.1]", "https://[::ffff:7f00:1]",
		"https://169.254.169.254", "https://169.254.169.254:443", "https://[fd00:ec2::254]", "https://[::ffff:169.254.169.254]", "https://[64:ff9b::a9fe:a9fe]",
		"https://169.254.10.10", "https://[fe80::1]", "https://[fe80::1%25eth0]",
		"https://0.0.0.0", "https://[::]", "https://224.0.0.1", "https://239.1.2.3", "https://[ff02::1]", "https://255.255.255.255",
		"https://localhost", "https://localhost:8443", "https://LOCALHOST", "https://app.localhost", "https://localhost.",
		"https://2130706433", "https://0x7f000001", "https://0x7f.0.0.1", "https://127.1", "https://0177.0.0.1.",
		"https://origin.internal:0", "https://origin.internal:65536", "https://origin.internal:99999", "https://origin.internal:", "https://origin.internal:80a", "https://origin.internal:-1",
		"https://", "https://:8443", "https://ori gin.internal", "https://ori_gin.internal", "https://*.internal", "https://-origin.internal", "https://origin..internal",
		"https://orígen.internal", "https://origin.internal\\@127.0.0.1", "https://[origin.internal]", "https://[127.0.0.1]", "",
		"https://" + strings.Repeat("a", 64) + ".internal", "https://" + strings.Repeat("a.", 1100) + "internal",
	}
	for _, raw := range rejected {
		body := siteBody("reject", "reject.example.com")
		body["origin_url"] = raw
		expect(t, k.client.Do("POST", path, body), 400, "ORIGIN_URL_INVALID", "invalid origin "+raw)
	}
	missing := siteBody("reject", "reject.example.com")
	delete(missing, "origin_url")
	expect(t, k.client.Do("POST", path, missing), 400, "ORIGIN_URL_INVALID", "missing origin")
	var listed []siteView
	expect(t, k.client.Do("GET", path, nil), 200, "", "site list").JSON(t, &listed)
	if len(listed) != len(accepted) {
		t.Fatalf("sites were created from rejected origins: %d sites", len(listed))
	}
	if names, urls := h.proofs.seen(); len(names) != 0 || len(urls) != 0 {
		t.Fatalf("an external query was made while validating the origin address: %v %v", names, urls)
	}
}

func TestSiteInputValidationAndConflicts(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	project := k.project("web")
	environment := k.environment(project, "test", "test")
	path := k.base + "/environments/" + environment + "/sites"
	hostnames := []string{
		"*.example.com", "*", "192.0.2.7", "2001:db8::1", "[2001:db8::1]", "exa_mple.com", "example.com.", ".example.com", "-evil.example.com", "evil-.example.com",
		"a..example.com", "", " shop.example.com", "shop.example.com/path", "shop.example.com:443", "https://shop.example.com", "shép.example.com", "shop.example.123", "shop.0x1f",
		strings.Repeat("a", 64) + ".example.com", strings.Repeat("abcdefgh.", 28) + "com",
	}
	for _, hostname := range hostnames {
		expect(t, k.client.Do("POST", path, siteBody("reject", hostname)), 400, "HOSTNAME_INVALID", "invalid name "+hostname)
	}
	bodies := map[string]struct {
		change func(body map[string]any)
		code   string
	}{
		"missing name":         {func(body map[string]any) { delete(body, "name") }, "NAME_INVALID"},
		"uppercase name":       {func(body map[string]any) { body["name"] = "Shop" }, "NAME_INVALID"},
		"long name":            {func(body map[string]any) { body["name"] = strings.Repeat("a", 40) }, "NAME_INVALID"},
		"missing domain":       {func(body map[string]any) { delete(body, "hostname") }, "HOSTNAME_INVALID"},
		"missing profile":      {func(body map[string]any) { delete(body, "profile") }, "PROFILE_INVALID"},
		"unknown profile":      {func(body map[string]any) { body["profile"] = "haproxy" }, "PROFILE_INVALID"},
		"IP hostname":          {func(body map[string]any) { body["origin_server_name"] = "10.0.0.1" }, "ORIGIN_SERVER_NAME_INVALID"},
		"wildcard hostname":    {func(body map[string]any) { body["origin_server_name"] = "*.internal" }, "ORIGIN_SERVER_NAME_INVALID"},
		"organization in body": {func(body map[string]any) { body["org_id"] = k.tenant.OrgID }, "JSON_INVALID"},
		"token in body":        {func(body map[string]any) { body["ownership_token"] = "own_chosen" }, "JSON_INVALID"},
		"verified in body":     {func(body map[string]any) { body["verified_at"] = "2026-01-01T00:00:00Z" }, "JSON_INVALID"},
	}
	for name, tc := range bodies {
		body := map[string]any{"name": "reject", "hostname": "reject.example.com", "profile": "inline", "origin_url": origin}
		tc.change(body)
		expect(t, k.client.Do("POST", path, body), 400, tc.code, name)
	}
	var created siteView
	body := map[string]any{"name": "shop", "hostname": "Shop.Example.COM", "profile": "nginx", "origin_url": origin, "origin_server_name": "Origin.Example.com"}
	expect(t, k.client.Do("POST", path, body), 201, "", "site creation").JSON(t, &created)
	if created.Hostname != "shop.example.com" || created.Profile != "nginx" || created.OriginServerName != "origin.example.com" || created.Verification.DNSName != "_waf-challenge.shop.example.com" {
		t.Fatalf("site fields: %+v", created)
	}
	h.clock.Advance(time.Second)
	expect(t, k.client.Do("POST", path, siteBody("shop-2", "shop.example.com")), 409, "SITE_EXISTS", "same domain in the same environment")
	expect(t, k.client.Do("POST", path, siteBody("shop-2", "SHOP.example.com")), 409, "SITE_EXISTS", "same domain in uppercase")
	expect(t, k.client.Do("POST", path, siteBody("shop", "other.example.com")), 409, "SITE_NAME_EXISTS", "same site name in the same environment")
	staging := k.environment(project, "staging", "staging")
	twin := k.site(staging, "shop", "shop.example.com")
	if twin.ID == created.ID || twin.Verification.DNSValue == created.Verification.DNSValue {
		t.Fatalf("site in the second environment did not get a separate token: %+v", twin)
	}
	for _, profile := range []string{"inline", "apache", "adapter"} {
		body := siteBody(profile, profile+".example.com")
		body["profile"] = profile
		expect(t, k.client.Do("POST", path, body), 201, "", "profile "+profile)
	}
	var listed []siteView
	expect(t, k.client.Do("GET", path, nil), 200, "", "site list").JSON(t, &listed)
	if len(listed) != 4 || listed[0].ID != created.ID {
		t.Fatalf("environment's site list: %+v", listed)
	}
	if rows := actions(h.audit(k.tenant), "site.create"); len(rows) != 5 {
		t.Fatalf("site audit record count: %d", len(rows))
	}
	for _, row := range h.audit(k.tenant) {
		if strings.Contains(row.Summary, "own_") {
			t.Fatalf("audit summary contains the ownership token: %+v", row)
		}
	}
}

func TestProjectAndEnvironmentValidation(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	for name, body := range map[string]any{"missing name": map[string]string{}, "empty name": map[string]string{"name": "  "}, "long name": map[string]string{"name": strings.Repeat("a", 81)}, "name with line break": map[string]string{"name": "web\nsite"}} {
		expect(t, k.client.Do("POST", k.base+"/projects", body), 400, "NAME_INVALID", name)
	}
	expect(t, k.client.Do("POST", k.base+"/projects", map[string]string{"name": "web", "org_id": k.tenant.OrgID}), 400, "JSON_INVALID", "organization in body")
	var trimmed named
	expect(t, k.client.Do("POST", k.base+"/projects", map[string]string{"name": "  Web Shop  "}), 201, "", "project name with spaces").JSON(t, &trimmed)
	project := trimmed.ID
	expect(t, k.client.Do("POST", k.base+"/projects", map[string]string{"name": "Web Shop"}), 409, "PROJECT_EXISTS", "project with the same name")
	var projects []named
	expect(t, k.client.Do("GET", k.base+"/projects", nil), 200, "", "project list").JSON(t, &projects)
	if len(projects) != 1 || projects[0].ID != project || projects[0].Name != "Web Shop" {
		t.Fatalf("project list: %+v", projects)
	}
	path := k.base + "/projects/" + project + "/environments"
	cases := map[string]struct {
		body any
		code string
	}{
		"missing name":     {map[string]string{"kind": "test"}, "NAME_INVALID"},
		"uppercase name":   {map[string]string{"name": "Test", "kind": "test"}, "NAME_INVALID"},
		"name with spaces": {map[string]string{"name": "pre production", "kind": "test"}, "NAME_INVALID"},
		"missing type":     {map[string]string{"name": "test"}, "KIND_INVALID"},
		"unknown type":     {map[string]string{"name": "test", "kind": "development"}, "KIND_INVALID"},
		"project in body":  {map[string]string{"name": "test", "kind": "test", "project_id": project}, "JSON_INVALID"},
	}
	for name, tc := range cases {
		expect(t, k.client.Do("POST", path, tc.body), 400, tc.code, name)
	}
	first := k.environment(project, "test", "test")
	expect(t, k.client.Do("POST", path, map[string]string{"name": "test", "kind": "staging"}), 409, "ENVIRONMENT_EXISTS", "environment with the same name")
	h.clock.Advance(time.Second)
	second := k.environment(project, "live", "production")
	h.clock.Advance(time.Second)
	third := k.environment(project, "pre-production-2", "staging")
	sibling := k.project("api")
	k.environment(sibling, "test", "test")
	var environments []named
	expect(t, k.client.Do("GET", path, nil), 200, "", "environment list").JSON(t, &environments)
	if len(environments) != 3 || environments[0].ID != first || environments[1].ID != second || environments[2].ID != third || environments[1].Kind != "production" {
		t.Fatalf("environment list: %+v", environments)
	}
	unknown := "00000000-0000-4000-8000-000000000000"
	expect(t, k.client.Do("GET", k.base+"/projects/"+unknown+"/environments", nil), 404, "PROJECT_UNKNOWN", "unknown project")
	expect(t, k.client.Do("GET", k.base+"/projects/invalid/environments", nil), 404, "PROJECT_UNKNOWN", "invalid project ID")
	expect(t, k.client.Do("POST", k.base+"/projects/"+unknown+"/environments", map[string]string{"name": "test", "kind": "test"}), 404, "PROJECT_UNKNOWN", "environment in an unknown project")
	expect(t, k.client.Do("GET", k.base+"/environments/"+unknown+"/sites", nil), 404, "ENVIRONMENT_UNKNOWN", "unknown environment")
	expect(t, k.client.Do("POST", k.base+"/environments/"+unknown+"/sites", siteBody("shop", "shop.example.com")), 404, "ENVIRONMENT_UNKNOWN", "site in an unknown environment")
	expect(t, k.client.Do("GET", k.base+"/sites/"+unknown, nil), 404, "SITE_UNKNOWN", "unknown site")
	expect(t, k.client.Do("GET", k.base+"/sites/invalid", nil), 404, "SITE_UNKNOWN", "invalid site ID")
	expect(t, k.client.Do("POST", k.base+"/sites/"+unknown+"/verify", map[string]string{"method": "dns_txt"}), 404, "SITE_UNKNOWN", "verifying an unknown site")
	expect(t, k.client.Do("POST", k.base+"/sites/"+unknown+"/enrollment-codes", nil), 404, "SITE_UNKNOWN", "code for an unknown site")
	if rows := h.audit(k.tenant); len(actions(rows, "project.create")) != 2 || len(actions(rows, "environment.create")) != 4 {
		t.Fatalf("project and environment audit records: %+v", rows)
	}
}
