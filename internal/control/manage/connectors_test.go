package manage_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/waf"
)

func TestCreateConnectorStoresDraftVersionOne(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	body := k.cloudflare("cf-main")
	body["region"], body["agent_group"] = "eu-central", "edge-1"
	got := expect(t, k.owner.Do("POST", api+"/connectors", body), 201, "", "create connector")
	if got.Header.Get("ETag") != `"1"` {
		t.Fatalf("create response must carry the version tag: %q", got.Header.Get("ETag"))
	}
	var created connectorView
	got.JSON(t, &created)
	if !core.UUID.MatchString(created.ID) || created.SiteID != k.site.SiteID || created.EnvironmentID != k.site.EnvironmentID || created.Environment != "test" {
		t.Fatalf("connector identifiers are wrong: %+v", created)
	}
	if created.Slug != "cf-main" || created.Provider != "cloudflare" || created.Name != "Cloudflare / test" || created.Region != "eu-central" || created.AgentGroup != "edge-1" {
		t.Fatalf("connector fields are wrong: %+v", created)
	}
	if created.State != "draft" || created.Health != "unknown" || created.LatestVersion != 1 || created.ActiveVersion != nil || created.ActiveMode != nil || created.Mode != "dry_run" {
		t.Fatalf("a new connector must be a draft in dry_run: %+v", created)
	}
	if created.Scope != (waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}) {
		t.Fatalf("scope was not stored: %+v", created.Scope)
	}
	if len(created.Settings) != 5 || created.Settings["token_ref"] != secretRef || created.Settings["list_id"] != "list-0001" || string(created.Template) != "null" {
		t.Fatalf("settings must carry only identifiers and the vault reference: %+v %s", created.Settings, created.Template)
	}
	defaults := automationView{Severity: "HIGH", WindowSeconds: 120, Threshold: 5, DistinctSignals: 1, TTLSeconds: 600, MaxNewPerMinute: 10, Exceptions: []string{}}
	if !reflect.DeepEqual(created.Automation, defaults) {
		t.Fatalf("automation defaults are wrong: %+v", created.Automation)
	}
	if created.VerifiedPermissions == nil || len(created.VerifiedPermissions) != 0 || created.LastTestAt != nil || created.Quota != nil || created.ScopeOK != nil || created.TestedVersion != nil {
		t.Fatalf("an untested connector must not show verified permissions: %+v", created)
	}
	if len(created.Versions) != 1 || created.CreatedBy != k.tenant.UserID {
		t.Fatalf("expected a single version: %+v", created)
	}
	first := created.Versions[0]
	if first.Version != 1 || first.Status != "draft" || first.Mode != "dry_run" || first.CreatedBy != k.tenant.UserID || first.TestedAt != nil || first.Report != nil || first.Settings["token_ref"] != secretRef {
		t.Fatalf("the first version must be a draft: %+v", first)
	}
	row := h.only(k.tenant, "connector.create")
	fields := row.fields(t)
	if row.TargetType != "connector" || row.TargetID != created.ID || row.ActorID != k.tenant.UserID || fields["provider"] != "cloudflare" || fields["version"] != float64(1) || fields["site_id"] != k.site.SiteID || fields["state"] != "draft" {
		t.Fatalf("audit row must carry identifiers and the version: %+v", row)
	}
	for _, hidden := range []string{"acc-0001", "list-0001", secretRef} {
		if strings.Contains(row.Summary, hidden) {
			t.Fatalf("audit summary must not carry setting values: %s", row.Summary)
		}
	}
	single := expect(t, k.owner.Do("GET", api+"/connectors/"+created.ID, nil), 200, "", "read connector")
	var read connectorView
	single.JSON(t, &read)
	if single.Header.Get("ETag") != `"1"` || !reflect.DeepEqual(read, created) {
		t.Fatalf("the connector read must equal the one created: %+v", read)
	}
	if bySite := k.listed("?site_id=" + k.site.SiteID); len(bySite) != 1 || bySite[0].ID != created.ID || len(bySite[0].Versions) != 1 {
		t.Fatalf("site list must include the connector: %+v", bySite)
	}
	if all := k.listed(""); len(all) != 1 || all[0].ID != created.ID {
		t.Fatalf("organization list must include the connector: %+v", all)
	}
	expect(t, k.owner.Do("GET", api+"/connectors?limit=0", nil), 400, "LIMIT_INVALID", "invalid limit")
	if h.count(k.tenant, "agent_commands") != 0 {
		t.Fatalf("creating a draft must not send a command to the agent")
	}
}

func TestCreateConnectorValidation(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	settings := func(change func(map[string]any)) func(map[string]any) {
		return func(body map[string]any) { change(body["settings"].(map[string]any)) }
	}
	scope := func(key, value string) func(map[string]any) {
		return func(body map[string]any) { body["scope"].(map[string]string)[key] = value }
	}
	cases := []struct {
		name   string
		change func(map[string]any)
		status int
		code   string
	}{
		{"provider outside the catalogue", func(b map[string]any) { b["provider"] = "unknown_waf" }, 400, "PROVIDER_UNKNOWN"},
		{"missing provider", func(b map[string]any) { delete(b, "provider") }, 400, "PROVIDER_UNKNOWN"},
		{"missing setting", settings(func(s map[string]any) { delete(s, "rule_id") }), 400, "CONNECTOR_INVALID"},
		{"extra setting", settings(func(s map[string]any) { s["extra_id"] = "x" }), 400, "CONNECTOR_INVALID"},
		{"non-text setting", settings(func(s map[string]any) { s["zone_id"] = 5 }), 400, "CONNECTOR_INVALID"},
		{"empty setting", settings(func(s map[string]any) { s["zone_id"] = "" }), 400, "CONNECTOR_INVALID"},
		{"setting with a line break", settings(func(s map[string]any) { s["zone_id"] = "a\nb" }), 400, "CONNECTOR_INVALID"},
		{"missing settings", func(b map[string]any) { delete(b, "settings") }, 400, "CONNECTOR_INVALID"},
		{"different host", scope("host", "other.example.com"), 400, "CONNECTOR_INVALID"},
		{"invalid method", scope("method", "FETCH"), 400, "CONNECTOR_INVALID"},
		{"invalid path", scope("path", "search"), 400, "CONNECTOR_INVALID"},
		{"invalid environment", scope("environment", "T"), 400, "CONNECTOR_INVALID"},
		{"missing scope", func(b map[string]any) { delete(b, "scope") }, 400, "CONNECTOR_INVALID"},
		{"invalid slug", func(b map[string]any) { b["slug"] = "A" }, 400, "CONNECTOR_INVALID"},
		{"missing slug", func(b map[string]any) { delete(b, "slug") }, 400, "CONNECTOR_INVALID"},
		{"invalid mode", func(b map[string]any) { b["mode"] = "shadow" }, 400, "CONNECTOR_INVALID"},
		{"empty name", func(b map[string]any) { b["name"] = "" }, 400, "CONNECTOR_INVALID"},
		{"name with a line break", func(b map[string]any) { b["name"] = "a\nb" }, 400, "CONNECTOR_INVALID"},
		{"long region", func(b map[string]any) { b["region"] = strings.Repeat("a", 65) }, 400, "CONNECTOR_INVALID"},
		{"template on a catalogue provider", func(b map[string]any) { b["template"] = map[string]any{"version": 1} }, 400, "CONNECTOR_INVALID"},
		{"unknown site", func(b map[string]any) { b["site_id"] = unknownID }, 404, "SITE_UNKNOWN"},
		{"malformed site id", func(b map[string]any) { b["site_id"] = "site" }, 404, "SITE_UNKNOWN"},
		{"unknown field", func(b map[string]any) { b["org_id"] = unknownID }, 400, "JSON_INVALID"},
	}
	audited := h.count(k.tenant, "audit_log")
	for _, c := range cases {
		body := k.cloudflare("cf-main")
		c.change(body)
		got := expect(t, k.owner.Do("POST", api+"/connectors", body), c.status, c.code, c.name)
		if c.code == "CONNECTOR_INVALID" && problemOf(t, got).Detail == "" {
			t.Fatalf("%s: expected a detail message: %s", c.name, got.Body)
		}
	}
	if h.count(k.tenant, "connectors") != 0 || h.count(k.tenant, "connector_versions") != 0 || h.count(k.tenant, "audit_log") != audited {
		t.Fatalf("rejected requests must leave no rows")
	}
	k.create(k.cloudflare("cf-main"))
	expect(t, k.owner.Do("POST", api+"/connectors", k.cloudflare("cf-main")), 409, "SLUG_TAKEN", "same slug on the same site")
	other := k.sibling("api.example.com")
	body := other.cloudflare("cf-main")
	if created := other.create(body); created.SiteID != other.site.SiteID || created.Scope.Host != "api.example.com" {
		t.Fatalf("the same slug must be usable on another site: %+v", created)
	}
	if listed := k.listed("?site_id=" + k.site.SiteID); len(listed) != 1 {
		t.Fatalf("site filter must return only the connectors of that site: %+v", listed)
	}
	if listed := k.listed(""); len(listed) != 2 {
		t.Fatalf("organization list must include two connectors: %+v", listed)
	}
}

func customBody(k *kit, slug string) map[string]any {
	scope := k.scope()
	return map[string]any{
		"site_id":  k.site.SiteID,
		"slug":     slug,
		"provider": "custom_rest",
		"name":     "Custom WAF / test",
		"scope":    scope,
		"settings": map[string]any{"base_url": "https://waf.example.invalid", "auth_ref": "agent://secret/custom-waf-demo", "timeout_ms": "2000"},
		"template": map[string]any{
			"version":          json.Number("1"),
			"connector":        "custom_rest",
			"name":             "Custom WAF / test",
			"base_url":         "https://waf.example.invalid",
			"mode":             "dry_run",
			"auth":             map[string]any{"type": "bearer", "secret_ref": "agent://secret/custom-waf-demo"},
			"scope":            scope,
			"timeout_ms":       json.Number("2000"),
			"max_attempts":     json.Number("3"),
			"max_ttl_seconds":  json.Number("600"),
			"follow_redirects": false,
			"operations": map[string]any{
				"ban":    map[string]any{"method": "POST", "path": "/api/v1/restrictions", "headers": map[string]any{"Idempotency-Key": "{operation_id}"}, "body": map[string]any{"address": "{ip}", "host": "{host}", "method": "{method}", "path": "{path}", "ttl_seconds": "{remaining_seconds}", "expires_at": "{expires_at}", "reason_code": "{reason_code}", "external_id": "{action_id}"}, "accept": []any{json.Number("201"), json.Number("202")}, "remote_id_pointer": "/data/id"},
				"status": map[string]any{"method": "GET", "path": "/api/v1/restrictions/{remote_id}", "accept": []any{json.Number("200")}, "state_pointer": "/data/state", "active": []any{"active"}, "removed": []any{"revoked", "expired"}},
				"unban":  map[string]any{"method": "DELETE", "path": "/api/v1/restrictions/{remote_id}", "headers": map[string]any{"Idempotency-Key": "{operation_id}"}, "accept": []any{json.Number("200"), json.Number("202"), json.Number("204")}},
			},
		},
	}
}

func TestCustomConnectorKeepsTemplateAndFreeSettings(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	created := k.create(customBody(k, "custom-waf"))
	var template map[string]any
	if err := json.Unmarshal(created.Template, &template); err != nil || template["version"] != float64(1) || template["operations"] == nil {
		t.Fatalf("template must be stored and returned: %s", created.Template)
	}
	if created.Provider != "custom_rest" || created.Settings["base_url"] != "https://waf.example.invalid" || created.Settings["auth_ref"] != "agent://secret/custom-waf-demo" {
		t.Fatalf("custom connector settings must be free-form: %+v", created.Settings)
	}
	k.probe(created.ID, 1)
	var sent struct {
		Config waf.Config `json:"config"`
	}
	if err := json.Unmarshal(agent.last("connector.test").Payload, &sent); err != nil {
		t.Fatal(err)
	}
	var carried map[string]any
	if err := json.Unmarshal(sent.Config.Template, &carried); err != nil || !reflect.DeepEqual(carried, template) {
		t.Fatalf("template must reach the agent as raw JSON: %s", sent.Config.Template)
	}
	if sent.Config.Provider != "custom_rest" || sent.Config.ID != "custom-waf" || sent.Config.Validate() != nil {
		t.Fatalf("the configuration sent must be valid: %+v", sent.Config)
	}
	cleared := k.patch(created.ID, 1, map[string]any{"template": nil})
	if string(cleared.Template) != "null" || string(cleared.version(t, 1).Template) == "null" {
		t.Fatalf("a null template must be removed only in the new version: %s / %s", cleared.Template, cleared.version(t, 1).Template)
	}
	for name, change := range map[string]func(map[string]any){
		"non-object template":   func(b map[string]any) { b["template"] = []int{1} },
		"uppercase setting key": func(b map[string]any) { b["settings"].(map[string]any)["BaseURL"] = "x" },
		"too many settings": func(b map[string]any) {
			for index := range 33 {
				b["settings"].(map[string]any)[fmt.Sprintf("field_%d", index)] = "x"
			}
		},
	} {
		body := customBody(k, "custom-two")
		change(body)
		expect(t, k.owner.Do("POST", api+"/connectors", body), 400, "CONNECTOR_INVALID", name)
	}
}

func TestPatchRequiresCurrentVersionAndKeepsActiveVersionServing(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	active := k.live("cf-main")
	path := api + "/connectors/" + active.ID
	next := map[string]any{"mode": "live", "settings": map[string]any{"account_id": "acc-0001", "zone_id": "zone-0001", "list_id": "list-0002", "rule_id": "rule-0001", "token_ref": secretRef}}
	before := h.count(k.tenant, "audit_log")
	expect(t, k.owner.Do("PATCH", path, next), 412, "VERSION_MISMATCH", "update without If-Match")
	expect(t, match(k.owner, 2).Do("PATCH", path, next), 412, "VERSION_MISMATCH", "update with a future version")
	expect(t, match(k.owner, 0).Do("PATCH", path, next), 412, "VERSION_MISMATCH", "update with version zero")
	expect(t, with(k.owner, "If-Match", "*").Do("PATCH", path, next), 412, "VERSION_MISMATCH", "update with a star")
	expect(t, with(k.owner, "If-Match", `"one"`).Do("PATCH", path, next), 412, "VERSION_MISMATCH", "update with a non-numeric version")
	if h.count(k.tenant, "audit_log") != before || k.view(active.ID).LatestVersion != 1 {
		t.Fatalf("a rejected update must not create a version")
	}
	got := expect(t, match(k.owner, 1).Do("PATCH", path, next), 200, "", "update with the current version")
	if got.Header.Get("ETag") != `"2"` {
		t.Fatalf("update must return the new version tag: %q", got.Header.Get("ETag"))
	}
	var updated connectorView
	got.JSON(t, &updated)
	if updated.LatestVersion != 2 || updated.ActiveVersion == nil || *updated.ActiveVersion != 1 || updated.State != "active" || updated.Mode != "live" || updated.ActiveMode == nil || *updated.ActiveMode != "dry_run" {
		t.Fatalf("the new version must not be active, the previous version must keep serving: %+v", updated)
	}
	if updated.Settings["list_id"] != "list-0002" || updated.version(t, 1).Settings["list_id"] != "list-0001" || updated.version(t, 2).Status != "draft" || updated.version(t, 1).Status != "active" {
		t.Fatalf("versions must be stored separately: %+v", updated.Versions)
	}
	expect(t, match(k.owner, 1).Do("PATCH", path, next), 412, "VERSION_MISMATCH", "update with a stale version")
	if puts := agent.received("connector.put"); len(puts) != 1 {
		t.Fatalf("a draft version must not be sent to the agent: %d", len(puts))
	}
	row := h.only(k.tenant, "connector.update")
	fields := row.fields(t)
	if row.TargetID != active.ID || fields["previous_version"] != float64(1) || fields["version"] != float64(2) || fields["active_version"] != float64(1) || fields["mode"] != "live" || strings.Contains(row.Summary, "list-0002") {
		t.Fatalf("update audit must carry the previous and the new version: %+v", row)
	}
	body := map[string]int{"version": 2}
	expect(t, k.owner.Do("POST", path+"/activate", body), 409, "VERSION_NOT_TESTED", "activate an untested version")
	if tested := k.probe(active.ID, 2); tested.Status != "tested" || tested.Version != 2 {
		t.Fatalf("the second version must be tested: %+v", tested)
	}
	if waiting := k.view(active.ID); *waiting.ActiveVersion != 1 || waiting.version(t, 1).Status != "active" || waiting.version(t, 2).Status != "tested" {
		t.Fatalf("a test alone must not activate the version: %+v", waiting.Versions)
	}
	activated := k.activate(active.ID, 2)
	if *activated.ActiveVersion != 2 || *activated.ActiveMode != "live" || activated.version(t, 1).Status != "superseded" || activated.version(t, 2).Status != "active" || activated.State != "active" {
		t.Fatalf("activation must supersede the previous version: %+v", activated)
	}
	var put struct {
		Config waf.Config `json:"config"`
	}
	if err := json.Unmarshal(agent.last("connector.put").Payload, &put); err != nil || put.Config.Version != 2 || put.Config.Settings["list_id"] != "list-0002" || put.Config.Mode != "live" {
		t.Fatalf("agent must receive the configuration of the second version: %+v", put.Config)
	}
	rows := actions(h.audit(k.tenant), "connector.activate")
	if len(rows) != 2 || rows[1].fields(t)["previous_active_version"] != float64(1) || rows[1].fields(t)["active_version"] != float64(2) {
		t.Fatalf("activation audit must carry the previous and the new version: %+v", rows)
	}
	renamed := k.patch(active.ID, 2, map[string]any{"name": "Cloudflare / new name", "region": "eu-west"})
	if renamed.Name != "Cloudflare / new name" || renamed.Region != "eu-west" || renamed.LatestVersion != 3 || renamed.Mode != "live" || !reflect.DeepEqual(renamed.Settings, activated.Settings) || renamed.Scope != activated.Scope {
		t.Fatalf("omitted fields must carry over from the latest version: %+v", renamed)
	}
	expect(t, match(k.owner, 3).Do("PATCH", path, map[string]any{"slug": "other"}), 400, "JSON_INVALID", "change the slug")
	expect(t, match(k.owner, 3).Do("PATCH", path, map[string]any{"settings": map[string]any{"account_id": "acc-0001"}}), 400, "CONNECTOR_INVALID", "update with a missing setting")
	expect(t, match(k.owner, 3).Do("PATCH", path, map[string]any{"scope": map[string]string{"environment": "test", "host": "evil.example.com", "method": "GET", "path": "/search"}}), 400, "CONNECTOR_INVALID", "update with a different host")
	expect(t, match(k.owner, 3).Do("PATCH", api+"/connectors/"+unknownID, next), 404, "CONNECTOR_UNKNOWN", "update an unknown connector")
}

func TestConnectorTestProducesReadOnlyReport(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	created := k.create(k.cloudflare("cf-main"))
	tested := k.probe(created.ID, 1)
	if tested.ConnectorID != created.ID || tested.Slug != "cf-main" || tested.Version != 1 || tested.Status != "tested" || tested.Health != "ok" || tested.TestedAt == "" {
		t.Fatalf("test response is wrong: %+v", tested)
	}
	r := tested.Report
	if !r.Reachable || !r.Authorized || !reflect.DeepEqual(r.Granted, []string{"lists.read", "lists.write"}) || r.Missing == nil || len(r.Missing) != 0 || r.Plan != "enterprise" || r.Quota == nil || *r.Quota != (waf.Quota{Used: 3, Limit: 10000}) || !r.ScopeOK || r.ScopeIssues == nil {
		t.Fatalf("report must carry access, plan, quota and scope result: %+v", r)
	}
	if !r.Capabilities.Block || !r.Capabilities.Remove || !r.Capabilities.RouteScope || len(r.Capabilities.Limits) != 1 || len(r.Capabilities.Permissions) != 2 || r.CheckedAt.IsZero() {
		t.Fatalf("report must carry capabilities: %+v", r.Capabilities)
	}
	sent := agent.last("connector.test")
	if keys := sent.fields(t); len(keys) != 1 || keys["config"] == nil {
		t.Fatalf("test command must carry only the configuration: %s", sent.Payload)
	}
	var payload struct {
		Config waf.Config `json:"config"`
	}
	if err := json.Unmarshal(sent.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	want := waf.Config{ID: "cf-main", Version: 1, Provider: "cloudflare", Name: "Cloudflare / test", Mode: "dry_run", Scope: created.Scope, Settings: created.Settings}
	if !reflect.DeepEqual(payload.Config, want) {
		t.Fatalf("agent must receive the configuration of the version: %+v", payload.Config)
	}
	if len(agent.received("connector.put"))+len(agent.received("connector.remove")) != 0 {
		t.Fatalf("a test must be read-only, no write command may be sent")
	}
	seen := k.view(created.ID)
	first := seen.version(t, 1)
	if first.Status != "tested" || first.TestedAt == nil || first.TestedBy == nil || *first.TestedBy != k.tenant.UserID || first.Report == nil || !first.Report.Reachable {
		t.Fatalf("version must store the test result: %+v", first)
	}
	if !reflect.DeepEqual(seen.VerifiedPermissions, r.Granted) || len(seen.MissingPermissions) != 0 || seen.Plan != "enterprise" || seen.Quota == nil || seen.Quota.Limit != 10000 || seen.ScopeOK == nil || !*seen.ScopeOK || seen.TestedVersion == nil || *seen.TestedVersion != 1 || seen.LastTestAt == nil || seen.Health != "ok" || seen.State != "draft" {
		t.Fatalf("view must carry the verified permissions of the last test: %+v", seen)
	}
	row := h.only(k.tenant, "connector.test")
	fields := row.fields(t)
	if row.TargetID != created.ID || fields["version"] != float64(1) || fields["previous_status"] != "draft" || fields["status"] != "tested" || fields["health"] != "ok" || fields["granted"] != float64(2) || fields["missing"] != float64(0) || strings.Contains(row.Summary, "lists.read") {
		t.Fatalf("test audit must carry status and counts: %+v", row)
	}
	expect(t, k.owner.Do("POST", api+"/connectors/"+created.ID+"/test", nil), 200, "", "a test without a body tests the latest version")
	expect(t, k.owner.Do("POST", api+"/connectors/"+created.ID+"/test", map[string]int{"version": 7}), 404, "VERSION_UNKNOWN", "test an unknown version")
	expect(t, k.owner.Do("POST", api+"/connectors/"+created.ID+"/test", map[string]int{"version": 0}), 400, "VERSION_INVALID", "invalid version number")
	agent.reports(func(r *waf.Report) {
		r.Authorized, r.ScopeOK, r.Granted, r.Missing = false, false, []string{}, []string{"lists.write"}
	})
	if denied := k.probe(created.ID, 1); denied.Status != "failed" || denied.Health != "failing" || !reflect.DeepEqual(denied.Report.Missing, []string{"lists.write"}) {
		t.Fatalf("an unauthorized test must be failed: %+v", denied)
	}
	if after := k.view(created.ID); after.Health != "failing" || !reflect.DeepEqual(after.MissingPermissions, []string{"lists.write"}) || after.version(t, 1).Status != "failed" {
		t.Fatalf("a failed test must show in the view: %+v", after)
	}
	agent.reports(func(r *waf.Report) {
		r.ScopeOK, r.ScopeIssues = false, []waf.Limit{{Code: "RULE_NOT_BOUND", Detail: "Rule is not bound to the list"}}
	})
	if unproven := k.probe(created.ID, 1); unproven.Status != "tested" || unproven.Health != "degraded" || len(unproven.Report.ScopeIssues) != 1 || unproven.Report.ScopeIssues[0].Code != "RULE_NOT_BOUND" {
		t.Fatalf("a test with unproven scope must be degraded: %+v", unproven)
	}
	agent.reports(func(r *waf.Report) { r.Reachable, r.Authorized, r.ScopeOK = false, false, false })
	if down := k.probe(created.ID, 1); down.Status != "failed" || down.Health != "failing" {
		t.Fatalf("an unreachable provider must be failing: %+v", down)
	}
	agent.on("connector.test", func(o order) answer { return answer{ID: o.ID, OK: true, Result: map[string]any{"oops": true}} })
	audited := h.count(k.tenant, "audit_log")
	expect(t, k.owner.Do("POST", api+"/connectors/"+created.ID+"/test", nil), 502, "AGENT_RESULT_INVALID", "agent answer without a report")
	agent.failing("connector.test", "SECRET_MISSING")
	expect(t, k.owner.Do("POST", api+"/connectors/"+created.ID+"/test", nil), 502, "SECRET_MISSING", "agent failure")
	if h.count(k.tenant, "audit_log") != audited || k.view(created.ID).version(t, 1).Status != "failed" {
		t.Fatalf("an agent failure must not change status or write an audit row")
	}
}

func TestActiveVersionKeepsStatusWhenRetested(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	active := k.live("cf-main")
	k.patch(active.ID, 1, map[string]any{"region": "eu-west"})
	agent.reports(func(r *waf.Report) { r.Authorized, r.Missing = false, []string{"lists.write"} })
	if draft := k.probe(active.ID, 2); draft.Status != "failed" || draft.Health != "ok" {
		t.Fatalf("testing a draft version must not change the health of the serving version: %+v", draft)
	}
	retested := k.probe(active.ID, 1)
	if retested.Status != "active" || retested.Health != "failing" {
		t.Fatalf("a retested active version must stay active and health must be updated: %+v", retested)
	}
	if seen := k.view(active.ID); seen.State != "active" || *seen.ActiveVersion != 1 || seen.version(t, 1).Status != "active" || seen.Health != "failing" {
		t.Fatalf("view is wrong: %+v", seen)
	}
}

func TestLiveModeRequiresProvenScope(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	body := k.cloudflare("cf-live")
	body["mode"] = "live"
	body["automation"] = map[string]any{"enabled": true, "max_new_per_minute": 4, "exceptions": []string{"198.51.100.0/24"}}
	created := k.create(body)
	path := api + "/connectors/" + created.ID + "/activate"
	version := map[string]int{"version": 1}
	expect(t, k.owner.Do("POST", path, version), 409, "VERSION_NOT_TESTED", "untested live version")
	agent.reports(func(r *waf.Report) {
		r.ScopeOK, r.ScopeIssues = false, []waf.Limit{{Code: "ROUTE_SCOPE_NOT_SUPPORTED", Detail: "Route scope cannot be expressed"}}
	})
	if tested := k.probe(created.ID, 1); tested.Status != "tested" || tested.Health != "degraded" {
		t.Fatalf("a version with unproven scope must be tested and degraded: %+v", tested)
	}
	audited := h.count(k.tenant, "audit_log")
	expect(t, k.owner.Do("POST", path, version), 409, "SCOPE_NOT_PROVEN", "live version with unproven scope")
	if len(agent.received("connector.put")) != 0 || h.count(k.tenant, "audit_log") != audited {
		t.Fatalf("a rejected activation must not reach the agent")
	}
	if seen := k.view(created.ID); seen.State != "draft" || seen.ActiveVersion != nil {
		t.Fatalf("external automation must stay passive: %+v", seen)
	}
	dry := k.create(k.cloudflare("cf-dry"))
	k.probe(dry.ID, 1)
	if passive := k.activate(dry.ID, 1); passive.State != "active" || passive.ActiveMode == nil || *passive.ActiveMode != "dry_run" {
		t.Fatalf("a dry_run version must activate without scope proof: %+v", passive)
	}
	agent.reports(nil)
	k.probe(created.ID, 1)
	activated := k.activate(created.ID, 1)
	if activated.State != "active" || *activated.ActiveMode != "live" || *activated.ActiveVersion != 1 {
		t.Fatalf("a live version with proven scope must activate: %+v", activated)
	}
	sent := agent.last("connector.put").fields(t)
	automation, _ := sent["automation"].(map[string]any)
	if len(sent) != 2 || sent["config"] == nil || automation["enabled"] != true || automation["max_new_per_minute"] != float64(4) || !reflect.DeepEqual(automation["exceptions"], []any{"198.51.100.0/24"}) || automation["severity"] != "HIGH" || automation["window_seconds"] != float64(120) || automation["threshold"] != float64(5) || automation["distinct_signals"] != float64(1) || automation["ttl_seconds"] != float64(600) {
		t.Fatalf("activation command must carry the configuration and all automation fields: %+v", sent)
	}
	expect(t, k.owner.Do("POST", path, version), 409, "VERSION_NOT_TESTED", "already active version")
	expect(t, k.owner.Do("POST", path, map[string]int{}), 400, "VERSION_INVALID", "activate without a version")
	expect(t, k.owner.Do("POST", path, map[string]int{"version": 9}), 404, "VERSION_UNKNOWN", "activate an unknown version")
	h.clock.Advance(11 * time.Minute)
	expect(t, k.owner.Do("POST", path, version), 403, "REAUTH_REQUIRED", "activate without re-authentication")
}

func TestDisableRemovesConnectorFromAgent(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	active := k.live("cf-main")
	path := api + "/connectors/" + active.ID
	var disabled connectorView
	expect(t, k.owner.Do("POST", path+"/disable", nil), 200, "", "disable connector").JSON(t, &disabled)
	if disabled.State != "disabled" || disabled.ActiveVersion != nil || disabled.ActiveMode != nil || disabled.version(t, 1).Status != "superseded" {
		t.Fatalf("a disabled connector must not carry an active version: %+v", disabled)
	}
	if sent := agent.last("connector.remove"); string(sent.Payload) != `{"id": "cf-main"}` && string(sent.Payload) != `{"id":"cf-main"}` {
		t.Fatalf("removal command must carry only the slug: %s", sent.Payload)
	}
	row := h.only(k.tenant, "connector.disable")
	if fields := row.fields(t); row.TargetID != active.ID || fields["previous_state"] != "active" || fields["state"] != "disabled" || fields["previous_active_version"] != float64(1) {
		t.Fatalf("disable audit must carry the previous and the new state: %+v", row)
	}
	expect(t, k.owner.Do("POST", path+"/disable", nil), 409, "CONNECTOR_DISABLED", "disable a disabled connector")
	expect(t, k.owner.Do("POST", api+"/restrictions/preview", k.previewBody(active.ID)), 409, "CONNECTOR_NOT_ACTIVE", "preview with a disabled connector")
	expect(t, k.owner.Do("POST", path+"/activate", map[string]int{"version": 1}), 409, "VERSION_NOT_TESTED", "enable a disabled connector without testing")
	k.probe(active.ID, 1)
	if again := k.activate(active.ID, 1); again.State != "active" || *again.ActiveVersion != 1 {
		t.Fatalf("a tested version must be activatable again: %+v", again)
	}
	draft := k.create(k.cloudflare("cf-draft"))
	removes := len(agent.received("connector.remove"))
	var closed connectorView
	expect(t, k.owner.Do("POST", api+"/connectors/"+draft.ID+"/disable", map[string]string{"reason": "Draft that will not be used"}), 200, "", "disable a draft").JSON(t, &closed)
	if closed.State != "disabled" || len(agent.received("connector.remove")) != removes {
		t.Fatalf("a never-activated connector must be disabled without the agent: %+v", closed)
	}
	agent.failing("connector.remove", "CONNECTOR_BUSY")
	audited := h.count(k.tenant, "audit_log")
	expect(t, k.owner.Do("POST", path+"/disable", nil), 502, "CONNECTOR_BUSY", "agent refuses the removal")
	if seen := k.view(active.ID); seen.State != "active" || h.count(k.tenant, "audit_log") != audited {
		t.Fatalf("connector must stay active when the agent refuses: %+v", seen)
	}
}

func TestAutomationFloor(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	developer, _ := k.member(core.RoleDeveloper)
	admin, _ := k.member(core.RoleAdmin)
	strict := map[string]any{"enabled": true, "severity": "CRITICAL", "threshold": 9, "window_seconds": 60, "ttl_seconds": 300, "distinct_signals": 2, "max_new_per_minute": 3, "exceptions": []string{"198.51.100.0/24", "2001:db8::/32"}}
	cases := []struct {
		name       string
		client     *coretest.Client
		automation map[string]any
		status     int
		code       string
	}{
		{"enable only", k.owner, map[string]any{"enabled": true}, 201, ""},
		{"stricter thresholds", developer, strict, 201, ""},
		{"low threshold", k.owner, map[string]any{"threshold": 4}, 400, "AUTOMATION_BELOW_FLOOR"},
		{"wide window", k.owner, map[string]any{"window_seconds": 121}, 400, "AUTOMATION_BELOW_FLOOR"},
		{"low severity", k.owner, map[string]any{"severity": "MEDIUM"}, 400, "AUTOMATION_BELOW_FLOOR"},
		{"zero distinct signals", k.owner, map[string]any{"distinct_signals": 0}, 400, "AUTOMATION_BELOW_FLOOR"},
		{"long duration for a developer", developer, map[string]any{"ttl_seconds": 601}, 400, "AUTOMATION_BELOW_FLOOR"},
		{"long duration for an owner", k.owner, map[string]any{"ttl_seconds": 601}, 201, ""},
		{"longest duration for an admin", admin, map[string]any{"ttl_seconds": 3600}, 201, ""},
		{"duration above the upper limit", k.owner, map[string]any{"ttl_seconds": 3601}, 400, "AUTOMATION_INVALID"},
		{"duration too short", k.owner, map[string]any{"ttl_seconds": 59}, 400, "AUTOMATION_INVALID"},
		{"zero new restrictions per minute", k.owner, map[string]any{"max_new_per_minute": 0}, 400, "AUTOMATION_INVALID"},
		{"61 new restrictions per minute", k.owner, map[string]any{"max_new_per_minute": 61}, 400, "AUTOMATION_INVALID"},
		{"window too narrow", k.owner, map[string]any{"window_seconds": 5}, 400, "AUTOMATION_INVALID"},
		{"unknown severity", k.owner, map[string]any{"severity": "URGENT"}, 400, "AUTOMATION_INVALID"},
		{"invalid network", k.owner, map[string]any{"exceptions": []string{"10.0.0.0/33"}}, 400, "AUTOMATION_INVALID"},
		{"address without a prefix", k.owner, map[string]any{"exceptions": []string{"203.0.113.7"}}, 400, "AUTOMATION_INVALID"},
		{"non-canonical prefix", k.owner, map[string]any{"exceptions": []string{"203.0.113.9/24"}}, 400, "AUTOMATION_INVALID"},
		{"unknown field", k.owner, map[string]any{"burst": 1}, 400, "JSON_INVALID"},
	}
	for index, c := range cases {
		body := k.cloudflare(fmt.Sprintf("cf-auto-%d", index))
		body["automation"] = c.automation
		got := expect(t, c.client.Do("POST", api+"/connectors", body), c.status, c.code, c.name)
		if c.status == 400 && c.code != "JSON_INVALID" && problemOf(t, got).Detail == "" {
			t.Fatalf("%s: expected a detail message: %s", c.name, got.Body)
		}
		if c.name != "stricter thresholds" {
			continue
		}
		var stored connectorView
		got.JSON(t, &stored)
		want := automationView{Enabled: true, Severity: "CRITICAL", WindowSeconds: 60, Threshold: 9, DistinctSignals: 2, TTLSeconds: 300, MaxNewPerMinute: 3, Exceptions: []string{"198.51.100.0/24", "2001:db8::/32"}}
		if !reflect.DeepEqual(stored.Automation, want) || !reflect.DeepEqual(k.view(stored.ID).Automation, want) {
			t.Fatalf("automation settings must be stored: %+v", stored.Automation)
		}
	}
	if total := h.count(k.tenant, "connectors"); total != 4 {
		t.Fatalf("only the four valid connectors must exist: %d", total)
	}
	target := k.create(k.cloudflare("cf-patch"))
	expect(t, match(k.owner, 1).Do("PATCH", api+"/connectors/"+target.ID, map[string]any{"automation": map[string]any{"threshold": 3}}), 400, "AUTOMATION_BELOW_FLOOR", "low threshold on update")
	expect(t, match(developer, 1).Do("PATCH", api+"/connectors/"+target.ID, map[string]any{"automation": map[string]any{"ttl_seconds": 900}}), 400, "AUTOMATION_BELOW_FLOOR", "long duration from a developer on update")
	raised := k.patch(target.ID, 1, map[string]any{"automation": map[string]any{"enabled": true, "threshold": 6}})
	if !raised.Automation.Enabled || raised.Automation.Threshold != 6 || raised.Automation.WindowSeconds != 120 || raised.version(t, 1).Automation.Enabled {
		t.Fatalf("automation must change only in the new version: %+v", raised)
	}
}
