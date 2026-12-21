package manage_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/coretest"
)

func TestRawCredentialsAreRejectedEverywhere(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	existing := k.create(k.cloudflare("cf-main"))
	audited := h.count(k.tenant, "audit_log")
	settings := func(key string, value any) func(map[string]any) {
		return func(body map[string]any) { body["settings"].(map[string]any)[key] = value }
	}
	template := func(value map[string]any) func(map[string]any) {
		return func(body map[string]any) { body["template"] = value }
	}
	cases := []struct {
		name   string
		base   func(*kit, string) map[string]any
		change func(map[string]any)
	}{
		{"raw value in a reference field", (*kit).cloudflare, settings("token_ref", canary)},
		{"reference with another scheme", (*kit).cloudflare, settings("token_ref", "vault://secret/"+canary)},
		{"reference outside the vault", (*kit).cloudflare, settings("token_ref", "agent://file/etc/passwd")},
		{"token field outside the catalogue", (*kit).cloudflare, settings("api_token", canary)},
		{"token field", customBody, settings("token", canary)},
		{"API key field", customBody, settings("api_key", canary)},
		{"joined API key field", customBody, settings("apikey", canary)},
		{"password field", customBody, settings("password", canary)},
		{"client secret field", customBody, settings("client_secret", canary)},
		{"credential field", customBody, settings("credential", canary)},
		{"private key field", customBody, settings("private_key", canary)},
		{"raw reference on a custom kind", customBody, settings("auth_ref", canary)},
		{"URL reference on a custom kind", customBody, settings("bearer_ref", "https://vault.example.invalid/"+canary)},
		{"bearer value", customBody, settings("note", "Bearer "+canary)},
		{"PEM value", customBody, settings("note", "-----BEGIN "+"PRIVATE KEY-----"+canary)},
		{"token in the template", customBody, template(map[string]any{"auth": map[string]any{"type": "bearer", "token": canary}})},
		{"raw reference in the template", customBody, template(map[string]any{"auth": map[string]any{"secret_ref": canary}})},
		{"authorization header in the template", customBody, template(map[string]any{"operations": map[string]any{"ban": map[string]any{"headers": map[string]any{"Authorization": "Bearer " + canary}}}})},
		{"key header in the template", customBody, template(map[string]any{"operations": map[string]any{"ban": map[string]any{"headers": map[string]any{"X-Api-Key": canary}}}})},
		{"password inside an array in the template", customBody, template(map[string]any{"steps": []any{map[string]any{"password": canary}}})},
		{"non-text secret in the template", customBody, template(map[string]any{"client_secret": []string{canary}})},
	}
	for index, c := range cases {
		body := c.base(k, "secret-"+string(rune('a'+index)))
		c.change(body)
		got := expect(t, k.owner.Do("POST", api+"/connectors", body), 400, "SECRET_NOT_ALLOWED", c.name)
		leaks(t, c.name+" response", string(got.Body))
		if problemOf(t, got).Detail == "" {
			t.Fatalf("%s: expected a detail message: %s", c.name, got.Body)
		}
	}
	patched := match(k.owner, 1).Do("PATCH", api+"/connectors/"+existing.ID, map[string]any{"settings": map[string]any{"account_id": "acc-0001", "zone_id": "zone-0001", "list_id": "list-0001", "rule_id": "rule-0001", "token_ref": canary}})
	leaks(t, "update response", string(expect(t, patched, 400, "SECRET_NOT_ALLOWED", "raw value on update").Body))
	if h.count(k.tenant, "connectors") != 1 || h.count(k.tenant, "connector_versions") != 1 || h.count(k.tenant, "audit_log") != audited {
		t.Fatalf("rejected requests must leave no rows")
	}
	body := customBody(k, "custom-valid")
	body["settings"].(map[string]any)["keyval_zone"] = "blocked"
	created := k.create(body)
	if created.Settings["keyval_zone"] != "blocked" || created.Settings["auth_ref"] != "agent://secret/custom-waf-demo" {
		t.Fatalf("non-secret settings and vault references must be accepted: %+v", created.Settings)
	}
}

func secretNamed(key string) bool {
	name := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	for _, word := range []string{"password", "passwd", "secret", "credential", "private_key", "api_key", "apikey", "authorization", "cookie"} {
		if strings.Contains(name, word) {
			return true
		}
	}
	return name == "token" || strings.HasSuffix(name, "_token") || strings.HasSuffix(name, "_ref")
}

func onlyRefs(t *testing.T, where string, value any) {
	t.Helper()
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			text, isText := item.(string)
			if secretNamed(key) && key != "approval_token" && key != "remote_ref" {
				if !isText {
					t.Fatalf("%s: field %s carries a non-text value", where, key)
				}
				if !strings.HasPrefix(text, "agent://secret/") && !strings.Contains(text, hidden) {
					t.Fatalf("%s: field %s carries a value other than a vault reference or a mask: %q", where, key, text)
				}
			}
			if isText && strings.HasPrefix(text, "agent://") && !strings.HasSuffix(key, "_ref") {
				t.Fatalf("%s: vault reference in the non-reference field %s", where, key)
			}
			onlyRefs(t, where, item)
		}
	case []any:
		for _, item := range typed {
			onlyRefs(t, where, item)
		}
	}
}

func scan(t *testing.T, where, text string) {
	t.Helper()
	leaks(t, where, text)
	if strings.TrimSpace(text) == "" {
		return
	}
	var decoded any
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		t.Fatalf("%s is not JSON: %s", where, text)
	}
	onlyRefs(t, where, decoded)
}

func TestNoSecretValueLeavesOrIsStored(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	agent.unmask()
	var bodies []string
	do := func(client *coretest.Client, method, path string, body any, status int) coretest.Result {
		t.Helper()
		got := expect(t, client.Do(method, api+path, body), status, "", method+" "+path)
		bodies = append(bodies, string(got.Body))
		return got
	}
	raw := k.cloudflare("cf-raw")
	raw["settings"].(map[string]any)["token_ref"] = canary
	do(k.owner, "POST", "/connectors", raw, 400)
	loose := customBody(k, "custom-raw")
	loose["settings"].(map[string]any)["token"] = canary
	do(k.owner, "POST", "/connectors", loose, 400)
	var plain, custom connectorView
	do(k.owner, "POST", "/connectors", k.cloudflare("cf-main"), 201).JSON(t, &plain)
	do(k.owner, "POST", "/connectors", customBody(k, "custom-waf"), 201).JSON(t, &custom)
	do(match(k.owner, 1), "PATCH", "/connectors/"+plain.ID, map[string]any{"region": "eu-west", "automation": map[string]any{"enabled": true}}, 200)
	for _, id := range []string{plain.ID, custom.ID} {
		do(k.owner, "POST", "/connectors/"+id+"/test", nil, 200)
	}
	do(k.owner, "POST", "/connectors/"+plain.ID+"/activate", map[string]int{"version": 2}, 200)
	do(k.owner, "POST", "/connectors/"+custom.ID+"/activate", map[string]int{"version": 1}, 200)
	do(k.owner, "GET", "/providers", nil, 200)
	do(k.owner, "GET", "/connectors", nil, 200)
	do(k.owner, "GET", "/connectors/"+custom.ID, nil, 200)
	var p previewView
	do(k.owner, "POST", "/restrictions/preview", k.previewBody(plain.ID, custom.ID), 201).JSON(t, &p)
	if len(p.Targets) != 2 || p.Targets[0].Steps[0].Headers["Authorization"] != "Bearer "+hidden || p.Targets[1].Rollback[0].Headers["X-Api-Key"] != hidden || p.Targets[0].Steps[1].Headers["X-Upstream-Secret"] != hidden || p.Targets[0].Steps[1].Headers["Idempotency-Key"] != "act_demo_000001-ban" {
		t.Fatalf("headers must be masked even when the agent forgets to mask: %+v", p.Targets)
	}
	var approved approvalView
	do(k.owner, "POST", "/restrictions/"+p.PreviewID+"/approve", token(p), 202).JSON(t, &approved)
	do(k.owner, "GET", "/restrictions/"+approved.RestrictionID, nil, 200)
	do(k.owner, "GET", "/restrictions?site_id="+k.site.SiteID, nil, 200)
	do(k.owner, "POST", "/restrictions/"+approved.RestrictionID+"/revoke", map[string]string{"reason": "Leak test finished"}, 202)
	do(k.owner, "POST", "/enforcement/halt", map[string]string{"site_id": k.site.SiteID, "level": "adds", "reason": "Leak test running"}, 200)
	do(k.owner, "GET", "/enforcement/status?site_id="+k.site.SiteID, nil, 200)
	do(k.owner, "POST", "/enforcement/resume", map[string]string{"site_id": k.site.SiteID, "reason": "Leak test finished"}, 200)
	do(k.owner, "POST", "/connectors/"+custom.ID+"/disable", nil, 200)
	for index, body := range bodies {
		scan(t, "response "+string(rune('a'+index)), body)
	}
	rows := h.audit(k.tenant)
	if len(rows) < 12 {
		t.Fatalf("the flow must write audit rows: %d", len(rows))
	}
	for _, row := range rows {
		scan(t, "audit row "+row.Action, row.Summary)
		leaks(t, "audit reason", row.Reason)
		for _, hidden := range []string{"acc-0001", "list-0001", "agent://secret/", "api.cloudflare.com", "apr_", "waf.example.invalid"} {
			if strings.Contains(row.Summary, hidden) {
				t.Fatalf("audit summary of %s carries a setting value, a step or an approval value: %s", row.Action, row.Summary)
			}
		}
		if row.Action != "restriction.preview" && row.Action != "restriction.approve" && row.Action != "restriction.revoke" && strings.Contains(row.Summary, "203.0.113.25") {
			t.Fatalf("audit summary of %s carries an address outside a restriction: %s", row.Action, row.Summary)
		}
	}
	commands := h.commands(k.tenant)
	if len(commands) < 12 {
		t.Fatalf("the flow must send commands to the agent: %d", len(commands))
	}
	for _, row := range commands {
		scan(t, "command payload "+row.Kind, row.Payload)
		scan(t, "command result "+row.Kind, row.Result)
		leaks(t, "command error code", row.ErrorCode)
	}
	ctx := context.Background()
	err := h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		for where, query := range map[string]string{
			"version row":     "SELECT jsonb_build_object('settings', settings, 'template', template, 'automation', automation, 'report', report, 'scope', scope)::text FROM waf.connector_versions",
			"preview row":     "SELECT jsonb_build_object('request', request, 'result', result)::text FROM waf.restriction_previews",
			"restriction row": "SELECT jsonb_build_object('actions', actions, 'scope', scope)::text FROM waf.managed_restrictions",
		} {
			found, err := tx.Query(ctx, query)
			if err != nil {
				return err
			}
			var texts []string
			for found.Next() {
				text := ""
				if err := found.Scan(&text); err != nil {
					found.Close()
					return err
				}
				texts = append(texts, text)
			}
			found.Close()
			if err := found.Err(); err != nil {
				return err
			}
			if len(texts) == 0 {
				t.Errorf("expected a %s", where)
			}
			for _, text := range texts {
				scan(t, where, text)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("stored rows could not be read: %v", err)
	}
}
