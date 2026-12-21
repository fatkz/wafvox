package manage_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wafcore/internal/waf/custom"
)

func designerExample(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "custom-waf.json"))
	if err != nil {
		t.Fatalf("sample template could not be read: %v", err)
	}
	return raw
}

func TestDesignerRulesEndpointReturnsTheClosedCatalogue(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	got := expect(t, k.owner.Do("GET", api+"/designer/rules", nil), 200, "", "rules")
	var rules custom.Rules
	got.JSON(t, &rules)
	if rules.Format != custom.Format || len(rules.Variables) < 8 || len(rules.Auth) < 3 || len(rules.Headers) == 0 || rules.Bounds.TemplateBytes != 64<<10 {
		t.Fatalf("the catalogue must describe the closed rule set: %+v", rules)
	}
}

func TestDesignerValidatesAndReportsErrors(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	valid := expect(t, k.owner.Do("POST", api+"/designer/validate", map[string]any{"provider": "custom_rest", "template": json.RawMessage(designerExample(t))}), 200, "", "valid")
	var out struct {
		Valid  bool   `json:"valid"`
		SHA256 string `json:"sha256"`
	}
	valid.JSON(t, &out)
	if !out.Valid || len(out.SHA256) != 64 {
		t.Fatalf("a correct template must pass validation: %+v", out)
	}
	bad := expect(t, k.owner.Do("POST", api+"/designer/validate", map[string]any{"provider": "custom_rest", "template": json.RawMessage(`{"version":1,"connector":"custom_rest"}`)}), 200, "", "invalid")
	var reject struct {
		Valid bool   `json:"valid"`
		Error string `json:"error"`
	}
	bad.JSON(t, &reject)
	if reject.Valid || reject.Error == "" {
		t.Fatalf("an incomplete template must be refused with a reason: %+v", reject)
	}
}

func TestDesignerExportAndImportRoundTrip(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	exported := expect(t, k.owner.Do("POST", api+"/designer/export", map[string]any{"provider": "custom_rest", "template": json.RawMessage(designerExample(t))}), 200, "", "export")
	if exported.Header.Get("Content-Disposition") == "" {
		t.Fatal("export must carry a Content-Disposition header")
	}
	var envelope map[string]any
	exported.JSON(t, &envelope)
	if envelope["format"] != custom.Format || envelope["sha256"] == nil || envelope["template"] == nil || envelope["connector"] == nil {
		t.Fatalf("export must wrap the template in an envelope with a digest: %+v", envelope)
	}
	imported := expect(t, k.owner.Do("POST", api+"/designer/import", map[string]any{"document": envelope}), 200, "", "import")
	var result struct {
		Provider string          `json:"provider"`
		Template json.RawMessage `json:"template"`
		SHA256   string          `json:"sha256"`
		Verified bool            `json:"verified"`
	}
	imported.JSON(t, &result)
	if !result.Verified || result.Provider != "custom_rest" || len(result.Template) == 0 || len(result.SHA256) != 64 {
		t.Fatalf("import must verify the digest and return the template: %+v", result)
	}
	envelope["template"].(map[string]any)["timeout_ms"] = json.Number("9999")
	tampered := expect(t, k.owner.Do("POST", api+"/designer/import", map[string]any{"document": envelope}), 400, "CONNECTOR_INVALID", "tampered import")
	detail := problemOf(t, tampered).Detail
	if !strings.Contains(detail, "digest") {
		t.Fatalf("a tampered import must explain the digest mismatch: %q", detail)
	}
	hostile := map[string]any{"format": custom.Format, "connector": "custom_rest", "sha256": strings.Repeat("a", 64), "template": map[string]any{"version": 1, "connector": "custom_rest", "base_url": "http://evil.test", "mode": "dry_run", "follow_redirects": false, "name": "pwned", "auth": map[string]any{"type": "bearer", "secret_ref": "agent://secret/a"}, "scope": map[string]any{"environment": "test", "host": "shop.example.com", "method": "GET", "path": "/"}, "timeout_ms": 1000, "max_attempts": 1, "max_ttl_seconds": 60, "operations": map[string]any{}}}
	expect(t, k.owner.Do("POST", api+"/designer/import", map[string]any{"document": hostile}), 400, "CONNECTOR_INVALID", "hostile import")
}

func TestDesignerDiffShowsChanges(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	tpl := json.RawMessage(designerExample(t))
	got := expect(t, k.owner.Do("POST", api+"/designer/diff", map[string]any{"before_provider": "custom_rest", "before": tpl, "after_provider": "custom_rest", "after": tpl}), 200, "", "same")
	var same struct {
		Changes []custom.Change `json:"changes"`
	}
	got.JSON(t, &same)
	if len(same.Changes) != 0 {
		t.Fatalf("a diff of the same template must have no changes: %+v", same.Changes)
	}
}

func TestDesignerSimulateRendersRequestsOffline(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	got := expect(t, k.owner.Do("POST", api+"/designer/simulate", map[string]any{
		"template":  json.RawMessage(designerExample(t)),
		"operation": "ban",
		"sample":    custom.Sample{},
		"mock":      custom.Mock{Status: 201, Body: json.RawMessage(`{"data":{"id":"r-1001"}}`)},
	}), 200, "", "simulate")
	var sim custom.Simulation
	got.JSON(t, &sim)
	if sim.Operation != "ban" || sim.Verdict != custom.VerdictPending || sim.RemoteID != "r-1001" || len(sim.Requests) == 0 || sim.NetworkRequests != 0 {
		t.Fatalf("a simulation must render the request offline and read the mock: %+v", sim)
	}
}

func TestDesignerStarterProducesAValidTemplate(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	got := expect(t, k.owner.Do("POST", api+"/designer/starter", map[string]any{"name": "Demo", "mode": "dry_run", "scope": map[string]any{"environment": "test", "host": "shop.example.com", "method": "GET", "path": "/search"}}), 200, "", "starter")
	var result struct {
		Template json.RawMessage `json:"template"`
	}
	got.JSON(t, &result)
	if len(result.Template) == 0 {
		t.Fatal("starter must produce a template")
	}
	parsed, err := custom.Parse(result.Template)
	if err != nil || parsed == nil {
		t.Fatalf("starter must produce a valid template: %v", err)
	}
}

func TestCheckTemplateUsesFullValidationForCustomKinds(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	body := customBody(k, "validated")
	body["template"] = map[string]any{"version": 1, "connector": "custom_rest", "base_url": "http://evil.test"}
	expect(t, k.owner.Do("POST", api+"/connectors", body), 400, "CONNECTOR_INVALID", "http base_url refused by template validation")
	body["template"] = map[string]any{"version": 1, "connector": "custom_rest", "base_url": "https://waf.example.invalid", "mode": "dry_run", "follow_redirects": true}
	got := expect(t, k.owner.Do("POST", api+"/connectors", body), 400, "CONNECTOR_INVALID", "follow_redirects=true refused")
	if detail := problemOf(t, got).Detail; detail == "" || detail == "template must be a JSON object" {
		t.Fatalf("template validation must use the library, not just the JSON shape: %q", detail)
	}
}
