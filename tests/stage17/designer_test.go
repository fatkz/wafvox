package stage17

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wafcore/tests/kit"
)

const managementBase = "/management/v1"

func designerExample(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "custom-waf.json"))
	if err != nil {
		t.Fatalf("sample template: %v", err)
	}
	return json.RawMessage(raw)
}

func designerPath(suffix string) string {
	return managementBase + "/designer" + suffix
}

func TestDesignerValidateExportImportDiffAndSimulateThroughTheStack(t *testing.T) {
	lab := kit.NewLab(t, "test").Attach()
	owner := lab.Panel
	tpl := designerExample(t)

	valid := owner.Do("POST", designerPath("/validate"), map[string]any{"provider": "custom_rest", "template": tpl})
	if valid.Status != http.StatusOK {
		t.Fatalf("validate: %d %s", valid.Status, valid.Body)
	}
	var vr struct {
		Valid  bool   `json:"valid"`
		SHA256 string `json:"sha256"`
	}
	kit.JSON(t, valid, &vr)
	if !vr.Valid || len(vr.SHA256) != 64 {
		t.Fatalf("template must pass validation: %+v", vr)
	}

	bad := owner.Do("POST", designerPath("/validate"), map[string]any{"provider": "custom_rest", "template": json.RawMessage(`{"version":1,"connector":"custom_rest"}`)})
	var br struct {
		Valid bool   `json:"valid"`
		Error string `json:"error"`
	}
	kit.JSON(t, bad, &br)
	if br.Valid || br.Error == "" {
		t.Fatalf("incomplete template must report an error: %+v", br)
	}

	exported := owner.Do("POST", designerPath("/export"), map[string]any{"provider": "custom_rest", "template": tpl})
	if exported.Status != http.StatusOK || exported.Header.Get("Content-Disposition") == "" {
		t.Fatalf("export: %d %s", exported.Status, exported.Body)
	}
	var envelope map[string]any
	kit.JSON(t, exported, &envelope)
	if envelope["format"] == nil || envelope["sha256"] == nil || envelope["template"] == nil {
		t.Fatalf("envelope must carry format, sha256 and template: %+v", envelope)
	}

	imported := owner.Do("POST", designerPath("/import"), map[string]any{"document": envelope})
	if imported.Status != http.StatusOK {
		t.Fatalf("import: %d %s", imported.Status, imported.Body)
	}
	var ir struct {
		Verified bool   `json:"verified"`
		SHA256   string `json:"sha256"`
	}
	kit.JSON(t, imported, &ir)
	if !ir.Verified || ir.SHA256 != vr.SHA256 {
		t.Fatalf("import must verify the digest: %+v", ir)
	}

	envelope["template"].(map[string]any)["timeout_ms"] = json.Number("9999")
	tampered := owner.Do("POST", designerPath("/import"), map[string]any{"document": envelope})
	if tampered.Status != http.StatusBadRequest || !strings.Contains(string(tampered.Body), "digest") {
		t.Fatalf("tampered import must report a digest error: %d %s", tampered.Status, tampered.Body)
	}

	diff := owner.Do("POST", designerPath("/diff"), map[string]any{"before_provider": "custom_rest", "before": tpl, "after_provider": "custom_rest", "after": tpl})
	if diff.Status != http.StatusOK {
		t.Fatalf("diff: %d %s", diff.Status, diff.Body)
	}
	var dr struct {
		Changes []struct {
			Pointer string `json:"pointer"`
		} `json:"changes"`
	}
	kit.JSON(t, diff, &dr)
	if len(dr.Changes) != 0 {
		t.Fatalf("same template must have no changes: %+v", dr)
	}

	sim := owner.Do("POST", designerPath("/simulate"), map[string]any{
		"template":  tpl,
		"operation": "ban",
		"sample":    map[string]any{},
		"mock":      map[string]any{"status": 201, "body": json.RawMessage(`{"data":{"id":"r-1001"}}`)},
	})
	if sim.Status != http.StatusOK {
		t.Fatalf("simulate: %d %s", sim.Status, sim.Body)
	}
	var sr struct {
		Operation       string `json:"operation"`
		Verdict         string `json:"verdict"`
		RemoteID        string `json:"remote_id"`
		NetworkRequests int    `json:"network_requests"`
	}
	kit.JSON(t, sim, &sr)
	if sr.Operation != "ban" || sr.Verdict != "pending" || sr.RemoteID != "r-1001" || sr.NetworkRequests != 0 {
		t.Fatalf("simulation must be offline and show the result: %+v", sr)
	}

	starter := owner.Do("POST", designerPath("/starter"), map[string]any{"name": "Demo", "mode": "dry_run", "scope": map[string]any{"environment": "test", "host": "shop.example.com", "method": "GET", "path": "/search"}})
	if starter.Status != http.StatusOK {
		t.Fatalf("starter: %d %s", starter.Status, starter.Body)
	}
	var str struct {
		Template json.RawMessage `json:"template"`
	}
	kit.JSON(t, starter, &str)
	if len(str.Template) == 0 {
		t.Fatal("starter must produce a template")
	}

	rules := owner.Do("GET", designerPath("/rules"), nil)
	if rules.Status != http.StatusOK {
		t.Fatalf("rules: %d %s", rules.Status, rules.Body)
	}
	var rr struct {
		Format string `json:"format"`
	}
	kit.JSON(t, rules, &rr)
	if rr.Format != "connector-template/v1" {
		t.Fatalf("rules must carry the format: %q", rr.Format)
	}
}

func TestCheckTemplateUsesFullValidationInCreateConnector(t *testing.T) {
	lab := kit.NewLab(t, "test").Attach()
	owner := lab.Panel
	body := map[string]any{
		"site_id":  lab.Site,
		"slug":     "custom-validated",
		"provider": "custom_rest",
		"name":     "Custom WAF / validated",
		"mode":     "dry_run",
		"scope":    map[string]any{"environment": "test", "host": "shop.example.com", "method": "GET", "path": "/search"},
		"settings": map[string]any{"auth_ref": "agent://secret/custom-waf-demo"},
		"template": map[string]any{"version": 1, "connector": "custom_rest", "base_url": "http://evil.test"},
	}
	got := owner.Do("POST", managementBase+"/connectors", body)
	if got.Status != http.StatusBadRequest || got.Code() != "CONNECTOR_INVALID" {
		t.Fatalf("http base_url must be refused by template validation: %d %s", got.Status, got.Body)
	}
	detail := ""
	var problem struct {
		Detail string `json:"detail"`
	}
	kit.JSON(t, got, &problem)
	detail = problem.Detail
	if detail == "" || detail == "template must be a JSON object" {
		t.Fatalf("template validation must use the library, not just the JSON shape: %q", detail)
	}
}
