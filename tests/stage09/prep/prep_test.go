package prep

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"wafcore/internal/waf/providers/cloudflare/cloudflarefake"
	"wafcore/tests/kit"
)

func publish(t *testing.T, lab *kit.Lab) {
	t.Helper()
	item := map[string]any{"id": "search-v1", "method": "GET", "path": "/search", "mode": "enforce", "additional_query": "reject", "query": []map[string]any{
		{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}},
	}}
	var draft struct {
		Revision int64 `json:"revision"`
	}
	kit.JSON(t, lab.Panel.Do("GET", lab.Policy("/draft"), nil), &draft)
	if saved := lab.Panel.Do("PUT", lab.Policy("/draft/routes/search-v1"), map[string]any{"revision": draft.Revision, "route": item}); saved.Status != 200 {
		t.Fatalf("route was not saved: %d %s", saved.Status, saved.Body)
	}
	sample := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	if reply := lab.Panel.Do("PUT", lab.Policy("/tests/product"), sample); reply.Status != 200 {
		t.Fatalf("policy test was not saved: %d %s", reply.Status, reply.Body)
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "panel drill policy"})
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	kit.JSON(t, built, &version)
	if built.Status != 201 {
		t.Fatalf("version was not built: %d %s", built.Status, built.Body)
	}
	for _, step := range []struct {
		name string
		body any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		if reply := lab.Panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.name), step.body); reply.Status != 200 {
			t.Fatalf("%s failed: %d %s", step.name, reply.Status, reply.Body)
		}
	}
	lab.Running(version.Label)
}

func TestPreparePanelDrill(t *testing.T) {
	if os.Getenv("PANEL_DRILL") != "1" {
		return
	}
	lab := kit.NewLab(t, "test").Attach()
	publish(t, lab)
	lab.ResetEnforcement()
	kit.WafReset(t)
	kit.SimReset(t, "cloudflare")
	kit.SimReset(t, "aws_waf")
	manifest := kit.SimManifest(t)
	suffix := kit.Token(3)
	connectors := []map[string]any{
		{"provider": "cloudflare", "slug": "cf_" + suffix, "name": "Edge list " + suffix, "settings": manifest["cloudflare"].Settings},
		{"provider": "aws_waf", "slug": "aws_" + suffix, "name": "Regional set " + suffix, "settings": manifest["aws_waf"].Settings},
	}
	out := map[string]any{
		"email": lab.Panel.Email, "password": kit.PanelPassword, "site_id": lab.Site, "address": "203.0.113.77", "route_id": "search-v1", "method": "GET", "path": "/search",
		"environment": "lab", "connectors": connectors, "partial": map[string]string{"slug": "aws_" + suffix}, "forbidden": []string{cloudflarefake.Token},
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("drill settings could not be encoded: %v", err)
	}
	fmt.Println("PANEL_DRILL_JSON " + string(encoded))
}
