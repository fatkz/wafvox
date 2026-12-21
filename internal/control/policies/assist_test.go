package policies_test

import (
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

var sampleText = samples["text"]

type findingView struct {
	Text  string `json:"text"`
	Start int    `json:"start"`
	End   int    `json:"end"`
	Kind  string `json:"kind"`
}

type suggestionView struct {
	Draft struct {
		Purpose     string         `json:"purpose"`
		Query       []policy.Param `json:"query"`
		Response    []string       `json:"response"`
		Understood  []findingView  `json:"understood"`
		Unsupported []findingView  `json:"unsupported"`
	} `json:"draft"`
	Route       *policy.Route `json:"route"`
	RouteDetail string        `json:"route_detail"`
}

func TestTextAssistSuggestsACompilableRouteWithoutWriting(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	before := k.snapshot()
	var out suggestionView
	expect(t, k.owner.Do("POST", k.base+"/assist/text", map[string]string{"text": sampleText + samples["unsupported_sentence"], "id": "search-v1", "method": "GET", "path": "/search"}), 200, "", "draft from text").JSON(t, &out)
	if out.Route == nil || out.Route.ID != "search-v1" || out.Route.Mode != "enforce" || out.Route.AdditionalQuery != "reject" || out.Route.Description != samples["purpose"] || out.RouteDetail != "" {
		t.Fatalf("unexpected suggested route: %+v", out)
	}
	if len(out.Route.Query) != 2 || out.Route.Query[0].Name != "q" || !out.Route.Query[0].Required || *out.Route.Query[0].MaxLength != 100 || out.Route.Query[1].Type != "integer" || *out.Route.Query[1].Maximum != 100 {
		t.Fatalf("unexpected suggested parameters: %+v", out.Route.Query)
	}
	if out.Route.Response == nil || strings.Join(out.Route.Response.Fields, ",") != "items[].id,items[].name,items[].price" {
		t.Fatalf("unexpected suggested response fields: %+v", out.Route.Response)
	}
	if len(out.Draft.Unsupported) != 1 || !strings.Contains(out.Draft.Unsupported[0].Text, samples["unsupported_word"]) || len(out.Draft.Understood) < 8 {
		t.Fatalf("unexpected understood and not-understood phrases: %+v", out.Draft)
	}
	if after := k.snapshot(); !before.same(after) {
		t.Fatalf("draft assistant wrote a record: %+v -> %+v", before, after)
	}
	saved := k.put(*out.Route)
	if saved.Revision != 1 || len(saved.Routes) != 1 {
		t.Fatalf("could not save suggested route: %+v", saved)
	}
	results := k.simulate("draft", probe("q", samples["product"]), probe("q", samples["person"]), probe("q", `"Quoted" title`), probe("q", "A+B"), probe("q", "<b>x</b>"), probe("q", "book", "page", "0"))
	want := []string{"POLICY_OK", "POLICY_OK", "POLICY_OK", "POLICY_OK", "SECURITY_XSS", "PAGE_RANGE"}
	for index, reason := range want {
		if results[index].Draft == nil || results[index].Draft.ReasonCode != reason {
			t.Fatalf("unexpected reason for example %d: %+v", index+1, results[index].Draft)
		}
	}
	var loose suggestionView
	expect(t, k.owner.Do("POST", k.base+"/assist/text", map[string]string{"text": samples["required"]}), 200, "", "text without path").JSON(t, &loose)
	if loose.Route != nil || len(loose.Draft.Query) != 1 {
		t.Fatalf("a route was suggested without method and path: %+v", loose)
	}
	var broken suggestionView
	expect(t, k.owner.Do("POST", k.base+"/assist/text", map[string]string{"text": samples["required"], "method": "GET", "path": "/items/{id}"}), 200, "", "missing path field").JSON(t, &broken)
	if broken.Route != nil || broken.RouteDetail == "" {
		t.Fatalf("uncompilable suggestion was returned as a route: %+v", broken)
	}
	for name, body := range map[string]any{"empty text": map[string]string{"text": ""}, "long text": map[string]string{"text": strings.Repeat("a", 4001)}, "no text": map[string]string{"id": "x-v1"}} {
		expect(t, k.owner.Do("POST", k.base+"/assist/text", body), 400, "TEXT_INVALID", name)
	}
}

const shopAPI = `openapi: 3.0.3
info: {title: Shop, version: "1.2"}
paths:
  /search:
    get:
      operationId: searchProducts
      parameters:
        - {name: q, in: query, required: true, schema: {type: string, minLength: 1, maxLength: 100}}
        - {$ref: "https://example.invalid/params.yaml#/trace"}
      responses: {"200": {description: ok}}
  /products/{id}:
    get:
      operationId: getProduct
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer, minimum: 1}}
      responses: {"200": {description: ok}}
  /products/{sku}:
    get:
      operationId: getProductBySku
      parameters:
        - {name: sku, in: path, required: true, schema: {type: string}}
      responses: {"200": {description: ok}}
`

type importView struct {
	Title       string         `json:"title"`
	Routes      []policy.Route `json:"routes"`
	Unsupported []struct {
		Pointer string `json:"pointer"`
		Code    string `json:"code"`
	} `json:"unsupported"`
	Conflicts []struct {
		Pointer string `json:"pointer"`
		Code    string `json:"code"`
	} `json:"conflicts"`
	Applied  bool     `json:"applied"`
	Added    []string `json:"added"`
	Revision int64    `json:"revision"`
}

func TestOpenAPIImportPreviewsAndAppliesAtomically(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	before := k.snapshot()
	var preview importView
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": shopAPI}), 200, "", "preview").JSON(t, &preview)
	if preview.Applied || len(preview.Routes) != 2 || preview.Routes[0].Mode != "observe" || len(preview.Conflicts) != 1 || len(preview.Unsupported) != 1 || preview.Unsupported[0].Code != "remote_ref" {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	if after := k.snapshot(); !before.same(after) {
		t.Fatalf("preview wrote a record: %+v -> %+v", before, after)
	}
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": shopAPI, "apply": true}), 400, "REVISION_INVALID", "import without version")
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": shopAPI, "apply": true, "revision": 5}), 409, "DRAFT_CHANGED", "import with an old version")
	var applied importView
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": shopAPI, "apply": true, "revision": 0, "mode": "enforce"}), 200, "", "import").JSON(t, &applied)
	if !applied.Applied || strings.Join(applied.Added, ",") != "get-product-v1,search-products-v1" || applied.Revision != 1 {
		t.Fatalf("unexpected import: %+v", applied)
	}
	saved := k.draft()
	if saved.Revision != 1 || len(saved.Routes) != 2 || saved.Routes[0].Mode != "enforce" {
		t.Fatalf("unexpected draft: %+v", saved)
	}
	rows := actions(h.audit(k.tenant), "policy.draft_update")
	if len(rows) != 1 || strings.Contains(rows[0].Summary, "example.invalid") {
		t.Fatalf("unexpected import audit record: %+v", rows)
	}
	var again importView
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": shopAPI, "apply": true, "revision": 1}), 200, "", "repeated import").JSON(t, &again)
	if again.Applied || len(again.Added) != 0 || len(again.Conflicts) != 3 || k.draft().Revision != 1 {
		t.Fatalf("repeated import changed the draft: %+v", again)
	}
	var converted importView
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": "swagger: \"2.0\"\npaths:\n  /legacy:\n    get: {}\n"}), 200, "", "Swagger 2.0 preview").JSON(t, &converted)
	if converted.Applied || len(converted.Routes) != 1 || converted.Routes[0].Path != "/legacy" {
		t.Fatalf("Swagger 2.0 document was not converted: %+v", converted)
	}
	for name, document := range map[string]string{"broken": "openapi: [", "Swagger 1.2": "swaggerVersion: \"1.2\"\napis: []", "version 4": "openapi: 4.0.0\npaths: {}"} {
		got := expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": document}), 400, "DOCUMENT_INVALID", name)
		if problemOf(t, got).Detail == "" {
			t.Fatalf("no explanation for %s: %s", name, got.Body)
		}
	}
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": ""}), 400, "DOCUMENT_INVALID", "empty document")
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": shopAPI, "mode": "block"}), 400, "MODE_INVALID", "invalid mode")
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": strings.Repeat("a", 3<<20)}), 413, "BODY_TOO_LARGE", "very large body")
	reader := h.apiKey(k.tenant, "", core.PolicyRead)
	expect(t, reader.Do("POST", k.base+"/import/openapi", map[string]any{"document": shopAPI}), 200, "", "preview with a read-only key")
	expect(t, reader.Do("POST", k.base+"/import/openapi", map[string]any{"document": strings.Replace(shopAPI, "/search", "/find", 1), "apply": true, "revision": 1}), 403, "PERMISSION_DENIED", "import with a read-only key")
}
