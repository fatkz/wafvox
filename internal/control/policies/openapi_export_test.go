package policies_test

import (
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

const legacyShop = `swagger: "2.0"
info: {title: Legacy shop, version: "9"}
basePath: /api
paths:
  /search:
    get:
      operationId: searchProducts
      parameters:
        - {name: q, in: query, required: true, type: string, minLength: 1, maxLength: 100}
        - {name: tag, in: query, type: array, collectionFormat: multi, items: {type: string, enum: [new, sale]}}
        - {$ref: "https://example.invalid/params.yaml#/trace"}
      responses: {"200": {description: ok}}
  /orders:
    post:
      operationId: createOrder
      parameters:
        - {name: body, in: body, required: true, schema: {$ref: "#/definitions/Order"}}
      responses: {"201": {description: created}}
definitions:
  Order:
    type: object
    required: [sku]
    properties:
      sku: {type: string, maxLength: 9}
`

func TestSwaggerImportPreviewsAndApplies(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	before := k.snapshot()
	var preview struct {
		importView
		Format        string `json:"format"`
		FormatVersion string `json:"format_version"`
	}
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": legacyShop}), 200, "", "Swagger preview").JSON(t, &preview)
	if preview.Applied || preview.Format != "swagger" || preview.FormatVersion != "2.0" || len(preview.Routes) != 2 || len(preview.Unsupported) != 1 || preview.Unsupported[0].Code != "remote_ref" {
		t.Fatalf("unexpected Swagger preview: %+v", preview)
	}
	if preview.Routes[0].Path != "/api/orders" || preview.Routes[1].Path != "/api/search" || !preview.Routes[1].Query[1].Multi || preview.Routes[0].Body == nil || preview.Routes[0].Body.Kind != "json" {
		t.Fatalf("Swagger routes were not converted: %+v", preview.Routes)
	}
	if after := k.snapshot(); !before.same(after) {
		t.Fatalf("Swagger preview wrote a record: %+v -> %+v", before, after)
	}
	var applied importView
	expect(t, k.owner.Do("POST", k.base+"/import/openapi", map[string]any{"document": legacyShop, "apply": true, "revision": 0}), 200, "", "Swagger apply").JSON(t, &applied)
	if !applied.Applied || strings.Join(applied.Added, ",") != "create-order-v1,search-products-v1" || k.draft().Revision != 1 {
		t.Fatalf("Swagger import was not applied: %+v", applied)
	}
	if h.count(k.tenant, "policy_versions") != 0 {
		t.Fatal("import published a version")
	}
}

func TestOpenAPIExportRoundTripsIntoAnotherSite(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	search := starterRoute(t, "search-v1")
	orders := starterRoute(t, "orders-create-v1")
	k.put(search)
	saved := k.put(orders)
	got := expect(t, k.owner.Do("GET", k.base+"/export/openapi", nil), 200, "", "draft export")
	if !strings.HasPrefix(got.Header.Get("Content-Type"), "application/json") || !strings.Contains(got.Header.Get("Content-Disposition"), "attachment") || got.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("export headers are wrong: %v", got.Header)
	}
	var document map[string]any
	got.JSON(t, &document)
	source, _ := document["x-wafvox-source"].(map[string]any)
	if document["openapi"] != "3.1.0" || source["kind"] != "draft" || source["revision"] != float64(saved.Revision) {
		t.Fatalf("export is not the current draft: %v", document)
	}
	for _, secret := range []string{"origin.internal", "8443", "ownership", k.tenant.OrgID, k.site.SiteID} {
		if strings.Contains(string(got.Body), secret) {
			t.Fatalf("export leaks %q", secret)
		}
	}
	other := k.sibling("staging")
	var imported importView
	expect(t, other.owner.Do("POST", other.base+"/import/openapi", map[string]any{"document": string(got.Body), "apply": true, "revision": 0, "mode": "enforce"}), 200, "", "import of the export").JSON(t, &imported)
	if !imported.Applied || len(imported.Unsupported) != 0 {
		t.Fatalf("export did not import cleanly: %+v", imported)
	}
	copied := other.draft()
	byID := map[string]policy.Route{}
	for _, route := range copied.Routes {
		byID[route.ID] = route
	}
	for _, route := range []policy.Route{search, orders} {
		back := byID[route.ID]
		query := append([]policy.Param{}, route.Query...)
		for index := range query {
			query[index].Review = false
		}
		if back.Method != route.Method || back.Path != route.Path || back.Mode != "enforce" || !reflect.DeepEqual(back.Query, query) || back.AdditionalQuery != route.AdditionalQuery || !reflect.DeepEqual(back.Response, route.Response) {
			t.Fatalf("%s changed on the round trip:\n%+v\n%+v", route.ID, route, back)
		}
		if route.Body != nil && (back.Body == nil || !reflect.DeepEqual(back.Body.Fields, route.Body.Fields) || back.Body.Additional != route.Body.Additional) {
			t.Fatalf("%s body changed on the round trip:\n%+v\n%+v", route.ID, route.Body, back.Body)
		}
	}
	yamlDoc := expect(t, k.owner.Do("GET", k.base+"/export/openapi?format=yaml", nil), 200, "", "YAML export")
	var parsed map[string]any
	if !strings.HasPrefix(yamlDoc.Header.Get("Content-Type"), "application/yaml") || yaml.Unmarshal(yamlDoc.Body, &parsed) != nil || parsed["openapi"] != "3.1.0" {
		t.Fatalf("YAML export is wrong: %s", yamlDoc.Body)
	}
	expect(t, k.owner.Do("GET", k.base+"/export/openapi?format=xml", nil), 400, "FORMAT_INVALID", "unknown format")
	expect(t, k.owner.Do("GET", k.base+"/export/openapi?version=nope", nil), 404, "VERSION_UNKNOWN", "malformed version")
	expect(t, k.owner.Do("GET", k.base+"/export/openapi?version=00000000-0000-4000-8000-000000000000", nil), 404, "VERSION_UNKNOWN", "missing version")
}

func TestOpenAPIExportOfAPublishedVersion(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.seed()
	built := k.build()
	k.put(starterRoute(t, "orders-create-v1"))
	var document map[string]any
	expect(t, k.owner.Do("GET", k.base+"/export/openapi?version="+built.ID, nil), 200, "", "version export").JSON(t, &document)
	source, _ := document["x-wafvox-source"].(map[string]any)
	paths, _ := document["paths"].(map[string]any)
	if source["kind"] != "version" || source["version"] != built.Label || len(paths) != 1 || paths["/search"] == nil {
		t.Fatalf("version export does not show the built version: %v", document)
	}
	var draft map[string]any
	expect(t, k.owner.Do("GET", k.base+"/export/openapi", nil), 200, "", "draft export").JSON(t, &draft)
	if paths, _ := draft["paths"].(map[string]any); len(paths) != 2 {
		t.Fatalf("draft export does not include the unpublished route: %v", draft["paths"])
	}
}

func TestOpenAPIExportPermissionsAndIsolation(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.seed()
	reader := h.apiKey(k.tenant, "", core.PolicyRead)
	expect(t, reader.Do("GET", k.base+"/export/openapi", nil), 200, "", "export with a read-only key")
	none := h.apiKey(k.tenant, "", core.EventRead)
	expect(t, none.Do("GET", k.base+"/export/openapi", nil), 403, "", "export without policy.read")
	stranger := h.tenant("test")
	expect(t, stranger.owner.Do("GET", k.base+"/export/openapi", nil), 404, "ORGANIZATION_UNKNOWN", "export of another organisation")
	expect(t, stranger.owner.Do("GET", stranger.org+"/sites/"+k.site.SiteID+"/policy/export/openapi", nil), 404, "SITE_UNKNOWN", "export of another organisation's site")
	scoped := k.sibling("staging")
	limited := h.apiKey(k.tenant, scoped.site.EnvironmentID, core.PolicyRead)
	expect(t, limited.Do("GET", k.base+"/export/openapi", nil), 404, "SITE_UNKNOWN", "export outside the key's environment")
	writer := h.apiKey(k.tenant, "", core.PolicyRead, core.PolicyWrite)
	expect(t, writer.Do("POST", scoped.base+"/import/openapi", map[string]any{"document": legacyShop, "apply": true, "revision": 0}), 200, "", "import with a policy.write key")
}
