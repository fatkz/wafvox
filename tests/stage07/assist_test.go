package stage07

import (
	"strings"
	"testing"

	"wafcore/tests/kit"
)

type description struct {
	Text        string   `json:"text"`
	Extra       string   `json:"extra"`
	Purpose     string   `json:"purpose"`
	Unsupported []string `json:"unsupported"`
}

func loadDescription(t *testing.T) (description, []string) {
	t.Helper()
	var samples struct {
		Description  description `json:"description"`
		ProductNames []string    `json:"product_names"`
	}
	kit.Samples(t, "unicode_samples.json", &samples)
	if samples.Description.Text == "" || samples.Description.Extra == "" || samples.Description.Purpose == "" || len(samples.Description.Unsupported) != 2 || len(samples.ProductNames) < 3 {
		t.Fatalf("unexpected description samples: %+v", samples)
	}
	return samples.Description, samples.ProductNames
}

type finding struct {
	Text   string `json:"text"`
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Detail string `json:"detail"`
}

type param struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Required  bool     `json:"required"`
	Multi     bool     `json:"multi"`
	MinLength *int     `json:"min_length"`
	MaxLength *int     `json:"max_length"`
	Minimum   *int64   `json:"minimum"`
	Maximum   *int64   `json:"maximum"`
	Pattern   string   `json:"pattern"`
	Deny      []string `json:"deny"`
}

type assisted struct {
	Draft struct {
		Purpose     string    `json:"purpose"`
		Query       []param   `json:"query"`
		Response    []string  `json:"response"`
		Understood  []finding `json:"understood"`
		Unsupported []finding `json:"unsupported"`
	} `json:"draft"`
	Route map[string]any `json:"route"`
}

func TestTurkishDescriptionBecomesTypedDraftAndNeverPretends(t *testing.T) {
	lab := kit.NewLab(t, "test")
	described, productNames := loadDescription(t)
	sampleText := described.Text
	text := sampleText + described.Extra
	reply := lab.Panel.Do("POST", lab.Policy("/assist/text"), map[string]string{"text": text, "id": "search-v1", "method": "GET", "path": "/search"})
	if reply.Status != 200 {
		t.Fatalf("draft from text: %d %s", reply.Status, reply.Body)
	}
	var out assisted
	kit.JSON(t, reply, &out)
	if len(out.Draft.Query) != 2 {
		t.Fatalf("unexpected parameter count: %s", reply.Body)
	}
	q, page := out.Draft.Query[0], out.Draft.Query[1]
	if q.Name != "q" || q.Type != "string" || !q.Required || q.Multi || q.MinLength == nil || *q.MinLength != 1 || q.MaxLength == nil || *q.MaxLength != 100 || q.Pattern != "" || len(q.Deny) != 1 || q.Deny[0] != "html_tag" {
		t.Errorf("unexpected q draft: %+v", q)
	}
	if page.Name != "page" || page.Type != "integer" || page.Required || page.Minimum == nil || *page.Minimum != 1 || page.Maximum == nil || *page.Maximum != 100 {
		t.Errorf("unexpected page draft: %+v", page)
	}
	if strings.Join(out.Draft.Response, ",") != "items[].id,items[].name,items[].price" {
		t.Errorf("unexpected response fields: %v", out.Draft.Response)
	}
	if out.Draft.Purpose != described.Purpose {
		t.Errorf("unexpected purpose: %q", out.Draft.Purpose)
	}
	if len(out.Draft.Unsupported) != 2 {
		t.Fatalf("unexpected unsupported phrases: %+v", out.Draft.Unsupported)
	}
	for i, want := range described.Unsupported {
		got := out.Draft.Unsupported[i]
		if !strings.Contains(got.Text, want) || got.Start < len(sampleText) || got.End > len(text) || text[got.Start:got.End] != got.Text || got.Detail == "" {
			t.Errorf("unexpected unsupported phrase: %+v", got)
		}
	}
	for _, item := range out.Draft.Understood {
		if item.End > len(sampleText)+1 || text[item.Start:item.End] != item.Text {
			t.Errorf("understood phrase does not match the source text: %+v", item)
		}
	}
	if revision, routes := draft(t, lab); revision != 0 || len(routes) != 0 {
		t.Fatalf("draft assistant wrote a record: revision %d, routes %d", revision, len(routes))
	}
	if out.Route == nil || out.Route["id"] != "search-v1" || out.Route["path"] != "/search" {
		t.Fatalf("unexpected proposed route: %s", reply.Body)
	}
	mustPut(t, lab, out.Route)
	names := []map[string]any{}
	for _, name := range []string{productNames[0], productNames[1], productNames[2], "A+B"} {
		names = append(names, map[string]any{"name": name, "method": "GET", "path": "/search", "query": pairs("q", name)})
	}
	names = append(names,
		map[string]any{"name": "tag", "method": "GET", "path": "/search", "query": pairs("q", "<b>x</b>")},
		map[string]any{"name": "page", "method": "GET", "path": "/search", "query": pairs("q", "book", "page", "101")},
		map[string]any{"name": "double", "method": "GET", "path": "/search", "query": pairs("q", "a", "q", "b")},
	)
	sim := lab.Panel.Do("POST", lab.Policy("/simulate"), map[string]any{"requests": names, "against": "draft"})
	if sim.Status != 200 {
		t.Fatalf("preview: %d %s", sim.Status, sim.Body)
	}
	var result struct {
		Results []struct {
			Draft struct {
				Action     string `json:"action"`
				ReasonCode string `json:"reason_code"`
			} `json:"draft"`
		} `json:"results"`
	}
	kit.JSON(t, sim, &result)
	want := []string{"POLICY_OK", "POLICY_OK", "POLICY_OK", "POLICY_OK", "SECURITY_XSS", "PAGE_RANGE", "Q_SINGLE"}
	if len(result.Results) != len(want) {
		t.Fatalf("preview result count: %s", sim.Body)
	}
	for i, reason := range want {
		if result.Results[i].Draft.ReasonCode != reason {
			t.Errorf("sample %d: reason %q, want %q", i+1, result.Results[i].Draft.ReasonCode, reason)
		}
	}
	for _, bad := range []map[string]string{{"text": ""}, {"text": strings.Repeat("a", 5000)}} {
		if reply := lab.Panel.Do("POST", lab.Policy("/assist/text"), bad); reply.Status != 400 {
			t.Errorf("invalid text was accepted: %d", reply.Status)
		}
	}
}

const shopAPI = `openapi: 3.0.3
info: {title: Shop, version: "1.2"}
paths:
  /search:
    get:
      operationId: searchProducts
      parameters:
        - {name: q, in: query, required: true, description: Product name, schema: {type: string, minLength: 1, maxLength: 100}}
        - {name: page, in: query, schema: {type: integer, minimum: 1, maximum: 100}}
        - {name: session, in: cookie, schema: {type: string}}
        - {$ref: "https://shop:9443/__test/counter#/trace"}
      responses:
        "200":
          content:
            application/json:
              schema:
                type: object
                additionalProperties: false
                properties:
                  query: {type: string}
                  page: {type: integer}
                  items:
                    type: array
                    items:
                      type: object
                      additionalProperties: false
                      properties: {id: {type: string}, name: {type: string}, price: {type: number}}
  /products/{id}:
    get:
      operationId: getProduct
      parameters:
        - {name: id, in: path, required: true, schema: {type: string, pattern: "^p-[0-9]{1,6}$"}}
      responses: {"200": {description: ok}}
  /products/{sku}:
    get:
      operationId: getProductBySku
      parameters:
        - {name: sku, in: path, required: true, schema: {type: string}}
      responses: {"200": {description: ok}}
  /upload:
    post:
      operationId: uploadFile
      requestBody:
        content:
          multipart/form-data:
            schema: {type: object, properties: {file: {type: string, format: binary}}}
      responses: {"200": {description: ok}}
`

type imported struct {
	Title       string           `json:"title"`
	Routes      []map[string]any `json:"routes"`
	Unsupported []struct {
		Pointer string `json:"pointer"`
		Code    string `json:"code"`
		Detail  string `json:"detail"`
	} `json:"unsupported"`
	Conflicts []struct {
		Pointer string `json:"pointer"`
		Code    string `json:"code"`
	} `json:"conflicts"`
	Applied  bool     `json:"applied"`
	Added    []string `json:"added"`
	Revision int64    `json:"revision"`
}

func TestOpenAPIImportIsPreviewedThenAppliedWithoutFetchingRemoteParts(t *testing.T) {
	lab := kit.NewLab(t, "test")
	shop := kit.ShopCounter(t).Total
	preview := lab.Panel.Do("POST", lab.Policy("/import/openapi"), map[string]any{"document": shopAPI})
	if preview.Status != 200 {
		t.Fatalf("import preview: %d %s", preview.Status, preview.Body)
	}
	var out imported
	kit.JSON(t, preview, &out)
	ids := []string{}
	for _, route := range out.Routes {
		ids = append(ids, route["id"].(string)+":"+route["mode"].(string))
	}
	if out.Title != "Shop" || strings.Join(ids, ",") != "get-product-v1:observe,search-products-v1:observe,upload-file-v1:observe" || out.Applied {
		t.Fatalf("unexpected preview routes: %v %s", ids, preview.Body)
	}
	codes := map[string]string{}
	for _, issue := range out.Unsupported {
		codes[issue.Code] = issue.Pointer
		if issue.Detail == "" {
			t.Errorf("warning without a detail: %+v", issue)
		}
	}
	if codes["remote_ref"] != "/paths/~1search/get/parameters/3" || codes["cookie_param"] == "" || codes["media_type_not_supported"] == "" {
		t.Fatalf("unsupported parts were not shown: %v", codes)
	}
	if len(out.Conflicts) != 1 || out.Conflicts[0].Code != "route_conflict" || !strings.Contains(out.Conflicts[0].Pointer, "{sku}") {
		t.Fatalf("conflicting route was not shown: %s", preview.Body)
	}
	if kit.ShopCounter(t).Total != shop {
		t.Fatal("remote reference was fetched")
	}
	if revision, routes := draft(t, lab); revision != 0 || len(routes) != 0 {
		t.Fatalf("preview wrote to the draft: revision %d, routes %d", revision, len(routes))
	}
	applied := lab.Panel.Do("POST", lab.Policy("/import/openapi"), map[string]any{"document": shopAPI, "apply": true, "revision": 0})
	if applied.Status != 200 {
		t.Fatalf("import: %d %s", applied.Status, applied.Body)
	}
	kit.JSON(t, applied, &out)
	if !out.Applied || len(out.Added) != 3 || out.Revision != 1 {
		t.Fatalf("unexpected import result: %s", applied.Body)
	}
	revision, routes := draft(t, lab)
	if revision != 1 || len(routes) != 3 {
		t.Fatalf("unexpected draft: revision %d, routes %d", revision, len(routes))
	}
	again := lab.Panel.Do("POST", lab.Policy("/import/openapi"), map[string]any{"document": shopAPI, "apply": true, "revision": revision})
	out = imported{}
	kit.JSON(t, again, &out)
	if again.Status != 200 || out.Applied || len(out.Added) != 0 || len(out.Conflicts) != 4 {
		t.Fatalf("repeated import did not show conflicts: %d %s", again.Status, again.Body)
	}
	if after, _ := draft(t, lab); after != revision {
		t.Fatalf("repeated import changed the draft: %d→%d", revision, after)
	}
	stale := lab.Panel.Do("POST", lab.Policy("/import/openapi"), map[string]any{"document": strings.Replace(shopAPI, "/upload", "/upload2", 1), "apply": true, "revision": 0})
	if stale.Status != 409 || stale.Code() != "DRAFT_CHANGED" {
		t.Fatalf("import with a stale revision: %d %s", stale.Status, stale.Body)
	}
	for name, document := range map[string]string{"malformed document": "openapi: [", "Swagger 1.2": "swagger: \"1.2\"\npaths: {}", "OpenAPI 4": "openapi: \"4.0.0\"\npaths: {}", "empty": ""} {
		if reply := lab.Panel.Do("POST", lab.Policy("/import/openapi"), map[string]any{"document": document}); reply.Status != 400 || reply.Code() != "DOCUMENT_INVALID" {
			t.Errorf("%s was accepted: %d %s", name, reply.Status, reply.Body)
		}
	}
	swagger := lab.Panel.Do("POST", lab.Policy("/import/openapi"), map[string]any{"document": "swagger: \"2.0\"\ninfo: {title: Shop, version: \"1\"}\npaths:\n  /catalogue/{sku}:\n    get:\n      parameters:\n        - {name: sku, in: path, type: string, required: true, maxLength: 32}\n        - {name: page, in: query, type: integer, minimum: 1, maximum: 50}\n"})
	var converted struct {
		Format        string `json:"format"`
		FormatVersion string `json:"format_version"`
		Applied       bool   `json:"applied"`
		Routes        []struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"routes"`
	}
	kit.JSON(t, swagger, &converted)
	if swagger.Status != 200 || converted.Format != "swagger" || converted.FormatVersion != "2.0" || converted.Applied || len(converted.Routes) != 1 || converted.Routes[0].Method != "GET" || !strings.HasPrefix(converted.Routes[0].Path, "/catalogue/") {
		t.Errorf("a Swagger 2.0 document was not previewed as one route: %d %s", swagger.Status, swagger.Body)
	}
	viewer := lab.Panel.Invite("read_only")
	if reply := viewer.Do("POST", lab.Policy("/import/openapi"), map[string]any{"document": shopAPI}); reply.Status != 200 {
		t.Errorf("read-only member could not preview: %d", reply.Status)
	}
	if reply := viewer.Do("POST", lab.Policy("/import/openapi"), map[string]any{"document": shopAPI, "apply": true, "revision": revision}); reply.Status != 403 {
		t.Errorf("read-only member imported: %d", reply.Status)
	}
}
