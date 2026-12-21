package openapi

import (
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"go.yaml.in/yaml/v3"

	"wafcore/internal/policy"
)

func swaggerFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/shop-swagger.yaml")
	if err != nil {
		t.Fatalf("could not read Swagger sample document: %v", err)
	}
	return data
}

func swaggerFixtureJSON(t *testing.T) []byte {
	t.Helper()
	var tree yaml.Node
	if err := yaml.Unmarshal(swaggerFixture(t), &tree); err != nil {
		t.Fatalf("could not parse Swagger sample document: %v", err)
	}
	var out strings.Builder
	writeJSON(t, &out, tree.Content[0])
	return []byte(out.String())
}

func TestSwaggerShopMatchesOpenAPIShop(t *testing.T) {
	for _, mode := range []string{"observe", "enforce"} {
		want := run(t, string(fixture(t)), Options{Mode: mode})
		for name, document := range map[string][]byte{"YAML": swaggerFixture(t), "JSON": swaggerFixtureJSON(t)} {
			got := run(t, string(document), Options{Mode: mode})
			if !reflect.DeepEqual(got.Routes, want.Routes) {
				encoded, _ := json.MarshalIndent(got.Routes, "", " ")
				t.Fatalf("%s Swagger routes differ from the OpenAPI routes in %s mode:\n%s", name, mode, encoded)
			}
			if len(got.Unsupported) != 0 || len(got.Conflicts) != 0 {
				t.Fatalf("%s Swagger import reported findings: %+v %+v", name, got.Unsupported, got.Conflicts)
			}
			if got.Title != "Shop API" || got.Version != "1.4.0" || got.Format != "swagger" || got.FormatVersion != "2.0" {
				t.Fatalf("%s Swagger source is reported wrongly: %q %q %q %q", name, got.Title, got.Version, got.Format, got.FormatVersion)
			}
		}
	}
	if source := run(t, string(fixture(t)), Options{}); source.Format != "openapi" || source.FormatVersion != "3.0.3" {
		t.Fatalf("OpenAPI source is reported wrongly: %q %q", source.Format, source.FormatVersion)
	}
}

const legacy = `swagger: "2.0"
info: {title: Legacy, version: "7"}
basePath: /api/v1/
consumes: [application/json, application/xml]
paths:
  /users/{userId}:
    get:
      operationId: getUser
      parameters:
        - {name: userId, in: path, required: true, type: string, maxLength: 36}
        - {name: tags, in: query, type: array, items: {type: string}}
        - {name: session, in: cookie, type: string}
        - {$ref: "https://example.invalid/params.yaml#/Trace"}
      responses: {"200": {description: ok}}
  /users:
    post:
      operationId: createUser
      parameters:
        - {name: body, in: body, required: true, schema: {$ref: "#/definitions/User"}}
      responses: {"201": {description: created}}
  /login:
    post:
      operationId: login
      consumes: [application/x-www-form-urlencoded]
      parameters:
        - {name: user, in: formData, required: true, type: string, minLength: 3}
        - {name: scope, in: formData, type: array, collectionFormat: multi, items: {type: string, enum: [read, write]}}
        - {name: page, in: query, type: integer, minimum: 1}
      responses: {"204": {description: done}}
  /avatar:
    post:
      consumes: [multipart/form-data]
      parameters:
        - {name: file, in: formData, required: true, type: file}
      responses: {"204": {description: done}}
  /status:
    get:
      operationId: status
      produces: [text/plain]
      responses: {"200": {description: ok, schema: {type: object, properties: {up: {type: boolean}}}}}
    post:
      operationId: report
      parameters:
        - {name: body, in: body, schema: {type: object, properties: {ok: {type: boolean}}}}
        - {name: note, in: formData, type: string}
      responses: {"204": {description: done}}
definitions:
  User:
    type: object
    required: [name]
    additionalProperties: false
    properties:
      name: {type: string, maxLength: 80}
      role: {type: string, enum: [admin, member]}
      age: {type: integer, minimum: 0, maximum: 150}
`

func TestSwaggerConversion(t *testing.T) {
	result := run(t, legacy, Options{})
	if result.Format != "swagger" || result.FormatVersion != "2.0" || result.Title != "Legacy" || result.Version != "7" {
		t.Fatalf("source is reported wrongly: %+v", result)
	}
	want := []policy.Route{
		{ID: "post-api-v1-avatar-v1", Method: "POST", Path: "/api/v1/avatar", Mode: "observe", Query: []policy.Param{}, AdditionalQuery: "reject"},
		{ID: "login-v1", Method: "POST", Path: "/api/v1/login", Mode: "observe", AdditionalQuery: "reject",
			Query: []policy.Param{{Name: "page", Type: "integer", Minimum: new(int64(1))}},
			Body: &policy.Body{Kind: "form", MaxBytes: policy.MaxInspectedBody, Required: true, Additional: "reject", Fields: []policy.Param{
				{Name: "user", Type: "string", Required: true, MinLength: new(3)},
				{Name: "scope", Type: "string", Multi: true, Enum: []string{"read", "write"}},
			}}},
		{ID: "status-v1", Method: "GET", Path: "/api/v1/status", Mode: "observe", Query: []policy.Param{}, AdditionalQuery: "reject"},
		{ID: "report-v1", Method: "POST", Path: "/api/v1/status", Mode: "observe", Query: []policy.Param{}, AdditionalQuery: "reject"},
		{ID: "create-user-v1", Method: "POST", Path: "/api/v1/users", Mode: "observe", Query: []policy.Param{}, AdditionalQuery: "reject",
			Body: &policy.Body{Kind: "json", MaxBytes: policy.MaxInspectedBody, Required: true, Additional: "reject", Fields: []policy.Param{
				{Name: "name", Type: "string", Required: true, MaxLength: new(80)},
				{Name: "role", Type: "string", Enum: []string{"admin", "member"}},
				{Name: "age", Type: "integer", Minimum: new(int64(0)), Maximum: new(int64(150))},
			}}},
		{ID: "get-user-v1", Method: "GET", Path: "/api/v1/users/{user_id}", Mode: "observe", Query: []policy.Param{}, AdditionalQuery: "allow",
			PathParams: []policy.Param{{Name: "user_id", Type: "string", Required: true, MaxLength: new(36)}}},
	}
	if !reflect.DeepEqual(result.Routes, want) {
		encoded, _ := json.MarshalIndent(result.Routes, "", " ")
		t.Fatalf("routes are not as expected:\n%s", encoded)
	}
	found := []string{}
	for _, item := range result.Unsupported {
		found = append(found, item.Code+" "+item.Pointer)
	}
	expected := []string{
		"media_type_not_supported /paths/~1avatar/post/parameters/0",
		"malformed /paths/~1status/post/parameters/0",
		"media_type_not_supported /paths/~1users/post/parameters/0",
		"array_style_not_supported /paths/~1users~1{userId}/get/parameters/1",
		"cookie_param /paths/~1users~1{userId}/get/parameters/2",
		"remote_ref /paths/~1users~1{userId}/get/parameters/3",
	}
	if strings.Join(found, "\n") != strings.Join(expected, "\n") {
		t.Fatalf("findings are not as expected:\n%s", strings.Join(found, "\n"))
	}
	if len(result.Conflicts) != 0 {
		t.Fatalf("unexpected conflicts: %+v", result.Conflicts)
	}
}

func TestSwaggerConflictsWithTheDraft(t *testing.T) {
	existing := []policy.Route{{ID: "user-v1", Method: "GET", Path: "/api/v1/users/{id}", Mode: "enforce", Query: []policy.Param{}, AdditionalQuery: "reject",
		PathParams: []policy.Param{{Name: "id", Type: "string", Required: true}}}}
	result := run(t, legacy, Options{Existing: existing})
	if len(result.Conflicts) != 1 || result.Conflicts[0].Code != "route_conflict" || result.Conflicts[0].Pointer != "/paths/~1users~1{userId}/get" || !strings.Contains(result.Conflicts[0].Detail, "user-v1") {
		t.Fatalf("conflict with the draft was not reported: %+v", result.Conflicts)
	}
	for _, route := range result.Routes {
		if route.Method == "GET" && strings.HasPrefix(route.Path, "/api/v1/users/") {
			t.Fatalf("conflicting route was imported: %+v", route)
		}
	}
}

func TestSwaggerBasePath(t *testing.T) {
	route := func(base string) (*Result, error) {
		document := "swagger: '2.0'\ninfo: {title: T, version: '1'}\n" + base + "paths:\n  /t:\n    get: {}\n"
		return Import([]byte(document), Options{})
	}
	for base, want := range map[string]string{"": "/t", "basePath: /\n": "/t", "basePath: /v2\n": "/v2/t", "basePath: /a/b/\n": "/a/b/t"} {
		result, err := route(base)
		if err != nil || len(result.Routes) != 1 || result.Routes[0].Path != want {
			t.Fatalf("base path %q: %+v %v", base, result, err)
		}
	}
	for _, base := range []string{"basePath: v2\n", "basePath: /a/../b\n", "basePath: '/{tenant}'\n", "basePath: [1]\n"} {
		result, err := route(base)
		if err != nil || len(result.Routes) != 0 || issue(result.Unsupported, "path_not_supported") == nil {
			t.Fatalf("invalid base path %q should skip routes with a finding: %+v %v", base, result, err)
		}
	}
}

func TestSwaggerVersions(t *testing.T) {
	for _, document := range []string{"swagger: 2.0\npaths: {}\n", `{"swagger":"2.0","paths":{}}`} {
		if result, err := Import([]byte(document), Options{}); err != nil || result.FormatVersion != "2.0" {
			t.Fatalf("Swagger 2.0 was not accepted: %v", err)
		}
	}
	for name, document := range map[string]string{
		"swagger 1.2":          "swaggerVersion: '1.2'\napis: []\n",
		"swagger 1.2 as field": "swagger: '1.2'\npaths: {}\n",
		"swagger 3":            "swagger: '3.0'\npaths: {}\n",
		"swagger 4":            `{"swagger":"4.0","paths":{}}`,
		"openapi 4":            "openapi: 4.0.0\npaths: {}\n",
		"both fields":          "swagger: '2.0'\nopenapi: 3.0.3\npaths: {}\n",
		"no version":           "paths: {}\n",
	} {
		result, err := Import([]byte(document), Options{})
		if err == nil || result != nil || !strings.Contains(err.Error(), "Swagger 2.0") {
			t.Fatalf("%s should have been rejected naming the supported versions: %v", name, err)
		}
	}
	big := "swagger: '2.0'\npaths: {}\nx-pad: '" + strings.Repeat("a", 1<<20) + "'\n"
	if _, err := Import([]byte(big), Options{}); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("Swagger document over 1 MiB was not rejected: %v", err)
	}
}

func TestSwaggerRemoteReferencesAreNeverFetched(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"name":"q","in":"query","type":"string"}`))
	}))
	defer server.Close()
	ref := "{$ref: '" + server.URL + "/shared.json#/Thing'}"
	document := "swagger: '2.0'\nbasePath: /v1\npaths:\n" +
		"  /a:\n    get:\n      parameters: [" + ref + ", {name: ok, in: query, type: string}]\n" +
		"  /b:\n    post:\n      parameters: [{name: body, in: body, schema: " + ref + "}]\n" +
		"  /c:\n    post:\n      parameters: [{name: body, in: body, schema: {type: object, properties: {far: " + ref + "}}}]\n" +
		"  /d:\n    get:\n      responses:\n        '200': " + ref + "\n" +
		"  /e:\n    get:\n      responses:\n        '200': {description: ok, schema: {type: object, properties: {far: " + ref + "}}}\n" +
		"  /f: " + ref + "\n" +
		"  /g:\n    get:\n      parameters: [{name: q, in: query, type: array, collectionFormat: multi, items: " + ref + "}]\n"
	result := run(t, document, Options{})
	got := []string{}
	for _, item := range result.Unsupported {
		if item.Code == "remote_ref" {
			got = append(got, item.Pointer)
		}
	}
	want := []string{
		"/paths/~1a/get/parameters/0",
		"/paths/~1b/post/parameters/0/schema",
		"/paths/~1c/post/parameters/0/schema/properties/far",
		"/paths/~1d/get/responses/200",
		"/paths/~1e/get/responses/200/schema/properties/far",
		"/paths/~1f",
		"/paths/~1g/get/parameters/0/items",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("remote_ref findings are wrong:\n%s", strings.Join(got, "\n"))
	}
	for _, route := range result.Routes {
		if route.Body != nil || route.Response != nil {
			t.Fatalf("fragment with an external reference should be skipped: %+v", route)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests went to the external source", hits.Load())
	}
}

func TestSwaggerHostileInput(t *testing.T) {
	document := `swagger: "2.0"
paths:
  /loop:
    get:
      parameters: [{$ref: "#/parameters/P"}]
      responses: {"200": {description: ok, schema: {$ref: "#/definitions/Node"}}}
  /deep:
    post:
      parameters: [{name: body, in: body, schema: {$ref: "#/definitions/Node"}}]
  /huge:
    get:
      parameters:
        - {name: a, in: query, type: string, maxLength: 1e400}
        - {name: b, in: query, type: integer, minimum: 99999999999999999999, maximum: -1e30}
        - {name: "c\u0001", in: query, type: string}
        - {name: d, in: query, type: string, x-wafvox-deny: [shell]}
  /a/../b:
    get: {}
  /x/{id}:
    get:
      parameters: [{name: id, in: path, required: true, type: string}, {name: id, in: header, type: string}]
parameters:
  P: {$ref: "#/parameters/P"}
definitions:
  Node: {type: object, properties: {id: {type: integer}, children: {type: array, items: {$ref: "#/definitions/Node"}}}}
`
	result := run(t, document, Options{})
	codes := map[string]string{}
	for _, item := range result.Unsupported {
		codes[item.Pointer] = item.Code
	}
	for pointer, code := range map[string]string{
		"/paths/~1loop/get/parameters/0":               "ref_cycle",
		"/definitions/Node/properties/children/items":  "ref_cycle",
		"/definitions/Node/properties/children":        "nested_body_not_supported",
		"/paths/~1huge/get/parameters/0/maxLength":     "bound_not_supported",
		"/paths/~1huge/get/parameters/1/minimum":       "bound_not_supported",
		"/paths/~1huge/get/parameters/1/maximum":       "bound_not_supported",
		"/paths/~1huge/get/parameters/2":               "name_not_supported",
		"/paths/~1huge/get/parameters/3/x-wafvox-deny": "extension_invalid",
		"/paths/~1a~1..~1b":                            "path_not_supported",
		"/paths/~1x~1{id}/get/parameters/1":            "duplicate_param",
	} {
		if codes[pointer] != code {
			t.Fatalf("expected %s at %s: %+v", code, pointer, result.Unsupported)
		}
	}
	for _, route := range result.Routes {
		if strings.Contains(route.Path, "..") {
			t.Fatalf("traversal path was imported: %+v", route)
		}
		for _, param := range route.Query {
			if strings.ContainsFunc(param.Name, func(r rune) bool { return r < 0x20 }) {
				t.Fatalf("control character in an imported name: %q", param.Name)
			}
		}
	}
}

func TestMutatedSwaggerDocumentsNeverPanicAndAlwaysCompile(t *testing.T) {
	sources := []string{string(swaggerFixture(t)), legacy}
	random := rand.New(rand.NewPCG(11, 2026))
	accepted, withRoutes := 0, 0
	const rounds = 2000
	for round := range rounds {
		document := mutate(random, sources[round%2])
		result, err := Import([]byte(document), Options{})
		if err != nil {
			if result != nil {
				t.Fatalf("a result was returned together with an error:\n%s", document)
			}
			continue
		}
		accepted++
		if result.Routes == nil || result.Unsupported == nil || result.Conflicts == nil {
			t.Fatalf("result lists should be defined even when empty:\n%s", document)
		}
		if len(result.Routes) == 0 {
			continue
		}
		withRoutes++
		if err := shared.check(result.Routes); err != nil {
			encoded, _ := json.Marshal(result.Routes)
			t.Fatalf("generated routes did not compile: %v\n%s\n%s", err, encoded, document)
		}
	}
	if accepted < rounds/10 || withRoutes < rounds/10 {
		t.Fatalf("mutations are not meaningful enough: accepted %d, with routes %d", accepted, withRoutes)
	}
}
