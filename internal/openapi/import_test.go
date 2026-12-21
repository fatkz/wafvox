package openapi

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"wafcore/internal/engine"
	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

const header = "openapi: 3.0.3\ninfo: {title: Trial, version: '1'}\n"

func run(t *testing.T, document string, opts Options) *Result {
	t.Helper()
	result, err := Import([]byte(document), opts)
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if err := shared.check(result.Routes); err != nil {
		t.Fatalf("generated routes did not compile: %v", err)
	}
	return result
}

func get(parameters string) string {
	return header + "paths:\n  /t:\n    get:\n      parameters: " + parameters + "\n"
}

func post(requestBody string) string {
	return header + "paths:\n  /t:\n    post:\n      requestBody: " + requestBody + "\n"
}

func reply(schema string) string {
	return header + "paths:\n  /t:\n    get:\n      responses:\n        '200':\n          content:\n            application/json:\n              schema: " + schema + "\n"
}

func issue(issues []Issue, code string) *Issue {
	for index := range issues {
		if issues[index].Code == code {
			return &issues[index]
		}
	}
	return nil
}

func plain(params []policy.Param) []policy.Param {
	out := append([]policy.Param{}, params...)
	for index := range out {
		out[index].Deny = nil
		out[index].Purpose, out[index].Review = "", false
	}
	return out
}

func TestImportNeverOffersAFieldForReview(t *testing.T) {
	result, err := Import(fixture(t), Options{})
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if len(result.Routes) == 0 {
		t.Fatal("no routes imported")
	}
	described := 0
	for _, route := range result.Routes {
		lists := [][]policy.Param{route.PathParams, route.Query, route.Headers}
		if route.Body != nil {
			lists = append(lists, route.Body.Fields)
		}
		for _, list := range lists {
			for _, param := range list {
				if param.Review {
					t.Fatalf("%s: %s was offered for review by the import", route.ID, param.Name)
				}
				if param.Purpose != "" {
					described++
				}
			}
		}
	}
	if described == 0 {
		t.Fatal("the sample document carries descriptions, yet no purpose was imported")
	}
}

func fixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/shop.yaml")
	if err != nil {
		t.Fatalf("could not read sample document: %v", err)
	}
	return data
}

func fixtureJSON(t *testing.T) []byte {
	t.Helper()
	var tree yaml.Node
	if err := yaml.Unmarshal(fixture(t), &tree); err != nil {
		t.Fatalf("could not parse sample document: %v", err)
	}
	var out strings.Builder
	writeJSON(t, &out, tree.Content[0])
	return []byte(out.String())
}

func writeJSON(t *testing.T, out *strings.Builder, node *yaml.Node) {
	t.Helper()
	switch node.Kind {
	case yaml.MappingNode:
		out.WriteString("{")
		for index := 0; index < len(node.Content); index += 2 {
			if index > 0 {
				out.WriteString(",\n")
			}
			key, _ := json.Marshal(node.Content[index].Value)
			out.Write(key)
			out.WriteString(": ")
			writeJSON(t, out, node.Content[index+1])
		}
		out.WriteString("}")
	case yaml.SequenceNode:
		out.WriteString("[")
		for index, item := range node.Content {
			if index > 0 {
				out.WriteString(", ")
			}
			writeJSON(t, out, item)
		}
		out.WriteString("]")
	default:
		var value any
		if err := node.Decode(&value); err != nil {
			t.Fatalf("could not convert sample document to JSON: %v", err)
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("could not convert sample document to JSON: %v", err)
		}
		out.Write(encoded)
	}
}

func TestShopFixture(t *testing.T) {
	result := run(t, string(fixture(t)), Options{})
	if result.Title != "Shop API" || result.Version != "1.4.0" {
		t.Fatalf("title or version is wrong: %q %q", result.Title, result.Version)
	}
	if len(result.Unsupported) != 0 || len(result.Conflicts) != 0 {
		t.Fatalf("unexpected finding: %+v %+v", result.Unsupported, result.Conflicts)
	}
	want := []policy.Route{
		{
			ID: "create-order-v1", Method: "POST", Path: "/orders", Mode: "observe", Query: []policy.Param{}, AdditionalQuery: "reject",
			Body: &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{
				{Name: "sku", Type: "string", Required: true, Pattern: "[A-Z]{3}-[0-9]{4}"},
				{Name: "quantity", Type: "integer", Required: true, Minimum: new(int64(1)), Maximum: new(int64(10))},
				{Name: "note", Type: "string", MaxLength: new(200)},
				{Name: "gift", Type: "boolean"},
			}},
			Response: &policy.Response{Fields: []string{"id", "status"}},
		},
		{
			ID: "get-product-v1", Method: "GET", Path: "/products/{id}", Mode: "observe", AdditionalQuery: "reject",
			PathParams: []policy.Param{{Name: "id", Type: "integer", Required: true, Minimum: new(int64(1)), Maximum: new(int64(999999)), Purpose: "Product number"}},
			Query:      []policy.Param{{Name: "fields", Type: "string", Multi: true, Enum: []string{"id", "name", "price"}, Purpose: "Returned fields. Repeat the parameter for several."}},
			Headers:    []policy.Param{{Name: "X-Tenant", Type: "string", Pattern: "[a-z0-9-]{1,32}"}},
			Response:   &policy.Response{Fields: []string{"id", "name", "price"}},
		},
		{
			ID: "search-v1", Method: "GET", Path: "/search", Mode: "observe", AdditionalQuery: "reject",
			Query: []policy.Param{
				{Name: "q", Type: "string", Required: true, MinLength: new(1), MaxLength: new(100)},
				{Name: "page", Type: "integer", Minimum: new(int64(1)), Maximum: new(int64(100))},
			},
			Response: &policy.Response{Fields: []string{"query", "page", "items[].id", "items[].name", "items[].price"}},
		},
	}
	if !reflect.DeepEqual(result.Routes, want) {
		got, _ := json.MarshalIndent(result.Routes, "", " ")
		t.Fatalf("routes are not as expected:\n%s", got)
	}
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatalf("could not read starter bundle: %v", err)
	}
	search, orders := result.Routes[2], result.Routes[0]
	for _, route := range bundle.Routes {
		switch route.ID {
		case "search-v1":
			if search.ID != route.ID || search.Method != route.Method || search.Path != route.Path || search.AdditionalQuery != route.AdditionalQuery {
				t.Fatalf("search route does not match the starter bundle: %+v", search)
			}
			if !reflect.DeepEqual(search.Query, plain(route.Query)) {
				t.Fatalf("search query parameters do not match the starter bundle: %+v", search.Query)
			}
			if !reflect.DeepEqual(search.Response, route.Response) {
				t.Fatalf("search response fields do not match the starter bundle: %+v", search.Response)
			}
		case "orders-create-v1":
			expected := *route.Body
			expected.Fields = plain(expected.Fields)
			if !reflect.DeepEqual(*orders.Body, expected) {
				t.Fatalf("order body does not match the starter bundle: %+v", orders.Body)
			}
		}
	}
}

func TestJSONAndYAMLAgree(t *testing.T) {
	fromYAML := run(t, string(fixture(t)), Options{Mode: "enforce"})
	fromJSON := run(t, string(fixtureJSON(t)), Options{Mode: "enforce"})
	if !reflect.DeepEqual(fromYAML, fromJSON) {
		t.Fatalf("JSON and YAML results differ:\n%+v\n%+v", fromYAML, fromJSON)
	}
	if fromJSON.Routes[0].Mode != "enforce" {
		t.Fatalf("requested mode was not applied: %q", fromJSON.Routes[0].Mode)
	}
	again := run(t, string(fixture(t)), Options{Mode: "enforce"})
	if !reflect.DeepEqual(fromYAML, again) {
		t.Fatal("same document gave different results twice")
	}
	encoded, err := json.Marshal(run(t, header, Options{}))
	if err != nil || string(encoded) != `{"title":"Trial","version":"1","format":"openapi","format_version":"3.0.3","routes":[],"unsupported":[],"conflicts":[],"truncated":false}` {
		t.Fatalf("empty result should carry empty lists: %s %v", encoded, err)
	}
}

func TestParameterMapping(t *testing.T) {
	long := strings.Repeat("a", 257)
	many := make([]string, 65)
	for index := range many {
		many[index] = fmt.Sprintf("v%d", index)
	}
	cases := []struct {
		name    string
		schema  string
		want    policy.Param
		code    string
		pointer string
	}{
		{name: "string lengths", schema: `{type: string, minLength: 2, maxLength: 5}`, want: policy.Param{Type: "string", MinLength: new(2), MaxLength: new(5)}},
		{name: "length upper bound is clamped", schema: `{type: string, maxLength: 5000}`, want: policy.Param{Type: "string", MaxLength: new(2048)}, code: "limit_clamped", pointer: "/schema/maxLength"},
		{name: "minimum length is clamped", schema: `{type: string, minLength: 4096}`, want: policy.Param{Type: "string", MinLength: new(2048)}, code: "limit_clamped", pointer: "/schema/minLength"},
		{name: "fractional length", schema: `{type: string, maxLength: 2.5}`, want: policy.Param{Type: "string"}, code: "bound_not_supported", pointer: "/schema/maxLength"},
		{name: "reversed length range", schema: `{type: string, minLength: 9, maxLength: 3}`, want: policy.Param{Type: "string"}, code: "bound_not_supported", pointer: "/schema/minLength"},
		{name: "integer range", schema: `{type: integer, minimum: -3, maximum: 40}`, want: policy.Param{Type: "integer", Minimum: new(int64(-3)), Maximum: new(int64(40))}},
		{name: "decimal bound with an integral value", schema: `{type: number, minimum: 1.0, maximum: 1e2}`, want: policy.Param{Type: "number", Minimum: new(int64(1)), Maximum: new(int64(100))}},
		{name: "fractional bound is dropped", schema: `{type: number, minimum: 0.5, maximum: 9}`, want: policy.Param{Type: "number", Maximum: new(int64(9))}, code: "bound_not_supported", pointer: "/schema/minimum"},
		{name: "fractional bound on an integer", schema: `{type: integer, maximum: 7.5}`, want: policy.Param{Type: "integer"}, code: "bound_not_supported", pointer: "/schema/maximum"},
		{name: "exclusive lower bound 3.0", schema: `{type: integer, minimum: 1, exclusiveMinimum: true, maximum: 5}`, want: policy.Param{Type: "integer", Maximum: new(int64(5))}, code: "bound_not_supported", pointer: "/schema/exclusiveMinimum"},
		{name: "exclusive upper bound 3.1", schema: `{type: integer, minimum: 1, exclusiveMaximum: 10}`, want: policy.Param{Type: "integer", Minimum: new(int64(1))}, code: "bound_not_supported", pointer: "/schema/exclusiveMaximum"},
		{name: "exclusive flag off", schema: `{type: integer, minimum: 1, exclusiveMinimum: false}`, want: policy.Param{Type: "integer", Minimum: new(int64(1))}},
		{name: "reversed number range", schema: `{type: integer, minimum: 9, maximum: 3}`, want: policy.Param{Type: "integer"}, code: "bound_not_supported", pointer: "/schema/minimum"},
		{name: "excessively large limit", schema: `{type: integer, maximum: 9223372036854775807}`, want: policy.Param{Type: "integer"}, code: "bound_not_supported", pointer: "/schema/maximum"},
		{name: "string list", schema: `{type: string, enum: [asc, desc]}`, want: policy.Param{Type: "string", Enum: []string{"asc", "desc"}}},
		{name: "integer list", schema: `{type: integer, enum: [10, 25, 50]}`, want: policy.Param{Type: "integer", Enum: []string{"10", "25", "50"}}},
		{name: "decimal list", schema: `{type: number, enum: [1.5, 2.5]}`, want: policy.Param{Type: "number"}, code: "enum_not_supported", pointer: "/schema/enum"},
		{name: "mixed list", schema: `{type: string, enum: [a, 3]}`, want: policy.Param{Type: "string"}, code: "enum_not_supported", pointer: "/schema/enum"},
		{name: "boolean list", schema: `{type: boolean, enum: [true]}`, want: policy.Param{Type: "boolean"}, code: "enum_not_supported", pointer: "/schema/enum"},
		{name: "long list", schema: `{type: string, enum: [` + strings.Join(many, ", ") + `]}`, want: policy.Param{Type: "string"}, code: "enum_not_supported", pointer: "/schema/enum"},
		{name: "long list value", schema: `{type: string, enum: [` + long + `]}`, want: policy.Param{Type: "string"}, code: "enum_not_supported", pointer: "/schema/enum"},
		{name: "anchored pattern", schema: `{type: string, pattern: '^[a-z]{2,8}$'}`, want: policy.Param{Type: "string", Pattern: "[a-z]{2,8}"}},
		{name: "unanchored pattern keeps its contains meaning", schema: `{type: string, pattern: 'ab+'}`, want: policy.Param{Type: "string", Pattern: `[\s\S]*(?:ab+)[\s\S]*`}},
		{name: "leading anchor only", schema: `{type: string, pattern: '^v[0-9]'}`, want: policy.Param{Type: "string", Pattern: `(?:v[0-9])[\s\S]*`}},
		{name: "escaped dollar is not an anchor", schema: `{type: string, pattern: '^a\$'}`, want: policy.Param{Type: "string", Pattern: `(?:a\$)[\s\S]*`}},
		{name: "anchor inside alternative", schema: `{type: string, pattern: '^a|b$'}`, want: policy.Param{Type: "string"}, code: "pattern_not_supported", pointer: "/schema/pattern"},
		{name: "uncompilable pattern", schema: `{type: string, pattern: '(?=a)b'}`, want: policy.Param{Type: "string"}, code: "pattern_not_supported", pointer: "/schema/pattern"},
		{name: "long pattern", schema: `{type: string, pattern: '^` + long + `$'}`, want: policy.Param{Type: "string"}, code: "pattern_not_supported", pointer: "/schema/pattern"},
		{name: "pattern matching empty", schema: `{type: string, pattern: '^$'}`, want: policy.Param{Type: "string"}, code: "pattern_not_supported", pointer: "/schema/pattern"},
		{name: "unknown format passes silently", schema: `{type: string, format: uuid}`, want: policy.Param{Type: "string"}},
		{name: "binary format", schema: `{type: string, format: binary}`, want: policy.Param{Type: "string"}, code: "binary_not_supported", pointer: "/schema/format"},
		{name: "byte format", schema: `{type: string, format: byte}`, want: policy.Param{Type: "string"}, code: "binary_not_supported", pointer: "/schema/format"},
		{name: "boolean", schema: `{type: boolean}`, want: policy.Param{Type: "boolean"}},
		{name: "type array containing null", schema: `{type: [integer, 'null'], minimum: 0}`, want: policy.Param{Type: "integer", Minimum: new(int64(0))}},
		{name: "array becomes multi-valued", schema: `{type: array, items: {type: integer, minimum: 1}}`, want: policy.Param{Type: "integer", Multi: true, Minimum: new(int64(1))}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := run(t, get(`[{name: p, in: query, schema: `+tc.schema+`}]`), Options{})
			if len(result.Routes) != 1 || len(result.Routes[0].Query) != 1 {
				t.Fatalf("expected a single route with a single parameter: %+v", result)
			}
			tc.want.Name = "p"
			if got := result.Routes[0].Query[0]; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parameter was converted incorrectly: %+v", got)
			}
			if result.Routes[0].AdditionalQuery != "reject" {
				t.Fatalf("additional query policy should be reject: %q", result.Routes[0].AdditionalQuery)
			}
			if tc.code == "" {
				if len(result.Unsupported) != 0 {
					t.Fatalf("unexpected finding: %+v", result.Unsupported)
				}
				return
			}
			want := Issue{Pointer: "/paths/~1t/get/parameters/0" + tc.pointer, Code: tc.code}
			if len(result.Unsupported) != 1 || result.Unsupported[0].Pointer != want.Pointer || result.Unsupported[0].Code != want.Code || result.Unsupported[0].Detail == "" {
				t.Fatalf("expected finding %+v: %+v", want, result.Unsupported)
			}
		})
	}
}

func TestParameterPlacement(t *testing.T) {
	cases := []struct {
		name     string
		document string
		code     string
		pointer  string
		check    func(t *testing.T, result *Result)
	}{
		{
			name:     "required flag and description",
			document: get(`[{name: q, in: query, required: true, description: "first line\nsecond line", schema: {type: string}}]`),
			check: func(t *testing.T, result *Result) {
				got := result.Routes[0].Query[0]
				if !got.Required || got.Purpose != "first line second line" {
					t.Fatalf("required flag or purpose is wrong: %+v", got)
				}
			},
		},
		{
			name:     "long description is truncated",
			document: get(`[{name: q, in: query, description: "` + strings.Repeat("é", 400) + `", schema: {type: string}}]`),
			check: func(t *testing.T, result *Result) {
				if got := result.Routes[0].Query[0].Purpose; got != strings.Repeat("é", 300) {
					t.Fatalf("purpose should be truncated to 300 characters: %d", len([]rune(got)))
				}
			},
		},
		{
			name:     "header is accepted",
			document: get(`[{name: X-Tenant, in: header, required: true, schema: {type: string, maxLength: 32}}]`),
			check: func(t *testing.T, result *Result) {
				want := []policy.Param{{Name: "X-Tenant", Type: "string", Required: true, MaxLength: new(32)}}
				if !reflect.DeepEqual(result.Routes[0].Headers, want) {
					t.Fatalf("header was converted incorrectly: %+v", result.Routes[0].Headers)
				}
			},
		},
		{
			name:     "forbidden header",
			document: get(`[{name: Authorization, in: header, schema: {type: string}}]`),
			code:     "header_not_allowed", pointer: "/paths/~1t/get/parameters/0",
			check: func(t *testing.T, result *Result) {
				if len(result.Routes[0].Headers) != 0 || result.Routes[0].AdditionalQuery != "reject" {
					t.Fatalf("forbidden header should not enter the route: %+v", result.Routes[0])
				}
			},
		},
		{
			name:     "forwarded header",
			document: get(`[{name: X-Forwarded-For, in: header, schema: {type: string}}]`),
			code:     "header_not_allowed", pointer: "/paths/~1t/get/parameters/0",
		},
		{
			name:     "cookie parameter",
			document: get(`[{name: session, in: cookie, schema: {type: string}}]`),
			code:     "cookie_param", pointer: "/paths/~1t/get/parameters/0",
			check: func(t *testing.T, result *Result) {
				if len(result.Routes[0].Query) != 0 || len(result.Routes[0].Headers) != 0 {
					t.Fatalf("cookie parameter should not enter the route: %+v", result.Routes[0])
				}
			},
		},
		{
			name:     "array with explode off",
			document: get(`[{name: ids, in: query, explode: false, schema: {type: array, items: {type: integer}}}]`),
			code:     "array_style_not_supported", pointer: "/paths/~1t/get/parameters/0",
			check: func(t *testing.T, result *Result) {
				if len(result.Routes[0].Query) != 0 || result.Routes[0].AdditionalQuery != "allow" {
					t.Fatalf("skipped query parameter should not cause a legitimate request to be rejected: %+v", result.Routes[0])
				}
			},
		},
		{
			name:     "space-delimited array",
			document: get(`[{name: ids, in: query, style: spaceDelimited, schema: {type: array, items: {type: integer}}}]`),
			code:     "array_style_not_supported", pointer: "/paths/~1t/get/parameters/0",
		},
		{
			name:     "array with object items",
			document: get(`[{name: ids, in: query, schema: {type: array, items: {type: object}}}]`),
			code:     "array_style_not_supported", pointer: "/paths/~1t/get/parameters/0",
		},
		{
			name:     "array in header",
			document: get(`[{name: X-Ids, in: header, schema: {type: array, items: {type: integer}}}]`),
			code:     "array_style_not_supported", pointer: "/paths/~1t/get/parameters/0",
		},
		{
			name:     "open form array",
			document: get(`[{name: ids, in: query, style: form, explode: true, schema: {type: array, items: {type: string, maxLength: 8}}}]`),
			check: func(t *testing.T, result *Result) {
				want := []policy.Param{{Name: "ids", Type: "string", Multi: true, MaxLength: new(8)}}
				if !reflect.DeepEqual(result.Routes[0].Query, want) {
					t.Fatalf("array was not converted to a multi-valued parameter: %+v", result.Routes[0].Query)
				}
			},
		},
		{
			name:     "composite schema",
			document: get(`[{name: q, in: query, schema: {oneOf: [{type: string}, {type: integer}]}}]`),
			code:     "composition_not_supported", pointer: "/paths/~1t/get/parameters/0/schema",
		},
		{
			name:     "object parameter",
			document: get(`[{name: q, in: query, schema: {type: object}}]`),
			code:     "type_not_supported", pointer: "/paths/~1t/get/parameters/0/schema",
		},
		{
			name:     "name format",
			document: get(`[{name: "a b", in: query, schema: {type: string}}]`),
			code:     "name_not_supported", pointer: "/paths/~1t/get/parameters/0",
		},
		{
			name:     "name that cannot be converted to a rule ID",
			document: get(`[{name: "_.", in: query, schema: {type: string}}]`),
			code:     "name_not_supported", pointer: "/paths/~1t/get/parameters/0",
		},
		{
			name:     "duplicate parameter",
			document: get(`[{name: q, in: query, schema: {type: string}}, {name: q, in: query, schema: {type: integer}}]`),
			code:     "duplicate_param", pointer: "/paths/~1t/get/parameters/1",
			check: func(t *testing.T, result *Result) {
				if len(result.Routes[0].Query) != 1 || result.Routes[0].Query[0].Type != "string" {
					t.Fatalf("first definition should be kept: %+v", result.Routes[0].Query)
				}
			},
		},
		{
			name:     "header and query with the same name",
			document: get(`[{name: tenant, in: query, schema: {type: string}}, {name: Tenant, in: header, schema: {type: string}}]`),
			code:     "duplicate_param", pointer: "/paths/~1t/get/parameters/1",
		},
		{
			name:     "path parameter missing from the template",
			document: get(`[{name: id, in: path, required: true, schema: {type: integer}}]`),
			code:     "path_param_mismatch", pointer: "/paths/~1t/get/parameters/0",
			check: func(t *testing.T, result *Result) {
				if len(result.Routes) != 0 {
					t.Fatalf("mismatching route should be skipped: %+v", result.Routes)
				}
			},
		},
		{
			name:     "undefined template parameter",
			document: header + "paths:\n  /users/{id}:\n    get: {}\n",
			code:     "path_param_mismatch", pointer: "/paths/~1users~1{id}/get",
			check: func(t *testing.T, result *Result) {
				if len(result.Routes) != 0 {
					t.Fatalf("mismatching route should be skipped: %+v", result.Routes)
				}
			},
		},
		{
			name:     "path and operation parameters are merged",
			document: header + "paths:\n  /users/{userId}:\n    parameters:\n      - {name: userId, in: path, required: true, schema: {type: string}}\n      - {name: lang, in: query, schema: {type: string}}\n      - {name: page, in: query, schema: {type: integer}}\n    get:\n      parameters:\n        - {name: userId, in: path, required: true, schema: {type: integer, minimum: 1}}\n        - {name: lang, in: query, schema: {type: string, enum: [fr, en]}}\n",
			check: func(t *testing.T, result *Result) {
				want := policy.Route{
					ID: "get-users-user-id-v1", Method: "GET", Path: "/users/{user_id}", Mode: "observe", AdditionalQuery: "reject",
					PathParams: []policy.Param{{Name: "user_id", Type: "integer", Required: true, Minimum: new(int64(1))}},
					Query:      []policy.Param{{Name: "lang", Type: "string", Enum: []string{"fr", "en"}}, {Name: "page", Type: "integer"}},
				}
				if !reflect.DeepEqual(result.Routes, []policy.Route{want}) {
					t.Fatalf("operation-level definition should take precedence: %+v", result.Routes)
				}
			},
		},
		{
			name:     "unsupported path",
			document: header + "paths:\n  /files/{name}.json:\n    get: {}\n",
			code:     "path_not_supported", pointer: "/paths/~1files~1{name}.json",
		},
		{
			name:     "trace method",
			document: header + "paths:\n  /t:\n    trace: {}\n    head: {}\n",
			code:     "method_not_supported", pointer: "/paths/~1t/trace",
			check: func(t *testing.T, result *Result) {
				if len(result.Routes) != 1 || result.Routes[0].Method != "HEAD" || result.Routes[0].ID != "head-t-v1" {
					t.Fatalf("expected only the HEAD route: %+v", result.Routes)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := run(t, tc.document, Options{})
			if tc.code == "" && len(result.Unsupported) != 0 {
				t.Fatalf("unexpected finding: %+v", result.Unsupported)
			}
			if tc.code != "" {
				found := issue(result.Unsupported, tc.code)
				if found == nil || found.Pointer != tc.pointer || found.Detail == "" {
					t.Fatalf("expected finding %s at %s: %+v", tc.code, tc.pointer, result.Unsupported)
				}
			}
			if tc.check != nil {
				tc.check(t, result)
			}
		})
	}
}

func TestRequestBody(t *testing.T) {
	const base = "/paths/~1t/post/requestBody"
	cases := []struct {
		name     string
		document string
		code     string
		pointer  string
		want     *policy.Body
	}{
		{
			name:     "closed JSON object",
			document: post(`{required: true, content: {application/json: {schema: {type: object, additionalProperties: false, required: [name], properties: {name: {type: string, maxLength: 40, description: Name}, age: {type: integer, minimum: 0}}}}}}`),
			want: &policy.Body{Kind: "json", MaxBytes: 65536, Required: true, Additional: "reject", Fields: []policy.Param{
				{Name: "name", Type: "string", Required: true, MaxLength: new(40), Purpose: "Name"},
				{Name: "age", Type: "integer", Minimum: new(int64(0))},
			}},
		},
		{
			name:     "open JSON object and body limit",
			document: post(`{x-waf-max-bytes: 1024, content: {'application/json; charset=utf-8': {schema: {type: object, properties: {ok: {type: boolean}}}}}}`),
			want:     &policy.Body{Kind: "json", MaxBytes: 1024, Additional: "allow", Fields: []policy.Param{{Name: "ok", Type: "boolean"}}},
		},
		{
			name:     "large body limit is clamped",
			document: post(`{x-waf-max-bytes: 999999, content: {application/json: {schema: {type: object}}}}`),
			code:     "limit_clamped", pointer: base + "/x-waf-max-bytes",
			want: &policy.Body{Kind: "json", MaxBytes: 65536, Additional: "allow", Fields: []policy.Param{}},
		},
		{
			name:     "invalid body limit",
			document: post(`{x-waf-max-bytes: 0, content: {application/json: {schema: {type: object}}}}`),
			code:     "extension_invalid", pointer: base + "/x-waf-max-bytes",
			want: &policy.Body{Kind: "json", MaxBytes: 65536, Additional: "allow", Fields: []policy.Param{}},
		},
		{
			name:     "nested fields are skipped and the body is opened",
			document: post(`{content: {application/json: {schema: {type: object, additionalProperties: false, properties: {id: {type: integer}, address: {type: object, properties: {city: {type: string}}}, tags: {type: array, items: {type: string}}}}}}}`),
			code:     "nested_body_not_supported", pointer: base + "/content/application~1json/schema/properties/address",
			want: &policy.Body{Kind: "json", MaxBytes: 65536, Additional: "allow", Fields: []policy.Param{{Name: "id", Type: "integer"}}},
		},
		{
			name:     "form body",
			document: post(`{required: true, content: {application/x-www-form-urlencoded: {schema: {type: object, additionalProperties: false, required: [email], properties: {email: {type: string, maxLength: 254}, topics: {type: array, items: {type: string, enum: [a, b]}}}}}}}`),
			want: &policy.Body{Kind: "form", MaxBytes: 65536, Required: true, Additional: "reject", Fields: []policy.Param{
				{Name: "email", Type: "string", Required: true, MaxLength: new(254)},
				{Name: "topics", Type: "string", Multi: true, Enum: []string{"a", "b"}},
			}},
		},
		{
			name:     "nested object in form",
			document: post(`{content: {application/x-www-form-urlencoded: {schema: {type: object, additionalProperties: false, properties: {a: {type: string}, b: {type: object}}}}}}`),
			code:     "nested_body_not_supported", pointer: base + "/content/application~1x-www-form-urlencoded/schema/properties/b",
			want: &policy.Body{Kind: "form", MaxBytes: 65536, Additional: "allow", Fields: []policy.Param{{Name: "a", Type: "string"}}},
		},
		{
			name:     "multipart body",
			document: post(`{content: {multipart/form-data: {schema: {type: object, properties: {file: {type: string, format: binary}}}}}}`),
			code:     "media_type_not_supported", pointer: base + "/content/multipart~1form-data",
		},
		{
			name:     "another content type",
			document: post(`{content: {text/plain: {schema: {type: string}}}}`),
			code:     "media_type_not_supported", pointer: base + "/content/text~1plain",
		},
		{
			name:     "another type next to JSON",
			document: post(`{content: {application/xml: {schema: {type: object}}, application/json: {schema: {type: object, additionalProperties: false, properties: {a: {type: string}}}}}}`),
			code:     "media_type_not_supported", pointer: base + "/content/application~1xml",
			want: &policy.Body{Kind: "json", MaxBytes: 65536, Additional: "reject", Fields: []policy.Param{{Name: "a", Type: "string"}}},
		},
		{
			name:     "array-rooted body",
			document: post(`{content: {application/json: {schema: {type: array, items: {type: string}}}}}`),
			code:     "body_schema_not_supported", pointer: base + "/content/application~1json/schema",
		},
		{
			name:     "composite body schema",
			document: post(`{content: {application/json: {schema: {allOf: [{type: object}]}}}}`),
			code:     "composition_not_supported", pointer: base + "/content/application~1json/schema",
		},
		{
			name:     "composite field schema",
			document: post(`{content: {application/json: {schema: {type: object, additionalProperties: false, properties: {a: {anyOf: [{type: string}]}, b: {type: string, not: {enum: [x]}}, c: {type: string, discriminator: {propertyName: k}}, d: {type: string}}}}}}`),
			code:     "composition_not_supported", pointer: base + "/content/application~1json/schema/properties/a",
			want: &policy.Body{Kind: "json", MaxBytes: 65536, Additional: "allow", Fields: []policy.Param{{Name: "d", Type: "string"}}},
		},
		{
			name:     "binary field",
			document: post(`{content: {application/json: {schema: {type: object, properties: {blob: {type: string, format: byte}}}}}}`),
			code:     "binary_not_supported", pointer: base + "/content/application~1json/schema/properties/blob/format",
			want: &policy.Body{Kind: "json", MaxBytes: 65536, Additional: "allow", Fields: []policy.Param{{Name: "blob", Type: "string"}}},
		},
		{
			name:     "field without type",
			document: post(`{content: {application/json: {schema: {type: object, additionalProperties: false, properties: {any: {}}}}}}`),
			code:     "type_not_supported", pointer: base + "/content/application~1json/schema/properties/any",
			want: &policy.Body{Kind: "json", MaxBytes: 65536, Additional: "allow", Fields: []policy.Param{}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := run(t, tc.document, Options{})
			if len(result.Routes) != 1 {
				t.Fatalf("expected a single route: %+v", result)
			}
			if !reflect.DeepEqual(result.Routes[0].Body, tc.want) {
				t.Fatalf("body was converted incorrectly: %+v", result.Routes[0].Body)
			}
			if tc.code == "" {
				if len(result.Unsupported) != 0 {
					t.Fatalf("unexpected finding: %+v", result.Unsupported)
				}
				return
			}
			found := issue(result.Unsupported, tc.code)
			if found == nil || found.Pointer != tc.pointer || found.Detail == "" {
				t.Fatalf("expected finding %s at %s: %+v", tc.code, tc.pointer, result.Unsupported)
			}
		})
	}
	for _, method := range []string{"get", "head", "options"} {
		t.Run("cannot carry a body "+method, func(t *testing.T) {
			document := header + "paths:\n  /t:\n    " + method + ":\n      requestBody: {content: {application/json: {schema: {type: object}}}}\n"
			result := run(t, document, Options{})
			found := issue(result.Unsupported, "body_not_allowed")
			if found == nil || found.Pointer != "/paths/~1t/"+method+"/requestBody" {
				t.Fatalf("expected body_not_allowed: %+v", result.Unsupported)
			}
			if len(result.Routes) != 1 || result.Routes[0].Body != nil {
				t.Fatalf("body definition should be ignored: %+v", result.Routes)
			}
		})
	}
}

func TestResponseFields(t *testing.T) {
	const base = "/paths/~1t/get/responses/200/content/application~1json/schema"
	deep := `{type: string}`
	for range 9 {
		deep = `{type: object, properties: {n: ` + deep + `}}`
	}
	wide := make([]string, 257)
	for index := range wide {
		wide[index] = fmt.Sprintf("f%d: {type: string}", index)
	}
	cases := []struct {
		name    string
		schema  string
		want    []string
		pointer string
	}{
		{name: "flat fields", schema: `{type: object, properties: {id: {type: integer}, name: {type: string}}}`, want: []string{"id", "name"}},
		{name: "nested objects and arrays", schema: `{type: object, additionalProperties: false, properties: {meta: {type: object, properties: {total: {type: integer}, cursor: {type: object, properties: {next: {type: string}}}}}, tags: {type: array, items: {type: string}}, items: {type: array, items: {type: object, properties: {id: {type: integer}, owner: {type: object, properties: {name: {type: string}}}}}}}}`, want: []string{"meta.total", "meta.cursor.next", "tags[]", "items[].id", "items[].owner.name"}},
		{name: "root open to additional fields", schema: `{type: object, additionalProperties: true, properties: {id: {type: integer}}}`, pointer: base},
		{name: "additional fields with schema", schema: `{type: object, additionalProperties: {type: string}}`, pointer: base},
		{name: "inner object open to additional fields", schema: `{type: object, properties: {meta: {type: object, additionalProperties: true}}}`, pointer: base + "/properties/meta"},
		{name: "inner object with undefined fields", schema: `{type: object, properties: {meta: {type: object}}}`, pointer: base + "/properties/meta"},
		{name: "array root", schema: `{type: array, items: {type: object, properties: {id: {type: integer}}}}`, pointer: base},
		{name: "scalar root", schema: `{type: string}`, pointer: base},
		{name: "root without fields", schema: `{type: object}`, pointer: base},
		{name: "array within array", schema: `{type: object, properties: {grid: {type: array, items: {type: array, items: {type: integer}}}}}`, pointer: base + "/properties/grid/items"},
		{name: "very deep schema", schema: deep, pointer: base + strings.Repeat("/properties/n", 8)},
		{name: "too many fields", schema: `{type: object, properties: {` + strings.Join(wide, ", ") + `}}`, pointer: base + "/properties/f256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := run(t, reply(tc.schema), Options{})
			if len(result.Routes) != 1 {
				t.Fatalf("expected a single route: %+v", result)
			}
			if tc.want != nil {
				if result.Routes[0].Response == nil || !reflect.DeepEqual(result.Routes[0].Response.Fields, tc.want) || len(result.Unsupported) != 0 {
					t.Fatalf("response fields are wrong: %+v %+v", result.Routes[0].Response, result.Unsupported)
				}
				return
			}
			if result.Routes[0].Response != nil {
				t.Fatalf("open schema should not generate a response policy: %+v", result.Routes[0].Response)
			}
			if len(result.Unsupported) != 1 || result.Unsupported[0].Code != "response_open_schema" || result.Unsupported[0].Pointer != tc.pointer {
				t.Fatalf("expected response_open_schema at %s: %+v", tc.pointer, result.Unsupported)
			}
		})
	}
	t.Run("first 2xx JSON response is selected", func(t *testing.T) {
		document := header + "paths:\n  /t:\n    post:\n      responses:\n        '404': {content: {application/json: {schema: {type: object, properties: {error: {type: string}}}}}}\n        '201': {content: {application/json: {schema: {type: object, properties: {created: {type: integer}}}}}}\n        '200': {content: {text/plain: {schema: {type: string}}}}\n        '204': {description: empty}\n"
		result := run(t, document, Options{})
		if result.Routes[0].Response == nil || !reflect.DeepEqual(result.Routes[0].Response.Fields, []string{"created"}) || len(result.Unsupported) != 0 {
			t.Fatalf("expected the fields of the 201 response: %+v %+v", result.Routes[0].Response, result.Unsupported)
		}
	})
	t.Run("generated field list validates the response in the engine", func(t *testing.T) {
		result := run(t, string(fixture(t)), Options{})
		bundle, err := starter.Bundle()
		if err != nil {
			t.Fatalf("could not read starter bundle: %v", err)
		}
		bundle.Routes = result.Routes
		snapshot, err := engine.Compile(bundle)
		if err != nil {
			t.Fatalf("routes did not compile: %v", err)
		}
		defer snapshot.Close()
		if verdict := snapshot.CheckResponse("search-v1", []byte(`{"query":"a","page":1,"items":[{"id":1,"name":"x","price":2.5}]}`)); !verdict.OK {
			t.Fatalf("response matching the schema was rejected: %+v", verdict)
		}
		if verdict := snapshot.CheckResponse("search-v1", []byte(`{"query":"a","items":[{"id":1,"cost":1}]}`)); verdict.OK || verdict.Field != "items[].cost" {
			t.Fatalf("field missing from the schema should be caught: %+v", verdict)
		}
	})
}

func TestLimits(t *testing.T) {
	t.Run("query parameter limit", func(t *testing.T) {
		params := make([]string, 65)
		for index := range params {
			params[index] = fmt.Sprintf("{name: p%02d, in: query, schema: {type: string}}", index)
		}
		result := run(t, get("["+strings.Join(params, ", ")+"]"), Options{})
		if len(result.Routes[0].Query) != 64 || result.Routes[0].AdditionalQuery != "allow" {
			t.Fatalf("expected 64 parameters and open additional query: %d %q", len(result.Routes[0].Query), result.Routes[0].AdditionalQuery)
		}
		if len(result.Unsupported) != 1 || result.Unsupported[0].Code != "limit_exceeded" || result.Unsupported[0].Pointer != "/paths/~1t/get/parameters/64" {
			t.Fatalf("expected limit_exceeded: %+v", result.Unsupported)
		}
	})
	t.Run("header limit", func(t *testing.T) {
		params := make([]string, 17)
		for index := range params {
			params[index] = fmt.Sprintf("{name: X-H%02d, in: header, schema: {type: string}}", index)
		}
		result := run(t, get("["+strings.Join(params, ", ")+"]"), Options{})
		if len(result.Routes[0].Headers) != 16 {
			t.Fatalf("expected 16 headers: %d", len(result.Routes[0].Headers))
		}
		if len(result.Unsupported) != 1 || result.Unsupported[0].Code != "limit_exceeded" || result.Unsupported[0].Pointer != "/paths/~1t/get/parameters/16" {
			t.Fatalf("expected limit_exceeded: %+v", result.Unsupported)
		}
	})
	t.Run("route limit", func(t *testing.T) {
		var document strings.Builder
		document.WriteString(header + "paths:\n")
		for index := range 2001 {
			fmt.Fprintf(&document, "  /r%04d:\n    get: {}\n", index)
		}
		result, err := Import([]byte(document.String()), Options{})
		if err != nil {
			t.Fatalf("import failed: %v", err)
		}
		if len(result.Routes) != 2000 {
			t.Fatalf("expected 2000 routes: %d", len(result.Routes))
		}
		if len(result.Unsupported) != 1 || result.Unsupported[0].Code != "limit_exceeded" || result.Unsupported[0].Pointer != "/paths/~1r2000/get" {
			t.Fatalf("expected limit_exceeded: %+v", result.Unsupported)
		}
		bundle, err := starter.Bundle()
		if err != nil {
			t.Fatalf("could not read starter bundle: %v", err)
		}
		bundle.Routes = result.Routes
		if err := bundle.Validate(); err != nil {
			t.Fatalf("bundle with 2000 routes was not validated: %v", err)
		}
	})
	t.Run("heaviest parameters compile", func(t *testing.T) {
		values := make([]string, 64)
		for index := range values {
			values[index] = fmt.Sprintf("%c%s", 'a'+index%26, strings.Repeat("z", 250)+fmt.Sprint(index))
		}
		params := make([]string, 8)
		for index := range params {
			params[index] = fmt.Sprintf("{name: p%02d, in: query, required: true, schema: {type: array, items: {type: string, minLength: 1, maxLength: 2048, pattern: '^%s$', enum: [%s]}}}", index, strings.Repeat("[a-z]", 50), strings.Join(values, ", "))
		}
		result := run(t, get("["+strings.Join(params, ", ")+"]"), Options{})
		if len(result.Routes[0].Query) != 8 || len(result.Routes[0].Query[0].Enum) != 64 || len(result.Routes[0].Query[0].Pattern) != 250 || len(result.Unsupported) != 0 {
			t.Fatalf("heavy parameters should be taken in full: %+v", result.Unsupported)
		}
	})
}

func TestConflicts(t *testing.T) {
	t.Run("same path shape", func(t *testing.T) {
		document := header + "paths:\n  /users/{name}:\n    get:\n      operationId: byName\n      parameters: [{name: name, in: path, required: true, schema: {type: string}}]\n    delete:\n      parameters: [{name: name, in: path, required: true, schema: {type: string}}]\n  /users/{id}:\n    get:\n      operationId: byId\n      parameters: [{name: id, in: path, required: true, schema: {type: integer}}]\n  /users/me:\n    get: {}\n"
		result := run(t, document, Options{})
		ids := []string{}
		for _, route := range result.Routes {
			ids = append(ids, route.ID)
		}
		if !reflect.DeepEqual(ids, []string{"get-users-me-v1", "by-id-v1", "delete-users-name-v1"}) {
			t.Fatalf("conflicting route should be left out: %v", ids)
		}
		if len(result.Conflicts) != 1 || result.Conflicts[0].Code != "route_conflict" || result.Conflicts[0].Pointer != "/paths/~1users~1{name}/get" || !strings.Contains(result.Conflicts[0].Detail, "/paths/~1users~1{id}/get") {
			t.Fatalf("conflict finding is wrong: %+v", result.Conflicts)
		}
	})
	t.Run("conflict with a route in the draft", func(t *testing.T) {
		bundle, err := starter.Bundle()
		if err != nil {
			t.Fatalf("could not read starter bundle: %v", err)
		}
		existing := append(bundle.Routes, policy.Route{ID: "user-v1", Method: "GET", Path: "/users/{id}"})
		document := header + "paths:\n  /search:\n    get: {operationId: search}\n    post: {operationId: search}\n  /users/{name}:\n    get:\n      parameters: [{name: name, in: path, required: true, schema: {type: string}}]\n"
		result := run(t, document, Options{Existing: existing})
		if len(result.Routes) != 1 || result.Routes[0].Method != "POST" || result.Routes[0].ID != "search-2-v1" {
			t.Fatalf("expected only the non-conflicting route and a unique ID: %+v", result.Routes)
		}
		want := []Issue{{Pointer: "/paths/~1search/get", Code: "route_conflict"}, {Pointer: "/paths/~1users~1{name}/get", Code: "route_conflict"}}
		if len(result.Conflicts) != 2 {
			t.Fatalf("expected two conflicts: %+v", result.Conflicts)
		}
		for index, found := range result.Conflicts {
			if found.Pointer != want[index].Pointer || found.Code != want[index].Code || found.Detail == "" {
				t.Fatalf("conflict finding is wrong: %+v", result.Conflicts)
			}
		}
		if !strings.Contains(result.Conflicts[0].Detail, "search-v1") || !strings.Contains(result.Conflicts[1].Detail, "user-v1") {
			t.Fatalf("conflict should name the existing route: %+v", result.Conflicts)
		}
		merged := append(bundle.Routes, result.Routes...)
		if err := compiles(merged); err != nil {
			t.Fatalf("routes merged with the draft did not compile: %v", err)
		}
	})
	t.Run("duplicate ID gets a numeric suffix", func(t *testing.T) {
		document := header + "paths:\n  /a:\n    get: {operationId: List Items!}\n  /b:\n    get: {operationId: listItems}\n  /c:\n    get: {operationId: list-items}\n  /:\n    get: {operationId: '***'}\n"
		result := run(t, document, Options{})
		ids := []string{}
		for _, route := range result.Routes {
			ids = append(ids, route.ID)
		}
		if !reflect.DeepEqual(ids, []string{"get-v1", "list-items-v1", "list-items-2-v1", "list-items-3-v1"}) || len(result.Conflicts) != 0 {
			t.Fatalf("IDs should be unique and free of conflicts: %v %+v", ids, result.Conflicts)
		}
	})
	t.Run("sorted by path then method", func(t *testing.T) {
		document := header + "paths:\n  /b:\n    put: {}\n    get: {}\n    delete: {}\n  /a:\n    post: {}\n    patch: {}\n    options: {}\n"
		result := run(t, document, Options{})
		order := []string{}
		for _, route := range result.Routes {
			order = append(order, route.Method+" "+route.Path)
		}
		if !reflect.DeepEqual(order, []string{"OPTIONS /a", "PATCH /a", "POST /a", "DELETE /b", "GET /b", "PUT /b"}) {
			t.Fatalf("routes are not sorted: %v", order)
		}
	})
	t.Run("findings sorted by location", func(t *testing.T) {
		document := header + "paths:\n  /z:\n    get:\n      parameters: [{name: c, in: cookie, schema: {type: string}}]\n  /a:\n    get:\n      parameters: [{name: c, in: cookie, schema: {type: string}}, {name: Host, in: header, schema: {type: string}}]\n"
		result := run(t, document, Options{})
		pointers := []string{}
		for _, found := range result.Unsupported {
			pointers = append(pointers, found.Pointer)
		}
		if !reflect.DeepEqual(pointers, []string{"/paths/~1a/get/parameters/0", "/paths/~1a/get/parameters/1", "/paths/~1z/get/parameters/0"}) {
			t.Fatalf("findings are not sorted: %v", pointers)
		}
	})
}
