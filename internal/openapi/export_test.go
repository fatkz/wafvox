package openapi

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"wafcore/internal/policy"
)

func exported(t *testing.T, routes []policy.Route, format string) []byte {
	t.Helper()
	document, err := Export(routes, Meta{Title: "shop.example.com", Version: "draft-3", Site: "shop.example.com", Source: "draft", Revision: 3, Format: format})
	if err != nil {
		t.Fatalf("export failed: %v", err)
	}
	return document
}

func richRoutes() []policy.Route {
	return []policy.Route{
		{ID: "home_v2", Method: "GET", Path: "/", Mode: "enforce", Query: []policy.Param{}, AdditionalQuery: "allow"},
		{ID: "login-v1", Method: "POST", Path: "/login", Mode: "enforce", AdditionalQuery: "reject",
			Query: []policy.Param{{Name: "next", Type: "string", Pattern: "/[a-z/]*", Deny: []string{"control"}}},
			Body: &policy.Body{Kind: "form", MaxBytes: 2048, Required: true, Additional: "reject", Fields: []policy.Param{
				{Name: "user", Type: "string", Required: true, MinLength: new(3), MaxLength: new(64), Purpose: "Login name"},
				{Name: "scope", Type: "string", Multi: true, Enum: []string{"read", "write"}},
				{Name: "remember", Type: "boolean"},
			}}},
		{ID: "orders-list", Method: "GET", Path: "/orders", Mode: "enforce", AdditionalQuery: "reject",
			Query: []policy.Param{
				{Name: "status", Type: "string", Multi: true, Enum: []string{"open", "closed"}, Deny: []string{"html_tag", "control"}},
				{Name: "limit", Type: "integer", Required: true, Minimum: new(int64(1)), Maximum: new(int64(100)), Enum: []string{"10", "50", "100"}},
				{Name: "price", Type: "number", Minimum: new(int64(-5)), Maximum: new(int64(5000))},
			},
			Headers:  []policy.Param{{Name: "X-Tenant", Type: "string", Required: true, Pattern: "[a-z0-9-]{1,32}"}},
			Response: &policy.Response{Fields: []string{"total", "items[].id", "items[].tags[]", "items[].owner.name", "next"}}},
		{ID: "orders-create", Method: "POST", Path: "/orders", Mode: "enforce", Query: []policy.Param{}, AdditionalQuery: "reject",
			Body: &policy.Body{Kind: "json", MaxBytes: policy.MaxInspectedBody, Required: false, Additional: "allow", Fields: []policy.Param{
				{Name: "sku", Type: "string", Required: true, Pattern: "[A-Z]{3}-[0-9]{4}", Deny: []string{"html_tag"}},
				{Name: "quantity", Type: "integer", Required: true, Minimum: new(int64(1)), Maximum: new(int64(10))},
			}},
			Response: &policy.Response{Fields: []string{"id"}}},
		{ID: "order-v1", Method: "DELETE", Path: "/orders/{order_id}/lines/{line}", Mode: "enforce", Query: []policy.Param{}, AdditionalQuery: "reject",
			PathParams: []policy.Param{
				{Name: "order_id", Type: "integer", Required: true, Minimum: new(int64(1)), Purpose: "Order number"},
				{Name: "line", Type: "string", Required: true, MaxLength: new(8), Enum: []string{"a", "b"}},
			}},
		{ID: "empty-body", Method: "PUT", Path: "/flags", Mode: "enforce", Query: []policy.Param{}, AdditionalQuery: "reject",
			Body: &policy.Body{Kind: "json", MaxBytes: 128, Required: true, Additional: "reject", Fields: []policy.Param{}}},
	}
}

func TestExportRoundTrip(t *testing.T) {
	routes := richRoutes()
	for _, format := range []string{"json", "yaml"} {
		result := run(t, string(exported(t, routes, format)), Options{Mode: "enforce"})
		if len(result.Unsupported) != 0 || len(result.Conflicts) != 0 {
			t.Fatalf("%s export re-imported with findings: %+v %+v", format, result.Unsupported, result.Conflicts)
		}
		if result.Format != "openapi" || result.FormatVersion != "3.1.0" {
			t.Fatalf("%s export is not OpenAPI 3.1: %q %q", format, result.Format, result.FormatVersion)
		}
		want := append([]policy.Route{}, routes...)
		got := map[string]policy.Route{}
		for _, route := range result.Routes {
			got[route.ID] = route
		}
		for _, route := range want {
			if !reflect.DeepEqual(got[route.ID], route) {
				a, _ := json.MarshalIndent(route, "", " ")
				b, _ := json.MarshalIndent(got[route.ID], "", " ")
				t.Fatalf("%s round trip changed %s:\nwant %s\ngot  %s", format, route.ID, a, b)
			}
		}
		if len(result.Routes) != len(want) {
			t.Fatalf("%s round trip changed the route count: %d", format, len(result.Routes))
		}
	}
}

func TestExportOfImportedShopRoundTrips(t *testing.T) {
	first := run(t, string(fixture(t)), Options{})
	second := run(t, string(exported(t, first.Routes, "json")), Options{})
	if !reflect.DeepEqual(first.Routes, second.Routes) || len(second.Unsupported) != 0 {
		encoded, _ := json.MarshalIndent(second, "", " ")
		t.Fatalf("shop routes did not survive the round trip:\n%s", encoded)
	}
	third := run(t, string(exported(t, second.Routes, "yaml")), Options{})
	if !reflect.DeepEqual(second.Routes, third.Routes) {
		t.Fatal("second round trip changed the routes")
	}
}

func TestExportDocumentShape(t *testing.T) {
	routes := richRoutes()
	var fromJSON, fromYAML any
	if err := json.Unmarshal(exported(t, routes, "json"), &fromJSON); err != nil {
		t.Fatalf("JSON export is not JSON: %v", err)
	}
	if err := yaml.Unmarshal(exported(t, routes, "yaml"), &fromYAML); err != nil {
		t.Fatalf("YAML export is not YAML: %v", err)
	}
	again, _ := json.Marshal(fromYAML)
	if err := json.Unmarshal(again, &fromYAML); err != nil || !reflect.DeepEqual(fromJSON, fromYAML) {
		t.Fatalf("JSON and YAML exports differ")
	}
	root := fromJSON.(map[string]any)
	if root["openapi"] != "3.1.0" {
		t.Fatalf("wrong OpenAPI version: %v", root["openapi"])
	}
	source, _ := root["x-wafvox-source"].(map[string]any)
	if source["kind"] != "draft" || source["revision"] != float64(3) {
		t.Fatalf("source extension is wrong: %v", root["x-wafvox-source"])
	}
	paths := root["paths"].(map[string]any)
	list := paths["/orders"].(map[string]any)["get"].(map[string]any)
	if list["x-wafvox-mode"] != "enforce" || list["x-wafvox-id"] != "orders-list" || list["operationId"] != "orders-list" {
		t.Fatalf("operation extensions are wrong: %v", list)
	}
	status := list["parameters"].([]any)[0].(map[string]any)
	items := status["schema"].(map[string]any)["items"].(map[string]any)
	if status["in"] != "query" || status["explode"] != true || !reflect.DeepEqual(items["x-wafvox-deny"], []any{"html_tag", "control"}) {
		t.Fatalf("multi parameter with forbidden classes is wrong: %v", status)
	}
	limit := list["parameters"].([]any)[1].(map[string]any)
	if limit["required"] != true || !reflect.DeepEqual(limit["schema"].(map[string]any)["enum"], []any{float64(10), float64(50), float64(100)}) {
		t.Fatalf("integer enum should be exported as numbers: %v", limit)
	}
	header := list["parameters"].([]any)[3].(map[string]any)
	if header["in"] != "header" || header["schema"].(map[string]any)["pattern"] != "^[a-z0-9-]{1,32}$" {
		t.Fatalf("header parameter is wrong: %v", header)
	}
	if paths["/"].(map[string]any)["get"].(map[string]any)["x-wafvox-additional-query"] != "allow" {
		t.Fatal("open query rule was not exported")
	}
	for _, unwanted := range []string{"review", "purpose"} {
		if strings.Contains(string(exported(t, routes, "json")), unwanted) {
			t.Fatalf("export carries %s", unwanted)
		}
	}
}

func TestExportKeepsPatternMeaning(t *testing.T) {
	for _, pattern := range []string{"a|b", "[0-9]+", "(x)(y)?", `\d{2}-\d{2}`} {
		route := policy.Route{ID: "p-v1", Method: "GET", Path: "/p", Mode: "observe", AdditionalQuery: "reject", Query: []policy.Param{{Name: "q", Type: "string", Pattern: pattern}}}
		once := run(t, string(exported(t, []policy.Route{route}, "json")), Options{})
		if len(once.Routes) != 1 || len(once.Routes[0].Query) != 1 {
			t.Fatalf("pattern %q was lost: %+v", pattern, once)
		}
		got := once.Routes[0].Query[0].Pattern
		for _, sample := range []string{"a", "b", "ab", "12", "xy", "x", "12-34", "1-2", ""} {
			full := func(expr string) bool {
				matched, _ := regexpFull(expr, sample)
				return matched
			}
			if full(pattern) != full(got) {
				t.Fatalf("pattern %q became %q and changed meaning for %q", pattern, got, sample)
			}
		}
		twice := run(t, string(exported(t, once.Routes, "json")), Options{})
		if !reflect.DeepEqual(once.Routes, twice.Routes) {
			t.Fatalf("pattern %q is not stable: %q -> %q", pattern, got, twice.Routes[0].Query[0].Pattern)
		}
	}
}

func TestExportSkipsDuplicateRoutes(t *testing.T) {
	route := policy.Route{ID: "a-v1", Method: "GET", Path: "/a", Mode: "observe", Query: []policy.Param{}, AdditionalQuery: "reject"}
	copied := route
	copied.ID = "b-v1"
	var root map[string]any
	if err := json.Unmarshal(exported(t, []policy.Route{route, copied}, "json"), &root); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(root["x-wafvox-skipped"], []any{"b-v1"}) {
		t.Fatalf("duplicate route should be listed as skipped: %v", root["x-wafvox-skipped"])
	}
	if _, err := Export(nil, Meta{Format: "xml"}); err == nil {
		t.Fatal("unknown format should be rejected")
	}
}

func regexpFull(expr, sample string) (bool, error) {
	return regexp.MatchString("^(?:"+expr+")$", sample)
}
