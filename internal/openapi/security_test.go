package openapi

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/policy"
)

func TestRemoteReferencesAreNeverFetched(t *testing.T) {
	var hits atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"name":"q","in":"query","schema":{"type":"string"}}`))
	})
	plainServer := httptest.NewServer(handler)
	defer plainServer.Close()
	secureServer := httptest.NewTLSServer(handler)
	defer secureServer.Close()
	local := filepath.Join(t.TempDir(), "shared.yaml")
	if err := os.WriteFile(local, []byte("Param: {name: q, in: query, schema: {type: string}}\n"), 0o600); err != nil {
		t.Fatalf("could not write local file: %v", err)
	}
	cases := []struct {
		name      string
		reference string
	}{
		{"http", plainServer.URL + "/shared.json#/Param"},
		{"https", secureServer.URL + "/shared.json#/Param"},
		{"file", "file://" + local + "#/Param"},
		{"relative file", "./shared.yaml#/Param"},
		{"absolute file", local},
		{"parent directory", "../../../../etc/passwd"},
		{"network address without scheme", "//" + strings.TrimPrefix(plainServer.URL, "http://") + "/x"},
		{"empty fragment", "#"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref := "{$ref: '" + tc.reference + "'}"
			document := header + "paths:\n" +
				"  /a:\n    get:\n      parameters: [" + ref + ", {name: ok, in: query, schema: {type: string}}]\n" +
				"  /b:\n    get:\n      parameters: [{name: q, in: query, schema: " + ref + "}, {name: H, in: header, schema: " + ref + "}]\n" +
				"  /c:\n    post:\n      requestBody: " + ref + "\n" +
				"  /d:\n    post:\n      requestBody: {content: {application/json: {schema: {type: object, properties: {ok: {type: string}, far: " + ref + "}}}}}\n" +
				"  /e:\n    get:\n      responses:\n        '200': " + ref + "\n" +
				"  /f:\n    get:\n      responses:\n        '200': {content: {application/json: {schema: {type: object, properties: {ok: {type: string}, far: " + ref + "}}}}}\n" +
				"  /g: " + ref + "\n" +
				"  /h/{id}:\n    get:\n      parameters: [" + ref + "]\n"
			result := run(t, document, Options{})
			want := []string{
				"/paths/~1a/get/parameters/0",
				"/paths/~1b/get/parameters/0/schema",
				"/paths/~1b/get/parameters/1/schema",
				"/paths/~1c/post/requestBody",
				"/paths/~1d/post/requestBody/content/application~1json/schema/properties/far",
				"/paths/~1e/get/responses/200",
				"/paths/~1f/get/responses/200/content/application~1json/schema/properties/far",
				"/paths/~1g",
				"/paths/~1h~1{id}/get/parameters/0",
			}
			got := []string{}
			for _, found := range result.Unsupported {
				if found.Code == "remote_ref" {
					got = append(got, found.Pointer)
				}
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("remote_ref findings are wrong:\n%s", strings.Join(got, "\n"))
			}
			paths := []string{}
			for _, route := range result.Routes {
				paths = append(paths, route.Path)
				if route.Body != nil || route.Response != nil || len(route.Headers) != 0 {
					t.Fatalf("fragment with an external reference should be skipped: %+v", route)
				}
				switch route.Path {
				case "/a":
					if len(route.Query) != 1 || route.Query[0].Name != "ok" || route.AdditionalQuery != "allow" {
						t.Fatalf("unresolvable parameter should be skipped and additional query opened: %+v", route)
					}
				case "/b":
					if len(route.Query) != 0 || route.AdditionalQuery != "allow" {
						t.Fatalf("parameter with an external schema should be skipped: %+v", route)
					}
				}
			}
			if strings.Join(paths, " ") != "/a /b /c /d /e /f" {
				t.Fatalf("routes are wrong: %v", paths)
			}
			if hits.Load() != 0 {
				t.Fatalf("%d requests went to the external source", hits.Load())
			}
		})
	}
}

func TestLocalReferences(t *testing.T) {
	chain := func(length int) string {
		var out strings.Builder
		out.WriteString("components:\n  schemas:\n")
		for index := range length {
			fmt.Fprintf(&out, "    S%d: {$ref: '#/components/schemas/S%d'}\n", index, index+1)
		}
		fmt.Fprintf(&out, "    S%d: {type: integer, minimum: 3}\n", length)
		return out.String()
	}
	t.Run("chain is resolved", func(t *testing.T) {
		result := run(t, get(`[{name: n, in: query, schema: {$ref: '#/components/schemas/S0'}}]`)+chain(31), Options{})
		want := policy.Param{Name: "n", Type: "integer", Minimum: new(int64(3))}
		if len(result.Unsupported) != 0 || len(result.Routes[0].Query) != 1 || *result.Routes[0].Query[0].Minimum != *want.Minimum || result.Routes[0].Query[0].Type != want.Type {
			t.Fatalf("reference chain was not resolved: %+v %+v", result.Routes, result.Unsupported)
		}
	})
	t.Run("escaped pointer is resolved", func(t *testing.T) {
		document := get(`[{$ref: '#/components/parameters/a~1b~0c%20d'}]`) + "components:\n  parameters:\n    'a/b~c d': {name: q, in: query, schema: {type: boolean}}\n"
		result := run(t, document, Options{})
		if len(result.Unsupported) != 0 || len(result.Routes[0].Query) != 1 || result.Routes[0].Query[0].Type != "boolean" {
			t.Fatalf("escaped reference was not resolved: %+v %+v", result.Routes, result.Unsupported)
		}
	})
	cases := []struct {
		name     string
		document string
		code     string
		pointer  string
	}{
		{"very long chain", get(`[{name: n, in: query, schema: {$ref: '#/components/schemas/S0'}}]`) + chain(40), "ref_depth", "/paths/~1t/get/parameters/0/schema"},
		{"chain looping back on itself", get(`[{name: n, in: query, schema: {$ref: '#/components/schemas/A'}}]`) + "components:\n  schemas:\n    A: {$ref: '#/components/schemas/B'}\n    B: {$ref: '#/components/schemas/A'}\n", "ref_cycle", "/paths/~1t/get/parameters/0/schema"},
		{"self reference", get(`[{$ref: '#/components/parameters/P'}]`) + "components:\n  parameters:\n    P: {$ref: '#/components/parameters/P'}\n", "ref_cycle", "/paths/~1t/get/parameters/0"},
		{"missing target", get(`[{$ref: '#/components/parameters/Missing'}]`), "ref_unresolved", "/paths/~1t/get/parameters/0"},
		{"non-array target", get(`[{$ref: '#/paths/~1t/get/parameters/7'}]`), "ref_unresolved", "/paths/~1t/get/parameters/0"},
		{"recursive response schema", reply(`{$ref: '#/components/schemas/Node'}`) + "components:\n  schemas:\n    Node: {type: object, properties: {id: {type: integer}, children: {type: array, items: {$ref: '#/components/schemas/Node'}}}}\n", "ref_cycle", "/components/schemas/Node/properties/children/items"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := run(t, tc.document, Options{})
			if len(result.Unsupported) != 1 || result.Unsupported[0].Code != tc.code || result.Unsupported[0].Pointer != tc.pointer {
				t.Fatalf("expected finding %s at %s: %+v", tc.code, tc.pointer, result.Unsupported)
			}
			if len(result.Routes) != 1 || len(result.Routes[0].Query) != 0 || result.Routes[0].Response != nil {
				t.Fatalf("unresolvable fragment should be skipped: %+v", result.Routes)
			}
		})
	}
}

func TestRejectedDocuments(t *testing.T) {
	bomb := header + "x-a: &a [lol, lol, lol, lol, lol, lol, lol, lol, lol]\n"
	previous := 'a'
	for _, name := range "bcdefghij" {
		bomb += fmt.Sprintf("x-%c: &%c [*%c, *%c, *%c, *%c, *%c, *%c, *%c, *%c, *%c]\n", name, name, previous, previous, previous, previous, previous, previous, previous, previous, previous)
		previous = name
	}
	wide := header + "x-wide: [" + strings.Repeat("0,", 200_000) + "0]\n"
	cases := []struct {
		name     string
		document string
		message  string
	}{
		{"alias bomb", bomb, "node"},
		{"alias containing itself", header + "x-loop: &loop [*loop]\n", ""},
		{"node budget", wide, "node"},
		{"2 MiB document", header + "x-pad: '" + strings.Repeat("a", 2<<20) + "'\n", "1 MiB"},
		{"one byte over the limit", header + "#" + strings.Repeat("a", 1<<20-len(header)), "1 MiB"},
		{"deep YAML", header + "x-deep: " + strings.Repeat("[", 70) + strings.Repeat("]", 70) + "\n", "deep"},
		{"deep JSON", `{"openapi":"3.0.3","x-deep":` + strings.Repeat(`{"a":`, 70) + "1" + strings.Repeat("}", 70) + "}", "deep"},
		{"very deep JSON", `{"openapi":"3.0.3","x-deep":` + strings.Repeat("[", 400_000) + strings.Repeat("]", 400_000) + "}", "deep"},
		{"duplicate YAML key", header + "paths:\n  /t:\n    get: {}\n    get: {}\n", "duplicate"},
		{"duplicate JSON key", `{"openapi":"3.0.3","paths":{"/t":{"get":{},"get":{}}}}`, "duplicate"},
		{"duplicate root key", `{"openapi":"3.0.3","openapi":"3.0.3"}`, "duplicate"},
		{"merge key", header + "x-base: &base {a: 1}\nx-use: {<<: *base}\n", "merge"},
		{"swagger 2", "swagger: '2.0'\nopenapi: 3.0.3\ninfo: {title: T, version: '1'}\npaths: {}\n", "3.0.x"},
		{"swagger 1.2", "swaggerVersion: '1.2'\ninfo: {title: T}\napis: []\n", "3.0.x"},
		{"swagger 4", "swagger: '4.0'\ninfo: {title: T, version: '1'}\npaths: {}\n", "3.0.x"},
		{"swagger alias bomb", strings.Replace(bomb, header, "swagger: '2.0'\n", 1), "node"},
		{"deep Swagger JSON", `{"swagger":"2.0","x-deep":` + strings.Repeat(`{"a":`, 70) + "1" + strings.Repeat("}", 70) + "}", "deep"},
		{"2 MiB Swagger document", "swagger: '2.0'\nx-pad: '" + strings.Repeat("a", 2<<20) + "'\n", "1 MiB"},
		{"version 3.2", "openapi: 3.2.0\npaths: {}\n", "3.0.x"},
		{"version 4", `{"openapi":"4.0.0"}`, "3.0.x"},
		{"version as a number", "openapi: 3.0\npaths: {}\n", "3.0.x"},
		{"version prefix", "openapi: 13.0.1\npaths: {}\n", "3.0.x"},
		{"invalid UTF-8", header + "x-bad: \"\xff\xfe\"\n", "UTF-8"},
		{"empty document", " \n\t", "empty"},
		{"array root", "- openapi: 3.0.3\n", "object"},
		{"scalar root", "3.0.3", "object"},
		{"multiple YAML documents", header + "---\nopenapi: 3.0.3\n", "single document"},
		{"malformed YAML", header + "paths: [}\n", "YAML"},
		{"malformed JSON", `{"openapi":"3.0.3",}`, "JSON"},
		{"data after JSON", `{"openapi":"3.0.3"} {"a":1}`, "extra data"},
		{"non-object paths", header + "paths: [1, 2]\n", "paths"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started := time.Now()
			result, err := Import([]byte(tc.document), Options{})
			if err == nil || result != nil {
				t.Fatalf("document should have been rejected: %+v", result)
			}
			if !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("error message should contain %q: %v", tc.message, err)
			}
			if elapsed := time.Since(started); elapsed > 5*time.Second {
				t.Fatalf("rejection took too long: %v", elapsed)
			}
		})
	}
	t.Run("invalid mode", func(t *testing.T) {
		if _, err := Import([]byte(header), Options{Mode: "block"}); err == nil || !strings.Contains(err.Error(), "mode") {
			t.Fatalf("invalid mode should have been rejected: %v", err)
		}
	})
}

func TestAcceptedDocuments(t *testing.T) {
	cases := []struct {
		name     string
		document string
	}{
		{"version 3.1", "openapi: 3.1.0\ninfo: {title: T, version: 2}\npaths:\n  /t:\n    get: {}\n"},
		{"JSON format", `{"openapi":"3.0.0","paths":{"/t":{"get":{}}}}`},
		{"document starting with a BOM", "\xef\xbb\xbf" + header + "paths:\n  /t:\n    get: {}\n"},
		{"small alias use", header + "x-shared: &q {name: q, in: query, schema: {type: string}}\npaths:\n  /t:\n    get:\n      parameters: [*q]\n"},
		{"depth at the limit", header + "paths:\n  /t:\n    get: {}\nx-deep: " + strings.Repeat("[", 62) + strings.Repeat("]", 62) + "\n"},
		{"exactly 1 MiB", header + "paths:\n  /t:\n    get: {}\n#" + strings.Repeat("a", 1<<20-len(header)-len("paths:\n  /t:\n    get: {}\n#"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := run(t, tc.document, Options{})
			if len(result.Routes) != 1 || result.Routes[0].Path != "/t" || result.Routes[0].Mode != "observe" {
				t.Fatalf("expected a single shadow route: %+v", result.Routes)
			}
		})
	}
	result := run(t, cases[3].document, Options{})
	if len(result.Routes[0].Query) != 1 || result.Routes[0].Query[0].Name != "q" {
		t.Fatalf("parameter shared through an alias should be taken: %+v", result.Routes[0])
	}
	if numeric := run(t, cases[0].document, Options{}); numeric.Version != "2" {
		t.Fatalf("numeric version should be converted to a string: %q", numeric.Version)
	}
}

var mutationWords = []string{
	"string", "integer", "number", "boolean", "array", "object", "null", "query", "path", "header", "cookie",
	"true", "false", "0", "-1", "1", "64", "2048", "2049", "65536", "65537", "0.5", "1e400", "9223372036854775807", "-9223372036854775808", "99999999999999999999",
	"'#/components/schemas/Order'", "'#/components/schemas/Product'", "'#/components/schemas/SearchResult'", "'#/components/parameters/ProductId'", "'#/components/requestBodies/Order'", "'#/components/responses/Problem'", "'#/paths'", "'#/'", "'http://127.0.0.1:1/x'", "'other.yaml'",
	"application/json", "application/x-www-form-urlencoded", "multipart/form-data", "'*/*'",
	"'^(a|b)$'", "'^a|b$'", "'(?i)x'", "'[a-'", "'a{1,1000}'", "'(a*)*$'", "'\\d+'",
	"[a, b, c]", "[1, 2, 3]", "[]", "{}", "[string, 'null']", "{type: string}", "{type: array, items: {type: integer}}", "{oneOf: []}",
	"Authorization", "X-Forwarded-Host", "X-Custom", "id", "userId", "a b", "''", "q", "page", "items",
	"/search", "/products/{id}", "/products/{name}", "/orders", "/a/{b}/{b}", "/", "/x/../y", "/{A}",
	"get", "post", "put", "delete", "patch", "head", "options", "trace", "parameters", "requestBody", "responses", "schema", "properties", "items", "additionalProperties", "enum", "pattern", "required", "explode", "style", "format", "binary", "description", "operationId", "$ref", "minimum", "maximum", "minLength", "maxLength", "exclusiveMinimum", "x-waf-max-bytes", "allOf",
}

func mutate(random *rand.Rand, source string) string {
	lines := strings.Split(source, "\n")
	pick := func() int { return random.IntN(len(lines)) }
	word := func() string { return mutationWords[random.IntN(len(mutationWords))] }
	for range 1 + random.IntN(3) {
		at := pick()
		line := lines[at]
		indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
		key, value, keyed := strings.Cut(strings.TrimLeft(line, " "), ": ")
		switch random.IntN(12) {
		case 0, 1, 2:
			if keyed {
				lines[at] = indent + key + ": " + word()
			} else {
				lines[at] = indent + strings.TrimSuffix(key, ":") + ": " + word()
			}
		case 3, 4:
			if keyed {
				lines[at] = indent + word() + ": " + value
			} else if strings.HasSuffix(key, ":") {
				lines[at] = indent + word() + ":"
			}
		case 5:
			lines = append(lines[:at], lines[at+1:]...)
		case 6:
			lines = append(lines[:at+1], append([]string{line}, lines[at+1:]...)...)
		case 7:
			other := pick()
			lines[at], lines[other] = lines[other], lines[at]
		case 8:
			lines[at] = indent + "  " + strings.TrimLeft(line, " ")
		case 9:
			lines = append(lines[:at+1], append([]string{indent + word() + ": " + word()}, lines[at+1:]...)...)
		case 10:
			if len(line) > 0 {
				position := random.IntN(len(line))
				const noise = "{}[]&*:#'\"-,!|>~%$ \t\x00\xff"
				spot := random.IntN(len(noise))
				lines[at] = line[:position] + noise[spot:spot+1] + line[position+random.IntN(2):]
			}
		case 11:
			old, fresh := word(), word()
			for index := range lines {
				lines[index] = strings.ReplaceAll(lines[index], old, fresh)
			}
		}
		if len(lines) == 0 {
			lines = []string{""}
		}
	}
	return strings.Join(lines, "\n")
}

func TestMutatedDocumentsNeverPanicAndAlwaysCompile(t *testing.T) {
	sources := []string{string(fixture(t)), string(fixtureJSON(t))}
	random := rand.New(rand.NewPCG(7, 2026))
	accepted, withRoutes, withIssues := 0, 0, 0
	const rounds = 4000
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
		if len(result.Unsupported) > 0 || len(result.Conflicts) > 0 {
			withIssues++
		}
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
	if accepted < rounds/10 || withRoutes < rounds/10 || withIssues < rounds/20 {
		t.Fatalf("mutations are not meaningful enough: accepted %d, with routes %d, with findings %d", accepted, withRoutes, withIssues)
	}
	t.Logf("mutations %d, accepted %d, with routes %d, with findings %d", rounds, accepted, withRoutes, withIssues)
}
