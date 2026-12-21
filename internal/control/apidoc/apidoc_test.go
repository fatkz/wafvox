package apidoc

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var (
	methods     = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
	schemaTypes = map[string]bool{"string": true, "number": true, "integer": true, "boolean": true, "array": true, "object": true, "null": true}
	pathParam   = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	statusKey   = regexp.MustCompile(`^[1-5][0-9][0-9]$`)
	authKinds   = map[string]bool{"public": true, "session": true, "any-session": true, "mfa-pending": true, "staff": true, "organization": true, "organization-wide": true, "organization-header": true}
)

func document(t *testing.T) *Document {
	t.Helper()
	doc, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func object(value any) map[string]any {
	out, _ := value.(map[string]any)
	return out
}

func list(value any) []any {
	out, _ := value.([]any)
	return out
}

type operation struct {
	method, path string
	body         map[string]any
}

func operations(doc *Document) []operation {
	var out []operation
	for path, item := range object(doc.Tree["paths"]) {
		for _, method := range methods {
			if op := object(object(item)[method]); op != nil {
				out = append(out, operation{method: strings.ToUpper(method), path: path, body: op})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path+out[i].method < out[j].path+out[j].method })
	return out
}

func registered(t *testing.T) []registration {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	routes, err := scanRoutes(root, "internal/control", "cmd/control")
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) < 100 {
		t.Fatalf("only %d panel routes found in the source; the scanner is broken", len(routes))
	}
	return routes
}

func TestEveryRegisteredRouteIsDocumentedAndNothingElse(t *testing.T) {
	doc := document(t)
	documented := map[string]map[string]any{}
	for _, op := range operations(doc) {
		documented[op.method+" "+op.path] = op.body
	}
	seen := map[string]bool{}
	for _, route := range registered(t) {
		key := route.Method + " " + route.Path
		if seen[key] {
			t.Errorf("%s is registered twice (%s)", key, route.Where)
		}
		seen[key] = true
		op, ok := documented[key]
		if !ok {
			t.Errorf("%s is registered at %s but missing from api/management-v1.yaml", key, route.Where)
			continue
		}
		auth, _ := op["x-auth"].(string)
		if auth != route.Auth {
			t.Errorf("%s: x-auth is %q, the code uses %q", key, auth, route.Auth)
		}
		permission, _ := op["x-permission"].(string)
		if permission != route.Permission {
			t.Errorf("%s: x-permission is %q, the code requires %q", key, permission, route.Permission)
		}
		sessionOnly, _ := op["x-session-only"].(bool)
		if sessionOnly != route.SessionOnly {
			t.Errorf("%s: x-session-only is %v, the code refuses keys: %v", key, sessionOnly, route.SessionOnly)
		}
	}
	for key := range documented {
		if !seen[key] {
			t.Errorf("%s is in api/management-v1.yaml but no such route is registered", key)
		}
	}
}

func TestSecurityMatchesHowTheCallerIsIdentified(t *testing.T) {
	doc := document(t)
	for _, op := range operations(doc) {
		key := op.method + " " + op.path
		auth, _ := op.body["x-auth"].(string)
		if !authKinds[auth] {
			t.Errorf("%s: x-auth %q is unknown", key, auth)
			continue
		}
		security, ok := op.body["security"].([]any)
		if !ok {
			t.Errorf("%s: security must be stated on every operation", key)
			continue
		}
		var schemes []string
		for _, requirement := range security {
			var names []string
			for name := range object(requirement) {
				names = append(names, name)
			}
			sort.Strings(names)
			schemes = append(schemes, strings.Join(names, "+"))
		}
		sort.Strings(schemes)
		got := strings.Join(schemes, " | ")
		session := "session"
		if op.method != "GET" && op.method != "HEAD" {
			session = "csrf+session"
		}
		expected := []string{session}
		switch {
		case auth == "public":
			expected = nil
		case strings.HasPrefix(auth, "organization") && op.body["x-session-only"] != true:
			expected = append(expected, "managementKey")
		}
		sort.Strings(expected)
		want := strings.Join(expected, " | ")
		if got != want {
			t.Errorf("%s (%s): security is %q, want %q", key, auth, got, want)
		}
		if strings.HasPrefix(auth, "organization") {
			if _, ok := op.body["x-permission"].(string); !ok {
				t.Errorf("%s: an organisation route must name its x-permission", key)
			}
		}
	}
}

func resolve(doc *Document, ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("reference %q is not local; remote references are not allowed", ref)
	}
	var node any = doc.Tree
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		next, ok := object(node)[part]
		if !ok {
			return nil, fmt.Errorf("reference %q does not resolve", ref)
		}
		node = next
	}
	return node, nil
}

func parameter(doc *Document, value any) map[string]any {
	param := object(value)
	if ref, ok := param["$ref"].(string); ok {
		target, err := resolve(doc, ref)
		if err != nil {
			return nil
		}
		return object(target)
	}
	return param
}

func TestDocumentIsStructurallyValidOpenAPI31(t *testing.T) {
	doc := document(t)
	if version, _ := doc.Tree["openapi"].(string); !strings.HasPrefix(version, "3.1.") {
		t.Fatalf("openapi is %q", version)
	}
	info := object(doc.Tree["info"])
	for _, field := range []string{"title", "version"} {
		if text, _ := info[field].(string); text == "" {
			t.Errorf("info.%s is required", field)
		}
	}
	for _, server := range list(doc.Tree["servers"]) {
		if url, _ := object(server)["url"].(string); !strings.HasPrefix(url, "/") {
			t.Errorf("server %q must be relative to the panel", url)
		}
	}
	tags := map[string]bool{}
	for _, item := range list(doc.Tree["tags"]) {
		name, _ := object(item)["name"].(string)
		if name == "" || tags[name] {
			t.Errorf("tag %q is empty or declared twice", name)
		}
		tags[name] = true
	}
	schemes := object(object(doc.Tree["components"])["securitySchemes"])
	ids := map[string]string{}
	for _, op := range operations(doc) {
		key := op.method + " " + op.path
		if !strings.HasPrefix(op.path, "/") {
			t.Errorf("%s: path must start with /", key)
		}
		id, _ := op.body["operationId"].(string)
		if id == "" {
			t.Errorf("%s: operationId is required", key)
		} else if other, dup := ids[id]; dup {
			t.Errorf("%s: operationId %q is also used by %s", key, id, other)
		}
		ids[id] = key
		if summary, _ := op.body["summary"].(string); summary == "" {
			t.Errorf("%s: summary is required", key)
		}
		opTags := list(op.body["tags"])
		if len(opTags) == 0 {
			t.Errorf("%s: at least one tag is required", key)
		}
		for _, tag := range opTags {
			if name, _ := tag.(string); !tags[name] {
				t.Errorf("%s: tag %v is not declared", key, tag)
			}
		}
		for _, requirement := range list(op.body["security"]) {
			for name := range object(requirement) {
				if object(schemes[name]) == nil {
					t.Errorf("%s: security scheme %q is not declared", key, name)
				}
			}
		}
		declared := map[string]bool{}
		header := false
		for _, value := range list(op.body["parameters"]) {
			param := parameter(doc, value)
			if param == nil {
				t.Errorf("%s: parameter %v does not resolve", key, value)
				continue
			}
			name, _ := param["name"].(string)
			in, _ := param["in"].(string)
			if name == "" || (in != "path" && in != "query" && in != "header" && in != "cookie") {
				t.Errorf("%s: parameter %v needs a name and a valid location", key, param)
			}
			if param["schema"] == nil {
				t.Errorf("%s: parameter %s needs a schema", key, name)
			}
			if in == "path" {
				if param["required"] != true {
					t.Errorf("%s: path parameter %s must be required", key, name)
				}
				if declared[name] {
					t.Errorf("%s: path parameter %s is declared twice", key, name)
				}
				declared[name] = true
			}
			if in == "header" && name == "X-Waf-Organization" {
				header = true
			}
		}
		for _, match := range pathParam.FindAllStringSubmatch(op.path, -1) {
			if !declared[match[1]] {
				t.Errorf("%s: path parameter %s is not declared", key, match[1])
			}
			delete(declared, match[1])
		}
		for name := range declared {
			t.Errorf("%s: parameter %s is not in the path", key, name)
		}
		if op.body["x-auth"] == "organization-header" && !header {
			t.Errorf("%s: routes under /management/v1 need the X-Waf-Organization header", key)
		}
		responses := object(op.body["responses"])
		success := false
		for status, response := range responses {
			if status != "default" && !statusKey.MatchString(status) {
				t.Errorf("%s: response key %q is not a status code", key, status)
			}
			if strings.HasPrefix(status, "2") {
				success = true
			}
			if text, _ := object(response)["description"].(string); text == "" {
				t.Errorf("%s: response %s needs a description", key, status)
			}
			if code, _ := strconv.Atoi(status); code >= 400 {
				content := object(object(object(response)["content"])["application/json"])
				if ref, _ := object(content["schema"])["$ref"].(string); ref != "#/components/schemas/Error" {
					t.Errorf("%s: error response %s must use the Error schema", key, status)
				}
			}
		}
		if !success {
			t.Errorf("%s: no success response is documented", key)
		}
	}
	checkNode(t, doc, "#", doc.Tree, false)
}

func checkNode(t *testing.T, doc *Document, where string, node any, names bool) {
	switch value := node.(type) {
	case map[string]any:
		if names {
			for name, child := range value {
				checkNode(t, doc, where+"/"+name, child, false)
			}
			return
		}
		if ref, ok := value["$ref"].(string); ok {
			if _, err := resolve(doc, ref); err != nil {
				t.Errorf("%s: %v", where, err)
			}
		}
		if kind, ok := value["type"]; ok && isSchema(where) {
			kinds := []any{kind}
			if many, ok := kind.([]any); ok {
				kinds = many
			}
			for _, item := range kinds {
				if name, _ := item.(string); !schemaTypes[name] {
					t.Errorf("%s: schema type %v is not a JSON Schema type", where, item)
				}
			}
			if properties := object(value["properties"]); properties != nil {
				for _, field := range list(value["required"]) {
					if _, ok := properties[fmt.Sprint(field)]; !ok {
						t.Errorf("%s: required field %v is not a property", where, field)
					}
				}
			}
		}
		for name, child := range value {
			checkNode(t, doc, where+"/"+name, child, keyedByName(where, name))
		}
	case []any:
		for index, child := range value {
			checkNode(t, doc, where+"/"+strconv.Itoa(index), child, false)
		}
	}
}

func keyedByName(where, name string) bool {
	return name == "properties" && isSchema(where+"/"+name) || name == "patternProperties"
}

func isSchema(where string) bool {
	return strings.Contains(where, "/schema") || strings.HasPrefix(where, "#/components/schemas/")
}

var secretShapes = []*regexp.Regexp{
	regexp.MustCompile(`wafk_[A-Za-z0-9_-]{6,}`),
	regexp.MustCompile(`-----BEGIN`),
	regexp.MustCompile(`(?i)https?://`),
	regexp.MustCompile(`(?i)\b(localhost|127\.0\.0\.1|169\.254\.)`),
	regexp.MustCompile(`(?i)\.(internal|local|lan|corp)\b`),
}

func TestDocumentCarriesNoSecretsHostsOrExampleCredentials(t *testing.T) {
	doc := document(t)
	text := string(doc.yaml)
	for _, shape := range secretShapes {
		if found := shape.FindString(text); found != "" {
			t.Errorf("the public document contains %q", found)
		}
	}
	var walk func(string, any, bool)
	walk = func(where string, node any, names bool) {
		switch value := node.(type) {
		case map[string]any:
			for name, child := range value {
				if !names && (name == "example" || name == "examples") {
					t.Errorf("%s/%s: examples are not published", where, name)
				}
				walk(where+"/"+name, child, !names && keyedByName(where, name))
			}
		case []any:
			for index, child := range value {
				walk(where+"/"+strconv.Itoa(index), child, false)
			}
		}
	}
	walk("#", doc.Tree, false)
}

func TestServedDocumentIsCacheableAndMatchesTheSource(t *testing.T) {
	doc := document(t)
	mux := http.NewServeMux()
	doc.Register(mux)
	for _, path := range []string{JSONPath, YAMLPath} {
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s answered %d", path, response.Code)
		}
		if got := response.Header().Get("Cache-Control"); !strings.HasPrefix(got, "public, max-age=") {
			t.Errorf("%s: Cache-Control is %q", path, got)
		}
		if response.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s sets a cookie", path)
		}
		etag := response.Header().Get("ETag")
		again := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("If-None-Match", etag)
		mux.ServeHTTP(again, request)
		if etag == "" || again.Code != http.StatusNotModified || again.Body.Len() != 0 {
			t.Errorf("%s: a matching If-None-Match answered %d with %d bytes", path, again.Code, again.Body.Len())
		}
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, JSONPath, nil))
	if media := response.Header().Get("Content-Type"); !strings.HasPrefix(media, "application/json") {
		t.Fatalf("Content-Type is %q", media)
	}
	var served map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &served); err != nil {
		t.Fatal(err)
	}
	if len(object(served["paths"])) != len(object(doc.Tree["paths"])) || len(object(served["paths"])) == 0 {
		t.Fatalf("the JSON document has %d paths, the YAML source %d", len(object(served["paths"])), len(object(doc.Tree["paths"])))
	}
	refused := httptest.NewRecorder()
	mux.ServeHTTP(refused, httptest.NewRequest(http.MethodPost, JSONPath, nil))
	if refused.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST answered %d; the document is read-only", refused.Code)
	}
}
