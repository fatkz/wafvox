package policies

import (
	"reflect"
	"testing"

	"wafcore/internal/aisample"
)

func sampleFixture(method, route, location, name, kind, excerpt string) aisample.Sample {
	field := aisample.Field{Name: name, Location: location, Type: "string", Length: len(excerpt)}
	return aisample.Sample{
		ID: "smp_01J0000000000000000000000A", RouteID: "route-v1", Field: field, Excerpt: excerpt,
		Outline: aisample.Outline{Method: method, Route: route, BodyKind: kind, Params: []aisample.Shape{{Name: name, Location: location, Type: "string", Length: len(excerpt)}}, Action: "allow", Reason: "POLICY_OK"},
	}
}

func TestSampleProbeRebuildsTheMaskedRequest(t *testing.T) {
	query, ok := sampleProbe(sampleFixture("GET", "/search", "query", "q", "", "red ***"))
	if !ok || query.Method != "GET" || query.Path != "/search" || !reflect.DeepEqual(query.Query, []pair{{Name: "q", Value: "red ***"}}) || query.Body != nil {
		t.Fatalf("query sample: %v %+v", ok, query)
	}
	path, ok := sampleProbe(sampleFixture("DELETE", "/items/{id}", "path", "id", "", "42"))
	if !ok || path.Path != "/items/42" || len(path.Query) != 0 {
		t.Fatalf("path sample: %v %+v", ok, path)
	}
	body, ok := sampleProbe(sampleFixture("POST", "/api/login", "body", "user", "json", "a\"b"))
	if !ok || body.ContentType != jsonMedia || string(body.Body) != `{"user":"a\"b"}` {
		t.Fatalf("json body sample: %v %+v %s", ok, body, body.Body)
	}
	form, ok := sampleProbe(sampleFixture("POST", "/api/login", "body", "user", "form", "a&b=c"))
	if !ok || form.ContentType != formMedia {
		t.Fatalf("form body sample: %v %+v", ok, form)
	}
	if built := form.request("shop.example.com"); string(built.Body) != "user=a%26b%3Dc" || built.Header.Get("Content-Type") != formMedia {
		t.Fatalf("form body sample should become a form body: %q %q", built.Body, built.Header.Get("Content-Type"))
	}
	for _, p := range []probe{query, path, body, form} {
		item := p
		if !item.valid() {
			t.Fatalf("rebuilt sample is not a valid simulation request: %+v", p)
		}
	}
}

func TestSampleProbeSkipsSamplesThatCannotBeRebuilt(t *testing.T) {
	extra := sampleFixture("GET", "/search", "query", "q", "", "book")
	extra.Outline.Params = append(extra.Outline.Params, aisample.Shape{Name: "page", Location: "query", Type: "integer", Length: 1})
	upload := sampleFixture("POST", "/upload", "body", "title", "multipart", "x")
	files := sampleFixture("POST", "/upload", "body", "title", "json", "x")
	files.Outline.Files = []aisample.FileShape{{Field: "file", Extension: "png", DeclaredType: "image/png", DetectedType: "image/png", Size: 10}}
	cases := map[string]aisample.Sample{
		"another unknown parameter":  extra,
		"multipart body":             upload,
		"file upload":                files,
		"another path placeholder":   sampleFixture("GET", "/shops/{shop}/items/{id}", "path", "id", "", "4"),
		"slash in a path value":      sampleFixture("GET", "/items/{id}", "path", "id", "", "4/5"),
		"question mark in path":      sampleFixture("GET", "/items/{id}", "path", "id", "", "4?x=1"),
		"path field not in template": sampleFixture("GET", "/items", "path", "id", "", "4"),
		"nested body field":          sampleFixture("POST", "/orders", "body", "items[0].sku", "json", "a"),
		"body without kind":          sampleFixture("POST", "/orders", "body", "sku", "", "a"),
		"unsupported method":         sampleFixture("TRACE", "/search", "query", "q", "", "a"),
		"query with a body": func() aisample.Sample {
			s := sampleFixture("POST", "/search", "query", "q", "", "a")
			s.Outline.BodyBytes = 10
			return s
		}(),
	}
	for name, sample := range cases {
		if got, ok := sampleProbe(sample); ok {
			t.Fatalf("%s: sample should be skipped, got %+v", name, got)
		}
	}
}
