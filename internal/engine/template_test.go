package engine

import (
	"net/http"
	"strings"
	"testing"

	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

func ip(v int) *int      { return &v }
func i64(v int64) *int64 { return &v }

func templated(t testing.TB, edit func(*policy.Bundle)) (*Snapshot, error) {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Routes = append(bundle.Routes,
		policy.Route{ID: "product-v1", Method: "GET", Path: "/products/{id}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
			PathParams: []policy.Param{{Name: "id", Type: "integer", Minimum: i64(1), Maximum: i64(999999)}}},
		policy.Route{ID: "product-featured-v1", Method: "GET", Path: "/products/featured", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}},
		policy.Route{ID: "review-v1", Method: "GET", Path: "/products/{id}/reviews/{slug}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{{Name: "sort", Type: "string", Enum: []string{"new", "top"}}},
			PathParams: []policy.Param{{Name: "id", Type: "integer", Minimum: i64(1)}, {Name: "slug", Type: "string", MinLength: ip(1), MaxLength: ip(40), Deny: []string{"html_tag", "control"}}}},
		policy.Route{ID: "product-update-v1", Method: "PUT", Path: "/products/{id}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
			PathParams: []policy.Param{{Name: "id", Type: "integer", Minimum: i64(1)}},
			Headers:    []policy.Param{{Name: "X-Api-Version", Type: "integer", Required: true, Minimum: i64(1), Maximum: i64(3)}, {Name: "If-Match", Type: "string", MaxLength: ip(64), Pattern: `"[A-Za-z0-9]+"`}},
			Body:       &policy.Body{Kind: "json", MaxBytes: 1024, Required: true, Additional: "reject", Fields: []policy.Param{{Name: "name", Type: "string", Required: true, MaxLength: ip(80)}}}},
	)
	if edit != nil {
		edit(bundle)
	}
	return Compile(bundle)
}

func mustTemplated(t testing.TB) *Snapshot {
	t.Helper()
	s, err := templated(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestPathTemplatesRouteAndValidateTypedSegments(t *testing.T) {
	s := mustTemplated(t)
	cases := []struct {
		method string
		path   string
		query  string
		route  string
		action string
		reason string
		field  string
		status int
	}{
		{"GET", "/products/42", "", "product-v1", "allow", "POLICY_OK", "", 0},
		{"GET", "/products/featured", "", "product-featured-v1", "allow", "POLICY_OK", "", 0},
		{"GET", "/products/0", "", "product-v1", "block", "ID_RANGE", "path.id", 400},
		{"GET", "/products/abc", "", "product-v1", "block", "ID_TYPE", "path.id", 400},
		{"GET", "/products/1000000", "", "product-v1", "block", "ID_RANGE", "path.id", 400},
		{"GET", "/products/42/reviews/great-product", "sort=top", "review-v1", "allow", "POLICY_OK", "", 0},
		{"GET", "/products/42/reviews/" + samples(t).EncodedReview, "", "review-v1", "allow", "POLICY_OK", "", 0},
		{"GET", "/products/42/reviews/" + strings.Repeat("a", 41), "", "review-v1", "block", "SLUG_LENGTH", "path.slug", 400},
		{"GET", "/products/x/reviews/good", "", "review-v1", "block", "ID_TYPE", "path.id", 400},
		{"GET", "/products/42/reviews/good", "sort=oldest", "review-v1", "block", "SORT_ENUM", "query.sort", 400},
		{"GET", "/products/42/reviews", "", "unmatched", "block", "ROUTE_UNKNOWN", "", 403},
		{"GET", "/products/42/reviews/good/extra", "", "unmatched", "block", "ROUTE_UNKNOWN", "", 403},
		{"GET", "/products", "", "unmatched", "block", "ROUTE_UNKNOWN", "", 403},
		{"DELETE", "/products/42", "", "unmatched", "block", "METHOD_NOT_ALLOWED", "", 403},
		{"POST", "/products/featured", "", "unmatched", "block", "METHOD_NOT_ALLOWED", "", 403},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path+"?"+c.query, func(t *testing.T) {
			d := s.Decide(request(c.method, c.path, c.query))
			if d.RouteID != c.route || d.Action != c.action || d.ReasonCode != c.reason || d.Field != c.field || d.ClientStatus != c.status {
				t.Fatalf("unexpected decision: %+v", d)
			}
		})
	}
}

func TestEncodedPathBytesAreAcceptedOnlyForNonASCIIText(t *testing.T) {
	s := mustTemplated(t)
	for _, path := range []string{"/products/42/reviews/" + samples(t).EncodedReviewShort, "/products/42/reviews/%E2%82%AC"} {
		if d := s.Decide(request("GET", path, "")); d.Action != "allow" || d.RouteID != "review-v1" {
			t.Errorf("%q was rejected: %+v", path, d)
		}
	}
	for _, path := range []string{"/products/42/reviews/%41bc", "/products/4%32", "/products/42/reviews/a%2Fb", "/products/42/reviews/%C3", "/products/42/reviews/%C3%28", "/products/42/reviews/%FF", "/products/42/reviews/" + strings.ToLower(samples(t).EncodedReviewShort) + "%00", "/products/42/reviews/%E2%80%AE", "/products/42/reviews/%C2%85", "/products/%2e%2e/reviews/a", "/products/42/reviews/a%25b"} {
		d := s.Decide(request("GET", path, ""))
		if d.Action != "block" || d.ReasonCode != "PATH_MALFORMED" || d.ClientStatus != 400 {
			t.Errorf("%q was accepted: %+v", path, d)
		}
	}
	d := s.Decide(request("GET", "/products/42/reviews/%3Cscript%3E", ""))
	if d.Action != "block" || d.ReasonCode != "PATH_MALFORMED" {
		t.Fatalf("encoded ASCII character was accepted: %+v", d)
	}
}

func TestSelectedHeadersAreValidated(t *testing.T) {
	s := mustTemplated(t)
	put := func(headers map[string]string) Decision {
		req := post("/products/42", "application/json", `{"name":`+quoted(t, samples(t).ProductName)+`}`)
		req.Method = "PUT"
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		return s.Decide(req)
	}
	if d := put(map[string]string{"X-Api-Version": "2", "If-Match": `"abc123"`}); d.Action != "allow" || d.RouteID != "product-update-v1" {
		t.Fatalf("valid headers were rejected: %+v", d)
	}
	if d := put(map[string]string{"x-api-version": "3"}); d.Action != "allow" {
		t.Fatalf("header name is case sensitive: %+v", d)
	}
	cases := []struct {
		headers map[string]string
		reason  string
		field   string
	}{
		{map[string]string{}, "X_API_VERSION_REQUIRED", "header.x-api-version"},
		{map[string]string{"X-Api-Version": "9"}, "X_API_VERSION_RANGE", "header.x-api-version"},
		{map[string]string{"X-Api-Version": "two"}, "X_API_VERSION_TYPE", "header.x-api-version"},
		{map[string]string{"X-Api-Version": "2", "If-Match": "unquoted"}, "IF_MATCH_PATTERN", "header.if-match"},
	}
	for _, c := range cases {
		d := put(c.headers)
		if d.Action != "block" || d.ReasonCode != c.reason || d.Field != c.field || d.ClientStatus != 400 || d.Origin != "validation" {
			t.Errorf("unexpected decision for %v: %+v", c.headers, d)
		}
	}
	req := post("/products/42", "application/json", `{"name":"a"}`)
	req.Method = "PUT"
	req.Header = http.Header{"Content-Type": {"application/json"}, "X-Api-Version": {"1", "2"}}
	if d := s.Decide(req); d.Action != "block" || d.ReasonCode != "X_API_VERSION_SINGLE" {
		t.Fatalf("duplicate header was accepted: %+v", d)
	}
	if plan := s.Plan("PUT", "/products/42"); !plan.Read || plan.Limit != 1024 {
		t.Fatalf("body plan for templated route: %+v", plan)
	}
	if plan := s.Plan("PUT", "/products/42/x"); plan.Read {
		t.Fatalf("body plan for unmatched path: %+v", plan)
	}
}

func TestConflictingOrInconsistentTemplatesAreRejectedAtCompile(t *testing.T) {
	cases := map[string]func(*policy.Bundle){
		"two templates with the same shape": func(b *policy.Bundle) {
			b.Routes = append(b.Routes, policy.Route{ID: "product-by-sku-v1", Method: "GET", Path: "/products/{sku}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, PathParams: []policy.Param{{Name: "sku", Type: "string"}}})
		},
		"undefined path parameter": func(b *policy.Bundle) {
			b.Routes = append(b.Routes, policy.Route{ID: "order-v1", Method: "GET", Path: "/orders/{id}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}})
		},
		"parameter missing from template": func(b *policy.Bundle) {
			b.Routes = append(b.Routes, policy.Route{ID: "order-v1", Method: "GET", Path: "/orders/{id}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, PathParams: []policy.Param{{Name: "id", Type: "integer"}, {Name: "extra", Type: "string"}}})
		},
		"duplicate template name": func(b *policy.Bundle) {
			b.Routes = append(b.Routes, policy.Route{ID: "pair-v1", Method: "GET", Path: "/pairs/{id}/{id}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, PathParams: []policy.Param{{Name: "id", Type: "integer"}}})
		},
		"multi-valued path parameter": func(b *policy.Bundle) {
			b.Routes = append(b.Routes, policy.Route{ID: "order-v1", Method: "GET", Path: "/orders/{id}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, PathParams: []policy.Param{{Name: "id", Type: "integer", Multi: true}}})
		},
		"query and path share a name": func(b *policy.Bundle) {
			b.Routes = append(b.Routes, policy.Route{ID: "order-v1", Method: "GET", Path: "/orders/{id}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{{Name: "id", Type: "integer"}}, PathParams: []policy.Param{{Name: "id", Type: "integer"}}})
		},
		"invalid header name": func(b *policy.Bundle) {
			b.Routes[0].Headers = []policy.Param{{Name: "X Api", Type: "string"}}
		},
		"forbidden header": func(b *policy.Bundle) {
			b.Routes[0].Headers = []policy.Param{{Name: "Cookie", Type: "string"}}
		},
		"duplicate header": func(b *policy.Bundle) {
			b.Routes[0].Headers = []policy.Param{{Name: "X-Trace", Type: "string"}, {Name: "x-trace", Type: "string"}}
		},
	}
	for name, edit := range cases {
		if s, err := templated(t, edit); err == nil {
			s.Close()
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestLiteralRouteWinsOverTemplateRegardlessOfOrder(t *testing.T) {
	s, err := templated(t, func(b *policy.Bundle) {
		last := len(b.Routes) - 1
		b.Routes[last], b.Routes[last-2] = b.Routes[last-2], b.Routes[last]
		b.Routes = append(b.Routes, policy.Route{ID: "product-me-reviews-v1", Method: "GET", Path: "/products/mine/reviews/{slug}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, PathParams: []policy.Param{{Name: "slug", Type: "string"}}})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for path, route := range map[string]string{"/products/featured": "product-featured-v1", "/products/7": "product-v1", "/products/mine/reviews/a": "product-me-reviews-v1", "/products/7/reviews/a": "review-v1"} {
		if d := s.Decide(request("GET", path, "")); d.RouteID != route {
			t.Errorf("route for %s is %s, want %s", path, d.RouteID, route)
		}
	}
}
