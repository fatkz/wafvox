package policies

import (
	"slices"
	"strings"
	"testing"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/policy"
)

func learnSnapshot(t *testing.T, routes ...policy.Route) *engine.Snapshot {
	t.Helper()
	bundle := &policy.Bundle{
		Format: policy.Format, Version: "rev-1", Tenant: "tenant-a", Environment: "env-a", IssuedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Site:     policy.Site{ID: "site-a", Hosts: []string{"shop.example.com"}, Origin: policy.Origin{URL: "https://origin.internal:8443", ServerName: "origin.internal"}},
		Security: policy.Security{CRSVersion: policy.CRSVersion, Paranoia: 1, AnomalyThreshold: 5},
		Routes:   routes,
	}
	if err := bundle.Validate(); err != nil {
		t.Fatalf("suggested route does not validate: %v", err)
	}
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatalf("suggested route does not compile: %v", err)
	}
	return snap
}

func learnDecide(snap *engine.Snapshot, method, target string, body []byte, contentType string) engine.Decision {
	path, query, _ := strings.Cut(target, "?")
	req := engine.Request{ID: "req_learn", Host: "shop.example.com", Method: method, RawPath: path, RawQuery: query, Proto: "HTTP/1.1", Header: map[string][]string{}}
	if body != nil {
		req.Header["Content-Type"] = []string{contentType}
		req.HasBody, req.Body, req.BodyState = true, body, engine.BodyComplete
	}
	return snap.Decide(&req)
}

func learnParam(t *testing.T, list []policy.Param, name string) policy.Param {
	t.Helper()
	for _, item := range list {
		if item.Name == name {
			return item
		}
	}
	t.Fatalf("parameter %s missing from %+v", name, list)
	return policy.Param{}
}

func TestSuggestRouteMatchesTheTrafficItWasLearnedFrom(t *testing.T) {
	shape := unseenShape{Method: "GET", Path: "/orders/{int}/lines/{uuid}", Hits: 40, Query: []unseenField{
		{Name: "page", Kind: "integer", Length: 8, Seen: 40},
		{Name: "sort", Kind: "word", Length: 8, Values: []string{"desc", "asc"}, Seen: 40},
		{Name: "q", Kind: "text", Length: 64, Seen: 12},
		{Name: "ref", Kind: "uuid", Length: 64, Seen: 3},
	}}
	route, notes := suggestRoute(shape, map[string]bool{})
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	if route.Mode != "observe" || route.Method != "GET" || route.AdditionalQuery != "reject" {
		t.Fatalf("suggested route must observe and reject unknown query fields: %+v", route)
	}
	if route.Path != "/orders/{order_id}/lines/{line_id}" {
		t.Fatalf("path template not named from the preceding segment: %s", route.Path)
	}
	order := learnParam(t, route.PathParams, "order_id")
	if order.Type != "integer" || order.Minimum == nil || *order.Minimum != 0 {
		t.Fatalf("numeric path id should be a non-negative integer: %+v", order)
	}
	if line := learnParam(t, route.PathParams, "line_id"); line.Type != "string" || line.Pattern == "" {
		t.Fatalf("uuid path id should be a string with a uuid pattern: %+v", line)
	}
	if page := learnParam(t, route.Query, "page"); page.Type != "integer" || page.Required {
		t.Fatalf("page should be an optional integer: %+v", page)
	}
	if sort := learnParam(t, route.Query, "sort"); sort.Type != "string" || !slices.Equal(sort.Enum, []string{"asc", "desc"}) {
		t.Fatalf("sort with few repeated words should become a sorted enum: %+v", sort)
	}
	if q := learnParam(t, route.Query, "q"); q.Type != "string" || q.MaxLength == nil || *q.MaxLength != 64 || len(q.Enum) != 0 {
		t.Fatalf("free text should be a string bounded by the observed length bucket: %+v", q)
	}
	snap := learnSnapshot(t, route)
	allowed := learnDecide(snap, "GET", "/orders/123/lines/7f1c2e4a-8b9d-4c3e-a1f2-0d9e8c7b6a51?page=2&sort=asc&q=red+shoes", nil, "")
	if allowed.RouteID != route.ID || allowed.WouldAction != engine.ActionAllow || allowed.Mode != engine.ModeObserve {
		t.Fatalf("learned traffic should match the suggestion and pass: %+v", allowed)
	}
	outside := learnDecide(snap, "GET", "/orders/123/lines/7f1c2e4a-8b9d-4c3e-a1f2-0d9e8c7b6a51?sort=random", nil, "")
	if outside.RouteID != route.ID || outside.WouldAction == engine.ActionAllow || outside.Action != engine.ActionAllow {
		t.Fatalf("a value outside the learned enum should only be observed, never blocked: %+v", outside)
	}
	text := learnDecide(snap, "GET", "/orders/abc/lines/7f1c2e4a-8b9d-4c3e-a1f2-0d9e8c7b6a51", nil, "")
	if text.RouteID == route.ID && text.WouldAction == engine.ActionAllow {
		t.Fatalf("a non-numeric order id must not pass the integer template: %+v", text)
	}
}

func TestSuggestRouteStaysConservativeWithoutEnoughEvidence(t *testing.T) {
	shape := unseenShape{Method: "GET", Path: "/search", Hits: 50, Query: []unseenField{
		{Name: "few", Kind: "word", Length: 8, Values: []string{"a"}, Seen: 2},
		{Name: "many", Kind: "word", Length: 16, Values: []string{"red", "blue"}, Many: true, Seen: 50},
		{Name: "token", Kind: "word", Length: 16, Values: []string{"secretword"}, Seen: 50},
		{Name: "flag", Kind: "boolean", Length: 8, Seen: 9},
		{Name: "blank", Kind: "empty", Length: 0, Seen: 4},
		{Name: "price", Kind: "number", Length: 8, Seen: 4},
	}}
	route, _ := suggestRoute(shape, map[string]bool{})
	for _, name := range []string{"few", "many", "token"} {
		param := learnParam(t, route.Query, name)
		if param.Type != "string" || len(param.Enum) != 0 || param.MaxLength == nil {
			t.Fatalf("%s must stay a bounded string without an enum: %+v", name, param)
		}
	}
	if flag := learnParam(t, route.Query, "flag"); flag.Type != "boolean" {
		t.Fatalf("flag should be boolean: %+v", flag)
	}
	if price := learnParam(t, route.Query, "price"); price.Type != "number" {
		t.Fatalf("price should be a number: %+v", price)
	}
	if blank := learnParam(t, route.Query, "blank"); blank.Type != "string" || blank.MaxLength == nil || *blank.MaxLength < 1 {
		t.Fatalf("an always empty field should be a short string: %+v", blank)
	}
	snap := learnSnapshot(t, route)
	if got := learnDecide(snap, "GET", "/search?many=green&few=b&token=x&flag=true&price=1.5&blank=", nil, ""); got.WouldAction != engine.ActionAllow {
		t.Fatalf("plausible values outside the samples should pass: %+v", got)
	}
}

func TestSuggestRouteNamesAndIDsDoNotCollide(t *testing.T) {
	shape := unseenShape{Method: "DELETE", Path: "/users/{int}/{int}", Hits: 3, Query: []unseenField{{Name: "user_id", Kind: "integer", Length: 8, Seen: 3}}}
	taken := map[string]bool{"delete-users": true}
	route, _ := suggestRoute(shape, taken)
	if route.ID == "delete-users" || !strings.HasPrefix(route.ID, "delete-users") {
		t.Fatalf("route ID should derive from method and path and avoid taken IDs: %s", route.ID)
	}
	names := map[string]bool{}
	for _, param := range append(append([]policy.Param{}, route.PathParams...), route.Query...) {
		if names[param.Name] {
			t.Fatalf("duplicate parameter name %s in %+v", param.Name, route)
		}
		names[param.Name] = true
	}
	learnSnapshot(t, route)
	second, _ := suggestRoute(shape, map[string]bool{"delete-users": true, route.ID: true})
	if second.ID == route.ID || second.ID == "delete-users" {
		t.Fatalf("a second suggestion must get a fresh ID: %s", second.ID)
	}
}

func TestSuggestRouteBodies(t *testing.T) {
	route, notes := suggestRoute(unseenShape{Method: "POST", Path: "/orders", Hits: 9, Body: "json", BodyBytes: 512}, map[string]bool{})
	if route.Body == nil || route.Body.Kind != "json" || route.Body.MaxBytes < 512 || route.Body.MaxBytes > policy.MaxInspectedBody || route.Body.Additional != "allow" {
		t.Fatalf("json body should be bounded and accept fields that were never seen: %+v", route.Body)
	}
	if !slices.Contains(notes, "BODY_FIELDS_UNKNOWN") {
		t.Fatalf("body suggestion should say that field names are unknown: %v", notes)
	}
	snap := learnSnapshot(t, route)
	if got := learnDecide(snap, "POST", "/orders", []byte(`{"sku":"A1","count":2}`), "application/json"); got.RouteID != route.ID || got.WouldAction != engine.ActionAllow {
		t.Fatalf("a json order should pass the suggested route: %+v", got)
	}
	upload, notes := suggestRoute(unseenShape{Method: "POST", Path: "/upload", Hits: 2, Body: "multipart", BodyBytes: 4 << 20}, map[string]bool{})
	if upload.Body != nil || !slices.Contains(notes, "BODY_MULTIPART_UNSUPPORTED") {
		t.Fatalf("multipart bodies cannot be suggested: %+v %v", upload.Body, notes)
	}
	learnSnapshot(t, upload)
	get, _ := suggestRoute(unseenShape{Method: "GET", Path: "/", Hits: 2, Body: "json", BodyBytes: 10}, map[string]bool{})
	if get.Body != nil || get.ID != "get-root" {
		t.Fatalf("a GET route never carries a body and the root gets a readable ID: %+v", get)
	}
	learnSnapshot(t, get)
}

func TestMergeUnseenCollapsesRepeatedSegments(t *testing.T) {
	shapes := []unseenShape{
		{Method: "GET", Path: "/products/red-shoe", Hits: 2, Query: []unseenField{{Name: "size", Kind: "integer", Length: 8, Seen: 2}}},
		{Method: "GET", Path: "/products/blue-hat", Hits: 3, Query: []unseenField{{Name: "size", Kind: "word", Length: 8, Values: []string{"xl"}, Seen: 1}}},
		{Method: "GET", Path: "/products/green-cap", Hits: 1},
		{Method: "POST", Path: "/products/green-cap", Hits: 1},
		{Method: "GET", Path: "/about", Hits: 4},
		{Method: "GET", Path: "/contact", Hits: 4},
	}
	merged := mergeUnseen(shapes)
	if len(merged) != 4 {
		t.Fatalf("expected products merged into one template, got %+v", merged)
	}
	var products *unseenShape
	for index := range merged {
		if merged[index].Method == "GET" && merged[index].Path == "/products/{str}" {
			products = &merged[index]
		}
	}
	if products == nil || products.Hits != 6 {
		t.Fatalf("repeated slug segment should collapse with summed hits: %+v", merged)
	}
	if len(products.Query) != 1 || products.Query[0].Kind != "text" || products.Query[0].Seen != 3 {
		t.Fatalf("conflicting field kinds must widen to text: %+v", products.Query)
	}
	route, _ := suggestRoute(*products, map[string]bool{})
	if route.Path != "/products/{product}" {
		t.Fatalf("slug placeholder should be named after the collection: %s", route.Path)
	}
	snap := learnSnapshot(t, route)
	if got := learnDecide(snap, "GET", "/products/yellow-boot?size=42", nil, ""); got.RouteID != route.ID || got.WouldAction != engine.ActionAllow {
		t.Fatalf("an unseen product slug should match the merged suggestion: %+v", got)
	}
}

func TestCleanShapeKeepsOnlyShapes(t *testing.T) {
	shape, ok := cleanShape(unseenShape{Method: "GET", Path: "/orders/{int}//", Hits: 10, Query: []unseenField{
		{Name: "password", Kind: "word", Length: 16, Values: []string{"sunshine"}, Seen: 10},
		{Name: "q", Kind: "text", Length: 64, Values: []string{"jane doe"}, Seen: 10},
		{Name: "mode", Kind: "word", Length: 8, Values: []string{"dark", "jane.doe@example.com", "light"}, Seen: 10},
	}})
	if !ok || shape.Path != "/orders/{int}" {
		t.Fatalf("valid shape refused or not normalised: %+v %v", shape, ok)
	}
	for _, field := range shape.Query {
		want := []string(nil)
		if field.Name == "mode" {
			want = []string{"dark", "light"}
		}
		if !slices.Equal(field.Values, want) {
			t.Fatalf("%s: only plain words of non-sensitive word fields may be stored, got %v", field.Name, field.Values)
		}
	}
	bad := []unseenShape{
		{Method: "BREW", Path: "/", Hits: 1},
		{Method: "GET", Path: "orders", Hits: 1},
		{Method: "GET", Path: "/", Hits: 0},
		{Method: "GET", Path: "/", Hits: 1, Body: "xml"},
		{Method: "GET", Path: "/", Hits: 1, Query: []unseenField{{Name: "a", Kind: "secret", Seen: 1}}},
		{Method: "GET", Path: "/", Hits: 1, Query: []unseenField{{Name: "a", Kind: "text", Seen: 2}}},
		{Method: "GET", Path: "/", Hits: 1, Query: []unseenField{{Name: "a b", Kind: "text", Seen: 1}}},
		{Method: "GET", Path: "/" + strings.Repeat("a/", 40), Hits: 1},
	}
	for _, item := range bad {
		if _, ok := cleanShape(item); ok {
			t.Fatalf("invalid shape accepted: %+v", item)
		}
	}
	if got := unseenSample("/orders/{int}/lines/{uuid}/{str}"); got != "/orders/1/lines/00000000-0000-4000-8000-000000000000/x" {
		t.Fatalf("unexpected sample path %s", got)
	}
}

func TestMergeNeverRefillsWordsOfAWideField(t *testing.T) {
	wide := unseenShape{Method: "GET", Path: "/search", Hits: 50, Query: []unseenField{{Name: "q", Kind: "word", Length: 16, Many: true, Seen: 50}}}
	merged := []unseenShape{wide}
	for _, word := range []string{"diabetes", "asthma", "insulin"} {
		next := unseenShape{Method: "GET", Path: "/search", Hits: 5, Query: []unseenField{{Name: "q", Kind: "word", Length: 16, Values: []string{word}, Seen: 5}}}
		merged = mergeUnseen(append(merged, next))
	}
	if q := merged[0].Query[0]; !q.Many || len(q.Values) != 0 {
		t.Fatalf("a field marked as having many words must never collect words again: %+v", q)
	}
	stored := wide
	learnCombine(&stored, unseenShape{Method: "GET", Path: "/search", Hits: 5, Query: []unseenField{{Name: "q", Kind: "word", Length: 8, Values: []string{"diabetes"}, Seen: 5}}})
	if q := stored.Query[0]; !q.Many || len(q.Values) != 0 {
		t.Fatalf("combining into a stored wide field must not keep words: %+v", q)
	}
	shape, ok := cleanShape(unseenShape{Method: "GET", Path: "/people", Hits: 9, Query: []unseenField{{Name: "name", Kind: "word", Length: 8, Values: []string{"Ahmet", "jane"}, Seen: 9}}})
	if !ok || !slices.Equal(shape.Query[0].Values, []string{"jane"}) {
		t.Fatalf("capitalised words are never kept: %+v", shape.Query)
	}
}

func TestCleanShapeReappliesTheAgentClassifier(t *testing.T) {
	shape, ok := cleanShape(unseenShape{Method: "GET", Path: "/invite/a8f3k2m9/accept/Xk_PqzRtLmWvBnYc/jane.doe@example.com/123456", Hits: 9, Query: []unseenField{
		{Name: "a8f3k2m9", Kind: "integer", Length: 8, Seen: 9},
		{Name: "2024", Kind: "text", Length: 8, Seen: 9},
		{Name: "mode", Kind: "word", Length: 8, Values: []string{"dark", "bxqtzpwr", "Ahmet"}, Seen: 9},
	}})
	if !ok || shape.Path != "/invite/{token}/accept/{token}/{str}/{int}" {
		t.Fatalf("the control plane must classify path values again: %+v %v", shape, ok)
	}
	if len(shape.Query) != 1 || shape.Query[0].Name != "mode" || !slices.Equal(shape.Query[0].Values, []string{"dark"}) {
		t.Fatalf("value-like names and words must be dropped on ingest: %+v", shape.Query)
	}
}

func TestSuggestRoutesFlagWildcardSuggestions(t *testing.T) {
	out := suggestRoutes([]unseenShape{
		{Method: "GET", Path: "/api/users/foo", Hits: 3},
		{Method: "GET", Path: "/api/users/bar", Hits: 3},
		{Method: "GET", Path: "/api/users/export", Hits: 3},
		{Method: "POST", Path: "/orders", Hits: 4, Body: "json", BodyBytes: 100},
		{Method: "GET", Path: "/orders/{int}", Hits: 5},
		{Method: "GET", Path: "/raw/{str}", Hits: 2},
	}, map[string]bool{})
	byPath := map[string]learned{}
	for _, item := range out {
		byPath[item.Method+" "+item.Path] = item
	}
	if users := byPath["GET /api/users/{str}"]; !users.Wide || users.Templates != 3 {
		t.Fatalf("merged literals must be flagged and counted: %+v", users)
	}
	if body := byPath["POST /orders"]; !body.Wide {
		t.Fatalf("a body that accepts any field must be flagged: %+v", body)
	}
	if raw := byPath["GET /raw/{str}"]; !raw.Wide || raw.Templates != 1 {
		t.Fatalf("an any-string segment must be flagged: %+v", raw)
	}
	if orders := byPath["GET /orders/{int}"]; orders.Wide {
		t.Fatalf("a typed id is not a wildcard: %+v", orders)
	}
}

func TestSuggestRoutesOrdersByTrafficAndKeepsIDsUnique(t *testing.T) {
	out := suggestRoutes([]unseenShape{
		{Method: "GET", Path: "/a", Hits: 1},
		{Method: "GET", Path: "/b/{int}", Hits: 9},
		{Method: "GET", Path: "/b/{int}/", Hits: 2},
	}, map[string]bool{"get-a": true})
	if len(out) != 2 || out[0].Hits != 11 || out[0].Route.Path != "/b/{b_id}" || out[1].Hits != 1 {
		t.Fatalf("suggestions should merge a trailing slash and be ordered by hits: %+v", out)
	}
	ids := map[string]bool{"get-a": true}
	for _, item := range out {
		if ids[item.Route.ID] {
			t.Fatalf("duplicate or taken route ID %s", item.Route.ID)
		}
		ids[item.Route.ID] = true
	}
}
