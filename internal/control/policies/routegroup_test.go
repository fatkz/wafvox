package policies_test

import (
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

const groupText = "Item list. q is required, 1 to 100 characters. page is an optional integer from 1 to 100."

type groupRouteView struct {
	Method   string        `json:"method"`
	ID       string        `json:"id"`
	Route    *policy.Route `json:"route"`
	Detail   string        `json:"detail"`
	Replaces bool          `json:"replaces"`
}

type groupParamView struct {
	In     string       `json:"in"`
	Source string       `json:"source"`
	Param  policy.Param `json:"param"`
}

type groupView struct {
	Route       *policy.Route    `json:"route"`
	RouteDetail string           `json:"route_detail"`
	Routes      []groupRouteView `json:"routes"`
	Params      []groupParamView `json:"params"`
}

func groupBody(methods []string, extra map[string]any) map[string]any {
	body := map[string]any{"text": groupText, "id": "items-v1", "path": "/items/{id}", "methods": methods,
		"params": []map[string]any{
			{"in": "path", "param": map[string]any{"name": "id", "type": "integer", "required": true, "minimum": 1}},
			{"in": "query", "param": map[string]any{"name": "q", "type": "string", "max_length": 20}},
		},
		"remove": []map[string]string{{"in": "query", "name": "page"}}}
	for key, value := range extra {
		body[key] = value
	}
	return body
}

func (k *kit) group(body map[string]any) groupView {
	k.h.t.Helper()
	var out groupView
	expect(k.h.t, k.owner.Do("POST", k.base+"/assist/text", body), 200, "", "route group from text").JSON(k.h.t, &out)
	return out
}

func groupRoutes(view groupView) []policy.Route {
	out := []policy.Route{}
	for _, item := range view.Routes {
		if item.Route != nil {
			out = append(out, *item.Route)
		}
	}
	return out
}

func TestRouteGroupIsSuggestedPerMethodWithoutWriting(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	before := k.snapshot()
	got := k.group(groupBody([]string{"GET", "DELETE"}, nil))
	if len(got.Routes) != 2 || got.Routes[0].ID != "items-get-v1" || got.Routes[1].ID != "items-delete-v1" || got.Routes[0].Replaces || got.Routes[1].Replaces {
		t.Fatalf("unexpected group: %+v", got.Routes)
	}
	for _, item := range got.Routes {
		route := item.Route
		if route == nil || route.Method != item.Method || route.Path != "/items/{id}" || len(route.PathParams) != 1 || route.PathParams[0].Name != "id" {
			t.Fatalf("route of the group for %s: %+v (%s)", item.Method, route, item.Detail)
		}
		if len(route.Query) != 1 || route.Query[0].Name != "q" || route.Query[0].Required || *route.Query[0].MaxLength != 20 {
			t.Fatalf("the hand-added parameter must win and the removed one must be gone: %+v", route.Query)
		}
	}
	if len(got.Params) != 2 || got.Params[0].In != "path" || got.Params[0].Source != "hand" || got.Params[1].Param.Name != "q" || got.Params[1].Source != "hand" {
		t.Fatalf("merged parameters: %+v", got.Params)
	}
	if got.Route == nil || got.Route.ID != "items-get-v1" {
		t.Fatalf("the single route member must repeat the first route: %+v", got.Route)
	}
	mixed := k.group(groupBody([]string{"POST", "GET", "HEAD"}, map[string]any{"params": []map[string]any{
		{"in": "path", "param": map[string]any{"name": "id", "type": "integer", "required": true}},
		{"in": "body", "param": map[string]any{"name": "note", "type": "string", "max_length": 200}},
	}}))
	if mixed.Routes[0].Route == nil || mixed.Routes[0].Route.Body == nil || mixed.Routes[1].Route != nil || mixed.Routes[2].Route != nil || !strings.Contains(mixed.Routes[1].Detail, "body") || mixed.Routes[2].Detail == "" {
		t.Fatalf("a body field is valid on POST and refused on GET and HEAD: %+v", mixed.Routes)
	}
	byHand := k.group(map[string]any{"text": "", "id": "health-v1", "path": "/health", "methods": []string{"GET", "HEAD"}})
	if len(byHand.Routes) != 2 || byHand.Routes[0].Route == nil || byHand.Routes[1].Route == nil || byHand.Routes[1].ID != "health-head-v1" {
		t.Fatalf("routes without a description: %+v", byHand.Routes)
	}
	if after := k.snapshot(); !before.same(after) {
		t.Fatalf("the suggestion wrote a record: %+v -> %+v", before, after)
	}
	for name, c := range map[string]struct {
		body map[string]any
		code string
	}{
		"no method chosen":       {groupBody([]string{}, nil), "METHODS_INVALID"},
		"unknown method":         {groupBody([]string{"GET", "TRACE"}, nil), "METHODS_INVALID"},
		"method listed twice":    {groupBody([]string{"GET", "GET"}, nil), "METHODS_INVALID"},
		"parameter in a cookie":  {groupBody([]string{"GET"}, map[string]any{"params": []map[string]any{{"in": "cookie", "param": map[string]any{"name": "basket", "type": "string"}}}}), "PARAMS_INVALID"},
		"parameter listed twice": {groupBody([]string{"GET"}, map[string]any{"params": []map[string]any{{"in": "query", "param": map[string]any{"name": "q", "type": "string"}}, {"in": "query", "param": map[string]any{"name": "q", "type": "integer"}}}}), "PARAMS_INVALID"},
		"removal without a name": {groupBody([]string{"GET"}, map[string]any{"remove": []map[string]string{{"in": "query", "name": ""}}}), "PARAMS_INVALID"},
		"empty text, no methods": {map[string]any{"text": "", "method": "GET", "path": "/items"}, "TEXT_INVALID"},
		"unknown member":         {groupBody([]string{"GET"}, map[string]any{"fields": []string{}}), "JSON_INVALID"},
	} {
		expect(t, k.owner.Do("POST", k.base+"/assist/text", c.body), 400, c.code, name)
	}
}

func TestRouteGroupIsSavedInOneDraftRevisionOrNotAtAll(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	other := h.tenant("test")
	suggested := k.group(groupBody([]string{"GET", "DELETE"}, nil))
	routes := groupRoutes(suggested)
	if len(routes) != 2 {
		t.Fatalf("the group must hold two routes: %+v", suggested.Routes)
	}
	save := func(revision any, list any) map[string]any {
		return map[string]any{"revision": revision, "routes": list}
	}
	for name, c := range map[string]struct {
		body   map[string]any
		status int
		code   string
	}{
		"no revision":       {map[string]any{"routes": routes}, 400, "REVISION_INVALID"},
		"negative revision": {save(-1, routes), 400, "REVISION_INVALID"},
		"no routes":         {save(0, []policy.Route{}), 400, "ROUTES_INVALID"},
		"route ID twice":    {save(0, []policy.Route{routes[0], routes[0]}), 400, "ROUTES_INVALID"},
		"old revision":      {save(7, routes), 409, "DRAFT_CHANGED"},
	} {
		expect(t, k.owner.Do("POST", k.base+"/draft/routes", c.body), c.status, c.code, name)
	}
	broken := routes[1]
	broken.PathParams = nil
	got := expect(t, k.owner.Do("POST", k.base+"/draft/routes", save(0, []policy.Route{routes[0], broken})), 400, "ROUTE_INVALID", "group with one invalid route")
	if problemOf(t, got).Detail == "" {
		t.Fatalf("no explanation for the invalid route: %s", got.Body)
	}
	clash := routes[1]
	clash.ID = "items-again-v1"
	clash.Method = routes[0].Method
	expect(t, k.owner.Do("POST", k.base+"/draft/routes", save(0, []policy.Route{routes[0], clash})), 400, "ROUTE_INVALID", "two routes for the same method and path")
	if empty := k.draft(); empty.Revision != 0 || len(empty.Routes) != 0 {
		t.Fatalf("a refused group left routes in the draft: %+v", empty)
	}
	expect(t, k.owner.Do("POST", other.base+"/draft/routes", save(0, routes)), 404, "ORGANIZATION_UNKNOWN", "on another organization's path")
	expect(t, k.owner.Do("POST", k.org+"/sites/"+other.site.SiteID+"/policy/draft/routes", save(0, routes)), 404, "SITE_UNKNOWN", "with another organization's site")
	reader := h.apiKey(k.tenant, "", core.PolicyRead)
	expect(t, reader.Do("POST", k.base+"/draft/routes", save(0, routes)), 403, "PERMISSION_DENIED", "group write with a read-only key")
	audited := len(actions(h.audit(k.tenant), "policy.draft_update"))
	var saved draftView
	expect(t, k.owner.Do("POST", k.base+"/draft/routes", save(0, routes)), 200, "", "group write").JSON(t, &saved)
	if saved.Revision != 1 || len(saved.Routes) != 2 || saved.Routes[0].ID != "items-get-v1" || saved.Routes[1].ID != "items-delete-v1" || saved.Routes[1].Method != "DELETE" {
		t.Fatalf("the group must be saved in one revision: %+v", saved)
	}
	rows := actions(h.audit(k.tenant), "policy.draft_update")
	if len(rows) != audited+1 || !strings.Contains(rows[len(rows)-1].Summary, "items-delete-v1") || !strings.Contains(rows[len(rows)-1].Summary, "upsert_group") {
		t.Fatalf("one audit record must name the routes of the group: %+v", rows)
	}
	if other.draft().Revision != 0 {
		t.Fatalf("another organization's draft changed")
	}
	request := func(method string, query ...string) map[string]any {
		out := probe(query...)
		out["method"], out["path"] = method, "/items/7"
		return out
	}
	decided := k.simulate("draft", request("GET", "q", "book"), request("DELETE"), request("GET", "q", "book", "page", "2"), request("POST"))
	for index, want := range []struct{ route, reason string }{{"items-get-v1", "POLICY_OK"}, {"items-delete-v1", "POLICY_OK"}, {"items-get-v1", "QUERY_UNEXPECTED"}, {"unmatched", "METHOD_NOT_ALLOWED"}} {
		if got := decided[index].Draft; got == nil || got.RouteID != want.route || got.ReasonCode != want.reason {
			t.Fatalf("request %d against the saved group: %+v, want %+v", index+1, got, want)
		}
	}
	again := k.group(groupBody([]string{"GET", "DELETE", "PUT"}, nil))
	if !again.Routes[0].Replaces || !again.Routes[1].Replaces || again.Routes[2].Replaces || again.Routes[2].Route == nil {
		t.Fatalf("saved routes of the group must be marked as replaced: %+v", again.Routes)
	}
	renamed := k.group(groupBody([]string{"GET", "PUT"}, map[string]any{"id": "things-v1"}))
	if renamed.Routes[0].Route != nil || !strings.Contains(renamed.Routes[0].Detail, "items-get-v1") || renamed.Routes[1].Route == nil {
		t.Fatalf("a route of the draft with another ID already answers GET: %+v", renamed.Routes)
	}
	changed := routes[0]
	changed.Mode = "observe"
	added := groupRoutes(again)[2]
	var updated draftView
	expect(t, k.owner.Do("POST", k.base+"/draft/routes", save(1, []policy.Route{changed, added})), 200, "", "group that replaces one route and adds one").JSON(t, &updated)
	if updated.Revision != 2 || len(updated.Routes) != 3 || updated.Routes[0].Mode != "observe" || updated.Routes[2].ID != "items-put-v1" {
		t.Fatalf("replace and add in one change: %+v", updated)
	}
	bare := policy.Route{ID: "health-v1", Method: "GET", Path: "/health", Mode: "observe", AdditionalQuery: "reject"}
	var normal draftView
	expect(t, k.owner.Do("POST", k.base+"/draft/routes", save(2, []policy.Route{bare})), 200, "", "route without a query list").JSON(t, &normal)
	if len(normal.Routes) != 4 || normal.Routes[3].Query == nil {
		t.Fatalf("a missing query list must be saved as an empty list: %+v", normal.Routes)
	}
}
