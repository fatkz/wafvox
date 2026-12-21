package stage07

import (
	"strings"
	"testing"

	"wafcore/tests/kit"
)

type grouped struct {
	Route  map[string]any `json:"route"`
	Routes []struct {
		Method   string         `json:"method"`
		ID       string         `json:"id"`
		Route    map[string]any `json:"route"`
		Detail   string         `json:"detail"`
		Replaces bool           `json:"replaces"`
	} `json:"routes"`
	Params []struct {
		In     string `json:"in"`
		Source string `json:"source"`
		Param  param  `json:"param"`
	} `json:"params"`
}

func group(t *testing.T, lab *kit.Lab, body map[string]any) grouped {
	t.Helper()
	reply := lab.Panel.Do("POST", lab.Policy("/assist/text"), body)
	if reply.Status != 200 {
		t.Fatalf("route group from text: %d %s", reply.Status, reply.Body)
	}
	var out grouped
	kit.JSON(t, reply, &out)
	return out
}

func TestOneEndpointWithSeveralMethodsBecomesAGroupOfRoutes(t *testing.T) {
	lab := kit.NewLab(t, "test")
	body := map[string]any{
		"text": "Item list. q is required, 1 to 100 characters. page is an optional integer from 1 to 100.",
		"id":   "items-v1", "path": "/items/{id}", "methods": []string{"GET", "DELETE"},
		"params": []map[string]any{
			{"in": "path", "param": map[string]any{"name": "id", "type": "integer", "required": true, "minimum": 1}},
			{"in": "query", "param": map[string]any{"name": "q", "type": "string", "max_length": 20}},
		},
		"remove": []map[string]string{{"in": "query", "name": "page"}},
	}
	out := group(t, lab, body)
	if len(out.Routes) != 2 || out.Routes[0].ID != "items-get-v1" || out.Routes[1].ID != "items-delete-v1" || out.Routes[0].Route == nil || out.Routes[1].Route == nil {
		t.Fatalf("two methods must give two compiled routes: %+v", out.Routes)
	}
	if out.Routes[0].Route["method"] != "GET" || out.Routes[1].Route["method"] != "DELETE" || out.Routes[1].Route["path"] != "/items/{id}" {
		t.Fatalf("routes of the group: %+v", out.Routes)
	}
	listed := []string{}
	for _, item := range out.Params {
		listed = append(listed, item.In+"."+item.Param.Name+"="+item.Source)
	}
	if strings.Join(listed, " ") != "path.id=hand query.q=hand" {
		t.Fatalf("hand-entered parameters must win and the removed one must be gone: %v", listed)
	}
	if revision, routes := draft(t, lab); revision != 0 || len(routes) != 0 {
		t.Fatalf("the suggestion wrote a record: revision %d, routes %d", revision, len(routes))
	}
	body["methods"] = []string{"POST", "HEAD"}
	body["params"] = []map[string]any{
		{"in": "path", "param": map[string]any{"name": "id", "type": "integer", "required": true}},
		{"in": "body", "param": map[string]any{"name": "note", "type": "string", "max_length": 200}},
	}
	mixed := group(t, lab, body)
	if len(mixed.Routes) != 2 || mixed.Routes[0].Route == nil || mixed.Routes[1].Route != nil || !strings.Contains(mixed.Routes[1].Detail, "body") {
		t.Fatalf("a body field is valid on POST and refused on HEAD: %+v", mixed.Routes)
	}
	body["methods"] = []string{}
	if reply := lab.Panel.Do("POST", lab.Policy("/assist/text"), body); reply.Status != 400 || reply.Code() != "METHODS_INVALID" {
		t.Fatalf("an empty method list was accepted: %d %s", reply.Status, reply.Body)
	}
	broken := map[string]any{}
	for key, value := range out.Routes[1].Route {
		broken[key] = value
	}
	delete(broken, "path_params")
	refused := lab.Panel.Do("POST", lab.Policy("/draft/routes"), map[string]any{"revision": 0, "routes": []map[string]any{out.Routes[0].Route, broken}})
	if refused.Status != 400 || refused.Code() != "ROUTE_INVALID" {
		t.Fatalf("a group with an invalid route was accepted: %d %s", refused.Status, refused.Body)
	}
	if revision, routes := draft(t, lab); revision != 0 || len(routes) != 0 {
		t.Fatalf("a refused group left routes in the draft: revision %d, routes %d", revision, len(routes))
	}
	saved := lab.Panel.Do("POST", lab.Policy("/draft/routes"), map[string]any{"revision": 0, "routes": []map[string]any{out.Routes[0].Route, out.Routes[1].Route}})
	if saved.Status != 200 {
		t.Fatalf("saving the group: %d %s", saved.Status, saved.Body)
	}
	if revision, routes := draft(t, lab); revision != 1 || len(routes) != 2 || routes[1]["id"] != "items-delete-v1" {
		t.Fatalf("the group must be saved in one revision: revision %d, routes %+v", revision, routes)
	}
	requests := []map[string]any{
		{"name": "read", "method": "GET", "path": "/items/7", "query": pairs("q", "book")},
		{"name": "delete", "method": "DELETE", "path": "/items/7", "query": pairs()},
		{"name": "removed parameter", "method": "GET", "path": "/items/7", "query": pairs("q", "book", "page", "2")},
		{"name": "method outside the group", "method": "POST", "path": "/items/7", "query": pairs()},
	}
	sim := lab.Panel.Do("POST", lab.Policy("/simulate"), map[string]any{"requests": requests, "against": "draft"})
	if sim.Status != 200 {
		t.Fatalf("preview: %d %s", sim.Status, sim.Body)
	}
	var result struct {
		Results []struct {
			Draft struct {
				RouteID    string `json:"route_id"`
				ReasonCode string `json:"reason_code"`
			} `json:"draft"`
		} `json:"results"`
	}
	kit.JSON(t, sim, &result)
	want := []struct{ route, reason string }{
		{"items-get-v1", "POLICY_OK"},
		{"items-delete-v1", "POLICY_OK"},
		{"items-get-v1", "QUERY_UNEXPECTED"},
		{"", "METHOD_NOT_ALLOWED"},
	}
	if len(result.Results) != len(want) {
		t.Fatalf("preview result count: %s", sim.Body)
	}
	for index, item := range want {
		got := result.Results[index].Draft
		if got.ReasonCode != item.reason || item.route != "" && got.RouteID != item.route {
			t.Errorf("%s: route %q reason %q, want %q %q", requests[index]["name"], got.RouteID, got.ReasonCode, item.route, item.reason)
		}
	}
	again := group(t, lab, map[string]any{"text": "", "id": "items-v1", "path": "/items/{id}", "methods": []string{"GET", "PUT"},
		"params": []map[string]any{{"in": "path", "param": map[string]any{"name": "id", "type": "integer", "required": true}}}})
	if len(again.Routes) != 2 || !again.Routes[0].Replaces || again.Routes[1].Replaces || again.Routes[1].Route == nil {
		t.Fatalf("a saved route of the group must be marked as replaced: %+v", again.Routes)
	}
}
