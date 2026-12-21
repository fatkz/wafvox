package policies

import (
	"context"
	"strings"
	"testing"

	"wafcore/internal/policy"
)

const groupText = "Item list. q is required, 1 to 100 characters. page is an optional integer from 1 to 100."

func groupInput(text string, methods ...string) assistInput {
	return assistInput{Text: &text, ID: ptrTo("items-v1"), Path: ptrTo("/items"), Methods: methods}
}

func groupSuggest(in assistInput) suggestion {
	return hostService(nil).suggest(context.Background(), hostActor(), hostTarget(), in)
}

func paramNames(params []policy.Param) string {
	names := []string{}
	for _, param := range params {
		names = append(names, param.Name)
	}
	return strings.Join(names, ",")
}

func TestSeveralMethodsGiveOneRoutePerMethodWithTheSameFields(t *testing.T) {
	got := groupSuggest(groupInput(groupText, "GET", "DELETE"))
	if len(got.Routes) != 2 {
		t.Fatalf("two methods must give two routes: %+v", got.Routes)
	}
	want := []struct{ method, id string }{{"GET", "items-get-v1"}, {"DELETE", "items-delete-v1"}}
	for index, item := range got.Routes {
		if item.Method != want[index].method || item.ID != want[index].id || item.Detail != "" || item.Replaces {
			t.Fatalf("route %d of the group: %+v", index, item)
		}
		route := item.Route
		if route == nil || route.ID != item.ID || route.Method != item.Method || route.Path != "/items" || route.Mode != "enforce" || route.AdditionalQuery != "reject" {
			t.Fatalf("route %d was not built for its method: %+v", index, route)
		}
		if paramNames(route.Query) != "q,page" || !route.Query[0].Required || *route.Query[0].MaxLength != 100 || *route.Query[1].Maximum != 100 {
			t.Fatalf("route %d does not carry the fields of the text: %+v", index, route.Query)
		}
	}
	if got.Route == nil || got.Route.ID != "items-get-v1" || got.RouteDetail != "" {
		t.Fatalf("the single route member must repeat the first route of the group: %+v %q", got.Route, got.RouteDetail)
	}
	single := groupSuggest(groupInput(groupText, "DELETE"))
	if len(single.Routes) != 1 || single.Routes[0].ID != "items-v1" || single.Routes[0].Route == nil || single.Routes[0].Route.Method != "DELETE" {
		t.Fatalf("one method keeps the given route ID: %+v", single.Routes)
	}
	text := groupText
	legacy := groupSuggest(assistInput{Text: &text, ID: ptrTo("items-v1"), Method: ptrTo("GET"), Path: ptrTo("/items")})
	if legacy.Routes != nil || legacy.Route == nil || legacy.Route.ID != "items-v1" || legacy.Route.Method != "GET" {
		t.Fatalf("a request with one method member must answer as before: %+v", legacy)
	}
}

func TestEachMethodOfAGroupIsValidatedOnItsOwn(t *testing.T) {
	in := groupInput(groupText, "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
	in.Params = []handParam{{In: "body", Param: &policy.Param{Name: "note", Type: "string", MaxLength: length(200)}}}
	got := groupSuggest(in)
	if len(got.Routes) != 7 {
		t.Fatalf("seven methods must give seven answers: %+v", got.Routes)
	}
	bodyless := map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}
	for _, item := range got.Routes {
		if bodyless[item.Method] {
			if item.Route != nil || !strings.Contains(item.Detail, "cannot carry a body") {
				t.Fatalf("%s cannot carry a body field and must say so: %+v", item.Method, item)
			}
			continue
		}
		if item.Route == nil || item.Detail != "" || item.Route.Body == nil || item.Route.Body.Kind != "json" || paramNames(item.Route.Body.Fields) != "note" {
			t.Fatalf("%s must carry the body field: %+v", item.Method, item)
		}
	}
	if got.Route != nil || got.RouteDetail != got.Routes[0].Detail {
		t.Fatalf("the single route member must repeat the first answer of the group: %+v %q", got.Route, got.RouteDetail)
	}
	review := groupInput(groupText, "GET", "HEAD")
	review.Params = []handParam{{In: "query", Param: &policy.Param{Name: "q", Type: "string", Required: true, MaxLength: length(100), Purpose: "Product search text", Review: true}}}
	checked := groupSuggest(review)
	if checked.Routes[0].Route == nil || checked.Routes[1].Route != nil || !strings.Contains(checked.Routes[1].Detail, "HEAD") {
		t.Fatalf("a field offered for review is allowed on GET and refused on HEAD: %+v", checked.Routes)
	}
}

func TestHandParametersWinOverTheTextAndRemovedOnesAreLeftOut(t *testing.T) {
	plain := groupSuggest(groupInput(groupText, "GET"))
	if len(plain.Params) != 2 || plain.Params[0].In != "query" || plain.Params[0].Source != "text" || plain.Params[0].Param.Name != "q" || plain.Params[1].Param.Name != "page" {
		t.Fatalf("the parameters of the text must be listed with their source: %+v", plain.Params)
	}
	in := groupInput(groupText, "GET")
	in.Path = ptrTo("/items/{id}")
	in.Params = []handParam{
		{In: "query", Param: &policy.Param{Name: "q", Type: "string", MaxLength: length(20)}},
		{In: "path", Param: &policy.Param{Name: "id", Type: "integer", Required: true, Minimum: new(int64(1))}},
		{In: "header", Param: &policy.Param{Name: "X-Api-Version", Type: "string", Enum: []string{"1", "2"}}},
		{In: "query", Param: &policy.Param{Name: "sort", Type: "string", Enum: []string{"name", "price"}}},
	}
	in.Remove = []paramRef{{In: "query", Name: "page"}, {In: "body", Name: "never-stated"}}
	got := groupSuggest(in)
	route := got.Routes[0].Route
	if route == nil {
		t.Fatalf("the merged route must compile: %s", got.Routes[0].Detail)
	}
	if paramNames(route.Query) != "q,sort" || route.Query[0].Required || *route.Query[0].MaxLength != 20 || route.Query[0].MinLength != nil {
		t.Fatalf("the hand-added q must replace the one from the text and page must be gone: %+v", route.Query)
	}
	if paramNames(route.PathParams) != "id" || *route.PathParams[0].Minimum != 1 || paramNames(route.Headers) != "X-Api-Version" || route.Body != nil {
		t.Fatalf("path and header parameters added by hand: %+v %+v %+v", route.PathParams, route.Headers, route.Body)
	}
	listed := []string{}
	for _, item := range got.Params {
		listed = append(listed, item.In+"."+item.Param.Name+"="+item.Source)
	}
	if strings.Join(listed, " ") != "path.id=hand query.q=hand query.sort=hand header.X-Api-Version=hand" {
		t.Fatalf("merged parameter list: %v", listed)
	}
	twice := groupInput(groupText, "GET")
	twice.Params = []handParam{{In: "header", Param: &policy.Param{Name: "x-api-version", Type: "string"}}}
	if merged := groupSuggest(twice); len(merged.Params) != 3 || merged.Params[2].In != "header" {
		t.Fatalf("a header added by hand must be listed after the query parameters: %+v", merged.Params)
	}
	emptied := groupInput("POST /items. In the body. sku is required.", "POST")
	if stated := groupSuggest(emptied); stated.Routes[0].Route == nil || stated.Routes[0].Route.Body == nil || paramNames(stated.Routes[0].Route.Body.Fields) != "sku" {
		t.Fatalf("the text states a body field: %+v", stated.Routes[0])
	}
	emptied.Remove = []paramRef{{In: "body", Name: "sku"}}
	if without := groupSuggest(emptied); without.Routes[0].Route == nil || without.Routes[0].Route.Body != nil {
		t.Fatalf("a route whose body fields were all removed must have no body: %+v", without.Routes[0])
	}
}

func TestTextIsOptionalWhenMethodsAreChosen(t *testing.T) {
	in := groupInput("", "GET", "DELETE")
	in.Path = ptrTo("/items/{id}")
	in.Params = []handParam{{In: "path", Param: &policy.Param{Name: "id", Type: "integer", Required: true, Minimum: new(int64(1))}}}
	if code := in.problem(); code != "" {
		t.Fatalf("an empty text with chosen methods was refused: %s", code)
	}
	got := groupSuggest(in)
	if len(got.Routes) != 2 || got.Routes[0].Route == nil || got.Routes[1].Route == nil || paramNames(got.Routes[1].Route.PathParams) != "id" {
		t.Fatalf("routes defined by hand only: %+v", got.Routes)
	}
	assistant := &fakeAssistant{}
	answered := hostService(assistant).suggest(context.Background(), hostActor(), hostTarget(), in)
	if len(assistant.calls) != 0 || answered.Assist != nil {
		t.Fatalf("an empty text must not reach the model: %d calls, %+v", len(assistant.calls), answered.Assist)
	}
}

func TestGroupRouteIDs(t *testing.T) {
	for _, c := range []struct {
		base, method string
		several      bool
		want         string
	}{
		{"items-v1", "GET", false, "items-v1"},
		{"items-v1", "GET", true, "items-get-v1"},
		{"items-v12", "DELETE", true, "items-delete-v12"},
		{"items", "OPTIONS", true, "items-options"},
		{"v1", "PATCH", true, "v1-patch"},
		{"items-v", "HEAD", true, "items-v-head"},
	} {
		if got := groupID(c.base, c.method, c.several); got != c.want {
			t.Errorf("groupID(%q, %q, %v) = %q, want %q", c.base, c.method, c.several, got, c.want)
		}
	}
}

func TestGroupInputIsCheckedBeforeAnythingIsBuilt(t *testing.T) {
	long := strings.Repeat("a", 4001)
	param := func(in, name string) handParam {
		return handParam{In: in, Param: &policy.Param{Name: name, Type: "string"}}
	}
	many := make([]handParam, maxHandParams+1)
	for index := range many {
		many[index] = param("query", "p"+strings.Repeat("x", index))
	}
	change := func(edit func(in *assistInput)) assistInput {
		in := groupInput(groupText, "GET")
		edit(&in)
		return in
	}
	for name, c := range map[string]struct {
		in   assistInput
		want string
	}{
		"plain group":         {groupInput(groupText, "GET", "DELETE"), ""},
		"all methods":         {groupInput(groupText, policy.Methods...), ""},
		"no method chosen":    {change(func(in *assistInput) { in.Methods = []string{} }), "METHODS_INVALID"},
		"unknown method":      {groupInput(groupText, "GET", "TRACE"), "METHODS_INVALID"},
		"lower case method":   {groupInput(groupText, "get"), "METHODS_INVALID"},
		"method listed twice": {groupInput(groupText, "GET", "GET"), "METHODS_INVALID"},
		"long text":           {groupInput(long, "GET"), "TEXT_INVALID"},
		"no text, no methods": {assistInput{Text: ptrTo("")}, "TEXT_INVALID"},
		"missing text":        {assistInput{ID: ptrTo("x-v1")}, "TEXT_INVALID"},
		"unknown place":       {change(func(in *assistInput) { in.Params = []handParam{param("cookie", "basket")} }), "PARAMS_INVALID"},
		"parameter missing":   {change(func(in *assistInput) { in.Params = []handParam{{In: "query"}} }), "PARAMS_INVALID"},
		"same name and place": {change(func(in *assistInput) { in.Params = []handParam{param("query", "q"), param("query", "q")} }), "PARAMS_INVALID"},
		"same header in another case": {change(func(in *assistInput) {
			in.Params = []handParam{param("header", "X-Trace"), param("header", "x-trace")}
		}), "PARAMS_INVALID"},
		"same name in two places": {change(func(in *assistInput) { in.Params = []handParam{param("query", "q"), param("body", "q")} }), ""},
		"too many parameters":     {change(func(in *assistInput) { in.Params = many }), "PARAMS_INVALID"},
		"removal without a name":  {change(func(in *assistInput) { in.Remove = []paramRef{{In: "query"}} }), "PARAMS_INVALID"},
		"removal in a bad place":  {change(func(in *assistInput) { in.Remove = []paramRef{{In: "cookie", Name: "q"}} }), "PARAMS_INVALID"},
	} {
		if got := c.in.problem(); got != c.want {
			t.Errorf("%s: problem is %q, want %q", name, got, c.want)
		}
	}
}

func TestGroupIsComparedWithTheDraft(t *testing.T) {
	got := groupSuggest(groupInput(groupText, "GET", "DELETE", "POST"))
	got.against([]policy.Route{
		{ID: "items-get-v1", Method: "GET", Path: "/items"},
		{ID: "old-delete", Method: "DELETE", Path: "/items"},
		{ID: "elsewhere-v1", Method: "POST", Path: "/elsewhere"},
	})
	if len(got.Routes) != 3 {
		t.Fatalf("three methods must give three answers: %+v", got.Routes)
	}
	if first := got.Routes[0]; first.Route == nil || !first.Replaces || first.Detail != "" {
		t.Fatalf("a route with the same ID replaces the saved one: %+v", first)
	}
	if second := got.Routes[1]; second.Route != nil || second.Replaces || !strings.Contains(second.Detail, "old-delete") || !strings.Contains(second.Detail, "DELETE /items") {
		t.Fatalf("another route of the draft already answers DELETE /items: %+v", second)
	}
	if third := got.Routes[2]; third.Route == nil || third.Replaces || third.Detail != "" {
		t.Fatalf("a new route is neither a replacement nor a conflict: %+v", third)
	}
	if got.Route == nil || got.Route.ID != "items-get-v1" {
		t.Fatalf("the single route member follows the first answer: %+v", got.Route)
	}
	taken := groupSuggest(groupInput(groupText, "DELETE", "GET"))
	taken.against([]policy.Route{{ID: "old-delete", Method: "DELETE", Path: "/items"}})
	if len(taken.Routes) != 2 {
		t.Fatalf("two methods must give two answers: %+v", taken.Routes)
	}
	if taken.Route != nil || taken.RouteDetail != taken.Routes[0].Detail || taken.RouteDetail == "" {
		t.Fatalf("the single route member must be withdrawn with the first answer: %+v %q", taken.Route, taken.RouteDetail)
	}
}
