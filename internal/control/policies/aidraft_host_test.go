package policies

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/control/core"
	"wafcore/internal/control/review"
	"wafcore/internal/policy"
)

const hostOrg = "0a000000-0000-4000-8000-00000000000a"

type fakeAssistant struct {
	result review.AssistResult
	err    error
	calls  []ai.DraftRequest
	actors []string
}

func (f *fakeAssistant) DraftAssist(_ context.Context, actor *core.Actor, req ai.DraftRequest) (review.AssistResult, error) {
	f.calls = append(f.calls, req)
	f.actors = append(f.actors, actor.OrgID)
	return f.result, f.err
}

func hostService(assist Assistant) *service {
	now := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	return &service{app: &core.App{Now: func() time.Time { return now }}, cache: newSnapshots(), assist: assist}
}

func hostTarget() location {
	return location{id: "5a000000-0000-4000-8000-00000000000a", environment: "e1000000-0000-4000-8000-000000000001", kind: "test", hostname: "shop.example.com", originURL: "https://origin.internal:8443"}
}

func hostActor() *core.Actor {
	return &core.Actor{Kind: "user", UserID: "c1000000-0000-4000-8000-000000000001", OrgID: hostOrg, Role: core.RoleDeveloper}
}

func number(value float64) *float64 {
	return &value
}

func length(value int) *int {
	return &value
}

func searchModelDraft() ai.PolicyDraft {
	return ai.PolicyDraft{
		Parameters: []ai.ParameterDraft{
			{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Required: true, MinLength: length(1), MaxLength: length(100),
				ForbiddenContent: []ai.ContentClass{ai.ContentXSS, ai.ContentSQLInjection, ai.ContentMarkup}, PositiveExamples: []string{"garden chairs"}, NegativeExamples: []string{"<b>x</b>"}},
			{Name: "page", Location: ai.LocationQuery, Type: ai.TypeInteger, MinNumber: number(1), MaxNumber: number(100.5)},
		},
		Ambiguities: []string{"the page size is not stated"},
	}
}

func decide(t *testing.T, s *service, route policy.Route, query ...string) *verdict {
	t.Helper()
	candidate := draft{Routes: []policy.Route{route}, Paranoia: 1, AnomalyThreshold: 5}
	target := hostTarget()
	snapshot, err := s.compile(target.bundle(hostOrg, &candidate, 0, s.app.Now()))
	if err != nil {
		t.Fatalf("route does not compile: %v", err)
	}
	request := probe{Method: route.Method, Path: route.Path, Query: []pair{}}
	for index := 0; index+1 < len(query); index += 2 {
		request.Query = append(request.Query, pair{Name: query[index], Value: query[index+1]})
	}
	if !request.valid() {
		t.Fatalf("probe is invalid: %+v", request)
	}
	return judge(snapshot, &request, target.hostname)
}

func TestModelDraftIsConvertedParameterByParameter(t *testing.T) {
	got := fromModel(ai.PolicyDraft{
		Parameters: []ai.ParameterDraft{
			{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Required: true, MinLength: length(1), MaxLength: length(100), ForbiddenContent: []ai.ContentClass{ai.ContentXSS, ai.ContentMarkup, ai.ContentSQLInjection}},
			{Name: "page", Location: ai.LocationQuery, Type: ai.TypeInteger, MinNumber: number(0.5), MaxNumber: number(100.5), Enum: []string{"1", "2"}},
			{Name: "id", Location: ai.LocationPath, Type: ai.TypeInteger, Required: true, MinNumber: number(1)},
			{Name: "note", Location: ai.LocationJSON, Type: ai.TypeString, MaxLength: length(500), ForbiddenContent: []ai.ContentClass{ai.ContentControlChars}, PositiveExamples: []string{"ring twice"}, NegativeExamples: []string{"a\x00b"}},
			{Name: "tags", Location: ai.LocationJSON, Type: ai.TypeString, Multi: true, Enum: []string{"gift", "fragile"}},
			{Name: "price", Location: ai.LocationJSON, Type: ai.TypeNumber, Required: true, MinNumber: number(0.5), MaxNumber: number(99.5)},
			{Name: "legacy", Location: ai.LocationForm, Type: ai.TypeBoolean, ForbiddenContent: []ai.ContentClass{ai.ContentXSS}},
			{Name: "X-Api-Version", Location: ai.LocationHeader, Type: ai.TypeString, Enum: []string{"1", "2"}},
			{Name: "basket", Location: ai.LocationCookie, Type: ai.TypeString},
			{Name: "huge", Location: ai.LocationQuery, Type: ai.TypeNumber, MaxNumber: number(1e300)},
		},
		Ambiguities: []string{"the page size is not stated"},
	})
	names := func(params []policy.Param) string {
		out := []string{}
		for _, param := range params {
			out = append(out, param.Name)
		}
		return strings.Join(out, ",")
	}
	if names(got.query) != "q,page,huge" || names(got.path) != "id" || names(got.body) != "note,tags,price,legacy" || names(got.headers) != "X-Api-Version" {
		t.Fatalf("parameters by location: query %s, path %s, body %s, headers %s", names(got.query), names(got.path), names(got.body), names(got.headers))
	}
	if got.bodyKind != "json" || !got.required {
		t.Fatalf("body kind %q, required %v", got.bodyKind, got.required)
	}
	q := got.query[0]
	if q.Type != "string" || !q.Required || *q.MinLength != 1 || *q.MaxLength != 100 || strings.Join(q.Deny, ",") != "html_tag" {
		t.Fatalf("string parameter: %+v", q)
	}
	page := got.query[1]
	if page.Type != "integer" || *page.Minimum != 1 || *page.Maximum != 100 || len(page.Enum) != 0 || page.MaxLength != nil || len(page.Deny) != 0 {
		t.Fatalf("integer bounds must be tightened to whole numbers: %+v", page)
	}
	if huge := got.query[2]; huge.Maximum != nil {
		t.Fatalf("a bound outside the supported range must be dropped: %+v", huge)
	}
	note, tags, price, legacy := got.body[0], got.body[1], got.body[2], got.body[3]
	if strings.Join(note.Deny, ",") != "control" || *note.MaxLength != 500 || !tags.Multi || strings.Join(tags.Enum, ",") != "gift,fragile" {
		t.Fatalf("body strings: %+v %+v", note, tags)
	}
	if *price.Minimum != 0 || *price.Maximum != 100 || legacy.Type != "boolean" || len(legacy.Deny) != 0 {
		t.Fatalf("number bounds must be widened to whole numbers and non-strings carry no content rule: %+v %+v", price, legacy)
	}
	kinds := map[string]int{}
	for _, note := range got.notes {
		kinds[note.Kind]++
	}
	want := map[string]int{"ambiguity": 1, "location_not_supported": 1, "content_class_not_mapped": 2, "bound_rounded": 4, "bound_dropped": 1, "enum_not_mapped": 1, "mixed_body_kinds": 1}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("notes: %+v from %+v", kinds, got.notes)
	}
	if len(got.examples) != 1 || got.examples[0].Name != "note" || got.examples[0].Location != "json" || got.examples[0].Accepted[0] != "ring twice" || len(got.examples[0].Rejected) != 1 {
		t.Fatalf("examples: %+v", got.examples)
	}
	for _, list := range [][]policy.Param{got.query, got.path, got.body, got.headers} {
		for _, param := range list {
			if param.Pattern != "" || param.Review || param.Purpose != "" || param.Revision != 0 {
				t.Fatalf("converted parameter carries a member the model cannot set: %+v", param)
			}
		}
	}
}

func TestSuggestionAddsTheModelRouteWithoutChangingTheDeterministicAnswer(t *testing.T) {
	text := "Product search. The `q` parameter is required."
	in := assistInput{Text: &text, ID: ptrTo("search-v1"), Method: ptrTo("GET"), Path: ptrTo("/search")}
	plain := hostService(nil).suggest(context.Background(), hostActor(), hostTarget(), in)
	if plain.Assist != nil {
		t.Fatalf("an assist member appeared without an assistant: %+v", plain.Assist)
	}
	assistant := &fakeAssistant{result: review.AssistResult{Used: true, Provider: "celeris", Model: "celeris-1", Cost: "0.002000000", Draft: searchModelDraft()}}
	s := hostService(assistant)
	got := s.suggest(context.Background(), hostActor(), hostTarget(), in)
	before, _ := json.Marshal(struct {
		Draft  any
		Route  any
		Detail string
	}{plain.Draft, plain.Route, plain.RouteDetail})
	after, _ := json.Marshal(struct {
		Draft  any
		Route  any
		Detail string
	}{got.Draft, got.Route, got.RouteDetail})
	if string(before) != string(after) {
		t.Fatalf("the deterministic answer changed:\n%s\n%s", before, after)
	}
	if len(assistant.calls) != 1 || assistant.calls[0] != (ai.DraftRequest{Method: "GET", Path: "/search", Description: text}) || assistant.actors[0] != hostOrg {
		t.Fatalf("assistant request: %+v", assistant.calls)
	}
	assist := got.Assist
	if assist == nil || !assist.Used || assist.Provider != "celeris" || assist.Model != "celeris-1" || assist.Cost != "0.002000000" || assist.Reason != "" || assist.RouteDetail != "" {
		t.Fatalf("assist member: %+v", assist)
	}
	route := assist.Route
	if route == nil || route.ID != "search-v1" || route.Method != "GET" || route.Path != "/search" || route.Mode != "enforce" || route.AdditionalQuery != "reject" || len(route.Query) != 2 || route.Body != nil {
		t.Fatalf("model route: %+v", route)
	}
	if len(assist.Notes) != 3 || len(assist.Examples) != 1 || assist.Examples[0].Rejected[0] != "<b>x</b>" {
		t.Fatalf("notes and examples: %+v %+v", assist.Notes, assist.Examples)
	}
	for name, item := range map[string]struct {
		query  []string
		reason string
	}{
		"plain text":    {[]string{"q", "garden chairs"}, "POLICY_OK"},
		"markup":        {[]string{"q", "<b>x</b>"}, "SECURITY_XSS"},
		"missing":       {nil, "Q_REQUIRED"},
		"too long":      {[]string{"q", strings.Repeat("a", 101)}, "Q_LENGTH"},
		"page too high": {[]string{"q", "chairs", "page", "101"}, "PAGE_RANGE"},
		"unknown name":  {[]string{"q", "chairs", "debug", "1"}, "QUERY_UNEXPECTED"},
	} {
		if verdict := decide(t, s, *route, item.query...); verdict.ReasonCode != item.reason {
			t.Fatalf("%s: the compiled model route answered %s, expected %s", name, verdict.ReasonCode, item.reason)
		}
	}
	encoded, _ := json.Marshal(got)
	for _, expected := range []string{`"assist":{"used":true,"provider":"celeris","model":"celeris-1","cost":"0.002000000","route":{`, `"notes":[`, `"examples":[`} {
		if !strings.Contains(string(encoded), expected) {
			t.Fatalf("response lacks %s: %s", expected, encoded)
		}
	}
}

func ptrTo(value string) *string {
	return &value
}

func TestSuggestionReportsWhyTheModelWasNotUsed(t *testing.T) {
	text := "Product search. The `q` parameter is required."
	in := assistInput{Text: &text, Method: ptrTo("GET"), Path: ptrTo("/search")}
	assistant := &fakeAssistant{result: review.AssistResult{Provider: "local", Reason: "DRAFT_ASSIST_DISABLED", Cost: "0.000000000"}}
	got := hostService(assistant).suggest(context.Background(), hostActor(), hostTarget(), in)
	if got.Assist == nil || got.Assist.Used || got.Assist.Reason != "DRAFT_ASSIST_DISABLED" || got.Assist.Route != nil || got.Assist.Provider != "local" || got.Route == nil {
		t.Fatalf("declined assist: %+v", got.Assist)
	}
	broken := &fakeAssistant{err: errors.New("failing row contains (secret)")}
	got = hostService(broken).suggest(context.Background(), hostActor(), hostTarget(), in)
	encoded, _ := json.Marshal(got)
	if got.Assist == nil || got.Assist.Used || got.Assist.Reason != "ASSIST_UNAVAILABLE" || got.Route == nil || strings.Contains(string(encoded), "failing row") {
		t.Fatalf("failed assist must leave the deterministic answer and hide the error: %s", encoded)
	}
	loose := &fakeAssistant{result: review.AssistResult{Used: true}}
	got = hostService(loose).suggest(context.Background(), hostActor(), hostTarget(), assistInput{Text: &text})
	if len(loose.calls) != 0 || got.Assist == nil || got.Assist.Used || got.Assist.Reason != "REQUEST_NOT_SUPPORTED" {
		t.Fatalf("a text without method and path must not reach the model: %+v, %d calls", got.Assist, len(loose.calls))
	}
}

func TestModelRouteThatDoesNotCompileIsNotOffered(t *testing.T) {
	text := "Order note."
	in := assistInput{Text: &text, Method: ptrTo("POST"), Path: ptrTo("/orders/{id}/note")}
	draft := ai.PolicyDraft{Parameters: []ai.ParameterDraft{{Name: "note", Location: ai.LocationJSON, Type: ai.TypeString, MaxLength: length(200)}}}
	assistant := &fakeAssistant{result: review.AssistResult{Used: true, Provider: "celeris", Model: "celeris-1", Cost: "0.001000000", Draft: draft}}
	got := hostService(assistant).suggest(context.Background(), hostActor(), hostTarget(), in)
	if got.Assist == nil || !got.Assist.Used || got.Assist.Route != nil || got.Assist.RouteDetail == "" {
		t.Fatalf("a model route without its path parameter was offered: %+v", got.Assist)
	}
	draft.Parameters = append(draft.Parameters, ai.ParameterDraft{Name: "id", Location: ai.LocationPath, Type: ai.TypeInteger, Required: true, MinNumber: number(1)})
	assistant.result.Draft = draft
	got = hostService(assistant).suggest(context.Background(), hostActor(), hostTarget(), in)
	route := got.Assist.Route
	if route == nil || len(route.PathParams) != 1 || route.Body == nil || route.Body.Kind != "json" || route.Body.Additional != "reject" || route.Body.Required || len(route.Body.Fields) != 1 {
		t.Fatalf("model route with a body: %+v %s", route, got.Assist.RouteDetail)
	}
	header := ai.PolicyDraft{Parameters: []ai.ParameterDraft{{Name: "Authorization", Location: ai.LocationHeader, Type: ai.TypeString}}}
	assistant.result.Draft = header
	got = hostService(assistant).suggest(context.Background(), hostActor(), hostTarget(), assistInput{Text: &text, Method: ptrTo("GET"), Path: ptrTo("/me")})
	if got.Assist.Route != nil || got.Assist.RouteDetail == "" {
		t.Fatalf("a model route that declares a forbidden header was offered: %+v", got.Assist)
	}
}

func noteDraft() draft {
	return draft{Revision: 4, Paranoia: 1, AnomalyThreshold: 5, Routes: []policy.Route{
		{ID: "search-v1", Method: "GET", Path: "/search", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{{Name: "note", Type: "string", MaxLength: length(50)}, {Name: "page", Type: "integer"}}},
		{ID: "order-note-v1", Method: "POST", Path: "/orders/{id}/note", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
			PathParams: []policy.Param{{Name: "id", Type: "string", Required: true, MaxLength: length(36)}},
			Body: &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{
				{Name: "note", Type: "string", Required: true, MinLength: length(1), MaxLength: length(200), Deny: []string{"control"}, Purpose: "Delivery note"},
				{Name: "count", Type: "integer"}, {Name: "free", Type: "string"},
			}}},
	}}
}

func TestRaiseMaxLengthTouchesOnlyTheNamedField(t *testing.T) {
	change := review.Proposal{Operation: review.OperationRaiseMaxLength, SiteID: hostTarget().id, RouteID: "order-note-v1", Location: "body", Field: "note", MaxLength: 260, ObservedReason: "NOTE_LENGTH"}
	current := noteDraft()
	if err := raiseMaxLength(&current, change); err != nil {
		t.Fatalf("applicable change was refused: %v", err)
	}
	want := noteDraft()
	want.Routes[1].Body.Fields[0].MaxLength = length(260)
	want.Routes[1].Body.Fields[0].Revision = 2
	if !reflect.DeepEqual(current, want) {
		t.Fatalf("draft after the change:\n%+v\n%+v", current.Routes[1].Body.Fields, want.Routes[1].Body.Fields)
	}
	again := current
	change.MaxLength = 300
	if err := raiseMaxLength(&again, change); err != nil || again.Routes[1].Body.Fields[0].Revision != 3 {
		t.Fatalf("a second change must count the rule version up: %+v %v", again.Routes[1].Body.Fields[0], err)
	}
	cases := map[string]func(*review.Proposal){
		"another operation":  func(p *review.Proposal) { p.Operation = "publish" },
		"unknown route":      func(p *review.Proposal) { p.RouteID = "missing-v1" },
		"unknown field":      func(p *review.Proposal) { p.Field = "comment" },
		"field of a number":  func(p *review.Proposal) { p.Field = "count" },
		"field without max":  func(p *review.Proposal) { p.Field = "free" },
		"not a raise":        func(p *review.Proposal) { p.MaxLength = 200 },
		"lower than now":     func(p *review.Proposal) { p.MaxLength = 100 },
		"zero":               func(p *review.Proposal) { p.MaxLength = 0 },
		"other location":     func(p *review.Proposal) { p.Location = "query" },
		"unknown location":   func(p *review.Proposal) { p.Location = "header" },
		"route without body": func(p *review.Proposal) { p.RouteID = "search-v1" },
	}
	for name, mutate := range cases {
		proposal := review.Proposal{Operation: review.OperationRaiseMaxLength, RouteID: "order-note-v1", Location: "body", Field: "note", MaxLength: 260}
		mutate(&proposal)
		target := noteDraft()
		if err := raiseMaxLength(&target, proposal); !errors.Is(err, review.ErrProposalNotApplicable) {
			t.Fatalf("%s: expected the change to be refused, got %v", name, err)
		}
		if !reflect.DeepEqual(target, noteDraft()) {
			t.Fatalf("%s: a refused change altered the draft", name)
		}
	}
	query := review.Proposal{Operation: review.OperationRaiseMaxLength, RouteID: "search-v1", Location: "query", Field: "note", MaxLength: 80}
	target := noteDraft()
	if err := raiseMaxLength(&target, query); err != nil || *target.Routes[0].Query[0].MaxLength != 80 || *target.Routes[1].Body.Fields[0].MaxLength != 200 {
		t.Fatalf("query field with the same name as a body field: %+v %v", target.Routes[0].Query[0], err)
	}
	path := review.Proposal{Operation: review.OperationRaiseMaxLength, RouteID: "order-note-v1", Location: "path", Field: "id", MaxLength: 64}
	target = noteDraft()
	if err := raiseMaxLength(&target, path); err != nil || *target.Routes[1].PathParams[0].MaxLength != 64 {
		t.Fatalf("path field: %+v %v", target.Routes[1].PathParams[0], err)
	}
}
