package engine

import "testing"

func TestResponseCheckAllowsOnlyDeclaredFields(t *testing.T) {
	s := snapshot(t)
	cases := []struct {
		name   string
		route  string
		body   string
		ok     bool
		reason string
		field  string
	}{
		{"defined fields", "search-v1", `{"query":"book","page":1,"items":[{"id":"p-7","name":"C++ book","price":175}]}`, true, "RESPONSE_OK", ""},
		{"empty list", "search-v1", `{"query":"none","page":1,"items":[]}`, true, "RESPONSE_OK", ""},
		{"missing field is allowed", "search-v1", `{"query":"book"}`, true, "RESPONSE_OK", ""},
		{"extra field at root", "search-v1", `{"query":"book","page":1,"items":[],"debug":"x"}`, false, "RESPONSE_FIELD_UNEXPECTED", "debug"},
		{"private field in item", "search-v1", `{"query":"k","page":1,"items":[{"id":"p-7","name":"a","price":1,"cost":90}]}`, false, "RESPONSE_FIELD_UNEXPECTED", "items[].cost"},
		{"nested private field", "search-v1", `{"query":"k","page":1,"items":[{"id":{"internal":1}}]}`, false, "RESPONSE_FIELD_UNEXPECTED", "items[].id.internal"},
		{"object instead of list", "search-v1", `{"query":"k","page":1,"items":{"id":"p-7"}}`, false, "RESPONSE_FIELD_UNEXPECTED", "items.id"},
		{"list instead of object", "search-v1", `{"query":["a","b"]}`, false, "RESPONSE_FIELD_UNEXPECTED", "query[]"},
		{"duplicate key", "search-v1", `{"query":"a","query":"b"}`, false, "RESPONSE_MALFORMED", ""},
		{"root array", "search-v1", `[1,2]`, false, "RESPONSE_MALFORMED", ""},
		{"undefined route", "orders-create-v1", `{"anything":1}`, true, "RESPONSE_NOT_INSPECTED", ""},
		{"unknown route", "none-v9", `{"a":1}`, true, "RESPONSE_NOT_INSPECTED", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := s.CheckResponse(c.route, []byte(c.body))
			if got.OK != c.ok || got.Reason != c.reason || got.Field != c.field {
				t.Fatalf("result %+v, want ok=%v reason=%s field=%s", got, c.ok, c.reason, c.field)
			}
		})
	}
}

func TestRouteModeIsExposedForResponseDecisions(t *testing.T) {
	s := snapshot(t)
	if mode, ok := s.RouteMode("search-v1"); !ok || mode != ModeEnforce {
		t.Fatalf("search mode %q %v", mode, ok)
	}
	if mode, ok := s.RouteMode("feedback-v1"); !ok || mode != ModeObserve {
		t.Fatalf("feedback mode %q %v", mode, ok)
	}
	if _, ok := s.RouteMode("none-v9"); ok {
		t.Fatal("unknown route was found")
	}
}

func TestObserveRouteAllowsButReportsWouldBlock(t *testing.T) {
	s := snapshot(t)
	clean := s.Decide(post("/feedback", "application/json", `{"rating":5,"comment":`+quoted(t, samples(t).FeedbackComment)+`}`))
	if clean.Mode != ModeObserve || clean.Action != ActionAllow || clean.WouldAction != ActionAllow {
		t.Fatalf("valid feedback: %+v", clean)
	}
	for _, body := range []string{`{"rating":9}`, `{"rating":5,"comment":"<script>alert(1)</script>"}`} {
		d := s.Decide(post("/feedback", "application/json", body))
		if d.Mode != ModeObserve || d.Action != ActionAllow || d.WouldAction != ActionBlock || d.ClientStatus != 0 || d.RuleID == "" {
			t.Fatalf("unexpected observe decision for %s: %+v", body, d)
		}
	}
}
