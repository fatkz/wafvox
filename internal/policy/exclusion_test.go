package policy

import (
	"strings"
	"testing"
)

func order(b *Bundle) *Route {
	route := post(b)
	route.Body.Fields = append(route.Body.Fields, Param{Name: "quantity", Type: "integer", Minimum: int64p(1), Maximum: int64p(10)}, Param{Name: "note", Type: "string", MaxLength: intp(200)})
	return route
}

func TestRuleExclusionMayNameAStringBodyField(t *testing.T) {
	b := sample()
	route := order(b)
	route.Exclusions = []Exclusion{{Rule: 932235, Field: "body.note", Reason: "The note is never passed to a shell."}}
	if err := b.Validate(); err != nil {
		t.Fatalf("an exclusion bound to a declared string body field was refused: %v", err)
	}
}

func TestRuleExclusionConditionIsEitherAbsentOrPlainText(t *testing.T) {
	b := sample()
	order(b).Exclusions = []Exclusion{{Rule: 932250, Field: "body.note", When: WhenPlainText, Reason: "The note is never passed to a shell."}}
	if err := b.Validate(); err != nil {
		t.Fatalf("a plain text exclusion bound to a declared string field was refused: %v", err)
	}
	for _, when := range []string{"always", "PLAIN_TEXT", "plain", " plain_text"} {
		b := sample()
		order(b).Exclusions = []Exclusion{{Rule: 932250, Field: "body.note", When: when, Reason: "reason"}}
		err := b.Validate()
		if err == nil || !strings.Contains(err.Error(), "exclusion condition") {
			t.Errorf("condition %q: want an exclusion condition error, got %v", when, err)
		}
	}
	b = sample()
	order(b).Exclusions = []Exclusion{{Rule: 932250, Field: "body.note", Reason: "reason"}, {Rule: 932250, Field: "body.note", When: WhenPlainText, Reason: "again"}}
	if err := b.Validate(); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("the same rule and field with and without a condition must be refused, got %v", err)
	}
}

func TestRuleExclusionOnTheBodyIsRefusedWhenItIsNotBoundToADeclaredTextField(t *testing.T) {
	cases := map[string]func(*Bundle){
		"unknown body field": func(b *Bundle) {
			order(b).Exclusions = []Exclusion{{Rule: 932235, Field: "body.missing", Reason: "reason"}}
		},
		"number field": func(b *Bundle) {
			order(b).Exclusions = []Exclusion{{Rule: 932235, Field: "body.quantity", Reason: "reason"}}
		},
		"whole body": func(b *Bundle) {
			order(b).Exclusions = []Exclusion{{Rule: 932235, Field: "body", Reason: "reason"}}
		},
		"body field on a route without a body": func(b *Bundle) {
			order(b)
			b.Routes[0].Exclusions = []Exclusion{{Rule: 932235, Field: "body.note", Reason: "reason"}}
		},
		"query field addressed as body": func(b *Bundle) {
			b.Routes[0].Exclusions = []Exclusion{{Rule: 932235, Field: "body.q", Reason: "reason"}}
		},
		"header": func(b *Bundle) {
			order(b).Exclusions = []Exclusion{{Rule: 932235, Field: "header.user-agent", Reason: "reason"}}
		},
		"rule outside the rule set range": func(b *Bundle) {
			order(b).Exclusions = []Exclusion{{Rule: 1, Field: "body.note", Reason: "reason"}}
		},
		"no justification": func(b *Bundle) {
			order(b).Exclusions = []Exclusion{{Rule: 932235, Field: "body.note", Reason: " "}}
		},
		"same exclusion twice": func(b *Bundle) {
			order(b).Exclusions = []Exclusion{{Rule: 932235, Field: "body.note", Reason: "reason"}, {Rule: 932235, Field: "body.note", Reason: "again"}}
		},
	}
	for name, change := range cases {
		b := sample()
		change(b)
		err := b.Validate()
		if err == nil || !strings.Contains(err.Error(), "exclusion") {
			t.Errorf("%s: want an exclusion error, got %v", name, err)
		}
	}
	form := sample()
	form.Routes = append(form.Routes, Route{
		ID: "contact-v1", Method: "POST", Path: "/contact", Mode: "enforce", AdditionalQuery: "reject",
		Body:       &Body{Kind: "form", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []Param{{Name: "message", Type: "string", Required: true, MaxLength: intp(1000)}}},
		Exclusions: []Exclusion{{Rule: 942140, Field: "body.message", Reason: "The message is never used as a database identifier."}, {Rule: 932230, Field: "body.message", Reason: "The message is never passed to a shell."}},
	})
	if err := form.Validate(); err != nil {
		t.Fatalf("exclusions on a form field were refused: %v", err)
	}
}
