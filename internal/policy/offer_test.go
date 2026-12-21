package policy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func offerBundle() *Bundle {
	b := sample()
	b.Routes[0].Description = "Product search"
	b.Routes[0].Headers = []Param{{Name: "X-Client-Note", Type: "string"}}
	b.Routes[0].Query = append(b.Routes[0].Query,
		Param{Name: "tags", Type: "string", Multi: true},
		Param{Name: "reset_token", Type: "string"},
		Param{Name: "Password", Type: "string"},
		Param{Name: strings.Repeat("n", ReviewNameLength+1), Type: "string"},
		Param{Name: "note", Type: "string", Purpose: "Kept purpose"},
	)
	b.Routes = append(b.Routes, Route{
		ID: "items-v1", Method: "POST", Path: "/items/{item}", Mode: "enforce", AdditionalQuery: "reject",
		PathParams: []Param{{Name: "item", Type: "string", Required: true}},
		Query:      []Param{},
		Body: &Body{Kind: "form", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []Param{
			{Name: "title", Type: "string"},
			{Name: "count", Type: "integer"},
			{Name: "labels", Type: "string", Multi: true},
		}},
	}, Route{
		ID: "probe-v1", Method: "HEAD", Path: "/probe/{slot}", Mode: "enforce", AdditionalQuery: "reject",
		PathParams: []Param{{Name: "slot", Type: "string", Required: true}},
		Query:      []Param{{Name: "ask", Type: "string"}},
	}, Route{
		ID: "probe-options-v1", Method: "OPTIONS", Path: "/probe", Mode: "enforce", AdditionalQuery: "reject",
		Query: []Param{{Name: "ask", Type: "string"}},
	})
	return b
}

func TestOfferAllOffersEveryEligibleField(t *testing.T) {
	in := offerBundle()
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
	out := OfferAll(in)
	if err := out.Validate(); err != nil {
		t.Fatalf("the offered bundle does not pass validation: %v", err)
	}
	search, items, head, options := out.Routes[0], out.Routes[1], out.Routes[2], out.Routes[3]
	want := map[string]string{
		"q":    "Product search. Field q in the query.",
		"note": "Kept purpose",
	}
	for _, param := range search.Query {
		purpose, offered := want[param.Name]
		if param.Review != offered {
			t.Errorf("%s: review %v, want %v", param.Name, param.Review, offered)
		}
		if offered && param.Purpose != purpose {
			t.Errorf("%s: purpose %q, want %q", param.Name, param.Purpose, purpose)
		}
		if param.Automatic != offered {
			t.Errorf("%s: automatic %v, want %v", param.Name, param.Automatic, offered)
		}
	}
	if search.Headers[0].Review || search.Headers[0].Purpose != "" {
		t.Fatalf("a header was offered: %+v", search.Headers[0])
	}
	if p := items.PathParams[0]; !p.Review || !p.Automatic || p.Purpose != "The path field item of POST /items/{item}." {
		t.Fatalf("path parameter: %+v", p)
	}
	if p := items.Body.Fields[0]; !p.Review || p.Purpose != "The body field title of POST /items/{item}." {
		t.Fatalf("body field: %+v", p)
	}
	if items.Body.Fields[1].Review || items.Body.Fields[2].Review {
		t.Fatalf("a number or multi-valued body field was offered: %+v", items.Body.Fields)
	}
	if head.PathParams[0].Review || head.Query[0].Review || options.Query[0].Review {
		t.Fatalf("a HEAD or OPTIONS parameter was offered")
	}
}

func TestOfferAllKeepsExplicitFieldsExplicit(t *testing.T) {
	in := sample()
	in.Routes[0].Query[0].Purpose, in.Routes[0].Query[0].Review = "Free text product search term", true
	in.Routes[0].Description = "Product search"
	in.Routes[0].Query = append(in.Routes[0].Query, Param{Name: "sort", Type: "string"})
	out := OfferAll(in)
	explicit, automatic := out.Routes[0].Query[0], out.Routes[0].Query[2]
	if !explicit.Review || explicit.Automatic || explicit.Purpose != "Free text product search term" {
		t.Fatalf("explicit field: %+v", explicit)
	}
	if !automatic.Review || !automatic.Automatic {
		t.Fatalf("automatic field: %+v", automatic)
	}
	data, err := json.Marshal(automatic)
	if err != nil || strings.Contains(string(data), "utomatic") {
		t.Fatalf("the automatic mark must not be part of the policy format: %s %v", data, err)
	}
}

func TestOfferAllLeavesTheInputAlone(t *testing.T) {
	in := offerBundle()
	before := offerBundle()
	OfferAll(in)
	if !reflect.DeepEqual(in, before) {
		t.Fatal("the input bundle was modified")
	}
}

func TestOfferAllBoundsTheDerivedPurpose(t *testing.T) {
	in := sample()
	in.Routes[0].Description = strings.Repeat("Long words\t", 45)
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
	out := OfferAll(in)
	purpose := out.Routes[0].Query[0].Purpose
	if !out.Routes[0].Query[0].Review || utf8.RuneCountInString(purpose) > 300 || !strings.HasSuffix(purpose, "Field q in the query.") {
		t.Fatalf("purpose %q", purpose)
	}
	for _, r := range purpose {
		if r < 0x20 || r == 0x7f {
			t.Fatalf("control character in %q", purpose)
		}
	}
	if err := out.Validate(); err != nil {
		t.Fatal(err)
	}
}
