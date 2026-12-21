package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReviewFlagIsAcceptedOnlyForADescribedStringField(t *testing.T) {
	b := sample()
	b.Routes[0].Query[0].Purpose = "Free text product search term"
	b.Routes[0].Query[0].Review = true
	if err := b.Validate(); err != nil {
		t.Fatalf("a described string field was refused: %v", err)
	}
	cases := map[string]func(b *Bundle){
		"no purpose":      func(b *Bundle) { b.Routes[0].Query[0].Purpose = "" },
		"blank purpose":   func(b *Bundle) { b.Routes[0].Query[0].Purpose = "   " },
		"not a string":    func(b *Bundle) { b.Routes[0].Query[1].Purpose = "Page number"; b.Routes[0].Query[1].Review = true },
		"sensitive name":  func(b *Bundle) { b.Routes[0].Query[0].Name = "reset_token" },
		"sensitive name2": func(b *Bundle) { b.Routes[0].Query[0].Name = "Password" },
	}
	for name, change := range cases {
		b := sample()
		b.Routes[0].Query[0].Purpose = "Free text product search term"
		b.Routes[0].Query[0].Review = true
		change(b)
		err := b.Validate()
		if err == nil || !strings.Contains(err.Error(), "offered for review") {
			t.Errorf("%s: want a review refusal, got %v", name, err)
		}
	}
}

func TestReviewFlagIsRefusedOnHeaders(t *testing.T) {
	b := sample()
	b.Routes[0].Headers = []Param{{Name: "X-Client-Note", Type: "string", Purpose: "Client note", Review: true}}
	err := b.Validate()
	if err == nil || !strings.Contains(err.Error(), "cannot be offered for review") {
		t.Fatalf("want a header review refusal, got %v", err)
	}
}

func TestReviewFlagIsAcceptedOnBodyFieldsAndAbsentByDefault(t *testing.T) {
	b := sample()
	route := post(b)
	route.Body.Fields = append(route.Body.Fields, Param{Name: "note", Type: "string", MaxLength: intp(200), Purpose: "Delivery note for the courier", Review: true})
	if err := b.Validate(); err != nil {
		t.Fatalf("a described body field was refused: %v", err)
	}
	plain, err := json.Marshal(sample())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), `"review"`) {
		t.Fatalf("a bundle without the flag must not carry it: %s", plain)
	}
	flagged, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(flagged), `"review":true`) != 1 {
		t.Fatalf("want exactly one flagged field in %s", flagged)
	}
}

func TestReviewFlagIsRefusedWhereTheModelCouldNotJudgeTheValue(t *testing.T) {
	offered := func() *Bundle {
		b := sample()
		b.Routes[0].Query[0].Purpose = "Free text product search term"
		b.Routes[0].Query[0].Review = true
		return b
	}
	if err := offered().Validate(); err != nil {
		t.Fatalf("setup: %v", err)
	}
	longest := strings.Repeat("n", ReviewNameLength)
	accepted := offered()
	accepted.Routes[0].Query[0].Name = longest
	if err := accepted.Validate(); err != nil {
		t.Fatalf("a name of %d characters was refused: %v", ReviewNameLength, err)
	}
	cases := map[string]struct {
		change func(b *Bundle)
		want   string
	}{
		"multi":           {func(b *Bundle) { b.Routes[0].Query[0].Multi = true }, "multi-valued field cannot be offered for review"},
		"long name":       {func(b *Bundle) { b.Routes[0].Query[0].Name = longest + "n" }, "name of at most 64 characters"},
		"head route":      {func(b *Bundle) { b.Routes[0].Method = "HEAD" }, "HEAD route cannot offer"},
		"options route":   {func(b *Bundle) { b.Routes[0].Method = "OPTIONS" }, "OPTIONS route cannot offer"},
		"pin":             {func(b *Bundle) { b.Routes[0].Query[0].Name = "pin" }, "not sensitive"},
		"auth":            {func(b *Bundle) { b.Routes[0].Query[0].Name = "auth_note" }, "not sensitive"},
		"sid":             {func(b *Bundle) { b.Routes[0].Query[0].Name = "sid" }, "not sensitive"},
		"otp":             {func(b *Bundle) { b.Routes[0].Query[0].Name = "user.otp" }, "not sensitive"},
		"csrf":            {func(b *Bundle) { b.Routes[0].Query[0].Name = "csrfValue" }, "not sensitive"},
		"jwt":             {func(b *Bundle) { b.Routes[0].Query[0].Name = "jwt" }, "not sensitive"},
		"private key":     {func(b *Bundle) { b.Routes[0].Query[0].Name = "private_key" }, "not sensitive"},
		"sensitive multi": {func(b *Bundle) { b.Routes[0].Query[0].Name, b.Routes[0].Query[0].Multi = "pin", true }, "not sensitive"},
	}
	for name, item := range cases {
		b := offered()
		item.change(b)
		if err := b.Validate(); err == nil || !strings.Contains(err.Error(), item.want) {
			t.Errorf("%s: want a refusal saying %q, got %v", name, item.want, err)
		}
	}
	plain := sample()
	plain.Routes[0].Query[0].Multi = true
	plain.Routes[0].Query[0].Name = "pin"
	if err := plain.Validate(); err != nil {
		t.Fatalf("a field that is not offered for review keeps its freedom: %v", err)
	}
	body := offered()
	route := post(body)
	route.Body.Kind = "form"
	route.Body.Fields = append(route.Body.Fields, Param{Name: "notes", Type: "string", Multi: true, MaxLength: intp(200), Purpose: "Delivery notes for the courier"})
	if err := body.Validate(); err != nil {
		t.Fatalf("setup: a multi-valued form field was refused: %v", err)
	}
	route.Body.Fields[len(route.Body.Fields)-1].Review = true
	if err := body.Validate(); err == nil || !strings.Contains(err.Error(), "multi-valued field cannot be offered for review") {
		t.Fatalf("a multi-valued form field offered for review was accepted: %v", err)
	}
	route.Body.Kind = "json"
	if err := body.Validate(); err == nil || !strings.Contains(err.Error(), "cannot be multi-valued") {
		t.Fatalf("a multi-valued JSON field offered for review was accepted: %v", err)
	}
}
