package unseenshape

import (
	"strings"
	"testing"
)

func TestSegmentKeepsWordsAndHidesValues(t *testing.T) {
	c := New()
	keep := []string{
		"api", "v2", "orders", "settings", "strength", "checkout", "products", "internationalization", "configuration",
		"authentication", "notifications", "subscriptions", "transactions", "user-profile-settings", "getUserProfile",
		"oauth", "export", "well-known", "robots.txt", "favicon.ico",
	}
	for _, part := range keep {
		if got := c.Segment(part); got != part {
			t.Fatalf("%q should stay a literal, got %q", part, got)
		}
	}
	hide := map[string]string{
		"123456":                               "{int}",
		"7f1c2e4a-8b9d-4c3e-a1f2-0d9e8c7b6a51": "{uuid}",
		"jane.doe@example.com":                 "{email}",
		"0a1b2c3d4e5f6a7b":                     "{token}",
		"Xk_PqzRtLmWvBnYc":                     "{token}",
		"a8f3k2m9":                             "{token}",
		"k3J9x2M1":                             "{token}",
		"Ab12Cd34":                             "{token}",
		"qwkzvjxplmrt":                         "{token}",
		"bxqtzpwr":                             "{token}",
		"qwkzvjxplmrtbnhg":                     "{token}",
		"inv-000123":                           "{str}",
		"a%2Fb":                                "{str}",
		"..":                                   "{str}",
		strings.Repeat("a", 70):                "{str}",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx.c2lnbmF0dXJlZ29lc2hlcmU": "{token}",
	}
	for part, want := range hide {
		if got := c.Segment(part); got != want {
			t.Fatalf("%q: expected %q, got %q", part, want, got)
		}
	}
}

func TestTemplate(t *testing.T) {
	c := New()
	cases := map[string]string{
		"":                            "/",
		"/":                           "/",
		"/v2/api/":                    "/v2/api",
		"/docs//guide":                "/docs/guide",
		"/s/a8f3k2m9":                 "/s/{token}",
		"/invite/qwkzvjxplmrt/accept": "/invite/{token}/accept",
		"/orders/42/lines/{uuid}":     "/orders/{int}/lines/{uuid}",
		"/api/users/{str}":            "/api/users/{str}",
	}
	for raw, want := range cases {
		if got, ok := c.Template(raw); !ok || got != want {
			t.Fatalf("%q: expected %q, got %q %v", raw, want, got, ok)
		}
	}
	if _, ok := c.Template("/" + strings.Repeat("a/", 40)); ok {
		t.Fatal("very deep paths must be skipped")
	}
}

func TestNamesAndWords(t *testing.T) {
	c := New()
	for _, name := range []string{"q", "page", "page[size]", "sort_by", "includeDeleted", "utm_source"} {
		if !c.Name(name) {
			t.Fatalf("%q is an ordinary field name", name)
		}
	}
	for _, name := range []string{"", "2024", "a8f3k2m9", "Xk_PqzRtLmWvBnYc", "jane.doe@example.com", "a b", strings.Repeat("Qw7", 20)} {
		if c.Name(name) {
			t.Fatalf("%q looks like a value and must not be kept as a name", name)
		}
	}
	for _, word := range []string{"asc", "desc", "dark", "in_stock", "pre-order"} {
		if !c.Word(word) {
			t.Fatalf("%q is a plain word", word)
		}
	}
	for _, word := range []string{"Ahmet", "bxqtzpwr", "a8f3k2m9", "two words", "", strings.Repeat("a", 17)} {
		if c.Word(word) {
			t.Fatalf("%q must not be kept as a word", word)
		}
	}
}
