package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wafcore/internal/control/fleet"
)

func TestVersionCommand(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"version"}, &out); code != 0 {
		t.Fatalf("exit code %d", code)
	}
	if !strings.Contains(out.String(), " "+component+" ") {
		t.Fatalf("component name missing: %q", out.String())
	}
}

func TestUnknownCommandFails(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"unknown"}, &out); code != 2 {
		t.Fatalf("exit code %d", code)
	}
}

func TestArgumentShapeIsChecked(t *testing.T) {
	for _, args := range [][]string{{}, {"serve", "extra"}, {"staff"}, {"staff", "a@example.com"}, {"staff", "a@example.com", "support", "extra"}, {"setup-link", "extra"}} {
		var out bytes.Buffer
		if code := run(args, &out); code != 2 || !strings.Contains(out.String(), "usage:") {
			t.Fatalf("exit code for %v is %d: %q", args, code, out.String())
		}
	}
	var out bytes.Buffer
	if code := run([]string{"staff", "a@example.com", "owner"}, &out); code != 1 || !strings.Contains(out.String(), "role must be operator or support") {
		t.Fatalf("invalid role: %d %q", code, out.String())
	}
}

func TestConfirmSiteArgumentsAreChecked(t *testing.T) {
	for _, args := range [][]string{{"confirm-site"}, {"confirm-site", "shop.example.org", "extra"}, {"confirm-site", "shop example.org"}, {"confirm-site", "https://shop.example.org"}, {"confirm-site", ""}, {"confirm-site", "10.0.0.7"}} {
		var out bytes.Buffer
		if code := run(args, &out); code != 2 || !strings.Contains(out.String(), "usage:") || !strings.Contains(out.String(), "confirm-site <hostname>") {
			t.Fatalf("exit code for %v is %d: %q", args, code, out.String())
		}
	}
}

func TestConfirmSiteReportsEveryOutcome(t *testing.T) {
	cases := []struct {
		outcome string
		failed  bool
		text    string
	}{
		{fleet.SiteConfirmed, false, "site shop.example.org confirmed by the operator of the installation"},
		{fleet.SiteAlreadyVerified, false, "site shop.example.org is already verified, nothing was changed"},
		{fleet.SiteUnknown, true, "no site with the host name shop.example.org"},
		{fleet.SiteAmbiguous, true, "more than one unverified site has the host name shop.example.org"},
		{"", true, "site could not be confirmed"},
	}
	for _, tc := range cases {
		var out bytes.Buffer
		err := confirmReport(&out, "shop.example.org", tc.outcome)
		if tc.failed {
			if err == nil || !strings.Contains(err.Error(), tc.text) || out.Len() != 0 {
				t.Fatalf("outcome %q: error %v, output %q", tc.outcome, err, out.String())
			}
			continue
		}
		if err != nil || out.String() != tc.text+"\n" {
			t.Fatalf("outcome %q: error %v, output %q", tc.outcome, err, out.String())
		}
	}
}

func TestSecurityHeadersAreSetOnEveryResponse(t *testing.T) {
	handler := secure(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	want := map[string]string{
		"Strict-Transport-Security":    "max-age=31536000; includeSubDomains",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	for name, value := range want {
		if got := rec.Header().Get(name); got != value {
			t.Errorf("header %s is %q", name, got)
		}
	}
	if got := list(" a, b ,, c "); strings.Join(got, "|") != "a|b|c" {
		t.Fatalf("list parsing: %v", got)
	}
}
