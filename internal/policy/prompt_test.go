package policy

import (
	"strings"
	"testing"
)

func modelRoute(b *Bundle) *Route {
	route := post(b)
	route.Body.Fields = append(route.Body.Fields, Param{Name: "prompt", Type: "string", Required: true, MaxLength: intp(2048), Deny: []string{"prompt_injection", "control"}})
	route.Response = &Response{Fields: []string{"answer"}}
	return route
}

func TestPromptInjectionClassIsAcceptedOnStringFields(t *testing.T) {
	bundle := sample()
	route := modelRoute(bundle)
	route.Response.CanaryDigests = []string{CanaryDigest("wvxc-abcdefghijklmnopqrstuvwxyz234567"), CanaryDigest("wvxc-77777777777777777777777777777777")}
	route.Response.Secrets = true
	bundle.Routes[0].Query[0].Deny = []string{"html_tag", "prompt_injection"}
	if err := bundle.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPromptInjectionAndLeakSettingsAreBounded(t *testing.T) {
	cases := map[string]struct {
		change func(*Route)
		reason string
	}{
		"class on integer": {func(r *Route) {
			r.Body.Fields[1] = Param{Name: "count", Type: "integer", Deny: []string{"prompt_injection"}}
		}, "cannot carry string constraints"},
		"class misspelled": {func(r *Route) { r.Body.Fields[1].Deny = []string{"prompt-injection"} }, "unknown forbidden class"},
		"class twice":      {func(r *Route) { r.Body.Fields[1].Deny = []string{"prompt_injection", "prompt_injection"} }, "listed twice"},
		"plain canary":     {func(r *Route) { r.Response.CanaryDigests = []string{"wvxc-abcdefghijklmnopqrstuvwxyz234567"} }, "digest"},
		"short digest":     {func(r *Route) { r.Response.CanaryDigests = []string{"sha256:abc"} }, "digest"},
		"uppercase digest": {func(r *Route) { r.Response.CanaryDigests = []string{"sha256:" + strings.Repeat("A", 64)} }, "digest"},
		"duplicate canary": {func(r *Route) { r.Response.CanaryDigests = []string{CanaryDigest("wvxc-a"), CanaryDigest("WVXC-A")} }, "twice"},
		"too many canaries": {func(r *Route) {
			r.Response.CanaryDigests = nil
			for i := range 17 {
				r.Response.CanaryDigests = append(r.Response.CanaryDigests, CanaryDigest(strings.Repeat("x", i+1)))
			}
		}, "canaries"},
	}
	for name, tc := range cases {
		bundle := sample()
		route := modelRoute(bundle)
		tc.change(route)
		err := bundle.Validate()
		if err == nil {
			t.Errorf("%s was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("%s: unexpected reason %v", name, err)
		}
	}
}

func TestRulesCannotCallThePromptCheck(t *testing.T) {
	bundle := sample()
	bundle.Routes[0].Rules = []Rule{{ID: "model-check", Expr: `size(query["q"]) == 0 || !prompt_injection (query["q"][0])`, Kind: "validation", Reason: "MODEL_CHECK"}}
	err := bundle.Validate()
	if err == nil || !strings.Contains(err.Error(), "prompt_injection can be used only as the forbidden class of a field") {
		t.Fatalf("rule calling prompt_injection: %v", err)
	}
	bundle.Routes[0].Rules[0].Expr = `!("prompt_injection_flag" in query)`
	if err := bundle.Validate(); err != nil {
		t.Fatalf("a rule naming the word in a string was refused: %v", err)
	}
}
