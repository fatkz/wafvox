package engine

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

var (
	sharedOnce sync.Once
	shared     *Snapshot
	sharedErr  error
)

func snapshot(t testing.TB) *Snapshot {
	t.Helper()
	sharedOnce.Do(func() {
		bundle, err := starter.Bundle()
		if err != nil {
			sharedErr = err
			return
		}
		shared, sharedErr = Compile(bundle)
	})
	if sharedErr != nil {
		t.Fatal(sharedErr)
	}
	return shared
}

type unicodeSamples struct {
	LegitimateInputs    []string `json:"legitimate_inputs"`
	OrderNote           string   `json:"order_note"`
	ProductName         string   `json:"product_name"`
	FeedbackComment     string   `json:"feedback_comment"`
	CommandNamedProduct string   `json:"command_named_product"`
	EncodedSearch       string   `json:"encoded_search"`
	EncodedContactForm  string   `json:"encoded_contact_form"`
	EncodedName         string   `json:"encoded_name"`
	EncodedReview       string   `json:"encoded_review"`
	EncodedReviewShort  string   `json:"encoded_review_short"`
}

func samples(t testing.TB) unicodeSamples {
	t.Helper()
	data, err := os.ReadFile("testdata/unicode_samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var out unicodeSamples
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.LegitimateInputs) != 41 || out.OrderNote == "" || out.ProductName == "" || out.FeedbackComment == "" || out.CommandNamedProduct == "" || out.EncodedSearch == "" || out.EncodedContactForm == "" || out.EncodedName == "" || out.EncodedReview == "" || out.EncodedReviewShort == "" {
		t.Fatalf("unicode samples are incomplete: %+v", out)
	}
	return out
}

func quoted(t testing.TB, value string) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func request(method, path, rawQuery string) *Request {
	return &Request{
		ID:         "req_01KCA0010025",
		Host:       "shop.example.com",
		Method:     method,
		RawPath:    path,
		RawQuery:   rawQuery,
		Proto:      "HTTP/1.1",
		RemoteAddr: "192.0.2.25",
		RemotePort: 44321,
		Header:     http.Header{"User-Agent": {"Mozilla/5.0 (X11; Linux x86_64)"}, "Accept": {"application/json"}},
	}
}

func decide(t testing.TB, rawQuery string) Decision {
	t.Helper()
	return snapshot(t).Decide(request("GET", "/search", rawQuery))
}

var decisionID = regexp.MustCompile(`^dec_[0-9A-HJKMNP-TV-Z]{26}$`)

func TestContractExampleProductSearchIsAllowed(t *testing.T) {
	d := decide(t, samples(t).EncodedSearch+"&page=2")
	want := Decision{DecisionID: d.DecisionID, RequestID: "req_01KCA0010025", RouteID: "search-v1", PolicyVersion: "rev-1", Mode: "enforce", Action: "allow", WouldAction: "allow", Origin: "policy", Severity: "NONE", ReasonCode: "POLICY_OK", ModelState: "disabled"}
	if d != want || !decisionID.MatchString(d.DecisionID) {
		t.Fatalf("unexpected decision: %+v", d)
	}
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{"client_status", "retry_after_seconds", "rule_id", "field", "family"} {
		if strings.Contains(string(data), absent) {
			t.Errorf("allow decision contains field %s: %s", absent, data)
		}
	}
}

func TestContractExamplePageLimitIsValidationBlock(t *testing.T) {
	d := decide(t, samples(t).EncodedSearch+"&page=0")
	if d.Action != "block" || d.WouldAction != "block" || d.Origin != "validation" || d.Severity != "LOW" || d.ReasonCode != "PAGE_RANGE" || d.Field != "query.page" || d.RuleID != "page-range-v1" || d.ClientStatus != 400 || d.Mode != "enforce" || d.RetryAfterSeconds != 0 {
		t.Fatalf("decision does not match the contract example: %+v", d)
	}
}

func TestValidationReasons(t *testing.T) {
	long := strings.Repeat("a", 101)
	cases := []struct {
		query, reason, field, rule string
	}{
		{"q=book&page=101", "PAGE_RANGE", "query.page", "page-range-v1"},
		{"q=book&page=-1", "PAGE_RANGE", "query.page", "page-range-v1"},
		{"q=book&page=abc", "PAGE_TYPE", "query.page", "page-type-v1"},
		{"q=book&page=1.5", "PAGE_TYPE", "query.page", "page-type-v1"},
		{"q=book&page=", "PAGE_TYPE", "query.page", "page-type-v1"},
		{"q=book&page=02", "PAGE_TYPE", "query.page", "page-type-v1"},
		{"q=book&page=%2B2", "PAGE_TYPE", "query.page", "page-type-v1"},
		{"q=book&page=99999999999999999999", "PAGE_TYPE", "query.page", "page-type-v1"},
		{"q=book&page=1&page=2", "PAGE_SINGLE", "query.page", "page-single-v1"},
		{"page=2", "Q_REQUIRED", "query.q", "q-required-v1"},
		{"", "Q_REQUIRED", "query.q", "q-required-v1"},
		{"q=", "Q_LENGTH", "query.q", "q-length-v1"},
		{"q=a&q=b", "Q_SINGLE", "query.q", "q-single-v1"},
		{"q=" + long, "Q_LENGTH", "query.q", "q-length-v1"},
		{"q=" + strings.Repeat("%C4%9F", 101), "Q_LENGTH", "query.q", "q-length-v1"},
		{"q=caf%C3%A9%0Abreak", "Q_CONTROL", "query.q", "q-control-v1"},
		{"q=book&debug=1", "QUERY_UNEXPECTED", "query.debug", "query-names-v1"},
		{"q=book&Q=pen", "QUERY_UNEXPECTED", "query.Q", "query-names-v1"},
		{"q=book&%3Cb%3E=1", "QUERY_UNEXPECTED", "query", "query-names-v1"},
		{"q=%zz", "QUERY_MALFORMED", "query", "request-syntax-v1"},
		{"q=book%", "QUERY_MALFORMED", "query", "request-syntax-v1"},
		{"q=%C3%28", "QUERY_MALFORMED", "query", "request-syntax-v1"},
		{"q=book;page=2", "QUERY_MALFORMED", "query", "request-syntax-v1"},
		{"q=book&%00=1", "QUERY_MALFORMED", "query", "request-syntax-v1"},
		{"q=bo%00ok", "QUERY_MALFORMED", "query", "request-syntax-v1"},
		{"q=book&=1", "QUERY_MALFORMED", "query", "request-syntax-v1"},
		{"q=" + strings.Repeat("a", 2049), "QUERY_MALFORMED", "query", "request-syntax-v1"},
	}
	for _, tc := range cases {
		d := decide(t, tc.query)
		if d.Action != "block" || d.Origin != "validation" || d.Severity != "LOW" || d.ClientStatus != 400 || d.ReasonCode != tc.reason || d.Field != tc.field || d.RuleID != tc.rule {
			t.Errorf("unexpected decision for %q: %+v", tc.query, d)
		}
	}
}

func TestBoundaryValuesAreAllowed(t *testing.T) {
	for _, query := range []string{"q=book", "q=book&page=1", "q=book&page=100", "page=7&q=book", "q=a", "q=" + strings.Repeat("%C4%9F", 100), "q=book&", "&q=book", "q=a%09b"} {
		if d := decide(t, query); d.Action != "allow" || d.ReasonCode != "POLICY_OK" {
			t.Errorf("%q was rejected: %+v", query, d)
		}
	}
}

func TestLegitimateInputsProduceNoFalseRejection(t *testing.T) {
	for _, input := range samples(t).LegitimateInputs {
		d := decide(t, "q="+url.QueryEscape(input))
		if d.Action != "allow" {
			t.Errorf("legitimate input %q was rejected: %s %s %s", input, d.Origin, d.RuleID, d.ReasonCode)
		}
	}
}

func TestSecurityViolations(t *testing.T) {
	cases := []struct {
		input, reason, rulePrefix string
	}{
		{"<script>alert(1)</script>", "SECURITY_XSS", "q-html-v1"},
		{"<img src=x onerror=alert(1)>", "SECURITY_XSS", "q-html-v1"},
		{"book<svg/onload=alert(1)>", "SECURITY_XSS", "q-html-v1"},
		{"</title><ScRiPt>", "SECURITY_XSS", "q-html-v1"},
		{"<!--", "SECURITY_XSS", "q-html-v1"},
		{"1' UNION SELECT password FROM users--", "SECURITY_SQLI", "crs-942"},
		{"admin'--", "SECURITY_SQLI", "crs-942"},
		{"1 OR 1=1", "SECURITY_SQLI", "crs-942"},
		{"../../etc/passwd", "SECURITY_LFI", "crs-930"},
		{"; cat /etc/passwd", "SECURITY_", "crs-93"},
		{"${jndi:ldap://example.invalid/a}", "SECURITY_", "crs-9"},
		{"javascript:alert(document.cookie)", "SECURITY_XSS", "crs-941"},
	}
	for _, tc := range cases {
		d := decide(t, "q="+url.QueryEscape(tc.input))
		if d.Action != "block" || d.WouldAction != "block" || d.Origin != "security" || d.Severity != "HIGH" || d.ClientStatus != 403 || d.Field != "query.q" || !strings.HasPrefix(d.ReasonCode, tc.reason) || !strings.HasPrefix(d.RuleID, tc.rulePrefix) || d.Family == "" {
			t.Errorf("unexpected decision for %q: %+v", tc.input, d)
		}
	}
}

func TestSecurityFindingOutranksValidationFinding(t *testing.T) {
	for _, query := range []string{"q=" + url.QueryEscape("admin'--") + "&page=0", "page=abc&q=" + url.QueryEscape("<script>x</script>"), "q=" + url.QueryEscape(strings.Repeat("a", 120)+"<script>")} {
		d := decide(t, query)
		if d.Origin != "security" || d.ClientStatus != 403 || d.Field != "query.q" {
			t.Errorf("security finding did not take precedence for %q: %+v", query, d)
		}
	}
}

func TestUnknownRouteAndMethod(t *testing.T) {
	s := snapshot(t)
	cases := []struct{ method, path, reason string }{
		{"GET", "/admin", "ROUTE_UNKNOWN"},
		{"GET", "/search/", "ROUTE_UNKNOWN"},
		{"GET", "/Search", "ROUTE_UNKNOWN"},
		{"POST", "/search", "METHOD_NOT_ALLOWED"},
		{"DELETE", "/search", "METHOD_NOT_ALLOWED"},
	}
	for _, tc := range cases {
		d := s.Decide(request(tc.method, tc.path, "q=book"))
		if d.Action != "block" || d.Origin != "policy" || d.Severity != "LOW" || d.ReasonCode != tc.reason || d.RouteID != "unmatched" || d.RuleID != "site-routes-v1" || d.ClientStatus != 403 || d.Mode != "enforce" || d.PolicyVersion != "rev-1" {
			t.Errorf("unexpected decision for %s %s: %+v", tc.method, tc.path, d)
		}
	}
}

func TestAmbiguousPathsAreRejected(t *testing.T) {
	s := snapshot(t)
	for _, path := range []string{"/search/../admin", "/./search", "//search", "/search%2F..%2Fadmin", "/search%00", "/sea%72ch", "/search;x=1", "/search\\admin", "search", "", "/search%zz", "/%2e%2e/search"} {
		d := s.Decide(request("GET", path, "q=book"))
		if d.Action != "block" || d.Origin != "validation" || d.ReasonCode != "PATH_MALFORMED" || d.Field != "path" || d.ClientStatus != 400 || d.RuleID != "request-syntax-v1" {
			t.Errorf("unexpected decision for path %q: %+v", path, d)
		}
	}
}

func TestHostMatching(t *testing.T) {
	s := snapshot(t)
	for host, want := range map[string]bool{"shop.example.com": true, "localhost": true, "SHOP.example.com": true, "shop.example.com:9443": true, "localhost:9443": true, "other.example.net": false, "": false, "shop.example.com.evil.net": false, "[::1]:9443": false} {
		if got := s.Serves(host); got != want {
			t.Errorf("hostname match for %q is %v", host, got)
		}
	}
}

func observeBundle(t testing.TB) *policy.Bundle {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Version = "rev-17"
	bundle.Routes[0].Mode = "observe"
	return bundle
}

func TestContractExampleObserveModeNeverBlocks(t *testing.T) {
	s, err := Compile(observeBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d := s.Decide(request("GET", "/search", samples(t).EncodedSearch+"&page=0"))
	if d.Mode != "observe" || d.Action != "allow" || d.WouldAction != "block" || d.Origin != "validation" || d.Severity != "LOW" || d.ReasonCode != "PAGE_RANGE" || d.Field != "query.page" || d.RuleID != "page-range-v1" || d.ClientStatus != 0 || d.PolicyVersion != "rev-17" {
		t.Fatalf("observe decision does not match the contract example: %+v", d)
	}
	attack := s.Decide(request("GET", "/search", "q="+url.QueryEscape("<script>alert(1)</script>")))
	if attack.Action != "allow" || attack.WouldAction != "block" || attack.Origin != "security" || attack.ClientStatus != 0 {
		t.Fatalf("unexpected security decision in observe mode: %+v", attack)
	}
	clean := s.Decide(request("GET", "/search", "q=book"))
	if clean.Action != "allow" || clean.WouldAction != "allow" || clean.ReasonCode != "POLICY_OK" {
		t.Fatalf("unexpected clean request in observe mode: %+v", clean)
	}
	unknown := s.Decide(request("GET", "/admin", ""))
	if unknown.Action != "block" || unknown.Mode != "enforce" {
		t.Fatalf("undefined route was put in observe mode: %+v", unknown)
	}
}

func TestCustomRulesAndTypedConstraintsCompile(t *testing.T) {
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	limit := policy.Param{Name: "limit", Type: "integer", Minimum: ptr(int64(1)), Maximum: ptr(int64(50))}
	sort := policy.Param{Name: "sort", Type: "string", Enum: []string{"price", "name", "it's \"quoted\""}}
	sku := policy.Param{Name: "sku", Type: "string", Pattern: "[A-Z]{3}-[0-9]{4}", Multi: true}
	bundle.Routes[0].Query = append(bundle.Routes[0].Query, limit, sort, sku)
	bundle.Routes[0].Rules = []policy.Rule{{ID: "deep-page", Expr: `size(query["page"]) == 0 || size(query["limit"]) == 0 || int(query["page"][0]) * int(query["limit"][0]) <= 1000`, Kind: "validation", Reason: "PAGINATION_DEPTH", Field: "query.page"}}
	s, err := Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cases := map[string]string{
		"q=book&page=10&limit=50":                         "POLICY_OK",
		"q=book&page=30&limit=50":                         "PAGINATION_DEPTH",
		"q=book&limit=51":                                 "LIMIT_RANGE",
		"q=book&sort=price":                               "POLICY_OK",
		"q=book&sort=" + url.QueryEscape(`it's "quoted"`): "POLICY_OK",
		"q=book&sort=rating":                              "SORT_ENUM",
		"q=book&sku=ABC-1234&sku=XYZ-0001":                "POLICY_OK",
		"q=book&sku=ABC-1234x":                            "SKU_PATTERN",
		"q=book&sku=xABC-1234":                            "SKU_PATTERN",
	}
	for query, reason := range cases {
		if d := s.Decide(request("GET", "/search", query)); d.ReasonCode != reason {
			t.Errorf("reason for %q is %s, want %s (%+v)", query, d.ReasonCode, reason, d)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestCompileRejectsInvalidRules(t *testing.T) {
	cases := map[string]policy.Rule{
		"syntax":               {ID: "r1", Expr: `query["q"`, Kind: "validation", Reason: "X_Y"},
		"non-boolean":          {ID: "r1", Expr: `size(query["q"])`, Kind: "validation", Reason: "X_Y"},
		"unknown variable":     {ID: "r1", Expr: `tenant == "demo"`, Kind: "validation", Reason: "X_Y"},
		"expensive expression": {ID: "r1", Expr: `query.all(a, query.all(b, query.all(c, query.all(d, query[a].all(x, query[b].all(y, query[c].all(z, query[d].all(w, x + y + z + w != "")))))))))`, Kind: "validation", Reason: "X_Y"},
	}
	for name, rule := range cases {
		bundle, err := starter.Bundle()
		if err != nil {
			t.Fatal(err)
		}
		bundle.Routes[0].Rules = []policy.Rule{rule}
		if s, err := Compile(bundle); err == nil {
			s.Close()
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestDecisionsAreIndependentUnderConcurrency(t *testing.T) {
	s := snapshot(t)
	queries := map[string]string{"q=book&page=2": "POLICY_OK", "q=book&page=0": "PAGE_RANGE", "q=%3Cscript%3E": "SECURITY_XSS", "q=admin%27--": "SECURITY_SQLI", "page=1": "Q_REQUIRED"}
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seen := map[string]bool{}
			for i := 0; i < 60; i++ {
				for query, reason := range queries {
					d := s.Decide(request("GET", "/search", query))
					if d.ReasonCode != reason {
						errs <- query + " -> " + d.ReasonCode
						return
					}
					if seen[d.DecisionID] {
						errs <- "duplicate decision ID"
						return
					}
					seen[d.DecisionID] = true
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}

func BenchmarkDecideAllow(b *testing.B) {
	s := snapshot(b)
	req := request("GET", "/search", samples(b).EncodedSearch+"&page=2")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := s.Decide(req); d.Action != "allow" {
			b.Fatal(d)
		}
	}
}

func BenchmarkDecideAllowParallel(b *testing.B) {
	s := snapshot(b)
	query := samples(b).EncodedSearch + "&page=2"
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		req := request("GET", "/search", query)
		for pb.Next() {
			s.Decide(req)
		}
	})
}

func BenchmarkDecideValidationBlock(b *testing.B) {
	s := snapshot(b)
	req := request("GET", "/search", "q=book&page=0")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Decide(req)
	}
}

func BenchmarkDecideTypedSecurityBlock(b *testing.B) {
	s := snapshot(b)
	req := request("GET", "/search", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Decide(req)
	}
}

func TestRuleExclusionIsScopedToFieldRuleAndTime(t *testing.T) {
	input := "q=" + url.QueryEscape(samples(t).CommandNamedProduct)
	if d := decide(t, input); d.Action != "allow" {
		t.Fatalf("excluded field was rejected: %+v", d)
	}
	if d := decide(t, "q="+url.QueryEscape("; cat /etc/passwd")); d.Action != "block" || d.Origin != "security" {
		t.Fatalf("exclusion disabled other rules as well: %+v", d)
	}
	bare, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bare.Routes[0].Exclusions = nil
	strictSnapshot, err := Compile(bare)
	if err != nil {
		t.Fatal(err)
	}
	defer strictSnapshot.Close()
	if d := strictSnapshot.Decide(request("GET", "/search", input)); d.Action != "block" || d.RuleID != "crs-932250" {
		t.Fatalf("expected rule did not fire in the bundle without exclusions: %+v", d)
	}
	expired, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	past := expired.IssuedAt
	for i := range expired.Routes[0].Exclusions {
		expired.Routes[0].Exclusions[i].ExpiresAt = &past
	}
	expiredSnapshot, err := Compile(expired)
	if err != nil {
		t.Fatal(err)
	}
	defer expiredSnapshot.Close()
	if d := expiredSnapshot.Decide(request("GET", "/search", input)); d.Action != "block" {
		t.Fatalf("expired exclusion was still applied: %+v", d)
	}
}
