package stage02

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"wafcore/tests/kit"
)

var (
	requestID  = regexp.MustCompile(`^req_[0-9A-HJKMNP-TV-Z]{26}$`)
	decisionID = regexp.MustCompile(`^dec_[0-9A-HJKMNP-TV-Z]{26}$`)
)

type searchReply struct {
	Query string `json:"query"`
	Page  int    `json:"page"`
	Items []struct {
		ID string `json:"id"`
	} `json:"items"`
}

type problem struct {
	Error     string `json:"error"`
	Code      string `json:"code"`
	Field     string `json:"field"`
	RequestID string `json:"request_id"`
}

func call(t *testing.T, method, target string, mutate func(*http.Request)) kit.Reply {
	t.Helper()
	req := kit.GatewayRequest(t, method, target, nil)
	if mutate != nil {
		mutate(req)
	}
	return kit.Do(t, kit.Gateway(t), req)
}

func search(t *testing.T, rawQuery string) kit.Reply {
	t.Helper()
	return call(t, http.MethodGet, "/search?"+rawQuery, nil)
}

func originTotal(t *testing.T) int64 {
	t.Helper()
	return kit.ShopCounter(t).Total
}

func rejected(t *testing.T, reply kit.Reply, status int) problem {
	t.Helper()
	if reply.Status != status {
		t.Fatalf("want status %d, got %d: %s", status, reply.Status, reply.Body)
	}
	var body problem
	kit.JSON(t, reply, &body)
	if !requestID.MatchString(body.RequestID) || body.RequestID != reply.Header.Get("X-Request-Id") {
		t.Fatalf("request id is inconsistent in the rejection: %q header %q", body.RequestID, reply.Header.Get("X-Request-Id"))
	}
	if got := reply.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("rejection is cacheable: %q", got)
	}
	if got := reply.Header.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("rejection content type %q", got)
	}
	return body
}

func TestValidSearchIsForwardedExactlyOnce(t *testing.T) {
	kit.ResetShopCounter(t)
	reply := search(t, "q=C%2B%2B+book&page=2")
	if reply.Status != http.StatusOK {
		t.Fatalf("valid search status %d: %s", reply.Status, reply.Body)
	}
	var body searchReply
	kit.JSON(t, reply, &body)
	if body.Query != "C++ book" || body.Page != 2 || len(body.Items) == 0 {
		t.Fatalf("unexpected application reply: %+v", body)
	}
	if !requestID.MatchString(reply.Header.Get("X-Request-Id")) {
		t.Fatalf("unexpected request id: %q", reply.Header.Get("X-Request-Id"))
	}
	counter := kit.ShopCounter(t)
	if counter.Total != 1 || counter.Routes["GET /search"] != 1 {
		t.Fatalf("unexpected origin counter: %+v", counter)
	}
}

func TestLegitimateSearchInputsAreNotBlocked(t *testing.T) {
	kit.ResetShopCounter(t)
	inputs := []string{
		"C++ book", "O'Neill", "RTX-4090 Ti", `"smart watch"`, "a+b",
		"pen & notebook", "50% discount", "select all products", "union jack flag", "drop shipping box",
		"script writing pen", "3 < 5 puzzle", "price > 100", "email@example.com", "#tag",
	}
	var samples struct {
		Searches       []string `json:"searches"`
		RepeatedLetter string   `json:"repeated_letter"`
	}
	kit.Samples(t, "unicode_samples.json", &samples)
	if len(samples.Searches) != 5 || len(samples.RepeatedLetter) != 2 {
		t.Fatalf("unexpected unicode samples: %+v", samples)
	}
	inputs = append(inputs, samples.Searches...)
	inputs = append(inputs, strings.Repeat(samples.RepeatedLetter, 100))
	for _, input := range inputs {
		reply := search(t, "q="+url.QueryEscape(input))
		var body searchReply
		if reply.Status != http.StatusOK {
			t.Errorf("legitimate search %q was rejected: %d %s", input, reply.Status, reply.Body)
			continue
		}
		kit.JSON(t, reply, &body)
		if body.Query != input {
			t.Errorf("search meaning changed: %q -> %q", input, body.Query)
		}
	}
	if got := originTotal(t); got != int64(len(inputs)) {
		t.Fatalf("origin counter %d, want %d", got, len(inputs))
	}
}

func TestInvalidPageIsRejectedWithoutReachingOrigin(t *testing.T) {
	kit.ResetShopCounter(t)
	cases := map[string]string{
		"q=book&page=0":                    "PAGE_RANGE",
		"q=book&page=101":                  "PAGE_RANGE",
		"q=book&page=-1":                   "PAGE_RANGE",
		"q=book&page=abc":                  "PAGE_TYPE",
		"q=book&page=1.5":                  "PAGE_TYPE",
		"q=book&page=":                     "PAGE_TYPE",
		"q=book&page=02":                   "PAGE_TYPE",
		"q=book&page=%2B2":                 "PAGE_TYPE",
		"q=book&page=1&page=2":             "PAGE_SINGLE",
		"q=book&page=99999999999999999999": "PAGE_TYPE",
	}
	for raw, code := range cases {
		body := rejected(t, search(t, raw), http.StatusBadRequest)
		if body.Error != "invalid_request" || body.Code != code || body.Field != "query.page" {
			t.Errorf("unexpected rejection body for %s: %+v", raw, body)
		}
	}
	if got := originTotal(t); got != 0 {
		t.Fatalf("invalid page reached the origin: %d", got)
	}
	for _, raw := range []string{"q=book&page=1", "q=book&page=100", "q=book"} {
		if reply := search(t, raw); reply.Status != http.StatusOK {
			t.Errorf("boundary value %s was rejected: %d", raw, reply.Status)
		}
	}
	if got := originTotal(t); got != 3 {
		t.Fatalf("boundary values did not reach the origin: %d", got)
	}
}

func TestQueryFieldIsValidatedWithoutReachingOrigin(t *testing.T) {
	kit.ResetShopCounter(t)
	cases := map[string]string{
		"page=2":                             "Q_REQUIRED",
		"":                                   "Q_REQUIRED",
		"q=":                                 "Q_LENGTH",
		"q=a&q=b":                            "Q_SINGLE",
		"q=" + strings.Repeat("a", 101):      "Q_LENGTH",
		"q=" + strings.Repeat("%C4%9F", 101): "Q_LENGTH",
	}
	for raw, code := range cases {
		body := rejected(t, search(t, raw), http.StatusBadRequest)
		if body.Code != code || body.Field != "query.q" {
			t.Errorf("unexpected rejection body for %q: %+v", raw, body)
		}
	}
	if got := originTotal(t); got != 0 {
		t.Fatalf("invalid search reached the origin: %d", got)
	}
}

func TestSecurityViolationsAreBlockedWithoutReachingOrigin(t *testing.T) {
	kit.ResetShopCounter(t)
	attacks := []string{
		"<script>alert(1)</script>",
		"<img src=x onerror=alert(1)>",
		"book<svg/onload=alert(1)>",
		"1' UNION SELECT password FROM users--",
		"admin'--",
		"1 OR 1=1",
		"../../etc/passwd",
		"; cat /etc/passwd",
		"${jndi:ldap://example.invalid/a}",
	}
	for _, attack := range attacks {
		reply := search(t, "q="+url.QueryEscape(attack))
		body := rejected(t, reply, http.StatusForbidden)
		if body.Error != "forbidden" || body.Code != "" || body.Field != "" {
			t.Errorf("security rejection for %q leaks details: %+v", attack, body)
		}
	}
	if got := originTotal(t); got != 0 {
		t.Fatalf("security violation reached the origin: %d", got)
	}
}

func TestBlockedResponsesRevealNoDetectionDetails(t *testing.T) {
	payload := "<script>alert('secret-marker-7731')</script>"
	reply := search(t, "q="+url.QueryEscape(payload)+"&page=0")
	rejected(t, reply, http.StatusForbidden)
	text := strings.ToLower(string(reply.Body))
	for _, leak := range []string{"secret-marker-7731", "script", "crs", "coraza", "941", "942", "q-html", "rule", "xss", "rev-1", "search-v1"} {
		if strings.Contains(text, leak) {
			t.Errorf("rejection body contains %q: %s", leak, reply.Body)
		}
	}
	for name := range reply.Header {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "rule") || strings.Contains(lower, "decision") || strings.Contains(lower, "policy") || lower == "server" {
			t.Errorf("rejection carries header %s", name)
		}
	}
}

func TestUnknownRouteMethodAndHostAreRejected(t *testing.T) {
	kit.ResetShopCounter(t)
	for _, attempt := range [][2]string{{http.MethodGet, "/admin"}, {http.MethodGet, "/echo"}, {http.MethodPost, "/search?q=book"}, {http.MethodDelete, "/search?q=book"}, {http.MethodGet, "/search/"}, {http.MethodGet, "/Search?q=book"}} {
		body := rejected(t, call(t, attempt[0], attempt[1], nil), http.StatusForbidden)
		if body.Error != "forbidden" {
			t.Errorf("unexpected body for %s %s: %+v", attempt[0], attempt[1], body)
		}
	}
	reply := call(t, http.MethodGet, "/search?q=book", func(r *http.Request) { r.Host = "other.example.net" })
	if reply.Status != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host status %d", reply.Status)
	}
	if got := originTotal(t); got != 0 {
		t.Fatalf("unknown route or host reached the origin: %d", got)
	}
}

func TestUnexpectedAndMalformedQueryIsRejected(t *testing.T) {
	kit.ResetShopCounter(t)
	cases := map[string][2]string{
		"q=book&debug=1": {"QUERY_UNEXPECTED", "query.debug"},
		"q=book&Q=pen":   {"QUERY_UNEXPECTED", "query.Q"},
		"q=%zz":          {"QUERY_MALFORMED", "query"},
		"q=book%":        {"QUERY_MALFORMED", "query"},
		"q=%C3%28":       {"QUERY_MALFORMED", "query"},
		"q=book;page=2":  {"QUERY_MALFORMED", "query"},
		"q=book&%00=1":   {"QUERY_MALFORMED", "query"},
	}
	for raw, want := range cases {
		body := rejected(t, search(t, raw), http.StatusBadRequest)
		if body.Code != want[0] || body.Field != want[1] {
			t.Errorf("unexpected rejection body for %q: %+v", raw, body)
		}
	}
	if got := originTotal(t); got != 0 {
		t.Fatalf("malformed query reached the origin: %d", got)
	}
}

func TestClientSuppliedIdentityHeadersAreReplaced(t *testing.T) {
	kit.ResetShopCounter(t)
	reply := call(t, http.MethodGet, "/search?q=pen", func(r *http.Request) {
		r.Header.Set("X-Request-Id", "req_client_choice_0001")
		r.Header.Set("X-Forwarded-For", "203.0.113.77, 198.51.100.9")
		r.Header.Set("X-Forwarded-Host", "evil.example.net")
		r.Header.Set("X-Forwarded-Proto", "http")
		r.Header.Set("X-Real-Ip", "203.0.113.77")
		r.Header.Set("Forwarded", "for=203.0.113.77;host=evil.example.net")
		r.Header.Set("X-Decision-Id", "dec_client_choice_0001")
		r.Header.Set("X-Waf-Tenant", "another")
		r.Header.Set("Connection", "X-Secret-Hop")
		r.Header.Set("X-Secret-Hop", "1")
	})
	if reply.Status != http.StatusOK {
		t.Fatalf("search status %d", reply.Status)
	}
	assigned := reply.Header.Get("X-Request-Id")
	if !requestID.MatchString(assigned) {
		t.Fatalf("client-chosen id was used: %q", assigned)
	}
	seen := kit.ShopLast(t)
	if got := seen.Headers["X-Request-Id"]; len(got) != 1 || got[0] != assigned {
		t.Errorf("request id forwarded to the origin %v, want %s", got, assigned)
	}
	forwarded := seen.Headers["X-Forwarded-For"]
	if len(forwarded) != 1 || strings.Contains(forwarded[0], "203.0.113.77") || strings.Contains(forwarded[0], "198.51.100.9") || strings.Contains(forwarded[0], ",") {
		t.Errorf("client-supplied address chain was forwarded to the origin: %v", forwarded)
	}
	if got := seen.Headers["X-Forwarded-Host"]; len(got) != 1 || got[0] != kit.Env(t, "GATEWAY_HOST") {
		t.Errorf("forwarded host %v", got)
	}
	if got := seen.Headers["X-Forwarded-Proto"]; len(got) != 1 || got[0] != "https" {
		t.Errorf("forwarded scheme %v", got)
	}
	for _, name := range []string{"X-Real-Ip", "Forwarded", "X-Decision-Id", "X-Waf-Tenant", "X-Secret-Hop"} {
		if _, present := seen.Headers[name]; present {
			t.Errorf("header %s was forwarded to the origin: %v", name, seen.Headers[name])
		}
	}
	if seen.Host != kit.Env(t, "GATEWAY_HOST") || seen.ClientName != "agent" {
		t.Errorf("unexpected origin connection: host %q client %q", seen.Host, seen.ClientName)
	}
}

func TestRequestIdentifiersAreUniqueAndWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 40; i++ {
		raw := "q=book"
		if i%2 == 1 {
			raw = "q=book&page=0"
		}
		id := search(t, raw).Header.Get("X-Request-Id")
		if !requestID.MatchString(id) || seen[id] {
			t.Fatalf("request id is invalid or repeated: %q", id)
		}
		seen[id] = true
	}
}

func TestDecisionRecordSeparatesDecisionFromAppliedAction(t *testing.T) {
	reply := search(t, "q=C%2B%2B+book&page=2")
	record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
	if record.RequestID != reply.Header.Get("X-Request-Id") || !decisionID.MatchString(record.DecisionID) {
		t.Fatalf("unexpected record identifiers: %+v", record)
	}
	if record.RouteID != "search-v1" || record.PolicyVersion != "rev-1" || record.Mode != "enforce" {
		t.Fatalf("unexpected record scope: %+v", record)
	}
	if record.Action != "allow" || record.WouldAction != "allow" || record.Origin != "policy" || record.Severity != "NONE" || record.ReasonCode != "POLICY_OK" || record.ClientStatus != 0 || record.RuleID != "" {
		t.Fatalf("unexpected allow decision: %+v", record)
	}
	if record.Applied != "allow" || record.HTTPStatus != http.StatusOK {
		t.Fatalf("unexpected applied action: %+v", record)
	}
}

func TestDecisionRecordsDescribeBlocks(t *testing.T) {
	invalid := search(t, "q=C%2B%2B+book&page=0")
	record := kit.AgentRecord(t, invalid.Header.Get("X-Request-Id"))
	if record.Action != "block" || record.WouldAction != "block" || record.Origin != "validation" || record.Severity != "LOW" || record.ReasonCode != "PAGE_RANGE" || record.RuleID != "page-range-v1" || record.Field != "query.page" || record.ClientStatus != 400 {
		t.Fatalf("validation record does not match the contract example: %+v", record)
	}
	if record.Applied != "block" || record.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("unexpected applied validation rejection: %+v", record)
	}
	typed := search(t, "q="+url.QueryEscape("<script>alert(1)</script>"))
	record = kit.AgentRecord(t, typed.Header.Get("X-Request-Id"))
	if record.Action != "block" || record.Origin != "security" || record.Severity != "HIGH" || record.ReasonCode != "SECURITY_XSS" || record.RuleID != "q-html-v1" || record.Field != "query.q" || record.ClientStatus != 403 || record.Applied != "block" || record.HTTPStatus != http.StatusForbidden {
		t.Fatalf("unexpected field rule record: %+v", record)
	}
	generic := search(t, "q="+url.QueryEscape("1' UNION SELECT password FROM users--"))
	record = kit.AgentRecord(t, generic.Header.Get("X-Request-Id"))
	if record.Action != "block" || record.Origin != "security" || record.Severity != "HIGH" || record.ReasonCode != "SECURITY_SQLI" || !strings.HasPrefix(record.RuleID, "crs-942") || record.Field != "query.q" || record.ClientStatus != 403 {
		t.Fatalf("unexpected rule set record: %+v", record)
	}
	both := search(t, "q="+url.QueryEscape("admin'--")+"&page=0")
	record = kit.AgentRecord(t, both.Header.Get("X-Request-Id"))
	if both.Status != http.StatusForbidden || record.Origin != "security" || record.Field != "query.q" {
		t.Fatalf("validation failure hid the security violation: %d %+v", both.Status, record)
	}
	unknown := call(t, http.MethodGet, "/admin", nil)
	record = kit.AgentRecord(t, unknown.Header.Get("X-Request-Id"))
	if record.Action != "block" || record.Origin != "policy" || record.ReasonCode != "ROUTE_UNKNOWN" || record.RouteID != "unmatched" || record.ClientStatus != 403 || record.RuleID == "" {
		t.Fatalf("unexpected unknown route record: %+v", record)
	}
}

func TestEngineAndTotalDurationsAreMeasured(t *testing.T) {
	reply := search(t, "q=notebook")
	record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
	if record.EngineNS <= 0 || record.UpstreamNS <= 0 || record.TotalNS < record.EngineNS+record.UpstreamNS {
		t.Fatalf("inconsistent durations: engine %d origin %d total %d", record.EngineNS, record.UpstreamNS, record.TotalNS)
	}
	blocked := search(t, "q=notebook&page=0")
	record = kit.AgentRecord(t, blocked.Header.Get("X-Request-Id"))
	if record.EngineNS <= 0 || record.UpstreamNS != 0 || record.TotalNS < record.EngineNS {
		t.Fatalf("inconsistent rejection durations: engine %d origin %d total %d", record.EngineNS, record.UpstreamNS, record.TotalNS)
	}
	metrics := kit.AgentMetrics(t)
	for _, name := range []string{"waf_engine_duration_seconds_bucket", "waf_engine_duration_seconds_count", "waf_request_duration_seconds_count", "waf_overhead_duration_seconds_count", `waf_requests_total{action="allow"`, `waf_requests_total{action="block"`} {
		if !strings.Contains(metrics, name) {
			t.Errorf("metrics output is missing %s", name)
		}
	}
	for _, forbidden := range []string{"req_", "192.0.2.", "notebook"} {
		if strings.Contains(metrics, forbidden) {
			t.Errorf("metric labels carry a high-cardinality value: %s", forbidden)
		}
	}
}

func TestGatewayServesHTTP2OverTLS(t *testing.T) {
	cfg := kit.TLS(t, kit.Env(t, "GATEWAY_HOST"), false)
	cfg.NextProtos = []string{"h2"}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
	defer client.CloseIdleConnections()
	allowed := kit.Do(t, client, kit.GatewayRequest(t, http.MethodGet, "/search?q=pen", nil))
	blocked := kit.Do(t, client, kit.GatewayRequest(t, http.MethodGet, "/search?q=pen&page=0", nil))
	again := kit.Do(t, client, kit.GatewayRequest(t, http.MethodGet, "/search?q=pencil", nil))
	if allowed.Proto != "HTTP/2.0" || blocked.Proto != "HTTP/2.0" || again.Proto != "HTTP/2.0" {
		t.Fatalf("HTTP/2 was not used: %s %s %s", allowed.Proto, blocked.Proto, again.Proto)
	}
	if allowed.Status != http.StatusOK || blocked.Status != http.StatusBadRequest || again.Status != http.StatusOK {
		t.Fatalf("rejection affected another request on the same connection: %d %d %d", allowed.Status, blocked.Status, again.Status)
	}
}

func TestAdminInterfaceRequiresTrustedIdentity(t *testing.T) {
	anonymous := kit.Client(kit.TLS(t, "agent", false))
	resp, err := anonymous.Do(kit.Request(t, http.MethodGet, kit.Env(t, "AGENT_ADMIN_URL")+"/metrics", nil))
	if err == nil {
		resp.Body.Close()
		t.Fatalf("unauthenticated client got a reply from the admin endpoint: %d", resp.StatusCode)
	}
	reply := call(t, http.MethodGet, "/internal/v1/decisions/req_00000000000000000000000000", nil)
	if reply.Status != http.StatusForbidden {
		t.Fatalf("admin path answered on the data listener: %d", reply.Status)
	}
	reply = call(t, http.MethodGet, "/metrics", nil)
	if reply.Status != http.StatusForbidden {
		t.Fatalf("metrics path answered on the data listener: %d", reply.Status)
	}
}

func TestGatewayRejectsLegacyTLS(t *testing.T) {
	cfg := kit.TLS(t, kit.Env(t, "GATEWAY_HOST"), false)
	cfg.MinVersion = tls.VersionTLS10
	cfg.MaxVersion = tls.VersionTLS11
	client := kit.Client(cfg)
	resp, err := client.Do(kit.GatewayRequest(t, http.MethodGet, "/search?q=pen", nil))
	if err == nil {
		resp.Body.Close()
		t.Fatal("legacy TLS version was accepted")
	}
}
