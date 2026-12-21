package engine

import (
	"net/http"
	"strings"
	"testing"
)

func post(path, contentType, body string) *Request {
	req := request("POST", path, "")
	req.Header = http.Header{"User-Agent": {"Mozilla/5.0 (X11; Linux x86_64)"}, "Accept": {"application/json"}}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.HasBody = body != ""
	req.Body = []byte(body)
	req.BodyState = BodyComplete
	if body == "" {
		req.BodyState = BodyAbsent
	}
	return req
}

func order(body string) Decision {
	return shared.Decide(post("/orders", "application/json", body))
}

func TestBodyPlanFollowsRouteDefinition(t *testing.T) {
	s := snapshot(t)
	if plan := s.Plan("POST", "/orders"); !plan.Read || plan.Limit != 4096 {
		t.Fatalf("unexpected order plan: %+v", plan)
	}
	for _, target := range [][2]string{{"GET", "/search"}, {"GET", "/orders"}, {"POST", "/unknown"}, {"POST", "/orders/../x"}} {
		if plan := s.Plan(target[0], target[1]); plan.Read {
			t.Errorf("%s %s was planned for body inspection", target[0], target[1])
		}
	}
}

func TestJSONBodyDecidesOutcome(t *testing.T) {
	snapshot(t)
	valid := `{"sku":"ABC-1234","quantity":2,"note":` + quoted(t, samples(t).OrderNote) + `,"gift":true}`
	if d := order(valid); d.Action != "allow" || d.RouteID != "orders-create-v1" || d.ReasonCode != "POLICY_OK" {
		t.Fatalf("valid body was rejected: %+v", d)
	}
	cases := []struct {
		body   string
		status int
		origin string
		reason string
		field  string
	}{
		{`{"sku":"ABC-1234","quantity":0}`, 400, "validation", "QUANTITY_RANGE", "body.quantity"},
		{`{"sku":"ABC-1234","quantity":11}`, 400, "validation", "QUANTITY_RANGE", "body.quantity"},
		{`{"sku":"ABC-1234","quantity":"2"}`, 400, "validation", "QUANTITY_TYPE", "body.quantity"},
		{`{"sku":"ABC-1234","quantity":2.5}`, 400, "validation", "QUANTITY_TYPE", "body.quantity"},
		{`{"sku":"ABC-1234","quantity":2.0}`, 400, "validation", "QUANTITY_TYPE", "body.quantity"},
		{`{"sku":"ABC-1234","quantity":null}`, 400, "validation", "QUANTITY_TYPE", "body.quantity"},
		{`{"sku":"ABC-1234","quantity":99999999999999999999}`, 400, "validation", "QUANTITY_TYPE", "body.quantity"},
		{`{"sku":"ABC-1234","quantity":[2]}`, 400, "validation", "QUANTITY_TYPE", "body.quantity"},
		{`{"quantity":2}`, 400, "validation", "SKU_REQUIRED", "body.sku"},
		{`{"sku":7,"quantity":2}`, 400, "validation", "SKU_TYPE", "body.sku"},
		{`{"sku":"abc-1234","quantity":2}`, 400, "validation", "SKU_PATTERN", "body.sku"},
		{`{"sku":"ABC-1234x","quantity":2}`, 400, "validation", "SKU_PATTERN", "body.sku"},
		{`{"sku":"ABC-1234","quantity":2,"admin":true}`, 400, "validation", "BODY_UNEXPECTED", "body.admin"},
		{`{"sku":"ABC-1234","quantity":2,"<b>":true}`, 400, "validation", "BODY_UNEXPECTED", "body"},
		{`{"sku":"ABC-1234","quantity":2,"gift":"yes"}`, 400, "validation", "GIFT_TYPE", "body.gift"},
		{`{"sku":"ABC-1234","quantity":2,"note":"` + strings.Repeat("a", 201) + `"}`, 400, "validation", "NOTE_LENGTH", "body.note"},
		{`{"sku":"ABC-1234","quantity":2,"note":"line\nbreak"}`, 400, "validation", "NOTE_CONTROL", "body.note"},
		{`{"sku":"ABC-1234","quantity":2,"quantity":3}`, 400, "validation", "BODY_MALFORMED", "body"},
		{`{"sku":"ABC-1234","sk\u0075":"ABC-9999","quantity":2}`, 400, "validation", "BODY_MALFORMED", "body"},
		{`{"sku":"ABC-1234","quantity":2`, 400, "validation", "BODY_MALFORMED", "body"},
		{`[{"sku":"ABC-1234","quantity":2}]`, 400, "validation", "BODY_MALFORMED", "body"},
		{`"text"`, 400, "validation", "BODY_MALFORMED", "body"},
		{`{"sku":"ABC-1234","quantity":2} {"x":1}`, 400, "validation", "BODY_MALFORMED", "body"},
		{"{\"sku\":\"ABC-1234\",\"quantity\":2,\"note\":\"\xff\"}", 400, "validation", "BODY_MALFORMED", "body"},
		{`{"sku":"ABC-1234","quantity":2,"note":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `}`, 400, "validation", "BODY_MALFORMED", "body"},
		{`{"sku":"ABC-1234","quantity":2,"note":"<script>alert(1)</script>"}`, 403, "security", "SECURITY_XSS", "body.note"},
		{`{"sku":"ABC-1234","quantity":0,"note":"<img src=x onerror=alert(1)>"}`, 403, "security", "SECURITY_XSS", "body.note"},
		{`{"sku":"ABC-1234","quantity":2,"note":"1' UNION SELECT password FROM users--"}`, 403, "security", "SECURITY_SQLI", "body.note"},
		{`{"sku":"ABC-1234","quantity":0,"note":"../../etc/passwd"}`, 403, "security", "SECURITY_LFI", "body.note"},
	}
	for _, tc := range cases {
		d := order(tc.body)
		if d.Action != "block" || d.ClientStatus != tc.status || d.Origin != tc.origin || d.ReasonCode != tc.reason || d.Field != tc.field || d.RuleID == "" {
			t.Errorf("unexpected decision for %s: %+v", tc.body, d)
		}
	}
}

func TestBodyStatesAndContentNegotiation(t *testing.T) {
	s := snapshot(t)
	valid := `{"sku":"ABC-1234","quantity":2}`
	check := func(name string, req *Request, status int, reason, field string) {
		t.Helper()
		d := s.Decide(req)
		if status == 0 {
			if d.Action != "allow" {
				t.Errorf("%s was rejected: %+v", name, d)
			}
			return
		}
		if d.Action != "block" || d.ClientStatus != status || d.ReasonCode != reason || d.Field != field || d.Origin != "validation" || d.RuleID == "" {
			t.Errorf("unexpected decision for %s: %+v", name, d)
		}
	}
	check("type with charset", post("/orders", "application/json; charset=utf-8", valid), 0, "", "")
	check("uppercase type", post("/orders", "Application/JSON", valid), 0, "", "")
	check("plain text type", post("/orders", "text/plain", valid), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	check("no type", post("/orders", "", valid), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	check("JSON route with form type", post("/orders", "application/x-www-form-urlencoded", valid), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	check("other charset", post("/orders", "application/json; charset=iso-8859-9", valid), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	check("malformed type", post("/orders", "application/json; charset", valid), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	check("form route with JSON type", post("/contact", "application/json", `{"name":"a"}`), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	gzip := post("/orders", "application/json", valid)
	gzip.Header.Set("Content-Encoding", "gzip")
	check("compressed body", gzip, 415, "CONTENT_ENCODING_UNSUPPORTED", "header.content-encoding")
	identity := post("/orders", "application/json", valid)
	identity.Header.Set("Content-Encoding", "identity")
	check("identity encoding", identity, 415, "CONTENT_ENCODING_UNSUPPORTED", "header.content-encoding")
	large := post("/orders", "application/json", "")
	large.HasBody, large.BodyState = true, BodyTooLarge
	check("body over the limit", large, 413, "BODY_TOO_LARGE", "body")
	partial := post("/orders", "application/json", `{"sku":"ABC`)
	partial.BodyState = BodyIncomplete
	check("truncated body", partial, 400, "BODY_INCOMPLETE", "body")
	check("empty body", post("/orders", "application/json", ""), 400, "BODY_REQUIRED", "body")
	withBody := request("GET", "/search", "q=book")
	withBody.HasBody = true
	check("search with body", withBody, 400, "BODY_UNEXPECTED", "body")
	unknown := post("/unknown", "application/json", valid)
	if d := s.Decide(unknown); d.ReasonCode != "ROUTE_UNKNOWN" {
		t.Errorf("reason for undefined route is %s", d.ReasonCode)
	}
}

func TestFormBodyRules(t *testing.T) {
	s := snapshot(t)
	form := func(body string) Decision {
		return s.Decide(post("/contact", "application/x-www-form-urlencoded", body))
	}
	valid := samples(t).EncodedContactForm
	name := "name=" + samples(t).EncodedName
	if d := form(valid); d.Action != "allow" || d.RouteID != "contact-v1" {
		t.Fatalf("valid form was rejected: %+v", d)
	}
	cases := []struct {
		body   string
		status int
		reason string
		field  string
	}{
		{name + "&name=Fatima&email=a%40example.com&message=Hello", 400, "NAME_SINGLE", "body.name"},
		{"name=&email=a%40example.com&message=Hello", 400, "NAME_LENGTH", "body.name"},
		{name + "&message=Hello", 400, "EMAIL_REQUIRED", "body.email"},
		{name + "&email=invalid&message=Hello", 400, "EMAIL_PATTERN", "body.email"},
		{name + "&email=a%40example.com&message=", 400, "MESSAGE_LENGTH", "body.message"},
		{name + "&email=a%40example.com&message=Hello&role=admin", 400, "BODY_UNEXPECTED", "body.role"},
		{name + "&email=a%40example.com&message=%zz", 400, "BODY_MALFORMED", "body"},
		{name + ";email=a%40example.com&message=a", 400, "BODY_MALFORMED", "body"},
		{name + "&email=a%40example.com&message=%3Cscript%3Ealert(1)%3C%2Fscript%3E", 403, "SECURITY_XSS", "body.message"},
		{name + "&email=a%40example.com&message=1%27+UNION+SELECT+password+FROM+users--", 403, "SECURITY_SQLI", "body.message"},
	}
	for _, tc := range cases {
		d := form(tc.body)
		if d.Action != "block" || d.ClientStatus != tc.status || d.ReasonCode != tc.reason || d.Field != tc.field {
			t.Errorf("unexpected decision for %s: %+v", tc.body, d)
		}
	}
}

func BenchmarkDecideJSONBodyAllow(b *testing.B) {
	s := snapshot(b)
	req := post("/orders", "application/json", `{"sku":"ABC-1234","quantity":2,"note":"Gift wrap"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if d := s.Decide(req); d.Action != "allow" {
			b.Fatal(d)
		}
	}
}
