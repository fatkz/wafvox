package stage10

import (
	"net/http"
	"strings"
	"testing"

	"wafcore/tests/kit"
)

const privateNote = "PRIVATE-NOTE-90317"

func account(t *testing.T, mode string) {
	t.Helper()
	kit.ShopAccount(t, mode, privateNote)
	t.Cleanup(func() { kit.ShopAccount(t, "", "") })
}

func TestAccountAnswerWithOnlyDeclaredFieldsPassesUnchanged(t *testing.T) {
	account(t, "")
	each(t, func(t *testing.T, c *client) {
		reply := c.send(http.MethodGet, "/account", "", nil)
		if reply.Status != 200 || strings.TrimSpace(string(reply.Body)) != `{"id":"u-1001","locale":"en","name":"Test User"}` || reply.Header.Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatalf("account answer: %d %s %v", reply.Status, reply.Body, reply.Header)
		}
		record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
		if record.RouteID != "account-v1" || record.ResponseAction != "forward" || record.ResponseReason != "RESPONSE_OK" || record.Applied != "allow" {
			t.Fatalf("decision record: %+v", record)
		}
	})
}

func TestUndeclaredPrivateFieldNeverLeavesTheAgent(t *testing.T) {
	account(t, "private")
	each(t, func(t *testing.T, c *client) {
		before := kit.AgentGauge(t, `waf_response_checks_total{result="hold",reason="RESPONSE_FIELD_UNEXPECTED"}`)
		for attempt := range 6 {
			reply := c.send(http.MethodGet, "/account", "", nil)
			if where := leaked(reply, privateNote); where != "" {
				t.Fatalf("attempt %d: the private value reached the client in the %s", attempt, where)
			}
			if strings.Contains(string(reply.Body), "internal_note") || strings.Contains(string(reply.Body), "Test User") {
				t.Fatalf("attempt %d: parts of the withheld answer reached the client: %s", attempt, reply.Body)
			}
			label, code, field := problem(t, reply)
			if reply.Status != http.StatusBadGateway || label != "response_withheld" || code != "" || field != "" || reply.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("attempt %d: withheld answer: %d %s %v", attempt, reply.Status, reply.Body, reply.Header)
			}
			record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
			if record.ResponseAction != "hold" || record.ResponseReason != "RESPONSE_FIELD_UNEXPECTED" || record.ResponseField != "internal_note" || record.Action != "allow" || record.Enforcement != "" || record.RestrictionID != "" {
				t.Fatalf("attempt %d: decision record: %+v", attempt, record)
			}
		}
		if after := kit.AgentGauge(t, `waf_response_checks_total{result="hold",reason="RESPONSE_FIELD_UNEXPECTED"}`); after-before != 6 {
			t.Fatalf("withheld answers counted %v times, want 6", after-before)
		}
		if reply := c.send(http.MethodGet, "/catalog.json", "", nil); reply.Status != 200 {
			t.Fatalf("the client was penalised for the origin's leak: %d %s", reply.Status, reply.Body)
		}
	})
}

func TestAnswersThatCannotBeInspectedAreWithheldOnAStrictRoute(t *testing.T) {
	cases := []struct {
		mode   string
		reason string
	}{
		{"large", "RESPONSE_TOO_LARGE"},
		{"stream", "RESPONSE_TOO_LARGE"},
		{"html", "RESPONSE_MEDIA_UNEXPECTED"},
		{"error", "RESPONSE_STATUS_UNEXPECTED"},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			account(t, tc.mode)
			each(t, func(t *testing.T, c *client) {
				reply := c.send(http.MethodGet, "/account", "", nil)
				label, _, _ := problem(t, reply)
				if reply.Status != http.StatusBadGateway || label != "response_withheld" {
					t.Fatalf("answer: %d %.200s", reply.Status, reply.Body)
				}
				if where := leaked(reply, privateNote); where != "" || strings.Contains(string(reply.Body), "stream stream") || strings.Contains(string(reply.Body), "Account") {
					t.Fatalf("origin content reached the client (%s): %.200s", where, reply.Body)
				}
				record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
				if record.ResponseAction != "hold" || record.ResponseReason != tc.reason || record.Enforcement != "" {
					t.Fatalf("decision record: %+v", record)
				}
			})
		})
	}
}

func TestRoutesWithoutAStrictPolicyKeepForwardingLargeAnswers(t *testing.T) {
	each(t, func(t *testing.T, c *client) {
		reply := c.send(http.MethodGet, "/search?q=book", "", nil)
		if reply.Status != 200 || !strings.Contains(string(reply.Body), `"items"`) {
			t.Fatalf("search answer: %d %.200s", reply.Status, reply.Body)
		}
		record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
		if record.ResponseAction != "forward" || record.ResponseReason != "RESPONSE_OK" {
			t.Fatalf("decision record: %+v", record)
		}
		catalog := c.send(http.MethodGet, "/catalog.json", "", nil)
		if catalog.Status != 200 || len(catalog.Body) < 100 {
			t.Fatalf("catalog answer: %d, %d bytes", catalog.Status, len(catalog.Body))
		}
		if record := kit.AgentRecord(t, catalog.Header.Get("X-Request-Id")); record.ResponseAction != "" {
			t.Fatalf("a route without a response policy was inspected: %+v", record)
		}
	})
}
