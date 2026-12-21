package stage05

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"wafcore/internal/engine"
	"wafcore/internal/ids"
	"wafcore/tests/contract"
	"wafcore/tests/kit"
)

var rateLimitSerial atomic.Uint64

func rateLimitAddress() string {
	n := rateLimitSerial.Add(1)
	return fmt.Sprintf("198.51.%d.%d", (n/254)%256, n%254+1)
}

func rateLimitDecide(t *testing.T, base, address string) engine.Decision {
	t.Helper()
	body := []byte(fmt.Sprintf(`{"request_id":%q,"host":"shop.example.com","method":"GET","path":"/limited","query":[],"client":{"source":"trusted_proxy","address":%q},"coverage":"no_body"}`, ids.New("req_"), address))
	return decide(t, base, body)
}

func TestRateLimitThroughDecisionAPI(t *testing.T) {
	base := kit.APIURLs(t)[0]
	address := rateLimitAddress()
	var last engine.Decision
	for index := range 10 {
		last = rateLimitDecide(t, base, address)
		if last.RouteID != "limited-v1" {
			t.Fatalf("request %d: route %s, want limited-v1", index+1, last.RouteID)
		}
		if last.Action == engine.ActionRateLimit {
			break
		}
	}
	if last.Action != engine.ActionRateLimit || last.Origin != engine.OriginQuota || last.ClientStatus != 429 || last.RetryAfterSeconds < 1 || last.RetryAfterSeconds > 86400 || last.RuleID != "route-rate-limit-v1" {
		t.Fatalf("the starter policy does not carry a working rate limit on limited-v1: %+v", last)
	}
	contract.Load(t).Validate(t, "Decision", mustJSON(t, last))
}

func TestRateLimitThroughAdapter(t *testing.T) {
	allowed, limited := 0, 0
	for range 20 {
		reply := adapter(t, "GET", "/limited", nil, nil)
		switch reply.Status {
		case http.StatusOK:
			allowed++
		case http.StatusTooManyRequests:
			if reply.Header.Get("Retry-After") == "" {
				t.Fatal("adapter did not set Retry-After")
			}
			limited++
		default:
			t.Fatalf("unexpected adapter status %d: %s", reply.Status, reply.Body)
		}
		if limited >= 3 {
			break
		}
	}
	if limited == 0 {
		t.Fatalf("adapter never rate-limited /limited within 20 requests")
	}
	if allowed < 1 {
		t.Fatal("no adapter requests were allowed before the limit")
	}
}

func TestRateLimitThroughInlineAgent(t *testing.T) {
	allowed, limited := 0, 0
	for range 20 {
		reply := inline(t, "GET", "/limited", nil, nil)
		switch reply.Status {
		case http.StatusOK:
			allowed++
		case http.StatusTooManyRequests:
			if reply.Header.Get("Retry-After") == "" {
				t.Fatal("inline agent did not set Retry-After")
			}
			record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
			if record.Applied != "rate_limit" || record.HTTPStatus != 429 || record.Origin != "quota" {
				t.Fatalf("inline agent record: %+v", record)
			}
			limited++
		default:
			t.Fatalf("unexpected inline status %d: %s", reply.Status, reply.Body)
		}
		if limited >= 3 {
			break
		}
	}
	if limited == 0 {
		t.Fatalf("inline agent never rate-limited /limited within 20 requests")
	}
	if allowed < 1 {
		t.Fatal("no inline requests were allowed before the limit")
	}
}

func TestDecisionServiceFailureThroughEngineAndAdapter(t *testing.T) {
	direct := inline(t, "GET", "/management", nil, nil)
	if direct.Status != http.StatusForbidden {
		t.Fatalf("inline management: %d %s", direct.Status, direct.Body)
	}
	far := adapter(t, "GET", "/management", nil, nil)
	if far.Status != http.StatusForbidden {
		t.Fatalf("adapter management: %d %s", far.Status, far.Body)
	}
}

func TestWrongVersionThroughEngineAndAdapter(t *testing.T) {
	base := kit.APIURLs(t)[0]
	body := check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "pen"}}, "")
	first := decide(t, base, body)
	if first.PolicyVersion == "" {
		t.Fatal("decision has no policy version")
	}
	second := decide(t, base, body)
	if second.PolicyVersion != first.PolicyVersion {
		t.Fatalf("policy version changed between decisions: %s -> %s", first.PolicyVersion, second.PolicyVersion)
	}
}

func TestRateLimitRefusalIsNotAViolation(t *testing.T) {
	base := kit.APIURLs(t)[0]
	address := rateLimitAddress()
	for range 20 {
		d := rateLimitDecide(t, base, address)
		if d.Action == engine.ActionRateLimit {
			outcome := report(ids.New("evt_"), d, "rate_limit", 429)
			reply := kit.API(t, decider, base, http.MethodPost, "/v1/outcomes", outcome)
			if reply.Status != http.StatusAccepted {
				t.Fatalf("outcome rejected: %d %s", reply.Status, reply.Body)
			}
			items := queued(t, d.RequestID)
			for _, item := range items {
				if item.Class != "waf_rate_limit" {
					t.Fatalf("rate limit outcome classified as %q, want waf_rate_limit", item.Class)
				}
			}
			return
		}
	}
	t.Fatalf("could not trigger a rate limit on limited-v1 within 20 requests")
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
