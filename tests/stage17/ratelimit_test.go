package stage17

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"wafcore/tests/kit"
)

var rateLimitStackSerial atomic.Uint64

func rateLimitStackAddress() string {
	n := rateLimitStackSerial.Add(1)
	return fmt.Sprintf("203.0.%d.%d", (n/254)%256, n%254+1)
}

func TestRateLimitThroughNginxWithTwoAgents(t *testing.T) {
	gateway := kit.Gateway(t)
	allowed, limited := 0, 0
	for range 20 {
		req := kit.GatewayRequest(t, "GET", "/limited", nil)
		reply := kit.Do(t, gateway, req)
		switch reply.Status {
		case http.StatusOK:
			allowed++
		case http.StatusTooManyRequests:
			if reply.Header.Get("Retry-After") == "" {
				t.Fatal("429 response has no Retry-After header")
			}
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(reply.Body, &body); err != nil || body.Error != "rate_limited" {
				t.Fatalf("rate limit response body: %s", reply.Body)
			}
			limited++
		default:
			t.Fatalf("unexpected status %d: %s", reply.Status, reply.Body)
		}
		if limited >= 3 {
			break
		}
	}
	if limited == 0 {
		t.Fatalf("no requests were rate limited on /limited through NGINX with two agents")
	}
	if allowed < 1 {
		t.Fatal("no requests were allowed before the limit")
	}
	t.Logf("two agents: %d allowed, %d rate limited", allowed, limited)
}
