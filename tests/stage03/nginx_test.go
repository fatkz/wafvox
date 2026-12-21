package stage03

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/tests/kit"
	"wafcore/tests/matrix"
)

func front(t *testing.T) matrix.Front {
	t.Helper()
	return matrix.FromEnv(t, "nginx")
}

func TestMatrixSingleAgent(t *testing.T) {
	matrix.Run(t, front(t))
}

func TestMatrixTwoAgents(t *testing.T) {
	matrix.Run(t, front(t))
}

func TestMatrixInlineAgent(t *testing.T) {
	matrix.Run(t, matrix.FromEnv(t, "inline"))
}

func get(t *testing.T, target string, mutate func(*http.Request)) kit.Reply {
	t.Helper()
	f := front(t)
	req := kit.Request(t, http.MethodGet, f.URL+target, nil)
	req.Host = f.Host
	if mutate != nil {
		mutate(req)
	}
	return kit.Do(t, kit.Client(kit.TLS(t, f.Host, false)), req)
}

func TestBothAgentsServeTraffic(t *testing.T) {
	client := kit.Client(kit.TLS(t, "agent", true))
	bases := strings.Split(kit.Env(t, "AGENT_ADMIN_URLS"), ",")
	if len(bases) != 2 {
		t.Fatalf("expected two agent admin addresses: %v", bases)
	}
	count := func(base string) string {
		reply := kit.Do(t, client, kit.Request(t, http.MethodGet, base+"/metrics", nil))
		for _, line := range strings.Split(string(reply.Body), "\n") {
			if strings.HasPrefix(line, "waf_request_duration_seconds_count ") {
				return strings.TrimPrefix(line, "waf_request_duration_seconds_count ")
			}
		}
		t.Fatalf("metric not found: %s", base)
		return ""
	}
	before := []string{count(bases[0]), count(bases[1])}
	deadline := time.Now().Add(20 * time.Second)
	for {
		for range 20 {
			if reply := get(t, "/search?q=pen", nil); reply.Status != http.StatusOK {
				t.Fatalf("status %d", reply.Status)
			}
		}
		after := []string{count(bases[0]), count(bases[1])}
		if before[0] != after[0] && before[1] != after[1] {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("traffic was not spread across both agents: before %v after %v", before, after)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func TestNginxRejectsUnknownHostAndServerName(t *testing.T) {
	kit.ResetShopCounter(t)
	reply := get(t, "/search?q=pen", func(r *http.Request) { r.Host = "other.example.net" })
	if reply.Status != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host status %d", reply.Status)
	}
	f := front(t)
	cfg := kit.TLS(t, "other.example.net", false)
	cfg.InsecureSkipVerify = true
	resp, err := kit.Client(cfg).Do(kit.Request(t, http.MethodGet, f.URL+"/search?q=pen", nil))
	if err == nil {
		resp.Body.Close()
		t.Fatalf("handshake with an unknown server name was accepted: %d", resp.StatusCode)
	}
	if got := kit.ShopCounter(t).Total; got != 0 {
		t.Fatalf("unknown host reached the origin: %d", got)
	}
}

func TestNginxBodyLimitStopsOversizedRequestBeforeAgent(t *testing.T) {
	kit.ResetShopCounter(t)
	f := front(t)
	before := kit.AgentCounts(t)["total"]
	body := bytes.Repeat([]byte("a"), 2<<20)
	req := kit.Request(t, http.MethodPost, f.URL+"/orders", bytes.NewReader(body))
	req.Host = f.Host
	req.Header.Set("Content-Type", "application/json")
	client := kit.Client(kit.TLS(t, f.Host, false))
	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status %d for a body over the ingress limit", resp.StatusCode)
		}
	}
	if delta := kit.AgentCounts(t)["total"] - before; delta != 0 {
		t.Fatalf("body over the ingress limit reached the agent: %v", delta)
	}
	if got := kit.ShopCounter(t).Total; got != 0 {
		t.Fatalf("body over the ingress limit reached the origin: %d", got)
	}
}

func TestNginxHidesVersionAndKeepsRequestIdentity(t *testing.T) {
	reply := get(t, "/search?q=pen", func(r *http.Request) { r.Header.Set("X-Request-Id", "req_client_choice_0001") })
	if server := reply.Header.Get("Server"); server != "nginx" {
		t.Fatalf("server header carries a version or is missing: %q", server)
	}
	id := reply.Header.Get("X-Request-Id")
	if id == "" || id == "req_client_choice_0001" {
		t.Fatalf("unexpected request id: %q", id)
	}
	if seen := kit.ShopLast(t); len(seen.Headers["X-Request-Id"]) != 1 || seen.Headers["X-Request-Id"][0] != id {
		t.Fatalf("id forwarded to the origin %v, in the response %s", seen.Headers["X-Request-Id"], id)
	}
}

func TestAgentProxyListenerRefusesUntrustedPeers(t *testing.T) {
	for _, identity := range []bool{false, true} {
		cfg := kit.TLS(t, "agent", identity)
		client := kit.Client(cfg)
		resp, err := client.Do(kit.Request(t, http.MethodGet, strings.Replace(kit.Env(t, "AGENT_ADMIN_URL"), ":9444", ":8444", 1)+"/search?q=pen", nil))
		if err == nil {
			resp.Body.Close()
			t.Fatalf("proxy listener accepted an untrusted peer (identity %v): %d", identity, resp.StatusCode)
		}
	}
}
