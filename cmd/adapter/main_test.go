package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/adapter"
	"wafcore/internal/httpx"
	"wafcore/internal/localpki"
	"wafcore/internal/tlsx"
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

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"unknown"}, {"serve", "extra"}} {
		var out bytes.Buffer
		if code := run(args, &out); code != 2 || !strings.Contains(out.String(), "usage") {
			t.Fatalf("%v: unexpected exit: %d %q", args, code, out.String())
		}
	}
}

func TestServeRejectsBadEnvironment(t *testing.T) {
	cases := []struct {
		name   string
		urls   string
		origin string
		routes string
		want   string
	}{
		{"no decision address", "", "https://shop:8443", "", "decision addresses are not defined (ADAPTER_DECISION_URLS)"},
		{"empty decision addresses", " , ", "https://shop:8443", "", "decision addresses are not defined (ADAPTER_DECISION_URLS)"},
		{"no origin", "https://agent:9443", "", "", "origin address is not defined (ADAPTER_ORIGIN_URL)"},
		{"invalid origin", "https://agent:9443", "shop", "", "origin address is invalid (ADAPTER_ORIGIN_URL)"},
		{"malformed route", "https://agent:9443", "https://shop:8443", `[{"method":`, "route definition could not be parsed (ADAPTER_ROUTES)"},
		{"route object", "https://agent:9443", "https://shop:8443", `{"method":"GET"}`, "route definition could not be parsed (ADAPTER_ROUTES)"},
		{"unknown route field", "https://agent:9443", "https://shop:8443", `[{"method":"GET","path":"/a","mode":"x"}]`, "route definition could not be parsed (ADAPTER_ROUTES)"},
		{"data after routes", "https://agent:9443", "https://shop:8443", `[] []`, "route definition could not be parsed (ADAPTER_ROUTES)"},
		{"invalid policy", "https://agent:9443", "https://shop:8443", `[{"method":"GET","path":"/a","on_failure":"open"}]`, "invalid route failure policy"},
		{"invalid decision address", "agent:9443/x", "https://shop:8443", "", "invalid decision URL"},
		{"no certificate", "https://agent:9443", "https://shop:8443", `[{"method":"GET","path":"/a","on_failure":"minimal","check_response":true}]`, "root certificate could not be read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ADAPTER_DECISION_URLS", tc.urls)
			t.Setenv("ADAPTER_ORIGIN_URL", tc.origin)
			t.Setenv("ADAPTER_ROUTES", tc.routes)
			t.Setenv("SECRETS_DIR", t.TempDir())
			var out bytes.Buffer
			if code := run([]string{"serve"}, &out); code != 1 {
				t.Fatalf("exit code %d", code)
			}
			if got := strings.TrimSpace(out.String()); got != "error: "+tc.want {
				t.Fatalf("unexpected message: %q", got)
			}
		})
	}
}

func TestLoadDefaults(t *testing.T) {
	for _, key := range []string{"ADAPTER_LISTEN", "SECRETS_DIR", "HEALTH_LISTEN", "ADAPTER_METRICS_LISTEN", "ADAPTER_DECISION_SERVER_NAME", "ADAPTER_ORIGIN_SERVER_NAME", "ADAPTER_ROUTES"} {
		t.Setenv(key, "")
	}
	t.Setenv("ADAPTER_DECISION_URLS", "https://a:9443, https://b:9443")
	t.Setenv("ADAPTER_ORIGIN_URL", "https://shop.internal:8443")
	s, err := load()
	if err != nil {
		t.Fatalf("settings could not be read: %v", err)
	}
	if s.listen != ":8443" || s.secrets != "/run/secrets/waf" || s.health != "127.0.0.1:8081" || s.metrics != "127.0.0.1:9100" || s.decisionName != "agent" || s.originName != "shop.internal" {
		t.Fatalf("unexpected defaults: %+v", s)
	}
	if len(s.decisionURLs) != 2 || s.decisionURLs[1] != "https://b:9443" || s.routes == nil || len(s.routes) != 0 {
		t.Fatalf("unexpected list settings: %+v", s)
	}
	t.Setenv("ADAPTER_ROUTES", `[{"method":"GET","path":"/a","on_failure":"minimal","check_response":true}]`)
	if s, err = load(); err != nil || len(s.routes) != 1 || s.routes[0] != (adapter.RouteRule{Method: "GET", Path: "/a", OnFailure: "minimal", CheckResponse: true}) {
		t.Fatalf("unexpected routes: %+v %v", s.routes, err)
	}
}

func front(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "req_ADAPTER0000000000000000001")
		next.ServeHTTP(w, r)
	})
}

func TestProxyRewritesForwardedHeaders(t *testing.T) {
	var mu sync.Mutex
	var seen *http.Request
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = r.Clone(context.Background())
		mu.Unlock()
		w.Header().Set("X-Request-Id", "origin")
		w.Header().Set("Location", "http://"+r.URL.Query().Get("self")+"/next?a=1")
		w.WriteHeader(http.StatusFound)
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	edge := httptest.NewServer(front(newProxy(target, transport(4))))
	defer edge.Close()
	req, _ := http.NewRequest("GET", edge.URL+"/p%2Fq?a=1;b=2&self="+target.Host+"&a=%zz", nil)
	req.Host = "shop.example.com"
	for name, value := range map[string]string{
		"X-Forwarded-For": "1.1.1.1", "X-Forwarded-Proto": "http", "X-Forwarded-Host": "evil.example", "Forwarded": "for=1.1.1.1",
		"X-Real-Ip": "1.1.1.1", "X-Request-Id": "forged", "X-Waf-Degraded": "1", "X-Keep": "yes",
	} {
		req.Header.Set(name, value)
	}
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://shop.example.com/next?a=1" {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if got := resp.Header.Values("X-Request-Id"); len(got) != 1 || got[0] != "req_ADAPTER0000000000000000001" {
		t.Fatalf("unexpected request id header: %v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	want := map[string]string{
		"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "shop.example.com", "Forwarded": "",
		"X-Real-Ip": "", "X-Request-Id": "req_ADAPTER0000000000000000001", "X-Waf-Degraded": "", "X-Keep": "yes", "Accept-Encoding": "",
	}
	for name, value := range want {
		if got := strings.Join(seen.Header.Values(name), ","); got != value {
			t.Fatalf("unexpected %s header: %q", name, got)
		}
	}
	if seen.Host != "shop.example.com" || seen.RequestURI != "/p%2Fq?a=1;b=2&self="+target.Host+"&a=%zz" {
		t.Fatalf("unexpected origin request: %q %q", seen.Host, seen.RequestURI)
	}
}

func TestProxyAnswersBadGatewayOnUpstreamError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse("http://" + listener.Addr().String())
	listener.Close()
	w := httptest.NewRecorder()
	front(newProxy(target, transport(4))).ServeHTTP(w, httptest.NewRequest("POST", "/a", strings.NewReader("x")))
	if w.Code != http.StatusBadGateway || w.Body.String() != `{"error":"bad_gateway","request_id":"req_ADAPTER0000000000000000001"}`+"\n" {
		t.Fatalf("unexpected response: %d %q", w.Code, w.Body.String())
	}
}

func TestMetricsHandler(t *testing.T) {
	handler := metricsHandler(func() adapter.Metrics {
		return adapter.Metrics{Requests: 7, Allowed: 1, Blocked: 2, RateLimited: 3, LocalBlocks: 4, DecisionFailures: 5, FailClosed: 6, Degraded: 8, OutcomeSent: 9, OutcomeDropped: 10, OutcomeRejected: 11, ResponseHeld: 12, ResponseUnchecked: 13}
	})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	lines := []string{
		"waf_adapter_requests_total 7", "waf_adapter_allowed_total 1", "waf_adapter_blocked_total 2", "waf_adapter_rate_limited_total 3",
		"waf_adapter_local_blocks_total 4", "waf_adapter_decision_failures_total 5", "waf_adapter_fail_closed_total 6", "waf_adapter_degraded_total 8",
		"waf_adapter_outcome_sent_total 9", "waf_adapter_outcome_dropped_total 10", "waf_adapter_outcome_rejected_total 11",
		"waf_adapter_response_held_total 12", "waf_adapter_response_unchecked_total 13", "# TYPE waf_adapter_requests_total counter",
	}
	for _, line := range lines {
		if !strings.Contains(w.Body.String(), line+"\n") {
			t.Fatalf("metric line missing: %q", line)
		}
	}
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected response: %d", w.Code)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("POST", "/metrics", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("method was not rejected: %d", w.Code)
	}
}

func TestReadiness(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + listener.Addr().String()
	listener.Close()
	r := &readiness{urls: []string{dead}}
	r.client = &http.Client{Transport: stamp{next: transport(4), last: &r.last}}
	if r.check(context.Background()) == nil {
		t.Fatal("unresponsive service was reported ready")
	}
	r.last.Store(time.Now().Add(-11 * time.Second).UnixNano())
	if r.check(context.Background()) == nil {
		t.Fatal("stale response was reported ready")
	}
	r.last.Store(time.Now().Add(-5 * time.Second).UnixNano())
	if err := r.check(context.Background()); err != nil {
		t.Fatalf("fresh response was not reported ready: %v", err)
	}
	r.last.Store(0)
	live := httptest.NewServer(http.NotFoundHandler())
	r.urls = []string{dead, live.URL}
	if err := r.check(context.Background()); err != nil || r.last.Load() == 0 {
		t.Fatalf("responsive service was not reported ready: %v", err)
	}
	live.Close()
	r.last.Store(0)
	if err := r.check(context.Background()); err != nil {
		t.Fatalf("successful probe did not persist: %v", err)
	}
}

func material(t *testing.T, ca *localpki.Authority, dir string, spec localpki.LeafSpec) string {
	t.Helper()
	leaf, err := ca.Issue(spec, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"tls.crt": leaf.CertPEM, "tls.key": leaf.KeyPEM, "ca.crt": ca.CertPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func freeAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

func mutual(t *testing.T, dir string, handler http.Handler) *httptest.Server {
	t.Helper()
	cfg, err := tlsx.MutualServer(dir, []string{"adapter"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestServeEndToEnd(t *testing.T) {
	ca, err := localpki.NewAuthority("Root", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	material(t, ca, filepath.Join(root, "server"), localpki.LeafSpec{CommonName: "edge", DNSNames: []string{"edge"}, Server: true})
	material(t, ca, filepath.Join(root, "decision"), localpki.LeafSpec{CommonName: "adapter", Client: true})
	material(t, ca, filepath.Join(root, "origin"), localpki.LeafSpec{CommonName: "adapter", Client: true})
	agentDir := material(t, ca, filepath.Join(root, "agent"), localpki.LeafSpec{CommonName: "agent", DNSNames: []string{"agent"}, Server: true})
	shopDir := material(t, ca, filepath.Join(root, "shop"), localpki.LeafSpec{CommonName: "shop", DNSNames: []string{"shop"}, Server: true})
	var mu sync.Mutex
	outcomes := 0
	agent := mutual(t, agentDir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/decide":
			var req struct {
				RequestID string `json:"request_id"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"decision_id":"dec_`+req.RequestID[4:]+`","request_id":"`+req.RequestID+`","route_id":"r","policy_version":"v","mode":"enforce","action":"allow","would_action":"allow","origin":"policy","severity":"NONE","reason_code":"POLICY_OK","model_state":"disabled"}`)
		case "/v1/outcomes":
			mu.Lock()
			outcomes++
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	var forwarded http.Header
	shop := mutual(t, shopDir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		forwarded = r.Header.Clone()
		mu.Unlock()
		io.WriteString(w, "hello "+r.URL.RawQuery)
	}))
	listen, health, metrics := freeAddr(t), freeAddr(t), freeAddr(t)
	t.Setenv("SECRETS_DIR", root)
	t.Setenv("ADAPTER_LISTEN", listen)
	t.Setenv("HEALTH_LISTEN", health)
	t.Setenv("ADAPTER_METRICS_LISTEN", metrics)
	t.Setenv("ADAPTER_DECISION_URLS", agent.URL)
	t.Setenv("ADAPTER_DECISION_SERVER_NAME", "")
	t.Setenv("ADAPTER_ORIGIN_URL", shop.URL)
	t.Setenv("ADAPTER_ORIGIN_SERVER_NAME", "shop")
	t.Setenv("ADAPTER_ROUTES", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- serve(ctx, &out) }()
	deadline := time.Now().Add(10 * time.Second)
	for httpx.Probe(health, "/readyz") != nil {
		select {
		case err := <-done:
			t.Fatalf("server stopped early: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not become ready")
		}
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.CertPEM)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "edge"}}}
	req, _ := http.NewRequest("GET", "https://"+listen+"/hello?q=1&q=2", nil)
	req.Header.Set("X-Forwarded-For", "1.1.1.1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	id := resp.Header.Get("X-Request-Id")
	if resp.StatusCode != 200 || string(body) != "hello q=1&q=2" || !strings.HasPrefix(id, "req_") {
		t.Fatalf("unexpected response: %d %q %q", resp.StatusCode, body, id)
	}
	mu.Lock()
	if forwarded.Get("X-Request-Id") != id || forwarded.Get("X-Forwarded-For") != "127.0.0.1" || forwarded.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("unexpected forwarded headers: %v", forwarded)
	}
	mu.Unlock()
	client.CloseIdleConnections()
	cancel()
	if err := <-done; err != nil && err != http.ErrServerClosed {
		t.Fatalf("shutdown failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if outcomes != 1 {
		t.Fatalf("outcome was not sent on shutdown: %d", outcomes)
	}
	if !strings.Contains(out.String(), "listening") {
		t.Fatalf("startup message missing: %q", out.String())
	}
}
