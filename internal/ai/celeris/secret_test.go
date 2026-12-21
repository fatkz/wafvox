package celeris

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/ai"
)

func TestAPIKeyNeverLeaks(t *testing.T) {
	echo := "key " + testKey + " and Bearer " + testKey
	handlers := map[string]http.HandlerFunc{
		"401": func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 401, errorBody(echo, "authentication_error", testKey))
		},
		"402": func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 402, errorBody(echo, "insufficient_quota", "insufficient_quota"))
		},
		"429": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, 429, errorBody(echo, "x", "rate_limit_exceeded"))
		},
		"500": func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 500, []byte(echo)) },
		"422": func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 422, []byte(`{"detail":[{"loc":["body","`+testKey+`"],"msg":"`+echo+`","type":"value_error"}]}`))
		},
		"malformed": func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, []byte(`{"x": "`+echo+`"`)) },
		"request id": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-Id", testKey)
			w.WriteHeader(503)
		},
		"success": func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, chatBody(sampleDraftContent, "stop")) },
		"dropped connection": func(w http.ResponseWriter, r *http.Request) {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, _, _ := hijacker.Hijack()
			_ = conn.Close()
		},
	}
	for name, handler := range handlers {
		h := newHarness(t, handler)
		_, draftErr := h.client.Drafter().Draft(context.Background(), draftRequest())
		_, classifyErr := h.client.Classifier().Classify(context.Background(), classifyRequest(t, "shoes"))
		outputs := []string{h.logs.String(), fmt.Sprintf("%v %+v %#v", h.client, h.client, h.client)}
		for _, err := range []error{draftErr, classifyErr} {
			if err != nil {
				outputs = append(outputs, err.Error(), fmt.Sprintf("%v %+v %#v", err, err, err))
				var providerErr *ai.ProviderError
				if errors.As(err, &providerErr) {
					outputs = append(outputs, providerErr.Code, providerErr.Detail, providerErr.RequestID)
				}
			}
		}
		for _, out := range outputs {
			if strings.Contains(out, testKey) || strings.Contains(out, "SECRETVALUE") {
				t.Fatalf("%s: the API key leaked into an error, log or client output: %s", name, out)
			}
		}
		for _, seen := range h.transport.requests() {
			if strings.Contains(seen.URL, "SECRETVALUE") || strings.Contains(string(seen.Body), "SECRETVALUE") || strings.Contains(seen.TraceID, "SECRETVALUE") {
				t.Fatalf("%s: the API key should not appear in the URL, body or trace ID", name)
			}
			if seen.Authorization != "Bearer "+testKey {
				t.Fatalf("%s: the key should be sent only in the Authorization header", name)
			}
		}
		if h.logs.Len() == 0 {
			t.Fatalf("%s: the call log should be written", name)
		}
	}
}

func TestTransportIsTunedAndPinned(t *testing.T) {
	transport := NewTransport(TransportConfig{MaxConnsPerHost: 8})
	if transport.Proxy != nil {
		t.Fatalf("the credential should not be sent to the environment proxy")
	}
	if transport.MaxIdleConnsPerHost != 8 || transport.MaxConnsPerHost != 8 || !transport.ForceAttemptHTTP2 || transport.DisableKeepAlives {
		t.Fatalf("the connection pool and keep-alive should be configured: %+v", transport)
	}
	if transport.IdleConnTimeout <= 0 || transport.IdleConnTimeout >= 300*time.Second {
		t.Fatalf("the idle connection timeout should be below the server's 300 seconds, got %s", transport.IdleConnTimeout)
	}
	if transport.TLSHandshakeTimeout <= 0 || transport.ResponseHeaderTimeout <= 0 {
		t.Fatalf("handshake and response header timeouts should be set")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion < tls.VersionTLS12 || transport.TLSClientConfig.ClientSessionCache == nil || transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("TLS should be at least 1.2 with the session cache on and verification enabled")
	}
	legacy := NewTransport(TransportConfig{DisableHTTP2: true})
	if legacy.ForceAttemptHTTP2 || legacy.TLSNextProto == nil || len(legacy.TLSNextProto) != 0 {
		t.Fatalf("with HTTP/2 disabled the transport should speak HTTP/1.1 only")
	}
}

func TestTransportReusesConnections(t *testing.T) {
	var newConns atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, decisionBody(map[string]any{ai.QuestionContradictsUse: map[string]any{"type": "noul", "noul": 0.2}}))
	}))
	server.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	transport := NewTransport(TransportConfig{MaxConnsPerHost: 4})
	transport.TLSClientConfig.RootCAs = pool
	transport.TLSClientConfig.ServerName = "example.com"
	address := server.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	clock := &testClock{now: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)}
	ledger, err := ai.OpenLedger(filepath.Join(t.TempDir(), "spend.json"), ai.BudgetConfig{MonthlyCapNanoUSD: 1_000_000}, clock)
	if err != nil {
		t.Fatalf("ledger could not be opened: %v", err)
	}
	client, err := New(Config{APIKey: ai.NewSecret(testKey), Ledger: ledger, Transport: transport, Clock: clock, AllowDecision: true})
	if err != nil {
		t.Fatalf("client could not be built: %v", err)
	}
	var reused int
	for i := range 5 {
		result, err := client.Classifier().Classify(context.Background(), classifyRequest(t, fmt.Sprintf("product %d", i)))
		if err != nil {
			t.Fatalf("call %d failed: %v", i, err)
		}
		if (i == 0) != (result.Usage.ConnectTime > 0) {
			t.Fatalf("connect time should be measured only on the first call, call %d duration %s", i, result.Usage.ConnectTime)
		}
		if result.Usage.ConnReused {
			reused++
		}
	}
	if newConns.Load() != 1 || reused != 4 {
		t.Fatalf("5 consecutive calls should reuse a single connection, new connections %d reuses %d", newConns.Load(), reused)
	}
}
