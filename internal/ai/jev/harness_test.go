package jev

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/localpki"
)

const (
	providerHost = "api.typesafe.ai"
	requestIDKey = "X-Typesafe-Request-Id"
)

func testKey(fill string) string {
	return "tsk-" + strings.Repeat(fill, 28)
}

type testClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

func (c *testClock) set(now time.Time) {
	c.mu.Lock()
	c.now = now
	c.mu.Unlock()
}

func (c *testClock) longest() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out time.Duration
	for _, sleep := range c.sleeps {
		if sleep > out {
			out = sleep
		}
	}
	return out
}

type seenRequest struct {
	Method string
	Host   string
	Path   string
	Query  string
	Proto  string
	Header http.Header
	Body   []byte
}

type lockedBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}

type harness struct {
	t      *testing.T
	key    string
	client *Client
	base   Config
	ledger *ai.Ledger
	spend  string
	clock  *testClock
	logs   *lockedBuffer
	server *httptest.Server
	pool   *x509.CertPool
	dials  atomic.Int64
	mu     sync.Mutex
	seen   []seenRequest
}

func (h *harness) requests() []seenRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]seenRequest(nil), h.seen...)
}

func (h *harness) transport(disableHTTP2 bool) *http.Transport {
	transport := NewTransport(TransportConfig{DisableHTTP2: disableHTTP2})
	target := h.server.Listener.Addr().String()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		h.dials.Add(1)
		if address != providerHost+":443" {
			return nil, errors.New("unexpected destination " + address)
		}
		return dialer.DialContext(ctx, network, target)
	}
	transport.TLSClientConfig.RootCAs = h.pool
	h.t.Cleanup(transport.CloseIdleConnections)
	return transport
}

func newHarness(t *testing.T, handler http.HandlerFunc, options ...func(*Config)) *harness {
	t.Helper()
	h := &harness{t: t, key: testKey("j"), logs: &lockedBuffer{}}
	now := time.Now()
	authority, err := localpki.NewAuthority("jev test root", now)
	if err != nil {
		t.Fatalf("test authority could not be created: %v", err)
	}
	leaf, err := authority.Issue(localpki.LeafSpec{CommonName: providerHost, DNSNames: []string{providerHost}, Server: true}, now)
	if err != nil {
		t.Fatalf("test certificate could not be issued: %v", err)
	}
	pair, err := tls.X509KeyPair(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		t.Fatalf("test certificate could not be loaded: %v", err)
	}
	h.pool = x509.NewCertPool()
	h.pool.AppendCertsFromPEM(authority.CertPEM)
	h.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		h.seen = append(h.seen, seenRequest{Method: r.Method, Host: r.Host, Path: r.URL.Path, Query: r.URL.RawQuery, Proto: r.Proto, Header: r.Header.Clone(), Body: body})
		h.mu.Unlock()
		handler(w, r)
	}))
	h.server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	h.server.EnableHTTP2 = true
	h.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	h.server.StartTLS()
	t.Cleanup(h.server.Close)
	h.clock = &testClock{now: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)}
	h.spend = filepath.Join(t.TempDir(), "spend.json")
	h.ledger, err = ai.OpenLedger(h.spend, ai.BudgetConfig{MonthlyCapNanoUSD: 50_000_000}, h.clock)
	if err != nil {
		t.Fatalf("ledger could not be opened: %v", err)
	}
	cfg := Config{
		APIKey:      ai.NewSecret(h.key),
		Ledger:      h.ledger,
		Transport:   h.transport(false),
		Clock:       h.clock,
		Logger:      slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Allow:       true,
		CallTimeout: 5 * time.Second,
		Retry:       ai.RetryPolicy{MaxAttempts: 3, BaseDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond, Jitter: func() float64 { return 1 }},
		Breaker:     ai.BreakerConfig{FailureThreshold: 50, OpenFor: time.Minute},
	}
	h.base = cfg
	for _, option := range options {
		option(&cfg)
	}
	h.ledger = cfg.Ledger
	h.client, err = New(cfg)
	if err != nil {
		t.Fatalf("client could not be built: %v", err)
	}
	return h
}

func (h *harness) used() int64 {
	h.t.Helper()
	snap, err := h.ledger.Snapshot()
	if err != nil {
		h.t.Fatalf("ledger could not be read: %v", err)
	}
	if snap.ReservedNanoUSD != 0 {
		h.t.Fatalf("no reserved amount should remain once the call finishes, got %d", snap.ReservedNanoUSD)
	}
	return snap.MonthUsedNanoUSD
}

func classifyRequest(t *testing.T, value string, questions ...ai.Question) ai.ClassifyRequest {
	t.Helper()
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{"q"}, MaxRunes: 300})
	if err != nil {
		t.Fatalf("masker could not be built: %v", err)
	}
	masked, err := masker.Mask("q", value)
	if err != nil {
		t.Fatalf("masking failed: %v", err)
	}
	if len(questions) == 0 {
		questions = ai.DefaultQuestions()
	}
	return ai.ClassifyRequest{
		Endpoint:  ai.EndpointContext{PolicyID: "product-search", Method: "GET", Path: "/search", Purpose: "Catalog search by product name"},
		Field:     ai.FieldContext{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Description: "Product name being searched for"},
		Value:     masked,
		Questions: questions,
	}
}

func (h *harness) classify(value string, questions ...ai.Question) (ai.Classification, error) {
	h.t.Helper()
	return h.client.Classify(context.Background(), classifyRequest(h.t, value, questions...))
}

func answerBody(model string, answers map[string]any, usage any) []byte {
	body := map[string]any{"model": model, "answers": answers}
	if usage != nil {
		body["usage"] = usage
	}
	encoded, _ := json.Marshal(body)
	return encoded
}

func noul(score any) map[string]any {
	return map[string]any{"type": "noul", "noul": score}
}

func tokens(input, output int64) map[string]int64 {
	return map[string]int64{"input_tokens": input, "output_tokens": output}
}

func okBody(score float64, input int64) []byte {
	return answerBody(Model, map[string]any{ai.QuestionContradictsUse: noul(score)}, tokens(input, 43))
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(requestIDKey, "req-jev-123")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func succeed(score float64, input int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, okBody(score, input))
	}
}
