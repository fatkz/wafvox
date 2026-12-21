package celeris

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"wafcore/internal/ai"
)

const testKey = "ck_test_0123456789abcdefSECRETVALUE"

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

func (c *testClock) slept() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.sleeps...)
}

type seenRequest struct {
	Method        string
	URL           string
	Authorization string
	ContentType   string
	TraceID       string
	Body          []byte
}

type recordingTransport struct {
	mu     sync.Mutex
	target *url.URL
	base   http.RoundTripper
	seen   []seenRequest
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	r.mu.Lock()
	r.seen = append(r.seen, seenRequest{
		Method: req.Method, URL: req.URL.String(), Authorization: req.Header.Get("Authorization"),
		ContentType: req.Header.Get("Content-Type"), TraceID: req.Header.Get("X-Client-Trace-Id"), Body: body,
	})
	r.mu.Unlock()
	clone := req.Clone(req.Context())
	clone.URL.Scheme = r.target.Scheme
	clone.URL.Host = r.target.Host
	clone.Host = r.target.Host
	clone.Body = io.NopCloser(bytes.NewReader(body))
	return r.base.RoundTrip(clone)
}

func (r *recordingTransport) requests() []seenRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]seenRequest(nil), r.seen...)
}

type harness struct {
	t         *testing.T
	client    *Client
	ledger    *ai.Ledger
	clock     *testClock
	transport *recordingTransport
	logs      *bytes.Buffer
}

func newHarness(t *testing.T, handler http.HandlerFunc, options ...func(*Config)) *harness {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("test server address could not be parsed: %v", err)
	}
	clock := &testClock{now: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)}
	ledger, err := ai.OpenLedger(filepath.Join(t.TempDir(), "spend.json"), ai.BudgetConfig{MonthlyCapNanoUSD: 50_000_000}, clock)
	if err != nil {
		t.Fatalf("ledger could not be opened: %v", err)
	}
	transport := &recordingTransport{target: target, base: &http.Transport{}}
	logs := &bytes.Buffer{}
	retry := ai.RetryPolicy{MaxAttempts: 3, BaseDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond, Jitter: func() float64 { return 1 }}
	breaker := ai.BreakerConfig{FailureThreshold: 20, OpenFor: time.Minute}
	cfg := Config{
		APIKey:        ai.NewSecret(testKey),
		Ledger:        ledger,
		Transport:     transport,
		Clock:         clock,
		Logger:        slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		AllowDraft:    true,
		AllowDecision: true,
		Draft:         ModelConfig{MaxConcurrent: 2, CallTimeout: 2 * time.Second, Retry: retry, Breaker: breaker},
		Decision:      ModelConfig{MaxConcurrent: 4, CallTimeout: 2 * time.Second, Retry: retry, Breaker: breaker},
	}
	for _, option := range options {
		option(&cfg)
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("client could not be built: %v", err)
	}
	return &harness{t: t, client: client, ledger: ledger, clock: clock, transport: transport, logs: logs}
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

func draftRequest() ai.DraftRequest {
	return ai.DraftRequest{Method: "GET", Path: "/search", Description: "`q` is a required search text, 1-80 characters. `page` is an optional integer between 1 and 500."}
}

func classifyRequest(t *testing.T, value string) ai.ClassifyRequest {
	t.Helper()
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{"q"}, MaxRunes: 300})
	if err != nil {
		t.Fatalf("masker could not be built: %v", err)
	}
	masked, err := masker.Mask("q", value)
	if err != nil {
		t.Fatalf("masking failed: %v", err)
	}
	return ai.ClassifyRequest{
		Endpoint:  ai.EndpointContext{PolicyID: "product-search", Method: "GET", Path: "/search", Purpose: "Catalog search by product name"},
		Field:     ai.FieldContext{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Description: "Product name being searched for"},
		Value:     masked,
		Questions: ai.DefaultQuestions(),
	}
}

const sampleDraftContent = `{"parameters":[{"name":"q","location":"query","type":"string","required":true,"multi":false,"min_length":1,"max_length":80,"forbidden_content":["xss","sql_injection"],"positive_examples":["C++ book"],"negative_examples":["<script>alert(1)</script>"]},{"name":"page","location":"query","type":"integer","required":false,"multi":false,"min_number":1,"max_number":500,"forbidden_content":[],"positive_examples":["2"],"negative_examples":["abc"]}],"ambiguities":[]}`

func chatBody(content string, finish string) []byte {
	body, _ := json.Marshal(map[string]any{
		"id": "chatcmpl-test", "object": "chat.completion", "created": 1751673600, "model": "celeris-1",
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": content}, "finish_reason": finish}},
		"usage":   map[string]any{"prompt_tokens": 1024, "completion_tokens": 32, "total_tokens": 1056, "prompt_tokens_details": map[string]any{"cached_tokens": 768}},
	})
	return body
}

func decisionBody(answers map[string]any) []byte {
	body, _ := json.Marshal(map[string]any{"model": "celeris-1.1-decision", "answers": answers, "usage": map[string]any{"input_tokens": 122, "output_tokens": 0}})
	return body
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Request-Id", "req-test-123")
	w.Header().Set("Server-Timing", "processing;dur=31.669")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func errorBody(message, kind, code string) []byte {
	body, _ := json.Marshal(map[string]any{"error": map[string]any{"message": message, "type": kind, "code": code}})
	return body
}
