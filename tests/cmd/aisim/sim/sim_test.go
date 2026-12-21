package sim

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/celeris"
	"wafcore/internal/ai/local"
	"wafcore/internal/localpki"
)

const (
	providerHost  = "inference.celeris.ai"
	draftText     = "`q` is a required search text, 1-80 characters. `page` is an optional integer between 1 and 500."
	jsonMediaType = "application/json"
)

func testKey(fill string) string {
	return "ck-" + strings.Repeat(fill, 24)
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

func (c *fakeClock) longest() time.Duration {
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

type rig struct {
	t      *testing.T
	sim    *Sim
	server *httptest.Server
	pool   *x509.CertPool
	key    string
	plain  *http.Client
}

type caller struct {
	t      *testing.T
	client *celeris.Client
	ledger *ai.Ledger
	clock  *fakeClock
}

func newRig(t *testing.T) *rig {
	t.Helper()
	key := testKey("t")
	made, err := New(Options{Key: key})
	if err != nil {
		t.Fatalf("simulator could not be built: %v", err)
	}
	now := time.Now()
	authority, err := localpki.NewAuthority("aisim test root", now)
	if err != nil {
		t.Fatalf("test authority could not be created: %v", err)
	}
	leaf, err := authority.Issue(localpki.LeafSpec{CommonName: "aisim", DNSNames: []string{"aisim", providerHost}, Server: true}, now)
	if err != nil {
		t.Fatalf("test certificate could not be issued: %v", err)
	}
	pair, err := tls.X509KeyPair(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		t.Fatalf("test certificate could not be loaded: %v", err)
	}
	server := httptest.NewUnstartedServer(made.Handler())
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	server.EnableHTTP2 = true
	server.Config.ConnContext = made.ConnContext
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(authority.CertPEM)
	out := &rig{t: t, sim: made, server: server, pool: pool, key: key}
	out.plain = &http.Client{Timeout: 20 * time.Second, Transport: out.transport(false)}
	return out
}

func (r *rig) transport(disableHTTP2 bool) *http.Transport {
	transport := celeris.NewTransport(celeris.TransportConfig{DisableHTTP2: disableHTTP2})
	target := r.server.Listener.Addr().String()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != providerHost+":443" {
			return nil, errors.New("unexpected destination " + address)
		}
		return dialer.DialContext(ctx, network, target)
	}
	transport.TLSClientConfig.RootCAs = r.pool
	r.t.Cleanup(transport.CloseIdleConnections)
	return transport
}

func (r *rig) caller(options ...func(*celeris.Config)) *caller {
	r.t.Helper()
	clock := &fakeClock{now: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)}
	ledger, err := ai.OpenLedger(filepath.Join(r.t.TempDir(), "spend.json"), ai.BudgetConfig{MonthlyCapNanoUSD: 50_000_000}, clock)
	if err != nil {
		r.t.Fatalf("ledger could not be opened: %v", err)
	}
	retry := ai.RetryPolicy{MaxAttempts: 3, BaseDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond, Jitter: func() float64 { return 1 }}
	breaker := ai.BreakerConfig{FailureThreshold: 50, OpenFor: time.Minute}
	cfg := celeris.Config{
		APIKey:        ai.NewSecret(r.key),
		Ledger:        ledger,
		Transport:     r.transport(false),
		Clock:         clock,
		AllowDraft:    true,
		AllowDecision: true,
		Draft:         celeris.ModelConfig{MaxConcurrent: 2, CallTimeout: 10 * time.Second, Retry: retry, Breaker: breaker},
		Decision:      celeris.ModelConfig{MaxConcurrent: 4, CallTimeout: 10 * time.Second, Retry: retry, Breaker: breaker},
	}
	for _, option := range options {
		option(&cfg)
	}
	client, err := celeris.New(cfg)
	if err != nil {
		r.t.Fatalf("client could not be built: %v", err)
	}
	return &caller{t: r.t, client: client, ledger: ledger, clock: clock}
}

func (c *caller) used() int64 {
	c.t.Helper()
	snap, err := c.ledger.Snapshot()
	if err != nil {
		c.t.Fatalf("ledger could not be read: %v", err)
	}
	if snap.ReservedNanoUSD != 0 {
		c.t.Fatalf("no reserved amount should remain once the call finishes, got %d", snap.ReservedNanoUSD)
	}
	return snap.MonthUsedNanoUSD
}

func (c *caller) classify(value string, questions ...ai.Question) (ai.Classification, error) {
	c.t.Helper()
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{"q"}, MaxRunes: 300})
	if err != nil {
		c.t.Fatalf("masker could not be built: %v", err)
	}
	masked, err := masker.Mask("q", value)
	if err != nil {
		c.t.Fatalf("masking failed: %v", err)
	}
	if len(questions) == 0 {
		questions = ai.DefaultQuestions()
	}
	return c.client.Classifier().Classify(context.Background(), ai.ClassifyRequest{
		Endpoint:  ai.EndpointContext{PolicyID: "product-search", Method: "GET", Path: "/search", Purpose: "Catalog search by product name"},
		Field:     ai.FieldContext{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Description: "Product name being searched for"},
		Value:     masked,
		Questions: questions,
	})
}

func (c *caller) draft() (ai.DraftResult, error) {
	return c.client.Drafter().Draft(context.Background(), ai.DraftRequest{Method: "GET", Path: "/search", Description: draftText})
}

type reply struct {
	status int
	header http.Header
	body   []byte
}

func (r *rig) send(method, path string, headers map[string]string, body []byte) reply {
	r.t.Helper()
	req, err := http.NewRequest(method, "https://"+providerHost+path, bytes.NewReader(body))
	if err != nil {
		r.t.Fatalf("request could not be built: %v", err)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := r.plain.Do(req)
	if err != nil {
		r.t.Fatalf("request to %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		r.t.Fatalf("response from %s could not be read: %v", path, err)
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: data}
}

func (r *rig) authorized() map[string]string {
	return map[string]string{"Authorization": "Bearer " + r.key, "Content-Type": jsonMediaType}
}

func (r *rig) tryKnob(name string, input any) reply {
	r.t.Helper()
	var body []byte
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			r.t.Fatalf("knob body could not be encoded: %v", err)
		}
		body = encoded
	}
	return r.send(http.MethodPost, PathControl+name, map[string]string{"Content-Type": jsonMediaType}, body)
}

func (r *rig) knob(name string, input any) {
	r.t.Helper()
	if got := r.tryKnob(name, input); got.status != http.StatusOK {
		r.t.Fatalf("knob %s should be accepted, got %d %s", name, got.status, got.body)
	}
}

func (r *rig) stateBytes(query string) []byte {
	r.t.Helper()
	got := r.send(http.MethodGet, PathControl+"state"+query, nil, nil)
	if got.status != http.StatusOK {
		r.t.Fatalf("state should be readable, got %d %s", got.status, got.body)
	}
	return got.body
}

func (r *rig) state() State {
	r.t.Helper()
	var out State
	if err := json.Unmarshal(r.stateBytes(""), &out); err != nil {
		r.t.Fatalf("state should be JSON: %v", err)
	}
	return out
}

func (r *rig) waitOutcome(seq int64, outcome string) Record {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, record := range r.state().Requests {
			if record.Seq == seq && record.Outcome == outcome {
				return record
			}
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("record %d should reach outcome %s, state %s", seq, outcome, r.stateBytes(""))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func decisionBody(value string, questions map[string]any) []byte {
	if questions == nil {
		questions = map[string]any{"contradicts_field_use": map[string]any{"type": "noul", "instructions": "The value contradicts the documented use of the field."}}
	}
	body, _ := json.Marshal(map[string]any{
		"model":     ModelDecision,
		"state":     map[string]any{"endpoint": map[string]any{"method": "GET", "path": "/search"}, "field": map[string]any{"name": "q"}, "value": value},
		"questions": questions,
	})
	return body
}

func chatBody(model string, format any) []byte {
	user, _ := json.Marshal(map[string]string{"method": "GET", "path": "/search", "description": draftText})
	body := map[string]any{
		"model":      model,
		"max_tokens": 1500,
		"messages":   []any{map[string]string{"role": "system", "content": "Reply with JSON."}, map[string]string{"role": "user", "content": string(user)}},
	}
	if format != nil {
		body["response_format"] = format
	}
	encoded, _ := json.Marshal(body)
	return encoded
}

func schemaFormat(schema json.RawMessage) map[string]any {
	return map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "endpoint_policy_draft", "schema": schema}}
}

func tokensFor(bytes int) int64 {
	return int64((bytes + 3) / 4)
}

func errorCode(t *testing.T, body []byte) (string, string) {
	t.Helper()
	var envelope struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Code    string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.Error.Message == "" {
		t.Fatalf("error body should use the provider error shape, got %s", body)
	}
	return envelope.Error.Type, envelope.Error.Code
}

func TestDecisionScoresFollowTheDocumentedMarkerRule(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	price := celeris.DefaultSettings().Models[celeris.ModelDecision].Price
	cases := []struct {
		value string
		want  float64
	}{
		{"wireless headphones", ScoreBaseline},
		{"shoes " + MarkerHostile, ScoreHostile},
		{"bag " + MarkerUncertain, ScoreUncertain},
		{"lamp " + MarkerScore + "42", 0.42},
		{"desk " + MarkerScore + "100 " + MarkerHostile, 1},
		{"chair " + MarkerScore + "250", ScoreBaseline},
	}
	var cost, tokens int64
	for index, tc := range cases {
		result, err := c.classify(tc.value)
		if err != nil {
			t.Fatalf("classification of %q should succeed: %v", tc.value, err)
		}
		if got := result.Scores[ai.QuestionContradictsUse]; got != tc.want || len(result.Scores) != 1 {
			t.Fatalf("value %q should score %v, got %v", tc.value, tc.want, result.Scores)
		}
		usage := result.Usage
		if usage.Provider != celeris.ProviderName || usage.Model != ModelDecision || usage.Attempts != 1 || usage.OutputTokens != 0 || usage.InputTokens <= 0 {
			t.Fatalf("usage should describe one decision call, got %+v", usage)
		}
		if usage.RequestID != fmt.Sprintf("%s%d", RequestIDPrefix, index+1) || usage.ServerProcessing != ServerTimingMicros*time.Microsecond || usage.Latency <= 0 {
			t.Fatalf("request id and server timing should be read from the simulator headers, got %+v", usage)
		}
		if usage.CostNanoUSD != price.Cost(usage.InputTokens, 0, 0) || usage.CostNanoUSD <= 0 {
			t.Fatalf("cost should follow the configured price, got %+v", usage)
		}
		cost += usage.CostNanoUSD
		tokens += usage.InputTokens
	}
	if c.used() != cost {
		t.Fatalf("ledger should hold the summed cost %d, got %d", cost, c.used())
	}
	state := r.state()
	if state.Calls[EndpointDecision] != len(cases) || state.Calls[EndpointDraft] != 0 || state.Statuses[EndpointDecision][http.StatusOK] != len(cases) {
		t.Fatalf("counters should show %d answered decision calls, got calls %v statuses %v", len(cases), state.Calls, state.Statuses)
	}
	if state.Authorized != len(cases) || state.Unauthorized != 0 || state.Recorded != len(cases) || len(state.Requests) != len(cases) || state.KeyLeaks != 0 {
		t.Fatalf("every call should be authorized and recorded, got %+v", state)
	}
	if state.Tokens[EndpointDecision].InputTokens != tokens || state.Tokens[EndpointDecision].OutputTokens != 0 {
		t.Fatalf("token totals should match what the client was billed, want %d got %+v", tokens, state.Tokens)
	}
	for index, record := range state.Requests {
		if record.Seq != int64(index+1) || record.Endpoint != EndpointDecision || record.Method != http.MethodPost || record.Path != PathDecision || record.Host != providerHost {
			t.Fatalf("record %d should describe a decision call to the provider host, got %+v", index, record)
		}
		if record.Proto != "HTTP/2.0" || record.Status != http.StatusOK || record.Outcome != OutcomeAnswered || !record.KeyPresent || !record.KeyMatched {
			t.Fatalf("record %d should be an answered authorized HTTP/2 call, got %+v", index, record)
		}
		if record.Headers["Content-Type"] != jsonMediaType || record.Headers["User-Agent"] != "wafcore-ai/1" || record.Headers["X-Client-Trace-Id"] == "" {
			t.Fatalf("record %d should keep the selected headers, got %v", index, record.Headers)
		}
		if record.Usage.InputTokens != tokensFor(record.Bytes) || record.Bytes != len(record.Body) || record.Scores[ai.QuestionContradictsUse] != cases[index].want {
			t.Fatalf("record %d should carry the usage rule and the score, got %+v", index, record)
		}
		var body struct {
			Model string `json:"model"`
			State struct {
				Value string `json:"value"`
			} `json:"state"`
			Questions map[string]struct {
				Type string `json:"type"`
			} `json:"questions"`
		}
		if err := json.Unmarshal([]byte(record.Body), &body); err != nil {
			t.Fatalf("record %d body should be the JSON the client sent: %v", index, err)
		}
		if body.Model != ModelDecision || body.State.Value != cases[index].value || body.Questions[ai.QuestionContradictsUse].Type != "noul" {
			t.Fatalf("record %d body should carry the model, value and question, got %s", index, record.Body)
		}
	}
	if state.Rules.Hostile != MarkerHostile || state.Rules.HostileScore != ScoreHostile || state.Rules.ScorePrefix != MarkerScore || state.Rules.Baseline != ScoreBaseline || state.Rules.Reviewed == "" {
		t.Fatalf("state should document the scoring rule, got %+v", state.Rules)
	}
}

func TestOnlyTheFirstQuestionByNameReceivesTheMarkerScore(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	questions := []ai.Question{
		{Name: "zeta_second", Statement: "The value is written in an unexpected script."},
		{Name: "alpha_first", Statement: "The value contradicts the documented use of the field."},
	}
	result, err := c.classify("coat "+MarkerHostile, questions...)
	if err != nil {
		t.Fatalf("classification with two questions should succeed: %v", err)
	}
	if result.Scores["alpha_first"] != ScoreHostile || result.Scores["zeta_second"] != ScoreBaseline || len(result.Scores) != 2 {
		t.Fatalf("only the first question by name should receive the marker score, got %v", result.Scores)
	}
}

func TestDraftIsDerivedFromTheDescription(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	result, err := c.draft()
	if err != nil {
		t.Fatalf("draft call should succeed: %v", err)
	}
	expected, err := local.New().Draft(context.Background(), ai.DraftRequest{Method: "GET", Path: "/search", Description: draftText})
	if err != nil {
		t.Fatalf("local provider should accept the description: %v", err)
	}
	if !reflect.DeepEqual(result.Draft, expected.Draft) {
		t.Fatalf("draft should equal the deterministic local derivation\nwant %+v\ngot  %+v", expected.Draft, result.Draft)
	}
	if len(result.Draft.Parameters) != 2 {
		t.Fatalf("two parameters were expected, got %+v", result.Draft.Parameters)
	}
	first, second := result.Draft.Parameters[0], result.Draft.Parameters[1]
	if first.Name != "q" || first.Type != ai.TypeString || !first.Required || first.MinLength == nil || *first.MinLength != 1 || first.MaxLength == nil || *first.MaxLength != 80 {
		t.Fatalf("q should be a required string of 1 to 80 characters, got %+v", first)
	}
	if second.Name != "page" || second.Type != ai.TypeInteger || second.Required || second.MinNumber == nil || *second.MinNumber != 1 || second.MaxNumber == nil || *second.MaxNumber != 500 {
		t.Fatalf("page should be an optional integer between 1 and 500, got %+v", second)
	}
	content, err := json.Marshal(expected.Draft)
	if err != nil {
		t.Fatalf("expected draft could not be encoded: %v", err)
	}
	state := r.state()
	if len(state.Requests) != 1 || state.Calls[EndpointDraft] != 1 || state.Statuses[EndpointDraft][http.StatusOK] != 1 {
		t.Fatalf("one answered draft call should be recorded, got %+v", state)
	}
	record := state.Requests[0]
	usage := result.Usage
	if usage.Model != ModelDraft || usage.InputTokens != tokensFor(record.Bytes) || usage.OutputTokens != tokensFor(len(content)) || usage.CachedInputTokens != 0 || usage.Attempts != 1 {
		t.Fatalf("usage should follow the documented token rule, record bytes %d content bytes %d usage %+v", record.Bytes, len(content), usage)
	}
	price := celeris.DefaultSettings().Models[celeris.ModelDraft].Price
	if usage.CostNanoUSD != price.Cost(usage.InputTokens, 0, usage.OutputTokens) || c.used() != usage.CostNanoUSD || usage.CostNanoUSD <= 0 {
		t.Fatalf("cost should follow the configured price and reach the ledger, usage %+v ledger %d", usage, c.used())
	}
	if usage.RequestID != RequestIDPrefix+"1" || usage.ServerProcessing != ServerTimingMicros*time.Microsecond {
		t.Fatalf("request id and server timing should be read from the simulator headers, got %+v", usage)
	}
	if record.Endpoint != EndpointDraft || record.Path != PathDraft || record.Host != providerHost || record.Outcome != OutcomeAnswered || record.Usage.OutputTokens != usage.OutputTokens {
		t.Fatalf("record should describe the draft call, got %+v", record)
	}
	var body struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(record.Body), &body); err != nil || body.Model != ModelDraft || len(body.Messages) != 2 || !strings.Contains(body.Messages[1].Content, "optional integer") {
		t.Fatalf("recorded body should be the chat request the client sent, got %s", record.Body)
	}
	if state.Tokens[EndpointDraft].InputTokens != usage.InputTokens || state.Tokens[EndpointDraft].OutputTokens != usage.OutputTokens {
		t.Fatalf("token totals should match the billed usage, got %+v", state.Tokens)
	}
}

func TestUsageKnobOverridesTokenCounts(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	r.knob("usage", map[string]any{"endpoint": EndpointDraft, "input_tokens": 1024, "cached_tokens": 768, "output_tokens": 32})
	r.knob("usage", map[string]any{"endpoint": EndpointDecision, "input_tokens": 122})
	drafted, err := c.draft()
	if err != nil {
		t.Fatalf("draft call should succeed: %v", err)
	}
	if drafted.Usage.InputTokens != 1024 || drafted.Usage.CachedInputTokens != 768 || drafted.Usage.OutputTokens != 32 || drafted.Usage.CostNanoUSD != 88960 {
		t.Fatalf("draft usage should be the override with a cost of 88960 nano USD, got %+v", drafted.Usage)
	}
	classified, err := c.classify("shoes")
	if err != nil {
		t.Fatalf("decision call should succeed: %v", err)
	}
	if classified.Usage.InputTokens != 122 || classified.Usage.OutputTokens != 0 || classified.Usage.CostNanoUSD != 488 {
		t.Fatalf("decision usage should be the override with a cost of 488 nano USD, got %+v", classified.Usage)
	}
	if c.used() != 88960+488 {
		t.Fatalf("ledger should hold both overridden costs, got %d", c.used())
	}
	state := r.state()
	if state.Overrides[EndpointDraft].InputTokens == nil || *state.Overrides[EndpointDraft].InputTokens != 1024 || state.Tokens[EndpointDecision].InputTokens != 122 {
		t.Fatalf("state should show the overrides and totals, got overrides %+v tokens %+v", state.Overrides, state.Tokens)
	}
	r.knob("usage", map[string]any{"endpoint": EndpointDecision})
	again, err := c.classify("shoes")
	if err != nil {
		t.Fatalf("decision call after clearing the override should succeed: %v", err)
	}
	last := r.state().Requests[2]
	if again.Usage.InputTokens != tokensFor(last.Bytes) || again.Usage.InputTokens == 122 {
		t.Fatalf("clearing the override should restore the computed usage, got %+v for %d bytes", again.Usage, last.Bytes)
	}
	r.knob("usage", map[string]any{"endpoint": EndpointDraft, "cached_tokens": MaxTokenOverride})
	cached, err := c.draft()
	if err != nil || cached.Usage.CachedInputTokens != cached.Usage.InputTokens || cached.Usage.InputTokens == 1024 {
		t.Fatalf("a cached count above the computed input should be capped at the input, error %v usage %+v", err, cached.Usage)
	}
	for name, input := range map[string]map[string]any{
		"negative count":            {"endpoint": EndpointDraft, "input_tokens": -1},
		"cached above input":        {"endpoint": EndpointDraft, "input_tokens": 10, "cached_tokens": 11},
		"count above the limit":     {"input_tokens": MaxTokenOverride + 1},
		"endpoint that is not real": {"endpoint": "embedding", "input_tokens": 1},
	} {
		if got := r.tryKnob("usage", input); got.status != http.StatusBadRequest {
			t.Fatalf("%s: usage override should be refused, got %d %s", name, got.status, got.body)
		}
	}
}

func TestWrongKeyIsAnsweredWithUnauthorizedInProviderShape(t *testing.T) {
	r := newRig(t)
	wrong := testKey("w")
	c := r.caller(func(cfg *celeris.Config) { cfg.APIKey = ai.NewSecret(wrong) })
	_, err := c.classify("shoes")
	if !errors.Is(err, ai.ErrUnauthorized) {
		t.Fatalf("a wrong key should map to the unauthorized error, got %v", err)
	}
	var providerErr *ai.ProviderError
	if !errors.As(err, &providerErr) || providerErr.Status != http.StatusUnauthorized || providerErr.Code != "invalid_api_key" || providerErr.RequestID != RequestIDPrefix+"1" {
		t.Fatalf("status, code and request id should be carried in the error, got %+v", providerErr)
	}
	if !errors.Is(c.client.DecisionGuard().Halted(), ai.ErrUnauthorized) {
		t.Fatalf("decision guard should be halted after 401")
	}
	if _, err := c.classify("bag"); !errors.Is(err, ai.ErrUnauthorized) {
		t.Fatalf("a halted client should keep answering unauthorized, got %v", err)
	}
	if c.used() != 0 {
		t.Fatalf("401 should not record spending, got %d", c.used())
	}
	missing := r.send(http.MethodPost, PathDecision, map[string]string{"Content-Type": jsonMediaType}, decisionBody("shoes", nil))
	kind, code := errorCode(t, missing.body)
	if missing.status != http.StatusUnauthorized || kind != "authentication_error" || code != "invalid_api_key" || missing.header.Get("X-Request-Id") != RequestIDPrefix+"2" {
		t.Fatalf("a missing key should get 401 in the provider shape, got %d %s", missing.status, missing.body)
	}
	basic := r.send(http.MethodPost, PathDraft, map[string]string{"Authorization": "Basic " + r.key, "Content-Type": jsonMediaType}, chatBody(ModelDraft, schemaFormat(ai.DraftSchema())))
	if basic.status != http.StatusUnauthorized {
		t.Fatalf("the right key under another scheme should get 401, got %d", basic.status)
	}
	state := r.state()
	if state.Calls[EndpointDecision] != 2 || state.Calls[EndpointDraft] != 1 || state.Unauthorized != 3 || state.Authorized != 0 || state.Statuses[EndpointDecision][http.StatusUnauthorized] != 2 {
		t.Fatalf("the halted client should not have sent a second request, got calls %v unauthorized %d statuses %v", state.Calls, state.Unauthorized, state.Statuses)
	}
	first, second, third := state.Requests[0], state.Requests[1], state.Requests[2]
	if !first.KeyPresent || first.KeyMatched || first.Outcome != OutcomeUnauthorized || first.Status != http.StatusUnauthorized {
		t.Fatalf("the wrong key should be recorded as present but not matching, got %+v", first)
	}
	if second.KeyPresent || second.KeyMatched || !third.KeyPresent || third.KeyMatched {
		t.Fatalf("the missing key and the wrong scheme should be recorded as such, got %+v and %+v", second, third)
	}
	if raw := r.stateBytes(""); bytes.Contains(raw, []byte(wrong)) || bytes.Contains(raw, []byte(r.key)) {
		t.Fatalf("neither the wrong nor the right key may appear in the recorded data")
	}
}

func TestQueuedPaymentRequiredStopsTheClient(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	r.knob("fail", map[string]any{"status": http.StatusPaymentRequired})
	for range 2 {
		if _, err := c.draft(); !errors.Is(err, ai.ErrPaymentRequired) {
			t.Fatalf("402 should map to the credit error, got %v", err)
		}
	}
	if !errors.Is(c.client.DraftGuard().Halted(), ai.ErrPaymentRequired) || c.used() != 0 {
		t.Fatalf("402 should halt spending without a ledger entry, halted %v used %d", c.client.DraftGuard().Halted(), c.used())
	}
	state := r.state()
	if state.Calls[EndpointDraft] != 1 || state.Statuses[EndpointDraft][http.StatusPaymentRequired] != 1 || state.Pending.Fail != 0 {
		t.Fatalf("402 should not be retried and later calls should stop, got calls %v statuses %v pending %+v", state.Calls, state.Statuses, state.Pending)
	}
	if record := state.Requests[0]; record.Outcome != OutcomeFailed || record.Status != http.StatusPaymentRequired || !record.KeyMatched {
		t.Fatalf("the queued failure should be recorded, got %+v", record)
	}
	r.knob("fail", map[string]any{"status": http.StatusPaymentRequired})
	direct := r.send(http.MethodPost, PathDraft, r.authorized(), chatBody(ModelDraft, schemaFormat(ai.DraftSchema())))
	if _, code := errorCode(t, direct.body); direct.status != http.StatusPaymentRequired || code != "insufficient_quota" {
		t.Fatalf("402 should use the provider error shape, got %d %s", direct.status, direct.body)
	}
}

func TestRateLimitRetryAfterIsHonoured(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	r.knob("fail", map[string]any{"status": http.StatusTooManyRequests, "retry_after": 2, "endpoint": EndpointDecision})
	result, err := c.classify("shoes")
	if err != nil || result.Usage.Attempts != 2 {
		t.Fatalf("the second attempt should succeed after 429, error %v usage %+v", err, result.Usage)
	}
	if c.clock.longest() < 2*time.Second {
		t.Fatalf("the client should wait at least the Retry-After of 2 seconds, longest wait %s", c.clock.longest())
	}
	if c.used() != result.Usage.CostNanoUSD {
		t.Fatalf("an unbilled 429 should not reach the ledger, used %d cost %d", c.used(), result.Usage.CostNanoUSD)
	}
	state := r.state()
	if state.Statuses[EndpointDecision][http.StatusTooManyRequests] != 1 || state.Statuses[EndpointDecision][http.StatusOK] != 1 || state.Calls[EndpointDecision] != 2 {
		t.Fatalf("one 429 and one 200 were expected, got %v", state.Statuses)
	}
	r.knob("fail", map[string]any{"status": http.StatusTooManyRequests, "retry_after": "7", "count": 4})
	direct := r.send(http.MethodPost, PathDecision, r.authorized(), decisionBody("shoes", nil))
	if _, code := errorCode(t, direct.body); direct.status != http.StatusTooManyRequests || direct.header.Get("Retry-After") != "7" || code != "rate_limit_exceeded" {
		t.Fatalf("429 should carry Retry-After and the provider error shape, got %d %v %s", direct.status, direct.header, direct.body)
	}
	_, err = c.draft()
	var limited ai.ErrRateLimited
	if !errors.As(err, &limited) || limited.RetryAfter != 7*time.Second {
		t.Fatalf("the draft call should take a queued 429 with a 7 second Retry-After, got %v", err)
	}
	if r.state().Pending.Fail != 0 {
		t.Fatalf("the queue should be empty after four answers")
	}
	r.knob("fail", map[string]any{"status": http.StatusTooManyRequests})
	plain := r.send(http.MethodPost, PathDecision, r.authorized(), decisionBody("shoes", nil))
	if plain.header.Get("Retry-After") != "1" {
		t.Fatalf("429 without a configured wait should default to one second, got %q", plain.header.Get("Retry-After"))
	}
}

func TestServerErrorsAreRetriedUntilSuccess(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	r.knob("fail", map[string]any{"status": http.StatusInternalServerError, "endpoint": EndpointDraft})
	r.knob("fail", map[string]any{"status": http.StatusServiceUnavailable, "endpoint": EndpointDraft})
	result, err := c.draft()
	if err != nil || result.Usage.Attempts != 3 || len(result.Draft.Parameters) != 2 {
		t.Fatalf("the draft should recover on the third attempt, error %v usage %+v", err, result.Usage)
	}
	state := r.state()
	statuses := state.Statuses[EndpointDraft]
	if statuses[http.StatusInternalServerError] != 1 || statuses[http.StatusServiceUnavailable] != 1 || statuses[http.StatusOK] != 1 {
		t.Fatalf("500, 503 and 200 were expected in that order, got %v", statuses)
	}
	if state.Requests[0].Status != http.StatusInternalServerError || state.Requests[1].Status != http.StatusServiceUnavailable || state.Requests[2].Status != http.StatusOK {
		t.Fatalf("queued failures should be answered in the order they were queued, got %+v", state.Requests)
	}
	r.knob("fail", map[string]any{"status": http.StatusServiceUnavailable, "count": 3, "endpoint": EndpointDecision})
	_, err = c.classify("shoes")
	var providerErr *ai.ProviderError
	if !errors.Is(err, ai.ErrUnavailable) || !errors.As(err, &providerErr) || providerErr.Code != "service_unavailable" {
		t.Fatalf("a persistent 503 should end as unavailable with the provider code, got %v", err)
	}
	after := r.state()
	if after.Calls[EndpointDecision] != 3 || after.Pending.Fail != 0 {
		t.Fatalf("exactly three attempts were expected, got calls %v pending %+v", after.Calls, after.Pending)
	}
	if recovered, err := c.classify("shoes"); err != nil || recovered.Usage.Attempts != 1 {
		t.Fatalf("the simulator should answer again once the queue is empty, error %v", err)
	}
}

func TestDroppedConnectionIsUnavailableAndTheNextAttemptRecovers(t *testing.T) {
	for name, disableHTTP2 := range map[string]bool{"HTTP/2.0": false, "HTTP/1.1": true} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			transport := func(cfg *celeris.Config) { cfg.Transport = r.transport(disableHTTP2) }
			c := r.caller(transport)
			r.knob("drop", map[string]any{"count": 1})
			result, err := c.classify("shoes " + MarkerHostile)
			if err != nil || result.Usage.Attempts != 2 || result.Scores[ai.QuestionContradictsUse] != ScoreHostile {
				t.Fatalf("the retry after a dropped connection should succeed, error %v usage %+v", err, result.Usage)
			}
			state := r.state()
			if state.Dropped != 1 || state.Calls[EndpointDecision] != 2 || state.Pending.Drop != 0 {
				t.Fatalf("one dropped and one answered call were expected, got %+v", state)
			}
			dropped, answered := state.Requests[0], state.Requests[1]
			if dropped.Outcome != OutcomeDropped || dropped.Status != 0 || dropped.Proto != name || dropped.Bytes == 0 {
				t.Fatalf("the dropped call should be recorded without a status, got %+v", dropped)
			}
			if answered.Outcome != OutcomeAnswered || answered.Proto != name {
				t.Fatalf("the retry should be answered over %s, got %+v", name, answered)
			}
			single := r.caller(transport, func(cfg *celeris.Config) { cfg.Draft.Retry = ai.RetryPolicy{MaxAttempts: 1} })
			r.knob("drop", map[string]any{"endpoint": EndpointDraft})
			_, err = single.draft()
			var providerErr *ai.ProviderError
			if !errors.Is(err, ai.ErrUnavailable) || !errors.As(err, &providerErr) || !providerErr.ChargeUnknown || providerErr.Status != 0 {
				t.Fatalf("a dropped connection without a retry should be unavailable with an unknown charge, got %v", err)
			}
			if r.state().Dropped != 2 {
				t.Fatalf("the second drop should be counted")
			}
		})
	}
}

func TestDelayBeyondTheClientDeadlineIsUnavailable(t *testing.T) {
	r := newRig(t)
	c := r.caller(func(cfg *celeris.Config) {
		cfg.Decision.CallTimeout = 80 * time.Millisecond
		cfg.Decision.Retry = ai.RetryPolicy{MaxAttempts: 1}
	})
	r.knob("delay", map[string]any{"milliseconds": 2000, "endpoint": EndpointDecision})
	if got := r.state().Pending.DelayMS[EndpointDecision]; got != 2000 {
		t.Fatalf("state should show the configured delay, got %d", got)
	}
	started := time.Now()
	_, err := c.classify("shoes")
	if !errors.Is(err, ai.ErrUnavailable) {
		t.Fatalf("a delay beyond the deadline should be an unavailability error, got %v", err)
	}
	if elapsed := time.Since(started); elapsed > 1500*time.Millisecond {
		t.Fatalf("the call should be cut off at its deadline, took %s", elapsed)
	}
	snap, err := c.ledger.Snapshot()
	if err != nil || snap.Models[celeris.ModelDecision].UnreconciledRequests != 1 || snap.MonthUsedNanoUSD == 0 {
		t.Fatalf("a call with an unknown outcome should be recorded at the worst case, error %v snapshot %+v", err, snap)
	}
	gone := r.waitOutcome(1, OutcomeClientGone)
	if gone.Status != 0 || gone.Bytes == 0 {
		t.Fatalf("the abandoned call should be recorded without a status, got %+v", gone)
	}
	r.knob("delay", map[string]any{"milliseconds": 0})
	patient := r.caller()
	r.knob("delay", map[string]any{"milliseconds": 120, "count": 1})
	started = time.Now()
	result, err := patient.classify("shoes")
	if err != nil || time.Since(started) < 120*time.Millisecond || result.Usage.Latency < 120*time.Millisecond {
		t.Fatalf("a delay within the deadline should only slow the answer, error %v latency %s", err, result.Usage.Latency)
	}
	if got := r.state().Pending.DelayMS[EndpointDecision]; got != 0 {
		t.Fatalf("a counted delay should apply once, %d milliseconds are still pending", got)
	}
	if _, err := patient.classify("shoes"); err != nil {
		t.Fatalf("the call after a counted delay should be answered, got %v", err)
	}
	if got := r.tryKnob("delay", map[string]any{"milliseconds": MaxDelayMillis + 1}); got.status != http.StatusBadRequest {
		t.Fatalf("a delay above the limit should be refused, got %d", got.status)
	}
}

func TestMalformedAnswersAreRejectedByTheClients(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	cases := []struct {
		endpoint string
		kind     string
	}{
		{EndpointDecision, KindWrongShape},
		{EndpointDecision, KindOutOfRange},
		{EndpointDecision, KindMissingAnswers},
		{EndpointDecision, KindNotJSON},
		{EndpointDecision, KindMissingUsage},
		{EndpointDecision, KindWrongModel},
		{EndpointDraft, KindWrongShape},
		{EndpointDraft, KindSchemaInvalid},
		{EndpointDraft, KindNotJSON},
		{EndpointDraft, KindMissingUsage},
		{EndpointDraft, KindWrongModel},
		{EndpointDraft, KindTruncated},
	}
	call := func(endpoint string) error {
		if endpoint == EndpointDraft {
			_, err := c.draft()
			return err
		}
		_, err := c.classify("shoes")
		return err
	}
	for _, tc := range cases {
		name := tc.endpoint + "/" + tc.kind
		before := r.state()
		r.knob("malformed", map[string]any{"endpoint": tc.endpoint, "kind": tc.kind})
		err := call(tc.endpoint)
		if !errors.Is(err, ai.ErrInvalidResponse) {
			t.Fatalf("%s: the client should reject the answer as invalid, got %v", name, err)
		}
		after := r.state()
		if after.Calls[tc.endpoint] != before.Calls[tc.endpoint]+1 || after.Pending.Malformed != 0 {
			t.Fatalf("%s: an invalid answer should not be retried, calls before %v after %v", name, before.Calls, after.Calls)
		}
		record := after.Requests[len(after.Requests)-1]
		if record.Outcome != OutcomeMalformed || record.Status != http.StatusOK || record.Endpoint != tc.endpoint {
			t.Fatalf("%s: the malformed answer should be recorded with status 200, got %+v", name, record)
		}
		if err := call(tc.endpoint); err != nil {
			t.Fatalf("%s: the next call should be answered normally, got %v", name, err)
		}
	}
	refused := map[string]map[string]any{
		"draft kind on the decision endpoint": {"endpoint": EndpointDecision, "kind": KindSchemaInvalid},
		"decision kind on the draft endpoint": {"endpoint": EndpointDraft, "kind": KindOutOfRange},
		"decision kind on both endpoints":     {"kind": KindMissingAnswers},
		"kind that does not exist":            {"endpoint": EndpointDraft, "kind": "upside_down"},
		"missing kind":                        {"endpoint": EndpointDraft},
		"count above the limit":               {"endpoint": EndpointDraft, "kind": KindNotJSON, "count": MaxKnobCount + 1},
	}
	for name, input := range refused {
		if got := r.tryKnob("malformed", input); got.status != http.StatusBadRequest {
			t.Fatalf("%s: the knob should be refused, got %d %s", name, got.status, got.body)
		}
	}
	r.knob("malformed", map[string]any{"kind": KindNotJSON, "count": 2})
	if err := call(EndpointDraft); !errors.Is(err, ai.ErrInvalidResponse) {
		t.Fatalf("a kind shared by both endpoints should reach the draft call, got %v", err)
	}
	if err := call(EndpointDecision); !errors.Is(err, ai.ErrInvalidResponse) {
		t.Fatalf("a kind shared by both endpoints should reach the decision call, got %v", err)
	}
}

func TestRecordedDataNeverContainsTheKey(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	if _, err := c.classify("shoes " + MarkerHostile); err != nil {
		t.Fatalf("decision call should succeed: %v", err)
	}
	if _, err := c.draft(); err != nil {
		t.Fatalf("draft call should succeed: %v", err)
	}
	wrong := testKey("w")
	stranger := r.caller(func(cfg *celeris.Config) { cfg.APIKey = ai.NewSecret(wrong) })
	if _, err := stranger.classify("shoes"); !errors.Is(err, ai.ErrUnauthorized) {
		t.Fatalf("the wrong key should be refused, got %v", err)
	}
	visitor := "sid=" + strings.Repeat("v", 20)
	headers := r.authorized()
	headers["Cookie"] = visitor
	headers["X-Debug"] = "copy " + r.key
	headers["User-Agent"] = "agent " + r.key
	leaking := r.send(http.MethodPost, PathDecision+"?debug="+r.key, headers, decisionBody("echo "+r.key+" twice "+r.key, nil))
	if leaking.status != http.StatusOK {
		t.Fatalf("the leaking request is still a valid call, got %d %s", leaking.status, leaking.body)
	}
	raw := r.stateBytes("")
	for name, secret := range map[string]string{"expected key": r.key, "wrong key": wrong, "cookie value": visitor} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("the %s must never appear in the recorded data", name)
		}
	}
	if bytes.Contains(raw, []byte("Bearer ")) {
		t.Fatalf("no authorization value may appear in the recorded data")
	}
	state := r.state()
	if state.KeyLeaks != 1 || len(state.Requests) != 4 {
		t.Fatalf("exactly one request carried the key outside the authorization header, got %d of %d", state.KeyLeaks, len(state.Requests))
	}
	for _, clean := range state.Requests[:3] {
		if clean.KeyInBody || clean.KeyInHeaders || strings.Contains(clean.Body, RedactedKey) {
			t.Fatalf("calls made by the real client should carry the key only as the credential, got %+v", clean)
		}
		if _, stored := clean.Headers["Authorization"]; stored {
			t.Fatalf("the authorization header value must not be stored")
		}
	}
	leak := state.Requests[3]
	if !leak.KeyInBody || !leak.KeyInHeaders || !leak.KeyMatched || strings.Count(leak.Body, RedactedKey) != 2 || leak.Bytes == len(leak.Body) {
		t.Fatalf("the leaking request should be flagged and redacted, got %+v", leak)
	}
	if leak.Query != "debug="+RedactedKey || leak.Headers["User-Agent"] != "agent "+RedactedKey {
		t.Fatalf("the key should be redacted from the query and stored header values, got %+v", leak)
	}
	names := strings.Join(leak.HeaderNames, ",")
	if !strings.Contains(names, "Authorization") || !strings.Contains(names, "Cookie") || !strings.Contains(names, "X-Debug") {
		t.Fatalf("header names should be recorded so that tests can see a cookie was sent, got %v", leak.HeaderNames)
	}
	if _, stored := leak.Headers["Cookie"]; stored {
		t.Fatalf("the cookie value must not be stored")
	}
	if _, stored := leak.Headers["X-Debug"]; stored {
		t.Fatalf("headers outside the selected list must not be stored")
	}
	printed := fmt.Sprintf("%v %+v %#v %s", r.sim, r.sim, r.sim, r.sim)
	direct, err := json.Marshal(r.sim.State(-1))
	if err != nil || strings.Contains(printed, r.key) || bytes.Contains(direct, []byte(r.key)) {
		t.Fatalf("printing the simulator or its state must not reveal the key, error %v", err)
	}
}

func TestMaskedReviewKeepsCredentialsCookiesAndAddressesAwayFromTheProvider(t *testing.T) {
	r := newRig(t)
	c := r.caller()
	credential := "sk-" + strings.Repeat("Ab1", 10)
	visitor := strings.Repeat("c", 12) + "42"
	address := strings.Join([]string{"203", "0", "113", "77"}, ".")
	value := "red shoes password=" + credential + " Cookie: sid=" + visitor + " from " + address + " " + MarkerHostile
	result, err := c.classify(value)
	if err != nil || result.Scores[ai.QuestionContradictsUse] != ScoreBaseline {
		t.Fatalf("the cookie rule of the masker removes the rest of the line together with the marker, error %v scores %v", err, result.Scores)
	}
	raw := r.stateBytes("")
	for name, secret := range map[string]string{"credential": credential, "cookie value": visitor, "client address": address, "provider key": r.key} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("the %s reached the provider: %s", name, raw)
		}
	}
	record := r.state().Requests[0]
	if !strings.Contains(record.Body, "red shoes") || !strings.Contains(record.Body, "[redacted:") {
		t.Fatalf("the recorded body should hold the masked excerpt, got %s", record.Body)
	}
	if names := strings.Join(record.HeaderNames, ","); strings.Contains(names, "Cookie") || strings.Contains(names, "X-Forwarded-For") {
		t.Fatalf("the client should send neither cookies nor forwarded addresses, got %v", record.HeaderNames)
	}
}

func TestRequestBodiesOverOneMebibyteAreRefused(t *testing.T) {
	r := newRig(t)
	frame := len(decisionBody("", nil))
	exact := decisionBody(strings.Repeat("a", MaxBodyBytes-frame), nil)
	if len(exact) != MaxBodyBytes {
		t.Fatalf("test body should be exactly at the limit, got %d", len(exact))
	}
	if got := r.send(http.MethodPost, PathDecision, r.authorized(), exact); got.status != http.StatusOK {
		t.Fatalf("a body of exactly one mebibyte should be accepted, got %d %s", got.status, got.body)
	}
	over := decisionBody(strings.Repeat("a", MaxBodyBytes-frame+1), nil)
	got := r.send(http.MethodPost, PathDecision, r.authorized(), over)
	if _, code := errorCode(t, got.body); got.status != http.StatusRequestEntityTooLarge || code != "payload_too_large" {
		t.Fatalf("a body over one mebibyte should be refused with 413, got %d %s", got.status, got.body)
	}
	state := r.state()
	if len(state.Requests) != 2 || state.Statuses[EndpointDecision][http.StatusRequestEntityTooLarge] != 1 {
		t.Fatalf("both calls should be counted, got %+v", state.Statuses)
	}
	refused := state.Requests[1]
	if refused.Outcome != OutcomeTooLarge || refused.Body != "" || refused.Bytes <= MaxBodyBytes || state.RecordedSize != MaxBodyBytes {
		t.Fatalf("an oversized body should be counted but not stored, got outcome %s bytes %d stored %d", refused.Outcome, refused.Bytes, state.RecordedSize)
	}
}

func TestRecordKeepsAtMostFiveHundredEntries(t *testing.T) {
	r := newRig(t)
	total := MaxRecords + 10
	for index := range total {
		got := r.send(http.MethodPost, PathDecision, map[string]string{"Content-Type": jsonMediaType}, decisionBody(fmt.Sprintf("item %d", index), nil))
		if got.status != http.StatusUnauthorized {
			t.Fatalf("request %d should be answered with 401, got %d", index, got.status)
		}
	}
	state := r.state()
	if state.Recorded != MaxRecords || len(state.Requests) != MaxRecords || state.Discarded != 10 || state.Calls[EndpointDecision] != total {
		t.Fatalf("the record should keep the newest %d entries, got recorded %d discarded %d calls %v", MaxRecords, state.Recorded, state.Discarded, state.Calls)
	}
	if state.Requests[0].Seq != 11 || state.Requests[MaxRecords-1].Seq != int64(total) || !strings.Contains(state.Requests[MaxRecords-1].Body, fmt.Sprintf("item %d", total-1)) {
		t.Fatalf("the oldest entries should be discarded first, got first %d last %d", state.Requests[0].Seq, state.Requests[MaxRecords-1].Seq)
	}
	var tail State
	if err := json.Unmarshal(r.stateBytes("?last=3"), &tail); err != nil || len(tail.Requests) != 3 || tail.Requests[2].Seq != int64(total) || tail.Recorded != MaxRecords {
		t.Fatalf("last=3 should return the three newest entries, error %v got %d", err, len(tail.Requests))
	}
	var none State
	if err := json.Unmarshal(r.stateBytes("?last=0"), &none); err != nil || len(none.Requests) != 0 || none.Calls[EndpointDecision] != total {
		t.Fatalf("last=0 should return counters only, error %v got %d", err, len(none.Requests))
	}
	if got := r.send(http.MethodGet, PathControl+"state?last=many", nil, nil); got.status != http.StatusBadRequest {
		t.Fatalf("a last value that is not a number should be refused, got %d", got.status)
	}
}

func TestRecordedBytesAreBounded(t *testing.T) {
	r := newRig(t)
	frame := len(decisionBody("", nil))
	large := decisionBody(strings.Repeat("b", MaxBodyBytes-frame), nil)
	total := MaxRecordedBytes/MaxBodyBytes + 3
	for index := range total {
		if got := r.send(http.MethodPost, PathDecision, r.authorized(), large); got.status != http.StatusOK {
			t.Fatalf("large request %d should be answered, got %d", index, got.status)
		}
	}
	state := r.state()
	if state.RecordedSize > MaxRecordedBytes || state.Discarded != 3 || state.Recorded != total-3 || state.Requests[0].Seq != 4 {
		t.Fatalf("stored bodies should stay within %d bytes, got %d bytes, %d recorded, %d discarded", MaxRecordedBytes, state.RecordedSize, state.Recorded, state.Discarded)
	}
}

func TestControlSurfaceAcceptsOnlyKnownKnobs(t *testing.T) {
	r := newRig(t)
	health := r.send(http.MethodGet, PathHealth, nil, nil)
	if health.status != http.StatusOK || !bytes.Contains(health.body, []byte(`"ok"`)) {
		t.Fatalf("health endpoint should answer ok, got %d %s", health.status, health.body)
	}
	if got := r.tryKnob("rewind", nil); got.status != http.StatusNotImplemented || !bytes.Contains(got.body, []byte("KNOB_NOT_SUPPORTED")) {
		t.Fatalf("an unknown knob should be refused with 501, got %d %s", got.status, got.body)
	}
	if got := r.send(http.MethodGet, "/__sim/other/state", nil, nil); got.status != http.StatusNotFound || !bytes.Contains(got.body, []byte("NOT_FOUND")) {
		t.Fatalf("another simulator namespace should be 404, got %d %s", got.status, got.body)
	}
	for name, input := range map[string]map[string]any{
		"status outside the list": {"status": http.StatusTeapot},
		"missing status":          {"count": 2},
		"unknown field":           {"status": http.StatusServiceUnavailable, "times": 2},
		"count above the limit":   {"status": http.StatusServiceUnavailable, "count": MaxKnobCount + 1},
		"negative count":          {"status": http.StatusServiceUnavailable, "count": -1},
		"negative wait":           {"status": http.StatusTooManyRequests, "retry_after": -3},
		"wait that is not digits": {"status": http.StatusTooManyRequests, "retry_after": "soon"},
		"unknown endpoint":        {"status": http.StatusServiceUnavailable, "endpoint": "embedding"},
	} {
		if got := r.tryKnob("fail", input); got.status != http.StatusBadRequest || !bytes.Contains(got.body, []byte("BODY_INVALID")) {
			t.Fatalf("%s: the fail knob should be refused, got %d %s", name, got.status, got.body)
		}
	}
	if got := r.send(http.MethodPost, PathControl+"fail", nil, []byte(`{"status":503} trailing`)); got.status != http.StatusBadRequest {
		t.Fatalf("trailing data after the knob body should be refused, got %d", got.status)
	}
	if got := r.send(http.MethodPost, PathControl+"fail?status=503&count=2&endpoint=draft", nil, nil); got.status != http.StatusOK {
		t.Fatalf("the fail knob should accept query parameters, got %d %s", got.status, got.body)
	}
	if got := r.send(http.MethodPost, PathControl+"fail?status=503&times=2", nil, nil); got.status != http.StatusBadRequest {
		t.Fatalf("an unknown query parameter should be refused, got %d", got.status)
	}
	for name, path := range map[string]string{
		"repeated query parameter":  "fail?status=503&status=500",
		"status that is not digits": "fail?status=busy",
		"drop on an unknown model":  "drop?endpoint=embedding",
		"delay on an unknown model": "delay?milliseconds=5&endpoint=embedding",
		"kind on an unknown model":  "malformed?kind=not_json&endpoint=embedding",
	} {
		if got := r.send(http.MethodPost, PathControl+path, nil, nil); got.status != http.StatusBadRequest {
			t.Fatalf("%s: the knob should be refused, got %d %s", name, got.status, got.body)
		}
	}
	if got := r.tryKnob("fail", map[string]any{"status": http.StatusTooManyRequests, "retry_after": true}); got.status != http.StatusBadRequest {
		t.Fatalf("a wait that is neither text nor a number should be refused, got %d", got.status)
	}
	padded := append(bytes.Repeat([]byte(" "), 9000), []byte(`{"status":503}`)...)
	if got := r.send(http.MethodPost, PathControl+"fail", nil, padded); got.status != http.StatusBadRequest {
		t.Fatalf("an oversized knob body should be refused, got %d", got.status)
	}
	r.knob("drop", map[string]any{"count": 4, "endpoint": EndpointDecision})
	r.knob("malformed", map[string]any{"kind": KindNotJSON, "count": 5})
	r.knob("delay", map[string]any{"milliseconds": 15})
	r.knob("usage", map[string]any{"input_tokens": 9})
	unknown := r.send(http.MethodPost, "/celeris-2/v1/chat/completions", r.authorized(), chatBody(ModelDraft, schemaFormat(ai.DraftSchema())))
	if _, code := errorCode(t, unknown.body); unknown.status != http.StatusNotFound || code != "not_found" {
		t.Fatalf("an unknown model path should be 404 in the provider shape, got %d %s", unknown.status, unknown.body)
	}
	state := r.state()
	if state.Pending.Fail != 2 || state.Pending.Drop != 4 || state.Pending.Malformed != 5 || state.Pending.DelayMS[EndpointDraft] != 15 || state.Pending.DelayMS[EndpointDecision] != 15 {
		t.Fatalf("state should show what is queued, got %+v", state.Pending)
	}
	if state.Calls[EndpointOther] != 1 || state.Statuses[EndpointOther][http.StatusNotFound] != 1 || len(state.Overrides) != 2 {
		t.Fatalf("the unknown path should be counted apart, got calls %v overrides %v", state.Calls, state.Overrides)
	}
	r.knob("reset", nil)
	cleared := r.state()
	if cleared.Pending.Fail != 0 || cleared.Pending.Drop != 0 || cleared.Pending.Malformed != 0 || len(cleared.Pending.DelayMS) != 0 || len(cleared.Overrides) != 0 {
		t.Fatalf("reset should clear every knob, got %+v", cleared)
	}
	if len(cleared.Requests) != 0 || cleared.Recorded != 0 || cleared.Calls[EndpointOther] != 0 || len(cleared.Statuses[EndpointOther]) != 0 {
		t.Fatalf("reset should clear counters and records, got %+v", cleared)
	}
	c := r.caller()
	result, err := c.classify("shoes")
	if err != nil || result.Usage.RequestID != RequestIDPrefix+"1" {
		t.Fatalf("request ids should restart after a reset, error %v id %q", err, result.Usage.RequestID)
	}
}

func TestRequestsThatBreakTheWireContractAreRefused(t *testing.T) {
	r := newRig(t)
	schema := schemaFormat(ai.DraftSchema())
	noul := func(kind, instructions string) map[string]any {
		return map[string]any{"q1": map[string]any{"type": kind, "instructions": instructions}}
	}
	withoutState, _ := json.Marshal(map[string]any{"model": ModelDecision, "questions": noul("noul", "Is it odd?")})
	crowd := map[string]any{}
	for index := range MaxQuestions + 1 {
		crowd[fmt.Sprintf("q%d", index)] = map[string]any{"type": "noul", "instructions": "Is it odd?"}
	}
	streaming, _ := json.Marshal(map[string]any{"model": ModelDraft, "stream": true, "response_format": schema, "messages": []any{map[string]string{"role": "user", "content": "x"}}})
	noUser, _ := json.Marshal(map[string]any{"model": ModelDraft, "response_format": schema, "messages": []any{map[string]string{"role": "system", "content": "x"}}})
	cases := []struct {
		name    string
		method  string
		path    string
		media   string
		body    []byte
		status  int
		code    string
		problem string
	}{
		{"read on the decision path", http.MethodGet, PathDecision, jsonMediaType, nil, http.StatusMethodNotAllowed, "method_not_allowed", ""},
		{"form encoded decision", http.MethodPost, PathDecision, "application/x-www-form-urlencoded", decisionBody("shoes", nil), http.StatusUnsupportedMediaType, "unsupported_media_type", ""},
		{"decision body that is not JSON", http.MethodPost, PathDecision, jsonMediaType, []byte("value=shoes"), http.StatusUnprocessableEntity, "", "body"},
		{"draft model on the decision path", http.MethodPost, PathDecision, jsonMediaType, bytes.Replace(decisionBody("shoes", nil), []byte(ModelDecision), []byte(ModelDraft), 1), http.StatusUnprocessableEntity, "", "model"},
		{"decision without state", http.MethodPost, PathDecision, jsonMediaType, withoutState, http.StatusUnprocessableEntity, "", "state"},
		{"decision without questions", http.MethodPost, PathDecision, jsonMediaType, decisionBody("shoes", map[string]any{}), http.StatusUnprocessableEntity, "", "questions"},
		{"question of another type", http.MethodPost, PathDecision, jsonMediaType, decisionBody("shoes", noul("choice", "Is it odd?")), http.StatusUnprocessableEntity, "", "type"},
		{"question without instructions", http.MethodPost, PathDecision, jsonMediaType, decisionBody("shoes", noul("noul", "")), http.StatusUnprocessableEntity, "", "instructions"},
		{"too many questions", http.MethodPost, PathDecision, jsonMediaType, decisionBody("shoes", crowd), http.StatusUnprocessableEntity, "", "questions"},
		{"draft body that is not JSON", http.MethodPost, PathDraft, jsonMediaType, []byte("<draft/>"), http.StatusBadRequest, "invalid_request", ""},
		{"decision model on the draft path", http.MethodPost, PathDraft, jsonMediaType, chatBody(ModelDecision, schema), http.StatusBadRequest, "invalid_request", ""},
		{"draft without a response format", http.MethodPost, PathDraft, jsonMediaType, chatBody(ModelDraft, nil), http.StatusBadRequest, "invalid_request", ""},
		{"draft with a plain JSON format", http.MethodPost, PathDraft, jsonMediaType, chatBody(ModelDraft, map[string]any{"type": "json_object"}), http.StatusBadRequest, "invalid_request", ""},
		{"draft with another schema", http.MethodPost, PathDraft, jsonMediaType, chatBody(ModelDraft, schemaFormat(json.RawMessage(`{"type":"object"}`))), http.StatusBadRequest, "invalid_request", ""},
		{"streamed draft", http.MethodPost, PathDraft, jsonMediaType, streaming, http.StatusBadRequest, "invalid_request", ""},
		{"draft without a user message", http.MethodPost, PathDraft, jsonMediaType, noUser, http.StatusBadRequest, "invalid_request", ""},
	}
	for _, tc := range cases {
		got := r.send(tc.method, tc.path, map[string]string{"Authorization": "Bearer " + r.key, "Content-Type": tc.media}, tc.body)
		if got.status != tc.status {
			t.Fatalf("%s: status %d was expected, got %d %s", tc.name, tc.status, got.status, got.body)
		}
		if tc.code != "" {
			if _, code := errorCode(t, got.body); code != tc.code {
				t.Fatalf("%s: code %s was expected, got %s", tc.name, tc.code, got.body)
			}
			continue
		}
		var problem struct {
			Detail []struct {
				Loc []any  `json:"loc"`
				Msg string `json:"msg"`
			} `json:"detail"`
		}
		if err := json.Unmarshal(got.body, &problem); err != nil || len(problem.Detail) != 1 || problem.Detail[0].Msg == "" || !strings.Contains(fmt.Sprint(problem.Detail[0].Loc), tc.problem) {
			t.Fatalf("%s: a validation detail naming %s was expected, got %s", tc.name, tc.problem, got.body)
		}
	}
	state := r.state()
	if len(state.Requests) != len(cases) || state.Authorized != len(cases) {
		t.Fatalf("every refused call should be recorded, got %d of %d", len(state.Requests), len(cases))
	}
	for index, record := range state.Requests {
		if record.Outcome != OutcomeRefused || record.Status != cases[index].status {
			t.Fatalf("%s: the refusal should be recorded, got %+v", cases[index].name, record)
		}
	}
	c := r.caller()
	_, err := c.client.Drafter().Draft(context.Background(), ai.DraftRequest{Method: "GET", Path: "/search", Description: "free text without any named parameter"})
	if err != nil {
		t.Fatalf("a description without parameters is still a valid draft request: %v", err)
	}
}

func TestKnobQueuesAreBounded(t *testing.T) {
	r := newRig(t)
	for name, input := range map[string]map[string]any{
		"fail":      {"status": http.StatusServiceUnavailable},
		"drop":      {},
		"malformed": {"kind": KindNotJSON},
	} {
		for index := range MaxQueuedSteps {
			if got := r.tryKnob(name, input); got.status != http.StatusOK {
				t.Fatalf("%s: entry %d should be queued, got %d %s", name, index, got.status, got.body)
			}
		}
		if got := r.tryKnob(name, input); got.status != http.StatusBadRequest {
			t.Fatalf("%s: the queue should hold at most %d entries, got %d", name, MaxQueuedSteps, got.status)
		}
	}
	state := r.state()
	if state.Pending.Fail != MaxQueuedSteps || state.Pending.Drop != MaxQueuedSteps || state.Pending.Malformed != MaxQueuedSteps {
		t.Fatalf("each queue should be full, got %+v", state.Pending)
	}
}

func TestEveryQueuedStatusUsesTheProviderErrorShape(t *testing.T) {
	r := newRig(t)
	for _, status := range failStatuses {
		r.knob("fail", map[string]any{"status": status, "endpoint": EndpointDraft})
		spared := r.send(http.MethodPost, PathDecision, r.authorized(), decisionBody("shoes", nil))
		if spared.status != http.StatusOK || r.state().Pending.Fail != 1 {
			t.Fatalf("status %d queued for the draft endpoint should not reach the decision endpoint, got %d", status, spared.status)
		}
		got := r.send(http.MethodPost, PathDraft, r.authorized(), chatBody(ModelDraft, schemaFormat(ai.DraftSchema())))
		if got.status != status || got.header.Get("Server-Timing") != ServerTiming || !strings.HasPrefix(got.header.Get("X-Request-Id"), RequestIDPrefix) {
			t.Fatalf("status %d should be answered with the provider headers, got %d %v", status, got.status, got.header)
		}
		if wait := got.header.Get("Retry-After"); (wait != "") != (status == http.StatusTooManyRequests) {
			t.Fatalf("status %d: Retry-After should accompany 429 only, got %q", status, wait)
		}
		if status == http.StatusUnprocessableEntity {
			if !bytes.Contains(got.body, []byte(`"detail"`)) || !bytes.Contains(got.body, []byte(`"loc"`)) {
				t.Fatalf("422 should carry a validation detail list, got %s", got.body)
			}
			continue
		}
		if kind, code := errorCode(t, got.body); kind == "" || code == "" {
			t.Fatalf("status %d should carry a type and a code, got %s", status, got.body)
		}
	}
	r.knob("fail", map[string]any{"status": http.StatusServiceUnavailable, "retry_after": 4})
	if got := r.send(http.MethodPost, PathDecision, r.authorized(), decisionBody("shoes", nil)); got.header.Get("Retry-After") != "4" {
		t.Fatalf("a configured wait should be sent with 503 as well, got %q", got.header.Get("Retry-After"))
	}
}

func TestDropWorksWithoutTheConnectionHook(t *testing.T) {
	for name, enableHTTP2 := range map[string]bool{"HTTP/1.1": false, "HTTP/2.0": true} {
		t.Run(name, func(t *testing.T) {
			key := testKey("h")
			made, err := New(Options{Key: key})
			if err != nil {
				t.Fatalf("simulator could not be built: %v", err)
			}
			server := httptest.NewUnstartedServer(made.Handler())
			server.EnableHTTP2 = enableHTTP2
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.StartTLS()
			t.Cleanup(server.Close)
			if err := made.Drop("", 1); err != nil {
				t.Fatalf("drop should be queued: %v", err)
			}
			post := func() (*http.Response, error) {
				req, err := http.NewRequest(http.MethodPost, server.URL+PathDecision, bytes.NewReader(decisionBody("shoes", nil)))
				if err != nil {
					t.Fatalf("request could not be built: %v", err)
				}
				req.Header.Set("Authorization", "Bearer "+key)
				req.Header.Set("Content-Type", jsonMediaType)
				return server.Client().Do(req)
			}
			if resp, err := post(); err == nil {
				resp.Body.Close()
				t.Fatalf("a dropped call should end without an answer, got status %d", resp.StatusCode)
			}
			resp, err := post()
			if err != nil {
				t.Fatalf("the call after the drop should be answered: %v", err)
			}
			resp.Body.Close()
			state := made.State(-1)
			if resp.StatusCode != http.StatusOK || state.Dropped != 1 || state.Requests[0].Outcome != OutcomeDropped || state.Requests[0].Proto != name || state.Requests[1].Outcome != OutcomeAnswered {
				t.Fatalf("one dropped and one answered call were expected over %s, got status %d state %+v", name, resp.StatusCode, state)
			}
		})
	}
}

func TestAbandonedUploadIsRecordedAsClientGone(t *testing.T) {
	r := newRig(t)
	conn, err := tls.Dial("tcp", r.server.Listener.Addr().String(), &tls.Config{RootCAs: r.pool, ServerName: providerHost, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("simulator could not be reached: %v", err)
	}
	head := "POST " + PathDecision + " HTTP/1.1\r\nHost: " + providerHost + "\r\nAuthorization: Bearer " + r.key + "\r\nContent-Type: " + jsonMediaType + "\r\nContent-Length: 400\r\n\r\n{\"model\":"
	if _, err := conn.Write([]byte(head)); err != nil {
		t.Fatalf("partial request could not be written: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("connection could not be closed: %v", err)
	}
	gone := r.waitOutcome(1, OutcomeClientGone)
	if gone.Status != 0 || gone.Body != "" || !gone.KeyMatched {
		t.Fatalf("an upload that stops midway should be recorded without a body or status, got %+v", gone)
	}
}

func TestStoredTextIsBounded(t *testing.T) {
	r := newRig(t)
	headers := r.authorized()
	headers["User-Agent"] = "a" + strings.Repeat("\u00e9", 400)
	got := r.send(http.MethodPost, PathDecision+"?note="+strings.Repeat("n", 3000), headers, decisionBody("shoes", nil))
	if got.status != http.StatusOK {
		t.Fatalf("a call with a long query should still be answered, got %d %s", got.status, got.body)
	}
	record := r.state().Requests[0]
	if len(record.Query) != maxTextBytes || len(record.Headers["User-Agent"]) != maxTextBytes-1 || !strings.HasSuffix(record.Headers["User-Agent"], "\u00e9") {
		t.Fatalf("stored query and header text should be cut at %d bytes on a character boundary, got %d and %d", maxTextBytes, len(record.Query), len(record.Headers["User-Agent"]))
	}
}

func TestSimulatorRequiresAKey(t *testing.T) {
	for name, key := range map[string]string{"empty": "", "with a space": "ck " + strings.Repeat("s", 12), "with a line break": "ck-" + strings.Repeat("n", 12) + "\n", "too long": strings.Repeat("k", 257)} {
		if _, err := New(Options{Key: key}); err == nil {
			t.Fatalf("a key that is %s should be refused", name)
		} else if key != "" && strings.Contains(err.Error(), strings.TrimSpace(key)) {
			t.Fatalf("the error for a key that is %s must not repeat the key", name)
		}
	}
}

func TestDirectKnobsMatchTheControlSurface(t *testing.T) {
	made, err := New(Options{Key: testKey("d")})
	if err != nil {
		t.Fatalf("simulator could not be built: %v", err)
	}
	if err := made.Fail(EndpointDraft, http.StatusServiceUnavailable, "", 2); err != nil {
		t.Fatalf("a supported failure should be queued: %v", err)
	}
	if err := made.Fail("", http.StatusTeapot, "", 1); !errors.Is(err, ErrInput) {
		t.Fatalf("a status outside the list should be refused, got %v", err)
	}
	if err := made.Drop(EndpointDecision, 3); err != nil {
		t.Fatalf("drops should be queued: %v", err)
	}
	if err := made.Delay("", 25, 0); err != nil {
		t.Fatalf("delay should be set: %v", err)
	}
	if err := made.Malformed(EndpointDecision, KindOutOfRange, 1); err != nil {
		t.Fatalf("malformed answers should be queued: %v", err)
	}
	limit := int64(7)
	if err := made.Usage(EndpointDecision, TokenOverride{InputTokens: &limit}); err != nil {
		t.Fatalf("usage override should be set: %v", err)
	}
	state := made.State(-1)
	if state.Pending.Fail != 2 || state.Pending.Drop != 3 || state.Pending.Malformed != 1 || state.Pending.DelayMS[EndpointDraft] != 25 || *state.Overrides[EndpointDecision].InputTokens != 7 {
		t.Fatalf("direct knobs should be visible in the state, got %+v", state)
	}
	made.Reset()
	if cleared := made.State(-1); cleared.Pending.Fail != 0 || cleared.Pending.Drop != 0 || len(cleared.Overrides) != 0 {
		t.Fatalf("reset should clear direct knobs, got %+v", cleared)
	}
}
