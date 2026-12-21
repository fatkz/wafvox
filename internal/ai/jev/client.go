package jev

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"wafcore/internal/ai"
)

const (
	apiHost            = "api.typesafe.ai"
	endpointURL        = "https://" + apiHost + "/v1/systemone"
	userAgent          = "wafcore-ai/1"
	requestIDHeader    = "X-Typesafe-Request-Id"
	maxResponseBytes   = 1 << 20
	maxRetryAfter      = 60 * time.Second
	minRetryAfter      = 100 * time.Millisecond
	defaultRetryAfter  = time.Second
	maxErrorDetailRune = 200
)

var (
	ErrNotConfigured = errors.New("the jev provider is not configured: " + KeyVariable + " is not set")

	reKeyShape  = regexp.MustCompile(`^[\x21-\x7e]{8,512}$`)
	reErrorCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

type Config struct {
	APIKey        ai.Secret
	Ledger        *ai.Ledger
	Settings      Settings
	Transport     http.RoundTripper
	Clock         ai.Clock
	Logger        *slog.Logger
	Allow         bool
	MaxConcurrent int
	MaxQueued     int
	Burst         int
	CallTimeout   time.Duration
	Retry         ai.RetryPolicy
	Breaker       ai.BreakerConfig
}

type Client struct {
	key     ai.Secret
	http    *http.Client
	clock   ai.Clock
	logger  *slog.Logger
	allowed bool
	model   ModelSettings
	guard   *ai.Guard
}

type httpResult struct {
	status  int
	header  http.Header
	body    []byte
	latency time.Duration
	connect time.Duration
	reused  bool
}

type question struct {
	Type         string            `json:"type"`
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria,omitempty"`
}

type state struct {
	Endpoint struct {
		Method  string `json:"method"`
		Path    string `json:"path"`
		Purpose string `json:"purpose"`
	} `json:"endpoint"`
	Field struct {
		Name        string `json:"name"`
		Location    string `json:"location"`
		Type        string `json:"type"`
		Description string `json:"description"`
	} `json:"field"`
	Value string `json:"value"`
}

type request struct {
	Model     string              `json:"model"`
	State     state               `json:"state"`
	Questions map[string]question `json:"questions"`
}

type response struct {
	Model   *string `json:"model"`
	Answers map[string]struct {
		Type string          `json:"type"`
		Noul json.RawMessage `json:"noul"`
	} `json:"answers"`
	Usage *struct {
		InputTokens  *int64 `json:"input_tokens"`
		OutputTokens *int64 `json:"output_tokens"`
	} `json:"usage"`
}

func KeyFromEnv(getenv func(string) string) (ai.Secret, error) {
	value := strings.TrimSpace(getenv(KeyVariable))
	if value == "" {
		return ai.Secret{}, ErrNotConfigured
	}
	return ai.NewSecret(value), nil
}

func New(cfg Config) (*Client, error) {
	if cfg.APIKey.Empty() {
		return nil, ErrNotConfigured
	}
	if !reKeyShape.MatchString(cfg.APIKey.Reveal()) {
		return nil, errors.New("TypeSafe key format is invalid")
	}
	if cfg.Settings.Models == nil {
		cfg.Settings = DefaultSettings()
	}
	model, found := cfg.Settings.Models[Model]
	if !found || len(model.Prices) == 0 || model.LocalRequestsPerMinute < 1 {
		return nil, errors.New("operating settings must define the pinned jev model")
	}
	if cfg.Clock == nil {
		cfg.Clock = ai.SystemClock()
	}
	transport := cfg.Transport
	if transport == nil {
		transport = NewTransport(TransportConfig{})
	}
	if cfg.MaxConcurrent < 1 {
		cfg.MaxConcurrent = 4
	}
	if cfg.MaxQueued < 1 {
		cfg.MaxQueued = 64
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = 5 * time.Second
	}
	if cfg.Retry.MaxAttempts < 1 {
		cfg.Retry = ai.DefaultRetryPolicy()
	}
	if cfg.Breaker.FailureThreshold < 1 {
		cfg.Breaker = ai.BreakerConfig{FailureThreshold: 5, OpenFor: 30 * time.Second}
	}
	perMinute := model.LocalRequestsPerMinute
	burst := cfg.Burst
	if limit := perMinute / 2; burst > limit {
		burst = limit
	}
	if burst < 1 {
		burst = perMinute / 10
	}
	if burst < 1 {
		burst = 1
	}
	refill := perMinute - burst
	if refill < 1 {
		refill = 1
	}
	guard := ai.NewGuard(ai.GuardConfig{
		MaxConcurrent:        cfg.MaxConcurrent,
		MaxQueued:            cfg.MaxQueued,
		RequestsPerMinute:    float64(refill),
		Burst:                burst,
		InputTokensPerMinute: float64(model.LocalInputTokensPerMinute),
		CallTimeout:          cfg.CallTimeout,
		Retry:                cfg.Retry,
		Breaker:              cfg.Breaker,
	}, cfg.Ledger, cfg.Clock)
	return &Client{
		key:     cfg.APIKey,
		clock:   cfg.Clock,
		logger:  cfg.Logger,
		allowed: cfg.Allow,
		model:   model,
		guard:   guard,
		http: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *Client) Classifier() ai.Classifier {
	return c
}

func (c *Client) Guard() *ai.Guard {
	return c.guard
}

func (c *Client) Estimate(req ai.ClassifyRequest) (int64, error) {
	_, spec, err := c.build(req)
	return spec.WorstNanoUSD, err
}

func (c *Client) CloseIdleConnections() {
	c.http.CloseIdleConnections()
}

func (c *Client) Format(state fmt.State, verb rune) {
	_, _ = state.Write([]byte("jev.Client"))
}

func localReject(err error) error {
	return fmt.Errorf("%w: %s", ai.ErrBadRequest, err.Error())
}

func (c *Client) build(req ai.ClassifyRequest) ([]byte, ai.CallSpec, error) {
	if err := ai.ValidateClassifyRequest(req); err != nil {
		return nil, ai.CallSpec{}, localReject(err)
	}
	body := request{Model: Model, Questions: make(map[string]question, len(req.Questions))}
	body.State.Endpoint.Method = req.Endpoint.Method
	body.State.Endpoint.Path = req.Endpoint.Path
	body.State.Endpoint.Purpose = req.Endpoint.Purpose
	body.State.Field.Name = req.Field.Name
	body.State.Field.Location = string(req.Field.Location)
	body.State.Field.Type = string(req.Field.Type)
	body.State.Field.Description = req.Field.Description
	body.State.Value = req.Value.Text()
	for _, asked := range req.Questions {
		entry := question{Type: "noul", Instructions: asked.Statement}
		if asked.WhenTrue != "" && asked.WhenFalse != "" {
			entry.Criteria = map[string]string{"true": asked.WhenTrue, "false": asked.WhenFalse}
		}
		body.Questions[asked.Name] = entry
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, ai.CallSpec{}, localReject(err)
	}
	if len(payload) > c.model.PerQuestionContextTokens {
		return nil, ai.CallSpec{}, localReject(errors.New("request does not fit the per-question context of the model"))
	}
	spec := ai.CallSpec{
		Model:        Model,
		WorstNanoUSD: c.model.HighestPrice().Cost(int64(2*len(payload)+2048), 0, 0),
		InputTokens:  len(payload)/3 + 128,
	}
	return payload, spec, nil
}

func (c *Client) Classify(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
	if !c.allowed {
		return ai.Classification{}, ai.ErrExternalDisabled
	}
	payload, spec, err := c.build(req)
	if err != nil {
		return ai.Classification{}, err
	}
	var scores map[string]float64
	usage, err := c.guard.Do(ctx, spec, func(ctx context.Context) (ai.Usage, error) {
		scores = nil
		price := c.model.PriceAt(c.clock.Now()).Price
		result, err := c.post(ctx, payload)
		if err != nil {
			return c.baseUsage(result), err
		}
		usage, parsed, err := c.parse(result, req.Questions, price)
		c.log(ctx, result, err)
		scores = parsed
		return usage, err
	})
	if err != nil {
		return ai.Classification{Usage: usage}, err
	}
	return ai.Classification{Scores: scores, Usage: usage}, nil
}

func (c *Client) clean(text string) string {
	text = c.key.Redact(text)
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	if runes := []rune(text); len(runes) > maxErrorDetailRune {
		text = string(runes[:maxErrorDetailRune]) + "…"
	}
	return text
}

func (c *Client) requestID(header http.Header) string {
	value := c.key.Redact(header.Get(requestIDHeader))
	var out strings.Builder
	for _, r := range value {
		if out.Len() >= 128 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == ':' {
			out.WriteRune(r)
		}
	}
	return out.String()
}

func (c *Client) post(ctx context.Context, payload []byte) (*httpResult, error) {
	result := &httpResult{}
	var dialStarted time.Time
	trace := &httptrace.ClientTrace{
		GetConn: func(string) { dialStarted = time.Now() },
		GotConn: func(info httptrace.GotConnInfo) {
			result.reused = info.Reused
			if !info.Reused && !dialStarted.IsZero() {
				result.connect = time.Since(dialStarted)
			}
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, endpointURL, bytes.NewReader(payload))
	if err != nil {
		return result, errors.New("TypeSafe request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+c.key.Reveal())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	started := time.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		result.latency = time.Since(started)
		return result, c.transportError(ctx, result)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	_ = resp.Body.Close()
	result.latency = time.Since(started)
	result.status = resp.StatusCode
	result.header = resp.Header
	result.body = body
	if readErr != nil {
		return result, c.transportError(ctx, result)
	}
	if len(body) > maxResponseBytes {
		failure := c.invalid(result, "response body is too large")
		c.log(ctx, result, failure)
		return result, failure
	}
	return result, nil
}

func (c *Client) transportError(ctx context.Context, result *httpResult) error {
	detail := "network error"
	if ctx.Err() != nil {
		detail = "call timed out or was cancelled"
	}
	failure := &ai.ProviderError{Kind: ai.ErrUnavailable, Detail: detail, ChargeUnknown: true}
	c.log(ctx, result, failure)
	return failure
}

func (c *Client) log(ctx context.Context, result *httpResult, err error) {
	if c.logger == nil {
		return
	}
	attrs := []slog.Attr{
		slog.String("provider", ProviderName),
		slog.String("model", Model),
		slog.Int("status", result.status),
		slog.Float64("latency_ms", float64(result.latency.Microseconds())/1000),
		slog.Bool("conn_reused", result.reused),
	}
	if result.header != nil {
		attrs = append(attrs, slog.String("request_id", c.requestID(result.header)))
	}
	level := slog.LevelDebug
	if err != nil {
		level = slog.LevelWarn
		attrs = append(attrs, slog.String("error", c.clean(err.Error())))
	}
	c.logger.LogAttrs(ctx, level, "jev call", attrs...)
}

func (c *Client) baseUsage(result *httpResult) ai.Usage {
	usage := ai.Usage{Provider: ProviderName, Model: Model, Latency: result.latency, ConnectTime: result.connect, ConnReused: result.reused}
	if result.header != nil {
		usage.RequestID = c.requestID(result.header)
	}
	return usage
}

func (c *Client) invalid(result *httpResult, detail string) *ai.ProviderError {
	return &ai.ProviderError{Kind: ai.ErrInvalidResponse, Status: result.status, RequestID: c.requestID(result.header), Detail: detail}
}

func text(raw json.RawMessage) string {
	var out string
	_ = json.Unmarshal(raw, &out)
	return out
}

func (c *Client) describe(body []byte) (string, string) {
	var envelope struct {
		Detail json.RawMessage `json:"detail"`
	}
	if json.Unmarshal(body, &envelope) != nil || len(envelope.Detail) == 0 {
		return "", ""
	}
	code, detail := "", ""
	switch envelope.Detail[0] {
	case '"':
		detail = text(envelope.Detail)
	case '{':
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(envelope.Detail, &fields)
		if code = text(fields["code"]); code == "" {
			code = text(fields["type"])
		}
		if detail = text(fields["message"]); detail == "" {
			detail = text(fields["msg"])
		}
	case '[':
		var entries []struct {
			Msg  string `json:"msg"`
			Type string `json:"type"`
		}
		if json.Unmarshal(envelope.Detail, &entries) == nil && len(entries) > 0 {
			code, detail = entries[0].Type, entries[0].Msg
		}
	}
	if code = c.key.Redact(code); !reErrorCode.MatchString(code) {
		code = ""
	}
	return code, c.clean(detail)
}

func bounded(wait time.Duration) time.Duration {
	if wait > maxRetryAfter {
		return maxRetryAfter
	}
	if wait < minRetryAfter {
		return minRetryAfter
	}
	return wait
}

func scaled(value float64, unit time.Duration) (time.Duration, bool) {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return 0, false
	}
	if value > float64(maxRetryAfter/unit) {
		return maxRetryAfter, true
	}
	return bounded(time.Duration(value * float64(unit))), true
}

func retryAfter(header http.Header, now time.Time) time.Duration {
	if raw := strings.TrimSpace(header.Get("Retry-After-Ms")); raw != "" {
		if value, err := strconv.ParseFloat(raw, 64); err == nil {
			if wait, valid := scaled(value, time.Millisecond); valid {
				return wait
			}
		}
	}
	raw := strings.TrimSpace(header.Get("Retry-After"))
	if value, err := strconv.ParseFloat(raw, 64); err == nil {
		if wait, valid := scaled(value, time.Second); valid {
			return wait
		}
		return defaultRetryAfter
	}
	if at, err := http.ParseTime(raw); err == nil {
		return bounded(at.Sub(now))
	}
	return defaultRetryAfter
}

func (c *Client) statusError(result *httpResult) *ai.ProviderError {
	out := &ai.ProviderError{Status: result.status, RequestID: c.requestID(result.header)}
	out.Code, out.Detail = c.describe(result.body)
	switch {
	case result.status == http.StatusUnauthorized || result.status == http.StatusForbidden:
		out.Kind = ai.ErrUnauthorized
	case result.status == http.StatusPaymentRequired:
		out.Kind = ai.ErrPaymentRequired
	case result.status == http.StatusTooManyRequests:
		out.Kind = ai.ErrRateLimited{RetryAfter: retryAfter(result.header, c.clock.Now())}
	case result.status == http.StatusRequestTimeout:
		out.Kind = ai.ErrUnavailable
	case result.status >= 500:
		out.Kind = ai.ErrUnavailable
		out.ChargeUnknown = true
	case result.status >= 400:
		out.Kind = ai.ErrBadRequest
	default:
		out.Kind = ai.ErrInvalidResponse
		out.Code, out.Detail = "", "unexpected HTTP status"
	}
	return out
}

func parseScore(raw json.RawMessage) (float64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	if first := raw[0]; first != '-' && (first < '0' || first > '9') {
		return 0, false
	}
	value, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1 {
		return 0, false
	}
	return value, true
}

func (c *Client) parse(result *httpResult, questions []ai.Question, price ai.Price) (ai.Usage, map[string]float64, error) {
	usage := c.baseUsage(result)
	if result.status != http.StatusOK {
		return usage, nil, c.statusError(result)
	}
	var answer response
	if err := json.Unmarshal(result.body, &answer); err != nil {
		return usage, nil, c.invalid(result, "response is not JSON of the documented shape")
	}
	if answer.Usage == nil || answer.Usage.InputTokens == nil || answer.Usage.OutputTokens == nil || *answer.Usage.InputTokens < 0 || *answer.Usage.OutputTokens < 0 {
		return usage, nil, c.invalid(result, "usage fields are missing or inconsistent")
	}
	usage.InputTokens = *answer.Usage.InputTokens
	usage.OutputTokens = *answer.Usage.OutputTokens
	usage.CostNanoUSD = price.Cost(usage.InputTokens, 0, usage.OutputTokens)
	if answer.Model == nil || *answer.Model != Model {
		return usage, nil, c.invalid(result, "response did not come from the pinned model")
	}
	if len(answer.Answers) != len(questions) {
		return usage, nil, c.invalid(result, "answers in the response do not match the questions asked")
	}
	scores := make(map[string]float64, len(questions))
	for _, asked := range questions {
		given, found := answer.Answers[asked.Name]
		if !found || given.Type != "noul" {
			return usage, nil, c.invalid(result, "an asked question is missing from the response or has a different type")
		}
		score, valid := parseScore(given.Noul)
		if !valid {
			return usage, nil, c.invalid(result, "score is not a number in the 0-1 range")
		}
		scores[asked.Name] = score
	}
	return usage, scores, nil
}
