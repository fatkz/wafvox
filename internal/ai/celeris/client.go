package celeris

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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
	apiHost            = "inference.celeris.ai"
	draftURL           = "https://" + apiHost + "/celeris-1/v1/chat/completions"
	decisionURL        = "https://" + apiHost + "/celeris-1-decision/v1/systemone"
	userAgent          = "wafcore-ai/1"
	maxResponseBytes   = 1 << 20
	maxRetryAfter      = 60 * time.Second
	defaultRetryAfter  = time.Second
	DefaultRateShare   = 0.4
	maxErrorDetailRune = 200
)

type ModelConfig struct {
	MaxConcurrent   int
	MaxQueued       int
	Burst           int
	CallTimeout     time.Duration
	Retry           ai.RetryPolicy
	Breaker         ai.BreakerConfig
	MaxOutputTokens int
	Instructions    string
}

type Config struct {
	APIKey        ai.Secret
	Ledger        *ai.Ledger
	Settings      Settings
	Transport     http.RoundTripper
	Clock         ai.Clock
	Logger        *slog.Logger
	AllowDraft    bool
	AllowDecision bool
	RateShare     float64
	Draft         ModelConfig
	Decision      ModelConfig
	Unmetered     bool
}

type Client struct {
	core     *core
	draft    *draftClient
	decision *decisionClient
}

type core struct {
	key    ai.Secret
	http   *http.Client
	clock  ai.Clock
	logger *slog.Logger
}

type httpResult struct {
	status  int
	header  http.Header
	body    []byte
	latency time.Duration
	connect time.Duration
	reused  bool
}

var (
	reKeyShape    = regexp.MustCompile(`^[A-Za-z0-9_\-.]{8,256}$`)
	reErrorCode   = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	reServerTime  = regexp.MustCompile(`(?:^|,)\s*processing\s*;[^,]*?dur=([0-9]+(?:\.[0-9]+)?)`)
	errRedirected = errors.New("redirects are not followed")
)

var decisionDefaults = ModelConfig{MaxConcurrent: 8, MaxQueued: 256, CallTimeout: 3 * time.Second}

func (cfg Config) decisionGuard() (ModelConfig, ai.GuardConfig) {
	share := cfg.RateShare
	if share == 0 {
		share = DefaultRateShare
	}
	settings := cfg.Settings
	if settings.Models == nil {
		settings = DefaultSettings()
	}
	model := withDefaults(cfg.Decision, decisionDefaults)
	return model, guardConfig(model, settings.Models[ModelDecision], share)
}

func (cfg Config) DecisionRequestsPerMinute() int {
	_, guard := cfg.decisionGuard()
	return int(guard.RequestsPerMinute)
}

func New(cfg Config) (*Client, error) {
	if cfg.APIKey.Empty() {
		return nil, errors.New("Celeris key is not set")
	}
	if !reKeyShape.MatchString(cfg.APIKey.Reveal()) {
		return nil, errors.New("Celeris key format is invalid")
	}
	if cfg.RateShare == 0 {
		cfg.RateShare = DefaultRateShare
	}
	if cfg.RateShare < 0 || cfg.RateShare > 1 {
		return nil, errors.New("rate share must be between 0 and 1")
	}
	if cfg.Settings.Models == nil {
		cfg.Settings = DefaultSettings()
	}
	draftSettings, okDraft := cfg.Settings.Models[ModelDraft]
	decisionSettings, okDecision := cfg.Settings.Models[ModelDecision]
	if !okDraft || !okDecision {
		return nil, errors.New("operating settings must define both Celeris models")
	}
	if cfg.Clock == nil {
		cfg.Clock = ai.SystemClock()
	}
	transport := cfg.Transport
	if transport == nil {
		transport = NewTransport(TransportConfig{})
	}
	shared := &core{
		key:    cfg.APIKey,
		clock:  cfg.Clock,
		logger: cfg.Logger,
		http: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	draftCfg := withDefaults(cfg.Draft, ModelConfig{MaxConcurrent: 2, MaxQueued: 16, CallTimeout: 20 * time.Second, MaxOutputTokens: 1500, Instructions: defaultDraftInstructions})
	decisionCfg, decisionGuard := cfg.decisionGuard()
	if draftCfg.MaxOutputTokens > draftSettings.ContextTokens/2 {
		return nil, errors.New("draft output budget exceeds the model limit")
	}
	return &Client{
		core: shared,
		draft: &draftClient{
			core: shared, allowed: cfg.AllowDraft, cfg: draftCfg, price: draftSettings.Price,
			guard: ai.NewGuard(cfg.metered(guardConfig(draftCfg, draftSettings, cfg.RateShare)), cfg.Ledger, cfg.Clock),
		},
		decision: &decisionClient{
			core: shared, allowed: cfg.AllowDecision, cfg: decisionCfg, price: decisionSettings.Price,
			guard: ai.NewGuard(cfg.metered(decisionGuard), cfg.Ledger, cfg.Clock),
		},
	}, nil
}

func withDefaults(cfg, defaults ModelConfig) ModelConfig {
	if cfg.MaxConcurrent < 1 {
		cfg.MaxConcurrent = defaults.MaxConcurrent
	}
	if cfg.MaxQueued < 1 {
		cfg.MaxQueued = defaults.MaxQueued
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = defaults.CallTimeout
	}
	if cfg.Retry.MaxAttempts < 1 {
		cfg.Retry = ai.DefaultRetryPolicy()
	}
	if cfg.Breaker.FailureThreshold < 1 {
		cfg.Breaker = ai.BreakerConfig{FailureThreshold: 5, OpenFor: 30 * time.Second}
	}
	if cfg.MaxOutputTokens < 1 {
		cfg.MaxOutputTokens = defaults.MaxOutputTokens
	}
	if cfg.Instructions == "" {
		cfg.Instructions = defaults.Instructions
	}
	return cfg
}

func (cfg Config) metered(guard ai.GuardConfig) ai.GuardConfig {
	guard.Unmetered = cfg.Unmetered && cfg.Ledger == nil
	return guard
}

func guardConfig(cfg ModelConfig, settings ModelSettings, share float64) ai.GuardConfig {
	perMinute := float64(settings.RequestsPerMinute) * share
	if perMinute < 1 {
		perMinute = 1
	}
	burst := cfg.Burst
	if limit := int(perMinute / 2); burst > limit {
		burst = limit
	}
	if burst < 1 {
		burst = int(perMinute / 10)
	}
	if burst < 1 {
		burst = 1
	}
	refill := perMinute - float64(burst)
	if refill < 1 {
		refill = 1
	}
	return ai.GuardConfig{
		MaxConcurrent:         cfg.MaxConcurrent,
		MaxQueued:             cfg.MaxQueued,
		RequestsPerMinute:     refill,
		Burst:                 burst,
		InputTokensPerMinute:  float64(settings.InputTokensPerMinute) * share * 0.8,
		OutputTokensPerMinute: float64(settings.OutputTokensPerMinute) * share * 0.8,
		CallTimeout:           cfg.CallTimeout,
		Retry:                 cfg.Retry,
		Breaker:               cfg.Breaker,
	}
}

func (c *Client) Drafter() ai.Drafter {
	return c.draft
}

func (c *Client) Classifier() ai.Classifier {
	return c.decision
}

func (c *Client) DraftGuard() *ai.Guard {
	return c.draft.guard
}

func (c *Client) DecisionGuard() *ai.Guard {
	return c.decision.guard
}

func (c *Client) EstimateClassify(req ai.ClassifyRequest) (int64, error) {
	_, spec, err := c.decision.build(req)
	return spec.WorstNanoUSD, err
}

func (c *Client) EstimateDraft(req ai.DraftRequest) (int64, error) {
	_, spec, err := c.draft.build(req)
	return spec.WorstNanoUSD, err
}

func (c *Client) CloseIdleConnections() {
	c.core.http.CloseIdleConnections()
}

func (c *Client) String() string {
	return "celeris.Client"
}

func (c *Client) GoString() string {
	return "celeris.Client"
}

func (c *Client) Format(state fmt.State, verb rune) {
	_, _ = state.Write([]byte("celeris.Client"))
}

func (c *core) clean(text string) string {
	text = c.key.Redact(text)
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	runes := []rune(text)
	if len(runes) > maxErrorDetailRune {
		text = string(runes[:maxErrorDetailRune]) + "…"
	}
	return text
}

func (c *core) requestID(header http.Header) string {
	value := c.key.Redact(header.Get("X-Request-Id"))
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

func traceID() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "wafcore"
	}
	return "wafcore-" + hex.EncodeToString(buf[:])
}

func (c *core) post(ctx context.Context, model, url string, payload []byte) (*httpResult, error) {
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
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return result, errors.New("Celeris request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+c.key.Reveal())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("X-Client-Trace-Id", traceID())
	started := time.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		result.latency = time.Since(started)
		return result, c.transportError(ctx, model, result, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	_ = resp.Body.Close()
	result.latency = time.Since(started)
	result.status = resp.StatusCode
	result.header = resp.Header
	result.body = body
	if readErr != nil {
		return result, c.transportError(ctx, model, result, readErr)
	}
	if len(body) > maxResponseBytes {
		err := &ai.ProviderError{Kind: ai.ErrInvalidResponse, Status: resp.StatusCode, RequestID: c.requestID(resp.Header), Detail: "response body is too large"}
		c.log(ctx, model, result, err)
		return result, err
	}
	return result, nil
}

func (c *core) transportError(ctx context.Context, model string, result *httpResult, err error) error {
	detail := "network error"
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		detail = "call timed out or was cancelled"
	}
	out := &ai.ProviderError{Kind: ai.ErrUnavailable, Detail: detail, ChargeUnknown: true}
	c.log(ctx, model, result, out)
	return out
}

func (c *core) log(ctx context.Context, model string, result *httpResult, err error) {
	if c.logger == nil {
		return
	}
	attrs := []slog.Attr{
		slog.String("provider", ProviderName),
		slog.String("model", model),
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
	c.logger.LogAttrs(ctx, level, "celeris call", attrs...)
}

type errorEnvelope struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	} `json:"error"`
	Detail []struct {
		Loc []any  `json:"loc"`
		Msg string `json:"msg"`
	} `json:"detail"`
}

func parseRetryAfter(header http.Header) time.Duration {
	value := strings.TrimSpace(header.Get("Retry-After"))
	seconds, err := strconv.ParseFloat(value, 64)
	if err != nil || seconds < 0 {
		return defaultRetryAfter
	}
	wait := time.Duration(seconds * float64(time.Second))
	if wait > maxRetryAfter {
		wait = maxRetryAfter
	}
	if wait < 100*time.Millisecond {
		wait = 100 * time.Millisecond
	}
	return wait
}

func (c *core) statusError(model string, result *httpResult) *ai.ProviderError {
	out := &ai.ProviderError{Status: result.status, RequestID: c.requestID(result.header)}
	var envelope errorEnvelope
	if json.Unmarshal(result.body, &envelope) == nil {
		if code := c.key.Redact(envelope.Error.Code); reErrorCode.MatchString(code) {
			out.Code = code
		}
		switch {
		case envelope.Error.Message != "":
			out.Detail = c.clean(envelope.Error.Message)
		case len(envelope.Detail) > 0:
			out.Detail = c.clean(envelope.Detail[0].Msg)
		}
	}
	switch {
	case result.status == http.StatusUnauthorized:
		out.Kind = ai.ErrUnauthorized
	case result.status == http.StatusPaymentRequired:
		out.Kind = ai.ErrPaymentRequired
	case result.status == http.StatusTooManyRequests:
		out.Kind = ai.ErrRateLimited{RetryAfter: parseRetryAfter(result.header)}
	case result.status == http.StatusRequestTimeout:
		out.Kind = ai.ErrUnavailable
	case result.status >= 500:
		out.Kind = ai.ErrUnavailable
		out.ChargeUnknown = !(model == ModelDecision && result.status == http.StatusBadGateway)
	case result.status >= 400:
		out.Kind = ai.ErrBadRequest
	default:
		out.Kind = ai.ErrInvalidResponse
		out.Detail = "unexpected HTTP status"
	}
	return out
}

func serverProcessing(header http.Header) time.Duration {
	for _, value := range header.Values("Server-Timing") {
		if match := reServerTime.FindStringSubmatch(value); match != nil {
			if ms, err := strconv.ParseFloat(match[1], 64); err == nil && ms >= 0 && ms < 3_600_000 {
				return time.Duration(ms * float64(time.Millisecond))
			}
		}
	}
	return 0
}

func (c *core) baseUsage(model string, result *httpResult) ai.Usage {
	usage := ai.Usage{Provider: ProviderName, Model: model, Latency: result.latency, ConnectTime: result.connect, ConnReused: result.reused}
	if result.header != nil {
		usage.RequestID = c.requestID(result.header)
		usage.ServerProcessing = serverProcessing(result.header)
	}
	return usage
}

func (c *core) invalid(result *httpResult, detail string) *ai.ProviderError {
	return &ai.ProviderError{Kind: ai.ErrInvalidResponse, Status: result.status, RequestID: c.requestID(result.header), Detail: detail}
}

func localReject(err error) error {
	return fmt.Errorf("%w: %s", ai.ErrBadRequest, err.Error())
}
