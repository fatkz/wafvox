package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/celeris"
	"wafcore/internal/ai/compat"
	"wafcore/internal/control/core"
	"wafcore/internal/control/policies"
	"wafcore/internal/control/review"
)

const (
	defaultLedgerPath = "/var/lib/waf-control/ai-ledger.json"
	defaultKeyFile    = "celeris_api_key"
	aiRetention       = "7 days"
	requestFraming    = 256
)

var rateSharePattern = regexp.MustCompile(`^(0\.[0-9]{1,6}|1(\.0{1,6})?)$`)

type aiConfig struct {
	key       ai.Secret
	keyError  string
	capNano   int64
	ledger    string
	workers   int
	rateShare float64
	allow     []string
	forbidden bool
}

func loadAIConfig(getenv func(string) string, readFile func(string) ([]byte, error)) (aiConfig, error) {
	cfg := aiConfig{key: ai.NewSecret(""), ledger: defaultLedgerPath, workers: 2}
	path, chosen := getenv("CELERIS_KEY_FILE"), true
	if path == "" {
		dir := getenv("SECRETS_DIR")
		if dir == "" {
			dir = "/run/secrets/waf"
		}
		path, chosen = filepath.Join(dir, defaultKeyFile), false
	}
	data, err := readFile(path)
	switch {
	case err == nil:
		cfg.key = ai.NewSecret(strings.TrimSpace(string(data)))
	case chosen || !errors.Is(err, fs.ErrNotExist):
		cfg.keyError = "the provider key file could not be read"
	}
	if text := getenv("CONTROL_AI_MONTHLY_CAP_USD"); text != "" {
		limit, ok := review.ParseUSD(text)
		if !ok {
			return cfg, errors.New("CONTROL_AI_MONTHLY_CAP_USD must be a decimal amount such as 25.00")
		}
		cfg.capNano = limit
	}
	if path := getenv("CONTROL_AI_LEDGER_PATH"); path != "" {
		if !filepath.IsAbs(path) {
			return cfg, errors.New("CONTROL_AI_LEDGER_PATH must be an absolute path")
		}
		cfg.ledger = path
	}
	if text := getenv("CONTROL_AI_WORKERS"); text != "" {
		workers, err := strconv.Atoi(text)
		if err != nil || workers < 1 || workers > 16 {
			return cfg, errors.New("CONTROL_AI_WORKERS must be between 1 and 16")
		}
		cfg.workers = workers
	}
	if text := getenv("CONTROL_AI_RATE_SHARE"); text != "" {
		share, err := strconv.ParseFloat(text, 64)
		if !rateSharePattern.MatchString(text) || err != nil || share <= 0 || share > 1 {
			return cfg, errors.New("CONTROL_AI_RATE_SHARE must be a decimal greater than 0 and at most 1, such as 0.4")
		}
		cfg.rateShare = share
	}
	for _, entry := range strings.Split(getenv("CONTROL_AI_ENDPOINT_ALLOW"), ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			cfg.allow = append(cfg.allow, entry)
		}
	}
	switch getenv("CONTROL_AI_PANEL_CONNECTIONS") {
	case "", "on":
	case "off":
		cfg.forbidden = true
	default:
		return cfg, errors.New("CONTROL_AI_PANEL_CONNECTIONS must be on or off")
	}
	if _, err := review.NewOutbound(cfg.allow, nil, nil); err != nil {
		return cfg, errors.New("CONTROL_AI_ENDPOINT_ALLOW must be a comma separated list of host:port entries")
	}
	return cfg, nil
}

func openLedger(cfg aiConfig) (*ai.Ledger, error) {
	return ai.OpenLedger(cfg.ledger, ai.BudgetConfig{MonthlyCapNanoUSD: cfg.capNano}, nil)
}

type provider struct {
	*celeris.Client
	decision ai.Price
}

func requestBytes(req ai.ClassifyRequest) int64 {
	encoded, err := json.Marshal(struct {
		Endpoint  ai.EndpointContext
		Field     ai.FieldContext
		Value     string
		Questions []ai.Question
	}{req.Endpoint, req.Field, req.Value.Text(), req.Questions})
	if err != nil {
		return 0
	}
	return int64(len(encoded)) + requestFraming
}

func (p *provider) EstimateClassify(req ai.ClassifyRequest) (int64, error) {
	worst, err := p.Client.EstimateClassify(req)
	if err != nil {
		return 0, err
	}
	bound := p.decision.Cost(requestBytes(req), 0, int64(64*len(req.Questions)))
	return min(bound, worst), nil
}

func clientConfig(cfg aiConfig) celeris.Config {
	once := ai.RetryPolicy{MaxAttempts: 1}
	return celeris.Config{AllowDraft: true, AllowDecision: true, RateShare: cfg.rateShare, Draft: celeris.ModelConfig{Retry: once}, Decision: celeris.ModelConfig{Retry: once}}
}

func newProvider(cfg aiConfig, logs io.Writer) (*provider, func(), string) {
	if cfg.keyError != "" {
		return nil, nil, cfg.keyError
	}
	if cfg.key.Empty() {
		return nil, nil, "no provider key is configured"
	}
	ledger, err := openLedger(cfg)
	if err != nil {
		return nil, nil, "the spending ledger could not be opened"
	}
	settings := clientConfig(cfg)
	settings.APIKey, settings.Ledger, settings.Logger = cfg.key, ledger, slog.New(slog.NewTextHandler(logs, nil))
	client, err := celeris.New(settings)
	if err != nil {
		return nil, nil, "the provider key is not usable"
	}
	resume := func() {
		client.DecisionGuard().Resume()
		client.DraftGuard().Resume()
	}
	return &provider{Client: client, decision: celeris.DefaultSettings().Models[celeris.ModelDecision].Price}, resume, ""
}

func connector(cfg aiConfig, outbound *review.Outbound, logs io.Writer) review.Connector {
	logger := slog.New(slog.NewTextHandler(logs, nil))
	return func(spec review.ConnectionSpec) (review.Connected, error) {
		if spec.Kind == review.ProviderCompatible {
			transport := outbound.Transport()
			client, err := compat.New(compat.Config{
				BaseURL: spec.Address, APIKey: spec.Key, DecisionModel: spec.DecisionModel, DraftModel: spec.DraftModel, Price: spec.Price,
				Transport: transport, Logger: logger,
			})
			if err != nil {
				return review.Connected{}, err
			}
			return review.Connected{External: client, Close: transport.CloseIdleConnections}, nil
		}
		settings := clientConfig(cfg)
		settings.APIKey, settings.Unmetered, settings.Logger = spec.Key, true, logger
		client, err := celeris.New(settings)
		if err != nil {
			return review.Connected{}, err
		}
		resume := func() {
			client.DecisionGuard().Resume()
			client.DraftGuard().Resume()
		}
		made := &provider{Client: client, decision: celeris.DefaultSettings().Models[celeris.ModelDecision].Price}
		return review.Connected{External: made, Resume: resume, Close: client.CloseIdleConnections}, nil
	}
}

type appClock struct {
	now func() time.Time
}

func (c appClock) Now() time.Time {
	return c.now()
}

func (c appClock) Sleep(ctx context.Context, d time.Duration) error {
	return ai.SystemClock().Sleep(ctx, d)
}

func reviewDeps(app *core.App, cfg aiConfig, out io.Writer) review.Deps {
	deps := review.Deps{
		Store: review.NewPostgres(app), Clock: appClock{now: app.Now}, Drafts: policies.NewDraftEditor(app), Logger: slog.New(slog.NewTextHandler(out, nil)),
		MaxCalls: clientConfig(cfg).DecisionRequestsPerMinute(),
	}
	sealing := sha256.Sum256(append([]byte("wafcore-ai-connections\x00"), app.Config.MFAKey...))
	outbound, err := review.NewOutbound(cfg.allow, nil, nil)
	if err == nil {
		deps.SealKey, deps.Outbound, deps.Connect = sealing[:], outbound, connector(cfg, outbound, out)
	}
	if deps.PanelForbidden = cfg.forbidden; cfg.forbidden {
		fmt.Fprintln(out, "AI provider: connections set in the panel are forbidden on this installation")
	}
	if len(cfg.allow) > 0 {
		fmt.Fprintf(out, "AI provider: %d private address exception(s) for custom endpoints\n", len(cfg.allow))
	}
	external, resume, reason := newProvider(cfg, out)
	if external == nil {
		fmt.Fprintf(out, "AI provider: not available (%s)\n", reason)
		return deps
	}
	deps.External, deps.KeyID, deps.Resume = external, review.KeyFingerprint(cfg.key), resume
	fmt.Fprintf(out, "AI provider: celeris key installed, installation cap %s USD per month, %d workers, at most %d calls per minute for one organisation\n", ai.FormatUSD(cfg.capNano), cfg.workers, deps.MaxCalls)
	return deps
}

func newReview(app *core.App, cfg aiConfig, out io.Writer) (*review.Service, error) {
	return review.New(reviewDeps(app, cfg, out))
}
