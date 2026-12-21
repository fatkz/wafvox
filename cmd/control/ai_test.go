package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/celeris"
	"wafcore/internal/control/core"
	"wafcore/internal/control/events"
	"wafcore/internal/control/fleet"
	"wafcore/internal/control/manage"
	"wafcore/internal/control/org"
	"wafcore/internal/control/policies"
)

func environment(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func files(values map[string]string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		content, ok := values[path]
		if !ok {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
		}
		return []byte(content), nil
	}
}

func testKey(letter string) string {
	return "ck_" + strings.Repeat(letter, 24)
}

func TestAIConfigDefaultsMeanNoKeyAndNoSpending(t *testing.T) {
	cfg, err := loadAIConfig(environment(nil), files(nil))
	if err != nil {
		t.Fatalf("defaults were refused: %v", err)
	}
	if !cfg.key.Empty() || cfg.keyError != "" || cfg.capNano != 0 || cfg.workers != 2 || cfg.ledger != "/var/lib/waf-control/ai-ledger.json" {
		t.Fatalf("defaults: %+v", cfg)
	}
	if client, _, reason := newProvider(cfg, &bytes.Buffer{}); client != nil || reason != "no provider key is configured" {
		t.Fatalf("a provider was built without a key: %v %q", client, reason)
	}
}

func TestAIConfigReadsTheKeyOnlyFromAFile(t *testing.T) {
	inEnvironment, installed, chosen := testKey("e"), testKey("f"), testKey("g")
	cfg, err := loadAIConfig(environment(map[string]string{"CELERIS_API_KEY": inEnvironment}), files(nil))
	if err != nil || !cfg.key.Empty() || cfg.keyError != "" {
		t.Fatalf("a key in the environment of the control plane must be ignored: %+v %v", cfg, err)
	}
	cfg, err = loadAIConfig(environment(nil), files(map[string]string{"/run/secrets/waf/celeris_api_key": installed + "\n"}))
	if err != nil || cfg.key.Reveal() != installed {
		t.Fatalf("the key installed by setup was not read: %v", err)
	}
	cfg, err = loadAIConfig(environment(map[string]string{"SECRETS_DIR": "/custom"}), files(map[string]string{"/custom/celeris_api_key": installed}))
	if err != nil || cfg.key.Reveal() != installed {
		t.Fatalf("the key must be looked up in the secrets directory: %v", err)
	}
	cfg, err = loadAIConfig(environment(map[string]string{"CELERIS_KEY_FILE": "/keys/celeris"}), files(map[string]string{"/keys/celeris": chosen + "\n", "/run/secrets/waf/celeris_api_key": installed}))
	if err != nil || cfg.key.Reveal() != chosen {
		t.Fatalf("an explicit key file must win over the installed one: %v", err)
	}
	if shown := fmt.Sprintf("%v %+v %#v", cfg, cfg, cfg); strings.Contains(shown, chosen) || strings.Contains(shown, installed) {
		t.Fatalf("the configuration prints the key: %s", shown)
	}
	cfg, err = loadAIConfig(environment(map[string]string{"CELERIS_KEY_FILE": "/keys/empty"}), files(map[string]string{"/keys/empty": " \n"}))
	if err != nil || !cfg.key.Empty() || cfg.keyError != "" {
		t.Fatalf("an empty key file means no key: %+v %v", cfg, err)
	}
	cfg, err = loadAIConfig(environment(map[string]string{"CELERIS_KEY_FILE": "/keys/missing"}), files(map[string]string{"/run/secrets/waf/celeris_api_key": installed}))
	if err != nil || !cfg.key.Empty() || cfg.keyError == "" || strings.Contains(cfg.keyError, "/keys/missing") {
		t.Fatalf("an unreadable explicit key file must leave the provider off and say so without the path: %+v %v", cfg, err)
	}
	if client, _, reason := newProvider(cfg, &bytes.Buffer{}); client != nil || reason != cfg.keyError {
		t.Fatalf("provider after an unreadable key file: %v %q", client, reason)
	}
}

func TestAIConfigValidatesCapLedgerAndWorkers(t *testing.T) {
	cfg, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_MONTHLY_CAP_USD": "25.50", "CONTROL_AI_LEDGER_PATH": "/data/ai/ledger.json", "CONTROL_AI_WORKERS": "16"}), files(nil))
	if err != nil || cfg.capNano != 25_500_000_000 || cfg.ledger != "/data/ai/ledger.json" || cfg.workers != 16 {
		t.Fatalf("explicit values: %+v %v", cfg, err)
	}
	for name, values := range map[string]map[string]string{
		"negative cap":       {"CONTROL_AI_MONTHLY_CAP_USD": "-1"},
		"cap with letters":   {"CONTROL_AI_MONTHLY_CAP_USD": "ten"},
		"cap with exponent":  {"CONTROL_AI_MONTHLY_CAP_USD": "1e3"},
		"no workers":         {"CONTROL_AI_WORKERS": "0"},
		"too many workers":   {"CONTROL_AI_WORKERS": "17"},
		"workers as text":    {"CONTROL_AI_WORKERS": "many"},
		"relative ledger":    {"CONTROL_AI_LEDGER_PATH": "ledger.json"},
		"zero rate share":    {"CONTROL_AI_RATE_SHARE": "0"},
		"rate share above":   {"CONTROL_AI_RATE_SHARE": "1.5"},
		"negative share":     {"CONTROL_AI_RATE_SHARE": "-0.4"},
		"share as text":      {"CONTROL_AI_RATE_SHARE": "half"},
		"share exponent":     {"CONTROL_AI_RATE_SHARE": "4e-1"},
		"share not a number": {"CONTROL_AI_RATE_SHARE": "NaN"},
	} {
		if _, err := loadAIConfig(environment(values), files(nil)); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func TestAIConfigRateShare(t *testing.T) {
	cfg, err := loadAIConfig(environment(nil), files(nil))
	if err != nil || cfg.rateShare != 0 {
		t.Fatalf("without a setting the client default must apply: %+v %v", cfg, err)
	}
	for text, want := range map[string]float64{"1": 1, "1.0": 1, "0.4": 0.4, "0.05": 0.05} {
		cfg, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_RATE_SHARE": text}), files(nil))
		if err != nil || cfg.rateShare != want {
			t.Fatalf("rate share %q: %+v %v", text, cfg, err)
		}
	}
	key := testKey("s")
	cfg, err = loadAIConfig(environment(map[string]string{"CONTROL_AI_RATE_SHARE": "1", "CONTROL_AI_LEDGER_PATH": filepath.Join(t.TempDir(), "ledger.json")}), files(map[string]string{"/run/secrets/waf/celeris_api_key": key}))
	if err != nil {
		t.Fatal(err)
	}
	if client, _, reason := newProvider(cfg, &bytes.Buffer{}); client == nil || reason != "" {
		t.Fatalf("a full rate share did not give a provider: %q", reason)
	}
}

func TestProviderIsBuiltOnlyWithAUsableKeyAndLedger(t *testing.T) {
	dir := t.TempDir()
	key := testKey("k")
	cfg, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_LEDGER_PATH": filepath.Join(dir, "state", "ledger.json")}), files(map[string]string{"/run/secrets/waf/celeris_api_key": key}))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	client, resume, reason := newProvider(cfg, &logs)
	if client == nil || resume == nil || reason != "" {
		t.Fatalf("a usable key and ledger did not give a provider: %q", reason)
	}
	if _, err := os.Stat(cfg.ledger); err != nil {
		t.Fatalf("the ledger file was not created: %v", err)
	}
	if client.Classifier() == nil || client.Drafter() == nil || client.DecisionGuard().Halted() != nil {
		t.Fatal("the provider is not ready")
	}
	bad := cfg
	bad.key = cfg.key
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad.ledger = filepath.Join(blocker, "ledger.json")
	if client, _, reason := newProvider(bad, &logs); client != nil || reason == "" || strings.Contains(reason, key) {
		t.Fatalf("a provider was built without a ledger: %v %q", client, reason)
	}
	odd, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_LEDGER_PATH": cfg.ledger}), files(map[string]string{"/run/secrets/waf/celeris_api_key": "has spaces in it"}))
	if err != nil {
		t.Fatal(err)
	}
	if client, _, reason := newProvider(odd, &logs); client != nil || reason == "" || strings.Contains(reason, "spaces") {
		t.Fatalf("a provider was built with a malformed key: %v %q", client, reason)
	}
	if strings.Contains(logs.String(), key) {
		t.Fatal("the key reached the log output")
	}
}

func classifyRequest(t *testing.T, excerpt string) ai.ClassifyRequest {
	t.Helper()
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{"q"}, MaxRunes: 512})
	if err != nil {
		t.Fatal(err)
	}
	value, err := masker.Mask("q", excerpt)
	if err != nil {
		t.Fatal(err)
	}
	return ai.ClassifyRequest{
		Endpoint:  ai.EndpointContext{PolicyID: "search-v1", Method: "GET", Path: "/search", Purpose: "Deterministic verdict: allow (POLICY_OK). Trigger: random. Parameters (name location type bytes): q query string 27; page query integer 1."},
		Field:     ai.FieldContext{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Description: "Free text product search term (declared type string, value length 27)"},
		Value:     value,
		Questions: ai.DefaultQuestions(),
	}
}

func TestReviewReservationIsBoundedByTheRequestSize(t *testing.T) {
	cfg, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_LEDGER_PATH": filepath.Join(t.TempDir(), "ledger.json")}), files(map[string]string{"/run/secrets/waf/celeris_api_key": testKey("r")}))
	if err != nil {
		t.Fatal(err)
	}
	external, _, reason := newProvider(cfg, &bytes.Buffer{})
	if external == nil {
		t.Fatalf("provider: %s", reason)
	}
	price := celeris.DefaultSettings().Models[celeris.ModelDecision].Price
	for name, excerpt := range map[string]string{
		"short":   "garden chairs under 40 euro",
		"markup":  strings.Repeat("<>&", 170),
		"quotes":  strings.Repeat(`"\`, 250),
		"longest": strings.Repeat("w", 512),
		"wide":    strings.Repeat("\u00e9\u4e16", 10) + strings.Repeat("z", 400),
	} {
		req := classifyRequest(t, excerpt)
		worst, err := external.Client.EstimateClassify(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := external.EstimateClassify(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		payload := (worst*1_000_000/price.InputNanoUSDPerMTok - 2048) / 2
		bytesAsTokens := price.Cost(payload, 0, 0)
		if got < bytesAsTokens {
			t.Fatalf("%s: the reservation of %d nano USD is below one token per byte of the %d byte request (%d); the provider client changed its payload or its worst case, check requestBytes", name, got, payload, bytesAsTokens)
		}
		if got >= worst || got > 2*bytesAsTokens {
			t.Fatalf("%s: the reservation of %d nano USD is not a tight bound (one token per byte is %d, the worst case of the client is %d)", name, got, bytesAsTokens, worst)
		}
	}
	typical, err := external.EstimateClassify(classifyRequest(t, "garden chairs under 40 euro"))
	if err != nil || typical > 6000 {
		t.Fatalf("a typical review must reserve a few thousand nano USD, got %d: %v", typical, err)
	}
	if _, err := external.EstimateClassify(ai.ClassifyRequest{}); err == nil {
		t.Fatal("a request the provider client refuses got an estimate")
	}
	draft := ai.DraftRequest{Method: "GET", Path: "/search", Description: "Product search."}
	mine, err := external.EstimateDraft(draft)
	theirs, _ := external.Client.EstimateDraft(draft)
	if err != nil || mine != theirs || mine <= 0 {
		t.Fatalf("draft reservations must stay at the worst case of the client: %d %d %v", mine, theirs, err)
	}
}

func TestInstallationCapBoundsTheLedger(t *testing.T) {
	for text, want := range map[string]int64{"": 0, "0": 0, "25.50": 25_500_000_000} {
		cfg, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_MONTHLY_CAP_USD": text, "CONTROL_AI_LEDGER_PATH": filepath.Join(t.TempDir(), "ledger.json")}), files(nil))
		if err != nil {
			t.Fatal(err)
		}
		ledger, err := openLedger(cfg)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := ledger.Snapshot()
		if err != nil || snapshot.RemainingNanoUSD != want {
			t.Fatalf("cap %q leaves %d to spend, expected %d: %v", text, snapshot.RemainingNanoUSD, want, err)
		}
		if _, err := ledger.Reserve("celeris-1.1-decision", 1); (err == nil) != (want > 0) {
			t.Fatalf("cap %q: a reservation of the smallest amount ended with %v", text, err)
		}
	}
}

func TestAIRoutesMountBesideTheExistingRoutes(t *testing.T) {
	app := &core.App{Now: time.Now}
	dir := t.TempDir()
	cfg, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_LEDGER_PATH": filepath.Join(dir, "ledger.json")}), files(map[string]string{"/run/secrets/waf/celeris_api_key": testKey("m")}))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	svc, err := newReview(app, cfg, &out)
	if err != nil {
		t.Fatalf("review service could not be built: %v", err)
	}
	mux, agentMux := http.NewServeMux(), http.NewServeMux()
	org.Register(mux, app)
	fleet.Register(mux, agentMux, app, fleet.Deps{})
	events.Register(mux, agentMux, app)
	policies.Register(mux, agentMux, app, policies.Deps{Canary: 1, Assist: svc})
	manage.Register(mux, agentMux, app, manage.Deps{})
	svc.Register(mux, agentMux, app)
	const orgID = "0a000000-0000-4000-8000-00000000000a"
	for _, path := range []string{"/settings", "/status", "/samples", "/recommendations"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/orgs/"+orgID+"/ai"+path, nil))
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "SESSION_REQUIRED") {
			t.Fatalf("GET %s without a session: %d %s", path, rec.Code, rec.Body)
		}
	}
	rec := httptest.NewRecorder()
	agentMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/agent/v1/ai/samples", strings.NewReader(`{"samples":[]}`)))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "AGENT_CERTIFICATE_REQUIRED") {
		t.Fatalf("intake without an agent certificate: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/agent/v1/ai/samples", strings.NewReader(`{"samples":[]}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("the intake route is reachable on the public listener: %d", rec.Code)
	}
	if !strings.Contains(out.String(), "AI provider: celeris key installed") || strings.Contains(out.String(), testKey("m")) {
		t.Fatalf("startup notice: %q", out.String())
	}
	var quiet bytes.Buffer
	if _, err := newReview(app, aiConfig{workers: 2}, &quiet); err != nil || !strings.Contains(quiet.String(), "AI provider: not available (no provider key is configured)") {
		t.Fatalf("startup notice without a key: %q %v", quiet.String(), err)
	}
}

func TestReviewCallLimitFollowsTheRateShare(t *testing.T) {
	app := &core.App{Now: time.Now}
	for text, want := range map[string]int{"": 540, "0.4": 540, "1": 1350, "1.0": 1350, "0.7": 945, "0.05": 68} {
		values := map[string]string{"CONTROL_AI_LEDGER_PATH": filepath.Join(t.TempDir(), "ledger.json")}
		if text != "" {
			values["CONTROL_AI_RATE_SHARE"] = text
		}
		keyed, err := loadAIConfig(environment(values), files(map[string]string{"/run/secrets/waf/celeris_api_key": testKey("r")}))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		deps := reviewDeps(app, keyed, &out)
		if deps.External == nil || deps.MaxCalls != want || !strings.Contains(out.String(), fmt.Sprintf("at most %d calls per minute for one organisation", want)) {
			t.Fatalf("rate share %q with a key: limit %d, expected %d, notice %q", text, deps.MaxCalls, want, out.String())
		}
		bare, err := loadAIConfig(environment(values), files(nil))
		if err != nil {
			t.Fatal(err)
		}
		if deps := reviewDeps(app, bare, &bytes.Buffer{}); deps.External != nil || deps.MaxCalls != want {
			t.Fatalf("rate share %q without a key: limit %d, expected %d", text, deps.MaxCalls, want)
		}
		if sent := clientConfig(keyed); sent.RateShare != keyed.rateShare || sent.DecisionRequestsPerMinute() != want || sent.Decision.Retry.MaxAttempts != 1 || !sent.AllowDecision || !sent.AllowDraft {
			t.Fatalf("rate share %q: the client is built from another configuration than the limit: %+v", text, sent)
		}
	}
}
