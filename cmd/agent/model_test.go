package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/aisample"
	"wafcore/internal/gateway"
	"wafcore/internal/modelwire"
	"wafcore/internal/sampler"
)

func TestModelDecisionSettings(t *testing.T) {
	defaults := modelSettings{scope: "allowed", threshold: 0.80, timeout: 3 * time.Second, fields: 8, slots: 32}
	with := func(change func(*modelSettings)) modelSettings {
		out := defaults
		change(&out)
		return out
	}
	cases := []struct {
		name    string
		env     map[string]string
		want    modelSettings
		enabled bool
		refused string
	}{
		{name: "nothing set", want: defaults},
		{name: "off", env: map[string]string{"AGENT_MODEL_DECISION": "off"}, want: defaults},
		{name: "observe", env: map[string]string{"AGENT_MODEL_DECISION": "observe"}, want: with(func(s *modelSettings) { s.mode = "observe" }), enabled: true},
		{name: "enforce", env: map[string]string{"AGENT_MODEL_DECISION": "enforce"}, want: with(func(s *modelSettings) { s.mode = "enforce" }), enabled: true},
		{name: "everything", env: map[string]string{
			"AGENT_MODEL_DECISION": "enforce", "AGENT_MODEL_DECISION_THRESHOLD": "0.9", "AGENT_MODEL_DECISION_SCOPE": "all", "AGENT_MODEL_DECISION_TIMEOUT_MS": "250",
			"AGENT_MODEL_DECISION_MAX_FIELDS": "8", "AGENT_MODEL_DECISION_CONCURRENCY": "256", "AGENT_MODEL_DECISION_LOG": "/var/log/waf/model.jsonl",
		}, want: modelSettings{mode: "enforce", scope: "all", threshold: 0.9, timeout: 250 * time.Millisecond, fields: 8, slots: 256, log: "/var/log/waf/model.jsonl"}, enabled: true},
		{name: "lowest values", env: map[string]string{
			"AGENT_MODEL_DECISION_THRESHOLD": "0.50", "AGENT_MODEL_DECISION_SCOPE": "allowed", "AGENT_MODEL_DECISION_TIMEOUT_MS": "100",
			"AGENT_MODEL_DECISION_MAX_FIELDS": "1", "AGENT_MODEL_DECISION_CONCURRENCY": "1",
		}, want: modelSettings{scope: "allowed", threshold: 0.50, timeout: 100 * time.Millisecond, fields: 1, slots: 1}},
		{name: "highest values", env: map[string]string{"AGENT_MODEL_DECISION_THRESHOLD": "0.99", "AGENT_MODEL_DECISION_TIMEOUT_MS": "10000"},
			want: with(func(s *modelSettings) { s.threshold, s.timeout = 0.99, 10*time.Second })},
		{name: "unknown mode", env: map[string]string{"AGENT_MODEL_DECISION": "on"}, refused: "AGENT_MODEL_DECISION must be"},
		{name: "mode in capitals", env: map[string]string{"AGENT_MODEL_DECISION": "Enforce"}, refused: "AGENT_MODEL_DECISION must be"},
		{name: "threshold too low", env: map[string]string{"AGENT_MODEL_DECISION_THRESHOLD": "0.49"}, refused: "AGENT_MODEL_DECISION_THRESHOLD"},
		{name: "threshold too high", env: map[string]string{"AGENT_MODEL_DECISION_THRESHOLD": "0.995"}, refused: "AGENT_MODEL_DECISION_THRESHOLD"},
		{name: "threshold one", env: map[string]string{"AGENT_MODEL_DECISION_THRESHOLD": "1"}, refused: "AGENT_MODEL_DECISION_THRESHOLD"},
		{name: "threshold as percent", env: map[string]string{"AGENT_MODEL_DECISION_THRESHOLD": "80"}, refused: "AGENT_MODEL_DECISION_THRESHOLD"},
		{name: "threshold with exponent", env: map[string]string{"AGENT_MODEL_DECISION_THRESHOLD": "8e-1"}, refused: "AGENT_MODEL_DECISION_THRESHOLD"},
		{name: "threshold not a number", env: map[string]string{"AGENT_MODEL_DECISION_THRESHOLD": "NaN"}, refused: "AGENT_MODEL_DECISION_THRESHOLD"},
		{name: "threshold invalid while off", env: map[string]string{"AGENT_MODEL_DECISION": "off", "AGENT_MODEL_DECISION_THRESHOLD": "high"}, refused: "AGENT_MODEL_DECISION_THRESHOLD"},
		{name: "unknown scope", env: map[string]string{"AGENT_MODEL_DECISION_SCOPE": "blocked"}, refused: "AGENT_MODEL_DECISION_SCOPE"},
		{name: "timeout too short", env: map[string]string{"AGENT_MODEL_DECISION_TIMEOUT_MS": "99"}, refused: "AGENT_MODEL_DECISION_TIMEOUT_MS"},
		{name: "timeout too long", env: map[string]string{"AGENT_MODEL_DECISION_TIMEOUT_MS": "10001"}, refused: "AGENT_MODEL_DECISION_TIMEOUT_MS"},
		{name: "timeout as duration", env: map[string]string{"AGENT_MODEL_DECISION_TIMEOUT_MS": "3s"}, refused: "AGENT_MODEL_DECISION_TIMEOUT_MS"},
		{name: "no fields", env: map[string]string{"AGENT_MODEL_DECISION_MAX_FIELDS": "0"}, refused: "AGENT_MODEL_DECISION_MAX_FIELDS"},
		{name: "too many fields", env: map[string]string{"AGENT_MODEL_DECISION_MAX_FIELDS": "9"}, refused: "AGENT_MODEL_DECISION_MAX_FIELDS"},
		{name: "no concurrency", env: map[string]string{"AGENT_MODEL_DECISION_CONCURRENCY": "0"}, refused: "AGENT_MODEL_DECISION_CONCURRENCY"},
		{name: "too much concurrency", env: map[string]string{"AGENT_MODEL_DECISION_CONCURRENCY": "257"}, refused: "AGENT_MODEL_DECISION_CONCURRENCY"},
		{name: "concurrency not whole", env: map[string]string{"AGENT_MODEL_DECISION_CONCURRENCY": "1.5"}, refused: "AGENT_MODEL_DECISION_CONCURRENCY"},
	}
	for _, item := range cases {
		got, enabled, err := modelLimits(func(key string) string { return item.env[key] })
		if item.refused != "" {
			if err == nil || !strings.Contains(err.Error(), item.refused) || enabled {
				t.Errorf("%s: want a refusal naming %q, got %v (enabled %v)", item.name, item.refused, err, enabled)
			}
			continue
		}
		if err != nil || enabled != item.enabled || got != item.want {
			t.Errorf("%s: got %+v enabled %v err %v, want %+v enabled %v", item.name, got, enabled, err, item.want, item.enabled)
		}
	}
}

func modelSampler(t *testing.T) *sampler.Sampler {
	t.Helper()
	masker, err := masking(nil)
	if err != nil {
		t.Fatal(err)
	}
	wide, err := inlineMasking(nil)
	if err != nil {
		t.Fatal(err)
	}
	built, err := sampler.New(sampler.Config{Masker: masker, Inline: wide, Send: func(context.Context, []aisample.Sample) (aisample.Sampling, error) {
		return aisample.Sampling{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return built
}

func TestModelDecisionNeedsALinkedAgent(t *testing.T) {
	env := map[string]string{}
	getenv := func(key string) string { return env[key] }
	var out bytes.Buffer
	if judging, err := modelFor(&out, agentlink.Link{}, false, nil, getenv); judging != nil || err != nil || out.Len() != 0 {
		t.Fatalf("the mode is off by default and must stay silent: %v %v %q", judging, err, out.String())
	}
	judging, err := modelFor(&out, agentlink.Link{}, false, nil, getenv)
	judging.close()
	for _, mode := range []string{"observe", "enforce"} {
		env["AGENT_MODEL_DECISION"] = mode
		judging, err = modelFor(&out, agentlink.Link{}, false, nil, getenv)
		if judging != nil || err == nil || !strings.Contains(err.Error(), "AGENT_MODEL_DECISION") || !strings.Contains(err.Error(), "control plane") || out.Len() != 0 {
			t.Fatalf("%s without a control plane must be refused: %v %v %q", mode, judging, err, out.String())
		}
	}
	env["AGENT_MODEL_DECISION_SCOPE"] = "everything"
	if _, err := modelFor(&out, agentlink.Link{}, true, modelSampler(t), getenv); err == nil || !strings.Contains(err.Error(), "AGENT_MODEL_DECISION_SCOPE") {
		t.Fatalf("an invalid setting must be refused: %v", err)
	}
}

func TestModelDecisionWiring(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENT_STATE_DIR", filepath.Join(dir, "no-identity"))
	env := map[string]string{
		"AGENT_MODEL_DECISION": "enforce", "AGENT_MODEL_DECISION_SCOPE": "all", "AGENT_MODEL_DECISION_THRESHOLD": "0.85",
		"AGENT_MODEL_DECISION_TIMEOUT_MS": "400", "AGENT_MODEL_DECISION_MAX_FIELDS": "2", "AGENT_MODEL_DECISION_CONCURRENCY": "3",
		"AGENT_MODEL_DECISION_LOG": filepath.Join(dir, "model.jsonl"),
	}
	getenv := func(key string) string { return env[key] }
	var out bytes.Buffer
	judging, err := modelFor(&out, agentlink.Link{}, true, modelSampler(t), getenv)
	if err != nil || judging == nil {
		t.Fatalf("the mode did not start: %v", err)
	}
	defer judging.close()
	if out.String() != "model decision mode enforce, scope all, threshold 0.85, timeout 400ms, at most 2 fields per request, 3 requests at once\n" {
		t.Fatalf("start-up line: %q", out.String())
	}
	judge := judging.judge
	if judge.Mode != gateway.ModelEnforce || judge.Scope != gateway.ModelScopeAll || judge.Threshold != 0.85 || judge.Timeout != 400*time.Millisecond ||
		judge.MaxFields != 2 || judge.Concurrency != 3 || judge.Samples == nil || judge.Ask == nil || judge.Log == nil {
		t.Fatalf("judge settings: %+v", judge)
	}
	if info, err := os.Stat(env["AGENT_MODEL_DECISION_LOG"]); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the log file was not created for the owner only: %v %v", info, err)
	}
	var failed *gateway.JudgeFailure
	if _, err := judge.Ask(context.Background(), modelwire.Request{RequestID: "req_1"}); !errors.As(err, &failed) || failed.Class != gateway.ModelClassIdentity {
		t.Fatalf("an agent without an identity must report the class identity, got %v", err)
	}
	env["AGENT_MODEL_DECISION_LOG"] = filepath.Join(dir, "missing", "model.jsonl")
	out.Reset()
	if judging, err := modelFor(&out, agentlink.Link{}, true, modelSampler(t), getenv); judging != nil || err == nil || !strings.Contains(err.Error(), "AGENT_MODEL_DECISION_LOG") || out.Len() != 0 {
		t.Fatalf("a log file that cannot be opened must stop the start: %v %v", judging, err)
	}
}

func TestModelRefusalIsRememberedBriefly(t *testing.T) {
	snap := reviewSnapshot(t, true)
	reviews := &review{sampler: modelSampler(t)}
	reviews.policy(snap)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		io.WriteString(w, `{"items":[]}`)
	}))
	t.Cleanup(origin.Close)
	target, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	at := time.Date(2027, 1, 5, 9, 0, 0, 0, time.UTC)
	calls, values, refuse, excerpt := 0, 0, true, ""
	gw, err := gateway.New(gateway.Options{Target: target, Transport: origin.Client().Transport, RecordCapacity: 64, Judge: &gateway.Judge{
		Mode: gateway.ModelEnforce, Scope: gateway.ModelScopeAllowed, Threshold: 0.8, MaxFields: 4, Concurrency: 4, Timeout: time.Second, Samples: reviews.sampler,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return at
		},
		Ask: func(_ context.Context, in modelwire.Request) (modelwire.Reply, error) {
			mu.Lock()
			defer mu.Unlock()
			calls++
			values += len(in.Samples)
			if refuse {
				return modelwire.Reply{Refused: "TRAFFIC_REVIEW_DISABLED"}, nil
			}
			out := modelwire.Reply{Verdicts: []modelwire.Verdict{}}
			for _, sample := range in.Samples {
				excerpt = sample.Excerpt
				out.Verdicts = append(out.Verdicts, modelwire.Verdict{ID: sample.ID, State: modelwire.StateScored, Score: 0.1})
			}
			return out, nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	gw.Swap(snap)
	step := func(d time.Duration) {
		mu.Lock()
		at = at.Add(d)
		mu.Unlock()
	}
	figures := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()
		return calls, values
	}
	visit := func() {
		t.Helper()
		req := httptest.NewRequest("GET", "/remarks?remark=lovely+shop", nil)
		req.Host, req.TLS, req.RemoteAddr = "shop.example.com", &tls.ConnectionState{}, "192.0.2.25:44321"
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d %s", rec.Code, rec.Body.String())
		}
	}
	for range 50 {
		visit()
	}
	if asked, sent := figures(); asked != 1 || sent != 0 {
		t.Fatalf("a refusing control plane was called %d times and received %d values within the hold", asked, sent)
	}
	step(5*time.Second - time.Millisecond)
	visit()
	if asked, _ := figures(); asked != 1 {
		t.Fatalf("the refusal was forgotten early, calls %d", asked)
	}
	step(time.Millisecond)
	visit()
	if asked, sent := figures(); asked != 2 || sent != 0 {
		t.Fatalf("after the hold the permission must be asked again without values: calls %d, values %d", asked, sent)
	}
	mu.Lock()
	refuse = false
	mu.Unlock()
	step(5 * time.Second)
	for range 3 {
		visit()
	}
	if asked, sent := figures(); asked != 6 || sent != 3 || excerpt != "lovely shop" {
		t.Fatalf("once permitted every request must be judged: calls %d, values %d, excerpt %q", asked, sent, excerpt)
	}
	if stats, on := gw.ModelDecisions(); !on || stats.Requests["refused"] != 52 || stats.Requests["forwarded"] != 3 || !stats.Permitted {
		t.Fatalf("counters: %+v", stats)
	}
}

func TestModelCallFailuresAreClassified(t *testing.T) {
	cases := []struct {
		err   error
		class string
	}{
		{&agentlink.Rejected{Status: 429, Code: "RATE_LIMITED"}, modelwire.ClassRateLimited},
		{&agentlink.Rejected{Status: 403, Code: "AGENT_REVOKED"}, gateway.ModelClassRejected},
		{&agentlink.Rejected{Status: 500}, gateway.ModelClassRejected},
		{errors.New("management service is unreachable"), gateway.ModelClassTransport},
		{agentlink.ErrUnreachable, gateway.ModelClassTransport},
		{agentlink.ErrIdentity, gateway.ModelClassIdentity},
		{context.DeadlineExceeded, gateway.ModelClassTransport},
		{&gateway.JudgeFailure{Class: gateway.ModelClassIdentity}, gateway.ModelClassIdentity},
	}
	for _, item := range cases {
		var failed *gateway.JudgeFailure
		if got := modelFailure(item.err); !errors.As(got, &failed) || failed.Class != item.class {
			t.Errorf("%v: class %v, want %s", item.err, got, item.class)
		}
	}
}
