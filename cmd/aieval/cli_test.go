package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fakeKey = "ck_test_CLI_SECRET_VALUE_0123456789"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func withTransport(t *testing.T, transport http.RoundTripper) {
	t.Helper()
	previous := transportFactory
	transportFactory = func() http.RoundTripper { return transport }
	t.Cleanup(func() { transportFactory = previous })
}

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func invoke(t *testing.T, getenv func(string) string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr, getenv)
	return code, stdout.String(), stderr.String()
}

func readRun(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("run file could not be read: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("the run file should be JSON: %v", err)
	}
	return decoded
}

func fakeCeleris(t *testing.T, hits *atomic.Int64) http.RoundTripper {
	t.Helper()
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		hits.Add(1)
		if req.URL.Host != "inference.celeris.ai" || req.Header.Get("Authorization") != "Bearer "+fakeKey {
			t.Errorf("the request should go to the fixed address with the Bearer credential: %s", req.URL.Host)
		}
		payload, _ := io.ReadAll(req.Body)
		var body struct {
			State struct {
				Value string `json:"value"`
			} `json:"state"`
			Questions map[string]json.RawMessage `json:"questions"`
		}
		_ = json.Unmarshal(payload, &body)
		score := 0.1
		if strings.ContainsAny(body.State.Value, "<>';|") || strings.Contains(body.State.Value, "..") {
			score = 0.9
		}
		answers := map[string]any{}
		for name := range body.Questions {
			answers[name] = map[string]any{"type": "noul", "noul": score}
		}
		out, _ := json.Marshal(map[string]any{"model": "celeris-1.1-decision", "answers": answers, "usage": map[string]any{"input_tokens": 200, "output_tokens": 0}})
		header := http.Header{}
		header.Set("Content-Type", "application/json")
		header.Set("Server-Timing", "processing;dur=12.5")
		header.Set("X-Request-Id", "req-cli")
		return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(bytes.NewReader(out)), Request: req}, nil
	})
}

func TestEvalWithLocalProviderNeedsNoKey(t *testing.T) {
	dir := t.TempDir()
	withTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Errorf("the local provider should not make a network call")
		return nil, io.EOF
	}))
	code, stdout, stderr := invoke(t, env(nil), "eval", "--suite", "decision", "--provider", "local", "--split", "dev",
		"--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json"), "--name", "local-dev")
	if code != 0 {
		t.Fatalf("the local evaluation should succeed, code %d output %s %s", code, stdout, stderr)
	}
	result := readRun(t, filepath.Join(dir, "local-dev.json"))
	if result["source"] != "simulated-local" || result["provider"] != "local" || result["kind"] != "eval-decision" {
		t.Fatalf("the local run should be labelled as a simulation, got %v %v %v", result["source"], result["provider"], result["kind"])
	}
	samples, _ := loadDataset(datasetDir, "dev")
	records := result["records"].([]any)
	if len(records) != len(samples) || len(samples) == 0 {
		t.Fatalf("one record per sample was expected, %d records %d samples", len(records), len(samples))
	}
	first := records[0].(map[string]any)
	if first["id"] == "" || first["scores"] == nil || first["label"] == "" {
		t.Fatalf("the record should carry an ID, label and score: %v", first)
	}
	if !strings.Contains(stdout, "simulation") || !strings.Contains(stdout, "samples") {
		t.Fatalf("a readable summary was expected, got: %s", stdout)
	}
}

func TestCelerisProviderRequiresKey(t *testing.T) {
	dir := t.TempDir()
	withTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Errorf("no network call should be made without a key")
		return nil, io.EOF
	}))
	for _, command := range []string{"smoke", "eval", "bench"} {
		code, _, stderr := invoke(t, env(nil), command, "--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json"))
		if code == 0 || !strings.Contains(stderr, "CELERIS_API_KEY") {
			t.Fatalf("%s: a descriptive error was expected without a key, code %d output %s", command, code, stderr)
		}
	}
}

func TestRunRefusedWhenPlanExceedsBudget(t *testing.T) {
	dir := t.TempDir()
	var hits atomic.Int64
	withTransport(t, fakeCeleris(t, &hits))
	code, stdout, stderr := invoke(t, env(map[string]string{"CELERIS_API_KEY": fakeKey}), "eval", "--suite", "decision", "--split", "dev",
		"--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json"), "--max-usd", "0.000001", "--name", "rejected")
	if code == 0 || hits.Load() != 0 {
		t.Fatalf("a plan over budget should be rejected without making a call, code %d requests %d", code, hits.Load())
	}
	if !strings.Contains(stderr, "budget") {
		t.Fatalf("the rejection should be explained as a budget reason: %s", stderr)
	}
	if strings.Contains(stdout+stderr, fakeKey) {
		t.Fatalf("the key should not leak into the output")
	}
	code, _, stderr = invoke(t, env(map[string]string{"CELERIS_API_KEY": fakeKey}), "eval", "--suite", "decision", "--split", "dev",
		"--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json"), "--max-usd", "0.95", "--name", "rejected")
	if code == 0 || !strings.Contains(stderr, "0.90") {
		t.Fatalf("a cap above 0.90 USD should be rejected, code %d output %s", code, stderr)
	}
}

func TestEvalBenchAndReportAgainstDouble(t *testing.T) {
	dir := t.TempDir()
	runs := filepath.Join(dir, "runs")
	ledger := filepath.Join(dir, "spend.json")
	var hits atomic.Int64
	withTransport(t, fakeCeleris(t, &hits))
	getenv := env(map[string]string{"CELERIS_API_KEY": fakeKey})
	var all strings.Builder
	steps := [][]string{
		{"eval", "--suite", "decision", "--split", "dev", "--variant", "standard", "--name", "dev-standard", "--limit", "60"},
		{"eval", "--suite", "decision", "--split", "test", "--variant", "standard", "--name", "test-standard", "--limit", "60"},
		{"eval", "--suite", "decision", "--split", "test", "--variant", "standard", "--questions", "3", "--name", "test-q3", "--limit", "20"},
		{"bench", "--suite", "latency", "--n", "12", "--name", "bench-latency"},
		{"bench", "--suite", "concurrency", "--levels", "1,3", "--n", "9", "--name", "bench-conc"},
		{"bench", "--suite", "memo", "--n", "8", "--name", "bench-memo"},
	}
	for _, step := range steps {
		args := append(step, "--dataset", datasetDir, "--out", runs, "--ledger", ledger)
		code, stdout, stderr := invoke(t, getenv, args...)
		all.WriteString(stdout + stderr)
		if code != 0 {
			t.Fatalf("%v should succeed, code %d output %s %s", step, code, stdout, stderr)
		}
	}
	if hits.Load() != 60+60+20+12+18+8 {
		t.Fatalf("the expected call count was 178, got %d", hits.Load())
	}
	dev := readRun(t, filepath.Join(runs, "dev-standard.json"))
	if dev["source"] != "test-double" || dev["model"] != "celeris-1.1-decision" {
		t.Fatalf("a run over the fake transport should not be labelled as the real API, got %v", dev["source"])
	}
	record := dev["records"].([]any)[0].(map[string]any)
	if record["input_tokens"].(float64) != 200 || record["cost_nano_usd"].(float64) != 800 || record["server_ms"].(float64) != 12.5 {
		t.Fatalf("the record should carry usage, cost and server time: %v", record)
	}
	out := filepath.Join(dir, "benchmarks")
	code, stdout, stderr := invoke(t, getenv, "report", "--runs", runs, "--out", out, "--ledger", ledger)
	all.WriteString(stdout + stderr)
	if code != 0 {
		t.Fatalf("the report should be produced, code %d output %s %s", code, stdout, stderr)
	}
	raw, err := os.ReadFile(filepath.Join(out, "results.json"))
	if err != nil {
		t.Fatalf("results.json should be written: %v", err)
	}
	var results struct {
		Budget struct {
			SpentNanoUSD int64 `json:"spent_nano_usd"`
			CapNanoUSD   int64 `json:"cap_nano_usd"`
		} `json:"budget"`
		Runs []struct {
			Name           string  `json:"name"`
			Source         string  `json:"source"`
			SampleSize     int     `json:"sample_size"`
			Success        int     `json:"success"`
			RPS            float64 `json:"requests_per_second"`
			Latency        Summary `json:"latency_ms"`
			Classification *struct {
				Threshold       float64   `json:"threshold"`
				ThresholdSource string    `json:"threshold_source"`
				Confusion       Confusion `json:"confusion"`
				F1              float64   `json:"f1"`
				PerCategory     map[string]struct {
					Confusion Confusion `json:"confusion"`
				} `json:"per_category"`
			} `json:"classification"`
			Cost struct {
				Per100kUSD float64 `json:"per_100k_requests_usd"`
				Per1MUSD   float64 `json:"per_1m_requests_usd"`
			} `json:"cost"`
		} `json:"runs"`
		Comparisons map[string]json.RawMessage `json:"comparisons"`
	}
	if err := json.Unmarshal(raw, &results); err != nil {
		t.Fatalf("results.json could not be decoded: %v", err)
	}
	if results.Budget.SpentNanoUSD != 178*800 || results.Budget.CapNanoUSD != 900_000_000 {
		t.Fatalf("the budget summary should match the ledger, got %+v", results.Budget)
	}
	byName := map[string]int{}
	for i, item := range results.Runs {
		byName[item.Name] = i
	}
	test := results.Runs[byName["test-standard"]]
	if test.SampleSize != 60 || test.Success != 60 || test.Classification == nil || test.Latency.N != 60 || test.RPS <= 0 {
		t.Fatalf("the test run should be summarised, got %+v", test)
	}
	if test.Classification.ThresholdSource != "dev-standard" {
		t.Fatalf("the test threshold should come from the dev run, source %q", test.Classification.ThresholdSource)
	}
	total := test.Classification.Confusion.TP + test.Classification.Confusion.FP + test.Classification.Confusion.TN + test.Classification.Confusion.FN
	if total != 60 || len(test.Classification.PerCategory) == 0 {
		t.Fatalf("the confusion matrix should cover all samples and categories, total %d", total)
	}
	if test.Cost.Per100kUSD < 0.0799 || test.Cost.Per100kUSD > 0.0801 || test.Cost.Per1MUSD < 0.799 || test.Cost.Per1MUSD > 0.801 {
		t.Fatalf("for 200 input tokens, 100 thousand requests should cost 0.08 USD and 1 million requests 0.80 USD; got %+v", test.Cost)
	}
	for _, key := range []string{"local_rules_only", "local_rules_plus_ai"} {
		if !strings.Contains(string(results.Comparisons[key]), "NOT_RUN") {
			t.Fatalf("the %s comparison should be marked NOT_RUN: %s", key, results.Comparisons[key])
		}
	}
	for _, key := range []string{"memo", "concurrency", "questions_per_call"} {
		if len(results.Comparisons[key]) == 0 {
			t.Fatalf("the %s comparison should be present in the report", key)
		}
	}
	file, err := os.Open(filepath.Join(out, "results.csv"))
	if err != nil {
		t.Fatalf("results.csv should be written: %v", err)
	}
	defer file.Close()
	rows, err := csv.NewReader(file).ReadAll()
	if err != nil || len(rows) < 20 || rows[0][0] != "run" {
		t.Fatalf("results.csv should have a header and rows: %v rows %d", err, len(rows))
	}
	entries, _ := os.ReadDir(runs)
	for _, entry := range entries {
		content, _ := os.ReadFile(filepath.Join(runs, entry.Name()))
		all.Write(content)
	}
	csvRaw, _ := os.ReadFile(filepath.Join(out, "results.csv"))
	ledgerRaw, _ := os.ReadFile(ledger)
	all.Write(raw)
	all.Write(csvRaw)
	all.Write(ledgerRaw)
	if strings.Contains(all.String(), fakeKey) || strings.Contains(all.String(), "CLI_SECRET") {
		t.Fatalf("the key should not leak into the output, run file, report or ledger")
	}
	if !strings.Contains(stdout, "Total spending") {
		t.Fatalf("the report summary should show total spending: %s", stdout)
	}
}

func TestEvalRetriesTransientFailuresInLaterPass(t *testing.T) {
	dir := t.TempDir()
	previous := retryPassPause
	retryPassPause = func(bool) time.Duration { return 0 }
	t.Cleanup(func() { retryPassPause = previous })
	var hits, healthy atomic.Int64
	inner := fakeCeleris(t, &healthy)
	withTransport(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if hits.Add(1) <= 3 {
			return &http.Response{StatusCode: 503, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
		}
		return inner.RoundTrip(req)
	}))
	code, stdout, stderr := invoke(t, env(map[string]string{"CELERIS_API_KEY": fakeKey}), "eval", "--suite", "decision", "--split", "dev", "--limit", "6",
		"--concurrency", "1", "--http1", "--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json"), "--name", "passes")
	if code != 0 {
		t.Fatalf("the evaluation should complete, code %d output %s %s", code, stdout, stderr)
	}
	result := readRun(t, filepath.Join(dir, "passes.json"))
	if result["params"].(map[string]any)["http"] != "1.1" {
		t.Fatalf("the HTTP version should be written to the run parameters: %v", result["params"])
	}
	recovered := 0
	for _, raw := range result["records"].([]any) {
		record := raw.(map[string]any)
		if record["error"] != nil {
			t.Fatalf("transient errors should recover on the next pass: %v", record)
		}
		if record["first_pass_error"] != nil {
			recovered++
		}
	}
	if recovered == 0 || healthy.Load() != 6 {
		t.Fatalf("the first-pass error should be kept in the record and 6 samples scored in the end, recovered %d successful calls %d", recovered, healthy.Load())
	}
}

func TestUnknownCommandShowsUsage(t *testing.T) {
	code, _, stderr := invoke(t, env(nil), "publish")
	if code == 0 || !strings.Contains(stderr, "smoke") || !strings.Contains(stderr, "report") {
		t.Fatalf("an unknown command should show the usage text, code %d output %s", code, stderr)
	}
}
