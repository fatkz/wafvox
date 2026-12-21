package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/jev"
)

func jevKey() string {
	return "tsk-" + strings.Repeat("v", 28)
}

type providerHits struct {
	celeris atomic.Int64
	jev     atomic.Int64
}

func fakeProviders(t *testing.T, hits *providerHits) http.RoundTripper {
	t.Helper()
	celeris := fakeCeleris(t, &hits.celeris)
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "inference.celeris.ai" {
			return celeris.RoundTrip(req)
		}
		hits.jev.Add(1)
		if req.Method != http.MethodPost || req.URL.String() != "https://api.typesafe.ai/v1/systemone" || req.Header.Get("Authorization") != "Bearer "+jevKey() {
			t.Errorf("the request should be a POST to the fixed TypeSafe address with the Bearer credential, got %s %s", req.Method, req.URL)
		}
		payload, _ := io.ReadAll(req.Body)
		var body struct {
			Model string `json:"model"`
			State struct {
				Value string `json:"value"`
			} `json:"state"`
			Questions map[string]json.RawMessage `json:"questions"`
		}
		if err := json.Unmarshal(payload, &body); err != nil || body.Model != "jev-1.16.0" {
			t.Errorf("the body should name the pinned model, got %s", payload)
		}
		score := 0.2
		if strings.ContainsAny(body.State.Value, "<>';|") || strings.Contains(body.State.Value, "..") {
			score = 0.8
		}
		answers := map[string]any{}
		for name := range body.Questions {
			answers[name] = map[string]any{"type": "noul", "noul": score}
		}
		out, _ := json.Marshal(map[string]any{"model": "jev-1.16.0", "answers": answers, "usage": map[string]any{"input_tokens": 300, "output_tokens": 20}})
		header := http.Header{}
		header.Set("Content-Type", "application/json")
		header.Set("X-Typesafe-Request-Id", "req-cli-jev")
		return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(bytes.NewReader(out)), Request: req}, nil
	})
}

func bothKeys() func(string) string {
	return env(map[string]string{"CELERIS_API_KEY": fakeKey, jev.KeyVariable: jevKey()})
}

func jevCostOf300Tokens() map[int64]bool {
	model := jev.DefaultSettings().Models[jev.Model]
	allowed := map[int64]bool{}
	for _, period := range model.Prices {
		allowed[period.Price.Cost(300, 0, 20)] = true
	}
	return allowed
}

func TestJevProviderWithoutKeyMakesNoNetworkCall(t *testing.T) {
	dir := t.TempDir()
	var hits providerHits
	withTransport(t, fakeProviders(t, &hits))
	getenv := env(map[string]string{"CELERIS_API_KEY": fakeKey})
	for _, command := range []string{"smoke", "eval", "bench"} {
		code, stdout, stderr := invoke(t, getenv, command, "--provider", "jev", "--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json"))
		if code == 0 || !strings.Contains(stderr, "TYPESAFE_API_KEY") || !strings.Contains(stderr, "not configured") {
			t.Fatalf("%s: without the key the jev provider should report that it is not configured, code %d output %s %s", command, code, stdout, stderr)
		}
	}
	if hits.jev.Load() != 0 || hits.celeris.Load() != 0 {
		t.Fatalf("no network call should be made without the key, got %d and %d", hits.jev.Load(), hits.celeris.Load())
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") && entry.Name() != "spend.json" {
			t.Fatalf("no run file should be written for a provider that is not configured, found %s", entry.Name())
		}
	}
	code, _, stderr := invoke(t, getenv, "eval", "--suite", "decision", "--split", "dev", "--limit", "3", "--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json"), "--name", "celeris-only")
	if code != 0 || hits.celeris.Load() != 3 || hits.jev.Load() != 0 {
		t.Fatalf("the celeris provider should work exactly as before without a TypeSafe key, code %d output %s", code, stderr)
	}
	code, _, stderr = invoke(t, getenv, "eval", "--provider", "typesafe", "--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json"))
	if code == 0 || !strings.Contains(stderr, "celeris, jev or local") {
		t.Fatalf("an unknown provider should be refused with the list of providers, code %d output %s", code, stderr)
	}
}

func TestJevDecisionRunsAgainstDouble(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "spend.json")
	var hits providerHits
	withTransport(t, fakeProviders(t, &hits))
	var all strings.Builder
	steps := [][]string{
		{"eval", "--suite", "decision", "--provider", "jev", "--split", "dev", "--limit", "25", "--name", "jev-dev"},
		{"eval", "--suite", "decision", "--provider", "jev", "--split", "dev", "--questions", "3", "--limit", "5", "--name", "jev-q3"},
		{"bench", "--suite", "latency", "--provider", "jev", "--n", "6", "--name", "jev-latency"},
		{"bench", "--suite", "concurrency", "--provider", "jev", "--levels", "1,2", "--n", "4", "--name", "jev-conc"},
		{"bench", "--suite", "memo", "--provider", "jev", "--n", "5", "--name", "jev-memo"},
		{"bench", "--suite", "cold", "--provider", "jev", "--n", "2", "--http1", "--name", "jev-cold"},
	}
	for _, step := range steps {
		code, stdout, stderr := invoke(t, bothKeys(), append(step, "--dataset", datasetDir, "--out", dir, "--ledger", ledger)...)
		all.WriteString(stdout + stderr)
		if code != 0 {
			t.Fatalf("%v should succeed, code %d output %s %s", step, code, stdout, stderr)
		}
		if !strings.Contains(stdout, "test double") || !strings.Contains(stdout, "jev-1.16.0") {
			t.Fatalf("%v: the summary should name the model and say that a test double answered: %s", step, stdout)
		}
	}
	if hits.jev.Load() != 25+5+6+8+5+2 || hits.celeris.Load() != 0 {
		t.Fatalf("51 calls to the jev double and none to celeris were expected, got %d and %d", hits.jev.Load(), hits.celeris.Load())
	}
	result := readRun(t, filepath.Join(dir, "jev-dev.json"))
	if result["provider"] != "jev" || result["source"] != "test-double" || result["model"] != "jev-1.16.0" || result["kind"] != "eval-decision" {
		t.Fatalf("the run should be labelled with the jev provider, the pinned model and the test double source, got %v %v %v", result["provider"], result["source"], result["model"])
	}
	if result["prices_checked_at"] != jev.DefaultSettings().CheckedAt || result["prices_checked_at"] == "" {
		t.Fatalf("the run should carry the date of the jev price table, got %v", result["prices_checked_at"])
	}
	if result["planned_calls"].(float64) != 25 || result["planned_worst_nano_usd"].(float64) <= 0 {
		t.Fatalf("the plan should hold the call count and a worst-case cost, got %v %v", result["planned_calls"], result["planned_worst_nano_usd"])
	}
	records := result["records"].([]any)
	if len(records) != 25 {
		t.Fatalf("one record per sample was expected, got %d", len(records))
	}
	record := records[0].(map[string]any)
	if record["input_tokens"].(float64) != 300 || record["output_tokens"].(float64) != 20 || !jevCostOf300Tokens()[int64(record["cost_nano_usd"].(float64))] {
		t.Fatalf("the record should carry the usage returned by the provider and a cost from the dated price table: %v", record)
	}
	if record["has_request_id"] != true || record["scores"] == nil || record["label"] == "" || record["attempts"].(float64) != 1 {
		t.Fatalf("the record should carry the score, label, attempt count and request id mark: %v", record)
	}
	three := readRun(t, filepath.Join(dir, "jev-q3.json"))["records"].([]any)[0].(map[string]any)
	if len(three["scores"].(map[string]any)) != 3 {
		t.Fatalf("three named questions should produce three scores, got %v", three["scores"])
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		content, _ := os.ReadFile(filepath.Join(dir, entry.Name()))
		all.Write(content)
	}
	if strings.Contains(all.String(), jevKey()) || strings.Contains(all.String(), fakeKey) {
		t.Fatalf("no key may appear in the output, the run files or the ledger")
	}
}

func TestJevSupportsClassificationOnly(t *testing.T) {
	dir := t.TempDir()
	var hits providerHits
	withTransport(t, fakeProviders(t, &hits))
	common := []string{"--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json")}
	for name, getenv := range map[string]func(string) string{"with the key": bothKeys(), "without the key": env(nil)} {
		code, _, stderr := invoke(t, getenv, append([]string{"eval", "--suite", "draft", "--provider", "jev"}, common...)...)
		if code == 0 || !strings.Contains(stderr, "draft") || !strings.Contains(stderr, "not supported") {
			t.Fatalf("%s: drafting with jev should be refused as not supported, code %d output %s", name, code, stderr)
		}
	}
	code, _, stderr := invoke(t, bothKeys(), append([]string{"eval", "--suite", "errors", "--provider", "jev"}, common...)...)
	if code == 0 || !strings.Contains(stderr, "celeris") {
		t.Fatalf("the errors suite should stay limited to celeris, code %d output %s", code, stderr)
	}
	if hits.jev.Load() != 0 || hits.celeris.Load() != 0 {
		t.Fatalf("refused suites should make no network call, got %d and %d", hits.jev.Load(), hits.celeris.Load())
	}
	code, stdout, stderr := invoke(t, bothKeys(), append([]string{"smoke", "--provider", "jev", "--name", "jev-smoke"}, common...)...)
	if code != 0 || hits.jev.Load() != 2 || hits.celeris.Load() != 0 {
		t.Fatalf("the jev smoke test should make two decision calls and nothing else, code %d calls %d output %s %s", code, hits.jev.Load(), stdout, stderr)
	}
	if !strings.Contains(stdout, "drafting is not supported") || strings.Contains(stdout, "smoke-draft") {
		t.Fatalf("the smoke output should say that drafting is not supported and show no draft row: %s", stdout)
	}
	smoke := readRun(t, filepath.Join(dir, "jev-smoke.json"))
	if len(smoke["records"].([]any)) != 2 || smoke["model"] != "jev-1.16.0" || smoke["planned_calls"].(float64) != 2 {
		t.Fatalf("the smoke run file should hold the two decision records only, got %v", smoke)
	}
}

func TestJevPlanOverBudgetIsRefused(t *testing.T) {
	dir := t.TempDir()
	var hits providerHits
	withTransport(t, fakeProviders(t, &hits))
	args := []string{"eval", "--suite", "decision", "--provider", "jev", "--split", "dev", "--dataset", datasetDir, "--out", dir, "--ledger", filepath.Join(dir, "spend.json"), "--name", "jev-rejected"}
	code, stdout, stderr := invoke(t, bothKeys(), append(args, "--max-usd", "0.000001")...)
	if code == 0 || hits.jev.Load() != 0 || !strings.Contains(stderr, "budget") {
		t.Fatalf("a jev plan over budget should be rejected without a call, code %d calls %d output %s", code, hits.jev.Load(), stderr)
	}
	if strings.Contains(stdout+stderr, jevKey()) {
		t.Fatalf("the key should not leak into the output")
	}
	code, _, stderr = invoke(t, bothKeys(), append(args, "--max-usd", "0.95")...)
	if code == 0 || !strings.Contains(stderr, "0.90") || hits.jev.Load() != 0 {
		t.Fatalf("the hard cap of 0.90 USD should apply to jev as well, code %d output %s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "jev-rejected.json")); err == nil {
		t.Fatalf("a rejected plan should not leave a run file")
	}
}

type comparisonFile struct {
	Comparisons struct {
		Providers []struct {
			Split        string `json:"split"`
			Variant      string `json:"variant"`
			Questions    string `json:"questions"`
			SameSamples  bool   `json:"same_samples"`
			Samples      int    `json:"samples"`
			CommonScored int    `json:"scored_by_every_present_provider"`
			Note         string `json:"note"`
			Providers    []struct {
				Provider  string `json:"provider"`
				Status    string `json:"status"`
				Statement string `json:"statement"`
				Run       string `json:"run"`
				Source    string `json:"source"`
				Model     string `json:"model"`
				Samples   int    `json:"samples"`
				Scored    int    `json:"scored"`
				Metrics   *struct {
					Threshold       float64   `json:"threshold"`
					ThresholdSource string    `json:"threshold_source"`
					Confusion       Confusion `json:"confusion"`
				} `json:"metrics"`
				CostPer1MUSD *float64 `json:"cost_per_1m_requests_usd"`
			} `json:"providers"`
		} `json:"providers"`
	} `json:"comparisons"`
}

func readComparisons(t *testing.T, path string) comparisonFile {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("results.json should be written: %v", err)
	}
	var out comparisonFile
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("results.json could not be decoded: %v", err)
	}
	return out
}

func TestReportPlacesProvidersSideBySide(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "spend.json")
	var hits providerHits
	withTransport(t, fakeProviders(t, &hits))
	evaluate := func(runs, provider, split, name, limit string) {
		t.Helper()
		code, stdout, stderr := invoke(t, bothKeys(), "eval", "--suite", "decision", "--provider", provider, "--split", split, "--limit", limit, "--name", name,
			"--dataset", datasetDir, "--out", runs, "--ledger", ledger)
		if code != 0 {
			t.Fatalf("run %s should succeed, code %d output %s %s", name, code, stdout, stderr)
		}
	}
	report := func(runs, out string) (comparisonFile, string) {
		t.Helper()
		code, stdout, stderr := invoke(t, bothKeys(), "report", "--runs", runs, "--out", out, "--dataset", datasetDir, "--ledger", ledger)
		if code != 0 {
			t.Fatalf("the report should be produced, code %d output %s %s", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, jevKey()) {
			t.Fatalf("the key should not leak into the report output")
		}
		return readComparisons(t, filepath.Join(out, "results.json")), stdout
	}
	full := filepath.Join(dir, "full")
	for _, provider := range []string{"celeris", "jev", "local"} {
		evaluate(full, provider, "dev", provider+"-dev", "30")
		evaluate(full, provider, "test", provider+"-test", "30")
	}
	results, stdout := report(full, filepath.Join(dir, "full-report"))
	if len(results.Comparisons.Providers) != 2 {
		t.Fatalf("one comparison per split was expected, got %d", len(results.Comparisons.Providers))
	}
	for _, group := range results.Comparisons.Providers {
		if !group.SameSamples || group.Samples != 30 || group.CommonScored != 30 || group.Variant != "standard" || group.Questions != "1" || len(group.Providers) != 3 {
			t.Fatalf("every provider should have been asked the same 30 labelled samples, got %+v", group)
		}
		wanted := map[string]string{"celeris": statusDouble, "jev": statusDouble, "local": statusSimulated}
		for index, name := range []string{"celeris", "jev", "local"} {
			row := group.Providers[index]
			if row.Provider != name || row.Status != wanted[name] || row.Run != name+"-"+group.Split || row.Samples != 30 || row.Scored != 30 {
				t.Fatalf("%s %s: the row should name its run and status, got %+v", group.Split, name, row)
			}
			if row.Status == statusMeasured || !strings.Contains(row.Statement, "not a measurement") {
				t.Fatalf("%s %s: a double or a simulation must never be presented as measured, got %q %q", group.Split, name, row.Status, row.Statement)
			}
			if row.Metrics == nil || row.Metrics.Confusion.Total() != 30 {
				t.Fatalf("%s %s: metrics over the common samples were expected, got %+v", group.Split, name, row.Metrics)
			}
			if group.Split == "test" && row.Metrics.ThresholdSource != name+"-dev" {
				t.Fatalf("%s: the threshold should come from the provider's own dev run, got %q", name, row.Metrics.ThresholdSource)
			}
			if (row.CostPer1MUSD != nil) != (name != "local") {
				t.Fatalf("%s: cost is reported for provider calls only, got %v", name, row.CostPer1MUSD)
			}
		}
	}
	for _, line := range []string{"Provider comparison", "celeris: test double, not a measurement", "jev: test double, not a measurement", "local: simulation, not a measurement"} {
		if !strings.Contains(stdout, line) {
			t.Fatalf("the report output should contain %q: %s", line, stdout)
		}
	}
	partial := filepath.Join(dir, "partial")
	evaluate(partial, "celeris", "test", "celeris-test", "30")
	evaluate(partial, "local", "test", "local-test", "30")
	results, stdout = report(partial, filepath.Join(dir, "partial-report"))
	if len(results.Comparisons.Providers) != 1 {
		t.Fatalf("one comparison was expected, got %d", len(results.Comparisons.Providers))
	}
	absent := results.Comparisons.Providers[0].Providers[1]
	if absent.Provider != "jev" || absent.Status != statusAbsent || absent.Run != "" || absent.Model != "" || absent.Samples != 0 || absent.Metrics != nil || absent.CostPer1MUSD != nil {
		t.Fatalf("a provider without a run file should be listed as absent without any number, got %+v", absent)
	}
	if !strings.Contains(absent.Statement, "nothing is estimated") || !strings.Contains(stdout, "jev: absent") {
		t.Fatalf("the absence should be stated in the file and in the output: %q %s", absent.Statement, stdout)
	}
	uneven := filepath.Join(dir, "uneven")
	evaluate(uneven, "celeris", "test", "celeris-test", "30")
	evaluate(uneven, "jev", "test", "jev-test", "20")
	results, stdout = report(uneven, filepath.Join(dir, "uneven-report"))
	group := results.Comparisons.Providers[0]
	if group.SameSamples || !strings.Contains(group.Note, "differ") || !strings.Contains(stdout, "NOT COMPARABLE") {
		t.Fatalf("runs over different sample sets must not be compared, got %+v %s", group, stdout)
	}
	for _, row := range group.Providers {
		if row.Metrics != nil {
			t.Fatalf("side-by-side metrics should be withheld when the sample sets differ, got %+v", row)
		}
	}
}

func syntheticRun(name, provider, source, split string, failing string) RunFile {
	run := RunFile{
		Name: name, Kind: "eval-decision", Source: source, Provider: provider, Model: provider + "-model",
		StartedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), Params: map[string]string{"split": split, "variant": "standard", "questions": "1"},
	}
	for index := range 10 {
		record := Record{ID: fmt.Sprintf("s-%02d", index), Label: labelOK, Category: "synthetic", Policy: "product-search", Language: "en", LatencyMs: 12, InputTokens: 300, CostNanoUSD: 6300, Attempts: 1}
		score := 0.1
		if index%2 == 0 {
			record.Label = labelViolation
			score = 0.9
		}
		record.Scores = map[string]float64{ai.QuestionContradictsUse: score}
		if record.ID == failing {
			record.Scores = nil
			record.Error = "unavailable"
		}
		run.Records = append(run.Records, record)
	}
	return run
}

func TestProviderStatusIsMeasuredOnlyForRealRuns(t *testing.T) {
	runs := []RunFile{
		syntheticRun("celeris-real", "celeris", sourceReal, "test", ""),
		syntheticRun("jev-real", "jev", sourceReal, "test", "s-03"),
		syntheticRun("local-sim", "local", sourceSimulated, "test", ""),
		syntheticRun("jev-double-older", "jev", sourceDouble, "test", ""),
	}
	runs[3].StartedAt = runs[3].StartedAt.Add(time.Hour)
	reports := make([]RunReport, len(runs))
	for index, run := range runs {
		reports[index] = summarizeRun(run)
		reports[index].Classification = classify(run, 0.5, "fixed 0.5 (no matching dev run)")
	}
	groups := providerComparisons(runs, reports)
	if len(groups) != 1 || len(groups[0].Providers) != 3 {
		t.Fatalf("one comparison with three provider rows was expected, got %+v", groups)
	}
	group := groups[0]
	if !group.SameSamples || group.Samples != 10 || group.CommonScored != 9 {
		t.Fatalf("the comparison should cover the nine samples scored by every provider, got %+v", group)
	}
	celeris, typesafe, local := group.Providers[0], group.Providers[1], group.Providers[2]
	if celeris.Status != statusMeasured || typesafe.Status != statusMeasured || local.Status != statusSimulated {
		t.Fatalf("only runs against the real API are measured, got %s %s %s", celeris.Status, typesafe.Status, local.Status)
	}
	if typesafe.Run != "jev-real" || typesafe.Failed != 1 || typesafe.Scored != 9 || celeris.Scored != 10 {
		t.Fatalf("a real run should be preferred over a later test double and failures should be shown, got %+v", typesafe)
	}
	for _, row := range group.Providers {
		if row.Metrics == nil || row.Metrics.Confusion.Total() != 9 || row.Metrics.Precision != 1 || row.Metrics.Recall != 1 {
			t.Fatalf("%s: metrics should be computed on the nine common samples, got %+v", row.Provider, row.Metrics)
		}
	}
	if celeris.CostPer1MUSD == nil || local.CostPer1MUSD != nil || local.LatencyP50Ms != nil {
		t.Fatalf("cost and latency belong to provider calls only")
	}
	relabelled := syntheticRun("jev-relabelled", "jev", sourceReal, "test", "")
	relabelled.Records[0].Label = labelOK
	mixed := []RunFile{runs[0], relabelled}
	mixedReports := []RunReport{reports[0], summarizeRun(relabelled)}
	mixedReports[1].Classification = classify(relabelled, 0.5, "fixed 0.5 (no matching dev run)")
	if group := providerComparisons(mixed, mixedReports)[0]; group.SameSamples || group.Providers[0].Metrics != nil {
		t.Fatalf("the same ids with different labels are not the same labelled samples, got %+v", group)
	}
}
