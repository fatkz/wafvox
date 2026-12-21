package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func target(server *httptest.Server) Target {
	return Target{Name: "test", BaseURL: server.URL, Client: server.Client(), Expect: http.StatusOK}
}

func TestPercentilesAreExact(t *testing.T) {
	samples := make([]int64, 0, 1000)
	for i := 1000; i >= 1; i-- {
		samples = append(samples, int64(i)*int64(time.Millisecond))
	}
	l := summarize(samples)
	if l.MinMS != 1 || l.MaxMS != 1000 || l.P50MS != 500 || l.P95MS != 950 || l.P99MS != 990 || l.MeanMS != 500.5 {
		t.Fatalf("unexpected percentiles: %+v", l)
	}
	if empty := summarize(nil); empty.P99MS != 0 {
		t.Fatalf("empty sample must return zero: %+v", empty)
	}
}

func TestRunCompletesPlannedIterations(t *testing.T) {
	var hits atomic.Int64
	paths := make(chan string, 1000)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		paths <- r.URL.RequestURI()
	}))
	defer server.Close()
	result := Run(context.Background(), target(server), Plan{Rate: 200, Warmup: 250 * time.Millisecond, Duration: 500 * time.Millisecond, MaxInFlight: 64, Seed: 7})
	if result.Planned != 100 || result.Completed != 100 || result.Dropped != 0 || result.Errors != 0 || result.UnexpectedStatus != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if hits.Load() != 150 {
		t.Fatalf("request count including warmup %d, expected 150", hits.Load())
	}
	if result.AchievedRPS < 180 || result.AchievedRPS > 220 {
		t.Fatalf("achieved rate %v", result.AchievedRPS)
	}
	if result.Latency.P50MS <= 0 || result.Latency.P99MS < result.Latency.P50MS {
		t.Fatalf("unexpected latency summary: %+v", result.Latency)
	}
	close(paths)
	unique := map[string]bool{}
	for path := range paths {
		if !strings.HasPrefix(path, "/search?q=") {
			t.Fatalf("unexpected request: %s", path)
		}
		unique[path] = true
	}
	if len(unique) < 100 {
		t.Fatalf("request variety too low: %d", len(unique))
	}
}

func TestSlowTargetProducesDroppedIterations(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(400 * time.Millisecond)
	}))
	defer server.Close()
	result := Run(context.Background(), target(server), Plan{Rate: 100, Duration: 500 * time.Millisecond, MaxInFlight: 4, Seed: 7})
	if result.Planned != 50 || result.Dropped == 0 || result.Completed+result.Dropped != result.Planned {
		t.Fatalf("dropped iterations were not counted on a slow target: %+v", result)
	}
	if result.Completed > 8 {
		t.Fatalf("concurrency limit exceeded: %+v", result)
	}
}

func TestUnexpectedStatusAndErrorsAreCounted(t *testing.T) {
	var n atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1)%2 == 0 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	result := Run(context.Background(), target(server), Plan{Rate: 100, Duration: 400 * time.Millisecond, MaxInFlight: 16, Seed: 7})
	if result.UnexpectedStatus != 20 || result.Completed != 40 {
		t.Fatalf("unexpected status count: %+v", result)
	}
	server.Close()
	failed := Run(context.Background(), target(server), Plan{Rate: 100, Duration: 200 * time.Millisecond, MaxInFlight: 16, Seed: 7})
	if failed.Errors != 20 || failed.Completed != 0 {
		t.Fatalf("connection error count: %+v", failed)
	}
}

func TestVerdictFailsOnIncompleteRuns(t *testing.T) {
	ok := Result{Name: "a", Planned: 100, Completed: 100}
	if failures := verdict([]Result{ok}); len(failures) != 0 {
		t.Fatalf("clean run was reported failed: %v", failures)
	}
	for name, bad := range map[string]Result{
		"dropped": {Name: "a", Planned: 100, Completed: 99, Dropped: 1},
		"error":   {Name: "a", Planned: 100, Completed: 99, Errors: 1},
		"status":  {Name: "a", Planned: 100, Completed: 100, UnexpectedStatus: 1},
		"empty":   {Name: "a"},
	} {
		if failures := verdict([]Result{ok, bad}); len(failures) == 0 {
			t.Errorf("%s run was reported passed", name)
		}
	}
}

func TestGeneratedQueriesStayWithinPolicy(t *testing.T) {
	for i := 0; i < 5000; i++ {
		path := searchPath(7, i)
		if !strings.HasPrefix(path, "/search?q=") || len(path) > 300 || strings.ContainsAny(path, "<>;'\"") {
			t.Fatalf("generated request is outside policy: %s", path)
		}
	}
	if searchPath(7, 1) != searchPath(7, 1) || searchPath(7, 1) == searchPath(8, 1) {
		t.Fatal("generation must depend on the seed and be repeatable")
	}
}

func TestRenderProducesMarkdownSummary(t *testing.T) {
	report := `{"profile":"local-250","status":"FAIL","failures":["agent-inline: 2 iterations dropped"],"started_at":"2026-12-17T22:00:00Z","finished_at":"2026-12-17T22:00:30Z","environment":{"platform":"linux/arm64","cpus":6,"go":"go1.27.5","version":"0.0.0-dev","note":"trial"},"runs":[{"name":"agent-inline","planned":100,"completed":98,"dropped":2,"achieved_rps":49,"latency":{"p50_ms":1.5,"p95_ms":2.5,"p99_ms":3.5,"max_ms":9}}],"agent":{"engine":{"count":98,"mean_ms":0.3,"p50_ms":0.25,"p95_ms":0.6,"p99_ms":1.1}},"targets":{"overhead_p95_within":true,"overhead_p99_within":false,"capacity_8450_rps":"NOT_RUN"}}`
	var out strings.Builder
	if err := render(strings.NewReader(report), &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"## local-250 · FAIL", "| agent-inline | 100 | 98 | 2 |", "| engine | 98 | 0.300 | 0.250 | 0.600 | 1.100 |", "NOT_RUN", "FAILED: agent-inline: 2 iterations dropped"} {
		if !strings.Contains(text, want) {
			t.Errorf("summary is missing %q:\n%s", want, text)
		}
	}
	if err := render(strings.NewReader("broken"), &out); err == nil {
		t.Fatal("broken report was accepted")
	}
}
