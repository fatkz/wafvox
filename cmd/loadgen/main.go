package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"time"

	"wafcore/cmd/loadgen/gen"
	"wafcore/internal/buildinfo"
	"wafcore/internal/session"
	"wafcore/internal/telemetry"
	"wafcore/internal/tlsx"
)

type Target struct {
	Name    string
	BaseURL string
	Host    string
	Client  *http.Client
	Expect  int
}

type Plan struct {
	Rate        int
	Warmup      time.Duration
	Duration    time.Duration
	MaxInFlight int
	Seed        uint64
}

type Latency struct {
	MinMS  float64 `json:"min_ms"`
	MeanMS float64 `json:"mean_ms"`
	P50MS  float64 `json:"p50_ms"`
	P90MS  float64 `json:"p90_ms"`
	P95MS  float64 `json:"p95_ms"`
	P99MS  float64 `json:"p99_ms"`
	MaxMS  float64 `json:"max_ms"`
}

type Result struct {
	Name             string  `json:"name"`
	URL              string  `json:"url"`
	Rate             int     `json:"rate"`
	WarmupSeconds    float64 `json:"warmup_seconds"`
	DurationSeconds  float64 `json:"duration_seconds"`
	MaxInFlight      int     `json:"max_in_flight"`
	Planned          int64   `json:"planned"`
	Completed        int64   `json:"completed"`
	Dropped          int64   `json:"dropped"`
	Errors           int64   `json:"errors"`
	UnexpectedStatus int64   `json:"unexpected_status"`
	AchievedRPS      float64 `json:"achieved_rps"`
	MaxStartLagMS    float64 `json:"max_start_lag_ms"`
	Latency          Latency `json:"latency"`
}

type Quantiles struct {
	Count  uint64  `json:"count"`
	MeanMS float64 `json:"mean_ms"`
	P50MS  float64 `json:"p50_ms"`
	P95MS  float64 `json:"p95_ms"`
	P99MS  float64 `json:"p99_ms"`
}

type Report struct {
	Profile     string               `json:"profile"`
	Status      string               `json:"status"`
	Failures    []string             `json:"failures"`
	StartedAt   time.Time            `json:"started_at"`
	FinishedAt  time.Time            `json:"finished_at"`
	Environment map[string]any       `json:"environment"`
	Runs        []Result             `json:"runs"`
	Agent       map[string]Quantiles `json:"agent"`
	Targets     map[string]any       `json:"targets"`
}

var words = gen.Words

func searchPath(seed uint64, i int) string {
	r := rand.New(rand.NewPCG(seed, uint64(i)+1))
	q := words[r.IntN(len(words))] + " " + words[r.IntN(len(words))] + " " + fmt.Sprintf("%d", 100+r.IntN(9900))
	path := "/search?q=" + url.QueryEscape(q)
	if r.IntN(3) > 0 {
		path += fmt.Sprintf("&page=%d", 1+r.IntN(100))
	}
	return path
}

func summarize(samples []int64) Latency {
	return Latency(gen.Summarize(samples))
}

func Run(ctx context.Context, target Target, plan Plan) Result {
	source := gen.SourceFunc(func(i int) gen.Item {
		return gen.Item{Kind: gen.KindNormal, Class: gen.ClassSearch, Method: http.MethodGet, Path: searchPath(plan.Seed, i), Expect: []int{target.Expect}}
	})
	out := gen.Run(ctx, gen.Target{Name: target.Name, BaseURL: target.BaseURL, Host: target.Host, Client: target.Client}, gen.Plan{Rate: plan.Rate, Warmup: plan.Warmup, Duration: plan.Duration, MaxInFlight: plan.MaxInFlight}, source)
	result := Result{
		Name: target.Name, URL: target.BaseURL, Rate: plan.Rate, WarmupSeconds: plan.Warmup.Seconds(), DurationSeconds: plan.Duration.Seconds(), MaxInFlight: plan.MaxInFlight,
		Planned: out.Planned, Completed: out.Completed, Dropped: out.Dropped, Errors: out.Errors + out.Unfinished, UnexpectedStatus: out.UnexpectedStatus,
		MaxStartLagMS: out.MaxStartLagMS, Latency: Latency(out.Latency),
	}
	if plan.Duration > 0 {
		result.AchievedRPS = float64(result.Completed) / plan.Duration.Seconds()
	}
	return result
}

func verdict(runs []Result) []string {
	failures := []string{}
	for _, run := range runs {
		switch {
		case run.Planned == 0:
			failures = append(failures, run.Name+": no planned requests")
		case run.Dropped != 0:
			failures = append(failures, fmt.Sprintf("%s: %d iterations dropped", run.Name, run.Dropped))
		case run.Errors != 0:
			failures = append(failures, fmt.Sprintf("%s: %d connection errors", run.Name, run.Errors))
		case run.UnexpectedStatus != 0:
			failures = append(failures, fmt.Sprintf("%s: %d unexpected status codes", run.Name, run.UnexpectedStatus))
		case run.Completed != run.Planned:
			failures = append(failures, fmt.Sprintf("%s: %d planned, %d completed", run.Name, run.Planned, run.Completed))
		}
	}
	return failures
}

func client(cfg *tls.Config, connections int) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     cfg,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConns:        connections,
			MaxIdleConnsPerHost: connections,
			IdleConnTimeout:     30 * time.Second,
			ForceAttemptHTTP2:   false,
		},
	}
}

func require(key string) (string, error) {
	value := os.Getenv(key)
	if value == "" {
		return "", errors.New("environment variable is not defined: " + key)
	}
	return value, nil
}

func scrape(admin *http.Client, base string) (map[string]telemetry.Snapshot, error) {
	resp, err := admin.Get(base + "/metrics")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metrics endpoint status %d", resp.StatusCode)
	}
	out := map[string]telemetry.Snapshot{}
	for key, name := range map[string]string{"engine": "waf_engine_duration_seconds", "overhead": "waf_overhead_duration_seconds", "upstream": "waf_upstream_duration_seconds", "request": "waf_request_duration_seconds"} {
		snapshot, err := telemetry.ParsePrometheus(string(body), name)
		if err != nil {
			return nil, err
		}
		out[key] = snapshot
	}
	return out, nil
}

func quantiles(s telemetry.Snapshot) Quantiles {
	q := Quantiles{Count: s.Count, P50MS: s.Quantile(0.50) * 1000, P95MS: s.Quantile(0.95) * 1000, P99MS: s.Quantile(0.99) * 1000}
	if s.Count > 0 {
		q.MeanMS = s.Sum / float64(s.Count) * 1000
	}
	return q
}

type profile struct {
	plan Plan
	note string
}

var profiles = map[string]profile{
	"stage02-short": {plan: Plan{Rate: 250, Warmup: 2 * time.Second, Duration: 4 * time.Second, MaxInFlight: 256, Seed: 20261217}, note: "Local short profile. Intended for function and obvious regressions, not as capacity evidence."},
	"local-50":      {plan: Plan{Rate: 50, Warmup: 3 * time.Second, Duration: 20 * time.Second, MaxInFlight: 256, Seed: 20261217}, note: "Local short profile, 50 requests/s."},
	"local-250":     {plan: Plan{Rate: 250, Warmup: 3 * time.Second, Duration: 20 * time.Second, MaxInFlight: 512, Seed: 20261217}, note: "Local short profile, 250 requests/s."},
	"local-1000":    {plan: Plan{Rate: 1000, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 1024, Seed: 20261217}, note: "Local short profile, 1,000 requests/s. The load generator, agent and origin share the same virtual machine."},
	"local-2000":    {plan: Plan{Rate: 2000, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 2048, Seed: 20261217}, note: "Local short profile, 2,000 requests/s. The load generator, agent and origin share the same virtual machine."},
	"local-2500":    {plan: Plan{Rate: 2500, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 2560, Seed: 20261217}, note: "Local ceiling step, 2,500 requests/s for 15 seconds. The load generator, agent and origin share the same virtual machine; a pass is not capacity evidence."},
	"local-3000":    {plan: Plan{Rate: 3000, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 3072, Seed: 20261217}, note: "Local ceiling step, 3,000 requests/s for 15 seconds. The load generator, agent and origin share the same virtual machine; a pass is not capacity evidence."},
	"local-3500":    {plan: Plan{Rate: 3500, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 3584, Seed: 20261217}, note: "Local ceiling step, 3,500 requests/s for 15 seconds. The load generator, agent and origin share the same virtual machine; a pass is not capacity evidence."},
	"local-4000":    {plan: Plan{Rate: 4000, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 4096, Seed: 20261217}, note: "Local ceiling step, 4,000 requests/s for 15 seconds. The load generator, agent and origin share the same virtual machine; a pass is not capacity evidence."},
	"local-6000":    {plan: Plan{Rate: 6000, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 6144, Seed: 20261217}, note: "Local ceiling step, 6,000 requests/s for 15 seconds. The load generator, agent and origin share the same virtual machine; a pass is not capacity evidence."},
	"local-8450":    {plan: Plan{Rate: 8450, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 9216, Seed: 20261217}, note: "Local ceiling step, 8,450 requests/s for 15 seconds. The load generator, agent and origin share the same virtual machine; a pass is not capacity evidence."},
	"local-12000":   {plan: Plan{Rate: 12000, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 12288, Seed: 20261217}, note: "Local ceiling step, 12,000 requests/s for 15 seconds. The load generator, agent and origin share the same virtual machine; a pass is not capacity evidence."},
	"local-16900":   {plan: Plan{Rate: 16900, Warmup: 3 * time.Second, Duration: 15 * time.Second, MaxInFlight: 17408, Seed: 20261217}, note: "Local ceiling step, 16,900 requests/s for 15 seconds. The load generator, agent and origin share the same virtual machine; a pass is not capacity evidence."},
}

func execute(ctx context.Context, name string) (*Report, error) {
	selected, ok := profiles[name]
	if !ok {
		return nil, errors.New("unknown profile: " + name)
	}
	dir, err := require("SECRETS_DIR")
	if err != nil {
		return nil, err
	}
	urls := map[string]string{}
	for _, key := range []string{"SHOP_URL", "GATEWAY_URL", "GATEWAY_HOST", "AGENT_ADMIN_URL"} {
		if urls[key], err = require(key); err != nil {
			return nil, err
		}
	}
	originTLS, err := tlsx.Client(dir, "shop", true)
	if err != nil {
		return nil, err
	}
	gatewayTLS, err := tlsx.Client(dir, urls["GATEWAY_HOST"], false)
	if err != nil {
		return nil, err
	}
	adminTLS, err := tlsx.Client(dir, "agent", true)
	if err != nil {
		return nil, err
	}
	admin := client(adminTLS, 2)
	report := &Report{
		Profile: name, StartedAt: time.Now().UTC(), Failures: []string{}, Agent: map[string]Quantiles{},
		Environment: map[string]any{
			"go": runtime.Version(), "platform": runtime.GOOS + "/" + runtime.GOARCH, "cpus": runtime.NumCPU(), "gomaxprocs": runtime.GOMAXPROCS(0),
			"version": buildinfo.Version, "note": selected.note, "tls": "TLS 1.3, HTTP/1.1 keep-alive", "generator": "open model, constant arrival rate",
		},
	}
	direct := Run(ctx, Target{Name: "origin-direct", BaseURL: urls["SHOP_URL"], Client: client(originTLS, selected.plan.MaxInFlight), Expect: http.StatusOK}, selected.plan)
	report.Runs = append(report.Runs, direct)
	before, err := scrape(admin, urls["AGENT_ADMIN_URL"])
	if err != nil {
		return nil, err
	}
	inline := Run(ctx, Target{Name: "agent-inline", BaseURL: urls["GATEWAY_URL"], Host: urls["GATEWAY_HOST"], Client: client(gatewayTLS, selected.plan.MaxInFlight), Expect: http.StatusOK}, selected.plan)
	report.Runs = append(report.Runs, inline)
	after, err := scrape(admin, urls["AGENT_ADMIN_URL"])
	if err != nil {
		return nil, err
	}
	for key := range after {
		report.Agent[key] = quantiles(after[key].Sub(before[key]))
	}
	report.Failures = verdict(report.Runs)
	report.Status = "PASS"
	if len(report.Failures) > 0 {
		report.Status = "FAIL"
	}
	report.Targets = map[string]any{
		"overhead_p95_target_ms": 1.0,
		"overhead_p99_target_ms": 2.0,
		"overhead_p95_within":    report.Agent["overhead"].P95MS <= 1.0,
		"overhead_p99_within":    report.Agent["overhead"].P99MS <= 2.0,
		"capacity_8450_rps":      "NOT_RUN",
	}
	report.FinishedAt = time.Now().UTC()
	return report, nil
}

func render(in io.Reader, out io.Writer) error {
	var report Report
	if err := json.NewDecoder(in).Decode(&report); err != nil {
		return errors.New("report could not be read")
	}
	fmt.Fprintf(out, "## %s · %s\n\n", report.Profile, report.Status)
	fmt.Fprintf(out, "- Started %s, finished %s\n", report.StartedAt.Format(time.RFC3339), report.FinishedAt.Format(time.RFC3339))
	fmt.Fprintf(out, "- Environment: %v, %v cores, %v, version %v\n", report.Environment["platform"], report.Environment["cpus"], report.Environment["go"], report.Environment["version"])
	fmt.Fprintf(out, "- Note: %v\n\n", report.Environment["note"])
	fmt.Fprintln(out, "| Path | Planned | Completed | Dropped | Errors | Unexpected status | Requests/s | p50 ms | p95 ms | p99 ms | Max ms | Generator lag ms |")
	fmt.Fprintln(out, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
	for _, run := range report.Runs {
		fmt.Fprintf(out, "| %s | %d | %d | %d | %d | %d | %.1f | %.3f | %.3f | %.3f | %.3f | %.3f |\n", run.Name, run.Planned, run.Completed, run.Dropped, run.Errors, run.UnexpectedStatus, run.AchievedRPS, run.Latency.P50MS, run.Latency.P95MS, run.Latency.P99MS, run.Latency.MaxMS, run.MaxStartLagMS)
	}
	fmt.Fprint(out, "\nIn-agent measurement (histogram delta, mergeable buckets)\n\n")
	fmt.Fprintln(out, "| Measure | Count | Mean ms | p50 ms | p95 ms | p99 ms |")
	fmt.Fprintln(out, "|---|---:|---:|---:|---:|---:|")
	for _, key := range []string{"engine", "overhead", "upstream", "request"} {
		q := report.Agent[key]
		fmt.Fprintf(out, "| %s | %d | %.3f | %.3f | %.3f | %.3f |\n", key, q.Count, q.MeanMS, q.P50MS, q.P95MS, q.P99MS)
	}
	fmt.Fprintf(out, "\nTarget comparison: overhead p95 ≤ 1 ms %v, p99 ≤ 2 ms %v, 8,450 requests/s capacity %v\n", report.Targets["overhead_p95_within"], report.Targets["overhead_p99_within"], report.Targets["capacity_8450_rps"])
	for _, failure := range report.Failures {
		fmt.Fprintf(out, "- FAILED: %s\n", failure)
	}
	return nil
}

type specTarget struct {
	Name       string `json:"name"`
	BaseURL    string `json:"base_url"`
	Host       string `json:"host"`
	ServerName string `json:"server_name"`
	Identity   bool   `json:"identity"`
}

type specPlan struct {
	Rate            int     `json:"rate"`
	WarmupSeconds   float64 `json:"warmup_seconds"`
	DurationSeconds float64 `json:"duration_seconds"`
	MaxInFlight     int     `json:"max_in_flight"`
	DeadlineMS      float64 `json:"deadline_ms"`
	Sessions        int     `json:"sessions"`
}

type spec struct {
	Target   specTarget   `json:"target"`
	Plan     specPlan     `json:"plan"`
	Workload gen.Workload `json:"workload"`
}

func seconds(value float64) time.Duration {
	return time.Duration(value * float64(time.Second))
}

func readSpec(in io.Reader) (spec, gen.Source, error) {
	var s spec
	decoder := json.NewDecoder(in)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&s); err != nil {
		return s, nil, errors.New("specification could not be read: " + err.Error())
	}
	if s.Target.BaseURL == "" || s.Plan.Rate <= 0 || s.Plan.DurationSeconds <= 0 || s.Plan.MaxInFlight <= 0 {
		return s, nil, errors.New("specification needs a target, a rate, a duration and a concurrency limit")
	}
	source, err := s.Workload.Source()
	return s, source, err
}

func runSpec(ctx context.Context, in io.Reader, out io.Writer) error {
	s, source, err := readSpec(in)
	if err != nil {
		return err
	}
	dir, err := require("SECRETS_DIR")
	if err != nil {
		return err
	}
	name := s.Target.ServerName
	if name == "" {
		name = s.Target.Host
	}
	cfg, err := tlsx.Client(dir, name, s.Target.Identity)
	if err != nil {
		return err
	}
	plan := gen.Plan{
		Rate: s.Plan.Rate, Warmup: seconds(s.Plan.WarmupSeconds), Duration: seconds(s.Plan.DurationSeconds), MaxInFlight: s.Plan.MaxInFlight,
		Deadline: seconds(s.Plan.DeadlineMS / 1000), Sessions: s.Plan.Sessions, SessionCookie: session.CookieName,
	}
	result := gen.Run(ctx, gen.Target{Name: s.Target.Name, BaseURL: s.Target.BaseURL, Host: s.Target.Host, Client: client(cfg, s.Plan.MaxInFlight)}, plan, source)
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func main() {
	name := flag.String("profile", "stage02-short", "profile to run")
	asMarkdown := flag.Bool("render", false, "render the report on standard input as a Markdown summary")
	fromSpec := flag.Bool("spec", false, "run the single step described by the JSON specification on standard input and print its result")
	flag.Parse()
	if *fromSpec {
		if err := runSpec(context.Background(), os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "step could not be run:", err)
			os.Exit(2)
		}
		return
	}
	if *asMarkdown {
		if err := render(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}
	report, err := execute(context.Background(), *name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "measurement could not be run:", err)
		os.Exit(2)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	encoder.Encode(report)
	if report.Status != "PASS" {
		os.Exit(1)
	}
}
