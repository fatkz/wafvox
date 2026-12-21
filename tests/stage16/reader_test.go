package stage16

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"wafcore/cmd/loadgen/gen"
	"wafcore/internal/telemetry"
	"wafcore/tools/perf/measure"
	"wafcore/tools/perf/profile"
	"wafcore/tools/perf/quality"
	"wafcore/tools/perf/result"
)

func needs() []string {
	return []string{profile.NeedRates, profile.NeedLatency, profile.NeedOrigin, profile.NeedOverhead, profile.NeedAgentCPU, profile.NeedAgentMem, profile.NeedGenerator}
}

func smallCatalog() []profile.Profile {
	inline := valid()
	inline.Requires = needs()
	inline.Workload.Mix = map[string]float64{"normal": 0.8, "validation": 0.2}
	reference := valid()
	reference.ID, reference.Path, reference.Requires = "search-nginx-shop", profile.PathReference, []string{profile.NeedRates, profile.NeedLatency, profile.NeedGenerator}
	reference.Stack = profile.Stack{Basis: "NGINX has no route to the shop", Needs: "a reference virtual host"}
	long := valid()
	long.ID, long.Tier, long.Rates, long.DurationSeconds, long.WarmupSeconds, long.Requires, long.EnforceOverheadTarget = "capacity-8450", profile.TierLong, []int{8450}, 1800, 60, needs(), true
	long.Stack = profile.Stack{Basis: "one development machine", Needs: "an isolated environment with enough resources"}
	return []profile.Profile{long, inline, reference}
}

func histogram(count int, value time.Duration) gen.Histogram {
	h := telemetry.NewHistogram(telemetry.LatencyBounds)
	for range count {
		h.Observe(value)
	}
	return gen.FromSnapshot(h.Snapshot())
}

type shape struct {
	overhead time.Duration
	cpuPer   float64
}

func goodStep(p profile.Profile, rate, repetition int, s shape) result.Step {
	planned := int64(float64(rate) * p.DurationSeconds)
	warm := int64(float64(rate) * p.WarmupSeconds)
	refusals := planned / 5
	normal := planned - refusals
	warmNormal := warm - warm/5
	load := gen.Result{
		Name: p.ID, URL: "https://nginx:8443", IntendedRPS: float64(rate), StartedRPS: float64(rate), CompletedRPS: float64(planned-1) / p.DurationSeconds,
		WarmupSeconds: p.WarmupSeconds, DurationSeconds: p.DurationSeconds, MaxInFlight: p.MaxInFlight, DeadlineMS: float64(p.DeadlineMS),
		Planned: planned, Started: planned, Completed: planned, CompletedInWindow: planned - 1, InFlightAtEnd: 1, InFlightAtStart: 1,
		ExpectedRefusals: refusals, WarmupStarted: warm, WarmupNormalStarted: warmNormal,
		StatusCounts: map[string]int64{"200": normal, "400": refusals},
		Kinds:        map[string]gen.KindResult{gen.KindNormal: {Started: normal, Completed: normal, Expected: normal}, gen.KindValidation: {Started: refusals, Completed: refusals, Expected: refusals}},
		Methods:      map[string]int64{"GET": planned}, HTTPRequests: planned + warm, RequestsPerIteration: 1, ConnectionsOpened: 8, RequestsPerConnection: float64(planned+warm) / 8,
		SessionsOpened: 100, RequestsWithSession: normal - 100, UniqueRequests: planned - 3, BytesSent: planned * 60, BytesReceived: planned * 200,
		RequestBytes: gen.Sizes{Min: 30, Mean: 60, Max: 140}, MaxStartLagMS: 0.4, P99StartLagMS: 0.1, LagLimitMS: 5,
		GeneratorCPUSeconds: 0.4, GeneratorCPUUtilisation: 0.02, GeneratorCPUMeasured: true, SaturationReasons: []string{},
		Latency: gen.Latency{MinMS: 1, MeanMS: 2, P50MS: 2, P90MS: 2.4, P95MS: 2.5, P99MS: 3, MaxMS: 9}, Service: gen.Latency{MinMS: 1, MeanMS: 2, P50MS: 2, P90MS: 2.4, P95MS: 2.5, P99MS: 3, MaxMS: 9},
		LatencyHistogram: histogram(int(planned), 2*time.Millisecond), TLS: "TLS 1.3",
	}
	total := planned + warm
	half := total / 2
	deltas := []measure.AgentDelta{}
	for i, name := range []string{"https://agent:9444", "https://agent2:9444"} {
		share := half
		if i == 1 {
			share = total - half
		}
		deltas = append(deltas, measure.AgentDelta{
			Agent: name, PolicyVersion: "rev-1", RequestsTotal: float64(share), Blocked: float64(share) / 5,
			Requests:   map[string]float64{`action="allow",origin="policy"`: float64(share) * 4 / 5, `action="block",origin="validation"`: float64(share) / 5},
			Histograms: map[string]gen.Histogram{"engine": histogram(int(share), s.overhead*8/10), "overhead": histogram(int(share), s.overhead), "upstream": histogram(int(share)*4/5, time.Millisecond), "request": histogram(int(share), s.overhead+time.Millisecond)},
			CPUSeconds: new(float64(share) * s.cpuPer / 1000), ResidentBytes: new(float64(48 << 20)),
		})
	}
	merged, _ := measure.Overhead(deltas)
	stamp := time.Date(2026, 12, 18, 10, repetition, 0, 0, time.UTC).Format(time.RFC3339)
	return result.Step{
		Repetition: repetition, StartedAt: stamp, FinishedAt: stamp,
		Environment: result.Environment{
			Timestamp: stamp, SourceVersion: "0.0.0-dev", Platform: "linux/arm64", GoVersion: "go1.27.1", CPUModel: "test processor", Cores: 6, GOMAXPROCS: 6, MemoryBytes: 8 << 30,
			Network: "compose networks edge and mesh on one host", TLS: "TLS 1.3", Clients: p.MaxInFlight, Sessions: p.Sessions, RuleVersion: "rev-1", AgentCount: 2, WarmupSeconds: p.WarmupSeconds,
			Data: "search, 3747 unique requests", External: result.External{ReviewSampling: "off", LiveWrites: "unknown"},
		},
		Load:   load,
		Origin: &result.Origin{Before: 10, After: 10 + normal + warmNormal, Delta: normal + warmNormal, NormalSent: normal + warmNormal},
		Agents: &result.Agents{Count: 2, Deltas: deltas, Merged: merged, RequestsTotal: float64(total), Blocked: float64(total) / 5},
		Resources: result.Resources{
			AgentCPUSeconds: result.Measure{State: result.StateMeasured, Value: float64(total) * s.cpuPer / 1000},
			AgentCPUPer1000: result.Measure{State: result.StateMeasured, Value: s.cpuPer},
			AgentMemory:     result.Measure{State: result.StateMeasured, Value: 96 << 20},
		},
	}
}

func goodProfile(p profile.Profile, s shape) *result.ProfileResult {
	out := &result.ProfileResult{Schema: result.Schema, Profile: p, Digest: p.Digest(), State: result.StateMeasured}
	for _, rate := range p.Rates {
		entry := result.RateResult{Rate: rate}
		for repetition := 1; repetition <= p.Repetitions; repetition++ {
			entry.Steps = append(entry.Steps, goodStep(p, rate, repetition, s))
		}
		out.Rates = append(out.Rates, entry)
	}
	return out
}

func goodQuality() *quality.Report {
	return &quality.Report{
		Schema: 1, Split: quality.SplitCheck, Digest: "sha256:check", Seed: 1, Mode: quality.ModeEngine, PolicyVersion: "rev-1",
		Legitimate: quality.Totals{Total: 32000}, Violations: quality.Totals{Total: 2400, Caught: 2400},
		Classes: []quality.ClassStats{
			{Class: "search_plain", Label: quality.LabelLegitimate, Total: 32000, Allowed: 32000},
			{Class: "xss", Label: quality.LabelViolation, Group: quality.GroupSecurity, Total: 2400, Refused: 2400, Caught: 2400},
		},
		FalseRefusalTarget: quality.FalseRefusalTarget, Confidence: quality.Confidence,
	}
}

type fabric struct {
	dir     string
	inline  *result.ProfileResult
	quality *quality.Report
	extra   map[string]any
}

func write(t *testing.T, dir, name string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func fabricate(t *testing.T, s shape, change func(*fabric)) (string, result.Options) {
	t.Helper()
	f := &fabric{dir: t.TempDir(), inline: goodProfile(smallCatalog()[1], s), quality: goodQuality(), extra: map[string]any{}}
	if change != nil {
		change(f)
	}
	manifest := result.Manifest{Schema: result.Schema, RunID: "short-test", Suite: "short", SourceVersion: "0.0.0-dev"}
	if f.inline != nil {
		write(t, f.dir, "search-nginx-inline.json", f.inline)
		manifest.Profiles = append(manifest.Profiles, result.Entry{ID: "search-nginx-inline", File: "search-nginx-inline.json", State: result.StateMeasured})
	}
	if f.quality != nil {
		write(t, f.dir, result.QualityName, f.quality)
		manifest.Quality = result.QualityName
	}
	for name, value := range f.extra {
		write(t, f.dir, name, value)
	}
	write(t, f.dir, result.ManifestName, manifest)
	recorded := filepath.Join(t.TempDir(), "manifest.json")
	data, _ := json.Marshal(quality.Manifest{Schema: 1, Seed: 1, Digests: map[string]string{quality.SplitCheck: "sha256:check", quality.SplitTuning: "sha256:tuning"}, Counts: map[string]int{quality.SplitCheck: 34400}})
	os.WriteFile(recorded, data, 0o644)
	return f.dir, result.Options{Catalog: smallCatalog(), QualityManifest: recorded}
}

var calm = shape{overhead: 300 * time.Microsecond, cpuPer: 0.2}

func check(t *testing.T, dir string, opts result.Options) result.Report {
	t.Helper()
	report, err := result.Check(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func verdict(t *testing.T, report result.Report, id string) result.Verdict {
	t.Helper()
	for _, v := range report.Profiles {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("profile %s is missing from the report: %+v", id, report.Profiles)
	return result.Verdict{}
}

func printed(report result.Report) string {
	var out strings.Builder
	report.Print(&out)
	return out.String()
}

func TestReaderPassesACompleteShortSuite(t *testing.T) {
	dir, opts := fabricate(t, calm, nil)
	report := check(t, dir, opts)
	inline := verdict(t, report, "search-nginx-inline")
	if inline.Status != result.Pass || len(inline.Messages) != 0 {
		t.Fatalf("a complete profile did not pass: %+v", inline)
	}
	if report.Quality.Status != result.Pass || report.Short != result.Pass || report.ExitCode != 0 {
		t.Fatalf("quality %s %v, short suite %s, exit code %d", report.Quality.Status, report.Quality.Messages, report.Short, report.ExitCode)
	}
	if got := verdict(t, report, "search-nginx-shop"); got.Status != result.NotRun || !strings.Contains(joined(got.Messages), "NGINX has no route to the shop") {
		t.Fatalf("a profile that cannot run in the stack: %+v", got)
	}
	if got := verdict(t, report, "capacity-8450"); got.Status != result.NotRun || !strings.Contains(joined(got.Messages), "isolated environment") {
		t.Fatalf("the long profile: %+v", got)
	}
	if report.Capacity != result.NotRun || !strings.Contains(report.Statement, "target capacity not verified") {
		t.Fatalf("capacity %s, statement %q", report.Capacity, report.Statement)
	}
	text := printed(report)
	for _, want := range []string{"PASS  search-nginx-inline", "NOT_RUN  search-nginx-shop", "NOT_RUN  capacity-8450", "PASS  quality", "short suite: PASS", "capacity: NOT_RUN", "target capacity not verified"} {
		if !strings.Contains(text, want) {
			t.Errorf("the printed report misses %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "8,450 requests per second verified") || strings.Contains(strings.ToLower(text), "carries") {
		t.Errorf("the printed report makes a capacity statement:\n%s", text)
	}
}

func TestReaderFailsOnEveryBrokenCondition(t *testing.T) {
	each := func(f *fabric, change func(*result.Step)) {
		change(&f.inline.Rates[1].Steps[2])
	}
	cases := []struct {
		name    string
		change  func(*fabric)
		status  string
		message string
	}{
		{"result file missing", func(f *fabric) { f.inline = nil }, result.NotRun, "required measurement missing: no result file search-nginx-inline.json"},
		{"dropped iterations", func(f *fabric) {
			each(f, func(s *result.Step) {
				s.Load.Dropped, s.Load.Started, s.Load.Completed = 2, s.Load.Planned-2, s.Load.Planned-2
			})
		}, result.Fail, "2 dropped iterations"},
		{"unexpected errors", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.Errors = 4 })
		}, result.Fail, "unexpected error rate 0.107 percent"},
		{"unexpected statuses", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.UnexpectedStatus = 5; s.Load.StatusCounts["502"] = 5 })
		}, result.Fail, "unexpected error rate 0.133 percent"},
		{"expected refusal allowed", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.WrongAllow, s.Load.UnexpectedStatus = 1, 1 })
		}, result.Fail, "wrong decision: 1 expected refusal was allowed"},
		{"expected allow refused", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.WrongRefusal, s.Load.UnexpectedStatus = 2, 2 })
		}, result.Fail, "wrong decision: 2 expected allows were refused"},
		{"refusal reached the origin", func(f *fabric) {
			each(f, func(s *result.Step) { s.Origin.Delta++; s.Origin.After++; s.Origin.RefusalsReachingOrigin = 1 })
		}, result.Fail, "1 refusal reached the origin"},
		{"hidden origin excess", func(f *fabric) {
			each(f, func(s *result.Step) { s.Origin.Delta += 3; s.Origin.After += 3 })
		}, result.Fail, "3 refusals reached the origin"},
		{"rate not reached", func(f *fabric) {
			each(f, func(s *result.Step) {
				s.Load.CompletedInWindow = s.Load.Planned * 95 / 100
				s.Load.CompletedRPS = 237.5
			})
		}, result.Fail, "planned rate not reached"},
		{"fewer iterations started", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.Started -= 10; s.Load.StartedRPS = 240 })
		}, result.Fail, "planned rate not reached"},
		{"unfinished requests", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.Unfinished, s.Load.Completed = 20, s.Load.Planned-20 })
		}, result.Fail, "20 requests never finished"},
		{"generator saturated", func(f *fabric) {
			each(f, func(s *result.Step) {
				s.Load.Saturated, s.Load.SaturationReasons = true, []string{"start lag above the limit"}
			})
		}, result.Fail, "generator saturated: start lag above the limit"},
		{"step aborted", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.Aborted, s.Load.AbortReason = true, "unexpected answers above 50 percent" })
		}, result.Fail, "step aborted: unexpected answers above 50 percent"},
		{"two repetitions", func(f *fabric) { f.inline.Rates[0].Steps = f.inline.Rates[0].Steps[:2] }, result.NotRun, "2 repetitions at 50 requests per second, 3 required"},
		{"rate missing", func(f *fabric) { f.inline.Rates = f.inline.Rates[:1] }, result.NotRun, "required measurement missing: no steps at 250 requests per second"},
		{"agent histograms missing", func(f *fabric) {
			each(f, func(s *result.Step) { s.Agents, s.AgentsNote = nil, "agent2 could not be scraped" })
		}, result.NotRun, "required measurement missing: agent_overhead (agent2 could not be scraped)"},
		{"one histogram missing", func(f *fabric) {
			each(f, func(s *result.Step) { delete(s.Agents.Deltas[1].Histograms, "overhead") })
		}, result.NotRun, "required measurement missing: agent_overhead"},
		{"origin counter missing", func(f *fabric) {
			each(f, func(s *result.Step) { s.Origin = nil })
		}, result.NotRun, "required measurement missing: origin_counter"},
		{"agent processor time missing", func(f *fabric) {
			each(f, func(s *result.Step) {
				s.Resources.AgentCPUSeconds = result.Measure{State: result.NotRun, Reason: "the agents do not export process_cpu_seconds_total"}
				s.Resources.AgentCPUPer1000 = s.Resources.AgentCPUSeconds
			})
		}, result.NotRun, "required measurement missing: agent_cpu (the agents do not export process_cpu_seconds_total)"},
		{"agent memory missing", func(f *fabric) {
			each(f, func(s *result.Step) {
				s.Resources.AgentMemory = result.Measure{State: result.NotRun, Reason: "not exported"}
			})
		}, result.NotRun, "required measurement missing: agent_memory (not exported)"},
		{"generator processor time missing", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.GeneratorCPUMeasured, s.Load.GeneratorCPUSeconds = false, 0 })
		}, result.NotRun, "required measurement missing: generator_cpu"},
		{"latency missing", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.LatencyHistogram = gen.Histogram{} })
		}, result.NotRun, "required measurement missing: latency"},
		{"environment missing", func(f *fabric) {
			each(f, func(s *result.Step) { s.Environment.CPUModel, s.Environment.RuleVersion = "", "" })
		}, result.NotRun, "required measurement missing: environment (cpu_model, rule_version)"},
		{"shorter than the profile", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.DurationSeconds = 5 })
		}, result.NotRun, "measured 5 s of the 15 s"},
		{"another rate", func(f *fabric) {
			each(f, func(s *result.Step) { s.Load.IntendedRPS = 100 })
		}, result.NotRun, "intended rate 100"},
		{"another profile definition", func(f *fabric) { f.inline.Digest = "sha256:" + strings.Repeat("0", 64) }, result.NotRun, "another definition of the profile"},
		{"averaged agent quantiles", func(f *fabric) {
			each(f, func(s *result.Step) {
				q := s.Agents.Merged["overhead"]
				q.P99MS = 1.7
				s.Agents.Merged["overhead"] = q
			})
		}, result.Fail, "does not match the merged histogram deltas"},
		{"not run but with numbers", func(f *fabric) { f.inline.State, f.inline.Reason = result.StateNotRun, "skipped" }, result.Fail, "NOT_RUN result carries measurements"},
		{"not run", func(f *fabric) {
			f.inline.State, f.inline.Reason, f.inline.Rates = result.StateNotRun, "the entry was not reachable", nil
		}, result.NotRun, "the entry was not reachable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, opts := fabricate(t, calm, tc.change)
			report := check(t, dir, opts)
			got := verdict(t, report, "search-nginx-inline")
			if got.Status != tc.status || !strings.Contains(joined(got.Messages), tc.message) {
				t.Fatalf("status %s, messages %q, expected %s with %q", got.Status, got.Messages, tc.status, tc.message)
			}
			if report.Short != tc.status || report.ExitCode == 0 {
				t.Fatalf("short suite %s, exit code %d", report.Short, report.ExitCode)
			}
			if !strings.Contains(printed(report), tc.status+"  search-nginx-inline") || !strings.Contains(printed(report), tc.message) {
				t.Fatalf("the printed report hides the reason:\n%s", printed(report))
			}
		})
	}
}

func TestReaderAcceptsErrorsBelowTheLimit(t *testing.T) {
	dir, opts := fabricate(t, calm, func(f *fabric) {
		f.inline.Rates[1].Steps[0].Load.Errors = 3
	})
	if got := verdict(t, check(t, dir, opts), "search-nginx-inline"); got.Status != result.Pass {
		t.Fatalf("3 errors in 3750 requests are below 0.1 percent: %+v", got)
	}
}

func TestReaderJudgesQuality(t *testing.T) {
	cases := []struct {
		name    string
		change  func(*fabric)
		status  string
		message string
	}{
		{"missing", func(f *fabric) { f.quality = nil }, result.NotRun, "required measurement missing: no result file quality.json"},
		{"missed violation", func(f *fabric) {
			f.quality.Violations.Caught, f.quality.Violations.Missed = 2399, 1
			f.quality.Classes[1].Caught, f.quality.Classes[1].Missed, f.quality.Classes[1].Refused, f.quality.Classes[1].Allowed = 2399, 1, 2399, 1
		}, result.Fail, "missed"},
		{"too many false refusals", func(f *fabric) { f.quality.Legitimate.WronglyRefused = 4 }, result.Fail, "false refusal rate"},
		{"small sample", func(f *fabric) { f.quality.Legitimate.Total = 5000 }, result.NotRun, "29956"},
		{"tuning split", func(f *fabric) { f.quality.Split, f.quality.Digest = quality.SplitTuning, "sha256:tuning" }, result.Fail, "tuning"},
		{"foreign set", func(f *fabric) { f.quality.Digest = "sha256:edited" }, result.Fail, "digest"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, opts := fabricate(t, calm, tc.change)
			report := check(t, dir, opts)
			if report.Quality.Status != tc.status || !strings.Contains(joined(report.Quality.Messages), tc.message) {
				t.Fatalf("quality %s %q, expected %s with %q", report.Quality.Status, report.Quality.Messages, tc.status, tc.message)
			}
			if report.Short != tc.status || report.ExitCode == 0 {
				t.Fatalf("short suite %s, exit code %d", report.Short, report.ExitCode)
			}
		})
	}
}

func TestReaderComparesWithThePreviousComparableResult(t *testing.T) {
	previous, _ := fabricate(t, calm, nil)
	slower := shape{overhead: 500 * time.Microsecond, cpuPer: 0.2}
	costly := shape{overhead: 300 * time.Microsecond, cpuPer: 0.3}

	current, opts := fabricate(t, slower, nil)
	opts.Previous = previous
	got := verdict(t, check(t, current, opts), "search-nginx-inline")
	if got.Status != result.Fail || !strings.Contains(joined(got.Messages), "p99 of the in-agent overhead changed by +66.") || !strings.Contains(joined(got.Messages), "was not repeated") {
		t.Fatalf("a p99 change above 10 percent without a repeat: %+v", got)
	}

	current, opts = fabricate(t, costly, nil)
	opts.Previous = previous
	got = verdict(t, check(t, current, opts), "search-nginx-inline")
	if got.Status != result.Fail || !strings.Contains(joined(got.Messages), "processor cost changed by +50.0 percent") || !strings.Contains(joined(got.Messages), "was not repeated") {
		t.Fatalf("a processor cost change above 10 percent without a repeat: %+v", got)
	}

	faster := shape{overhead: 200 * time.Microsecond, cpuPer: 0.2}
	current, opts = fabricate(t, faster, nil)
	opts.Previous = previous
	if got := verdict(t, check(t, current, opts), "search-nginx-inline"); got.Status != result.Fail || !strings.Contains(joined(got.Messages), "changed by -") {
		t.Fatalf("an unexplained improvement above 10 percent must be repeated as well: %+v", got)
	}

	current, opts = fabricate(t, slower, nil)
	repeat, _ := fabricate(t, calm, nil)
	opts.Previous, opts.Repeat = previous, repeat
	got = verdict(t, check(t, current, opts), "search-nginx-inline")
	if got.Status != result.Pass || !strings.Contains(joined(got.Notes), "not reproduced by the repeat") {
		t.Fatalf("a change that the repeat did not reproduce: %+v", got)
	}

	confirmed, _ := fabricate(t, slower, nil)
	opts.Repeat = confirmed
	got = verdict(t, check(t, current, opts), "search-nginx-inline")
	if got.Status != result.Fail || !strings.Contains(joined(got.Messages), "confirmed by the repeat") || !strings.Contains(joined(got.Messages), "root cause") {
		t.Fatalf("a confirmed change without a root cause: %+v", got)
	}

	explained, opts := fabricate(t, slower, func(f *fabric) {
		f.extra[result.RootCauseName] = []result.RootCause{{Profile: "search-nginx-inline", Rate: 50, Cause: "response inspection was enabled on the search route", Reference: "docs/decisions.md K-017"}, {Profile: "search-nginx-inline", Rate: 250, Cause: "response inspection was enabled on the search route", Reference: "docs/decisions.md K-017"}}
	})
	opts.Previous, opts.Repeat = previous, confirmed
	got = verdict(t, check(t, explained, opts), "search-nginx-inline")
	if got.Status != result.Pass || !strings.Contains(joined(got.Notes), "response inspection was enabled") {
		t.Fatalf("a confirmed change with a recorded root cause: %+v", got)
	}

	current, opts = fabricate(t, calm, nil)
	opts.Previous = previous
	got = verdict(t, check(t, current, opts), "search-nginx-inline")
	if got.Status != result.Pass || !strings.Contains(joined(got.Notes), "within 10 percent") {
		t.Fatalf("an unchanged result: %+v", got)
	}

	other, _ := fabricate(t, calm, func(f *fabric) {
		for r := range f.inline.Rates {
			for s := range f.inline.Rates[r].Steps {
				f.inline.Rates[r].Steps[s].Environment.Cores = 12
			}
		}
	})
	current, opts = fabricate(t, slower, nil)
	opts.Previous = other
	got = verdict(t, check(t, current, opts), "search-nginx-inline")
	if got.Status != result.Pass || !strings.Contains(joined(got.Notes), "not comparable") || !strings.Contains(joined(got.Notes), "cores") {
		t.Fatalf("a previous result from another machine must not be compared: %+v", got)
	}

	opts.Previous = filepath.Join(t.TempDir(), "missing")
	if _, err := result.Check(current, opts); err == nil {
		t.Fatal("a previous result directory that does not exist was ignored")
	}
}

func longResult(s shape, seconds float64) *result.ProfileResult {
	p := smallCatalog()[0]
	out := &result.ProfileResult{Schema: result.Schema, Profile: p, Digest: p.Digest(), State: result.StateMeasured}
	entry := result.RateResult{Rate: 8450}
	measured := p
	measured.DurationSeconds, measured.WarmupSeconds = 20, 60
	for repetition := 1; repetition <= 3; repetition++ {
		step := goodStep(measured, 8450, repetition, s)
		step.Load.DurationSeconds = seconds
		entry.Steps = append(entry.Steps, step)
	}
	out.Rates = append(out.Rates, entry)
	return out
}

func TestLongProfilesNeedExplicitResultFiles(t *testing.T) {
	dir, opts := fabricate(t, calm, func(f *fabric) { f.extra["capacity-8450.json"] = longResult(calm, 1800) })
	report := check(t, dir, opts)
	if got := verdict(t, report, "capacity-8450"); got.Status != result.Pass {
		t.Fatalf("an explicit result of the long profile: %+v", got)
	}
	if report.Capacity != result.Pass || report.ExitCode != 0 || !strings.Contains(report.Statement, "capacity-8450") {
		t.Fatalf("capacity %s, statement %q", report.Capacity, report.Statement)
	}

	dir, opts = fabricate(t, calm, func(f *fabric) { f.extra["capacity-8450.json"] = longResult(calm, 20) })
	report = check(t, dir, opts)
	if got := verdict(t, report, "capacity-8450"); got.Status != result.NotRun || !strings.Contains(joined(got.Messages), "measured 20 s of the 1800 s") {
		t.Fatalf("a short run must not count as the long profile: %+v", got)
	}
	if report.Capacity != result.NotRun || !strings.Contains(report.Statement, "target capacity not verified") {
		t.Fatalf("capacity %s, statement %q", report.Capacity, report.Statement)
	}

	slow := shape{overhead: 2400 * time.Microsecond, cpuPer: 0.2}
	dir, opts = fabricate(t, calm, func(f *fabric) { f.extra["capacity-8450.json"] = longResult(slow, 1800) })
	report = check(t, dir, opts)
	got := verdict(t, report, "capacity-8450")
	if got.Status != result.Fail || !strings.Contains(joined(got.Messages), "in-agent overhead p95") || !strings.Contains(joined(got.Messages), "target 1 ms") {
		t.Fatalf("the overhead target of the long profile: %+v", got)
	}
	if report.Capacity != result.Fail || report.ExitCode == 0 {
		t.Fatalf("capacity %s, exit code %d", report.Capacity, report.ExitCode)
	}

	dir, opts = fabricate(t, slow, nil)
	report = check(t, dir, opts)
	short := verdict(t, report, "search-nginx-inline")
	if short.Status != result.Pass || !strings.Contains(joined(short.Notes), "overhead target not met") {
		t.Fatalf("the short profile reports the overhead target without failing on it: %+v", short)
	}
}

func TestEmptyDirectoryIsNotRunEverywhere(t *testing.T) {
	report := check(t, t.TempDir(), result.Options{Catalog: catalog(t), QualityManifest: manifestPath})
	if report.Short != result.NotRun || report.Capacity != result.NotRun || report.ExitCode == 0 || report.Quality.Status != result.NotRun {
		t.Fatalf("an empty directory: short %s, capacity %s, quality %s, exit code %d", report.Short, report.Capacity, report.Quality.Status, report.ExitCode)
	}
	if len(report.Profiles) != len(catalog(t)) {
		t.Fatalf("%d of %d profiles are listed", len(report.Profiles), len(catalog(t)))
	}
	for _, v := range report.Profiles {
		if v.Status != result.NotRun || len(v.Messages) == 0 {
			t.Errorf("%s: %+v", v.ID, v)
		}
	}
	text := printed(report)
	for _, id := range []string{"capacity-8450", "surge-16900", "scale-25000", "scale-50000", "scale-100000", "peak-200000", "soak"} {
		if !strings.Contains(text, "NOT_RUN  "+id) {
			t.Errorf("the long profile %s is not listed as NOT_RUN:\n%s", id, text)
		}
	}
	if !strings.Contains(text, "target capacity not verified") {
		t.Errorf("the statement is missing:\n%s", text)
	}
	if _, err := result.Check(filepath.Join(t.TempDir(), "absent"), result.Options{Catalog: catalog(t)}); err == nil {
		t.Error("a result directory that does not exist was read")
	}
}

func TestSummaryListsEveryProfileWithItsState(t *testing.T) {
	dir, opts := fabricate(t, calm, nil)
	text, err := result.Summary(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"search-nginx-inline", "PASS", "search-nginx-shop", "NOT_RUN", "capacity-8450", "target capacity not verified", "intended", "completed", "dropped", "p99", "in-agent overhead", "false refusal", strconv.Itoa(32000)} {
		if !strings.Contains(text, want) {
			t.Errorf("the summary misses %q:\n%s", want, text)
		}
	}
	broken := filepath.Join(dir, "search-nginx-inline.json")
	os.WriteFile(broken, []byte("{"), 0o644)
	report := check(t, dir, opts)
	if got := verdict(t, report, "search-nginx-inline"); got.Status != result.NotRun || !strings.Contains(joined(got.Messages), "could not be read") {
		t.Fatalf("a damaged result file: %+v", got)
	}
}

func TestReaderReconcilesTelemetryForTheFullProfile(t *testing.T) {
	full := smallCatalog()
	full[1].Requires = append(full[1].Requires, profile.NeedTelemetry)
	read := func(change func(*result.Step)) result.Verdict {
		dir, opts := fabricate(t, calm, func(f *fabric) {
			f.inline = goodProfile(full[1], calm)
			if change != nil {
				change(&f.inline.Rates[0].Steps[1])
			}
		})
		opts.Catalog = full
		return verdict(t, check(t, dir, opts), "search-nginx-inline")
	}
	if got := read(nil); got.Status != result.Pass {
		t.Fatalf("reconciled counters did not pass: %+v", got)
	}
	if got := read(func(s *result.Step) { s.Agents.TelemetryGap, s.Agents.RequestsTotal = -7, s.Agents.RequestsTotal-7 }); got.Status != result.Fail || !strings.Contains(joined(got.Messages), "telemetry does not reconcile") {
		t.Fatalf("seven requests missing from the agent counters: %+v", got)
	}
	if got := read(func(s *result.Step) { s.Agents, s.AgentsNote = nil, "agent could not be scraped" }); got.Status != result.NotRun || !strings.Contains(joined(got.Messages), "required measurement missing: telemetry (agent could not be scraped)") {
		t.Fatalf("missing agent counters: %+v", got)
	}
}
