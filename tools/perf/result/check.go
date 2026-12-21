package result

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"wafcore/cmd/loadgen/gen"
	"wafcore/tools/perf/measure"
	"wafcore/tools/perf/profile"
	"wafcore/tools/perf/quality"
)

const missing = "required measurement missing: "

func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, into)
}

func WriteJSON(dir, name string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0o644)
}

func directory(path, what string) error {
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("%s %s is not a readable directory", what, path)
	}
	return nil
}

func count(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func because(reason string) string {
	if reason == "" {
		return ""
	}
	return " (" + reason + ")"
}

func agentPath(p profile.Profile) bool {
	return p.Needs(profile.NeedOverhead) || p.Needs(profile.NeedTelemetry) || p.Needs(profile.NeedAgentCPU)
}

func environmentGaps(p profile.Profile, env Environment) []string {
	var gaps []string
	add := func(empty bool, name string) {
		if empty {
			gaps = append(gaps, name)
		}
	}
	add(env.Timestamp == "", "timestamp")
	add(env.SourceVersion == "", "source_version")
	add(env.CPUModel == "", "cpu_model")
	add(env.Cores <= 0, "cores")
	add(env.MemoryBytes == 0, "memory_bytes")
	add(env.Network == "", "network")
	add(env.TLS == "", "tls")
	add(env.Clients <= 0, "clients")
	add(agentPath(p) && env.RuleVersion == "", "rule_version")
	add(agentPath(p) && env.AgentCount <= 0, "agent_count")
	add(env.WarmupSeconds <= 0, "warmup_seconds")
	add(env.Data == "", "data")
	return gaps
}

func samples(h gen.Histogram) uint64 {
	var total uint64
	for _, c := range h.Counts {
		total += c
	}
	return total
}

func differs(a, b float64) bool {
	return math.Abs(a-b) > 1e-6*math.Max(1, math.Max(math.Abs(a), math.Abs(b)))
}

type findings struct {
	failures, gaps, notes []string
}

func (f *findings) fail(format string, args ...any) {
	f.failures = append(f.failures, fmt.Sprintf(format, args...))
}

func (f *findings) gap(format string, args ...any) {
	f.gaps = append(f.gaps, fmt.Sprintf(format, args...))
}

func (f *findings) note(format string, args ...any) {
	f.notes = append(f.notes, fmt.Sprintf(format, args...))
}

func judgeStep(f *findings, p profile.Profile, rate int, step Step) {
	at := fmt.Sprintf("%d requests per second, repetition %d: ", rate, step.Repetition)
	load := step.Load
	if load.Planned <= 0 {
		f.gap("%s%srates", at, missing)
		return
	}
	if load.IntendedRPS != float64(rate) {
		f.gap("%sintended rate %g, the profile defines %d", at, load.IntendedRPS, rate)
	}
	if load.DurationSeconds < p.DurationSeconds {
		f.gap("%smeasured %g s of the %g s the profile defines", at, load.DurationSeconds, p.DurationSeconds)
	}
	if load.WarmupSeconds < p.WarmupSeconds {
		f.gap("%swarm-up of %g s, the profile defines %g s", at, load.WarmupSeconds, p.WarmupSeconds)
	}
	if p.Needs(profile.NeedLatency) && (samples(load.LatencyHistogram) == 0 || len(load.LatencyHistogram.Counts) != len(load.LatencyHistogram.Bounds)+1) {
		f.gap("%s%slatency", at, missing)
	}
	if names := environmentGaps(p, step.Environment); len(names) > 0 {
		f.gap("%s%senvironment (%s)", at, missing, strings.Join(names, ", "))
	}
	if p.Needs(profile.NeedGenerator) && !load.GeneratorCPUMeasured {
		f.gap("%s%sgenerator_cpu", at, missing)
	}
	if p.Needs(profile.NeedOrigin) && step.Origin == nil {
		f.gap("%s%sorigin_counter", at, missing)
	}
	if p.Needs(profile.NeedOverhead) || p.Needs(profile.NeedTelemetry) {
		switch merged, err := mergedAgents(step); {
		case step.Agents == nil:
			if p.Needs(profile.NeedOverhead) {
				f.gap("%s%sagent_overhead%s", at, missing, because(step.AgentsNote))
			}
			if p.Needs(profile.NeedTelemetry) {
				f.gap("%s%stelemetry%s", at, missing, because(step.AgentsNote))
			}
		case err != nil || merged["overhead"].Count == 0:
			if p.Needs(profile.NeedOverhead) {
				reason := "no sample in the step"
				if err != nil {
					reason = err.Error()
				}
				f.gap("%s%sagent_overhead (%s)", at, missing, reason)
			}
		default:
			reported := step.Agents.Merged["overhead"]
			if differs(reported.P99MS, merged["overhead"].P99MS) || differs(reported.P95MS, merged["overhead"].P95MS) || reported.Count != merged["overhead"].Count {
				f.fail("%sthe reported in-agent overhead (p99 %.3f ms over %d samples) does not match the merged histogram deltas (p99 %.3f ms over %d samples)", at, reported.P99MS, reported.Count, merged["overhead"].P99MS, merged["overhead"].Count)
			}
			if p.Needs(profile.NeedTelemetry) && step.Agents.TelemetryGap != 0 {
				f.fail("%stelemetry does not reconcile: the agents counted %.0f requests, the generator received %d answers", at, step.Agents.RequestsTotal, load.HTTPRequests-load.Errors)
			}
		}
	}
	if p.Needs(profile.NeedAgentCPU) && step.Resources.AgentCPUSeconds.State != StateMeasured {
		f.gap("%s%sagent_cpu%s", at, missing, because(step.Resources.AgentCPUSeconds.Reason))
	}
	if p.Needs(profile.NeedAgentMem) && step.Resources.AgentMemory.State != StateMeasured {
		f.gap("%s%sagent_memory%s", at, missing, because(step.Resources.AgentMemory.Reason))
	}
	if load.Aborted {
		f.fail("%sstep aborted: %s", at, load.AbortReason)
	}
	if load.Dropped > 0 {
		f.fail("%s%s", at, count(load.Dropped, "dropped iteration", "dropped iterations"))
	}
	if unexpected := load.Errors + load.UnexpectedStatus; load.Started > 0 && float64(unexpected) >= ErrorRateLimit*float64(load.Started) {
		f.fail("%sunexpected error rate %.3f percent (%d errors and %d unexpected answers in %d requests), the limit is below 0.1 percent", at, 100*float64(unexpected)/float64(load.Started), load.Errors, load.UnexpectedStatus, load.Started)
	}
	if load.WrongAllow > 0 {
		f.fail("%swrong decision: %s allowed", at, count(load.WrongAllow, "expected refusal was", "expected refusals were"))
	}
	if load.WrongRefusal > 0 {
		f.fail("%swrong decision: %s refused", at, count(load.WrongRefusal, "expected allow was", "expected allows were"))
	}
	if step.Origin != nil {
		if excess := max(step.Origin.RefusalsReachingOrigin, step.Origin.Delta-step.Origin.NormalSent); excess > 0 {
			f.fail("%s%s the origin (origin counter +%d, %d requests were expected to pass)", at, count(excess, "refusal reached", "refusals reached"), step.Origin.Delta, step.Origin.NormalSent)
		}
	}
	if load.Started != load.Planned || float64(load.CompletedInWindow) < (1-RateTolerance)*float64(load.Planned) {
		f.fail("%splanned rate not reached: intended %g, started %.1f, completed %.1f requests per second", at, load.IntendedRPS, load.StartedRPS, load.CompletedRPS)
	}
	if load.Unfinished > 0 {
		f.fail("%s%s", at, count(load.Unfinished, "request never finished", "requests never finished"))
	}
	if load.Saturated {
		f.fail("%sgenerator saturated: %s", at, strings.Join(load.SaturationReasons, "; "))
	}
	if load.DeadlineMissed > 0 {
		f.note("%s%d answers arrived after the deadline of %g ms", at, load.DeadlineMissed, load.DeadlineMS)
	}
}

func mergedAgents(step Step) (map[string]measure.Quantiles, error) {
	if step.Agents == nil {
		return nil, errors.New("no agent was measured")
	}
	return measure.Overhead(step.Agents.Deltas)
}

type figures struct {
	metric   string
	unit     string
	value    float64
	cost     float64
	hasCost  bool
	overhead measure.Quantiles
	inAgent  bool
	env      Environment
	ok       bool
}

func summarize(rate RateResult) figures {
	out := figures{}
	if len(rate.Steps) == 0 {
		return out
	}
	out.env = rate.Steps[0].Environment
	var deltas []measure.AgentDelta
	var latencies []gen.Histogram
	cpu, requests := 0.0, 0.0
	out.hasCost = true
	for _, step := range rate.Steps {
		latencies = append(latencies, step.Load.LatencyHistogram)
		if step.Agents != nil {
			deltas = append(deltas, step.Agents.Deltas...)
			requests += step.Agents.RequestsTotal
		}
		if step.Resources.AgentCPUSeconds.State == StateMeasured {
			cpu += step.Resources.AgentCPUSeconds.Value
		} else {
			out.hasCost = false
		}
	}
	if out.hasCost && requests > 0 {
		out.cost = cpu / requests * 1000
	} else {
		out.hasCost = false
	}
	if merged, err := measure.Merge(deltas, "overhead"); err == nil && samples(merged) > 0 {
		out.overhead, out.inAgent = measure.Summarize(merged), true
		out.metric, out.unit, out.value, out.ok = "p99 of the in-agent overhead", "ms", out.overhead.P99MS, true
		return out
	}
	if merged, err := measure.MergeHistograms(latencies); err == nil && samples(merged) > 0 {
		out.metric, out.unit, out.value, out.ok = "p99 of the end-to-end latency", "ms", measure.Summarize(merged).P99MS, true
	}
	return out
}

func incomparable(a, b Environment) []string {
	var names []string
	add := func(same bool, name string) {
		if !same {
			names = append(names, name)
		}
	}
	add(a.CPUModel == b.CPUModel, "cpu_model")
	add(a.Cores == b.Cores, "cores")
	add(a.MemoryBytes == b.MemoryBytes, "memory_bytes")
	add(a.Platform == b.Platform, "platform")
	add(a.AgentCount == b.AgentCount, "agent_count")
	add(a.RuleVersion == b.RuleVersion, "rule_version")
	add(a.TLS == b.TLS, "tls")
	add(a.Clients == b.Clients, "clients")
	return names
}

func rateOf(res *ProfileResult, rate int) (RateResult, bool) {
	if res == nil {
		return RateResult{}, false
	}
	for _, entry := range res.Rates {
		if entry.Rate == rate && len(entry.Steps) > 0 {
			return entry, true
		}
	}
	return RateResult{}, false
}

func load(dir string, p profile.Profile) *ProfileResult {
	if dir == "" {
		return nil
	}
	var res ProfileResult
	if err := readJSON(filepath.Join(dir, p.ID+".json"), &res); err != nil || res.State != StateMeasured || res.Digest != p.Digest() {
		return nil
	}
	return &res
}

func change(current, previous float64) float64 {
	return (current - previous) / previous
}

func compare(f *findings, p profile.Profile, rate int, current RateResult, opts Options, causes []RootCause) {
	previous, ok := rateOf(load(opts.Previous, p), rate)
	if !ok {
		f.note("no previous comparable result at %d requests per second", rate)
		return
	}
	now, before := summarize(current), summarize(previous)
	if names := incomparable(now.env, before.env); len(names) > 0 {
		f.note("the previous result at %d requests per second is not comparable: %s differ", rate, strings.Join(names, ", "))
		return
	}
	repeated, hasRepeat := rateOf(load(opts.Repeat, p), rate)
	again := summarize(repeated)
	if hasRepeat && len(incomparable(now.env, again.env)) > 0 {
		hasRepeat = false
	}
	check := func(metric, unit string, cur, prev, rep float64, repOK bool) {
		if prev <= 0 {
			f.note("%s at %d requests per second has no previous value to compare with", metric, rate)
			return
		}
		moved := change(cur, prev)
		if math.Abs(moved) <= ChangeLimit {
			f.note("%s at %d requests per second is within 10 percent of the previous comparable result (%+.1f percent, %.3f to %.3f %s)", metric, rate, moved*100, prev, cur, unit)
			return
		}
		detail := fmt.Sprintf("%s changed by %+.1f percent at %d requests per second against the previous comparable result (%.3f to %.3f %s)", metric, moved*100, rate, prev, cur, unit)
		switch {
		case opts.Repeat == "":
			f.fail("%s and was not repeated: run the profile again under the same conditions and name that directory with -repeat", detail)
		case !repOK:
			f.fail("%s and was not repeated: the repeat directory holds no comparable result for this profile and rate", detail)
		case math.Abs(change(rep, prev)) <= ChangeLimit || change(rep, prev)*moved < 0:
			f.note("%s; not reproduced by the repeat (%+.1f percent, %.3f %s)", detail, change(rep, prev)*100, rep, unit)
		default:
			for _, cause := range causes {
				if cause.Profile == p.ID && cause.Rate == rate && cause.Cause != "" {
					f.note("%s; confirmed by the repeat (%+.1f percent); recorded root cause: %s%s", detail, change(rep, prev)*100, cause.Cause, because(cause.Reference))
					return
				}
			}
			f.fail("%s and was confirmed by the repeat (%+.1f percent): the stage cannot close without a root cause, record it in %s", detail, change(rep, prev)*100, RootCauseName)
		}
	}
	if now.ok && before.ok && now.metric == before.metric {
		check(now.metric, now.unit, now.value, before.value, again.value, hasRepeat && again.ok && again.metric == now.metric)
	}
	if now.hasCost && before.hasCost {
		check("processor cost", "s per 1000 requests", now.cost, before.cost, again.cost, hasRepeat && again.hasCost)
	}
}

func judge(dir string, p profile.Profile, opts Options, causes []RootCause) Verdict {
	v := Verdict{ID: p.ID, Tier: p.Tier, Messages: []string{}, Notes: []string{}}
	file := filepath.Join(dir, p.ID+".json")
	if _, err := os.Stat(file); err != nil {
		v.Status = NotRun
		switch {
		case p.Tier == profile.TierLong:
			v.Messages = append(v.Messages, "long profile without an explicit result file: "+p.Stack.Basis+"; needs "+p.Stack.Needs)
		case !p.Stack.Runnable:
			v.Messages = append(v.Messages, "cannot run in this stack: "+p.Stack.Basis+"; needs "+p.Stack.Needs)
		default:
			v.Messages = append(v.Messages, missing+"no result file "+p.ID+".json")
		}
		return v
	}
	var res ProfileResult
	if err := readJSON(file, &res); err != nil {
		v.Status, v.Messages = NotRun, append(v.Messages, "result file "+p.ID+".json could not be read: "+err.Error())
		return v
	}
	measured := 0
	for _, rate := range res.Rates {
		measured += len(rate.Steps)
	}
	switch {
	case res.State == StateNotRun && measured > 0:
		v.Status, v.Messages = Fail, append(v.Messages, "a NOT_RUN result carries measurements: a profile that did not run must not produce a number")
		return v
	case res.State == StateNotRun:
		reason := res.Reason
		if reason == "" {
			reason = "the result file gives no reason"
		}
		v.Status, v.Messages = NotRun, append(v.Messages, reason)
		return v
	case res.State != StateMeasured:
		v.Status, v.Messages = NotRun, append(v.Messages, fmt.Sprintf("result file %s.json has the unknown state %q", p.ID, res.State))
		return v
	case res.Digest != p.Digest():
		v.Status, v.Messages = NotRun, append(v.Messages, fmt.Sprintf("the result belongs to another definition of the profile (digest %s, current %s): run it again", res.Digest, p.Digest()))
		return v
	}
	f := &findings{}
	required := p.Repetitions
	if p.Tier == profile.TierShort {
		required = max(required, MinRepetitions)
	}
	for _, rate := range p.Rates {
		entry, ok := rateOf(&res, rate)
		if !ok {
			stopped := ""
			for _, candidate := range res.Rates {
				if candidate.Rate == rate {
					stopped = candidate.Stopped
				}
			}
			f.gap("%sno steps at %d requests per second%s", missing, rate, because(stopped))
			continue
		}
		if len(entry.Steps) < required {
			f.gap("%s at %d requests per second, %d required%s", count(int64(len(entry.Steps)), "repetition", "repetitions"), rate, required, because(entry.Stopped))
		}
		for _, step := range entry.Steps {
			judgeStep(f, p, rate, step)
		}
		if totals := summarize(entry); totals.inAgent {
			over95, over99 := totals.overhead.P95MS > OverheadP95LimitMS, totals.overhead.P99MS > OverheadP99LimitMS
			if p.EnforceOverheadTarget && over95 {
				f.fail("in-agent overhead p95 %.3f ms at %d requests per second is above the target 1 ms", totals.overhead.P95MS, rate)
			}
			if p.EnforceOverheadTarget && over99 {
				f.fail("in-agent overhead p99 %.3f ms at %d requests per second is above the target 2 ms", totals.overhead.P99MS, rate)
			}
			if !p.EnforceOverheadTarget && (over95 || over99) {
				f.note("overhead target not met at %d requests per second: in-agent p95 %.3f ms (target 1 ms), p99 %.3f ms (target 2 ms); the target is an acceptance condition of the long profiles only", rate, totals.overhead.P95MS, totals.overhead.P99MS)
			}
		}
		if opts.Previous != "" {
			compare(f, p, rate, entry, opts, causes)
		}
	}
	v.Notes = append(v.Notes, f.notes...)
	v.Messages = append(append(v.Messages, f.failures...), f.gaps...)
	switch {
	case len(f.failures) > 0:
		v.Status = Fail
	case len(f.gaps) > 0:
		v.Status = NotRun
	default:
		v.Status = Pass
	}
	return v
}

func judgeQuality(dir string, opts Options) Verdict {
	v := Verdict{ID: "quality", Tier: profile.TierShort, Status: NotRun, Messages: []string{}, Notes: []string{}}
	file := filepath.Join(dir, QualityName)
	if _, err := os.Stat(file); err != nil {
		v.Messages = append(v.Messages, missing+"no result file "+QualityName)
		return v
	}
	var report quality.Report
	if err := readJSON(file, &report); err != nil {
		v.Messages = append(v.Messages, "result file "+QualityName+" could not be read: "+err.Error())
		return v
	}
	if opts.QualityManifest == "" {
		v.Messages = append(v.Messages, missing+"no recorded digest of the check split was given")
		return v
	}
	manifest, err := quality.LoadManifest(opts.QualityManifest)
	if err != nil {
		v.Messages = append(v.Messages, err.Error())
		return v
	}
	v.Status, v.Messages = quality.Verdict(report, manifest)
	v.Notes = append(v.Notes, fmt.Sprintf("mode %s, split %s, %d legitimate samples, %d labelled violations", report.Mode, report.Split, report.Legitimate.Total, report.Violations.Total))
	return v
}

func worst(states []string) string {
	out := Pass
	for _, state := range states {
		switch {
		case state == Fail:
			return Fail
		case state == NotRun:
			out = NotRun
		}
	}
	return out
}

func Check(dir string, opts Options) (Report, error) {
	if err := directory(dir, "result directory"); err != nil {
		return Report{}, err
	}
	for what, path := range map[string]string{"previous result directory": opts.Previous, "repeat directory": opts.Repeat} {
		if path != "" {
			if err := directory(path, what); err != nil {
				return Report{}, err
			}
		}
	}
	if len(opts.Catalog) == 0 {
		return Report{}, errors.New("no profile catalogue was given")
	}
	var causes []RootCause
	if _, err := os.Stat(filepath.Join(dir, RootCauseName)); err == nil {
		if err := readJSON(filepath.Join(dir, RootCauseName), &causes); err != nil {
			return Report{}, fmt.Errorf("%s could not be read: %w", RootCauseName, err)
		}
	}
	catalog := append([]profile.Profile{}, opts.Catalog...)
	sort.Slice(catalog, func(i, j int) bool { return catalog[i].ID < catalog[j].ID })
	report := Report{Directory: dir, Profiles: []Verdict{}}
	var short, long, verified []string
	for _, p := range catalog {
		v := judge(dir, p, opts, causes)
		report.Profiles = append(report.Profiles, v)
		_, present := os.Stat(filepath.Join(dir, p.ID+".json"))
		switch {
		case p.Tier == profile.TierLong:
			long = append(long, v.Status)
			if v.Status == Pass {
				verified = append(verified, p.ID)
			}
		case p.Stack.Runnable || present == nil:
			short = append(short, v.Status)
		}
	}
	report.Quality = judgeQuality(dir, opts)
	short = append(short, report.Quality.Status)
	report.Short = worst(short)
	report.Capacity = NotRun
	if len(long) > 0 {
		report.Capacity = worst(long)
	}
	switch {
	case report.Capacity == Pass:
		report.Statement = "Long profiles verified by explicit result files: " + strings.Join(verified, ", ") + "."
	case report.Short == Pass:
		report.Statement = "Local functions verified, target capacity not verified."
	default:
		report.Statement = "Short suite " + report.Short + ", target capacity not verified."
	}
	if report.Capacity != Pass && len(verified) > 0 {
		report.Statement += " Long profiles with a passing explicit result: " + strings.Join(verified, ", ") + "."
	}
	if report.Short != Pass || report.Capacity == Fail {
		report.ExitCode = 1
	}
	return report, nil
}

func (r Report) Print(w io.Writer) {
	line := func(v Verdict) {
		fmt.Fprintf(w, "%s  %s\n", v.Status, v.ID)
		for _, message := range v.Messages {
			fmt.Fprintf(w, "    %s\n", message)
		}
		for _, note := range v.Notes {
			fmt.Fprintf(w, "    note: %s\n", note)
		}
	}
	for _, v := range r.Profiles {
		line(v)
	}
	line(r.Quality)
	fmt.Fprintf(w, "short suite: %s\ncapacity: %s\n%s\n", r.Short, r.Capacity, r.Statement)
}
