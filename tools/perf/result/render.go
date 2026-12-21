package result

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"wafcore/cmd/loadgen/gen"
	"wafcore/tools/perf/measure"
	"wafcore/tools/perf/quality"
)

func (b Bundle) Write(root string) (string, error) {
	if b.Directory == "" || strings.ContainsAny(b.Directory, `/\`) || strings.HasPrefix(b.Directory, ".") {
		return "", errors.New("bundle: the directory name is not a plain name")
	}
	dir := filepath.Join(root, b.Directory)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	for name, content := range b.Files {
		if name == "" || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
			return "", fmt.Errorf("bundle: file name %q is not a plain name", name)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func first(messages []string) string {
	if len(messages) == 0 {
		return ""
	}
	text := strings.ReplaceAll(messages[0], "|", "/")
	if len(messages) > 1 {
		text += fmt.Sprintf(" (and %d more)", len(messages)-1)
	}
	return text
}

func Summary(dir string, opts Options) (string, error) {
	report, err := Check(dir, opts)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	var manifest Manifest
	readJSON(filepath.Join(dir, ManifestName), &manifest)
	fmt.Fprintf(&out, "# Performance and quality run %s\n\n", filepath.Base(dir))
	fmt.Fprintf(&out, "- Short suite: %s\n- Capacity: %s\n- Statement: %s\n", report.Short, report.Capacity, report.Statement)
	if manifest.StartedAt != "" {
		fmt.Fprintf(&out, "- Started %s, finished %s, source version %s\n", manifest.StartedAt, manifest.FinishedAt, manifest.SourceVersion)
	}
	if manifest.Stopped != "" {
		fmt.Fprintf(&out, "- Stopped early: %s\n", manifest.Stopped)
	}
	out.WriteString("\nPASS means every condition has evidence in this directory. FAIL means a condition was broken. NOT_RUN means a measurement is missing; it is never a result.\n")
	out.WriteString("\n## Profiles\n\n| Profile | Tier | State | Reason |\n|---|---|---|---|\n")
	for _, v := range report.Profiles {
		fmt.Fprintf(&out, "| %s | %s | %s | %s |\n", v.ID, v.Tier, v.Status, first(v.Messages))
	}
	fmt.Fprintf(&out, "| quality | short | %s | %s |\n", report.Quality.Status, first(report.Quality.Messages))
	out.WriteString("\n## Measured steps\n\nRates are requests per second. The completed rate counts answers inside the measurement window. End-to-end percentiles come from the merged latency histograms of the repetitions; the in-agent overhead comes from the merged histogram deltas of all agents and repetitions.\n\n")
	out.WriteString("| Profile | intended | started | completed | repetitions | dropped | errors | unexpected | wrong decisions | refusals at origin | end-to-end p50 ms | p95 ms | p99 ms | in-agent overhead p50 ms | p95 ms | p99 ms | agent CPU s per 1000 |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	var environment *Environment
	catalog := append(opts.Catalog[:0:0], opts.Catalog...)
	sort.Slice(catalog, func(i, j int) bool { return catalog[i].ID < catalog[j].ID })
	for _, p := range catalog {
		var res ProfileResult
		if readJSON(filepath.Join(dir, p.ID+".json"), &res) != nil || res.State != StateMeasured {
			continue
		}
		for _, rate := range res.Rates {
			if len(rate.Steps) == 0 {
				continue
			}
			if environment == nil {
				environment = &rate.Steps[0].Environment
			}
			var started, completed float64
			var dropped, failed, unexpected, wrong, leaked int64
			var latencies []gen.Histogram
			for _, step := range rate.Steps {
				started += step.Load.StartedRPS
				completed += step.Load.CompletedRPS
				dropped += step.Load.Dropped
				failed += step.Load.Errors
				unexpected += step.Load.UnexpectedStatus
				wrong += step.Load.WrongAllow + step.Load.WrongRefusal
				if step.Origin != nil {
					leaked += max(step.Origin.RefusalsReachingOrigin, step.Origin.Delta-step.Origin.NormalSent, 0)
				}
				latencies = append(latencies, step.Load.LatencyHistogram)
			}
			n := float64(len(rate.Steps))
			end := "NOT_RUN | NOT_RUN | NOT_RUN"
			if merged, err := measure.MergeHistograms(latencies); err == nil && samples(merged) > 0 {
				q := measure.Summarize(merged)
				end = fmt.Sprintf("%.3f | %.3f | %.3f", q.P50MS, q.P95MS, q.P99MS)
			}
			totals := summarize(rate)
			inside, cost := "NOT_RUN | NOT_RUN | NOT_RUN", "NOT_RUN"
			if totals.inAgent {
				inside = fmt.Sprintf("%.3f | %.3f | %.3f", totals.overhead.P50MS, totals.overhead.P95MS, totals.overhead.P99MS)
			}
			if totals.hasCost {
				cost = fmt.Sprintf("%.4f", totals.cost)
			}
			fmt.Fprintf(&out, "| %s | %d | %.1f | %.1f | %d | %d | %d | %d | %d | %d | %s | %s | %s |\n", p.ID, rate.Rate, started/n, completed/n, len(rate.Steps), dropped, failed, unexpected, wrong, leaked, end, inside, cost)
		}
	}
	if environment != nil {
		e := environment
		fmt.Fprintf(&out, "\nEnvironment of the first step: %s, %s, %d cores, %.1f GiB memory, %s, TLS %s, %d agents, rule version %s, external model calls %s, external firewall writes %s. Network: %s.\n", e.Platform, e.CPUModel, e.Cores, float64(e.MemoryBytes)/(1<<30), e.GoVersion, e.TLS, e.AgentCount, e.RuleVersion, e.External.ReviewSampling, e.External.LiveWrites, e.Network)
	}
	out.WriteString("\n## Quality\n\n")
	var q quality.Report
	if readJSON(filepath.Join(dir, QualityName), &q) != nil {
		out.WriteString("NOT_RUN: no quality result in this directory.\n")
	} else {
		fmt.Fprintf(&out, "Split %s, mode %s, policy %s, digest %s.\n\n", q.Split, q.Mode, q.PolicyVersion, q.Digest)
		fmt.Fprintf(&out, "- Legitimate samples: %d, wrongly refused: %d, without an answer: %d. False refusal rate %.4f percent, 95 percent upper bound %.4f percent, target %.4f percent.\n", q.Legitimate.Total, q.Legitimate.WronglyRefused, q.Legitimate.Errors, q.Legitimate.Rate*100, quality.UpperBound(q.Legitimate.WronglyRefused, q.Legitimate.Total-q.Legitimate.Errors, quality.Confidence)*100, quality.FalseRefusalTarget*100)
		fmt.Fprintf(&out, "- Labelled violations: %d, caught: %d, missed: %d.\n", q.Violations.Total, q.Violations.Caught, q.Violations.Missed)
		fmt.Fprintf(&out, "- Unlabelled: %d, uncertain: %d, sent to a model: %s%s, refusals reaching the origin: %s%s.\n", q.Unlabelled, q.Uncertain, q.SentToModel.State, because(q.SentToModel.Reason), q.RefusalsReachingOrigin.State, because(q.RefusalsReachingOrigin.Reason))
		fmt.Fprintf(&out, "- Method: %s Zero errors in %d samples would be needed to bound the rate at the target.\n\n", quality.Method, quality.RequiredZeroErrorSamples(quality.FalseRefusalTarget, quality.Confidence))
		out.WriteString("| Class | Label | Samples | Caught | Missed | Wrongly refused | Rate | 95 percent interval |\n|---|---|---:|---:|---:|---:|---:|---|\n")
		for _, c := range q.Classes {
			fmt.Fprintf(&out, "| %s | %s %s | %d | %d | %d | %d | %.4f | %.4f to %.4f |\n", c.Class, c.Label, c.Group, c.Total, c.Caught, c.Missed, c.WronglyRefused, c.Rate, c.Low, c.High)
		}
	}
	out.WriteString("\n## Notes\n\n")
	for _, v := range append(append([]Verdict{}, report.Profiles...), report.Quality) {
		for _, message := range v.Messages {
			fmt.Fprintf(&out, "- %s %s: %s\n", v.Status, v.ID, message)
		}
		for _, note := range v.Notes {
			fmt.Fprintf(&out, "- note %s: %s\n", v.ID, note)
		}
	}
	return out.String(), nil
}
