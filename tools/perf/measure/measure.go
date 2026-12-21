package measure

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"wafcore/cmd/loadgen/gen"
	"wafcore/internal/telemetry"
)

func Gauge(text, name string) (float64, bool) {
	for _, line := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(line, name+" "); ok {
			value, err := strconv.ParseFloat(strings.TrimSpace(rest), 64)
			return value, err == nil
		}
	}
	return 0, false
}

func Parse(text string) (Scrape, error) {
	out := Scrape{Histograms: map[string]telemetry.Snapshot{}, Requests: map[string]float64{}}
	for key, name := range HistogramNames {
		snapshot, err := telemetry.ParsePrometheus(text, name)
		if err != nil {
			return Scrape{}, fmt.Errorf("metrics: %s: %w", name, err)
		}
		out.Histograms[key] = snapshot
	}
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(line, "waf_requests_total{"):
			labels, value, ok := strings.Cut(strings.TrimPrefix(line, "waf_requests_total{"), "} ")
			if !ok {
				return Scrape{}, errors.New("metrics: request counter line could not be parsed")
			}
			count, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil {
				return Scrape{}, errors.New("metrics: request counter is not a number")
			}
			out.Requests[labels] = count
		case strings.HasPrefix(line, "waf_policy_info{version="):
			quoted, _, _ := strings.Cut(strings.TrimPrefix(line, "waf_policy_info{version="), "}")
			if version, err := strconv.Unquote(quoted); err == nil {
				out.PolicyVersion = version
			}
		}
	}
	if value, ok := Gauge(text, "waf_review_sampling_active"); ok {
		out.ReviewActive = new(value != 0)
	}
	if value, ok := Gauge(text, "waf_worker_live_writes"); ok {
		out.LiveWrites = new(value != 0)
	}
	if value, ok := Gauge(text, "process_cpu_seconds_total"); ok {
		out.CPUSeconds = new(value)
	}
	if value, ok := Gauge(text, "process_resident_memory_bytes"); ok {
		out.ResidentBytes = new(value)
	}
	return out, nil
}

func subtract(name string, before, after telemetry.Snapshot) (gen.Histogram, error) {
	if len(before.Bounds) != len(after.Bounds) || len(before.Counts) != len(after.Counts) {
		return gen.Histogram{}, fmt.Errorf("histogram %s changed its buckets during the step", name)
	}
	out := gen.Histogram{Bounds: append([]float64{}, after.Bounds...), Counts: make([]uint64, len(after.Counts)), Sum: after.Sum - before.Sum}
	for i := range after.Bounds {
		if before.Bounds[i] != after.Bounds[i] {
			return gen.Histogram{}, fmt.Errorf("histogram %s changed its buckets during the step", name)
		}
	}
	for i := range after.Counts {
		if after.Counts[i] < before.Counts[i] {
			return gen.Histogram{}, fmt.Errorf("histogram %s went backwards, the agent restarted during the step", name)
		}
		out.Counts[i] = after.Counts[i] - before.Counts[i]
	}
	return out, nil
}

func Since(agent string, before, after Scrape) (AgentDelta, error) {
	out := AgentDelta{Agent: agent, PolicyVersion: after.PolicyVersion, Histograms: map[string]gen.Histogram{}, Requests: map[string]float64{}}
	if before.PolicyVersion != after.PolicyVersion {
		return AgentDelta{}, fmt.Errorf("agent %s: policy version changed from %q to %q during the step", agent, before.PolicyVersion, after.PolicyVersion)
	}
	for key := range HistogramNames {
		delta, err := subtract(key, before.Histograms[key], after.Histograms[key])
		if err != nil {
			return AgentDelta{}, fmt.Errorf("agent %s: %w", agent, err)
		}
		out.Histograms[key] = delta
	}
	for labels, count := range after.Requests {
		delta := count - before.Requests[labels]
		if delta < 0 {
			return AgentDelta{}, fmt.Errorf("agent %s: request counter went backwards, the agent restarted during the step", agent)
		}
		out.Requests[labels] = delta
		out.RequestsTotal += delta
		if strings.Contains(labels, `action="block"`) {
			out.Blocked += delta
		}
	}
	if before.CPUSeconds != nil && after.CPUSeconds != nil {
		if *after.CPUSeconds < *before.CPUSeconds {
			return AgentDelta{}, fmt.Errorf("agent %s: processor time went backwards, the agent restarted during the step", agent)
		}
		out.CPUSeconds = new(*after.CPUSeconds - *before.CPUSeconds)
	}
	if after.ResidentBytes != nil {
		out.ResidentBytes = new(*after.ResidentBytes)
	}
	return out, nil
}

func MergeHistograms(parts []gen.Histogram) (gen.Histogram, error) {
	if len(parts) == 0 {
		return gen.Histogram{}, errors.New("no histogram to merge")
	}
	total := telemetry.Snapshot{Bounds: parts[0].Bounds, Counts: make([]uint64, len(parts[0].Counts))}
	if len(total.Counts) != len(total.Bounds)+1 {
		return gen.Histogram{}, errors.New("histogram has no buckets")
	}
	for _, part := range parts {
		if len(part.Counts) != len(part.Bounds)+1 {
			return gen.Histogram{}, errors.New("histogram has no buckets")
		}
		merged, err := total.Merge(part.Snapshot())
		if err != nil {
			return gen.Histogram{}, err
		}
		total = merged
	}
	return gen.FromSnapshot(total), nil
}

func Merge(deltas []AgentDelta, name string) (gen.Histogram, error) {
	if len(deltas) == 0 {
		return gen.Histogram{}, errors.New("no agent was measured")
	}
	parts := make([]gen.Histogram, 0, len(deltas))
	for _, delta := range deltas {
		part, ok := delta.Histograms[name]
		if !ok {
			return gen.Histogram{}, fmt.Errorf("agent %s has no %s histogram", delta.Agent, name)
		}
		parts = append(parts, part)
	}
	merged, err := MergeHistograms(parts)
	if err != nil {
		return gen.Histogram{}, fmt.Errorf("%s: %w", name, err)
	}
	return merged, nil
}

func Summarize(h gen.Histogram) Quantiles {
	s := h.Snapshot()
	q := Quantiles{Count: s.Count, P50MS: s.Quantile(0.50) * 1000, P95MS: s.Quantile(0.95) * 1000, P99MS: s.Quantile(0.99) * 1000}
	if s.Count > 0 {
		q.MeanMS = s.Sum / float64(s.Count) * 1000
	}
	return q
}

func Names() []string {
	names := make([]string, 0, len(HistogramNames))
	for name := range HistogramNames {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func Overhead(deltas []AgentDelta) (map[string]Quantiles, error) {
	out := map[string]Quantiles{}
	for _, name := range Names() {
		merged, err := Merge(deltas, name)
		if err != nil {
			return nil, err
		}
		out[name] = Summarize(merged)
	}
	return out, nil
}
