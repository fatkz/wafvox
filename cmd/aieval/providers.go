package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"

	"wafcore/internal/ai"
)

const (
	statusMeasured  = "measured"
	statusSimulated = "simulated"
	statusDouble    = "test-double"
	statusAbsent    = "absent"
)

var comparedProviders = []string{providerCeleris, providerJev, providerLocal}

type ProviderMetrics struct {
	Threshold       float64   `json:"threshold"`
	ThresholdSource string    `json:"threshold_source"`
	Confusion       Confusion `json:"confusion"`
	Precision       float64   `json:"precision"`
	Recall          float64   `json:"recall"`
	F1              float64   `json:"f1"`
	FPR             float64   `json:"false_positive_rate"`
	FNR             float64   `json:"false_negative_rate"`
	AUC             float64   `json:"auc"`
}

type ProviderRow struct {
	Provider       string           `json:"provider"`
	Status         string           `json:"status"`
	Statement      string           `json:"statement"`
	Run            string           `json:"run,omitempty"`
	Source         string           `json:"source,omitempty"`
	Model          string           `json:"model,omitempty"`
	Date           string           `json:"date,omitempty"`
	Samples        int              `json:"samples,omitempty"`
	Scored         int              `json:"scored,omitempty"`
	Failed         int              `json:"failed,omitempty"`
	Metrics        *ProviderMetrics `json:"metrics,omitempty"`
	LatencyP50Ms   *float64         `json:"latency_p50_ms,omitempty"`
	AvgInputTokens *float64         `json:"avg_input_tokens,omitempty"`
	CostPer1MUSD   *float64         `json:"cost_per_1m_requests_usd,omitempty"`
}

type ProviderComparison struct {
	Split        string        `json:"split"`
	Variant      string        `json:"variant"`
	Questions    string        `json:"questions"`
	SameSamples  bool          `json:"same_samples"`
	Samples      int           `json:"samples"`
	CommonScored int           `json:"scored_by_every_present_provider"`
	Note         string        `json:"note"`
	Providers    []ProviderRow `json:"providers"`
}

type providerPick struct {
	run    RunFile
	report RunReport
}

func providerStatus(source string) (string, string, string) {
	switch source {
	case sourceReal:
		return statusMeasured, "measured against the real API in the listed run", "measured against the real API"
	case sourceSimulated:
		return statusSimulated, "simulated by the local test provider; not a measurement", "simulation, not a measurement"
	}
	return statusDouble, "answered by a test double; not a measurement", "test double, not a measurement"
}

func sourceRank(source string) int {
	switch source {
	case sourceReal:
		return 3
	case sourceDouble:
		return 2
	}
	return 1
}

func sampleDigest(records []Record) string {
	lines := make([]string, 0, len(records))
	for _, record := range records {
		lines = append(lines, record.ID+"\x00"+record.Label)
	}
	sort.Strings(lines)
	sum := sha256.New()
	for _, line := range lines {
		sum.Write([]byte(line + "\n"))
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func within(records []Record, ids map[string]bool) []Record {
	var out []Record
	for _, record := range records {
		if ids[record.ID] {
			out = append(out, record)
		}
	}
	return out
}

func providerComparisons(runs []RunFile, reports []RunReport) []ProviderComparison {
	groups := map[string]map[string]providerPick{}
	for index, run := range runs {
		known := false
		for _, provider := range comparedProviders {
			known = known || provider == run.Provider
		}
		if run.Kind != "eval-decision" || !known {
			continue
		}
		key := run.Params["split"] + "\x00" + run.Params["variant"] + "\x00" + run.Params["questions"]
		if groups[key] == nil {
			groups[key] = map[string]providerPick{}
		}
		current, held := groups[key][run.Provider]
		better := sourceRank(run.Source) > sourceRank(current.run.Source) || (sourceRank(run.Source) == sourceRank(current.run.Source) && !run.StartedAt.Before(current.run.StartedAt))
		if !held || better {
			groups[key][run.Provider] = providerPick{run: run, report: reports[index]}
		}
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]ProviderComparison, 0, len(keys))
	for _, key := range keys {
		picks := groups[key]
		var first RunFile
		digests := map[string]bool{}
		var common map[string]bool
		for _, provider := range comparedProviders {
			pick, present := picks[provider]
			if !present {
				continue
			}
			if len(digests) == 0 {
				first = pick.run
			}
			digests[sampleDigest(pick.run.Records)] = true
			kept, _, _ := scoredRecords(pick.run.Records, ai.QuestionContradictsUse)
			scoredHere := map[string]bool{}
			for _, record := range kept {
				if common == nil || common[record.ID] {
					scoredHere[record.ID] = true
				}
			}
			common = scoredHere
		}
		group := ProviderComparison{
			Split: first.Params["split"], Variant: first.Params["variant"], Questions: first.Params["questions"],
			SameSamples: len(digests) == 1,
			Note:        "sample sets differ between the runs; side-by-side metrics are withheld",
		}
		if group.SameSamples {
			group.Samples, group.CommonScored = len(first.Records), len(common)
			group.Note = "every listed run covers the same labelled samples; metrics are computed on the samples scored by every present provider, each at its own threshold"
		}
		for _, provider := range comparedProviders {
			pick, present := picks[provider]
			if !present {
				group.Providers = append(group.Providers, ProviderRow{Provider: provider, Status: statusAbsent, Statement: "absent: no run file for this provider in this comparison; nothing is estimated"})
				continue
			}
			status, statement, _ := providerStatus(pick.run.Source)
			kept, _, _ := scoredRecords(pick.run.Records, ai.QuestionContradictsUse)
			row := ProviderRow{
				Provider: provider, Status: status, Statement: statement, Run: pick.run.Name, Source: pick.run.Source, Model: pick.run.Model,
				Date: pick.report.Date, Samples: len(pick.run.Records), Scored: len(kept), Failed: pick.report.Failure,
			}
			if pick.run.Source != sourceSimulated {
				latency, tokens, cost := pick.report.Latency.P50, pick.report.Tokens.AvgInput, pick.report.Cost.Per1MUSD
				row.LatencyP50Ms, row.AvgInputTokens, row.CostPer1MUSD = &latency, &tokens, &cost
			}
			if classification := pick.report.Classification; group.SameSamples && len(common) > 0 && classification != nil {
				_, items, _ := scoredRecords(within(pick.run.Records, common), ai.QuestionContradictsUse)
				overall := groupReport(items, classification.Threshold)
				row.Metrics = &ProviderMetrics{
					Threshold: classification.Threshold, ThresholdSource: classification.ThresholdSource, Confusion: overall.Confusion,
					Precision: overall.Precision, Recall: overall.Recall, F1: overall.F1, FPR: overall.FPR, FNR: overall.FNR, AUC: auc(items),
				}
			}
			group.Providers = append(group.Providers, row)
		}
		out = append(out, group)
	}
	return out
}

func printProviderComparisons(stdout io.Writer, groups []ProviderComparison) {
	for _, group := range groups {
		fmt.Fprintf(stdout, "Provider comparison (%s split, %s prompt, %s question(s)): ", group.Split, group.Variant, group.Questions)
		if group.SameSamples {
			fmt.Fprintf(stdout, "same %d labelled samples, %d scored by every present provider\n", group.Samples, group.CommonScored)
		} else {
			fmt.Fprintf(stdout, "NOT COMPARABLE, the runs cover different labelled samples\n")
		}
		for _, row := range group.Providers {
			if row.Status == statusAbsent {
				fmt.Fprintf(stdout, "  %s: absent, no run file; nothing is estimated\n", row.Provider)
				continue
			}
			_, _, label := providerStatus(row.Source)
			fmt.Fprintf(stdout, "  %s: %s, run %s, model %s, %d of %d scored", row.Provider, label, row.Run, row.Model, row.Scored, row.Samples)
			if metrics := row.Metrics; metrics != nil {
				fmt.Fprintf(stdout, ", threshold %.3f, precision %.3f, recall %.3f, F1 %.3f", metrics.Threshold, metrics.Precision, metrics.Recall, metrics.F1)
			}
			fmt.Fprintln(stdout)
		}
	}
}
