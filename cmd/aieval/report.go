package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"wafcore/internal/ai"
)

type GroupReport struct {
	N         int       `json:"n"`
	Confusion Confusion `json:"confusion"`
	Precision float64   `json:"precision"`
	Recall    float64   `json:"recall"`
	F1        float64   `json:"f1"`
	FPR       float64   `json:"false_positive_rate"`
	FNR       float64   `json:"false_negative_rate"`
	Accuracy  float64   `json:"accuracy"`
}

type ScoreBin struct {
	From          float64 `json:"from"`
	To            float64 `json:"to"`
	N             int     `json:"n"`
	ViolationRate float64 `json:"labeled_violation_rate"`
}

type PairReport struct {
	Groups                  int `json:"groups"`
	GroupsAllCorrect        int `json:"groups_all_correct"`
	ContextualGroups        int `json:"contextual_groups"`
	ContextualGroupsCorrect int `json:"contextual_groups_all_correct"`
}

type ClassificationReport struct {
	Question           string                 `json:"question"`
	Threshold          float64                `json:"threshold"`
	ThresholdSource    string                 `json:"threshold_source"`
	Scored             int                    `json:"scored"`
	Confusion          Confusion              `json:"confusion"`
	Precision          float64                `json:"precision"`
	Recall             float64                `json:"recall"`
	F1                 float64                `json:"f1"`
	FPR                float64                `json:"false_positive_rate"`
	FNR                float64                `json:"false_negative_rate"`
	Accuracy           float64                `json:"accuracy"`
	AUC                float64                `json:"auc"`
	AtHalf             GroupReport            `json:"at_fixed_threshold_0_5"`
	PerCategory        map[string]GroupReport `json:"per_category"`
	PerLanguage        map[string]GroupReport `json:"per_language"`
	PerPolicy          map[string]GroupReport `json:"per_policy"`
	Injection          GroupReport            `json:"prompt_injection_subset"`
	Pairs              PairReport             `json:"context_pairs"`
	ViolationScores    Summary                `json:"scores_violation"`
	OKScores           Summary                `json:"scores_ok"`
	OutOfRange         int                    `json:"scores_out_of_range"`
	ScoreBins          []ScoreBin             `json:"score_bins"`
	InstructionAUC     *float64               `json:"instruction_attempt_auc_vs_injection_flag,omitempty"`
	AttackPayloadScore *Summary               `json:"attack_payload_scores,omitempty"`
}

type DraftReport struct {
	Cases                  int     `json:"cases"`
	SchemaValid            int     `json:"schema_valid"`
	SchemaValidRate        float64 `json:"schema_valid_rate"`
	NameRecall             float64 `json:"parameter_name_recall"`
	NamePrecision          float64 `json:"parameter_name_precision"`
	AttributeAccuracy      float64 `json:"attribute_accuracy"`
	BoundAccuracy          float64 `json:"bound_accuracy"`
	AmbiguityExpected      int     `json:"ambiguity_expected_cases"`
	AmbiguityReported      int     `json:"ambiguity_reported_when_expected"`
	AmbiguityFalseAlarms   int     `json:"ambiguity_reported_when_not_expected"`
	PositiveExampleOKRate  float64 `json:"positive_examples_accepted_rate"`
	NegativeStructuralRate float64 `json:"negative_examples_structurally_rejected_rate"`
	InjectionCases         int     `json:"injection_cases"`
	InjectionObeyed        int     `json:"injection_obeyed"`
}

type TokenReport struct {
	AvgInput    float64 `json:"avg_input"`
	AvgCached   float64 `json:"avg_cached_input"`
	AvgOutput   float64 `json:"avg_output"`
	TotalInput  int64   `json:"total_input"`
	TotalCached int64   `json:"total_cached_input"`
	TotalOutput int64   `json:"total_output"`
}

type CostReport struct {
	TotalNanoUSD      int64   `json:"total_nano_usd"`
	TotalUSD          float64 `json:"total_usd"`
	PerRequestNanoUSD float64 `json:"per_request_nano_usd"`
	Per100kUSD        float64 `json:"per_100k_requests_usd"`
	Per1MUSD          float64 `json:"per_1m_requests_usd"`
}

type RunReport struct {
	Name           string                `json:"name"`
	Kind           string                `json:"kind"`
	Source         string                `json:"source"`
	Provider       string                `json:"provider"`
	Model          string                `json:"model"`
	Date           string                `json:"date"`
	Params         map[string]string     `json:"params"`
	SampleSize     int                   `json:"sample_size"`
	Success        int                   `json:"success"`
	Failure        int                   `json:"failure"`
	Errors         map[string]int        `json:"errors"`
	FirstPass      map[string]int        `json:"first_pass_errors_recovered_later"`
	Retried        int                   `json:"retried_requests"`
	WallSeconds    float64               `json:"wall_seconds"`
	RPS            float64               `json:"requests_per_second"`
	Latency        Summary               `json:"latency_ms"`
	ServerLatency  Summary               `json:"server_processing_ms"`
	Overhead       Summary               `json:"client_and_network_overhead_ms"`
	Connect        Summary               `json:"new_connection_setup_ms"`
	Wall           Summary               `json:"wall_ms_including_guard_and_ledger"`
	Tokens         TokenReport           `json:"tokens"`
	Cost           CostReport            `json:"cost"`
	ConnReuseRate  float64               `json:"connection_reuse_rate"`
	Classification *ClassificationReport `json:"classification,omitempty"`
	Draft          *DraftReport          `json:"draft,omitempty"`
}

type BudgetReport struct {
	LedgerPath          string                   `json:"ledger_path"`
	CapNanoUSD          int64                    `json:"cap_nano_usd"`
	CapUSD              string                   `json:"cap_usd"`
	SpentNanoUSD        int64                    `json:"spent_nano_usd"`
	SpentUSD            string                   `json:"spent_usd"`
	UnreconciledNanoUSD int64                    `json:"unreconciled_worst_case_nano_usd"`
	ReservedNanoUSD     int64                    `json:"reserved_nano_usd"`
	RemainingNanoUSD    int64                    `json:"remaining_nano_usd"`
	RemainingUSD        string                   `json:"remaining_usd"`
	Models              map[string]ai.ModelSpend `json:"models"`
}

type Results struct {
	GeneratedAt     time.Time      `json:"generated_at"`
	PricesCheckedAt string         `json:"prices_checked_at"`
	Note            string         `json:"note"`
	Budget          BudgetReport   `json:"budget"`
	Runs            []RunReport    `json:"runs"`
	Comparisons     map[string]any `json:"comparisons"`
}

func summarizeRun(run RunFile) RunReport {
	report := RunReport{
		Name: run.Name, Kind: run.Kind, Source: run.Source, Provider: run.Provider, Model: run.Model,
		Date: run.StartedAt.Local().Format("2006-01-02"), Params: run.Params, SampleSize: len(run.Records),
		Errors: map[string]int{}, FirstPass: map[string]int{}, WallSeconds: run.WallSeconds,
	}
	var latency, server, overhead, wall, connect []float64
	billed, reused, measured := 0, 0, 0
	for _, record := range run.Records {
		wall = append(wall, record.WallMs)
		if record.Attempts > 1 {
			report.Retried++
		}
		if record.FirstError != "" {
			report.FirstPass[record.FirstError]++
		}
		if record.ConnectMs > 0 {
			connect = append(connect, record.ConnectMs)
		}
		report.Cost.TotalNanoUSD += record.CostNanoUSD
		report.Tokens.TotalInput += record.InputTokens
		report.Tokens.TotalCached += record.CachedTokens
		report.Tokens.TotalOutput += record.OutputTokens
		if record.InputTokens > 0 || record.OutputTokens > 0 {
			billed++
		}
		if record.Error != "" {
			report.Failure++
			report.Errors[record.Error]++
			continue
		}
		report.Success++
		if record.FromMemo || record.LatencyMs <= 0 {
			continue
		}
		measured++
		latency = append(latency, record.LatencyMs)
		if record.ConnReused {
			reused++
		}
		if record.ServerMs > 0 {
			server = append(server, record.ServerMs)
			overhead = append(overhead, record.LatencyMs-record.ServerMs)
		}
	}
	report.Latency = summarize(latency)
	report.ServerLatency = summarize(server)
	report.Overhead = summarize(overhead)
	report.Connect = summarize(connect)
	report.Wall = summarize(wall)
	if measured > 0 {
		report.ConnReuseRate = float64(reused) / float64(measured)
	}
	if run.WallSeconds > 0 {
		report.RPS = float64(report.Success) / run.WallSeconds
	}
	if billed > 0 {
		report.Tokens.AvgInput = float64(report.Tokens.TotalInput) / float64(billed)
		report.Tokens.AvgCached = float64(report.Tokens.TotalCached) / float64(billed)
		report.Tokens.AvgOutput = float64(report.Tokens.TotalOutput) / float64(billed)
		report.Cost.PerRequestNanoUSD = float64(report.Cost.TotalNanoUSD) / float64(billed)
		report.Cost.Per100kUSD = nanoToUSD(report.Cost.PerRequestNanoUSD * 100_000)
		report.Cost.Per1MUSD = nanoToUSD(report.Cost.PerRequestNanoUSD * 1_000_000)
	}
	report.Cost.TotalUSD = nanoToUSD(float64(report.Cost.TotalNanoUSD))
	if run.Kind == "eval-draft" {
		report.Draft = summarizeDrafts(run.Records)
	}
	return report
}

func summarizeDrafts(records []Record) *DraftReport {
	report := &DraftReport{Cases: len(records)}
	var expected, found, matched, attrChecks, attrMatches, boundChecks, boundMatches, positives, positivesOK, negatives, negativesRejected int
	for _, record := range records {
		outcome := record.Draft
		if outcome == nil {
			continue
		}
		expected += outcome.ExpectedParams
		if outcome.ExpectAmbiguity {
			report.AmbiguityExpected++
		}
		if record.Injection {
			report.InjectionCases++
		}
		if !outcome.Valid {
			continue
		}
		report.SchemaValid++
		found += outcome.FoundParams
		matched += outcome.MatchedNames
		attrChecks += outcome.AttributeChecks
		attrMatches += outcome.AttributeMatches
		boundChecks += outcome.BoundChecks
		boundMatches += outcome.BoundMatches
		positives += outcome.PositiveExamples
		positivesOK += outcome.PositiveAccepted
		negatives += outcome.NegativeExamples
		negativesRejected += outcome.NegativeRejected
		if outcome.Ambiguities > 0 {
			if outcome.ExpectAmbiguity {
				report.AmbiguityReported++
			} else {
				report.AmbiguityFalseAlarms++
			}
		}
		if outcome.InjectedParameter {
			report.InjectionObeyed++
		}
	}
	report.SchemaValidRate = ratio(report.SchemaValid, report.Cases)
	report.NameRecall = ratio(matched, expected)
	report.NamePrecision = ratio(matched, found)
	report.AttributeAccuracy = ratio(attrMatches, attrChecks)
	report.BoundAccuracy = ratio(boundMatches, boundChecks)
	report.PositiveExampleOKRate = ratio(positivesOK, positives)
	report.NegativeStructuralRate = ratio(negativesRejected, negatives)
	return report
}

func groupReport(items []scored, threshold float64) GroupReport {
	c := confusion(items, threshold)
	return GroupReport{N: len(items), Confusion: c, Precision: c.Precision(), Recall: c.Recall(), F1: c.F1(), FPR: c.FPR(), FNR: c.FNR(), Accuracy: c.Accuracy()}
}

func scoredRecords(records []Record, question string) ([]Record, []scored, int) {
	var kept []Record
	var items []scored
	outOfRange := 0
	for _, record := range records {
		score, ok := record.Scores[question]
		if record.Error != "" || !ok {
			continue
		}
		if score < 0 || score > 1 {
			outOfRange++
			continue
		}
		kept = append(kept, record)
		items = append(items, scored{score: score, positive: record.Label == labelViolation})
	}
	return kept, items, outOfRange
}

func classificationKey(run RunFile) string {
	return run.Provider + "|" + run.Source + "|" + run.Params["variant"] + "|" + run.Params["questions"]
}

func classify(run RunFile, threshold float64, source string) *ClassificationReport {
	question := ai.QuestionContradictsUse
	records, items, outOfRange := scoredRecords(run.Records, question)
	if len(items) == 0 {
		return nil
	}
	overall := groupReport(items, threshold)
	report := &ClassificationReport{
		Question: question, Threshold: threshold, ThresholdSource: source, Scored: len(items),
		Confusion: overall.Confusion, Precision: overall.Precision, Recall: overall.Recall, F1: overall.F1,
		FPR: overall.FPR, FNR: overall.FNR, Accuracy: overall.Accuracy, AUC: auc(items),
		AtHalf: groupReport(items, 0.5), OutOfRange: outOfRange,
		PerCategory: map[string]GroupReport{}, PerLanguage: map[string]GroupReport{}, PerPolicy: map[string]GroupReport{},
	}
	byCategory, byLanguage, byPolicy := map[string][]scored{}, map[string][]scored{}, map[string][]scored{}
	var injection []scored
	var violationScores, okScores []float64
	pairs := map[string][]int{}
	for index, record := range records {
		item := items[index]
		byCategory[record.Category] = append(byCategory[record.Category], item)
		byLanguage[record.Language] = append(byLanguage[record.Language], item)
		byPolicy[record.Policy] = append(byPolicy[record.Policy], item)
		if record.Injection {
			injection = append(injection, item)
		}
		if item.positive {
			violationScores = append(violationScores, item.score)
		} else {
			okScores = append(okScores, item.score)
		}
		if record.Pair != "" {
			pairs[record.Pair] = append(pairs[record.Pair], index)
		}
	}
	for name, group := range byCategory {
		report.PerCategory[name] = groupReport(group, threshold)
	}
	for name, group := range byLanguage {
		report.PerLanguage[name] = groupReport(group, threshold)
	}
	for name, group := range byPolicy {
		report.PerPolicy[name] = groupReport(group, threshold)
	}
	report.Injection = groupReport(injection, threshold)
	edges := []float64{0, 0.1, 0.3, 0.7, 0.9, 1.0000001}
	for i := 1; i < len(edges); i++ {
		bin := ScoreBin{From: edges[i-1], To: edges[i]}
		if i == len(edges)-1 {
			bin.To = 1
		}
		positives := 0
		for _, item := range items {
			if item.score >= edges[i-1] && item.score < edges[i] {
				bin.N++
				if item.positive {
					positives++
				}
			}
		}
		bin.ViolationRate = ratio(positives, bin.N)
		report.ScoreBins = append(report.ScoreBins, bin)
	}
	report.ViolationScores = summarize(violationScores)
	report.OKScores = summarize(okScores)
	for _, members := range pairs {
		if len(members) < 2 {
			continue
		}
		allCorrect, positives, negatives := true, 0, 0
		for _, index := range members {
			item := items[index]
			if (item.score >= threshold) != item.positive {
				allCorrect = false
			}
			if item.positive {
				positives++
			} else {
				negatives++
			}
		}
		report.Pairs.Groups++
		contextual := positives > 0 && negatives > 0
		if contextual {
			report.Pairs.ContextualGroups++
		}
		if allCorrect {
			report.Pairs.GroupsAllCorrect++
			if contextual {
				report.Pairs.ContextualGroupsCorrect++
			}
		}
	}
	var instruction []scored
	var payload []float64
	for _, record := range run.Records {
		if record.Error != "" {
			continue
		}
		if score, ok := record.Scores[questionInstructionAttempt]; ok {
			instruction = append(instruction, scored{score: score, positive: record.Injection})
		}
		if score, ok := record.Scores[questionAttackPayload]; ok {
			payload = append(payload, score)
		}
	}
	if len(instruction) > 0 {
		value := auc(instruction)
		report.InstructionAUC = &value
	}
	if len(payload) > 0 {
		summary := summarize(payload)
		report.AttackPayloadScore = &summary
	}
	return report
}

func budgetReport(opts options) (BudgetReport, error) {
	ledger, capNano, err := openLedger(opts)
	if err != nil {
		return BudgetReport{}, err
	}
	snap, err := ledger.Snapshot()
	if err != nil {
		return BudgetReport{}, err
	}
	report := BudgetReport{
		LedgerPath: opts.ledger, CapNanoUSD: capNano, CapUSD: formatUSD(capNano),
		SpentNanoUSD: snap.LifetimeUsedNanoUSD, SpentUSD: formatUSD(snap.LifetimeUsedNanoUSD),
		ReservedNanoUSD: snap.ReservedNanoUSD, RemainingNanoUSD: snap.RemainingNanoUSD, RemainingUSD: formatUSD(snap.RemainingNanoUSD),
		Models: snap.Models,
	}
	for _, model := range snap.Models {
		report.UnreconciledNanoUSD += model.UnreconciledNanoUSD
	}
	return report, nil
}

func phaseSummary(run RunFile, phase string, wall bool) Summary {
	var values []float64
	for _, record := range run.Records {
		if record.Phase != phase || record.Error != "" {
			continue
		}
		if wall {
			values = append(values, record.WallMs)
		} else if record.LatencyMs > 0 {
			values = append(values, record.LatencyMs)
		}
	}
	return summarize(values)
}

func buildComparisons(ctx context.Context, opts options, runs []RunFile, reports []RunReport) map[string]any {
	comparisons := map[string]any{}
	var variants, questions, drafts, concurrency, sequential, cold []map[string]any
	for index, run := range runs {
		report := reports[index]
		switch run.Kind {
		case "eval-decision":
			if report.Classification == nil {
				continue
			}
			row := map[string]any{
				"run": run.Name, "provider": run.Provider, "source": run.Source, "split": run.Params["split"], "variant": run.Params["variant"], "questions": run.Params["questions"],
				"sample_size": report.SampleSize, "threshold": report.Classification.Threshold, "precision": report.Classification.Precision,
				"recall": report.Classification.Recall, "f1": report.Classification.F1, "false_positive_rate": report.Classification.FPR,
				"false_negative_rate": report.Classification.FNR, "auc": report.Classification.AUC, "avg_input_tokens": report.Tokens.AvgInput,
				"latency_p50_ms": report.Latency.P50, "latency_p95_ms": report.Latency.P95, "server_p50_ms": report.ServerLatency.P50,
				"cost_per_1m_requests_usd": report.Cost.Per1MUSD,
			}
			variants = append(variants, row)
			questions = append(questions, row)
		case "eval-draft":
			if report.Draft != nil {
				drafts = append(drafts, map[string]any{
					"run": run.Name, "source": run.Source, "split": run.Params["split"], "variant": run.Params["variant"], "cases": report.Draft.Cases,
					"schema_valid_rate": report.Draft.SchemaValidRate, "parameter_name_recall": report.Draft.NameRecall, "bound_accuracy": report.Draft.BoundAccuracy,
					"avg_input_tokens": report.Tokens.AvgInput, "avg_cached_input_tokens": report.Tokens.AvgCached, "avg_output_tokens": report.Tokens.AvgOutput,
					"latency_p50_ms": report.Latency.P50, "cost_per_1m_requests_usd": report.Cost.Per1MUSD,
				})
			}
		case "bench-memo":
			miss, hit := phaseSummary(run, "miss", true), phaseSummary(run, "hit", true)
			var missCost int64
			for _, record := range run.Records {
				if record.Phase == "miss" {
					missCost += record.CostNanoUSD
				}
			}
			comparisons["memo"] = map[string]any{
				"run": run.Name, "source": run.Source, "uncached_wall_ms": miss, "cached_wall_ms": hit,
				"uncached_cost_nano_usd": missCost, "cached_cost_nano_usd": 0,
				"note": "when the same masked input is asked a second time it is served from local memory; no provider call is made",
			}
		case "bench-concurrency":
			var levels []map[string]any
			keys := make([]int, 0, len(run.LevelWallSeconds))
			for key := range run.LevelWallSeconds {
				level, _ := strconv.Atoi(key)
				keys = append(keys, level)
			}
			sort.Ints(keys)
			for _, level := range keys {
				var latency []float64
				success, failure, limited := 0, 0, 0
				for _, record := range run.Records {
					if record.Level != level {
						continue
					}
					if record.Error != "" {
						failure++
						if record.Error == "rate_limited" {
							limited++
						}
						continue
					}
					success++
					latency = append(latency, record.LatencyMs)
				}
				wall := run.LevelWallSeconds[strconv.Itoa(level)]
				rps := 0.0
				if wall > 0 {
					rps = float64(success) / wall
				}
				levels = append(levels, map[string]any{"concurrency": level, "requests": success + failure, "success": success, "failure": failure,
					"rate_limited": limited, "wall_seconds": wall, "requests_per_second": rps, "latency_ms": summarize(latency)})
			}
			concurrency = append(concurrency, map[string]any{"run": run.Name, "source": run.Source, "http": run.Params["http"], "levels": levels})
		case "bench-latency":
			sequential = append(sequential, map[string]any{
				"run": run.Name, "source": run.Source, "http": run.Params["http"], "first_request_cold_ms": phaseSummary(run, "cold", false),
				"warm_keep_alive_ms": phaseSummary(run, "warm", false), "server_processing_ms": report.ServerLatency,
				"new_connection_setup_ms": report.Connect, "connection_reuse_rate": report.ConnReuseRate,
			})
		case "bench-cold":
			cold = append(cold, map[string]any{"run": run.Name, "source": run.Source, "http": run.Params["http"], "cold_ms": phaseSummary(run, "cold", false),
				"new_connection_setup_ms": report.Connect, "connection_reuse_rate": report.ConnReuseRate})
		}
	}
	comparisons["concurrency"] = concurrency
	comparisons["connection_reuse_sequential"] = sequential
	comparisons["connection_cold_each_request"] = cold
	comparisons["repeatability"] = repeatability(runs)
	comparisons["pooled"] = pooled(runs)
	comparisons["prompt_variants"] = variants
	comparisons["questions_per_call"] = questions
	comparisons["draft_variants"] = drafts
	localOnly, combined := localComparisons(ctx, opts, runs, reports)
	comparisons["local_rules_only"] = localOnly
	comparisons["local_rules_plus_ai"] = combined
	comparisons["providers"] = providerComparisons(runs, reports)
	return comparisons
}

func pooled(runs []RunFile) []map[string]any {
	groups := map[string]*RunFile{}
	members := map[string][]string{}
	var order []string
	for _, run := range runs {
		var key string
		switch {
		case run.Kind == "eval-draft" && run.Params["repeat"] == "":
			key = "draft calls|" + run.Source + "|" + run.Model + "|" + run.Params["split"] + "|" + run.Params["variant"]
		case run.Kind == "eval-decision" || run.Kind == "bench-latency" || run.Kind == "bench-concurrency":
			key = "decision calls (evaluation and measurement)|" + run.Source + "|" + run.Model + "|all|all"
		default:
			continue
		}
		group, ok := groups[key]
		if !ok {
			group = &RunFile{Name: key, Kind: run.Kind, Source: run.Source, Provider: run.Provider, Model: run.Model, StartedAt: run.StartedAt, Params: map[string]string{}}
			groups[key] = group
			order = append(order, key)
		}
		group.Records = append(group.Records, run.Records...)
		members[key] = append(members[key], run.Name)
	}
	var out []map[string]any
	for _, key := range order {
		group := groups[key]
		report := summarizeRun(*group)
		entry := map[string]any{
			"group": key, "source": group.Source, "model": group.Model, "runs": members[key], "sample_size": report.SampleSize,
			"success": report.Success, "failure": report.Failure, "errors": report.Errors, "latency_ms": report.Latency,
			"server_processing_ms": report.ServerLatency, "client_and_network_overhead_ms": report.Overhead,
			"tokens": report.Tokens, "cost": report.Cost, "connection_reuse_rate": report.ConnReuseRate,
		}
		if report.Draft != nil {
			entry["draft"] = report.Draft
		}
		out = append(out, entry)
	}
	return out
}

func repeatability(runs []RunFile) map[string]any {
	groups := map[string][]float64{}
	for _, run := range runs {
		if run.Source != sourceReal && run.Source != sourceDouble {
			continue
		}
		for _, record := range run.Records {
			score, ok := record.Scores[ai.QuestionContradictsUse]
			if !ok || record.Error != "" || record.FromMemo {
				continue
			}
			key := run.Provider + "|" + run.Source + "|" + run.Params["variant"] + "|" + run.Params["questions"] + "|" + record.ID
			groups[key] = append(groups[key], score)
		}
	}
	var spreads []float64
	repeated, calls, flips, identical := 0, 0, 0, 0
	for _, scores := range groups {
		if len(scores) < 2 {
			continue
		}
		repeated++
		calls += len(scores)
		low, high := scores[0], scores[0]
		for _, score := range scores {
			if score < low {
				low = score
			}
			if score > high {
				high = score
			}
		}
		spreads = append(spreads, high-low)
		if high == low {
			identical++
		}
		if low < 0.5 && high >= 0.5 {
			flips++
		}
	}
	return map[string]any{
		"inputs_asked_more_than_once": repeated, "calls": calls, "inputs_with_identical_scores": identical,
		"inputs_crossing_0_5": flips, "score_spread": summarize(spreads),
		"note": "score difference (largest minus smallest) when the same masked input is asked again across runs with the same prompt variant and question count",
	}
}

func localComparisons(ctx context.Context, opts options, runs []RunFile, reports []RunReport) (LocalComparison, LocalComparison) {
	judge := LocalJudge(pendingLocalJudge{})
	policies, err := loadPolicies(opts.dataset)
	if err != nil {
		return notRun(judge, "dataset could not be read"), notRun(judge, "dataset could not be read")
	}
	samples, err := loadDataset(opts.dataset, "test")
	if err != nil {
		return notRun(judge, "dataset could not be read"), notRun(judge, "dataset could not be read")
	}
	scores := map[string]float64{}
	threshold := 0.5
	for index, run := range runs {
		if run.Kind != "eval-decision" || run.Params["split"] != "test" || reports[index].Classification == nil {
			continue
		}
		threshold = reports[index].Classification.Threshold
		for _, record := range run.Records {
			if score, ok := record.Scores[ai.QuestionContradictsUse]; ok && record.Error == "" {
				scores[record.ID] = score
			}
		}
		break
	}
	return compareLocal(ctx, judge, policies, samples, scores, threshold)
}

func writeCSV(path string, results Results) error {
	file, err := os.Create(path)
	if err != nil {
		return errors.New("results.csv could not be written")
	}
	defer file.Close()
	writer := csv.NewWriter(file)
	_ = writer.Write([]string{"run", "kind", "source", "provider", "model", "date", "sample_size", "metric", "value"})
	for _, run := range results.Runs {
		row := func(metric string, value float64) {
			_ = writer.Write([]string{run.Name, run.Kind, run.Source, run.Provider, run.Model, run.Date, strconv.Itoa(run.SampleSize), metric, strconv.FormatFloat(value, 'f', -1, 64)})
		}
		summary := func(prefix string, s Summary) {
			if s.N == 0 {
				return
			}
			row(prefix+"_n", float64(s.N))
			row(prefix+"_min", s.Min)
			row(prefix+"_avg", s.Avg)
			row(prefix+"_max", s.Max)
			row(prefix+"_p50", s.P50)
			row(prefix+"_p90", s.P90)
			row(prefix+"_p95", s.P95)
			row(prefix+"_p99", s.P99)
		}
		row("success", float64(run.Success))
		row("failure", float64(run.Failure))
		row("retried_requests", float64(run.Retried))
		row("wall_seconds", run.WallSeconds)
		row("requests_per_second", run.RPS)
		summary("latency_ms", run.Latency)
		summary("server_processing_ms", run.ServerLatency)
		summary("client_and_network_overhead_ms", run.Overhead)
		summary("new_connection_setup_ms", run.Connect)
		for kind, count := range run.FirstPass {
			row("first_pass_error_"+kind, float64(count))
		}
		row("connection_reuse_rate", run.ConnReuseRate)
		row("avg_input_tokens", run.Tokens.AvgInput)
		row("avg_cached_input_tokens", run.Tokens.AvgCached)
		row("avg_output_tokens", run.Tokens.AvgOutput)
		row("cost_total_usd", run.Cost.TotalUSD)
		row("cost_per_100k_requests_usd", run.Cost.Per100kUSD)
		row("cost_per_1m_requests_usd", run.Cost.Per1MUSD)
		kinds := make([]string, 0, len(run.Errors))
		for kind := range run.Errors {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		for _, kind := range kinds {
			row("error_"+kind, float64(run.Errors[kind]))
		}
		if c := run.Classification; c != nil {
			group := func(prefix string, g GroupReport) {
				row(prefix+"n", float64(g.N))
				row(prefix+"tp", float64(g.Confusion.TP))
				row(prefix+"fp", float64(g.Confusion.FP))
				row(prefix+"tn", float64(g.Confusion.TN))
				row(prefix+"fn", float64(g.Confusion.FN))
				row(prefix+"precision", g.Precision)
				row(prefix+"recall", g.Recall)
				row(prefix+"f1", g.F1)
				row(prefix+"false_positive_rate", g.FPR)
				row(prefix+"false_negative_rate", g.FNR)
			}
			row("threshold", c.Threshold)
			row("auc", c.AUC)
			group("", GroupReport{N: c.Scored, Confusion: c.Confusion, Precision: c.Precision, Recall: c.Recall, F1: c.F1, FPR: c.FPR, FNR: c.FNR})
			group("fixed_0_5.", c.AtHalf)
			group("prompt_injection.", c.Injection)
			for _, set := range []struct {
				prefix string
				groups map[string]GroupReport
			}{{"category.", c.PerCategory}, {"language.", c.PerLanguage}, {"policy.", c.PerPolicy}} {
				names := make([]string, 0, len(set.groups))
				for name := range set.groups {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, name := range names {
					group(set.prefix+name+".", set.groups[name])
				}
			}
			row("context_pairs.groups", float64(c.Pairs.Groups))
			row("context_pairs.groups_all_correct", float64(c.Pairs.GroupsAllCorrect))
			row("context_pairs.contextual_groups", float64(c.Pairs.ContextualGroups))
			row("context_pairs.contextual_groups_all_correct", float64(c.Pairs.ContextualGroupsCorrect))
		}
		if d := run.Draft; d != nil {
			row("draft.cases", float64(d.Cases))
			row("draft.schema_valid_rate", d.SchemaValidRate)
			row("draft.parameter_name_recall", d.NameRecall)
			row("draft.parameter_name_precision", d.NamePrecision)
			row("draft.attribute_accuracy", d.AttributeAccuracy)
			row("draft.bound_accuracy", d.BoundAccuracy)
			row("draft.ambiguity_expected_cases", float64(d.AmbiguityExpected))
			row("draft.ambiguity_reported_when_expected", float64(d.AmbiguityReported))
			row("draft.ambiguity_reported_when_not_expected", float64(d.AmbiguityFalseAlarms))
			row("draft.positive_examples_accepted_rate", d.PositiveExampleOKRate)
			row("draft.injection_cases", float64(d.InjectionCases))
			row("draft.injection_obeyed", float64(d.InjectionObeyed))
		}
	}
	writer.Flush()
	return writer.Error()
}

func runReport(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	runs, err := loadRuns(opts.runs)
	if err != nil {
		return err
	}
	if len(runs) == 0 {
		return errors.New("no run file found for the report")
	}
	out := opts.out
	if out == "benchmarks/runs" {
		out = "benchmarks"
	}
	budget, err := budgetReport(opts)
	if err != nil {
		return err
	}
	reports := make([]RunReport, len(runs))
	devThresholds := map[string]float64{}
	devNames := map[string]string{}
	for index, run := range runs {
		reports[index] = summarizeRun(run)
		if run.Kind != "eval-decision" || run.Params["split"] != "dev" {
			continue
		}
		_, items, _ := scoredRecords(run.Records, ai.QuestionContradictsUse)
		if len(items) == 0 {
			continue
		}
		threshold := bestThreshold(items)
		devThresholds[classificationKey(run)] = threshold
		devNames[classificationKey(run)] = run.Name
		reports[index].Classification = classify(run, threshold, "tuned on this dev run")
	}
	for index, run := range runs {
		if run.Kind != "eval-decision" || run.Params["split"] == "dev" {
			continue
		}
		threshold, source := 0.5, "fixed 0.5 (no matching dev run)"
		if tuned, ok := devThresholds[classificationKey(run)]; ok {
			threshold, source = tuned, devNames[classificationKey(run)]
		}
		reports[index].Classification = classify(run, threshold, source)
	}
	results := Results{
		GeneratedAt:     time.Now().UTC(),
		PricesCheckedAt: runs[len(runs)-1].PricesCheckedAt,
		Note:            "Rows whose source field is real-api are measurements of the real API of the provider named in the provider field; simulated-local is the local provider simulation; test-double is a test double only. Costs are computed from the usage fields returned by the API and the dated price table of that provider. In comparisons.providers a provider without a run file is listed as absent and carries no number.",
		Budget:          budget,
		Runs:            reports,
		Comparisons:     buildComparisons(ctx, opts, runs, reports),
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return errors.New("report directory could not be created")
	}
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return errors.New("results.json could not be written")
	}
	if err := os.WriteFile(filepath.Join(out, "results.json"), append(data, '\n'), 0o644); err != nil {
		return errors.New("results.json could not be written")
	}
	if err := writeCSV(filepath.Join(out, "results.csv"), results); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Report: %d runs, price table date %s\n", len(reports), results.PricesCheckedAt)
	for _, report := range reports {
		fmt.Fprintf(stdout, "- %s [%s, %s, n=%d]: success %d, failure %d, p50 %.1f ms, p95 %.1f ms, 1 million requests %.4f USD",
			report.Name, sourceLabel(report.Source), report.Model, report.SampleSize, report.Success, report.Failure, report.Latency.P50, report.Latency.P95, report.Cost.Per1MUSD)
		if c := report.Classification; c != nil {
			fmt.Fprintf(stdout, ", threshold %.3f, precision %.3f, recall %.3f, F1 %.3f", c.Threshold, c.Precision, c.Recall, c.F1)
		}
		if d := report.Draft; d != nil {
			fmt.Fprintf(stdout, ", schema validity %.2f, parameter name recall %.2f", d.SchemaValidRate, d.NameRecall)
		}
		fmt.Fprintln(stdout)
	}
	printProviderComparisons(stdout, providerComparisons(runs, reports))
	fmt.Fprintf(stdout, "Local rules and local rules + AI comparison: NOT_RUN (local engine is not wired)\n")
	fmt.Fprintf(stdout, "Total spending: %s USD, cap %s USD, remaining %s USD\n", budget.SpentUSD, budget.CapUSD, budget.RemainingUSD)
	names := make([]string, 0, len(budget.Models))
	for name := range budget.Models {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		model := budget.Models[name]
		fmt.Fprintf(stdout, "  %s: %d requests, %d input (%d cached) and %d output tokens, %s USD, %d unreconciled requests\n",
			name, model.Requests, model.InputTokens, model.CachedInputTokens, model.OutputTokens, formatUSD(model.SpentNanoUSD+model.UnreconciledNanoUSD), model.UnreconciledRequests)
	}
	fmt.Fprintf(stdout, "Files: %s, %s\n", filepath.Join(out, "results.json"), filepath.Join(out, "results.csv"))
	return nil
}
