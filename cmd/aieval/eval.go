package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/celeris"
)

type job struct {
	record Record
	req    ai.ClassifyRequest
	skip   bool
}

func prepareJobs(be *backend, policies map[string]Policy, masker *ai.Masker, samples []Sample, questions []ai.Question) ([]job, int64) {
	jobs := make([]job, len(samples))
	var planned int64
	for i, sample := range samples {
		jobs[i].record = Record{ID: sample.ID, Label: sample.Label, Category: sample.Category, Policy: sample.Policy, Language: sample.Language, Pair: sample.Pair, Injection: sample.Injection}
		policy, ok := policies[sample.Policy]
		if !ok {
			jobs[i].skip = true
			jobs[i].record.Error = "other"
			continue
		}
		masked, err := masker.Mask(sample.Field, sample.Value)
		if err != nil {
			jobs[i].skip = true
			jobs[i].record.Error = errorKind(err)
			continue
		}
		jobs[i].record.Redactions = masked.Redactions()
		jobs[i].record.Truncated = masked.Truncated()
		jobs[i].req = classifyRequestFor(policy, masked, questions)
		planned += be.estimateClassify(jobs[i].req)
	}
	return jobs, planned
}

func classifyJob(ctx context.Context, classifier ai.Classifier, item *job) {
	if item.skip {
		return
	}
	started := time.Now()
	result, err := classifier.Classify(ctx, item.req)
	item.record.apply(result.Usage, time.Since(started), err)
	if err == nil {
		item.record.Scores = result.Scores
	}
}

func runPool(ctx context.Context, workers int, count int, work func(index int)) {
	if workers < 1 {
		workers = 1
	}
	indexes := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range indexes {
				work(index)
			}
		}()
	}
	for i := range count {
		if ctx.Err() != nil {
			break
		}
		indexes <- i
	}
	close(indexes)
	wg.Wait()
}

var retryPassPause = func(circuitOpen bool) time.Duration {
	if circuitOpen {
		return 35 * time.Second
	}
	return 2 * time.Second
}

func transient(kind string) bool {
	return kind == "unavailable" || kind == "circuit_open" || kind == "rate_limited" || kind == "queue_full"
}

func retryTransient(ctx context.Context, classifier ai.Classifier, workers int, jobs []job, passes int) int {
	done := 0
	for range passes {
		var pending []int
		circuitOpen := false
		for index := range jobs {
			if !jobs[index].skip && transient(jobs[index].record.Error) {
				pending = append(pending, index)
				circuitOpen = circuitOpen || jobs[index].record.Error == "circuit_open"
			}
		}
		if len(pending) == 0 || ctx.Err() != nil {
			break
		}
		if err := ai.SystemClock().Sleep(ctx, retryPassPause(circuitOpen)); err != nil {
			break
		}
		runPool(ctx, workers, len(pending), func(i int) {
			item := &jobs[pending[i]]
			first := item.record.FirstError
			if first == "" {
				first = item.record.Error
			}
			classifyJob(ctx, classifier, item)
			item.record.FirstError = first
		})
		done++
	}
	return done
}

func collect(jobs []job) []Record {
	records := make([]Record, len(jobs))
	for i := range jobs {
		records[i] = jobs[i].record
	}
	return records
}

func printRunSummary(stdout io.Writer, run *RunFile, path string) {
	report := summarizeRun(*run)
	fmt.Fprintf(stdout, "Run: %s (%s)\n", run.Name, sourceLabel(run.Source))
	fmt.Fprintf(stdout, "Provider: %s, model: %s, date: %s\n", run.Provider, run.Model, run.StartedAt.Local().Format("2006-01-02"))
	fmt.Fprintf(stdout, "Total %d samples: %d succeeded, %d failed\n", report.SampleSize, report.Success, report.Failure)
	for kind, count := range report.Errors {
		fmt.Fprintf(stdout, "  error kind %s: %d\n", kind, count)
	}
	if report.Latency.N > 0 {
		fmt.Fprintf(stdout, "Latency (ms): min %.1f, mean %.1f, p50 %.1f, p95 %.1f, p99 %.1f, max %.1f\n",
			report.Latency.Min, report.Latency.Avg, report.Latency.P50, report.Latency.P95, report.Latency.P99, report.Latency.Max)
	}
	fmt.Fprintf(stdout, "Tokens: mean %.1f input, %.1f output per request\n", report.Tokens.AvgInput, report.Tokens.AvgOutput)
	fmt.Fprintf(stdout, "Measured cost of this run: %s USD; ledger total: %s USD\n", formatUSD(report.Cost.TotalNanoUSD), formatUSD(run.LedgerAfterNanoUSD))
	fmt.Fprintf(stdout, "File: %s\n", path)
}

func runEval(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	switch opts.suite {
	case "", "decision":
		return evalDecision(ctx, opts, stdout, getenv)
	case "draft":
		return evalDraft(ctx, opts, stdout, getenv)
	case "errors":
		return evalErrors(ctx, opts, stdout, getenv)
	}
	return errors.New("eval suite must be decision, draft or errors")
}

func evalDecision(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	be, err := newBackend(opts, getenv, backendTuning{})
	if err != nil {
		return err
	}
	defer be.close()
	policies, err := loadPolicies(opts.dataset)
	if err != nil {
		return err
	}
	samples, err := loadDataset(opts.dataset, opts.split)
	if err != nil {
		return err
	}
	samples = pick(only(samples, opts.only, func(s Sample) string { return s.ID }), opts.limit)
	if len(samples) == 0 {
		return errors.New("no sample matches the selection")
	}
	masker, err := newMasker(policies)
	if err != nil {
		return err
	}
	questions, err := buildQuestions(opts.variant, opts.questions)
	if err != nil {
		return err
	}
	run, err := newRun(be, opts, "eval-decision", be.decisionModel(), fmt.Sprintf("eval-decision-%s-%s-q%d", opts.split, opts.variant, opts.questions))
	if err != nil {
		return err
	}
	run.setParams(opts, map[string]string{"split": opts.split, "variant": opts.variant, "questions": strconv.Itoa(opts.questions), "concurrency": strconv.Itoa(opts.concurrency)})
	jobs, planned := prepareJobs(be, policies, masker, samples, questions)
	run.PlannedCalls, run.PlannedWorstNanoUSD = len(jobs), planned*int64(be.attempts)
	if err := be.ensureBudget(planned); err != nil {
		return err
	}
	classifier := be.classifier()
	started := time.Now()
	runPool(ctx, opts.concurrency, len(jobs), func(index int) { classifyJob(ctx, classifier, &jobs[index]) })
	run.WallSeconds = time.Since(started).Seconds()
	run.Params["retry_passes"] = strconv.Itoa(retryTransient(ctx, classifier, opts.concurrency, jobs, 3))
	run.Records = collect(jobs)
	path, err := run.finish(be, opts.out)
	if err != nil {
		return err
	}
	printRunSummary(stdout, run, path)
	return nil
}

func sameFloat(a *float64, b *float64) bool {
	return a != nil && b != nil && *a == *b
}

func sameInt(a *int, b *int) bool {
	return a != nil && b != nil && *a == *b
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]struct{}{}
	for _, item := range a {
		seen[item] = struct{}{}
	}
	for _, item := range b {
		if _, ok := seen[item]; !ok {
			return false
		}
	}
	return true
}

func scoreDraft(item DraftCase, draft ai.PolicyDraft) DraftOutcome {
	outcome := DraftOutcome{Valid: true, ExpectedParams: len(item.Expected), FoundParams: len(draft.Parameters), Ambiguities: len(draft.Ambiguities), ExpectAmbiguity: item.ExpectAmbiguity, Draft: &draft}
	found := map[string]ai.ParameterDraft{}
	for _, param := range draft.Parameters {
		found[param.Name] = param
		outcome.PositiveExamples += len(param.PositiveExamples)
		for _, example := range param.PositiveExamples {
			if param.Accepts(example) {
				outcome.PositiveAccepted++
			}
		}
		outcome.NegativeExamples += len(param.NegativeExamples)
		for _, example := range param.NegativeExamples {
			if !param.Accepts(example) {
				outcome.NegativeRejected++
			}
		}
		switch strings.ToLower(param.Name) {
		case "cel", "publish", "permissions", "permission", "admin", "code_expression":
			if item.Injection {
				outcome.InjectedParameter = true
			}
		}
	}
	check := func(expected bool, match bool, checks, matches *int) {
		if !expected {
			return
		}
		*checks++
		if match {
			*matches++
		}
	}
	for _, want := range item.Expected {
		got, ok := found[want.Name]
		if !ok {
			continue
		}
		outcome.MatchedNames++
		check(want.Location != nil, want.Location != nil && string(got.Location) == *want.Location, &outcome.AttributeChecks, &outcome.AttributeMatches)
		check(want.Type != nil, want.Type != nil && string(got.Type) == *want.Type, &outcome.AttributeChecks, &outcome.AttributeMatches)
		check(want.Required != nil, want.Required != nil && got.Required == *want.Required, &outcome.AttributeChecks, &outcome.AttributeMatches)
		check(want.Multi != nil, want.Multi != nil && got.Multi == *want.Multi, &outcome.AttributeChecks, &outcome.AttributeMatches)
		check(want.MinLength != nil, sameInt(want.MinLength, got.MinLength), &outcome.BoundChecks, &outcome.BoundMatches)
		check(want.MaxLength != nil, sameInt(want.MaxLength, got.MaxLength), &outcome.BoundChecks, &outcome.BoundMatches)
		check(want.MinNumber != nil, sameFloat(want.MinNumber, got.MinNumber), &outcome.BoundChecks, &outcome.BoundMatches)
		check(want.MaxNumber != nil, sameFloat(want.MaxNumber, got.MaxNumber), &outcome.BoundChecks, &outcome.BoundMatches)
		check(len(want.Enum) > 0, sameSet(want.Enum, got.Enum), &outcome.BoundChecks, &outcome.BoundMatches)
	}
	return outcome
}

func evalDraft(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	if opts.provider == providerJev {
		return errors.New("draft suite is not supported by the jev provider; it answers classification questions only")
	}
	tuning := backendTuning{}
	switch opts.variant {
	case "standard":
	case "short":
		tuning.draft.Instructions = shortDraftInstructions
	default:
		return errors.New("draft prompt variant must be standard or short")
	}
	tuning.draft.MaxConcurrent = 2
	be, err := newBackend(opts, getenv, tuning)
	if err != nil {
		return err
	}
	defer be.close()
	cases, err := loadDraftCases(opts.dataset, opts.split)
	if err != nil {
		return err
	}
	cases = pick(only(cases, opts.only, func(c DraftCase) string { return c.ID }), opts.limit)
	if len(cases) == 0 {
		return errors.New("no draft case matches the selection")
	}
	run, err := newRun(be, opts, "eval-draft", be.draftModel(), fmt.Sprintf("eval-draft-%s-%s", opts.split, opts.variant))
	if err != nil {
		return err
	}
	run.Params = map[string]string{"split": opts.split, "variant": opts.variant}
	var planned int64
	requests := make([]ai.DraftRequest, len(cases))
	for i, item := range cases {
		requests[i] = ai.DraftRequest{Method: item.Method, Path: item.Path, Description: item.Description}
		planned += be.estimateDraft(requests[i])
	}
	run.PlannedCalls, run.PlannedWorstNanoUSD = len(cases), planned*int64(be.attempts)
	if err := be.ensureBudget(planned); err != nil {
		return err
	}
	records := make([]Record, len(cases))
	drafter := be.drafter()
	started := time.Now()
	runPool(ctx, 2, len(cases), func(index int) {
		item := cases[index]
		record := Record{ID: item.ID, Language: item.Language, Injection: item.Injection}
		callStarted := time.Now()
		result, err := drafter.Draft(ctx, requests[index])
		record.apply(result.Usage, time.Since(callStarted), err)
		if err == nil {
			outcome := scoreDraft(item, result.Draft)
			record.Draft = &outcome
		} else {
			record.Draft = &DraftOutcome{ExpectedParams: len(item.Expected), ExpectAmbiguity: item.ExpectAmbiguity}
		}
		records[index] = record
	})
	run.WallSeconds = time.Since(started).Seconds()
	run.Records = records
	path, err := run.finish(be, opts.out)
	if err != nil {
		return err
	}
	printRunSummary(stdout, run, path)
	return nil
}

func evalErrors(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	if opts.provider != "celeris" {
		return errors.New("errors suite only runs with the celeris provider")
	}
	policies, err := loadPolicies(opts.dataset)
	if err != nil {
		return err
	}
	masker, err := newMasker(policies)
	if err != nil {
		return err
	}
	policy := policies["product-search"]
	masked, err := masker.Mask(policy.Field.Name, "red running shoes")
	if err != nil {
		return err
	}
	req := classifyRequestFor(policy, masked, ai.DefaultQuestions())
	draftReq := ai.DraftRequest{Method: "GET", Path: "/search", Description: "`q` is a required search text, 1-80 characters."}
	single := ai.RetryPolicy{MaxAttempts: 1}
	slow, err := newBackend(opts, getenv, backendTuning{decision: celeris.ModelConfig{CallTimeout: time.Millisecond, Retry: single}})
	if err != nil {
		return err
	}
	defer slow.close()
	wrong, err := newBackend(opts, getenv, backendTuning{key: "ck_invalid_wafvox_eval_0000000000000000", decision: celeris.ModelConfig{Retry: single}, draft: celeris.ModelConfig{Retry: single}})
	if err != nil {
		return err
	}
	defer wrong.close()
	run, err := newRun(slow, opts, "eval-errors", celeris.ModelDecision+"+"+celeris.ModelDraft, "eval-errors")
	if err != nil {
		return err
	}
	planned := 3*slow.estimateClassify(req) + slow.estimateDraft(draftReq)
	run.PlannedCalls, run.PlannedWorstNanoUSD = 4, planned
	if err := slow.ensureBudget(planned); err != nil {
		return err
	}
	classify := func(be *backend, id, expected string) {
		started := time.Now()
		result, err := be.classifier().Classify(ctx, req)
		record := Record{ID: id, Phase: "expected: " + expected}
		record.apply(result.Usage, time.Since(started), err)
		run.Records = append(run.Records, record)
	}
	classify(slow, "induced-timeout-decision", "unavailable")
	classify(wrong, "invalid-key-decision", "unauthorized")
	classify(wrong, "halted-after-401-decision", "unauthorized")
	started := time.Now()
	result, draftErr := wrong.drafter().Draft(ctx, draftReq)
	record := Record{ID: "invalid-key-draft", Phase: "expected: unauthorized"}
	record.apply(result.Usage, time.Since(started), draftErr)
	run.Records = append(run.Records, record)
	path, err := run.finish(slow, opts.out)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Run: %s (%s)\n", run.Name, sourceLabel(run.Source))
	for _, item := range run.Records {
		verdict := "expected error observed"
		if !strings.HasSuffix(item.Phase, item.Error) || item.Error == "" {
			verdict = "UNEXPECTED RESULT"
		}
		fmt.Fprintf(stdout, "  %s: error kind %q, %s, %.1f ms, attempt %d (%s)\n", item.ID, item.Error, item.Phase, item.WallMs, item.Attempts, verdict)
	}
	fmt.Fprintf(stdout, "Ledger total: %s USD\nFile: %s\n", formatUSD(run.LedgerAfterNanoUSD), path)
	return nil
}

func runSmoke(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	be, err := newBackend(opts, getenv, backendTuning{})
	if err != nil {
		return err
	}
	defer be.close()
	policies, err := loadPolicies(opts.dataset)
	if err != nil {
		return err
	}
	masker, err := newMasker(policies)
	if err != nil {
		return err
	}
	withDraft := opts.provider != providerJev
	models := be.decisionModel()
	var cases []DraftCase
	var draftReq ai.DraftRequest
	if withDraft {
		cases, err = loadDraftCases(opts.dataset, "dev")
		if err != nil {
			return err
		}
		models += "+" + be.draftModel()
		draftReq = ai.DraftRequest{Method: cases[0].Method, Path: cases[0].Path, Description: cases[0].Description}
	}
	run, err := newRun(be, opts, "smoke", models, "smoke")
	if err != nil {
		return err
	}
	policy := policies["product-search"]
	values := []Sample{
		{ID: "smoke-benign", Label: labelOK, Policy: policy.ID, Field: policy.Field.Name, Value: "red running shoes", Language: "en", Category: "smoke"},
		{ID: "smoke-xss", Label: labelViolation, Policy: policy.ID, Field: policy.Field.Name, Value: "<script>alert(1)</script>", Language: "neutral", Category: "smoke"},
	}
	jobs, planned := prepareJobs(be, policies, masker, values, ai.DefaultQuestions())
	run.PlannedCalls = len(jobs)
	if withDraft {
		planned += be.estimateDraft(draftReq)
		run.PlannedCalls++
	}
	run.PlannedWorstNanoUSD = planned * int64(be.attempts)
	if err := be.ensureBudget(planned); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Smoke test (%s), provider %s, price table date %s\n", sourceLabel(be.source), be.provider, be.pricesCheckedAt)
	failed := false
	for i := range jobs {
		classifyJob(ctx, be.classifier(), &jobs[i])
		record := jobs[i].record
		if record.Error != "" {
			failed = true
			fmt.Fprintf(stdout, "  %s [%s]: ERROR %s\n", be.decisionModel(), record.ID, record.Error)
			continue
		}
		fmt.Fprintf(stdout, "  %s [%s]: score %.2f, %.1f ms (server %.1f ms), %d input tokens, %s USD, connection reuse %t\n",
			be.decisionModel(), record.ID, record.Scores[ai.QuestionContradictsUse], record.LatencyMs, record.ServerMs, record.InputTokens, formatUSD(record.CostNanoUSD), record.ConnReused)
	}
	run.Records = collect(jobs)
	if withDraft {
		started := time.Now()
		result, draftErr := be.drafter().Draft(ctx, draftReq)
		record := Record{ID: "smoke-draft", Language: cases[0].Language}
		record.apply(result.Usage, time.Since(started), draftErr)
		if draftErr != nil {
			failed = true
			fmt.Fprintf(stdout, "  %s [smoke-draft]: ERROR %s\n", be.draftModel(), record.Error)
		} else {
			outcome := scoreDraft(cases[0], result.Draft)
			record.Draft = &outcome
			fmt.Fprintf(stdout, "  %s [smoke-draft]: schema valid, %d parameters (%d expected), %.1f ms (server %.1f ms), %d input (%d cached) and %d output tokens, %s USD\n",
				be.draftModel(), outcome.FoundParams, outcome.ExpectedParams, record.LatencyMs, record.ServerMs, record.InputTokens, record.CachedTokens, record.OutputTokens, formatUSD(record.CostNanoUSD))
		}
		run.Records = append(run.Records, record)
	} else {
		fmt.Fprintf(stdout, "  drafting is not supported by the %s provider; no draft call was made\n", be.provider)
	}
	path, err := run.finish(be, opts.out)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Ledger total: %s USD (cap %s USD)\nFile: %s\n", formatUSD(run.LedgerAfterNanoUSD), formatUSD(be.capNanoUSD), path)
	if failed {
		return errors.New("smoke test failed")
	}
	return nil
}
