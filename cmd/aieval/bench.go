package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/celeris"
)

type benchInput struct {
	policies  map[string]Policy
	masker    *ai.Masker
	samples   []Sample
	questions []ai.Question
}

func loadBenchInput(opts options) (benchInput, error) {
	policies, err := loadPolicies(opts.dataset)
	if err != nil {
		return benchInput{}, err
	}
	samples, err := loadDataset(opts.dataset, "dev")
	if err != nil {
		return benchInput{}, err
	}
	masker, err := newMasker(policies)
	if err != nil {
		return benchInput{}, err
	}
	questions, err := buildQuestions(opts.variant, opts.questions)
	if err != nil {
		return benchInput{}, err
	}
	return benchInput{policies: policies, masker: masker, samples: samples, questions: questions}, nil
}

func (b benchInput) cycle(count int) []Sample {
	out := make([]Sample, count)
	for i := range out {
		out[i] = b.samples[i%len(b.samples)]
	}
	return out
}

func parseLevels(text string) ([]int, error) {
	var levels []int
	for _, part := range strings.Split(text, ",") {
		level, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || level < 1 || level > 16 {
			return nil, errors.New("concurrency levels must be integers between 1 and 16")
		}
		levels = append(levels, level)
	}
	return levels, nil
}

func runBench(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	switch opts.suite {
	case "", "latency":
		return benchLatency(ctx, opts, stdout, getenv)
	case "cold":
		return benchCold(ctx, opts, stdout, getenv)
	case "concurrency":
		return benchConcurrency(ctx, opts, stdout, getenv)
	case "memo":
		return benchMemo(ctx, opts, stdout, getenv)
	}
	return errors.New("bench suite must be latency, cold, concurrency or memo")
}

func benchParams(opts options, extra map[string]string) map[string]string {
	params := map[string]string{"variant": opts.variant, "questions": strconv.Itoa(opts.questions)}
	for key, value := range extra {
		params[key] = value
	}
	return params
}

func benchLatency(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	count := opts.n
	if count < 1 {
		count = 100
	}
	be, err := newBackend(opts, getenv, backendTuning{decision: celeris.ModelConfig{MaxConcurrent: 1}})
	if err != nil {
		return err
	}
	defer be.close()
	input, err := loadBenchInput(opts)
	if err != nil {
		return err
	}
	run, err := newRun(be, opts, "bench-latency", be.decisionModel(), "bench-latency")
	if err != nil {
		return err
	}
	run.setParams(opts, benchParams(opts, map[string]string{"n": strconv.Itoa(count), "concurrency": "1"}))
	jobs, planned := prepareJobs(be, input.policies, input.masker, input.cycle(count), input.questions)
	run.PlannedCalls, run.PlannedWorstNanoUSD = len(jobs), planned*int64(be.attempts)
	if err := be.ensureBudget(planned); err != nil {
		return err
	}
	classifier := be.classifier()
	started := time.Now()
	for i := range jobs {
		if ctx.Err() != nil {
			break
		}
		classifyJob(ctx, classifier, &jobs[i])
		jobs[i].record.Phase = "warm"
		if i == 0 {
			jobs[i].record.Phase = "cold"
		}
	}
	run.WallSeconds = time.Since(started).Seconds()
	run.Records = collect(jobs)
	path, err := run.finish(be, opts.out)
	if err != nil {
		return err
	}
	printRunSummary(stdout, run, path)
	return nil
}

func benchCold(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	count := opts.n
	if count < 1 {
		count = 8
	}
	input, err := loadBenchInput(opts)
	if err != nil {
		return err
	}
	first, err := newBackend(opts, getenv, backendTuning{decision: celeris.ModelConfig{MaxConcurrent: 1}})
	if err != nil {
		return err
	}
	run, err := newRun(first, opts, "bench-cold", first.decisionModel(), "bench-cold")
	if err != nil {
		return err
	}
	run.setParams(opts, benchParams(opts, map[string]string{"n": strconv.Itoa(count), "concurrency": "1"}))
	jobs, planned := prepareJobs(first, input.policies, input.masker, input.cycle(count), input.questions)
	run.PlannedCalls, run.PlannedWorstNanoUSD = len(jobs), planned*int64(first.attempts)
	if err := first.ensureBudget(planned); err != nil {
		return err
	}
	started := time.Now()
	current := first
	for i := range jobs {
		if ctx.Err() != nil {
			break
		}
		if i > 0 {
			current, err = newBackend(opts, getenv, backendTuning{decision: celeris.ModelConfig{MaxConcurrent: 1}})
			if err != nil {
				return err
			}
		}
		classifyJob(ctx, current.classifier(), &jobs[i])
		jobs[i].record.Phase = "cold"
		current.close()
	}
	run.WallSeconds = time.Since(started).Seconds()
	run.Records = collect(jobs)
	path, err := run.finish(first, opts.out)
	if err != nil {
		return err
	}
	printRunSummary(stdout, run, path)
	return nil
}

func benchConcurrency(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	levels, err := parseLevels(opts.levels)
	if err != nil {
		return err
	}
	perLevel := opts.n
	if perLevel < 1 {
		perLevel = 40
	}
	total := perLevel * len(levels)
	if total > 300 {
		return errors.New("concurrency measurement is limited to 300 calls by the per-minute share")
	}
	highest := 1
	for _, level := range levels {
		if level > highest {
			highest = level
		}
	}
	be, err := newBackend(opts, getenv, backendTuning{decision: celeris.ModelConfig{MaxConcurrent: highest, Burst: total}})
	if err != nil {
		return err
	}
	defer be.close()
	input, err := loadBenchInput(opts)
	if err != nil {
		return err
	}
	run, err := newRun(be, opts, "bench-concurrency", be.decisionModel(), "bench-concurrency")
	if err != nil {
		return err
	}
	run.setParams(opts, benchParams(opts, map[string]string{"levels": opts.levels, "n_per_level": strconv.Itoa(perLevel)}))
	run.LevelWallSeconds = map[string]float64{}
	jobs, planned := prepareJobs(be, input.policies, input.masker, input.cycle(total), input.questions)
	run.PlannedCalls, run.PlannedWorstNanoUSD = len(jobs), planned*int64(be.attempts)
	if err := be.ensureBudget(planned); err != nil {
		return err
	}
	classifier := be.classifier()
	started := time.Now()
	for index, level := range levels {
		slice := jobs[index*perLevel : (index+1)*perLevel]
		levelStarted := time.Now()
		runPool(ctx, level, len(slice), func(i int) {
			classifyJob(ctx, classifier, &slice[i])
			slice[i].record.Level = level
		})
		run.LevelWallSeconds[strconv.Itoa(level)] = time.Since(levelStarted).Seconds()
	}
	run.WallSeconds = time.Since(started).Seconds()
	run.Records = collect(jobs)
	path, err := run.finish(be, opts.out)
	if err != nil {
		return err
	}
	printRunSummary(stdout, run, path)
	for _, level := range levels {
		wall := run.LevelWallSeconds[strconv.Itoa(level)]
		if wall > 0 {
			fmt.Fprintf(stdout, "  concurrency %d: %d calls, %.2f s, %.1f requests per second\n", level, perLevel, wall, float64(perLevel)/wall)
		}
	}
	return nil
}

func benchMemo(ctx context.Context, opts options, stdout io.Writer, getenv func(string) string) error {
	count := opts.n
	if count < 1 {
		count = 50
	}
	be, err := newBackend(opts, getenv, backendTuning{decision: celeris.ModelConfig{MaxConcurrent: 1}})
	if err != nil {
		return err
	}
	defer be.close()
	input, err := loadBenchInput(opts)
	if err != nil {
		return err
	}
	if count > len(input.samples) {
		count = len(input.samples)
	}
	run, err := newRun(be, opts, "bench-memo", be.decisionModel(), "bench-memo")
	if err != nil {
		return err
	}
	run.setParams(opts, benchParams(opts, map[string]string{"n": strconv.Itoa(count)}))
	distinct := pick(input.samples, count)
	misses, planned := prepareJobs(be, input.policies, input.masker, distinct, input.questions)
	hits, _ := prepareJobs(be, input.policies, input.masker, distinct, input.questions)
	run.PlannedCalls, run.PlannedWorstNanoUSD = len(misses), planned*int64(be.attempts)
	if err := be.ensureBudget(planned); err != nil {
		return err
	}
	memo := ai.NewMemoClassifier(be.classifier(), ai.MemoConfig{Capacity: count, TTL: 10 * time.Minute}, nil)
	started := time.Now()
	for i := range misses {
		classifyJob(ctx, memo, &misses[i])
		misses[i].record.Phase = "miss"
	}
	for i := range hits {
		classifyJob(ctx, memo, &hits[i])
		hits[i].record.Phase = "hit"
	}
	run.WallSeconds = time.Since(started).Seconds()
	run.Records = append(collect(misses), collect(hits)...)
	path, err := run.finish(be, opts.out)
	if err != nil {
		return err
	}
	printRunSummary(stdout, run, path)
	return nil
}
