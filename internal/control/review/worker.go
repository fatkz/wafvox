package review

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/local"
	"wafcore/internal/aisample"
)

const (
	verdictOK      = "ok"
	verdictFailed  = "failed"
	verdictBudget  = "budget"
	verdictRequeue = "requeue"
	classQueueFull = "queue_full"

	classAddressRefused = "address_refused"
	classModelNotFound  = "model_not_found"
	maxClaims           = 5
	summaryRunes        = 600
	fileSummaryRunes    = 440
)

var (
	errNotCalled = errors.New("provider was not called")
	errThrottled = errors.New("call rate of the organisation left no room within the limit")
)

type verdict struct {
	kind     string
	class    string
	result   ai.Classification
	cost     int64
	err      error
	timedOut bool
	bound    bool
}

type effort struct {
	retry  ai.RetryPolicy
	limit  time.Duration
	leased bool
}

type charge struct {
	spent int64
	held  int64
	free  bool
}

func chargeOf(usage ai.Usage, callErr error, estimate int64) (charge, error) {
	switch {
	case usage.CostNanoUSD < 0:
		return charge{held: estimate}, &ai.ProviderError{Kind: ai.ErrInvalidResponse, Detail: "usage is negative"}
	case callErr == nil || usage.InputTokens > 0 || usage.OutputTokens > 0 || usage.CostNanoUSD > 0:
		return charge{spent: usage.CostNanoUSD}, callErr
	case noCharge(callErr):
		return charge{free: true}, callErr
	}
	return charge{held: estimate}, callErr
}

func location(sample aisample.Sample) ai.Location {
	switch sample.Field.Location {
	case "query":
		return ai.LocationQuery
	case "path":
		return ai.LocationPath
	}
	if sample.Outline.BodyKind == "json" {
		return ai.LocationJSON
	}
	return ai.LocationForm
}

func paramType(kind string) ai.ParamType {
	switch kind {
	case "integer":
		return ai.TypeInteger
	case "number":
		return ai.TypeNumber
	case "boolean":
		return ai.TypeBoolean
	}
	return ai.TypeString
}

func appendItems(text *strings.Builder, label string, items []string, limit int) {
	tail := func(left int) string {
		return "and " + strconv.Itoa(left) + " more."
	}
	head := " " + label + ": "
	if len(items) == 0 || text.Len()+len(head)+len(tail(len(items))) > limit {
		return
	}
	text.WriteString(head)
	for index, item := range items {
		left := len(items) - index
		if text.Len()+len(item)+2+len(tail(left)) > limit {
			text.WriteString(tail(left))
			return
		}
		text.WriteString(item)
		if left > 1 {
			text.WriteString("; ")
		}
	}
	text.WriteString(".")
}

func outlineSummary(sample aisample.Sample) string {
	outline := sample.Outline
	var text strings.Builder
	text.WriteString("Deterministic verdict: " + outline.Action + " (" + outline.Reason + "). Trigger: " + sample.Trigger + ".")
	if outline.BodyKind != "" {
		text.WriteString(" Body: " + outline.BodyKind + ", " + strconv.Itoa(outline.BodyBytes) + " bytes.")
	}
	files := make([]string, 0, len(outline.Files))
	for _, file := range outline.Files {
		files = append(files, file.Field+" "+file.Extension+" "+file.DeclaredType+" "+file.DetectedType+" "+strconv.FormatInt(file.Size, 10))
	}
	appendItems(&text, "Files (field extension declared detected size)", files, fileSummaryRunes)
	params := make([]string, 0, len(outline.Params))
	for _, shape := range outline.Params {
		params = append(params, shape.Name+" "+shape.Location+" "+shape.Type+" "+strconv.Itoa(shape.Length))
	}
	appendItems(&text, "Parameters (name location type bytes)", params, summaryRunes)
	return text.String()
}

func fieldDescription(sample aisample.Sample) string {
	text := sample.Field.Purpose
	if text != "" {
		text += " "
	}
	text += "(declared type " + sample.Field.Type + ", value length " + strconv.Itoa(sample.Field.Length)
	if sample.Truncated {
		text += ", excerpt truncated"
	}
	if sample.Redactions > 0 {
		text += ", excerpt masked"
	}
	return text + ")"
}

func (s *Service) request(sample aisample.Sample, whole bool) (ai.ClassifyRequest, error) {
	value, err := maskSample(sample, whole)
	if err != nil {
		return ai.ClassifyRequest{}, err
	}
	req := ai.ClassifyRequest{
		Endpoint:  ai.EndpointContext{PolicyID: sample.RouteID, Method: sample.Outline.Method, Path: sample.Outline.Route, Purpose: outlineSummary(sample)},
		Field:     ai.FieldContext{Name: sample.Field.Name, Location: location(sample), Type: paramType(sample.Field.Type), Description: fieldDescription(sample)},
		Value:     value,
		Questions: s.questions,
	}
	return req, ai.ValidateClassifyRequest(req)
}

func (s *Service) validScores(scores map[string]float64) bool {
	if len(scores) != len(s.questions) {
		return false
	}
	for _, question := range s.questions {
		score, present := scores[question.Name]
		if !present || math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 1 {
			return false
		}
	}
	return true
}

func noCharge(err error) bool {
	var provider *ai.ProviderError
	if errors.As(err, &provider) {
		if provider.ChargeUnknown {
			return false
		}
		return provider.Status >= 400 || provider.Status == 0 && (errors.Is(err, ai.ErrUnauthorized) || errors.Is(err, ai.ErrPaymentRequired) || errors.Is(err, ai.ErrTargetRefused))
	}
	return errors.Is(err, ai.ErrExternalDisabled) || errors.Is(err, ai.ErrBudgetExceeded) || errors.Is(err, ai.ErrQueueFull) || errors.Is(err, ai.ErrCircuitOpen) || errors.Is(err, ai.ErrBadRequest)
}

func (s *Service) note(ctx context.Context, org string, change func(health *Health)) {
	lock := s.healthMu.of(org)
	lock.Lock()
	defer lock.Unlock()
	health, err := s.store.Health(ctx, org)
	if err != nil {
		s.logger.Warn("ai health could not be read", "org", org)
		return
	}
	updated := health
	change(&updated)
	if updated == health {
		return
	}
	if err := s.store.SetHealth(ctx, org, updated); err != nil {
		s.logger.Warn("ai health could not be saved", "org", org)
	}
}

func (s *Service) failure(ctx context.Context, org, class string, change func(health *Health)) {
	now := s.clock.Now()
	s.note(ctx, org, func(health *Health) {
		health.LastErrorClass, health.LastErrorAt = class, now
		if change != nil {
			change(health)
		}
	})
}

func (s *Service) timeout(settings Settings) time.Duration {
	return time.Duration(settings.Limits.TimeoutSeconds) * time.Second
}

func (s *Service) background(settings Settings) effort {
	return effort{retry: s.retry, limit: s.timeout(settings)}
}

func (s *Service) classifyLocal(ctx context.Context, limit time.Duration, req ai.ClassifyRequest) verdict {
	callCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	result, err := s.local.Classify(callCtx, req)
	switch {
	case err != nil && ctx.Err() != nil:
		return verdict{kind: verdictRequeue, class: "cancelled", err: err}
	case err != nil:
		return verdict{kind: verdictFailed, class: "internal", err: err, timedOut: callCtx.Err() != nil}
	case !s.validScores(result.Scores):
		return verdict{kind: verdictFailed, class: "invalid_response", err: ai.ErrInvalidResponse}
	}
	if result.Usage.Provider == "" {
		result.Usage.Provider = local.ProviderName
	}
	if result.Usage.Model == "" {
		result.Usage.Model = local.ModelName
	}
	return verdict{kind: verdictOK, result: result}
}

type outcome struct {
	kind     string
	class    string
	cost     int64
	err      error
	timedOut bool
	bound    bool
}

func (s *Service) attempt(ctx context.Context, org string, settings Settings, b *backend, estimate int64, plan effort, out *outcome, run func(ctx context.Context) (ai.Usage, error)) error {
	if err := b.breaker.Allow(); err != nil {
		return err
	}
	if plan.leased {
		if delay := s.rates.delay(org, s.rate(settings)); delay > 0 {
			b.breaker.Record(errNotCalled)
			s.cooling.rest(org, s.clock.Now().Add(delay))
			return errThrottled
		}
	} else if err := s.rates.wait(ctx, org, s.rate(settings)); err != nil {
		b.breaker.Record(errNotCalled)
		return err
	}
	now := s.clock.Now()
	reservation, err := s.store.Reserve(ctx, org, monthKey(now), estimate, settings.MonthlyCapNanoUSD, now, s.reserveTTL)
	if err != nil {
		b.breaker.Record(errNotCalled)
		return err
	}
	callCtx, cancel := context.WithTimeout(ctx, plan.limit)
	usage, callErr := run(callCtx)
	timedOut := callCtx.Err() != nil && ctx.Err() == nil
	cancel()
	if callErr != nil && timedOut && !errors.Is(callErr, ai.ErrUnavailable) {
		callErr = &ai.ProviderError{Kind: ai.ErrUnavailable, Detail: "call timed out", ChargeUnknown: true}
	}
	b.breaker.Record(callErr)
	due, callErr := chargeOf(usage, callErr, estimate)
	out.cost += due.spent
	if err := s.settle(ctx, org, reservation, due); err != nil {
		s.logger.Warn("ai budget could not be settled", "org", org)
	}
	return callErr
}

func (s *Service) settle(ctx context.Context, org, reservation string, due charge) error {
	detached := context.WithoutCancel(ctx)
	if due.free {
		return s.store.Release(detached, org, reservation)
	}
	return s.store.Settle(detached, org, reservation, due.spent, due.held)
}

func (s *Service) spend(ctx context.Context, org string, settings Settings, b *backend, estimate int64, plan effort, run func(ctx context.Context) (ai.Usage, error)) outcome {
	out := outcome{}
	began := s.clock.Now()
	err := ai.Retry(ctx, s.clock, plan.retry, func(ctx context.Context, _ int) error {
		began = s.clock.Now()
		return s.attempt(ctx, org, settings, b, estimate, plan, &out, run)
	})
	s.conclude(ctx, org, b, err, began, &out)
	return out
}

func (s *Service) conclude(record context.Context, org string, b *backend, err error, began time.Time, out *outcome) {
	out.err = err
	now := s.clock.Now()
	var limited ai.ErrRateLimited
	switch {
	case err == nil:
		out.kind = verdictOK
		s.note(record, org, func(health *Health) {
			if !halted(*health, b) && !health.LastErrorAt.After(began) {
				health.State, health.Halted, health.KeyID, health.PausedUntil = "", false, "", time.Time{}
			}
		})
	case errors.Is(err, ErrBudgetExceeded) || errors.Is(err, ai.ErrBudgetExceeded):
		out.kind, out.class = verdictBudget, "budget"
	case errors.Is(err, ai.ErrUnauthorized):
		out.kind, out.class = verdictFailed, ConnectionUnauthorized
		s.failure(record, org, out.class, func(health *Health) {
			health.State, health.Halted, health.KeyID, health.PausedUntil = ConnectionUnauthorized, true, b.keyID, time.Time{}
		})
	case errors.Is(err, ai.ErrPaymentRequired):
		out.kind, out.class = verdictFailed, ConnectionPaymentRequired
		s.failure(record, org, out.class, func(health *Health) {
			health.State, health.Halted, health.KeyID, health.PausedUntil = ConnectionPaymentRequired, true, b.keyID, time.Time{}
		})
	case errors.As(err, &limited):
		out.kind, out.class = verdictRequeue, ConnectionRateLimited
		wait := max(limited.RetryAfter, time.Second)
		s.failure(record, org, out.class, func(health *Health) {
			health.State, health.PausedUntil = ConnectionRateLimited, now.Add(wait)
		})
	case errors.Is(err, errThrottled):
		out.kind, out.class = verdictRequeue, ConnectionRateLimited
	case errors.Is(err, ai.ErrCircuitOpen):
		out.kind, out.class = verdictRequeue, ConnectionUnavailable
		s.failure(record, org, out.class, func(health *Health) {
			health.State, health.PausedUntil = ConnectionUnavailable, now.Add(s.pause)
		})
	case errors.Is(err, ai.ErrTargetRefused):
		out.kind, out.class = verdictFailed, classAddressRefused
		s.failure(record, org, out.class, nil)
	case errors.Is(err, ai.ErrUnavailable):
		out.kind, out.class = verdictFailed, ConnectionUnavailable
		open := b.open()
		s.failure(record, org, out.class, func(health *Health) {
			if open {
				health.State, health.PausedUntil = ConnectionUnavailable, now.Add(s.pause)
			}
		})
	case errors.Is(err, ai.ErrInvalidResponse):
		out.kind, out.class = verdictFailed, "invalid_response"
		s.failure(record, org, out.class, nil)
	case errors.Is(err, ai.ErrExternalDisabled):
		out.kind, out.class = verdictFailed, "disabled"
	case errors.Is(err, ai.ErrBadRequest):
		out.kind, out.class = verdictFailed, "bad_request"
		s.failure(record, org, out.class, nil)
	case errors.Is(err, ai.ErrQueueFull):
		out.kind, out.class = verdictRequeue, classQueueFull
		s.failure(record, org, out.class, nil)
	case record.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		out.kind, out.class = verdictRequeue, "cancelled"
	default:
		out.kind, out.class = verdictFailed, "internal"
		s.failure(record, org, out.class, nil)
	}
}

func (s *Service) asking(b *backend, req ai.ClassifyRequest, result *ai.Classification) func(ctx context.Context) (ai.Usage, error) {
	return func(ctx context.Context) (ai.Usage, error) {
		got, err := b.external.Classifier().Classify(ctx, req)
		if err != nil {
			return got.Usage, err
		}
		*result = got
		if !s.validScores(got.Scores) {
			return got.Usage, &ai.ProviderError{Kind: ai.ErrInvalidResponse, Detail: "scores failed validation"}
		}
		return got.Usage, nil
	}
}

func (s *Service) classifyExternal(ctx context.Context, org string, settings Settings, b *backend, req ai.ClassifyRequest, plan effort) verdict {
	estimate, err := b.external.EstimateClassify(req)
	if err != nil || estimate <= 0 {
		return verdict{kind: verdictFailed, class: "bad_request"}
	}
	var result ai.Classification
	out := s.spend(ctx, org, settings, b, estimate, plan, s.asking(b, req, &result))
	return verdict{kind: out.kind, class: out.class, result: result, cost: out.cost, err: out.err, timedOut: out.timedOut}
}

func (s *Service) classify(ctx context.Context, org string, settings Settings, b *backend, req ai.ClassifyRequest, plan effort) verdict {
	if external(settings.Provider) {
		return s.classifyExternal(ctx, org, settings, b, req, plan)
	}
	return s.classifyLocal(ctx, plan.limit, req)
}

func (s *Service) finish(ctx context.Context, job *Review, state, class string, v verdict) bool {
	usage := v.result.Usage
	outcome := Outcome{
		State: state, ErrorClass: class, Provider: usage.Provider, Model: usage.Model,
		InputTokens: usage.InputTokens, CachedInputTokens: usage.CachedInputTokens, OutputTokens: usage.OutputTokens,
		CostNanoUSD: v.cost, LatencyMS: usage.Latency.Milliseconds(), FinishedAt: s.clock.Now(),
	}
	if state == StateReviewed {
		outcome.Scores = cloneScores(v.result.Scores)
	}
	if err := s.store.Finish(context.WithoutCancel(ctx), job.Org, job.ID, outcome); err != nil {
		s.logger.Warn("ai review could not be saved", "org", job.Org, "sample", job.ID, "state", state)
		return false
	}
	s.logger.Info("ai review finished", "org", job.Org, "sample", job.ID, "state", state, "error_class", class, "provider", outcome.Provider, "model", outcome.Model, "cost_nano_usd", outcome.CostNanoUSD, "latency_ms", outcome.LatencyMS, "attempts", job.Attempts)
	job.State, job.Scores, job.Provider, job.Model, job.FinishedAt = state, outcome.Scores, outcome.Provider, outcome.Model, outcome.FinishedAt
	return true
}

func (s *Service) requeue(ctx context.Context, job *Review, class string) {
	if err := s.store.Requeue(context.WithoutCancel(ctx), job.Org, job.ID); err != nil {
		s.logger.Warn("ai review could not be queued again", "org", job.Org, "sample", job.ID)
		return
	}
	s.logger.Info("ai review queued again", "org", job.Org, "sample", job.ID, "error_class", class)
}

func (s *Service) postpone(ctx context.Context, job *Review, class string) {
	if err := s.store.Postpone(context.WithoutCancel(ctx), job.Org, job.ID); err != nil {
		s.logger.Warn("ai review could not be postponed", "org", job.Org, "sample", job.ID)
		return
	}
	s.logger.Info("ai review postponed", "org", job.Org, "sample", job.ID, "error_class", class)
}

type pace int

const (
	paceOn pace = iota
	paceRest
	paceYield
)

func (s *Service) process(ctx context.Context, job *Review, now time.Time) (next pace) {
	none := verdict{}
	if now.Sub(job.ReceivedAt) > s.expiry || now.Sub(job.Sample.At) > s.expiry {
		s.finish(ctx, job, StateExpired, "expired", none)
		return
	}
	if job.Attempts > maxClaims {
		s.finish(ctx, job, StateFailed, "abandoned", none)
		return
	}
	settings, err := s.store.Settings(ctx, job.Org)
	if err != nil {
		s.requeue(ctx, job, "store")
		return
	}
	health, err := s.store.Health(ctx, job.Org)
	if err != nil {
		s.requeue(ctx, job, "store")
		return
	}
	if !settings.TrafficReview {
		s.finish(ctx, job, StateSkippedProvider, "disabled", none)
		return
	}
	b, err := s.resolve(ctx, job.Org, settings.Provider)
	if err != nil {
		s.requeue(ctx, job, "store")
		return
	}
	if external(settings.Provider) {
		if s.externalGate(settings, b) != "" {
			s.finish(ctx, job, StateSkippedProvider, "disabled", none)
			return
		}
		if halted(health, b) {
			s.finish(ctx, job, StateSkippedProvider, health.State, none)
			return
		}
	}
	req, err := s.request(job.Sample, false)
	if err != nil {
		s.finish(ctx, job, StateFailed, "mask_rejected", none)
		return
	}
	plan := s.background(settings)
	plan.leased = true
	v := s.classify(ctx, job.Org, settings, b, req, plan)
	switch v.kind {
	case verdictOK:
		if s.finish(ctx, job, StateReviewed, "", v) {
			s.refresh(ctx, *job)
		}
	case verdictBudget:
		s.finish(ctx, job, StateSkippedBudget, v.class, v)
	case verdictRequeue:
		if v.class == classQueueFull {
			s.postpone(ctx, job, v.class)
			return paceRest
		}
		if errors.Is(v.err, errThrottled) {
			s.postpone(ctx, job, v.class)
			return paceYield
		}
		s.requeue(ctx, job, v.class)
	default:
		s.finish(ctx, job, StateFailed, v.class, v)
	}
	return paceOn
}

func (s *Service) ProcessNext(ctx context.Context) (bool, error) {
	for {
		now := s.clock.Now()
		resting, shortest := s.cooling.resting(now)
		s.claiming.Lock()
		job, err := s.store.Claim(ctx, now, s.lease, resting)
		s.claiming.Unlock()
		if err != nil {
			return false, err
		}
		if job == nil {
			if shortest <= 0 || s.clock.Sleep(ctx, min(shortest, s.poll)) != nil {
				return false, nil
			}
			continue
		}
		switch s.process(ctx, job, now) {
		case paceOn:
			return true, nil
		case paceRest:
			return false, nil
		}
	}
}

func (s *Service) Run(ctx context.Context, workers int) {
	var wg sync.WaitGroup
	for index := 0; index < max(workers, 1); index++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				found, err := s.ProcessNext(ctx)
				if err != nil {
					s.logger.Warn("ai review queue could not be read")
				}
				if found && err == nil {
					continue
				}
				wait := s.poll
				if err != nil {
					wait = 10 * s.poll
				}
				if s.clock.Sleep(ctx, wait) != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
}
