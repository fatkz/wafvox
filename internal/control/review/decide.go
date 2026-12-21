package review

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/modelwire"
)

const (
	inlineFlights    = 32
	inlineSendFloor  = 400 * time.Millisecond
	inlineReturnTime = 100 * time.Millisecond
	inlineWaitCap    = time.Hour
	boundStreak      = 3
	budgetExhausted  = "BUDGET_EXHAUSTED"
)

type streaks struct {
	mu    sync.Mutex
	bound map[string]int
}

func (s *streaks) believe(org string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bound[org] >= boundStreak {
		return false
	}
	s.bound[org]++
	return true
}

func (s *streaks) scored(org string) {
	s.mu.Lock()
	delete(s.bound, org)
	s.mu.Unlock()
}

const (
	callQueued int32 = iota
	callSent
	callAbandoned
)

var decisionRequestShape = regexp.MustCompile(`^req_[0-9A-Z]{26}$`)

func (s *Service) decisionGate(settings Settings, health Health, now time.Time, b *backend) string {
	if !settings.TrafficReview {
		return "TRAFFIC_REVIEW_DISABLED"
	}
	if !external(settings.Provider) {
		return ""
	}
	if code := s.externalGate(settings, b); code != "" {
		return code
	}
	if halted(health, b) || health.PausedUntil.After(now) {
		if health.State == "" {
			return "PROVIDER_" + strings.ToUpper(ConnectionUnavailable)
		}
		return "PROVIDER_" + strings.ToUpper(health.State)
	}
	return ""
}

func settled(health Health) bool {
	return health.State == "" && !health.Halted && health.PausedUntil.IsZero()
}

func unavailableClass(ctx context.Context, v verdict) string {
	var limited ai.ErrRateLimited
	switch {
	case v.kind == verdictBudget:
		return modelwire.ClassBudget
	case errors.As(v.err, &limited), errors.Is(v.err, errThrottled), errors.Is(v.err, ai.ErrQueueFull):
		return modelwire.ClassRateLimited
	case v.bound:
		return modelwire.ClassInvalid
	case v.timedOut, ctx.Err() != nil, errors.Is(v.err, context.DeadlineExceeded), errors.Is(v.err, context.Canceled):
		return modelwire.ClassTimeout
	case errors.Is(v.err, ai.ErrUnauthorized), errors.Is(v.err, ai.ErrPaymentRequired), errors.Is(v.err, ai.ErrUnavailable), errors.Is(v.err, ai.ErrCircuitOpen), errors.Is(v.err, ai.ErrInvalidResponse), errors.Is(v.err, ai.ErrBadRequest), errors.Is(v.err, ai.ErrTargetRefused):
		return modelwire.ClassProvider
	}
	return modelwire.ClassInternal
}

func valueBound(err error) bool {
	var provider *ai.ProviderError
	if !errors.As(err, &provider) || !errors.Is(err, ai.ErrBadRequest) {
		return false
	}
	return provider.Status == http.StatusBadRequest || provider.Status == http.StatusRequestEntityTooLarge || provider.Status == http.StatusUnprocessableEntity
}

func reached(sent bool, usage ai.Usage, err error) bool {
	if sent || err == nil || usage.InputTokens > 0 || usage.OutputTokens > 0 || usage.CostNanoUSD != 0 {
		return true
	}
	var provider *ai.ProviderError
	return errors.As(err, &provider) && (provider.Status != 0 || provider.ChargeUnknown)
}

func waited(err error) bool {
	return errors.Is(err, ai.ErrNotSent) || errors.Is(err, ai.ErrQueueFull) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

func throttled(out *outcome, cause error) {
	out.kind, out.class = verdictRequeue, ConnectionRateLimited
	if cause == nil {
		out.err = errThrottled
		return
	}
	out.err = fmt.Errorf("%w: %w", errThrottled, cause)
}

func (s *Service) callInline(ctx context.Context, org string, settings Settings, b *backend, quiet bool, estimate int64, deadline time.Time, run func(ctx context.Context) (ai.Usage, error)) (outcome, charge) {
	out, free := outcome{}, charge{free: true}
	record := context.WithoutCancel(ctx)
	began := s.clock.Now()
	if err := b.breaker.Allow(); err != nil {
		if b.breaker.State() == ai.BreakerHalfOpen {
			out.kind, out.class, out.err = verdictRequeue, ConnectionUnavailable, err
			return out, free
		}
		s.conclude(record, org, b, err, began, &out)
		return out, free
	}
	if !s.flights.enter(org, inlineFlights) {
		b.breaker.Record(errNotCalled)
		throttled(&out, nil)
		return out, free
	}
	defer s.flights.leave(org)
	if !s.rates.take(org, s.rate(settings)) {
		b.breaker.Record(errNotCalled)
		throttled(&out, nil)
		return out, free
	}
	callCtx, cancel := context.WithDeadline(record, deadline)
	defer cancel()
	var state atomic.Int32
	stop := context.AfterFunc(ctx, func() {
		if state.CompareAndSwap(callQueued, callAbandoned) {
			cancel()
		}
	})
	usage, callErr := run(ai.WithSendGate(callCtx, func() bool {
		if state.Load() == callSent {
			return true
		}
		return time.Until(deadline) >= inlineSendFloor && state.CompareAndSwap(callQueued, callSent)
	}))
	stop()
	if !reached(state.Load() == callSent, usage, callErr) {
		b.breaker.Record(errNotCalled)
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			out.kind, out.class, out.err = verdictRequeue, "cancelled", callErr
		case state.Load() == callAbandoned || waited(callErr):
			throttled(&out, callErr)
		default:
			s.conclude(record, org, b, callErr, began, &out)
		}
		return out, free
	}
	if callErr != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded) {
		out.timedOut = true
		if !errors.Is(callErr, ai.ErrUnavailable) {
			callErr = &ai.ProviderError{Kind: ai.ErrUnavailable, Detail: "call timed out", ChargeUnknown: true}
		}
	}
	b.breaker.Record(callErr)
	due, callErr := chargeOf(usage, callErr, estimate)
	out.cost = due.spent
	switch {
	case callErr == nil:
		s.streaks.scored(org)
		if quiet {
			out.kind = verdictOK
			break
		}
		s.conclude(record, org, b, callErr, began, &out)
	case valueBound(callErr) && s.streaks.believe(org):
		out.kind, out.class, out.err, out.bound = verdictFailed, "bad_request", callErr, true
	default:
		s.conclude(record, org, b, callErr, began, &out)
	}
	return out, due
}

type inlineCall struct {
	index    int
	req      ai.ClassifyRequest
	estimate int64
	due      charge
}

func (s *Service) decideExternal(ctx context.Context, org string, settings Settings, b *backend, health Health, now time.Time, deadline time.Time, calls []inlineCall, results []verdict) (bool, error) {
	var total int64
	for _, call := range calls {
		total += call.estimate
	}
	reservation, err := s.store.Reserve(ctx, org, monthKey(now), total, settings.MonthlyCapNanoUSD, now, s.reserveTTL)
	if errors.Is(err, ErrBudgetExceeded) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	quiet := settled(health)
	var running sync.WaitGroup
	for position := range calls {
		call := &calls[position]
		running.Go(func() {
			var result ai.Classification
			out, due := s.callInline(ctx, org, settings, b, quiet, call.estimate, deadline, s.asking(b, call.req, &result))
			call.due = due
			results[call.index] = verdict{kind: out.kind, class: out.class, result: result, cost: out.cost, err: out.err, timedOut: out.timedOut, bound: out.bound}
		})
	}
	running.Wait()
	due := charge{free: true}
	for _, call := range calls {
		due.spent += call.due.spent
		due.held += call.due.held
		due.free = due.free && call.due.free
	}
	if err := s.settle(ctx, org, reservation, due); err != nil {
		s.logger.Warn("ai budget could not be settled", "org", org)
	}
	return true, nil
}

func (s *Service) Decide(ctx context.Context, agent *core.AgentIdentity, in modelwire.Request) (modelwire.Reply, error) {
	reply := modelwire.Reply{Verdicts: []modelwire.Verdict{}}
	if agent == nil || !core.UUID.MatchString(agent.OrgID) {
		return reply, reject(http.StatusForbidden, "AGENT_UNKNOWN")
	}
	if len(in.Samples) > modelwire.MaxSamples {
		return reply, invalid("DECISION_TOO_LARGE")
	}
	org := agent.OrgID
	request := ""
	if decisionRequestShape.MatchString(in.RequestID) {
		request = in.RequestID
	}
	settings, err := s.store.Settings(ctx, org)
	if err != nil {
		return reply, err
	}
	external := external(settings.Provider)
	health := Health{}
	var b *backend
	if settings.TrafficReview && external {
		if health, err = s.store.Health(ctx, org); err != nil {
			return reply, err
		}
		if b, err = s.resolve(ctx, org, settings.Provider); err != nil {
			return reply, err
		}
	}
	now := s.clock.Now()
	refuse := func(code string) (modelwire.Reply, error) {
		s.logger.Debug("ai decision refused", "org", org, "agent", agent.AgentID, "request", request, "code", code, "samples", len(in.Samples))
		return modelwire.Reply{Refused: code, Verdicts: []modelwire.Verdict{}}, nil
	}
	if code := s.decisionGate(settings, health, now, b); code != "" {
		return refuse(code)
	}
	if len(in.Samples) == 0 {
		if external {
			budget, err := s.store.Budget(ctx, org, monthKey(now), now)
			if err != nil {
				return reply, err
			}
			if budget.Used() >= settings.MonthlyCapNanoUSD {
				return refuse(budgetExhausted)
			}
		}
		return reply, nil
	}
	limit := s.timeout(settings)
	if until, bounded := ctx.Deadline(); bounded {
		limit = min(limit, time.Until(until))
	}
	late := limit <= 0 || ctx.Err() != nil
	if in.WaitMS > 0 {
		wait := time.Duration(min(in.WaitMS, inlineWaitCap.Milliseconds())) * time.Millisecond
		limit = min(limit, max(wait-inlineReturnTime, 0))
	}
	short := external && limit < inlineSendFloor
	deadline := time.Now().Add(limit)
	reply.Verdicts = make([]modelwire.Verdict, len(in.Samples))
	results := make([]verdict, len(in.Samples))
	asked := make([]bool, len(in.Samples))
	calls := make([]inlineCall, 0, len(in.Samples))
	invalidSamples := 0
	var running sync.WaitGroup
	for index, sample := range in.Samples {
		out := &reply.Verdicts[index]
		out.State = modelwire.StateUnavailable
		if sampleShape.MatchString(sample.ID) {
			out.ID = sample.ID
		}
		sample.At = now
		kept, code := s.screen(sample, sample.Trigger == aisample.TriggerInline, true, now)
		if code != "" {
			out.Class = modelwire.ClassInvalid
			invalidSamples++
			continue
		}
		req, err := s.request(kept, true)
		if err != nil {
			out.Class = modelwire.ClassInvalid
			invalidSamples++
			continue
		}
		if late {
			out.Class = modelwire.ClassTimeout
			continue
		}
		if short {
			out.Class = modelwire.ClassRateLimited
			continue
		}
		if !external {
			asked[index] = true
			running.Go(func() {
				results[index] = s.classifyLocal(ctx, limit, req)
			})
			continue
		}
		estimate, err := b.external.EstimateClassify(req)
		if err != nil || estimate <= 0 {
			out.Class = modelwire.ClassInternal
			continue
		}
		asked[index] = true
		calls = append(calls, inlineCall{index: index, req: req, estimate: estimate})
	}
	running.Wait()
	if len(calls) > 0 {
		funded, err := s.decideExternal(ctx, org, settings, b, health, now, deadline, calls, results)
		if err != nil {
			return modelwire.Reply{Verdicts: []modelwire.Verdict{}}, err
		}
		if !funded {
			return refuse(budgetExhausted)
		}
	}
	scoredSamples := 0
	for index, v := range results {
		if !asked[index] {
			continue
		}
		out := &reply.Verdicts[index]
		score, present := v.result.Scores[ai.QuestionContradictsUse]
		if v.kind != verdictOK || !present {
			out.Class = unavailableClass(ctx, v)
			continue
		}
		out.State, out.Score = modelwire.StateScored, score
		scoredSamples++
		if reply.Provider == "" {
			reply.Provider, reply.Model = v.result.Usage.Provider, v.result.Usage.Model
		}
	}
	s.logger.Debug("ai decision", "org", org, "agent", agent.AgentID, "request", request, "samples", len(in.Samples), "scored", scoredSamples, "invalid", invalidSamples, "unavailable", len(in.Samples)-scoredSamples-invalidSamples)
	return reply, nil
}
