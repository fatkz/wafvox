package review

import (
	"context"
	"net/http"
	"time"

	"wafcore/internal/ai/compat"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

func syntheticSample(now time.Time) aisample.Sample {
	return aisample.Sample{
		ID: "smp_00000000000000000000000000", At: now, RouteID: "synthetic-search", PolicyVersion: "synthetic", Trigger: aisample.TriggerRandom,
		Field:   aisample.Field{Name: "q", Location: "query", Type: "string", Length: 27, Purpose: "Free text product search"},
		Excerpt: "garden chairs under 40 euro",
		Outline: aisample.Outline{
			Method: "GET", Route: "/search", Action: "allow", Reason: "POLICY_OK",
			Params: []aisample.Shape{{Name: "q", Location: "query", Type: "string", Length: 27}, {Name: "page", Location: "query", Type: "integer", Length: 1}},
		},
	}
}

func (s *Service) Test(ctx context.Context, actor *core.Actor) (TestResult, error) {
	org, err := scope(actor, canManage)
	if err != nil {
		return TestResult{}, err
	}
	settings, err := s.store.Settings(ctx, org)
	if err != nil {
		return TestResult{}, err
	}
	health, err := s.store.Health(ctx, org)
	if err != nil {
		return TestResult{}, err
	}
	b, err := s.resolve(ctx, org, settings.Provider)
	if err != nil {
		return TestResult{}, err
	}
	out := TestResult{Provider: settings.Provider, Scores: map[string]float64{}, Cost: formatUSD(0), Note: ScoreNote}
	record := func() (TestResult, error) {
		out.Connection = s.connection(settings, health, s.clock.Now(), b)
		entry := AuditEntry{Actor: actor, Action: "ai.test_run", TargetType: "organization", TargetID: org, Summary: map[string]any{"provider": out.Provider, "model": out.Model, "outcome": out.Outcome, "cost": out.Cost}}
		return out, s.store.Audit(ctx, org, entry)
	}
	if external(settings.Provider) {
		if !settings.TrafficReview {
			return out, reject(http.StatusConflict, "TRAFFIC_REVIEW_DISABLED")
		}
		if code := s.externalGate(settings, b); code != "" {
			return out, reject(http.StatusConflict, code)
		}
		if halted(health, b) {
			out.Outcome = health.State
			return record()
		}
	}
	req, err := s.request(syntheticSample(s.clock.Now()), false)
	if err != nil {
		return out, err
	}
	v := s.classify(ctx, org, settings, b, req, s.background(settings))
	usage := v.result.Usage
	out.Model, out.Cost, out.LatencyMS = usage.Model, formatUSD(v.cost), usage.Latency.Milliseconds()
	out.Outcome = v.class
	switch {
	case v.kind == verdictOK:
		out.Outcome, out.Scores = "ok", cloneScores(v.result.Scores)
	case v.class == "bad_request" && compat.ModelUnknown(v.err):
		out.Outcome = classModelNotFound
	}
	if health, err = s.store.Health(ctx, org); err != nil {
		return out, err
	}
	s.logger.Info("ai test run", "org", org, "provider", out.Provider, "outcome", out.Outcome)
	return record()
}
