package review

import (
	"context"
	"slices"

	"wafcore/internal/control/core"
)

func sampleView(review Review) SampleView {
	sample := cloneSample(review.Sample)
	out := SampleView{
		ID: review.ID, SiteID: review.SiteID, RouteID: sample.RouteID, PolicyVersion: sample.PolicyVersion, Trigger: sample.Trigger,
		At: stamp(sample.At), ReceivedAt: stamp(review.ReceivedAt), Field: sample.Field, Excerpt: shown(sample.Field.Name, sample.Excerpt),
		Redactions: sample.Redactions, Truncated: sample.Truncated, Outline: sample.Outline, State: review.State, Scores: map[string]float64{},
		Provider: review.Provider, Model: review.Model,
		Usage: UsageView{InputTokens: review.InputTokens, CachedInputTokens: review.CachedInputTokens, OutputTokens: review.OutputTokens},
		Cost:  formatUSD(review.CostNanoUSD), LatencyMS: review.LatencyMS, ErrorClass: review.ErrorClass, FinishedAt: stampOptional(review.FinishedAt),
	}
	for name, score := range review.Scores {
		out.Scores[name] = score
	}
	return out
}

func (s *Service) Samples(ctx context.Context, actor *core.Actor, query SampleQuery) (SamplePage, error) {
	page := SamplePage{Items: []SampleView{}, Note: ScoreNote}
	org, err := scope(actor, canRead)
	if err != nil {
		return page, err
	}
	if query.State != "" && !slices.Contains(reviewStates, query.State) {
		return page, invalid("STATE_INVALID")
	}
	if query.After != "" && !sampleShape.MatchString(query.After) {
		return page, invalid("CURSOR_INVALID")
	}
	limit := pageLimit(query.Limit)
	found, err := s.store.Reviews(ctx, org, ReviewFilter{State: query.State, After: query.After, Limit: limit + 1})
	if err != nil {
		return page, err
	}
	if len(found) > limit {
		found = found[:limit]
		page.Next = &found[limit-1].ID
	}
	for _, review := range found {
		page.Items = append(page.Items, sampleView(review))
	}
	return page, nil
}
