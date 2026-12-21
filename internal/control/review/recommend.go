package review

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strings"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

const (
	reasonTightening = "tightening_needs_a_human_rule"
	reasonMixed      = "verdicts_differ_between_samples"
	reasonNoChange   = "no_automatic_change_for_this_verdict"
	reasonTooLong    = "observed_length_above_limit"
)

type applyError struct {
	err error
}

func (e *applyError) Error() string {
	return e.err.Error()
}

func (e *applyError) Unwrap() error {
	return e.err
}

func modelVersion(model string) string {
	return versionShape.FindString(model)
}

func round(value float64) float64 {
	return math.Round(value*10000) / 10000
}

func (s *Service) propose(key RecommendationKey, agreeing []Review) (*Proposal, string) {
	if key.Kind != KindRuleMayBeTooStrict {
		return nil, reasonTightening
	}
	reason, longest := agreeing[0].Sample.Outline.Reason, 0
	for _, review := range agreeing {
		if review.Sample.Outline.Reason != reason {
			return nil, reasonMixed
		}
		if review.Sample.Field.Type != "string" {
			return nil, reasonNoChange
		}
		longest = max(longest, review.Sample.Field.Length)
	}
	if !strings.HasSuffix(reason, "_LENGTH") || strings.HasPrefix(reason, "SECURITY_") || longest < 1 {
		return nil, reasonNoChange
	}
	if longest > s.thresholds.MaxProposedRunes {
		return nil, reasonTooLong
	}
	return &Proposal{Operation: OperationRaiseMaxLength, SiteID: key.SiteID, RouteID: key.RouteID, Location: key.Location, Field: key.Field, MaxLength: longest, ObservedReason: reason}, ""
}

func (s *Service) refresh(ctx context.Context, review Review) {
	question := ai.QuestionContradictsUse
	if _, present := review.Scores[question]; !present {
		return
	}
	kind := KindRuleMayBeTooStrict
	if review.Sample.Trigger == aisample.TriggerRandom {
		kind = KindFieldAcceptsContradiction
	}
	sample := review.Sample
	key := RecommendationKey{SiteID: review.SiteID, RouteID: sample.RouteID, Location: sample.Field.Location, Field: sample.Field.Name, Kind: kind, Provider: review.Provider, Model: review.Model}
	now := s.clock.Now()
	since := now.Add(-s.thresholds.Window)
	cutoff, err := s.store.RecommendationCutoff(ctx, review.Org, key)
	if err != nil {
		s.logger.Warn("ai recommendation could not be evaluated", "org", review.Org)
		return
	}
	if cutoff.After(since) {
		since = cutoff
	}
	group, err := s.store.Group(ctx, review.Org, GroupKey{SiteID: key.SiteID, RouteID: key.RouteID, Location: key.Location, Field: key.Field, Trigger: sample.Trigger, Provider: key.Provider, Model: key.Model}, since, s.thresholds.MaxGroup)
	if err != nil {
		s.logger.Warn("ai recommendation could not be evaluated", "org", review.Org)
		return
	}
	bound := s.thresholds.PlausibleAtMost
	if kind == KindFieldAcceptsContradiction {
		bound = s.thresholds.ContradictsFrom
	}
	numbers := Evaluation{Question: question, ScoreBound: bound, MinReviews: s.thresholds.MinReviews, MinSharePercent: s.thresholds.MinSharePercent, WindowStart: since, WindowEnd: now, MinScore: 1}
	agreeing := []Review{}
	total := 0.0
	for _, item := range group {
		score, present := item.Scores[question]
		if !present || kind == KindFieldAcceptsContradiction && item.Sample.Outline.Action != "allow" {
			continue
		}
		numbers.Reviews++
		total += score
		numbers.MinScore, numbers.MaxScore = min(numbers.MinScore, score), max(numbers.MaxScore, score)
		if kind == KindRuleMayBeTooStrict && score <= bound || kind == KindFieldAcceptsContradiction && score >= bound {
			agreeing = append(agreeing, item)
		}
	}
	numbers.Agreeing = len(agreeing)
	if numbers.Reviews < s.thresholds.MinReviews || numbers.Agreeing == 0 {
		return
	}
	numbers.SharePercent = numbers.Agreeing * 100 / numbers.Reviews
	if numbers.SharePercent < s.thresholds.MinSharePercent {
		return
	}
	numbers.MeanScore = round(total / float64(numbers.Reviews))
	rec := Recommendation{
		ID: s.newID("rec_"), Key: key, Method: sample.Outline.Method, Route: sample.Outline.Route, ModelVersion: modelVersion(review.Model),
		Evaluation: numbers, Examples: []Example{}, CreatedAt: now, UpdatedAt: now,
	}
	for _, item := range agreeing {
		if len(rec.Examples) == s.thresholds.MaxExamples {
			break
		}
		rec.Examples = append(rec.Examples, Example{SampleID: item.ID, Excerpt: shown(item.Sample.Field.Name, item.Sample.Excerpt), Score: item.Scores[question], Truncated: item.Sample.Truncated})
	}
	rec.Proposal, rec.NoProposalReason = s.propose(key, agreeing)
	saved, err := s.store.UpsertOpenRecommendation(ctx, review.Org, rec)
	if err != nil {
		s.logger.Warn("ai recommendation could not be saved", "org", review.Org)
		return
	}
	s.logger.Info("ai recommendation evaluated", "org", review.Org, "recommendation", saved.ID, "kind", kind, "reviews", numbers.Reviews, "agreeing", numbers.Agreeing)
}

func recommendationView(rec Recommendation) RecommendationView {
	out := RecommendationView{
		ID: rec.ID, Kind: rec.Key.Kind, SiteID: rec.Key.SiteID, RouteID: rec.Key.RouteID, Method: rec.Method, Route: rec.Route, Location: rec.Key.Location, Field: rec.Key.Field,
		Model:      ModelView{Provider: rec.Key.Provider, Name: rec.Key.Model, Version: rec.ModelVersion},
		Evaluation: rec.Evaluation, Examples: []Example{},
		ProposedChange: ProposedChange{Available: rec.Proposal != nil, Change: rec.Proposal, Reason: rec.NoProposalReason},
		State:          rec.State, CreatedAt: stamp(rec.CreatedAt), UpdatedAt: stamp(rec.UpdatedAt),
		DecidedBy: textOptional(rec.DecidedBy), DecidedAt: stampOptional(rec.DecidedAt), DecisionNote: rec.DecisionNote, ScoreNote: ScoreNote,
	}
	out.Evaluation.WindowStart, out.Evaluation.WindowEnd = rec.Evaluation.WindowStart.UTC(), rec.Evaluation.WindowEnd.UTC()
	for _, example := range rec.Examples {
		example.Excerpt = shown(rec.Key.Field, example.Excerpt)
		out.Examples = append(out.Examples, example)
	}
	if rec.Feedback != nil {
		out.Feedback = &FeedbackView{Verdict: rec.Feedback.Verdict, Note: rec.Feedback.Note, By: rec.Feedback.By, At: stamp(rec.Feedback.At)}
	}
	if rec.State == RecommendationApproved {
		revision := rec.DraftRevision
		out.DraftRevision = &revision
	}
	return out
}

func (s *Service) Recommendations(ctx context.Context, actor *core.Actor, query RecommendationQuery) (RecommendationPage, error) {
	page := RecommendationPage{Items: []RecommendationView{}, Note: ScoreNote}
	org, err := scope(actor, canView)
	if err != nil {
		return page, err
	}
	if query.State != "" && query.State != RecommendationOpen && query.State != RecommendationDismissed && query.State != RecommendationApproved {
		return page, invalid("STATE_INVALID")
	}
	if query.After != "" && !recommendationShape.MatchString(query.After) {
		return page, invalid("CURSOR_INVALID")
	}
	limit := pageLimit(query.Limit)
	found, err := s.store.Recommendations(ctx, org, RecommendationFilter{State: query.State, After: query.After, Limit: limit + 1})
	if err != nil {
		return page, err
	}
	if len(found) > limit {
		found = found[:limit]
		page.Next = &found[limit-1].ID
	}
	for _, rec := range found {
		page.Items = append(page.Items, recommendationView(rec))
	}
	return page, nil
}

func decisionError(err error) error {
	var applied *applyError
	var known *Problem
	switch {
	case errors.As(err, &known):
		return known
	case errors.Is(err, ErrProposalNotApplicable):
		return reject(http.StatusConflict, "PROPOSAL_NOT_APPLICABLE")
	case errors.As(err, &applied):
		return reject(http.StatusServiceUnavailable, "DRAFT_UNAVAILABLE")
	case errors.Is(err, ErrNotFound):
		return reject(http.StatusNotFound, "RECOMMENDATION_UNKNOWN")
	case errors.Is(err, ErrConflict):
		return reject(http.StatusConflict, "RECOMMENDATION_CLOSED")
	case errors.Is(err, ErrBusy):
		return reject(http.StatusConflict, "RECOMMENDATION_BUSY")
	}
	return err
}

func (s *Service) open(ctx context.Context, org, id string) (Recommendation, error) {
	if !recommendationShape.MatchString(id) {
		return Recommendation{}, reject(http.StatusNotFound, "RECOMMENDATION_UNKNOWN")
	}
	rec, err := s.store.Recommendation(ctx, org, id)
	if err != nil {
		return rec, decisionError(err)
	}
	if rec.State != RecommendationOpen {
		return rec, reject(http.StatusConflict, "RECOMMENDATION_CLOSED")
	}
	return rec, nil
}

func decisionSummary(rec Recommendation) map[string]any {
	summary := map[string]any{"kind": rec.Key.Kind, "site_id": rec.Key.SiteID, "route_id": rec.Key.RouteID, "location": rec.Key.Location, "field": rec.Key.Field,
		"model": rec.Key.Model, "reviews": rec.Evaluation.Reviews, "share_percent": rec.Evaluation.SharePercent}
	if rec.Proposal != nil {
		summary["proposal"] = *rec.Proposal
	}
	return summary
}

func (s *Service) Approve(ctx context.Context, actor *core.Actor, id string) (RecommendationView, error) {
	org, err := scope(actor, canApprove)
	if err != nil {
		return RecommendationView{}, err
	}
	rec, err := s.open(ctx, org, id)
	if err != nil {
		return RecommendationView{}, err
	}
	if rec.Proposal == nil {
		return RecommendationView{}, reject(http.StatusConflict, "PROPOSAL_UNAVAILABLE")
	}
	if s.drafts == nil {
		return RecommendationView{}, reject(http.StatusServiceUnavailable, "DRAFT_UNAVAILABLE")
	}
	entry := AuditEntry{Actor: actor, Action: "ai.recommendation_approve", TargetType: "ai_recommendation", TargetID: id, Summary: decisionSummary(rec)}
	decision := Decision{State: RecommendationApproved, By: actorID(actor), At: s.clock.Now()}
	decided, err := s.store.DecideRecommendation(ctx, org, id, decision, entry, func(current Recommendation) (int64, error) {
		if current.Proposal == nil {
			return 0, reject(http.StatusConflict, "PROPOSAL_UNAVAILABLE")
		}
		revision, err := s.drafts.Apply(ctx, actor, *current.Proposal)
		if err != nil {
			return 0, &applyError{err: err}
		}
		return revision, nil
	})
	if err != nil {
		return RecommendationView{}, decisionError(err)
	}
	s.logger.Info("ai recommendation approved", "org", org, "recommendation", id, "draft_revision", decided.DraftRevision)
	return recommendationView(decided), nil
}

func (s *Service) Dismiss(ctx context.Context, actor *core.Actor, id, note string) (RecommendationView, error) {
	org, err := scope(actor, canManage)
	if err != nil {
		return RecommendationView{}, err
	}
	text, ok := plain(note, maxNoteLength)
	if !ok {
		return RecommendationView{}, invalid("NOTE_INVALID")
	}
	rec, err := s.open(ctx, org, id)
	if err != nil {
		return RecommendationView{}, err
	}
	entry := AuditEntry{Actor: actor, Action: "ai.recommendation_dismiss", TargetType: "ai_recommendation", TargetID: id, Summary: decisionSummary(rec), Reason: text}
	decided, err := s.store.DecideRecommendation(ctx, org, id, Decision{State: RecommendationDismissed, By: actorID(actor), At: s.clock.Now(), Note: text}, entry, nil)
	if err != nil {
		return RecommendationView{}, decisionError(err)
	}
	s.logger.Info("ai recommendation dismissed", "org", org, "recommendation", id)
	return recommendationView(decided), nil
}

func (s *Service) Feedback(ctx context.Context, actor *core.Actor, id string, in FeedbackInput) (RecommendationView, error) {
	org, err := scope(actor, canView)
	if err != nil {
		return RecommendationView{}, err
	}
	if in.Verdict != FeedbackUseful && in.Verdict != FeedbackNotUseful {
		return RecommendationView{}, invalid("FEEDBACK_INVALID")
	}
	text, ok := plain(in.Note, maxNoteLength)
	if !ok {
		return RecommendationView{}, invalid("NOTE_INVALID")
	}
	if !recommendationShape.MatchString(id) {
		return RecommendationView{}, reject(http.StatusNotFound, "RECOMMENDATION_UNKNOWN")
	}
	entry := AuditEntry{Actor: actor, Action: "ai.recommendation_feedback", TargetType: "ai_recommendation", TargetID: id, Summary: map[string]any{"verdict": in.Verdict, "noted": text != ""}}
	saved, err := s.store.RecommendationFeedback(ctx, org, id, Feedback{Verdict: in.Verdict, Note: text, By: actorID(actor), At: s.clock.Now()}, entry)
	if err != nil {
		return RecommendationView{}, decisionError(err)
	}
	return recommendationView(saved), nil
}
