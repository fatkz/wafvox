package review

import (
	"context"
	"net/http"
	"sort"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/control/core"
)

const (
	qualityDefaultRange = 24 * time.Hour
	qualityMaxRange     = 31 * 24 * time.Hour
	qualityScanLimit    = 100000

	VerdictPlausible   = "plausible"
	VerdictUncertain   = "uncertain"
	VerdictContradicts = "contradicts"
	VerdictUnscored    = "unscored"

	AgreementAgreed       = "agreed"
	AgreementDisagreed    = "disagreed"
	AgreementInconclusive = "inconclusive"
)

type QualityFilter struct {
	From            time.Time
	To              time.Time
	Site            string
	Environment     string
	Question        string
	PlausibleAtMost float64
	ContradictsFrom float64
}

type QualityCell struct {
	State             string
	Provider          string
	Model             string
	Action            string
	Verdict           string
	Count             int64
	CostNanoUSD       int64
	InputTokens       int64
	CachedInputTokens int64
	OutputTokens      int64
}

type MissedReview struct {
	Review           Review
	Score            float64
	RecommendationID string
}

type qualityStore interface {
	QualityCells(ctx context.Context, org string, filter QualityFilter, limit int) ([]QualityCell, error)
	MissedReviews(ctx context.Context, org string, filter QualityFilter, after string, limit int, linked bool) ([]MissedReview, error)
}

func verdictOf(scores map[string]float64, filter QualityFilter) (string, float64) {
	score, present := scores[filter.Question]
	switch {
	case !present:
		return VerdictUnscored, 0
	case score >= filter.ContradictsFrom:
		return VerdictContradicts, score
	case score <= filter.PlausibleAtMost:
		return VerdictPlausible, score
	}
	return VerdictUncertain, score
}

func agreement(action, verdict string) string {
	switch {
	case action == "allow" && verdict == VerdictPlausible, action == "block" && verdict == VerdictContradicts:
		return AgreementAgreed
	case action == "allow" && verdict == VerdictContradicts, action == "block" && verdict == VerdictPlausible:
		return AgreementDisagreed
	}
	return AgreementInconclusive
}

type QualityQuery struct {
	From  time.Time
	To    time.Time
	Site  string
	After string
	Limit int
}

type BoundsView struct {
	PlausibleAtMost float64 `json:"plausible_at_most"`
	ContradictsFrom float64 `json:"contradicts_from"`
}

type ComparisonCell struct {
	LocalAction string `json:"local_action"`
	Verdict     string `json:"verdict"`
	Agreement   string `json:"agreement"`
	Count       int64  `json:"count"`
}

type SpendView struct {
	Cost              string `json:"cost"`
	InputTokens       int64  `json:"input_tokens"`
	CachedInputTokens int64  `json:"cached_input_tokens"`
	OutputTokens      int64  `json:"output_tokens"`
}

type ModelComparison struct {
	Provider                string `json:"provider"`
	Model                   string `json:"model"`
	Reviewed                int64  `json:"reviewed"`
	Agreed                  int64  `json:"agreed"`
	Disagreed               int64  `json:"disagreed"`
	Inconclusive            int64  `json:"inconclusive"`
	Missed                  int64  `json:"missed"`
	PossibleFalseRejections int64  `json:"possible_false_rejections"`
	Cost                    string `json:"cost"`
}

type ComparisonView struct {
	From                    string            `json:"from"`
	To                      string            `json:"to"`
	SiteID                  *string           `json:"site_id"`
	Question                string            `json:"question"`
	Bounds                  BoundsView        `json:"bounds"`
	Samples                 int64             `json:"samples"`
	Reviewed                int64             `json:"reviewed"`
	Agreed                  int64             `json:"agreed"`
	Disagreed               int64             `json:"disagreed"`
	Inconclusive            int64             `json:"inconclusive"`
	Missed                  int64             `json:"missed"`
	PossibleFalseRejections int64             `json:"possible_false_rejections"`
	Cells                   []ComparisonCell  `json:"cells"`
	Unreviewed              map[string]int64  `json:"unreviewed"`
	Failed                  int64             `json:"failed"`
	Skipped                 int64             `json:"skipped"`
	Expired                 int64             `json:"expired"`
	Pending                 int64             `json:"pending"`
	Spend                   SpendView         `json:"spend"`
	Models                  []ModelComparison `json:"models"`
	Truncated               bool              `json:"truncated"`
	Note                    string            `json:"note"`
}

type MissedField struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	Type     string `json:"type"`
}

type MissedView struct {
	ID               string      `json:"id"`
	SiteID           string      `json:"site_id"`
	RouteID          string      `json:"route_id"`
	Method           string      `json:"method"`
	Route            string      `json:"route"`
	Field            MissedField `json:"field"`
	Verdict          string      `json:"verdict"`
	Score            float64     `json:"score"`
	LocalAction      string      `json:"local_action"`
	LocalReason      string      `json:"local_reason"`
	Trigger          string      `json:"trigger"`
	PolicyVersion    string      `json:"policy_version"`
	Provider         string      `json:"provider"`
	Model            string      `json:"model"`
	At               string      `json:"at"`
	ReviewedAt       *string     `json:"reviewed_at"`
	RecommendationID *string     `json:"recommendation_id"`
	Excerpt          string      `json:"excerpt"`
	Redactions       int         `json:"redactions"`
	Truncated        bool        `json:"truncated"`
}

type MissedPage struct {
	From            string       `json:"from"`
	To              string       `json:"to"`
	SiteID          *string      `json:"site_id"`
	Question        string       `json:"question"`
	ContradictsFrom float64      `json:"contradicts_from"`
	Items           []MissedView `json:"items"`
	Next            *string      `json:"next"`
	Note            string       `json:"note"`
}

func (s *Service) quality(actor *core.Actor, query QualityQuery) (string, QualityFilter, qualityStore, error) {
	filter := QualityFilter{Site: query.Site, Question: ai.QuestionContradictsUse, PlausibleAtMost: s.thresholds.PlausibleAtMost, ContradictsFrom: s.thresholds.ContradictsFrom}
	org, err := scope(actor, canRead)
	if err != nil {
		return "", filter, nil, err
	}
	from, to := query.From, query.To
	switch {
	case from.IsZero() && to.IsZero():
		to = s.clock.Now()
		from = to.Add(-qualityDefaultRange)
	case to.IsZero():
		to = s.clock.Now()
	case from.IsZero():
		from = to.Add(-qualityDefaultRange)
	}
	if !from.Before(to) {
		return "", filter, nil, invalid("RANGE_INVALID")
	}
	if to.Sub(from) > qualityMaxRange {
		return "", filter, nil, invalid("RANGE_TOO_LARGE")
	}
	if query.Site != "" && !core.UUID.MatchString(query.Site) {
		return "", filter, nil, invalid("SITE_INVALID")
	}
	store, ok := s.store.(qualityStore)
	if !ok {
		return "", filter, nil, reject(http.StatusServiceUnavailable, "REVIEW_QUALITY_UNAVAILABLE")
	}
	filter.From, filter.To, filter.Environment = from.UTC(), to.UTC(), actor.Environment
	return org, filter, store, nil
}

func (s *Service) Comparison(ctx context.Context, actor *core.Actor, query QualityQuery) (ComparisonView, error) {
	org, filter, store, err := s.quality(actor, query)
	if err != nil {
		return ComparisonView{}, err
	}
	found, err := store.QualityCells(ctx, org, filter, qualityScanLimit)
	if err != nil {
		return ComparisonView{}, err
	}
	view := ComparisonView{
		From: stamp(filter.From), To: stamp(filter.To), SiteID: textOptional(filter.Site), Question: filter.Question,
		Bounds: BoundsView{PlausibleAtMost: filter.PlausibleAtMost, ContradictsFrom: filter.ContradictsFrom}, Cells: []ComparisonCell{},
		Unreviewed: map[string]int64{StateQueued: 0, StateReviewing: 0, StateFailed: 0, StateExpired: 0, StateSkippedBudget: 0, StateSkippedProvider: 0},
		Models:     []ModelComparison{}, Note: ScoreNote,
	}
	index := map[[2]string]int{}
	for _, action := range []string{"allow", "block"} {
		for _, verdict := range []string{VerdictPlausible, VerdictUncertain, VerdictContradicts, VerdictUnscored} {
			index[[2]string{action, verdict}] = len(view.Cells)
			view.Cells = append(view.Cells, ComparisonCell{LocalAction: action, Verdict: verdict, Agreement: agreement(action, verdict)})
		}
	}
	models := map[[2]string]*ModelComparison{}
	spent := map[[2]string]int64{}
	var cost int64
	for _, cell := range found {
		view.Samples += cell.Count
		cost += cell.CostNanoUSD
		view.Spend.InputTokens += cell.InputTokens
		view.Spend.CachedInputTokens += cell.CachedInputTokens
		view.Spend.OutputTokens += cell.OutputTokens
		var model *ModelComparison
		if cell.Provider != "" {
			key := [2]string{cell.Provider, cell.Model}
			if model = models[key]; model == nil {
				model = &ModelComparison{Provider: cell.Provider, Model: cell.Model}
				models[key] = model
			}
			spent[key] += cell.CostNanoUSD
		}
		if cell.State != StateReviewed {
			view.Unreviewed[cell.State] += cell.Count
			continue
		}
		view.Reviewed += cell.Count
		if at, known := index[[2]string{cell.Action, cell.Verdict}]; known {
			view.Cells[at].Count += cell.Count
		}
		outcome := agreement(cell.Action, cell.Verdict)
		missed := outcome == AgreementDisagreed && cell.Action == "allow"
		rejected := outcome == AgreementDisagreed && cell.Action == "block"
		switch outcome {
		case AgreementAgreed:
			view.Agreed += cell.Count
		case AgreementDisagreed:
			view.Disagreed += cell.Count
		default:
			view.Inconclusive += cell.Count
		}
		if missed {
			view.Missed += cell.Count
		}
		if rejected {
			view.PossibleFalseRejections += cell.Count
		}
		if model == nil {
			continue
		}
		model.Reviewed += cell.Count
		switch outcome {
		case AgreementAgreed:
			model.Agreed += cell.Count
		case AgreementDisagreed:
			model.Disagreed += cell.Count
		default:
			model.Inconclusive += cell.Count
		}
		if missed {
			model.Missed += cell.Count
		}
		if rejected {
			model.PossibleFalseRejections += cell.Count
		}
	}
	view.Failed, view.Expired = view.Unreviewed[StateFailed], view.Unreviewed[StateExpired]
	view.Skipped = view.Unreviewed[StateSkippedBudget] + view.Unreviewed[StateSkippedProvider]
	view.Pending = view.Unreviewed[StateQueued] + view.Unreviewed[StateReviewing]
	view.Spend.Cost = formatUSD(cost)
	view.Truncated = view.Samples >= qualityScanLimit
	for key, model := range models {
		model.Cost = formatUSD(spent[key])
		view.Models = append(view.Models, *model)
	}
	sort.Slice(view.Models, func(i, j int) bool {
		if view.Models[i].Provider != view.Models[j].Provider {
			return view.Models[i].Provider < view.Models[j].Provider
		}
		return view.Models[i].Model < view.Models[j].Model
	})
	return view, nil
}

func missedView(item MissedReview) MissedView {
	review, sample := item.Review, item.Review.Sample
	return MissedView{
		ID: review.ID, SiteID: review.SiteID, RouteID: sample.RouteID, Method: sample.Outline.Method, Route: sample.Outline.Route,
		Field:   MissedField{Name: sample.Field.Name, Location: sample.Field.Location, Type: sample.Field.Type},
		Verdict: VerdictContradicts, Score: item.Score, LocalAction: sample.Outline.Action, LocalReason: sample.Outline.Reason, Trigger: sample.Trigger, PolicyVersion: sample.PolicyVersion,
		Provider: review.Provider, Model: review.Model, At: stamp(sample.At), ReviewedAt: stampOptional(review.FinishedAt), RecommendationID: textOptional(item.RecommendationID),
		Excerpt: shown(sample.Field.Name, sample.Excerpt), Redactions: sample.Redactions, Truncated: sample.Truncated,
	}
}

func (s *Service) Missed(ctx context.Context, actor *core.Actor, query QualityQuery) (MissedPage, error) {
	page := MissedPage{Items: []MissedView{}, Note: ScoreNote}
	org, filter, store, err := s.quality(actor, query)
	if err != nil {
		return page, err
	}
	if query.After != "" && !sampleShape.MatchString(query.After) {
		return page, invalid("CURSOR_INVALID")
	}
	limit := pageLimit(query.Limit)
	found, err := store.MissedReviews(ctx, org, filter, query.After, limit+1, permitted(actor, core.PolicyRead))
	if err != nil {
		return page, err
	}
	page.From, page.To, page.SiteID, page.Question, page.ContradictsFrom = stamp(filter.From), stamp(filter.To), textOptional(filter.Site), filter.Question, filter.ContradictsFrom
	if len(found) > limit {
		found = found[:limit]
		page.Next = &found[limit-1].Review.ID
	}
	for _, item := range found {
		page.Items = append(page.Items, missedView(item))
	}
	return page, nil
}

func qualityQuery(w http.ResponseWriter, r *http.Request) (QualityQuery, bool) {
	values := r.URL.Query()
	query := QualityQuery{Site: values.Get("site")}
	for name, into := range map[string]*time.Time{"from": &query.From, "to": &query.To} {
		raw := values.Get(name)
		if raw == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			core.Fail(w, http.StatusBadRequest, "RANGE_INVALID")
			return query, false
		}
		*into = parsed.UTC()
	}
	return query, true
}

func (s *Service) getComparison(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query, ok := qualityQuery(w, r)
	if !ok {
		return
	}
	view, err := s.Comparison(r.Context(), actor, query)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, view)
}

func (s *Service) getMissed(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	query, ok := qualityQuery(w, r)
	if !ok {
		return
	}
	_, after, limit, ok := paging(w, r)
	if !ok {
		return
	}
	query.After, query.Limit = after, limit
	page, err := s.Missed(r.Context(), actor, query)
	if s.failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, page)
}
