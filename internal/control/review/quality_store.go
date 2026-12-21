package review

import (
	"context"
	"errors"
	"math"
	"sort"

	"github.com/jackc/pgx/v5"
)

const qualityScope = ` s.org_id = $1 AND s.received_at >= $2 AND s.received_at < $3
	AND ($4 = '' OR s.site_id = nullif($4, '')::uuid)
	AND ($5 = '' OR s.site_id IN (SELECT e.id FROM waf.sites e WHERE e.org_id = s.org_id AND e.environment_id = nullif($5, '')::uuid))`

const qualityScore = "CASE WHEN jsonb_typeof(s.scores->$6::text) = 'number' THEN (s.scores->>$6::text)::float8 END"

func (p *Postgres) QualityCells(ctx context.Context, org string, filter QualityFilter, limit int) ([]QualityCell, error) {
	out := []QualityCell{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT x.state, x.provider, x.model, x.action, x.verdict, count(*), sum(x.cost_nano)::bigint, sum(x.input_tokens)::bigint, sum(x.cached_input_tokens)::bigint, sum(x.output_tokens)::bigint
			FROM (
				SELECT s.state, s.provider, s.model,
					CASE WHEN s.state = 'reviewed' THEN coalesce(s.sample->'outline'->>'action', '') ELSE '' END AS action,
					CASE WHEN s.state <> 'reviewed' THEN ''
						WHEN `+qualityScore+` IS NULL THEN 'unscored'
						WHEN `+qualityScore+` >= $8 THEN 'contradicts'
						WHEN `+qualityScore+` <= $7 THEN 'plausible'
						ELSE 'uncertain' END AS verdict,
					s.cost_nano, s.input_tokens, s.cached_input_tokens, s.output_tokens
				FROM waf.ai_samples s WHERE`+qualityScope+`
				ORDER BY s.received_at DESC, s.seq DESC LIMIT $9
			) x GROUP BY x.state, x.provider, x.model, x.action, x.verdict`,
			org, filter.From, filter.To, filter.Site, filter.Environment, filter.Question, filter.PlausibleAtMost, filter.ContradictsFrom, max(limit, 1))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cell QualityCell
			if err := rows.Scan(&cell.State, &cell.Provider, &cell.Model, &cell.Action, &cell.Verdict, &cell.Count, &cell.CostNanoUSD, &cell.InputTokens, &cell.CachedInputTokens, &cell.OutputTokens); err != nil {
				return err
			}
			out = append(out, cell)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) MissedReviews(ctx context.Context, org string, filter QualityFilter, after string, limit int, linked bool) ([]MissedReview, error) {
	out := []MissedReview{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		edge, last := filter.To, int64(math.MaxInt64)
		if after != "" {
			err := tx.QueryRow(ctx, "SELECT c.received_at, c.seq FROM waf.ai_samples c WHERE c.org_id = $1 AND c.id = $2", org, after).Scan(&edge, &last)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, "SELECT "+reviewColumns+", "+qualityScore+`, coalesce(r.id, '') FROM waf.ai_samples s
			LEFT JOIN LATERAL (
				SELECT c.id FROM waf.ai_recommendations c
				WHERE $10 AND c.org_id = s.org_id AND c.site_id = s.site_id AND c.route_id = s.route_id AND c.field_location = s.field_location AND c.field_name = s.field_name
					AND c.kind = '`+KindFieldAcceptsContradiction+`' AND c.provider = s.provider AND c.model = s.model AND s.sample_trigger = 'random'
					AND (c.evaluation->>'window_start')::timestamptz < s.finished_at AND (c.evaluation->>'window_end')::timestamptz >= s.finished_at
				ORDER BY c.seq DESC LIMIT 1
			) r ON true
			WHERE`+qualityScope+` AND s.state = 'reviewed' AND s.sample->'outline'->>'action' = 'allow' AND `+qualityScore+` >= $7
				AND s.received_at <= $8 AND (s.received_at, s.seq) < ($8, $11::bigint)
			ORDER BY s.received_at DESC, s.seq DESC LIMIT $9`,
			org, filter.From, filter.To, filter.Site, filter.Environment, filter.Question, filter.ContradictsFrom, edge, max(limit, 1), linked, last)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item MissedReview
			var score *float64
			review, err := scanReview(scanning{rows, []any{&score, &item.RecommendationID}})
			if err != nil {
				return err
			}
			item.Review = review
			if score != nil {
				item.Score = *score
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

type scanning struct {
	row   pgx.Row
	extra []any
}

func (s scanning) Scan(targets ...any) error {
	return s.row.Scan(append(targets, s.extra...)...)
}

func (m *Memory) inQuality(review Review, filter QualityFilter) bool {
	if filter.Environment != "" || review.ReceivedAt.Before(filter.From) || !review.ReceivedAt.Before(filter.To) {
		return false
	}
	return filter.Site == "" || review.SiteID == filter.Site
}

func (m *Memory) QualityCells(_ context.Context, org string, filter QualityFilter, limit int) ([]QualityCell, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	type key struct {
		state, provider, model, action, verdict string
	}
	cells := map[key]*QualityCell{}
	order := []key{}
	seen := 0
	for _, row := range m.sorted(org) {
		review := row.review
		if !m.inQuality(review, filter) {
			continue
		}
		if seen++; limit > 0 && seen > limit {
			break
		}
		at := key{state: review.State, provider: review.Provider, model: review.Model}
		if review.State == StateReviewed {
			at.action = review.Sample.Outline.Action
			at.verdict, _ = verdictOf(review.Scores, filter)
		}
		cell := cells[at]
		if cell == nil {
			cell = &QualityCell{State: at.state, Provider: at.provider, Model: at.model, Action: at.action, Verdict: at.verdict}
			cells[at] = cell
			order = append(order, at)
		}
		cell.Count++
		cell.CostNanoUSD += review.CostNanoUSD
		cell.InputTokens += review.InputTokens
		cell.CachedInputTokens += review.CachedInputTokens
		cell.OutputTokens += review.OutputTokens
	}
	out := make([]QualityCell, 0, len(order))
	for _, at := range order {
		out = append(out, *cells[at])
	}
	return out, nil
}

func (m *Memory) MissedReviews(_ context.Context, org string, filter QualityFilter, after string, limit int, linked bool) ([]MissedReview, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []MissedReview{}
	passed := after == ""
	if !passed && m.reviews[org][after] == nil {
		return out, nil
	}
	recs := make([]*memoryRecommendation, 0, len(m.recs[org]))
	for _, rec := range m.recs[org] {
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].seq > recs[j].seq })
	for _, row := range m.sorted(org) {
		review := row.review
		if !passed {
			passed = review.ID == after
			continue
		}
		if review.State != StateReviewed || review.Sample.Outline.Action != "allow" || !m.inQuality(review, filter) {
			continue
		}
		verdict, score := verdictOf(review.Scores, filter)
		if verdict != VerdictContradicts {
			continue
		}
		if limit > 0 && len(out) >= limit {
			break
		}
		item := MissedReview{Review: cloneReview(review), Score: score}
		for _, candidate := range recs {
			rec := candidate.rec
			if !linked || review.Sample.Trigger != "random" || rec.Key.Kind != KindFieldAcceptsContradiction || rec.Key.SiteID != review.SiteID || rec.Key.RouteID != review.Sample.RouteID ||
				rec.Key.Location != review.Sample.Field.Location || rec.Key.Field != review.Sample.Field.Name || rec.Key.Provider != review.Provider || rec.Key.Model != review.Model {
				continue
			}
			if rec.Evaluation.WindowStart.Before(review.FinishedAt) && !rec.Evaluation.WindowEnd.Before(review.FinishedAt) {
				item.RecommendationID = rec.ID
				break
			}
		}
		out = append(out, item)
	}
	return out, nil
}
