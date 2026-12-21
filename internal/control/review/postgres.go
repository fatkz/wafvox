package review

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"wafcore/internal/control/core"
)

const lockNotAvailable = "55P03"

type Postgres struct {
	app *core.App
}

func NewPostgres(app *core.App) *Postgres {
	return &Postgres{app: app}
}

func (p *Postgres) tx(ctx context.Context, org string, fn func(tx pgx.Tx) error) error {
	return p.app.Tx(ctx, org, "", fn)
}

func (p *Postgres) audit(ctx context.Context, tx pgx.Tx, entry AuditEntry) error {
	if entry.Actor == nil || entry.Action == "" {
		return nil
	}
	return p.app.Audit(ctx, tx, entry.Actor, entry.Action, entry.TargetType, entry.TargetID, entry.Summary, entry.Reason)
}

func moment(at *time.Time) time.Time {
	if at == nil {
		return time.Time{}
	}
	return *at
}

func instant(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	return &at
}

const settingsColumns = `provider, external_calls, privacy_confirmed, coalesce(privacy_confirmed_by::text, ''), privacy_confirmed_at, draft_assist, traffic_review,
	monthly_cap_nano, sampling, limits, revision, coalesce(updated_by::text, ''), updated_at`

func scanSettings(row pgx.Row) (Settings, error) {
	var out Settings
	var confirmed, updated *time.Time
	var sampling, limits []byte
	err := row.Scan(&out.Provider, &out.ExternalCalls, &out.PrivacyConfirmed, &out.PrivacyConfirmedBy, &confirmed, &out.DraftAssist, &out.TrafficReview,
		&out.MonthlyCapNanoUSD, &sampling, &limits, &out.Revision, &out.UpdatedBy, &updated)
	if err != nil {
		return out, err
	}
	out.PrivacyConfirmedAt, out.UpdatedAt = moment(confirmed), moment(updated)
	if err := json.Unmarshal(sampling, &out.Sampling); err != nil {
		return out, err
	}
	return out, json.Unmarshal(limits, &out.Limits)
}

func (p *Postgres) Settings(ctx context.Context, org string) (Settings, error) {
	out := DefaultSettings()
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		found, err := scanSettings(tx.QueryRow(ctx, "SELECT "+settingsColumns+" FROM waf.ai_settings WHERE org_id = $1", org))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		out = found
		return err
	})
	return out, err
}

func (p *Postgres) UpdateSettings(ctx context.Context, org string, change func(current Settings) (Settings, AuditEntry, error)) (Settings, error) {
	var out Settings
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		limits, err := json.Marshal(DefaultSettings().Limits)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO waf.ai_settings (org_id, limits) VALUES ($1, $2) ON CONFLICT (org_id) DO NOTHING", org, limits); err != nil {
			return err
		}
		current, err := scanSettings(tx.QueryRow(ctx, "SELECT "+settingsColumns+" FROM waf.ai_settings WHERE org_id = $1 FOR UPDATE", org))
		if err != nil {
			return err
		}
		next, entry, err := change(current)
		if err != nil {
			return err
		}
		sampling, err := json.Marshal(next.Sampling)
		if err != nil {
			return err
		}
		if limits, err = json.Marshal(next.Limits); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `UPDATE waf.ai_settings SET provider = $2, external_calls = $3, privacy_confirmed = $4, privacy_confirmed_by = nullif($5, '')::uuid, privacy_confirmed_at = $6,
				draft_assist = $7, traffic_review = $8, monthly_cap_nano = $9, sampling = $10, limits = $11, revision = revision + 1, updated_by = nullif($12, '')::uuid, updated_at = $13
			WHERE org_id = $1 RETURNING revision`,
			org, next.Provider, next.ExternalCalls, next.PrivacyConfirmed, next.PrivacyConfirmedBy, instant(next.PrivacyConfirmedAt),
			next.DraftAssist, next.TrafficReview, next.MonthlyCapNanoUSD, sampling, limits, next.UpdatedBy, instant(next.UpdatedAt)).Scan(&next.Revision)
		if err != nil {
			return err
		}
		out = next
		return p.audit(ctx, tx, entry)
	})
	return out, err
}

const connectionColumns = `kind, incarnation, address, decision_model, draft_model, input_price_nano, output_price_nano, sealed_key, key_updated_at, coalesce(key_updated_by::text, ''),
	revision, updated_at, coalesce(updated_by::text, '')`

func scanConnection(row pgx.Row) (Connection, error) {
	var out Connection
	var changed *time.Time
	err := row.Scan(&out.Kind, &out.Incarnation, &out.Address, &out.DecisionModel, &out.DraftModel, &out.InputPriceNano, &out.OutputPriceNano, &out.SealedKey, &changed, &out.KeyUpdatedBy,
		&out.Revision, &out.UpdatedAt, &out.UpdatedBy)
	out.KeyUpdatedAt = moment(changed)
	if len(out.SealedKey) == 0 {
		out.SealedKey = nil
	}
	return out, err
}

func (p *Postgres) Connection(ctx context.Context, org, kind string) (Connection, bool, error) {
	var out Connection
	found := false
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		row, err := scanConnection(tx.QueryRow(ctx, "SELECT "+connectionColumns+" FROM waf.ai_connections WHERE org_id = $1 AND kind = $2", org, kind))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		out, found = row, err == nil
		return err
	})
	return out, found, err
}

func (p *Postgres) Connections(ctx context.Context, org string) ([]Connection, error) {
	out := []Connection{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+connectionColumns+" FROM waf.ai_connections WHERE org_id = $1 ORDER BY kind", org)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			row, err := scanConnection(rows)
			if err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) SaveConnection(ctx context.Context, org, kind string, change func(current Connection, found bool) (Connection, AuditEntry, error)) (Connection, error) {
	var out Connection
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('waf.ai_connection:' || $1::text || ':' || $2::text, 0))", org, kind); err != nil {
			return err
		}
		current, err := scanConnection(tx.QueryRow(ctx, "SELECT "+connectionColumns+" FROM waf.ai_connections WHERE org_id = $1 AND kind = $2 FOR UPDATE", org, kind))
		found := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		next, entry, err := change(current, found)
		if err != nil {
			return err
		}
		next.Kind = kind
		err = tx.QueryRow(ctx, `INSERT INTO waf.ai_connections AS c (org_id, kind, address, decision_model, draft_model, input_price_nano, output_price_nano, sealed_key, key_updated_at, key_updated_by, updated_at, updated_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, nullif($10, '')::uuid, $11, nullif($12, '')::uuid)
			ON CONFLICT (org_id, kind) DO UPDATE SET address = excluded.address, decision_model = excluded.decision_model, draft_model = excluded.draft_model,
				input_price_nano = excluded.input_price_nano, output_price_nano = excluded.output_price_nano, sealed_key = excluded.sealed_key,
				key_updated_at = excluded.key_updated_at, key_updated_by = excluded.key_updated_by, updated_at = excluded.updated_at, updated_by = excluded.updated_by,
				revision = c.revision + 1
			RETURNING incarnation, revision`,
			org, kind, next.Address, next.DecisionModel, next.DraftModel, next.InputPriceNano, next.OutputPriceNano, next.SealedKey, instant(next.KeyUpdatedAt), next.KeyUpdatedBy,
			next.UpdatedAt, next.UpdatedBy).Scan(&next.Incarnation, &next.Revision)
		if err != nil {
			return err
		}
		out = next
		return p.audit(ctx, tx, entry)
	})
	return out, err
}

func (p *Postgres) DeleteConnection(ctx context.Context, org, kind string, entry AuditEntry) (bool, error) {
	removed := false
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM waf.ai_connections WHERE org_id = $1 AND kind = $2", org, kind)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		removed = true
		return p.audit(ctx, tx, entry)
	})
	return removed, err
}

func (p *Postgres) Health(ctx context.Context, org string) (Health, error) {
	var out Health
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		var paused, failed *time.Time
		err := tx.QueryRow(ctx, "SELECT state, halted, key_id, paused_until, last_error_class, last_error_at FROM waf.ai_health WHERE org_id = $1", org).
			Scan(&out.State, &out.Halted, &out.KeyID, &paused, &out.LastErrorClass, &failed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		out.PausedUntil, out.LastErrorAt = moment(paused), moment(failed)
		return err
	})
	return out, err
}

func (p *Postgres) SetHealth(ctx context.Context, org string, health Health) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO waf.ai_health AS h (org_id, state, halted, key_id, paused_until, last_error_class, last_error_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (org_id) DO UPDATE SET state = excluded.state, halted = excluded.halted, key_id = excluded.key_id, paused_until = excluded.paused_until,
				last_error_class = excluded.last_error_class, last_error_at = excluded.last_error_at`,
			org, health.State, health.Halted, health.KeyID, instant(health.PausedUntil), health.LastErrorClass, instant(health.LastErrorAt))
		return err
	})
}

func (p *Postgres) Enqueue(ctx context.Context, org string, batch []Queued, limits IntakeLimits, now time.Time) (IntakeResult, error) {
	var out IntakeResult
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		out = IntakeResult{}
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('waf.ai_intake:' || $1::text, 0))", org); err != nil {
			return err
		}
		depth, minute := 0, 0
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM waf.ai_samples WHERE org_id = $1 AND state IN ('queued', 'reviewing')),
			(SELECT count(*) FROM waf.ai_samples WHERE org_id = $1 AND received_at > $2)`, org, now.Add(-time.Minute)).Scan(&depth, &minute)
		if err != nil {
			return err
		}
		for _, item := range batch {
			known := false
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM waf.ai_samples WHERE org_id = $1 AND id = $2)", org, item.Sample.ID).Scan(&known); err != nil {
				return err
			}
			switch {
			case known:
				out.Duplicates++
				continue
			case minute >= limits.PerMinute:
				out.DroppedMinute++
				continue
			case depth >= limits.Queue:
				out.DroppedQueue++
				continue
			}
			encoded, err := json.Marshal(item.Sample)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO waf.ai_samples (org_id, id, site_id, agent_id, received_at, sample, sample_trigger, route_id, field_location, field_name)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
				org, item.Sample.ID, item.SiteID, item.AgentID, now, encoded, item.Sample.Trigger, item.Sample.RouteID, item.Sample.Field.Location, item.Sample.Field.Name)
			if err != nil {
				return err
			}
			depth++
			minute++
			out.Accepted++
		}
		return nil
	})
	return out, err
}

const reviewColumns = `s.org_id::text, s.id, s.site_id::text, s.agent_id::text, s.sample, s.received_at, s.state, s.attempts, s.scores, s.provider, s.model,
	s.input_tokens, s.cached_input_tokens, s.output_tokens, s.cost_nano, s.latency_ms, s.error_class, s.finished_at`

func scanReview(row pgx.Row) (Review, error) {
	var out Review
	var sample, scores []byte
	var finished *time.Time
	err := row.Scan(&out.Org, &out.ID, &out.SiteID, &out.AgentID, &sample, &out.ReceivedAt, &out.State, &out.Attempts, &scores, &out.Provider, &out.Model,
		&out.InputTokens, &out.CachedInputTokens, &out.OutputTokens, &out.CostNanoUSD, &out.LatencyMS, &out.ErrorClass, &finished)
	if err != nil {
		return out, err
	}
	out.FinishedAt = moment(finished)
	if err := json.Unmarshal(sample, &out.Sample); err != nil {
		return out, err
	}
	if len(scores) > 0 {
		return out, json.Unmarshal(scores, &out.Scores)
	}
	return out, nil
}

func collectReviews(rows pgx.Rows) ([]Review, error) {
	defer rows.Close()
	out := []Review{}
	for rows.Next() {
		review, err := scanReview(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, review)
	}
	return out, rows.Err()
}

func (p *Postgres) Claim(ctx context.Context, now time.Time, lease time.Duration, skip []string) (*Review, error) {
	org, id := "", ""
	err := p.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT org_id::text, id FROM waf.ai_claim($1, $2::interval, $3::text[]::uuid[])", now, lease.String(), skip).Scan(&org, &id)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out Review
	err = p.tx(ctx, org, func(tx pgx.Tx) error {
		found, err := scanReview(tx.QueryRow(ctx, "SELECT "+reviewColumns+" FROM waf.ai_samples s WHERE s.org_id = $1 AND s.id = $2", org, id))
		out = found
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (p *Postgres) Requeue(ctx context.Context, org, id string) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.ai_samples SET state = 'queued', lease_until = NULL WHERE org_id = $1 AND id = $2 AND state = 'reviewing'", org, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrConflict
		}
		return err
	})
}

func (p *Postgres) Postpone(ctx context.Context, org, id string) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.ai_samples SET state = 'queued', lease_until = NULL, attempts = greatest(attempts - 1, 0) WHERE org_id = $1 AND id = $2 AND state = 'reviewing'", org, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrConflict
		}
		return err
	})
}

func (p *Postgres) Finish(ctx context.Context, org, id string, outcome Outcome) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		var scores []byte
		if outcome.Scores != nil {
			encoded, err := json.Marshal(outcome.Scores)
			if err != nil {
				return err
			}
			scores = encoded
		}
		tag, err := tx.Exec(ctx, `UPDATE waf.ai_samples SET state = $3, scores = $4, provider = $5, model = $6, input_tokens = $7, cached_input_tokens = $8, output_tokens = $9,
				cost_nano = $10, latency_ms = $11, error_class = $12, finished_at = $13, lease_until = NULL
			WHERE org_id = $1 AND id = $2 AND state IN ('queued', 'reviewing')`,
			org, id, outcome.State, scores, outcome.Provider, outcome.Model, outcome.InputTokens, outcome.CachedInputTokens, outcome.OutputTokens,
			outcome.CostNanoUSD, outcome.LatencyMS, outcome.ErrorClass, outcome.FinishedAt)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrConflict
		}
		return err
	})
}

func unbounded(limit int) int64 {
	if limit <= 0 {
		return math.MaxInt32
	}
	return int64(limit)
}

func (p *Postgres) Reviews(ctx context.Context, org string, filter ReviewFilter) ([]Review, error) {
	var out []Review
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+reviewColumns+` FROM waf.ai_samples s
			WHERE s.org_id = $1 AND ($2 = '' OR s.state = $2)
				AND ($3 = '' OR s.seq < (SELECT c.seq FROM waf.ai_samples c WHERE c.org_id = $1 AND c.id = $3))
			ORDER BY s.seq DESC LIMIT $4`, org, filter.State, filter.After, unbounded(filter.Limit))
		if err != nil {
			return err
		}
		out, err = collectReviews(rows)
		return err
	})
	return out, err
}

func (p *Postgres) Group(ctx context.Context, org string, key GroupKey, since time.Time, limit int) ([]Review, error) {
	var out []Review
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+reviewColumns+` FROM waf.ai_samples s
			WHERE s.org_id = $1 AND s.state = 'reviewed' AND s.site_id = $2 AND s.route_id = $3 AND s.field_location = $4 AND s.field_name = $5
				AND s.sample_trigger = $6 AND s.provider = $7 AND s.model = $8 AND s.finished_at > $9
			ORDER BY s.finished_at DESC, s.id DESC LIMIT $10`,
			org, key.SiteID, key.RouteID, key.Location, key.Field, key.Trigger, key.Provider, key.Model, since, max(limit, 1))
		if err != nil {
			return err
		}
		out, err = collectReviews(rows)
		return err
	})
	return out, err
}

func (p *Postgres) Counts(ctx context.Context, org string) (map[string]int, error) {
	out := map[string]int{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT state, count(*) FROM waf.ai_samples WHERE org_id = $1 GROUP BY state", org)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			state, count := "", 0
			if err := rows.Scan(&state, &count); err != nil {
				return err
			}
			out[state] = count
		}
		return rows.Err()
	})
	return out, err
}

func sweep(ctx context.Context, tx pgx.Tx, org, month string, now time.Time) (Budget, error) {
	out := Budget{Month: month}
	if _, err := tx.Exec(ctx, "INSERT INTO waf.ai_budget (org_id, month) VALUES ($1, $2) ON CONFLICT (org_id, month) DO NOTHING", org, month); err != nil {
		return out, err
	}
	if _, err := tx.Exec(ctx, "SELECT 1 FROM waf.ai_budget WHERE org_id = $1 AND month = $2 FOR UPDATE", org, month); err != nil {
		return out, err
	}
	err := tx.QueryRow(ctx, `WITH gone AS (
			UPDATE waf.ai_reservations SET expired = true WHERE org_id = $1 AND month = $2 AND NOT expired AND expires_at <= $3 RETURNING amount_nano
		)
		UPDATE waf.ai_budget SET unreconciled_nano = unreconciled_nano + (SELECT coalesce(sum(amount_nano), 0) FROM gone)
		WHERE org_id = $1 AND month = $2 RETURNING spent_nano, unreconciled_nano`, org, month, now).Scan(&out.SpentNanoUSD, &out.UnreconciledNanoUSD)
	if err != nil {
		return out, err
	}
	err = tx.QueryRow(ctx, "SELECT coalesce(sum(amount_nano), 0)::bigint FROM waf.ai_reservations WHERE org_id = $1 AND month = $2 AND NOT expired", org, month).Scan(&out.ReservedNanoUSD)
	return out, err
}

func (p *Postgres) Reserve(ctx context.Context, org, month string, amount, limit int64, now time.Time, ttl time.Duration) (string, error) {
	if amount <= 0 {
		return "", ErrConflict
	}
	id := ""
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		state, err := sweep(ctx, tx, org, month, now)
		if err != nil {
			return err
		}
		if state.Used()+amount > limit {
			return ErrBudgetExceeded
		}
		return tx.QueryRow(ctx, "INSERT INTO waf.ai_reservations (org_id, month, amount_nano, expires_at) VALUES ($1, $2, $3, $4) RETURNING id::text", org, month, amount, now.Add(ttl)).Scan(&id)
	})
	return id, err
}

func (p *Postgres) settle(ctx context.Context, org, reservation string, spent, unreconciled int64) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		month := ""
		err := tx.QueryRow(ctx, "SELECT month FROM waf.ai_reservations WHERE id = $1::uuid AND org_id = $2", reservation, org).Scan(&month)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT 1 FROM waf.ai_budget WHERE org_id = $1 AND month = $2 FOR UPDATE", org, month); err != nil {
			return err
		}
		amount, expired := int64(0), false
		err = tx.QueryRow(ctx, "DELETE FROM waf.ai_reservations WHERE id = $1::uuid AND org_id = $2 RETURNING amount_nano, expired", reservation, org).Scan(&amount, &expired)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !expired {
			amount = 0
		}
		_, err = tx.Exec(ctx, "UPDATE waf.ai_budget SET spent_nano = spent_nano + $3, unreconciled_nano = greatest(unreconciled_nano + $4 - $5, 0) WHERE org_id = $1 AND month = $2",
			org, month, spent, unreconciled, amount)
		return err
	})
}

func (p *Postgres) Settle(ctx context.Context, org, reservation string, spent, unreconciled int64) error {
	return p.settle(ctx, org, reservation, spent, unreconciled)
}

func (p *Postgres) Release(ctx context.Context, org, reservation string) error {
	return p.settle(ctx, org, reservation, 0, 0)
}

func (p *Postgres) Budget(ctx context.Context, org, month string, now time.Time) (Budget, error) {
	var out Budget
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		state, err := sweep(ctx, tx, org, month, now)
		out = state
		return err
	})
	return out, err
}

const recommendationColumns = `r.id, r.org_id::text, r.site_id::text, r.route_id, r.field_location, r.field_name, r.kind, r.provider, r.model, r.model_version, r.method, r.route,
	r.evaluation, r.examples, r.proposal, r.no_proposal_reason, r.state, r.feedback, r.created_at, r.updated_at, r.decided_by, r.decided_at, r.decision_note, r.draft_revision`

func scanRecommendation(row pgx.Row) (Recommendation, error) {
	var out Recommendation
	var evaluation, examples, proposal, feedback []byte
	var decided *time.Time
	err := row.Scan(&out.ID, &out.Org, &out.Key.SiteID, &out.Key.RouteID, &out.Key.Location, &out.Key.Field, &out.Key.Kind, &out.Key.Provider, &out.Key.Model, &out.ModelVersion, &out.Method, &out.Route,
		&evaluation, &examples, &proposal, &out.NoProposalReason, &out.State, &feedback, &out.CreatedAt, &out.UpdatedAt, &out.DecidedBy, &decided, &out.DecisionNote, &out.DraftRevision)
	if err != nil {
		return out, err
	}
	out.DecidedAt = moment(decided)
	if err := json.Unmarshal(evaluation, &out.Evaluation); err != nil {
		return out, err
	}
	if err := json.Unmarshal(examples, &out.Examples); err != nil {
		return out, err
	}
	if len(proposal) > 0 {
		out.Proposal = &Proposal{}
		if err := json.Unmarshal(proposal, out.Proposal); err != nil {
			return out, err
		}
	}
	if len(feedback) > 0 {
		out.Feedback = &Feedback{}
		if err := json.Unmarshal(feedback, out.Feedback); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (p *Postgres) RecommendationCutoff(ctx context.Context, org string, key RecommendationKey) (time.Time, error) {
	var latest *time.Time
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT max(r.decided_at) FROM waf.ai_recommendations r
			WHERE r.org_id = $1 AND r.site_id = $2 AND r.route_id = $3 AND r.field_location = $4 AND r.field_name = $5 AND r.kind = $6 AND r.provider = $7 AND r.model = $8 AND r.state <> 'open'`,
			org, key.SiteID, key.RouteID, key.Location, key.Field, key.Kind, key.Provider, key.Model).Scan(&latest)
	})
	return moment(latest), err
}

func optionalJSON(value any, present bool) ([]byte, error) {
	if !present {
		return nil, nil
	}
	return json.Marshal(value)
}

func (p *Postgres) UpsertOpenRecommendation(ctx context.Context, org string, rec Recommendation) (Recommendation, error) {
	var out Recommendation
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		evaluation, err := json.Marshal(rec.Evaluation)
		if err != nil {
			return err
		}
		examples, err := json.Marshal(append([]Example{}, rec.Examples...))
		if err != nil {
			return err
		}
		proposal, err := optionalJSON(rec.Proposal, rec.Proposal != nil)
		if err != nil {
			return err
		}
		found, err := scanRecommendation(tx.QueryRow(ctx, `INSERT INTO waf.ai_recommendations AS r (id, org_id, site_id, route_id, field_location, field_name, kind, provider, model, model_version, method, route,
				evaluation, examples, proposal, no_proposal_reason, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
			ON CONFLICT (org_id, site_id, route_id, field_location, field_name, kind, provider, model) WHERE state = 'open'
			DO UPDATE SET model_version = excluded.model_version, method = excluded.method, route = excluded.route, evaluation = excluded.evaluation, examples = excluded.examples,
				proposal = excluded.proposal, no_proposal_reason = excluded.no_proposal_reason, updated_at = excluded.updated_at
			WHERE excluded.updated_at >= r.updated_at
			RETURNING `+recommendationColumns,
			rec.ID, org, rec.Key.SiteID, rec.Key.RouteID, rec.Key.Location, rec.Key.Field, rec.Key.Kind, rec.Key.Provider, rec.Key.Model, rec.ModelVersion, rec.Method, rec.Route,
			evaluation, examples, proposal, rec.NoProposalReason, rec.CreatedAt, rec.UpdatedAt))
		if errors.Is(err, pgx.ErrNoRows) {
			found, err = scanRecommendation(tx.QueryRow(ctx, "SELECT "+recommendationColumns+` FROM waf.ai_recommendations r
				WHERE r.org_id = $1 AND r.site_id = $2 AND r.route_id = $3 AND r.field_location = $4 AND r.field_name = $5 AND r.kind = $6 AND r.provider = $7 AND r.model = $8 AND r.state = 'open'`,
				org, rec.Key.SiteID, rec.Key.RouteID, rec.Key.Location, rec.Key.Field, rec.Key.Kind, rec.Key.Provider, rec.Key.Model))
		}
		out = found
		return err
	})
	return out, err
}

func (p *Postgres) Recommendations(ctx context.Context, org string, filter RecommendationFilter) ([]Recommendation, error) {
	out := []Recommendation{}
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+recommendationColumns+` FROM waf.ai_recommendations r
			WHERE r.org_id = $1 AND ($2 = '' OR r.state = $2)
				AND ($3 = '' OR r.seq < (SELECT c.seq FROM waf.ai_recommendations c WHERE c.org_id = $1 AND c.id = $3))
			ORDER BY r.seq DESC LIMIT $4`, org, filter.State, filter.After, unbounded(filter.Limit))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, err := scanRecommendation(rows)
			if err != nil {
				return err
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) Recommendation(ctx context.Context, org, id string) (Recommendation, error) {
	var out Recommendation
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		found, err := scanRecommendation(tx.QueryRow(ctx, "SELECT "+recommendationColumns+" FROM waf.ai_recommendations r WHERE r.org_id = $1 AND r.id = $2", org, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		out = found
		return err
	})
	return out, err
}

func (p *Postgres) DecideRecommendation(ctx context.Context, org, id string, decision Decision, entry AuditEntry, apply func(rec Recommendation) (int64, error)) (Recommendation, error) {
	var out Recommendation
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		current, err := scanRecommendation(tx.QueryRow(ctx, "SELECT "+recommendationColumns+" FROM waf.ai_recommendations r WHERE r.org_id = $1 AND r.id = $2 FOR UPDATE NOWAIT", org, id))
		var failure *pgconn.PgError
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNotFound
		case errors.As(err, &failure) && failure.Code == lockNotAvailable:
			return ErrBusy
		case err != nil:
			return err
		case current.State != RecommendationOpen:
			return ErrConflict
		}
		revision := int64(0)
		if apply != nil {
			if revision, err = apply(current); err != nil {
				return err
			}
			if entry.Summary == nil {
				entry.Summary = map[string]any{}
			}
			entry.Summary["draft_revision"] = revision
		}
		found, err := scanRecommendation(tx.QueryRow(ctx, `UPDATE waf.ai_recommendations AS r SET state = $3, decided_by = $4, decided_at = $5, decision_note = $6, draft_revision = $7, updated_at = $5
			WHERE r.org_id = $1 AND r.id = $2 RETURNING `+recommendationColumns, org, id, decision.State, decision.By, decision.At, decision.Note, revision))
		if err != nil {
			return err
		}
		out = found
		return p.audit(ctx, tx, entry)
	})
	return out, err
}

func (p *Postgres) RecommendationFeedback(ctx context.Context, org, id string, feedback Feedback, entry AuditEntry) (Recommendation, error) {
	var out Recommendation
	err := p.tx(ctx, org, func(tx pgx.Tx) error {
		encoded, err := json.Marshal(feedback)
		if err != nil {
			return err
		}
		found, err := scanRecommendation(tx.QueryRow(ctx, "UPDATE waf.ai_recommendations AS r SET feedback = $3 WHERE r.org_id = $1 AND r.id = $2 RETURNING "+recommendationColumns, org, id, encoded))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out = found
		return p.audit(ctx, tx, entry)
	})
	return out, err
}

func (p *Postgres) Audit(ctx context.Context, org string, entry AuditEntry) error {
	return p.tx(ctx, org, func(tx pgx.Tx) error {
		return p.audit(ctx, tx, entry)
	})
}

var _ Store = (*Postgres)(nil)
