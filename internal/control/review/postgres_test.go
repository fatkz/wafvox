package review

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"wafcore/internal/aisample"
)

const insufficientPrivilege = "42501"

var aiTables = []string{"ai_settings", "ai_health", "ai_samples", "ai_budget", "ai_reservations", "ai_recommendations", "ai_connections"}

func (f *fixture) rows(org, table string) int {
	f.t.Helper()
	total := 0
	ctx := context.Background()
	err := f.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM waf."+table).Scan(&total)
	})
	if err != nil {
		f.t.Fatalf("count of %s failed: %v", table, err)
	}
	return total
}

func (f *fixture) exec(org, query string, args ...any) (int64, string) {
	f.t.Helper()
	var affected int64
	ctx := context.Background()
	err := f.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, query, args...)
		affected = tag.RowsAffected()
		return err
	})
	var failure *pgconn.PgError
	if errors.As(err, &failure) {
		return affected, failure.Code
	}
	if err != nil {
		f.t.Fatalf("statement failed outside the database: %v", err)
	}
	return affected, ""
}

func (f *fixture) seed() (Review, string, Recommendation) {
	f.t.Helper()
	ctx := context.Background()
	_, err := f.store.UpdateSettings(ctx, f.orgA, func(current Settings) (Settings, AuditEntry, error) {
		current.TrafficReview, current.UpdatedBy, current.UpdatedAt = true, f.actorA.UserID, f.base
		return current, AuditEntry{Actor: f.actorA, Action: "ai.settings_update", TargetType: "organization", TargetID: f.orgA}, nil
	})
	if err != nil {
		f.t.Fatalf("settings seed failed: %v", err)
	}
	if err := f.store.SetHealth(ctx, f.orgA, Health{LastErrorClass: "unavailable", LastErrorAt: f.base}); err != nil {
		f.t.Fatalf("health seed failed: %v", err)
	}
	if _, err := f.store.SaveConnection(ctx, f.orgA, ProviderCompatible, func(Connection, bool) (Connection, AuditEntry, error) {
		return Connection{
			Address: "https://models.example.net/v1", DecisionModel: "judge-small", DraftModel: "judge-small",
			SealedKey: bytes.Repeat([]byte{0x5a}, 48), KeyUpdatedAt: f.base, KeyUpdatedBy: f.actorA.UserID, UpdatedAt: f.base, UpdatedBy: f.actorA.UserID,
		}, AuditEntry{}, nil
	}); err != nil {
		f.t.Fatalf("connection seed failed: %v", err)
	}
	review := f.reviewed(f.orgA, f.siteA, f.agentA, f.base, 0.1)
	reservation, err := f.store.Reserve(ctx, f.orgA, monthKey(f.base), 1000, 5000, f.base, time.Hour)
	if err != nil {
		f.t.Fatalf("budget seed failed: %v", err)
	}
	rec, err := f.store.UpsertOpenRecommendation(ctx, f.orgA, f.recommendation(KindRuleMayBeTooStrict))
	if err != nil {
		f.t.Fatalf("recommendation seed failed: %v", err)
	}
	return review, reservation, rec
}

func TestPostgresRowLevelSecurityKeepsOrganisationsApart(t *testing.T) {
	f := postgresFixture(t)
	review, reservation, rec := f.seed()
	for _, table := range aiTables {
		if own := f.rows(f.orgA, table); own != 1 {
			t.Fatalf("%s: the owning organisation sees %d rows", table, own)
		}
		if foreign := f.rows(f.orgB, table); foreign != 0 {
			t.Fatalf("%s: another organisation sees %d rows", table, foreign)
		}
		if anonymous := f.rows("", table); anonymous != 0 {
			t.Fatalf("%s: a connection without an organisation sees %d rows", table, anonymous)
		}
	}
	writes := map[string][]any{
		"UPDATE waf.ai_settings SET traffic_review = false WHERE org_id = $1":          {f.orgA},
		"UPDATE waf.ai_health SET halted = true WHERE org_id = $1":                     {f.orgA},
		"UPDATE waf.ai_samples SET state = 'failed' WHERE id = $1":                     {review.ID},
		"UPDATE waf.ai_budget SET spent_nano = 0, unreconciled_nano = 0":               {},
		"DELETE FROM waf.ai_reservations WHERE id = $1::uuid":                          {reservation},
		"UPDATE waf.ai_recommendations SET state = 'approved', decided_at = now()":     {},
		"UPDATE waf.ai_recommendations SET feedback = '{}'::jsonb WHERE id = $1":       {rec.ID},
		"UPDATE waf.ai_samples SET org_id = $1 WHERE org_id = $2":                      {f.orgB, f.orgA},
		"UPDATE waf.ai_reservations SET expired = true, amount_nano = amount_nano * 9": {},
		"UPDATE waf.ai_connections SET address = 'https://elsewhere.example.net/v1'":   {},
		"UPDATE waf.ai_connections SET sealed_key = NULL, key_updated_at = NULL":       {},
		"DELETE FROM waf.ai_connections":                                               {},
	}
	for query, args := range writes {
		for _, org := range []string{f.orgB, ""} {
			if affected, code := f.exec(org, query, args...); affected != 0 || code != "" {
				t.Fatalf("%q as %q changed %d rows (state %s)", query, org, affected, code)
			}
		}
	}
	inserts := map[string][]any{
		"INSERT INTO waf.ai_health (org_id) VALUES ($1)":                        {f.orgA},
		`INSERT INTO waf.ai_settings (org_id, limits) VALUES ($1, '{}'::jsonb)`: {f.orgA},
		"INSERT INTO waf.ai_budget (org_id, month) VALUES ($1, '2031-01')":      {f.orgA},
		`INSERT INTO waf.ai_connections (org_id, kind, sealed_key, key_updated_at, updated_at) VALUES ($1, 'celeris', decode(repeat('5a', 40), 'hex'), now(), now())`: {f.orgA},
		"INSERT INTO waf.ai_reservations (org_id, month, amount_nano, expires_at) VALUES ($1, $2, 1, now())":                                                          {f.orgA, monthKey(f.base)},
		`INSERT INTO waf.ai_samples (org_id, id, site_id, agent_id, received_at, sample, sample_trigger, route_id, field_location, field_name)
			VALUES ($1, 'smp_0000000000000000000000000Z', $2, $3, now(), '{}'::jsonb, 'random', 'x', 'query', 'q')`: {f.orgA, f.siteA, f.agentA},
	}
	for query, args := range inserts {
		if _, code := f.exec(f.orgB, query, args...); code != insufficientPrivilege {
			t.Fatalf("%q as another organisation ended with state %q, expected a refusal by row-level security", query, code)
		}
	}
	for _, query := range []string{"DELETE FROM waf.ai_samples", "DELETE FROM waf.ai_recommendations", "DELETE FROM waf.ai_budget", "DELETE FROM waf.ai_settings", "TRUNCATE waf.ai_samples"} {
		if _, code := f.exec(f.orgA, query); code != insufficientPrivilege {
			t.Fatalf("%q as the owning organisation ended with state %q, the application role must not hold this right", query, code)
		}
	}
	for _, table := range aiTables {
		if own := f.rows(f.orgA, table); own != 1 {
			t.Fatalf("%s: rows of the owning organisation after the probes: %d", table, own)
		}
	}
	ctx := context.Background()
	if kept := f.listed(f.orgA, ReviewFilter{}); len(kept) != 1 || kept[0].State != StateReviewed {
		t.Fatalf("review after the probes: %+v", kept)
	}
	if still, err := f.store.Recommendation(ctx, f.orgA, rec.ID); err != nil || still.State != RecommendationOpen || still.Feedback != nil {
		t.Fatalf("recommendation after the probes: %+v %v", still, err)
	}
	if settings, _ := f.store.Settings(ctx, f.orgA); !settings.TrafficReview {
		t.Fatalf("settings after the probes: %+v", settings)
	}
	if budget, _ := f.store.Budget(ctx, f.orgA, monthKey(f.base), f.base); budget.ReservedNanoUSD != 1000 || budget.SpentNanoUSD != 0 {
		t.Fatalf("budget after the probes: %+v", budget)
	}
	if kept, found, _ := f.store.Connection(ctx, f.orgA, ProviderCompatible); !found || kept.Address != "https://models.example.net/v1" || len(kept.SealedKey) != 48 {
		t.Fatalf("connection after the probes: %+v", kept)
	}
}

func TestPostgresClaimSkipsRowsLockedByAnotherWorker(t *testing.T) {
	f := postgresFixture(t)
	first, second := f.sample(), f.sample()
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base, first)
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base.Add(time.Second), second)
	ctx := context.Background()
	now := f.base.Add(time.Minute)
	held, released := make(chan string, 1), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- f.app.System(ctx, func(tx pgx.Tx) error {
			org, id := "", ""
			if err := tx.QueryRow(ctx, "SELECT org_id::text, id FROM waf.ai_claim($1, '1 minute')", now).Scan(&org, &id); err != nil {
				held <- ""
				return err
			}
			held <- id
			<-released
			return errors.New("the worker vanished before it committed")
		})
	}()
	if id := <-held; id != first.ID {
		close(released)
		t.Fatalf("the open transaction claimed %q, expected the oldest sample: %v", id, <-done)
	}
	other := f.claim(now, time.Minute)
	close(released)
	if err := <-done; err == nil {
		t.Fatal("the open transaction was expected to roll back")
	}
	if other == nil || other.ID != second.ID {
		t.Fatalf("a second worker must skip the locked row and take the next one: %+v", other)
	}
	back := f.claim(now, time.Minute)
	if back == nil || back.ID != first.ID || back.Attempts != 1 {
		t.Fatalf("a claim that was rolled back must leave the sample queued and uncounted: %+v", back)
	}
	if none := f.claim(now, time.Minute); none != nil {
		t.Fatalf("nothing was left to claim: %+v", none)
	}
}

func TestPostgresCleanupRemovesOnlyOldFinishedRows(t *testing.T) {
	f := postgresFixture(t)
	ctx := context.Background()
	wall := time.Now().UTC().Truncate(time.Second)
	if err := f.store.SetHealth(ctx, f.orgA, Health{PausedUntil: wall.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	later := wall.Add(2 * time.Hour)
	past := time.Date(1990, 3, 1, 10, 0, 0, 0, time.UTC)
	finished := func(at time.Time) aisample.Sample {
		sample := f.sample(func(s *aisample.Sample) { s.At = at })
		f.enqueue(f.orgA, f.siteA, f.agentA, at, sample)
		job := f.claim(later, time.Minute)
		if job == nil || job.ID != sample.ID {
			t.Fatalf("the fresh sample was not claimed: %+v", job)
		}
		if err := f.store.Finish(ctx, f.orgA, sample.ID, Outcome{State: StateReviewed, Scores: map[string]float64{"contradicts_field_use": 0.1}, Provider: "local", Model: "local-rules-0", FinishedAt: at}); err != nil {
			t.Fatalf("finish failed: %v", err)
		}
		return sample
	}
	old := finished(past)
	recent := finished(past.Add(39 * 24 * time.Hour))
	waiting := f.sample(func(s *aisample.Sample) { s.At = past })
	f.enqueue(f.orgA, f.siteA, f.agentA, past.Add(time.Minute), waiting)
	now := past.Add(40 * 24 * time.Hour)
	month := monthKey(now)
	if _, err := f.store.Reserve(ctx, f.orgA, month, 1000, 9000, past, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Reserve(ctx, f.orgA, month, 500, 9000, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if budget, err := f.store.Budget(ctx, f.orgA, month, now); err != nil || budget.UnreconciledNanoUSD != 1000 || budget.ReservedNanoUSD != 500 {
		t.Fatalf("budget before the cleanup: %+v %v", budget, err)
	}
	var removed int64
	err := f.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.ai_cleanup($1, '30 days')", now).Scan(&removed)
	})
	if err != nil || removed < 1 {
		t.Fatalf("cleanup removed %d rows, the old finished review must be among them: %v", removed, err)
	}
	left := identifiers(f.listed(f.orgA, ReviewFilter{}))
	if len(left) != 2 || left[0] != waiting.ID || left[1] != recent.ID {
		t.Fatalf("after the cleanup only the old finished review %s may be gone: %v", old.ID, left)
	}
	if f.rows(f.orgA, "ai_reservations") != 1 {
		t.Fatalf("the expired reservation must be removed and the active one kept: %d rows", f.rows(f.orgA, "ai_reservations"))
	}
	if budget, err := f.store.Budget(ctx, f.orgA, month, now); err != nil || budget.UnreconciledNanoUSD != 1000 || budget.ReservedNanoUSD != 500 {
		t.Fatalf("the held amount must survive the cleanup: %+v %v", budget, err)
	}
	if again := f.claim(later, time.Minute); again == nil || again.ID != waiting.ID {
		t.Fatalf("a queued sample must survive the cleanup whatever its age: %+v", again)
	}
}
