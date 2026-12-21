package usage

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"wafcore/internal/usagewire"
)

const insufficientPrivilege = "42501"

var usageTables = []string{
	"usage_settings", "usage_load", "usage_streams", "usage_minutes", "usage_site_minutes", "usage_route_minutes",
	"usage_site_days", "usage_gaps", "usage_epoch_changes", "usage_conflicts",
}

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

func (f *fixture) number(org, query string, args ...any) int64 {
	f.t.Helper()
	var out int64
	ctx := context.Background()
	err := f.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, args...).Scan(&out)
	})
	if err != nil {
		f.t.Fatalf("query failed: %v", err)
	}
	return out
}

func (f *fixture) seed() time.Time {
	f.t.Helper()
	ctx := context.Background()
	now := f.base
	old := now.Truncate(Day).Add(-9*Day + 10*time.Hour)
	if _, err := f.store.UpdateRetention(ctx, f.A.org, func(current Retention) (Retention, AuditEntry, error) {
		current.MinuteDays, current.UpdatedBy, current.UpdatedAt = 7, f.actorA.UserID, now
		return current, AuditEntry{Actor: f.actorA, Action: "usage.retention_update", TargetType: "organization", TargetID: f.A.org}, nil
	}); err != nil {
		f.t.Fatalf("retention seed failed: %v", err)
	}
	f.ingest(f.A, old.Add(time.Hour), simple(newEpoch(), 1, old, 8))
	if _, err := f.store.Cleanup(ctx, now); err != nil {
		f.t.Fatalf("cleanup seed failed: %v", err)
	}
	epoch := newEpoch()
	f.ingest(f.A, now, simple(epoch, 1, now.Add(-10*time.Minute), 5), simple(epoch, 3, now.Add(-8*time.Minute), 5))
	if refused := f.ingest(f.A, now, simple(epoch, 1, now.Add(-10*time.Minute), 6)); len(refused.Conflicts) != 1 {
		f.t.Fatalf("conflict seed: %+v", refused)
	}
	return now
}

func TestPostgresRowLevelSecurityKeepsOrganisationsApart(t *testing.T) {
	f := postgresFixture(t)
	now := f.seed()
	counts := map[string]int{}
	for _, table := range usageTables {
		counts[table] = f.rows(f.A.org, table)
		if counts[table] < 1 {
			t.Fatalf("%s: the owning organisation sees no rows after the seed", table)
		}
		if foreign := f.rows(f.B.org, table); foreign != 0 {
			t.Fatalf("%s: another organisation sees %d rows", table, foreign)
		}
		if anonymous := f.rows("", table); anonymous != 0 {
			t.Fatalf("%s: a connection without an organisation sees %d rows", table, anonymous)
		}
	}
	writes := map[string][]any{
		"UPDATE waf.usage_settings SET event_days = 1":                              {},
		"UPDATE waf.usage_load SET minute_rows = 0":                                 {},
		"UPDATE waf.usage_streams SET contiguous = 0, max_seq = 0":                  {},
		"UPDATE waf.usage_minutes SET digest = digest, record = '{}'::jsonb":        {},
		"UPDATE waf.usage_site_minutes SET allowed = 0, forwarded = 0":              {},
		"UPDATE waf.usage_route_minutes SET allowed = 0":                            {},
		"UPDATE waf.usage_gaps SET closed_at = now()":                               {},
		"UPDATE waf.usage_epoch_changes SET previous_missing = 0":                   {},
		"UPDATE waf.usage_conflicts SET attempts = 99":                              {},
		"UPDATE waf.usage_site_minutes SET org_id = $1 WHERE org_id = $2":           {f.B.org, f.A.org},
		"UPDATE waf.usage_site_minutes SET allowed = 0 WHERE org_id = $1":           {f.A.org},
		"UPDATE waf.usage_minutes SET site_id = $1 WHERE org_id = $2":               {f.B.site, f.A.org},
		"UPDATE waf.usage_load SET minute_rows = minute_rows + 1 WHERE org_id = $1": {f.A.org},
	}
	for query, args := range writes {
		for _, org := range []string{f.B.org, ""} {
			if affected, code := f.exec(org, query, args...); affected != 0 || code != "" {
				t.Fatalf("%q as %q changed %d rows (state %s)", query, org, affected, code)
			}
		}
	}
	inserts := map[string][]any{
		"INSERT INTO waf.usage_settings (org_id) VALUES ($1)":                                              {f.A.org},
		"INSERT INTO waf.usage_load (org_id) VALUES ($1)":                                                  {f.A.org},
		`INSERT INTO waf.usage_site_minutes (org_id, site_id, minute) VALUES ($1, $2, $3)`:                 {f.A.org, f.A.site, now.Add(-time.Hour)},
		`INSERT INTO waf.usage_route_minutes (org_id, site_id, minute, route_id) VALUES ($1, $2, $3, 'x')`: {f.A.org, f.A.site, now.Add(-time.Hour)},
		`INSERT INTO waf.usage_streams (org_id, agent_id, epoch, site_id, first_seen, last_seen, first_minute, last_minute, head_minute)
			VALUES ($1, $2, 'ep_0000000000000000000000000Z', $3, now(), now(), now(), now(), now())`: {f.A.org, f.A.agent, f.A.site},
	}
	for query, args := range inserts {
		if _, code := f.exec(f.B.org, query, args...); code != insufficientPrivilege {
			t.Fatalf("%q as another organisation ended with state %q, expected a refusal by row-level security", query, code)
		}
	}
	for _, table := range usageTables {
		if _, code := f.exec(f.A.org, "DELETE FROM waf."+table); code != insufficientPrivilege {
			t.Fatalf("delete from %s as the owning organisation ended with state %q, the application role must not hold this right", table, code)
		}
	}
	if _, code := f.exec(f.A.org, "TRUNCATE waf.usage_minutes CASCADE"); code != insufficientPrivilege {
		t.Fatalf("truncate ended with state %q", code)
	}
	for _, org := range []string{f.A.org, f.B.org} {
		for _, query := range []string{"UPDATE waf.usage_site_days SET allowed = 0", "INSERT INTO waf.usage_site_days (org_id, site_id, day) VALUES ('" + f.A.org + "', '" + f.A.site + "', '2020-01-01')"} {
			if _, code := f.exec(org, query); code != insufficientPrivilege {
				t.Fatalf("%q ended with state %q, day summaries are written by the cleanup function only", query, code)
			}
		}
	}
	for _, table := range usageTables {
		if own := f.rows(f.A.org, table); own != counts[table] {
			t.Fatalf("%s: rows of the owning organisation after the probes: %d, before %d", table, own, counts[table])
		}
	}
	if kept := f.whole(f.A.org, now.Add(-time.Hour), now); kept.Requests() != 10 || kept.Allowed != 10 {
		t.Fatalf("ledger after the probes: %+v", kept)
	}
	if kept, _ := f.store.Retention(context.Background(), f.A.org); kept.EventDays != DefaultEventDays || kept.MinuteDays != 7 {
		t.Fatalf("retention after the probes: %+v", kept)
	}
}

func TestPostgresIngestIsOneTransaction(t *testing.T) {
	f := postgresFixture(t)
	ctx := context.Background()
	at := f.base
	epoch := newEpoch()
	good := randomMinuteFor(1, epoch, at)
	broken := simple(epoch, 2, at.Add(time.Minute), 4)
	broken.Routes[0].RouteID = strings.Repeat("r", 101)
	if _, err := f.store.Ingest(ctx, f.A.org, f.intake(f.A, at.Add(time.Hour), good, broken)); err == nil || errors.Is(err, ErrFull) || errors.Is(err, ErrSequence) {
		t.Fatalf("a record the schema refuses must fail the whole delivery in the database: %v", err)
	}
	for _, table := range usageTables {
		if left := f.rows(f.A.org, table); left != 0 {
			t.Fatalf("%s holds %d rows after a failed delivery", table, left)
		}
	}
	if got := f.ingest(f.A, at.Add(time.Hour), good, simple(epoch, 2, at.Add(time.Minute), 4), simple(epoch, 5, at.Add(time.Minute), 6)); got.Accepted != 3 {
		t.Fatalf("delivery after the failed one: %+v", got)
	}
	want := TotalsOf(good)
	want.Merge(TotalsOf(simple(epoch, 2, at.Add(time.Minute), 4)))
	want.Merge(TotalsOf(simple(epoch, 5, at.Add(time.Minute), 6)))
	checks := map[string]int64{
		"SELECT count(*) FROM waf.usage_minutes":                                                              3,
		"SELECT count(*) FROM waf.usage_site_minutes":                                                         2,
		"SELECT minute_rows FROM waf.usage_load":                                                              3,
		"SELECT sum(records)::bigint FROM waf.usage_site_minutes":                                             3,
		"SELECT sum(allowed)::bigint FROM waf.usage_site_minutes":                                             int64(want.Allowed),
		"SELECT sum(blocked_security)::bigint FROM waf.usage_site_minutes":                                    int64(want.BlockedSecurity),
		"SELECT sum(forwarded)::bigint FROM waf.usage_site_minutes":                                           int64(want.Forwarded),
		"SELECT sum(decisions)::bigint FROM waf.usage_site_minutes":                                           int64(want.Decisions),
		"SELECT sum(allowed)::bigint FROM waf.usage_route_minutes":                                            int64(want.Allowed),
		"SELECT sum(x.c)::bigint FROM (SELECT unnest(m.total_cells) AS c FROM waf.usage_site_minutes m) AS x": int64(want.Requests()),
		"SELECT sum(total_sum_ns)::bigint FROM waf.usage_site_minutes":                                        int64(want.Total.SumNS),
		"SELECT count(*) FROM waf.usage_gaps WHERE closed_at IS NULL":                                         1,
		"SELECT contiguous FROM waf.usage_streams":                                                            2,
		"SELECT max_seq FROM waf.usage_streams":                                                               5,
	}
	for query, expected := range checks {
		if got := f.number(f.A.org, query); got != expected {
			t.Fatalf("%q is %d, expected %d", query, got, expected)
		}
	}
	limited := f.intake(f.A, at.Add(time.Hour), simple(epoch, 3, at.Add(2*time.Minute), 1), simple(epoch, 4, at.Add(3*time.Minute), 1))
	limited.MaxRows = 4
	if _, err := f.store.Ingest(ctx, f.A.org, limited); !errors.Is(err, ErrFull) {
		t.Fatalf("a delivery over the row limit: %v", err)
	}
	if f.number(f.A.org, "SELECT count(*) FROM waf.usage_minutes") != 3 || f.number(f.A.org, "SELECT count(*) FROM waf.usage_gaps WHERE closed_at IS NULL AND from_seq = 3 AND to_seq = 4") != 1 || f.number(f.A.org, "SELECT count(*) FROM waf.usage_site_minutes") != 2 {
		t.Fatal("a delivery over the row limit left rows behind")
	}
}

func TestPostgresConcurrentDeliveryStoresEachRecordOnce(t *testing.T) {
	f := postgresFixture(t)
	ctx := context.Background()
	at := f.base
	epoch := newEpoch()
	batch := []usagewire.Minute{}
	for seq := uint64(1); seq <= 20; seq++ {
		batch = append(batch, randomMinuteFor(seq, epoch, at.Add(time.Duration(seq)*time.Minute)))
	}
	var want Totals
	for _, minute := range batch {
		want.Merge(TotalsOf(minute))
	}
	var group sync.WaitGroup
	failures := make(chan error, 12)
	for index := range 12 {
		group.Add(1)
		go func() {
			defer group.Done()
			part := batch
			if index%2 == 1 {
				part = batch[index:]
			}
			if _, err := f.store.Ingest(ctx, f.A.org, f.intake(f.A, at.Add(time.Hour), part...)); err != nil {
				failures <- err
			}
		}()
	}
	group.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("a concurrent delivery failed: %v", err)
	}
	if rows := f.number(f.A.org, "SELECT count(*) FROM waf.usage_minutes"); rows != 20 {
		t.Fatalf("%d stored records, expected 20", rows)
	}
	if counter := f.number(f.A.org, "SELECT minute_rows FROM waf.usage_load"); counter != 20 {
		t.Fatalf("row counter %d, expected 20", counter)
	}
	if open := f.number(f.A.org, "SELECT count(*) FROM waf.usage_gaps WHERE closed_at IS NULL"); open != 0 {
		t.Fatalf("%d open gaps after every record arrived", open)
	}
	if got := f.whole(f.A.org, at, at.Add(time.Hour)); !sameStored(got, want) {
		t.Fatalf("totals after concurrent deliveries:\n%+v\nexpected\n%+v", got, want)
	}
}

func TestPostgresCleanupFunctionsGuardTheirCallers(t *testing.T) {
	f := postgresFixture(t)
	ctx := context.Background()
	now := f.seed()
	listed := 0
	err := f.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM waf.usage_due() AS d(org) WHERE d.org = ANY($1::uuid[])", []string{f.A.org, f.B.org}).Scan(&listed)
	})
	if err != nil || listed != 2 {
		t.Fatalf("organisations listed for cleanup: %d %v", listed, err)
	}
	if inside := f.number(f.A.org, "SELECT count(*) FROM waf.usage_due()"); inside != 0 {
		t.Fatalf("an organisation context lists %d organisations for cleanup", inside)
	}
	before := map[string]int{}
	for _, table := range usageTables {
		before[table] = f.rows(f.A.org, table)
	}
	for _, org := range []string{f.A.org, f.B.org} {
		touched := f.number(org, "SELECT removed_events + folded_minutes + removed_records + folded_days + expired_days + removed_gaps + removed_streams FROM waf.usage_cleanup($1, $2::uuid)", now.Add(500*Day), f.A.org)
		if touched != 0 {
			t.Fatalf("cleanup called from an organisation context removed %d rows", touched)
		}
	}
	if purged := f.number(f.A.org, "SELECT waf.usage_purge($1::uuid)", f.A.org); purged != 0 {
		t.Fatalf("purge of an organisation that is not deleted removed %d rows", purged)
	}
	if err := f.app.System(ctx, func(tx pgx.Tx) error {
		var purged int64
		return tx.QueryRow(ctx, "SELECT waf.usage_purge($1::uuid)", f.A.org).Scan(&purged)
	}); err != nil {
		t.Fatal(err)
	}
	for _, table := range usageTables {
		if after := f.rows(f.A.org, table); after != before[table] {
			t.Fatalf("%s: %d rows after guarded calls, before %d", table, after, before[table])
		}
	}
	cells := map[string]string{
		"SELECT waf.usage_cells_add('{1,2,3}'::bigint[], '{10,20,30}'::bigint[])::text":                                        "{11,22,33}",
		"SELECT waf.usage_cells_add('{}'::bigint[], '{4,5}'::bigint[])::text":                                                  "{4,5}",
		"SELECT waf.usage_cells_add('{4,5}'::bigint[], '{}'::bigint[])::text":                                                  "{4,5}",
		"SELECT waf.usage_cells_add('{}'::bigint[], '{}'::bigint[])::text":                                                     "{}",
		"SELECT waf.usage_cells_sum(c)::text FROM (VALUES ('{1,1}'::bigint[]), ('{}'::bigint[]), ('{2,3}'::bigint[])) AS v(c)": "{3,4}",
		"SELECT coalesce(waf.usage_cells_sum(c), '{}')::text FROM (SELECT '{1}'::bigint[] AS c WHERE false) AS v":              "{}",
	}
	for query, expected := range cells {
		var got string
		err := f.app.System(ctx, func(tx pgx.Tx) error { return tx.QueryRow(ctx, query).Scan(&got) })
		if err != nil || got != expected {
			t.Fatalf("%q is %q, expected %q (%v)", query, got, expected, err)
		}
	}
}

func TestPostgresCascadesRemoveUsageData(t *testing.T) {
	f := postgresFixture(t)
	now := f.seed()
	f.ingest(f.A2, now, simple(newEpoch(), 1, now.Add(-10*time.Minute), 3))
	f.ingest(f.B, now, simple(newEpoch(), 1, now.Add(-10*time.Minute), 70))
	if affected, code := f.exec(f.A.org, "DELETE FROM waf.agents WHERE id = $1", f.A.agent); affected != 1 || code != "" {
		t.Fatalf("agent deletion: %d rows, state %q", affected, code)
	}
	for _, table := range []string{"usage_streams", "usage_minutes", "usage_gaps", "usage_epoch_changes", "usage_conflicts"} {
		if left := f.number(f.A.org, "SELECT count(*) FROM waf."+table+" WHERE agent_id = $1", f.A.agent); left != 0 {
			t.Fatalf("%s holds %d rows of a deleted agent", table, left)
		}
	}
	if kept := f.whole(f.A.org, now.Add(-time.Hour), now); kept.Requests() != 13 {
		t.Fatalf("site totals must outlive the agent that reported them: %+v", kept)
	}
	if affected, code := f.exec(f.A.org, "DELETE FROM waf.sites WHERE id = $1", f.A.site); affected != 1 || code != "" {
		t.Fatalf("site deletion: %d rows, state %q", affected, code)
	}
	for _, table := range usageTables {
		if table == "usage_settings" || table == "usage_load" {
			continue
		}
		if left := f.number(f.A.org, "SELECT count(*) FROM waf."+table+" WHERE site_id = $1", f.A.site); left != 0 {
			t.Fatalf("%s holds %d rows of a deleted site", table, left)
		}
	}
	if kept := f.whole(f.A.org, now.Add(-time.Hour), now); kept.Requests() != 3 {
		t.Fatalf("the other site after a site deletion: %+v", kept)
	}
	f.dropOrg(f.A)
	for _, table := range usageTables {
		if left := f.rows(f.A.org, table); left != 0 {
			t.Fatalf("%s holds %d rows of a deleted organisation", table, left)
		}
	}
	if theirs := f.whole(f.B.org, now.Add(-time.Hour), now); theirs.Requests() != 70 {
		t.Fatalf("another organisation after the deletions: %+v", theirs)
	}
}
