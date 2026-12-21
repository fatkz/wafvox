package usage

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/ids"
	"wafcore/internal/usagewire"
)

type place struct {
	org, site, env, agent string
}

type fixture struct {
	t        *testing.T
	store    Store
	base     time.Time
	A        place
	A2       place
	B        place
	actorA   *core.Actor
	actorB   *core.Actor
	app      *core.App
	event    func(p place, origin, action string, at time.Time)
	reason   func(p place, action, reason string, at time.Time)
	beat     func(p place, active bool, at time.Time)
	dropSite func(p place)
	dropOrg  func(p place)
	audits   func(org string) int
}

func memoryFixture(t *testing.T) *fixture {
	store := NewMemory()
	f := &fixture{
		t: t, store: store, base: time.Date(2027, 3, 10, 10, 0, 0, 0, time.UTC),
		A: place{orgA, siteOne, envOne, agent1}, A2: place{orgA, siteTwo, envTwo, agent2}, B: place{orgB, siteOne, envOne, agent1},
		actorA: member(orgA, core.RoleOwner), actorB: member(orgB, core.RoleOwner),
	}
	for _, p := range []place{f.A, f.A2, f.B} {
		store.AddSite(p.org, p.site, p.env)
		store.SetAgent(p.org, p.agent, p.site, true, time.Time{})
	}
	f.event = func(p place, origin, action string, at time.Time) { store.AddEvent(p.org, p.site, origin, action, at) }
	f.reason = func(p place, action, reason string, at time.Time) {
		store.AddReason(p.org, p.site, "security", action, reason, at)
	}
	f.beat = func(p place, active bool, at time.Time) { store.SetAgent(p.org, p.agent, p.site, active, at) }
	f.dropSite = func(p place) { store.RemoveSite(p.org, p.site) }
	f.dropOrg = func(p place) { store.RemoveOrganisation(p.org) }
	f.audits = func(org string) int { return len(store.AuditTrail(org)) }
	return f
}

type scopedCleanup struct {
	*Postgres
	orgs []string
}

func (s scopedCleanup) Cleanup(ctx context.Context, now time.Time) (CleanupResult, error) {
	return s.Postgres.CleanupOrganisations(ctx, now, s.orgs)
}

func postgresFixture(t *testing.T) *fixture {
	t.Helper()
	app, clock := coretest.New(t)
	one, two := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	placeA, placeA2, placeB := coretest.NewSite(t, app, one, "shop.example.com"), coretest.NewSite(t, app, one, "shop.example.com"), coretest.NewSite(t, app, two, "shop.example.com")
	agentA, agentA2, agentB := coretest.NewAgent(t, app, one, placeA), coretest.NewAgent(t, app, one, placeA2), coretest.NewAgent(t, app, two, placeB)
	f := &fixture{
		t: t, store: scopedCleanup{Postgres: NewPostgres(app), orgs: []string{one.OrgID, two.OrgID}}, base: clock.Now().Truncate(time.Hour).Add(-time.Hour), app: app,
		A:      place{one.OrgID, placeA.SiteID, placeA.EnvironmentID, agentA.AgentID},
		A2:     place{one.OrgID, placeA2.SiteID, placeA2.EnvironmentID, agentA2.AgentID},
		B:      place{two.OrgID, placeB.SiteID, placeB.EnvironmentID, agentB.AgentID},
		actorA: &core.Actor{Kind: "user", UserID: one.UserID, OrgID: one.OrgID, Role: core.RoleOwner},
		actorB: &core.Actor{Kind: "user", UserID: two.UserID, OrgID: two.OrgID, Role: core.RoleOwner},
	}
	ctx := context.Background()
	run := func(org, user, query string, args ...any) {
		t.Helper()
		err := app.Tx(ctx, org, user, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, query, args...)
			return err
		})
		if err != nil {
			t.Fatalf("fixture statement failed: %v", err)
		}
	}
	record := func(p place, origin, action, reason string, at time.Time) {
		run(p.org, "", `INSERT INTO waf.events (org_id, environment_id, site_id, agent_id, request_id, decision_id, route_id, policy_version, mode, action, would_action, origin, severity, reason_code, http_status, at)
			VALUES ($1, $2, $3, $4, $5, $6, 'checkout-v1', 'rev-1', 'enforce', $7, 'block', $8, 'HIGH', $9, 403, $10)`,
			p.org, p.env, p.site, p.agent, ids.New("req_"), ids.New("dec_"), action, origin, reason, at)
	}
	f.event = func(p place, origin, action string, at time.Time) { record(p, origin, action, "TEST_REASON", at) }
	f.reason = func(p place, action, reason string, at time.Time) { record(p, "security", action, reason, at) }
	f.beat = func(p place, active bool, at time.Time) {
		status := "active"
		if !active {
			status = "revoked"
		}
		var seen *time.Time
		if !at.IsZero() {
			seen = &at
		}
		run(p.org, "", "UPDATE waf.agents SET last_seen_at = $1, status = $2 WHERE id = $3", seen, status, p.agent)
	}
	f.dropSite = func(p place) { run(p.org, "", "DELETE FROM waf.sites WHERE id = $1", p.site) }
	owners := map[string]string{one.OrgID: one.UserID, two.OrgID: two.UserID}
	f.dropOrg = func(p place) {
		err := app.Tx(ctx, p.org, owners[p.org], func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT waf.org_offboard($1)", app.Now()); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "SELECT waf.usage_purge($1::uuid)", p.org)
			return err
		})
		if err != nil {
			t.Fatalf("organisation could not be offboarded: %v", err)
		}
	}
	f.audits = func(org string) int {
		total := 0
		err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM waf.audit_log WHERE action LIKE 'usage.%'").Scan(&total)
		})
		if err != nil {
			t.Fatalf("audit records could not be counted: %v", err)
		}
		return total
	}
	return f
}

func (f *fixture) intake(p place, now time.Time, minutes ...usagewire.Minute) Intake {
	return Intake{AgentID: p.agent, SiteID: p.site, EnvironmentID: p.env, Minutes: minutes, Now: now, MaxRows: 1_000_000, MaxGaps: MaxReplyGaps}
}

func (f *fixture) ingest(p place, now time.Time, minutes ...usagewire.Minute) IngestResult {
	f.t.Helper()
	result, err := f.store.Ingest(context.Background(), p.org, f.intake(p, now, minutes...))
	if err != nil {
		f.t.Fatalf("ingest failed: %v", err)
	}
	return result
}

func (f *fixture) totals(org string, query Query) []Bucket {
	f.t.Helper()
	out, err := f.store.Totals(context.Background(), org, query)
	if err != nil {
		f.t.Fatalf("totals failed: %v", err)
	}
	return out
}

func (f *fixture) whole(org string, from, to time.Time) Totals {
	f.t.Helper()
	found := f.totals(org, Query{From: from, To: to, Days: true})
	if len(found) == 0 {
		return Totals{}
	}
	if len(found) != 1 || !found[0].Start.Equal(from) || found[0].SiteID != "" {
		f.t.Fatalf("a query without a step returns one bucket that starts with the range: %+v", found)
	}
	return found[0].Totals
}

func (f *fixture) streams(org string, scope Scope) []Stream {
	f.t.Helper()
	out, err := f.store.Streams(context.Background(), org, scope)
	if err != nil {
		f.t.Fatalf("streams failed: %v", err)
	}
	return out
}

func (f *fixture) openGaps(org string, scope Scope) []GapRecord {
	f.t.Helper()
	out, err := f.store.Gaps(context.Background(), org, scope)
	if err != nil {
		f.t.Fatalf("gaps failed: %v", err)
	}
	return out
}

func sameStored(left, right Totals) bool {
	normal := func(t Totals) Totals {
		for _, latency := range []*Latency{&t.Engine, &t.Total, &t.Upstream} {
			if latency.Count() == 0 {
				latency.Cells = nil
			}
		}
		return t
	}
	return reflect.DeepEqual(normal(left), normal(right))
}

func suiteIngest(t *testing.T, f *fixture) {
	ctx := context.Background()
	epoch := newEpoch()
	at := f.base
	batch := []usagewire.Minute{randomMinuteFor(1, epoch, at), randomMinuteFor(2, epoch, at.Add(time.Minute)), randomMinuteFor(3, epoch, at.Add(2*time.Minute))}
	var want Totals
	for _, minute := range batch {
		want.Merge(TotalsOf(minute))
	}
	shuffled := []usagewire.Minute{batch[2], batch[0], batch[1]}
	first := f.ingest(f.A, at.Add(5*time.Minute), shuffled...)
	if first.Accepted != 3 || first.Duplicates != 0 || len(first.Conflicts) != 0 || len(first.Gaps) != 0 || first.EpochChanges != 0 {
		t.Fatalf("first delivery: %+v", first)
	}
	if got := f.whole(f.A.org, at, at.Add(time.Hour)); !sameStored(got, want) {
		t.Fatalf("totals after the first delivery:\n%+v\nexpected\n%+v", got, want)
	}
	second := f.ingest(f.A, at.Add(9*time.Minute), batch...)
	if second.Accepted != 0 || second.Duplicates != 3 || len(second.Conflicts) != 0 {
		t.Fatalf("second delivery: %+v", second)
	}
	reordered := batch[0]
	reordered.Routes = []usagewire.Route{batch[0].Routes[1], batch[0].Routes[0]}
	if again := f.ingest(f.A, at.Add(9*time.Minute), reordered); again.Duplicates != 1 {
		t.Fatalf("the same record with its routes in another order is the same record: %+v", again)
	}
	if got := f.whole(f.A.org, at, at.Add(time.Hour)); !sameStored(got, want) {
		t.Fatalf("totals changed by a repeated delivery: %+v", got)
	}
	streams := f.streams(f.A.org, Scope{})
	if len(streams) != 1 || streams[0].Records != 3 || streams[0].Contiguous != 3 || streams[0].MaxSeq != 3 || !streams[0].LastSeen.Equal(at.Add(5*time.Minute)) || !streams[0].FirstSeen.Equal(at.Add(5*time.Minute)) {
		t.Fatalf("a repeated delivery must leave the stream untouched: %+v", streams)
	}
	if !streams[0].FirstMinute.Equal(at) || !streams[0].LastMinute.Equal(at.Add(2*time.Minute)) || streams[0].SiteID != f.A.site || streams[0].AgentID != f.A.agent || streams[0].EnvironmentID != f.A.env {
		t.Fatalf("stream description: %+v", streams[0])
	}

	changed := randomMinuteFor(2, epoch, at.Add(time.Minute))
	changed.Totals.Allowed++
	changed.Routes[0].Allowed++
	changed.Total.Cells[2]++
	refused := f.ingest(f.A, at.Add(10*time.Minute), changed, randomMinuteFor(4, epoch, at.Add(3*time.Minute)))
	if refused.Accepted != 0 || refused.Duplicates != 0 || !reflect.DeepEqual(refused.Conflicts, []RecordKey{{Epoch: epoch, Seq: 2}}) {
		t.Fatalf("a batch with a conflicting record: %+v", refused)
	}
	f.ingest(f.A, at.Add(12*time.Minute), changed)
	conflicts, err := f.store.Conflicts(ctx, f.A.org, Scope{})
	if err != nil || len(conflicts) != 1 || conflicts[0].Seq != 2 || conflicts[0].Epoch != epoch || conflicts[0].Attempts != 2 || !conflicts[0].FirstAt.Equal(at.Add(10*time.Minute)) || !conflicts[0].LastAt.Equal(at.Add(12*time.Minute)) || !conflicts[0].Minute.Equal(at.Add(time.Minute)) || conflicts[0].AgentID != f.A.agent || conflicts[0].SiteID != f.A.site {
		t.Fatalf("conflict record: %+v %v", conflicts, err)
	}
	if recent, _ := f.store.Conflicts(ctx, f.A.org, Scope{Since: at.Add(13 * time.Minute)}); len(recent) != 0 {
		t.Fatalf("conflicts since a later moment: %+v", recent)
	}
	if inside, _ := f.store.Conflicts(ctx, f.A.org, Scope{Site: f.A.site, From: at, To: at.Add(2 * time.Minute)}); len(inside) != 1 {
		t.Fatalf("conflicts of a minute range: %+v", inside)
	}
	if outside, _ := f.store.Conflicts(ctx, f.A.org, Scope{From: at.Add(2 * time.Minute), To: at.Add(9 * time.Minute)}); len(outside) != 0 {
		t.Fatalf("conflicts outside a minute range: %+v", outside)
	}
	if got := f.whole(f.A.org, at, at.Add(time.Hour)); !sameStored(got, want) || len(f.streams(f.A.org, Scope{})) != 1 || f.streams(f.A.org, Scope{})[0].MaxSeq != 3 {
		t.Fatalf("a refused batch reached the ledger: %+v", got)
	}

	_, err = f.store.Ingest(ctx, f.A.org, f.intake(f.A, at.Add(13*time.Minute), simple(epoch, 4, at.Add(3*time.Minute), 1), simple(epoch, 5+MaxSeqJump, at.Add(4*time.Minute), 1)))
	if !errors.Is(err, ErrSequence) {
		t.Fatalf("a sequence number far ahead: %v", err)
	}
	limited := f.intake(f.A, at.Add(13*time.Minute), simple(epoch, 4, at.Add(3*time.Minute), 1), simple(epoch, 5, at.Add(4*time.Minute), 1))
	limited.MaxRows = 4
	if _, err = f.store.Ingest(ctx, f.A.org, limited); !errors.Is(err, ErrFull) {
		t.Fatalf("a batch over the row limit: %v", err)
	}
	if got := f.whole(f.A.org, at, at.Add(time.Hour)); !sameStored(got, want) || f.streams(f.A.org, Scope{})[0].MaxSeq != 3 {
		t.Fatalf("refused batches left records behind: %+v", got)
	}
	limited.Minutes = limited.Minutes[:1]
	if ok, err := f.store.Ingest(ctx, f.A.org, limited); err != nil || ok.Accepted != 1 {
		t.Fatalf("the last free row: %+v %v", ok, err)
	}
	limited.Minutes = batch
	if known, err := f.store.Ingest(ctx, f.A.org, limited); err != nil || known.Duplicates != 3 {
		t.Fatalf("known records at the row limit: %+v %v", known, err)
	}
}

func suiteGaps(t *testing.T, f *fixture) {
	epoch := newEpoch()
	at := f.base
	minute := func(seq uint64) time.Time { return at.Add(time.Duration(seq) * time.Minute) }
	opened := at.Add(30 * time.Minute)
	first := f.ingest(f.A, opened, simple(epoch, 6, minute(6), 1), simple(epoch, 1, minute(1), 1), simple(epoch, 4, minute(4), 1))
	if !reflect.DeepEqual(first.Gaps, []usagewire.Gap{{Epoch: epoch, From: 2, To: 3}, {Epoch: epoch, From: 5, To: 5}}) {
		t.Fatalf("gaps after 1, 4, 6: %+v", first.Gaps)
	}
	stream := f.streams(f.A.org, Scope{})[0]
	if stream.Contiguous != 1 || stream.MaxSeq != 6 || stream.Missing != 3 || stream.OpenGaps != 2 || stream.Records != 3 {
		t.Fatalf("stream with gaps: %+v", stream)
	}
	gaps := f.openGaps(f.A.org, Scope{})
	if len(gaps) != 2 || gaps[0].From != 2 || gaps[0].To != 3 || !gaps[0].After.Equal(minute(1)) || !gaps[0].Before.Equal(minute(4)) || !gaps[0].OpenedAt.Equal(opened) || gaps[0].Missing() != 2 || gaps[0].AgentID != f.A.agent || gaps[0].SiteID != f.A.site {
		t.Fatalf("gap records: %+v", gaps)
	}
	if !gaps[1].After.Equal(minute(4)) || !gaps[1].Before.Equal(minute(6)) {
		t.Fatalf("second gap: %+v", gaps[1])
	}
	for name, check := range map[string]struct {
		scope Scope
		want  int
	}{
		"range before the gaps":        {Scope{From: at.Add(-time.Hour), To: minute(1)}, 0},
		"range that ends in the first": {Scope{From: at, To: minute(2)}, 1},
		"range between":                {Scope{From: minute(4), To: minute(5)}, 2},
		"range from the last minute":   {Scope{From: minute(6), To: minute(9)}, 1},
		"range after the gaps":         {Scope{From: minute(7), To: minute(9)}, 0},
		"other site":                   {Scope{Site: f.A2.site}, 0},
		"own site":                     {Scope{Site: f.A.site}, 2},
		"own environment":              {Scope{Environment: f.A.env}, 2},
		"other environment":            {Scope{Environment: f.A2.env}, 0},
		"own agent":                    {Scope{Agent: f.A.agent}, 2},
		"other agent":                  {Scope{Agent: f.A2.agent}, 0},
		"limit":                        {Scope{Limit: 1}, 1},
	} {
		if got := f.openGaps(f.A.org, check.scope); len(got) != check.want {
			t.Fatalf("%s: %d gaps, expected %d", name, len(got), check.want)
		}
	}
	second := f.ingest(f.A, opened.Add(time.Hour), simple(epoch, 3, minute(3), 1))
	if !reflect.DeepEqual(second.Gaps, []usagewire.Gap{{Epoch: epoch, From: 2, To: 2}, {Epoch: epoch, From: 5, To: 5}}) {
		t.Fatalf("gaps after the late record 3: %+v", second.Gaps)
	}
	gaps = f.openGaps(f.A.org, Scope{})
	if len(gaps) != 2 || gaps[0].From != 2 || gaps[0].To != 2 || !gaps[0].OpenedAt.Equal(opened) || !gaps[0].After.Equal(minute(1)) || !gaps[0].Before.Equal(minute(3)) {
		t.Fatalf("a gap filled in part keeps its age and narrows its minutes: %+v", gaps)
	}
	middle := newEpoch()
	f.ingest(f.A2, opened, simple(middle, 1, minute(1), 1), simple(middle, 9, minute(9), 1))
	split := f.ingest(f.A2, opened.Add(time.Minute), simple(middle, 5, minute(5), 1))
	if !reflect.DeepEqual(split.Gaps, []usagewire.Gap{{Epoch: middle, From: 2, To: 4}, {Epoch: middle, From: 6, To: 8}}) {
		t.Fatalf("a record in the middle of a gap splits it: %+v", split.Gaps)
	}
	if pieces := f.openGaps(f.A.org, Scope{Agent: f.A2.agent}); len(pieces) != 2 || !pieces[0].Before.Equal(minute(5)) || !pieces[1].After.Equal(minute(5)) || !pieces[1].OpenedAt.Equal(opened) {
		t.Fatalf("pieces of a split gap: %+v", pieces)
	}
	bounded := f.intake(f.A2, opened.Add(2*time.Minute), simple(middle, 3, minute(3), 1), simple(middle, 7, minute(7), 1))
	bounded.MaxGaps = 3
	reply, err := f.store.Ingest(context.Background(), f.A2.org, bounded)
	if err != nil || !reflect.DeepEqual(reply.Gaps, []usagewire.Gap{{Epoch: middle, From: 2, To: 2}, {Epoch: middle, From: 4, To: 4}, {Epoch: middle, From: 6, To: 6}}) {
		t.Fatalf("a bounded gap list holds the lowest ranges: %+v %v", reply.Gaps, err)
	}
	third := f.ingest(f.A, opened.Add(2*time.Hour), simple(epoch, 5, minute(5), 1), simple(epoch, 2, minute(2), 1))
	if third.Accepted != 2 || len(third.Gaps) != 0 {
		t.Fatalf("all gaps of the first stream were filled: %+v", third)
	}
	stream = f.streams(f.A.org, Scope{Agent: f.A.agent})[0]
	if stream.Contiguous != 6 || stream.Missing != 0 || stream.OpenGaps != 0 || stream.Records != 6 {
		t.Fatalf("stream after its gaps closed: %+v", stream)
	}
	if left := f.openGaps(f.A.org, Scope{Agent: f.A.agent}); len(left) != 0 {
		t.Fatalf("closed gaps are still listed as open: %+v", left)
	}
	if got := f.whole(f.A.org, at, at.Add(time.Hour)); got.Requests() != 11 || got.Records != 11 {
		t.Fatalf("totals after late deliveries: %+v", got)
	}
}

func suiteEpochs(t *testing.T, f *fixture) {
	ctx := context.Background()
	at := f.base
	one, two, three := newEpoch(), newEpoch(), newEpoch()
	f.ingest(f.A, at.Add(10*time.Minute), simple(one, 1, at, 1), simple(one, 2, at.Add(time.Minute), 1), simple(one, 4, at.Add(3*time.Minute), 1))
	started := f.ingest(f.A, at.Add(20*time.Minute), simple(two, 1, at.Add(15*time.Minute), 1), simple(two, 2, at.Add(16*time.Minute), 1))
	if started.EpochChanges != 1 || started.Accepted != 2 || len(started.Gaps) != 0 {
		t.Fatalf("first records of a new epoch: %+v", started)
	}
	if more := f.ingest(f.A, at.Add(21*time.Minute), simple(two, 3, at.Add(17*time.Minute), 1)); more.EpochChanges != 0 {
		t.Fatalf("later records of a known epoch: %+v", more)
	}
	if late := f.ingest(f.A, at.Add(22*time.Minute), simple(one, 5, at.Add(4*time.Minute), 1)); late.EpochChanges != 0 || len(late.Gaps) != 1 {
		t.Fatalf("a late record of the old epoch: %+v", late)
	}
	changes, err := f.store.EpochChanges(ctx, f.A.org, Scope{})
	if err != nil || len(changes) != 1 {
		t.Fatalf("epoch changes: %+v %v", changes, err)
	}
	change := changes[0]
	if change.PreviousEpoch != one || change.Epoch != two || change.PreviousContiguous != 2 || change.PreviousMaxSeq != 4 || change.PreviousMissing != 1 || change.AgentID != f.A.agent || change.SiteID != f.A.site {
		t.Fatalf("epoch change: %+v", change)
	}
	if !change.PreviousLastMinute.Equal(at.Add(3*time.Minute)) || !change.FirstMinute.Equal(at.Add(15*time.Minute)) || !change.DetectedAt.Equal(at.Add(20*time.Minute)) {
		t.Fatalf("epoch change times: %+v", change)
	}
	f.ingest(f.A, at.Add(30*time.Minute), simple(three, 1, at.Add(25*time.Minute), 1))
	changes, _ = f.store.EpochChanges(ctx, f.A.org, Scope{})
	if len(changes) != 2 || changes[0].Epoch != three || changes[0].PreviousEpoch != one || changes[0].PreviousMissing != 1 {
		t.Fatalf("the previous epoch is the one that was written last, newest change first: %+v", changes)
	}
	for name, check := range map[string]struct {
		scope Scope
		want  int
	}{
		"range before both":      {Scope{From: at.Add(-time.Hour), To: at.Add(3 * time.Minute)}, 0},
		"range inside the first": {Scope{From: at.Add(5 * time.Minute), To: at.Add(6 * time.Minute)}, 2},
		"range after the first":  {Scope{From: at.Add(20 * time.Minute), To: at.Add(21 * time.Minute)}, 1},
		"range after both":       {Scope{From: at.Add(26 * time.Minute), To: at.Add(time.Hour)}, 0},
		"other site":             {Scope{Site: f.A2.site}, 0},
		"other agent":            {Scope{Agent: f.A2.agent}, 0},
		"own agent and site":     {Scope{Agent: f.A.agent, Site: f.A.site, Environment: f.A.env}, 2},
		"limit":                  {Scope{Limit: 1}, 1},
	} {
		if got, err := f.store.EpochChanges(ctx, f.A.org, check.scope); err != nil || len(got) != check.want {
			t.Fatalf("%s: %d changes, expected %d (%v)", name, len(got), check.want, err)
		}
	}
	if streams := f.streams(f.A.org, Scope{}); len(streams) != 3 || streams[0].Epoch != three {
		t.Fatalf("streams, last written first: %+v", streams)
	}
	if other, _ := f.store.EpochChanges(ctx, f.B.org, Scope{}); len(other) != 0 {
		t.Fatalf("epoch changes of another organisation: %+v", other)
	}
}

func suiteTotals(t *testing.T, f *fixture) {
	ctx := context.Background()
	at := f.base
	now := at.Add(3 * time.Hour)
	epochA, epochA2, epochB := newEpoch(), newEpoch(), newEpoch()
	a1, a2, a3 := randomMinuteFor(1, epochA, at), randomMinuteFor(2, epochA, at.Add(time.Minute)), randomMinuteFor(3, epochA, at.Add(61*time.Minute))
	b1, b2 := randomMinuteFor(4, epochA2, at), randomMinuteFor(5, epochA2, at.Add(61*time.Minute))
	f.ingest(f.A, now, a1, a2, a3)
	f.ingest(f.A2, now, b1, b2)
	f.ingest(f.B, now, randomMinuteFor(9, epochB, at))
	sum := func(minutes ...usagewire.Minute) Totals {
		var out Totals
		for _, minute := range minutes {
			out.Merge(TotalsOf(minute))
		}
		return out
	}
	expect := func(name string, query Query, want []Bucket) {
		t.Helper()
		got := f.totals(f.A.org, query)
		if len(got) != len(want) {
			t.Fatalf("%s: %d buckets, expected %d: %+v", name, len(got), len(want), got)
		}
		for index := range want {
			if got[index].SiteID != want[index].SiteID || !got[index].Start.Equal(want[index].Start) || !sameStored(got[index].Totals, want[index].Totals) {
				t.Fatalf("%s: bucket %d is\n%+v\nexpected\n%+v", name, index, got[index], want[index])
			}
		}
	}
	from, to := at, at.Add(2*time.Hour)
	expect("minutes", Query{From: from, To: to, Step: StepMinute}, []Bucket{{Start: at, Totals: sum(a1, b1)}, {Start: at.Add(time.Minute), Totals: sum(a2)}, {Start: at.Add(61 * time.Minute), Totals: sum(a3, b2)}})
	expect("hours", Query{From: from, To: to, Step: StepHour}, []Bucket{{Start: at, Totals: sum(a1, a2, b1)}, {Start: at.Add(time.Hour), Totals: sum(a3, b2)}})
	expect("whole range", Query{From: from, To: to}, []Bucket{{Start: from, Totals: sum(a1, a2, a3, b1, b2)}})
	expect("half open range", Query{From: at.Add(time.Minute), To: at.Add(61 * time.Minute)}, []Bucket{{Start: at.Add(time.Minute), Totals: sum(a2)}})
	expect("one site", Query{From: from, To: to, Site: f.A.site}, []Bucket{{Start: from, Totals: sum(a1, a2, a3)}})
	expect("one environment", Query{From: from, To: to, Environment: f.A2.env}, []Bucket{{Start: from, Totals: sum(b1, b2)}})
	expect("site outside the environment", Query{From: from, To: to, Site: f.A.site, Environment: f.A2.env}, nil)
	bySite := []Bucket{{SiteID: f.A.site, Start: from, Totals: sum(a1, a2, a3)}, {SiteID: f.A2.site, Start: from, Totals: sum(b1, b2)}}
	if bySite[0].SiteID > bySite[1].SiteID {
		bySite[0], bySite[1] = bySite[1], bySite[0]
	}
	expect("per site", Query{From: from, To: to, BySite: true}, bySite)
	day := at.Truncate(Day)
	days := f.totals(f.A.org, Query{From: day, To: day.Add(2 * Day), Step: StepDay, Days: true})
	var all Totals
	for _, bucket := range days {
		if !bucket.Start.Equal(bucket.Start.Truncate(Day)) {
			t.Fatalf("a day bucket starts at %s", bucket.Start)
		}
		all.Merge(bucket.Totals)
	}
	if !sameStored(all, sum(a1, a2, a3, b1, b2)) {
		t.Fatalf("day buckets: %+v", days)
	}
	expect("empty range", Query{From: at.Add(5 * time.Hour), To: at.Add(6 * time.Hour), Step: StepHour}, nil)

	routes, err := f.store.Routes(ctx, f.A.org, Query{From: from, To: to}, 10)
	if err != nil || len(routes) != 4 {
		t.Fatalf("routes of two sites: %+v %v", routes, err)
	}
	wantSearch := a1.Routes[0].Counts.Add(a2.Routes[0].Counts).Add(a3.Routes[0].Counts)
	found := false
	for index, item := range routes {
		if item.SiteID == f.A.site && item.RouteID == "search-v1" {
			found = item.Counts == wantSearch
		}
		if index > 0 && routes[index-1].Counts.Requests()+routes[index-1].Counts.Deferred < item.Counts.Requests()+item.Counts.Deferred {
			t.Fatalf("routes are not ordered by volume: %+v", routes)
		}
	}
	if !found {
		t.Fatalf("route sum of one site: %+v, expected %+v", routes, wantSearch)
	}
	if one, _ := f.store.Routes(ctx, f.A.org, Query{From: from, To: to, Site: f.A2.site}, 10); len(one) != 2 || one[0].SiteID != f.A2.site {
		t.Fatalf("routes of one site: %+v", one)
	}
	if scoped, _ := f.store.Routes(ctx, f.A.org, Query{From: from, To: to, Environment: f.A.env}, 1); len(scoped) != 1 || scoped[0].SiteID != f.A.site {
		t.Fatalf("limited routes of one environment: %+v", scoped)
	}
	if narrow, _ := f.store.Routes(ctx, f.A.org, Query{From: at.Add(time.Minute), To: at.Add(2 * time.Minute)}, 10); len(narrow) != 2 || narrow[0].Counts != a2.Routes[0].Counts && narrow[0].Counts != a2.Routes[1].Counts {
		t.Fatalf("routes of one minute: %+v", narrow)
	}
}

func suiteIsolation(t *testing.T, f *fixture) {
	ctx := context.Background()
	at := f.base
	epoch := newEpoch()
	f.ingest(f.A, at.Add(time.Hour), simple(epoch, 1, at, 10), simple(epoch, 3, at.Add(2*time.Minute), 10))
	f.ingest(f.A, at.Add(time.Hour), simple(newEpoch(), 1, at.Add(5*time.Minute), 10))
	if refused := f.ingest(f.A, at.Add(time.Hour), simple(epoch, 1, at, 11)); len(refused.Conflicts) != 1 {
		t.Fatalf("conflict setup: %+v", refused)
	}
	f.event(f.A, "security", "block", at.Add(30*time.Second))
	f.beat(f.A, true, at.Add(time.Hour))
	if _, err := f.store.UpdateRetention(ctx, f.A.org, func(current Retention) (Retention, AuditEntry, error) {
		current.EventDays = 3
		return current, AuditEntry{Actor: f.actorA, Action: "usage.retention_update", TargetType: "organization", TargetID: f.A.org}, nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{f.B.org, "00000000-0000-4000-8000-000000000000"} {
		if got, err := f.store.Totals(ctx, org, Query{From: at.Add(-time.Hour), To: at.Add(time.Hour), Days: true}); err != nil || len(got) != 0 {
			t.Fatalf("totals as %q: %+v %v", org, got, err)
		}
		if got, err := f.store.Routes(ctx, org, Query{From: at.Add(-time.Hour), To: at.Add(time.Hour)}, 10); err != nil || len(got) != 0 {
			t.Fatalf("routes as %q: %+v %v", org, got, err)
		}
		if got, err := f.store.Streams(ctx, org, Scope{}); err != nil || len(got) != 0 {
			t.Fatalf("streams as %q: %+v %v", org, got, err)
		}
		if got, err := f.store.Gaps(ctx, org, Scope{}); err != nil || len(got) != 0 {
			t.Fatalf("gaps as %q: %+v %v", org, got, err)
		}
		if got, err := f.store.EpochChanges(ctx, org, Scope{}); err != nil || len(got) != 0 {
			t.Fatalf("epoch changes as %q: %+v %v", org, got, err)
		}
		if got, err := f.store.Conflicts(ctx, org, Scope{}); err != nil || len(got) != 0 {
			t.Fatalf("conflicts as %q: %+v %v", org, got, err)
		}
		if got, err := f.store.Events(ctx, org, f.A.site, at.Add(-time.Hour), at.Add(time.Hour)); err != nil || got.Blocked() != 0 {
			t.Fatalf("events as %q: %+v %v", org, got, err)
		}
		if got, err := f.store.Retention(ctx, org); err != nil || got != DefaultRetention() {
			t.Fatalf("retention as %q: %+v %v", org, got, err)
		}
		agents, err := f.store.Agents(ctx, org)
		if err != nil {
			t.Fatalf("agents as %q: %v", org, err)
		}
		for _, agent := range agents {
			if !agent.LastUsage.IsZero() || !agent.LastHeartbeat.IsZero() {
				t.Fatalf("agent state as %q carries activity of another organisation: %+v", org, agent)
			}
		}
	}
	same := f.ingest(f.B, at.Add(time.Hour), simple(epoch, 1, at, 500), simple(epoch, 2, at.Add(time.Minute), 500))
	if same.Accepted != 2 || same.Duplicates != 0 || len(same.Conflicts) != 0 || len(same.Gaps) != 0 || same.EpochChanges != 0 {
		t.Fatalf("the same epoch and sequence numbers in another organisation: %+v", same)
	}
	if own := f.whole(f.A.org, at, at.Add(time.Hour)); own.Requests() != 30 || own.Records != 3 {
		t.Fatalf("ledger of the first organisation after a foreign write: %+v", own)
	}
	if theirs := f.whole(f.B.org, at, at.Add(time.Hour)); theirs.Requests() != 1000 {
		t.Fatalf("ledger of the second organisation: %+v", theirs)
	}
	if gaps := f.openGaps(f.A.org, Scope{}); len(gaps) != 1 || gaps[0].From != 2 {
		t.Fatalf("a record of another organisation closed a gap: %+v", gaps)
	}
	if environment, found, err := f.store.Site(ctx, f.A.org, f.A.site); err != nil || !found || environment != f.A.env {
		t.Fatalf("own site: %q %v %v", environment, found, err)
	}
	if _, found, err := f.store.Site(ctx, f.B.org, f.A2.site); err != nil || found {
		t.Fatalf("a site of another organisation was found: %v %v", found, err)
	}
	if f.audits(f.B.org) != 0 || f.audits(f.A.org) != 1 {
		t.Fatalf("audit records: %d and %d", f.audits(f.A.org), f.audits(f.B.org))
	}
}

func suiteRetention(t *testing.T, f *fixture) {
	ctx := context.Background()
	if got, err := f.store.Retention(ctx, f.A.org); err != nil || got != DefaultRetention() {
		t.Fatalf("default retention: %+v %v", got, err)
	}
	stamped := f.base.Add(time.Hour)
	change := func(days int) func(Retention) (Retention, AuditEntry, error) {
		return func(current Retention) (Retention, AuditEntry, error) {
			current.EventDays, current.UpdatedBy, current.UpdatedAt = days, f.actorA.UserID, stamped
			return current, AuditEntry{Actor: f.actorA, Action: "usage.retention_update", TargetType: "organization", TargetID: f.A.org, Summary: map[string]any{"event_days": days}}, nil
		}
	}
	first, err := f.store.UpdateRetention(ctx, f.A.org, change(3))
	if err != nil || first.EventDays != 3 || first.MinuteDays != DefaultMinuteDays || first.Revision != 1 || first.UpdatedBy != f.actorA.UserID || !first.UpdatedAt.Equal(stamped) {
		t.Fatalf("first change: %+v %v", first, err)
	}
	failure := errors.New("the change was refused")
	if _, err := f.store.UpdateRetention(ctx, f.A.org, func(current Retention) (Retention, AuditEntry, error) {
		current.EventDays = 50
		return current, AuditEntry{Actor: f.actorA, Action: "usage.retention_update"}, failure
	}); !errors.Is(err, failure) {
		t.Fatalf("a refused change: %v", err)
	}
	if kept, _ := f.store.Retention(ctx, f.A.org); kept.EventDays != 3 || kept.Revision != 1 || f.audits(f.A.org) != 1 {
		t.Fatalf("a refused change was stored: %+v", kept)
	}
	var group sync.WaitGroup
	var failed atomic.Int64
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := f.store.UpdateRetention(ctx, f.A.org, func(current Retention) (Retention, AuditEntry, error) {
				current.MinuteDays++
				return current, AuditEntry{Actor: f.actorA, Action: "usage.retention_update", TargetType: "organization", TargetID: f.A.org}, nil
			}); err != nil {
				failed.Add(1)
			}
		}()
	}
	group.Wait()
	final, err := f.store.Retention(ctx, f.A.org)
	if err != nil || failed.Load() != 0 || final.Revision != 9 || final.MinuteDays != DefaultMinuteDays+8 || f.audits(f.A.org) != 9 {
		t.Fatalf("concurrent changes must not be lost: %+v %v, failures %d, audit %d", final, err, failed.Load(), f.audits(f.A.org))
	}
	if other, _ := f.store.Retention(ctx, f.B.org); other != DefaultRetention() || f.audits(f.B.org) != 0 {
		t.Fatalf("retention of another organisation: %+v", other)
	}
}

func suiteCleanup(t *testing.T, f *fixture) {
	ctx := context.Background()
	now := f.base
	old := now.Truncate(Day).Add(-9*Day + 10*time.Hour)
	if _, err := f.store.UpdateRetention(ctx, f.A.org, func(current Retention) (Retention, AuditEntry, error) {
		current.EventDays, current.MinuteDays, current.SummaryDays = 2, 7, 90
		return current, AuditEntry{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	lost, epochA, epochB := newEpoch(), newEpoch(), newEpoch()
	var want Totals
	batch := []usagewire.Minute{}
	for index := range 6 {
		minute := randomMinuteFor(uint64(index+1), epochA, old.Add(time.Duration(index)*30*time.Minute))
		batch = append(batch, minute)
		want.Merge(TotalsOf(minute))
	}
	f.ingest(f.A, old.Add(4*time.Hour), simple(lost, 1, old, 3), simple(lost, 3, old.Add(2*time.Minute), 3))
	want.Merge(TotalsOf(simple(lost, 1, old, 3)))
	want.Merge(TotalsOf(simple(lost, 3, old.Add(2*time.Minute), 3)))
	f.ingest(f.A, old.Add(4*time.Hour), batch[0], batch[1], batch[4], batch[5])
	f.ingest(f.A, old.Add(5*time.Hour), batch[2], batch[3])
	recent := randomMinuteFor(7, epochA, now.Add(-time.Hour))
	f.ingest(f.A, now, recent)
	f.ingest(f.A2, old.Add(4*time.Hour), simple(newEpoch(), 1, old, 9))
	f.ingest(f.B, old.Add(4*time.Hour), simple(epochB, 1, old, 40), simple(epochB, 2, old.Add(time.Minute), 40))
	f.event(f.A, "security", "block", old)
	f.event(f.A, "security", "block", now.Add(-time.Hour))
	f.event(f.B, "security", "block", old)
	f.event(f.B, "security", "block", now.Add(-6*Day))
	day := old.Truncate(Day)
	before := f.whole(f.A.org, day, day.Add(Day))
	siteBefore := f.totals(f.A.org, Query{From: day, To: day.Add(Day), Site: f.A.site, Step: StepDay, Days: true})
	if len(siteBefore) != 1 || !sameStored(siteBefore[0].Totals, want) {
		t.Fatalf("day total of one site before cleanup: %+v", siteBefore)
	}
	result, err := f.store.Cleanup(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Minutes != 8 || result.Records != 9 || result.Days != 2 || result.ExpiredDays != 0 || result.Events != 2 || result.Gaps != 2 || result.Streams != 1 {
		t.Fatalf("cleanup result: %+v", result)
	}
	if after := f.whole(f.A.org, day, day.Add(Day)); !sameStored(after, before) {
		t.Fatalf("day summaries differ from the minutes they replaced:\n%+v\nbefore\n%+v", after, before)
	}
	siteAfter := f.totals(f.A.org, Query{From: day, To: day.Add(Day), Site: f.A.site, Step: StepDay, Days: true})
	if len(siteAfter) != 1 || !siteAfter[0].Start.Equal(day) || !sameStored(siteAfter[0].Totals, want) {
		t.Fatalf("day summary of one site after cleanup: %+v", siteAfter)
	}
	if scoped := f.totals(f.A.org, Query{From: day, To: day.Add(Day), Environment: f.A2.env, Days: true}); len(scoped) != 1 || scoped[0].Totals.Requests() != 9 {
		t.Fatalf("day summary of one environment: %+v", scoped)
	}
	if minutes := f.totals(f.A.org, Query{From: day, To: day.Add(Day), Step: StepMinute}); len(minutes) != 0 {
		t.Fatalf("minute rows of a folded day: %+v", minutes)
	}
	if routes, _ := f.store.Routes(ctx, f.A.org, Query{From: day, To: day.Add(Day)}, 10); len(routes) != 0 {
		t.Fatalf("route rows of a folded day: %+v", routes)
	}
	if live := f.whole(f.A.org, now.Add(-2*time.Hour), now); !sameStored(live, TotalsOf(recent)) {
		t.Fatalf("minutes inside their retention: %+v", live)
	}
	streams := f.streams(f.A.org, Scope{})
	if len(streams) != 2 {
		t.Fatalf("streams after cleanup: %+v", streams)
	}
	for _, stream := range streams {
		if stream.Epoch == lost || stream.Epoch == epochA && (stream.MaxSeq != 7 || stream.Contiguous != 7 || stream.Records != 7) {
			t.Fatalf("stream after cleanup: %+v", stream)
		}
	}
	if gaps := f.openGaps(f.A.org, Scope{}); len(gaps) != 0 {
		t.Fatalf("gaps older than the minute rows: %+v", gaps)
	}
	if changes, _ := f.store.EpochChanges(ctx, f.A.org, Scope{}); len(changes) != 0 {
		t.Fatalf("epoch changes older than the minute rows: %+v", changes)
	}
	if events, _ := f.store.Events(ctx, f.A.org, f.A.site, old.Add(-time.Hour), now); events.Security != 1 {
		t.Fatalf("events of the organisation with two days of retention: %+v", events)
	}
	if events, _ := f.store.Events(ctx, f.B.org, f.B.site, old.Add(-time.Hour), now); events.Security != 1 {
		t.Fatalf("events of the organisation with seven days of retention: %+v", events)
	}
	if kept := f.totals(f.B.org, Query{From: day, To: day.Add(Day), Step: StepMinute}); len(kept) != 2 {
		t.Fatalf("minute rows of an organisation with the default retention: %+v", kept)
	}
	full := f.intake(f.A, now, simple(epochA, 8, now.Add(-30*time.Minute), 1), simple(epochA, 9, now.Add(-29*time.Minute), 1))
	full.MaxRows = 2
	if _, err := f.store.Ingest(ctx, f.A.org, full); !errors.Is(err, ErrFull) {
		t.Fatalf("one stored row and a limit of two leave room for one more record only: %v", err)
	}
	full.Minutes = full.Minutes[:1]
	if ok, err := f.store.Ingest(ctx, f.A.org, full); err != nil || ok.Accepted != 1 || len(ok.Gaps) != 0 {
		t.Fatalf("the row counter after cleanup: %+v %v", ok, err)
	}
	again, err := f.store.Cleanup(ctx, now)
	if err != nil || again.Minutes != 0 || again.Records != 0 || again.Days != 0 || again.Events != 0 || again.Streams != 0 {
		t.Fatalf("a second cleanup found work: %+v %v", again, err)
	}
	later, err := f.store.Cleanup(ctx, now.Add(85*Day))
	if err != nil || later.ExpiredDays != 2 || later.Days != 2 || later.Minutes != 4 {
		t.Fatalf("cleanup after the summary retention of the first organisation: %+v %v", later, err)
	}
	if gone := f.totals(f.A.org, Query{From: day, To: day.Add(Day), Step: StepDay, Days: true}); len(gone) != 0 {
		t.Fatalf("day summaries past their retention: %+v", gone)
	}
	if kept := f.whole(f.B.org, day, day.Add(Day)); kept.Requests() != 80 {
		t.Fatalf("folded day of the other organisation: %+v", kept)
	}
}

func suiteConcurrent(t *testing.T, f *fixture) {
	ctx := context.Background()
	at := f.base
	epoch := newEpoch()
	shared := []usagewire.Minute{}
	for seq := uint64(1); seq <= 12; seq++ {
		shared = append(shared, randomMinuteFor(seq, epoch, at.Add(time.Duration(seq)*time.Minute)))
	}
	var want Totals
	for _, minute := range shared {
		want.Merge(TotalsOf(minute))
	}
	const senders = 8
	var accepted, duplicates, failed atomic.Int64
	var group sync.WaitGroup
	start := make(chan struct{})
	own := newEpoch()
	for index := range senders {
		group.Add(2)
		go func() {
			defer group.Done()
			<-start
			result, err := f.store.Ingest(ctx, f.A.org, f.intake(f.A, at.Add(time.Hour), shared...))
			if err != nil {
				failed.Add(1)
				return
			}
			accepted.Add(int64(result.Accepted))
			duplicates.Add(int64(result.Duplicates))
		}()
		go func() {
			defer group.Done()
			<-start
			if _, err := f.store.Ingest(ctx, f.A.org, f.intake(f.A2, at.Add(time.Hour), simple(own, uint64(index+1), at.Add(time.Minute), 5))); err != nil {
				failed.Add(1)
			}
		}()
	}
	close(start)
	group.Wait()
	if failed.Load() != 0 || accepted.Load() != int64(len(shared)) || duplicates.Load() != int64((senders-1)*len(shared)) {
		t.Fatalf("eight deliveries of one batch: accepted %d, duplicates %d, failures %d", accepted.Load(), duplicates.Load(), failed.Load())
	}
	if got := f.totals(f.A.org, Query{From: at, To: at.Add(time.Hour), Site: f.A.site}); len(got) != 1 || !sameStored(got[0].Totals, want) {
		t.Fatalf("totals after concurrent deliveries of one batch: %+v", got)
	}
	if got := f.totals(f.A.org, Query{From: at, To: at.Add(time.Hour), Site: f.A2.site}); len(got) != 1 || got[0].Totals.Requests() != senders*5 || got[0].Totals.Records != senders {
		t.Fatalf("totals after concurrent deliveries into one minute: %+v", got)
	}
	for _, stream := range f.streams(f.A.org, Scope{}) {
		if stream.Missing != 0 || stream.Contiguous != stream.MaxSeq || stream.Records != stream.MaxSeq {
			t.Fatalf("stream after concurrent deliveries: %+v", stream)
		}
	}
	probe := f.intake(f.A, at.Add(time.Hour), simple(epoch, 13, at.Add(13*time.Minute), 1))
	probe.MaxRows = int64(len(shared) + senders)
	if _, err := f.store.Ingest(ctx, f.A.org, probe); !errors.Is(err, ErrFull) {
		t.Fatalf("the row counter must equal the %d stored records: %v", probe.MaxRows, err)
	}
	probe.MaxRows++
	if ok, err := f.store.Ingest(ctx, f.A.org, probe); err != nil || ok.Accepted != 1 {
		t.Fatalf("one row below the limit: %+v %v", ok, err)
	}
}

func suiteEventsAndAgents(t *testing.T, f *fixture) {
	ctx := context.Background()
	at := f.base
	for _, item := range []struct {
		origin, action string
		offset         time.Duration
	}{
		{"validation", "block", 0}, {"validation", "block", time.Minute}, {"security", "block", time.Minute}, {"security", "rate_limit", 2 * time.Minute},
		{"policy", "block", 2 * time.Minute}, {"quota", "block", 2 * time.Minute}, {"active_restriction", "block", 3 * time.Minute},
		{"security", "allow", time.Minute}, {"validation", "block", -time.Second}, {"validation", "block", 10 * time.Minute},
	} {
		f.event(f.A, item.origin, item.action, at.Add(item.offset))
	}
	f.event(f.A2, "security", "block", at)
	f.event(f.B, "security", "block", at)
	got, err := f.store.Events(ctx, f.A.org, f.A.site, at, at.Add(10*time.Minute))
	if err != nil || got != (EventCounts{Validation: 2, Security: 2, Policy: 2, Restriction: 1}) || got.Blocked() != 7 {
		t.Fatalf("event counts of one site and range: %+v %v", got, err)
	}
	if other, _ := f.store.Events(ctx, f.B.org, f.B.site, at, at.Add(10*time.Minute)); other != (EventCounts{Security: 1}) {
		t.Fatalf("event counts of the other organisation: %+v", other)
	}

	epoch := newEpoch()
	f.ingest(f.A, at.Add(20*time.Minute), simple(epoch, 1, at.Add(15*time.Minute), 1))
	f.ingest(f.A, at.Add(25*time.Minute), simple(epoch, 2, at.Add(16*time.Minute), 1))
	f.ingest(f.A, at.Add(40*time.Minute), simple(epoch, 2, at.Add(16*time.Minute), 1))
	f.beat(f.A, true, at.Add(22*time.Minute))
	f.beat(f.A2, false, at.Add(time.Minute))
	agents, err := f.store.Agents(ctx, f.A.org)
	if err != nil || len(agents) != 2 {
		t.Fatalf("agents: %+v %v", agents, err)
	}
	for _, agent := range agents {
		switch agent.AgentID {
		case f.A.agent:
			if !agent.Active || agent.SiteID != f.A.site || !agent.LastHeartbeat.Equal(at.Add(22*time.Minute)) || !agent.LastUsage.Equal(at.Add(25*time.Minute)) || !agent.LastMinute.Equal(at.Add(16*time.Minute)) {
				t.Fatalf("active agent: %+v", agent)
			}
		case f.A2.agent:
			if agent.Active || !agent.LastUsage.IsZero() || !agent.LastMinute.IsZero() || !agent.LastHeartbeat.Equal(at.Add(time.Minute)) {
				t.Fatalf("revoked agent without usage: %+v", agent)
			}
		default:
			t.Fatalf("unexpected agent: %+v", agent)
		}
	}
}

func suiteDeletion(t *testing.T, f *fixture) {
	ctx := context.Background()
	at := f.base
	for _, p := range []place{f.A, f.A2, f.B} {
		one, two := newEpoch(), newEpoch()
		f.ingest(p, at.Add(time.Hour), simple(one, 1, at, 5), simple(one, 3, at.Add(2*time.Minute), 5))
		f.ingest(p, at.Add(time.Hour), simple(one, 1, at, 6))
		f.ingest(p, at.Add(time.Hour), simple(two, 1, at.Add(4*time.Minute), 5))
		f.event(p, "security", "block", at)
	}
	for _, org := range []string{f.A.org, f.B.org} {
		if _, err := f.store.UpdateRetention(ctx, org, func(current Retention) (Retention, AuditEntry, error) {
			current.EventDays, current.MinuteDays = 5, 7
			return current, AuditEntry{}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	old := simple(newEpoch(), 1, at.Add(-20*Day), 5)
	f.ingest(f.A, at.Add(-20*Day+time.Hour), old)
	if _, err := f.store.Cleanup(ctx, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	empty := func(org, site string) {
		t.Helper()
		if got := f.totals(org, Query{From: at.Add(-30 * Day), To: at.Add(Day), Site: site, Days: true}); len(got) != 0 {
			t.Fatalf("totals remain: %+v", got)
		}
		if got, _ := f.store.Routes(ctx, org, Query{From: at.Add(-Day), To: at.Add(Day), Site: site}, 10); len(got) != 0 {
			t.Fatalf("routes remain: %+v", got)
		}
		if got := f.streams(org, Scope{Site: site}); len(got) != 0 {
			t.Fatalf("streams remain: %+v", got)
		}
		if got := f.openGaps(org, Scope{Site: site}); len(got) != 0 {
			t.Fatalf("gaps remain: %+v", got)
		}
		if got, _ := f.store.EpochChanges(ctx, org, Scope{Site: site}); len(got) != 0 {
			t.Fatalf("epoch changes remain: %+v", got)
		}
		if got, _ := f.store.Conflicts(ctx, org, Scope{Site: site}); len(got) != 0 {
			t.Fatalf("conflicts remain: %+v", got)
		}
	}
	f.dropSite(f.A)
	empty(f.A.org, f.A.site)
	if _, found, _ := f.store.Site(ctx, f.A.org, f.A.site); found {
		t.Fatal("a deleted site is still known")
	}
	if left := f.whole(f.A.org, at, at.Add(time.Hour)); left.Requests() != 15 || len(f.streams(f.A.org, Scope{})) != 2 {
		t.Fatalf("the other site of the organisation after a site deletion: %+v", left)
	}
	if theirs := f.whole(f.B.org, at, at.Add(time.Hour)); theirs.Requests() != 15 {
		t.Fatalf("another organisation after a site deletion: %+v", theirs)
	}
	f.dropOrg(f.A2)
	empty(f.A.org, "")
	if kept, err := f.store.Retention(ctx, f.A.org); err != nil || kept != DefaultRetention() {
		t.Fatalf("retention of a deleted organisation: %+v %v", kept, err)
	}
	if theirs := f.whole(f.B.org, at, at.Add(time.Hour)); theirs.Requests() != 15 || len(f.streams(f.B.org, Scope{})) != 2 {
		t.Fatalf("another organisation after an organisation deletion: %+v", theirs)
	}
	if kept, _ := f.store.Retention(ctx, f.B.org); kept.EventDays != 5 {
		t.Fatalf("retention of the remaining organisation: %+v", kept)
	}
}

func suiteStoredRowsAndReasons(t *testing.T, f *fixture) {
	ctx := context.Background()
	at := f.base
	now := at.Add(time.Hour)
	old := at.Truncate(Day).Add(-9*Day + 10*time.Hour)
	if _, err := f.store.UpdateRetention(ctx, f.A.org, func(current Retention) (Retention, AuditEntry, error) {
		current.MinuteDays = 7
		return current, AuditEntry{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if rows, err := f.store.StoredRows(ctx, f.A.org); err != nil || rows != 0 {
		t.Fatalf("stored rows of an empty ledger: %d %v", rows, err)
	}
	epoch := newEpoch()
	blocked := record(epoch, 2, at.Add(time.Minute), route("login-v1", usagewire.Counts{Allowed: 12, Observed: 3, BlockedSecurity: 4, Unavailable: 1, Forwarded: 15, Deferred: 9}))
	f.ingest(f.A, now, simple(epoch, 1, at, 10), blocked)
	f.ingest(f.A2, now, simple(newEpoch(), 1, at, 5))
	f.ingest(f.A, old.Add(time.Hour), simple(newEpoch(), 1, old, 300), simple(newEpoch(), 1, old.Add(time.Minute), 30))
	f.ingest(f.B, now, simple(newEpoch(), 1, at, 100))
	if rows, err := f.store.StoredRows(ctx, f.A.org); err != nil || rows != 5 {
		t.Fatalf("stored rows: %d %v", rows, err)
	}
	if _, err := f.store.Cleanup(ctx, now); err != nil {
		t.Fatal(err)
	}
	if folded := f.whole(f.A.org, old.Truncate(Day), now); folded.Requests() != 365 {
		t.Fatalf("live minutes and the folded day: %+v", folded)
	}
	if rows, err := f.store.StoredRows(ctx, f.A.org); err != nil || rows != 3 {
		t.Fatalf("stored rows after cleanup: %d %v", rows, err)
	}
	if rows, _ := f.store.StoredRows(ctx, f.B.org); rows != 1 {
		t.Fatalf("stored rows of the other organisation: %d", rows)
	}
	if rows, err := f.store.StoredRows(ctx, "00000000-0000-4000-8000-000000000000"); err != nil || rows != 0 {
		t.Fatalf("stored rows of an unknown organisation: %d %v", rows, err)
	}

	for index := range 3 {
		f.reason(f.A, "block", "SQL_INJECTION", at.Add(time.Duration(index)*time.Second))
	}
	f.reason(f.A, "block", "BODY_TOO_LARGE", at)
	f.reason(f.A, "rate_limit", "RATE_LIMITED", at.Add(time.Minute))
	f.reason(f.A, "allow", "POLICY_OK", at)
	f.reason(f.A, "allow", "POLICY_OK", at)
	f.reason(f.A, "block", "TOO_EARLY", at.Add(-time.Second))
	f.reason(f.A, "block", "TOO_LATE", now)
	f.reason(f.A2, "block", "SQL_INJECTION", at)
	for range 5 {
		f.reason(f.B, "block", "OTHER_REASON", at)
	}
	reasons := func(org string, query Query, limit int) []ReasonTotal {
		t.Helper()
		query.From, query.To = at, now
		got, err := f.store.Reasons(ctx, org, query, limit)
		if err != nil {
			t.Fatalf("reasons failed: %v", err)
		}
		return got
	}
	if got := reasons(f.A.org, Query{}, 10); !reflect.DeepEqual(got, []ReasonTotal{{"SQL_INJECTION", 4}, {"BODY_TOO_LARGE", 1}, {"RATE_LIMITED", 1}}) {
		t.Fatalf("reasons of the organisation: %+v", got)
	}
	if got := reasons(f.A.org, Query{Site: f.A2.site}, 10); !reflect.DeepEqual(got, []ReasonTotal{{"SQL_INJECTION", 1}}) {
		t.Fatalf("reasons of one site: %+v", got)
	}
	if got := reasons(f.A.org, Query{Environment: f.A.env}, 10); len(got) != 3 || got[0].Count != 3 {
		t.Fatalf("reasons of one environment: %+v", got)
	}
	if got := reasons(f.A.org, Query{}, 2); len(got) != 2 || got[1].ReasonCode != "BODY_TOO_LARGE" {
		t.Fatalf("limited reasons: %+v", got)
	}
	if got := reasons(f.B.org, Query{}, 10); !reflect.DeepEqual(got, []ReasonTotal{{"OTHER_REASON", 5}}) {
		t.Fatalf("reasons of the other organisation: %+v", got)
	}
}

var storeSuites = []struct {
	name string
	run  func(t *testing.T, f *fixture)
}{
	{"ingest", suiteIngest},
	{"gaps", suiteGaps},
	{"epochs", suiteEpochs},
	{"totals", suiteTotals},
	{"isolation", suiteIsolation},
	{"retention", suiteRetention},
	{"cleanup", suiteCleanup},
	{"concurrent delivery", suiteConcurrent},
	{"events and agents", suiteEventsAndAgents},
	{"deletion", suiteDeletion},
	{"stored rows and reasons", suiteStoredRowsAndReasons},
}

func TestMemoryStoreSuite(t *testing.T) {
	for _, item := range storeSuites {
		t.Run(item.name, func(t *testing.T) { item.run(t, memoryFixture(t)) })
	}
}

func TestPostgresStoreSuite(t *testing.T) {
	for _, item := range storeSuites {
		t.Run(item.name, func(t *testing.T) { item.run(t, postgresFixture(t)) })
	}
}
