package review

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/ids"
)

type seenAudit struct {
	Action   string
	ActorID  string
	TargetID string
	Summary  map[string]any
}

type fixture struct {
	t      *testing.T
	store  Store
	base   time.Time
	orgA   string
	orgB   string
	siteA  string
	siteB  string
	agentA string
	agentB string
	actorA *core.Actor
	actorB *core.Actor
	audits func(org string) []seenAudit
	app    *core.App
}

func memoryFixture(t *testing.T) *fixture {
	store := NewMemory()
	return &fixture{
		t: t, store: store, base: time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC),
		orgA: orgA, orgB: orgB, siteA: siteA, siteB: siteB,
		agentA: "a1000000-0000-4000-8000-00000000000a", agentB: "a1000000-0000-4000-8000-00000000000b",
		actorA: member(orgA, core.RoleOwner), actorB: member(orgB, core.RoleOwner),
		audits: func(org string) []seenAudit {
			out := []seenAudit{}
			for _, record := range store.AuditTrail(org) {
				encoded, _ := json.Marshal(record.Summary)
				summary := map[string]any{}
				_ = json.Unmarshal(encoded, &summary)
				out = append(out, seenAudit{Action: record.Action, ActorID: record.ActorID, TargetID: record.TargetID, Summary: summary})
			}
			return out
		},
	}
}

func postgresFixture(t *testing.T) *fixture {
	t.Helper()
	app, _ := coretest.New(t)
	one, two := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	placeA, placeB := coretest.NewSite(t, app, one, "shop.example.com"), coretest.NewSite(t, app, two, "shop.example.com")
	agentA, agentB := coretest.NewAgent(t, app, one, placeA), coretest.NewAgent(t, app, two, placeB)
	store := NewPostgres(app)
	f := &fixture{
		t: t, store: store, base: time.Date(2090, 1, 1, 10, 0, 0, 0, time.UTC), app: app,
		orgA: one.OrgID, orgB: two.OrgID, siteA: placeA.SiteID, siteB: placeB.SiteID, agentA: agentA.AgentID, agentB: agentB.AgentID,
		actorA: &core.Actor{Kind: "user", UserID: one.UserID, OrgID: one.OrgID, Role: core.RoleOwner},
		actorB: &core.Actor{Kind: "user", UserID: two.UserID, OrgID: two.OrgID, Role: core.RoleOwner},
	}
	f.audits = func(org string) []seenAudit {
		out := []seenAudit{}
		ctx := context.Background()
		err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "SELECT action, actor_id, target_id, summary::text FROM waf.audit_log WHERE action LIKE 'ai.%' ORDER BY id")
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				item, text := seenAudit{Summary: map[string]any{}}, ""
				if err := rows.Scan(&item.Action, &item.ActorID, &item.TargetID, &text); err != nil {
					return err
				}
				if err := json.Unmarshal([]byte(text), &item.Summary); err != nil {
					return err
				}
				out = append(out, item)
			}
			return rows.Err()
		})
		if err != nil {
			t.Fatalf("audit records could not be read: %v", err)
		}
		return out
	}
	f.emptyQueue()
	return f
}

func (f *fixture) emptyQueue() {
	f.t.Helper()
	ctx := context.Background()
	later := f.base.Add(100 * 365 * 24 * time.Hour)
	for round := 0; round < 100000; round++ {
		job, err := f.store.Claim(ctx, later, time.Second, nil)
		if err != nil {
			f.t.Fatalf("queue could not be emptied: %v", err)
		}
		if job == nil {
			return
		}
		if err := f.store.Finish(ctx, job.Org, job.ID, Outcome{State: StateExpired, ErrorClass: "expired", FinishedAt: f.base}); err != nil {
			f.t.Fatalf("leftover sample could not be closed: %v", err)
		}
	}
	f.t.Fatal("queue did not become empty")
}

func (f *fixture) sample(mutate ...func(*aisample.Sample)) aisample.Sample {
	sample := aisample.Sample{
		ID: ids.NewAt("smp_", f.base), At: f.base, RouteID: "search-v1", PolicyVersion: "rev-1", Trigger: aisample.TriggerUncertain,
		Field:   aisample.Field{Name: "q", Location: "query", Type: "string", Length: 13, Purpose: "Free text product search"},
		Excerpt: "garden chairs", Redactions: 1, Truncated: true,
		Outline: aisample.Outline{
			Method: "POST", Route: "/search", BodyKind: "multipart", BodyBytes: 2048, Action: "block", Reason: "Q_LENGTH",
			Params: []aisample.Shape{{Name: "q", Location: "query", Type: "string", Length: 13}},
			Files:  []aisample.FileShape{{Field: "photo", Extension: "png", DeclaredType: "image/png", DetectedType: "image/jpeg", Size: 2_000_000}},
		},
	}
	for _, change := range mutate {
		change(&sample)
	}
	return sample
}

func (f *fixture) enqueue(org, site, agent string, at time.Time, samples ...aisample.Sample) IntakeResult {
	f.t.Helper()
	batch := []Queued{}
	for _, sample := range samples {
		batch = append(batch, Queued{SiteID: site, AgentID: agent, Sample: sample})
	}
	result, err := f.store.Enqueue(context.Background(), org, batch, IntakeLimits{Queue: 1000, PerMinute: 1000}, at)
	if err != nil {
		f.t.Fatalf("enqueue failed: %v", err)
	}
	return result
}

func (f *fixture) claim(at time.Time, lease time.Duration) *Review {
	f.t.Helper()
	job, err := f.store.Claim(context.Background(), at, lease, nil)
	if err != nil {
		f.t.Fatalf("claim failed: %v", err)
	}
	return job
}

func (f *fixture) reviewed(org, site, agent string, at time.Time, score float64, mutate ...func(*aisample.Sample)) Review {
	f.t.Helper()
	sample := f.sample(mutate...)
	f.enqueue(org, site, agent, at, sample)
	job := f.claim(at, time.Minute)
	if job == nil || job.ID != sample.ID {
		f.t.Fatalf("the fresh sample was not claimed: %+v", job)
	}
	outcome := Outcome{State: StateReviewed, Scores: map[string]float64{"contradicts_field_use": score}, Provider: "celeris", Model: "celeris-1.1-decision",
		InputTokens: 150, CachedInputTokens: 10, OutputTokens: 4, CostNanoUSD: 600_000, LatencyMS: 180, FinishedAt: at}
	if err := f.store.Finish(context.Background(), org, sample.ID, outcome); err != nil {
		f.t.Fatalf("finish failed: %v", err)
	}
	return *job
}

func (f *fixture) listed(org string, filter ReviewFilter) []Review {
	f.t.Helper()
	found, err := f.store.Reviews(context.Background(), org, filter)
	if err != nil {
		f.t.Fatalf("review list failed: %v", err)
	}
	return found
}

func identifiers(reviews []Review) []string {
	out := []string{}
	for _, review := range reviews {
		out = append(out, review.ID)
	}
	return out
}

func suiteSettings(t *testing.T, f *fixture) {
	ctx := context.Background()
	got, err := f.store.Settings(ctx, f.orgA)
	if err != nil || !reflect.DeepEqual(got, DefaultSettings()) {
		t.Fatalf("settings of a new organisation must be the defaults: %+v %v", got, err)
	}
	refusal := errors.New("refused")
	if _, err := f.store.UpdateSettings(ctx, f.orgA, func(current Settings) (Settings, AuditEntry, error) {
		current.DraftAssist = true
		return current, AuditEntry{Actor: f.actorA, Action: "ai.settings_update", TargetType: "organization", TargetID: f.orgA}, refusal
	}); !errors.Is(err, refusal) {
		t.Fatalf("a refused change must return its error: %v", err)
	}
	if got, _ := f.store.Settings(ctx, f.orgA); got.DraftAssist || got.Revision != 0 || len(f.audits(f.orgA)) != 0 {
		t.Fatalf("a refused change left a trace: %+v", got)
	}
	want := Settings{
		Provider: ProviderCeleris, ExternalCalls: true, PrivacyConfirmed: true, PrivacyConfirmedBy: f.actorA.UserID, PrivacyConfirmedAt: f.base,
		DraftAssist: true, TrafficReview: true, MonthlyCapNanoUSD: 12_500_000_000,
		Sampling:  aisample.Sampling{Enabled: true, RandomPerMillion: 1000, UncertainPerMillion: 500_000, PerMinute: 60, Queue: 64},
		Limits:    Limits{TimeoutSeconds: 5, CallsPerMinute: 30, IntakePerMinute: 100, Queue: 50},
		UpdatedBy: f.actorA.UserID, UpdatedAt: f.base,
	}
	saved, err := f.store.UpdateSettings(ctx, f.orgA, func(current Settings) (Settings, AuditEntry, error) {
		if !reflect.DeepEqual(current, DefaultSettings()) {
			t.Errorf("the change did not start from the defaults: %+v", current)
		}
		return want, AuditEntry{Actor: f.actorA, Action: "ai.settings_update", TargetType: "organization", TargetID: f.orgA, Summary: map[string]any{"provider": "celeris", "changed": []string{"provider"}}}, nil
	})
	if err != nil || saved.Revision != 1 {
		t.Fatalf("settings change: %+v %v", saved, err)
	}
	got, err = f.store.Settings(ctx, f.orgA)
	if err != nil || !got.PrivacyConfirmedAt.Equal(f.base) || !got.UpdatedAt.Equal(f.base) {
		t.Fatalf("stored times: %+v %v", got, err)
	}
	got.PrivacyConfirmedAt, got.UpdatedAt = want.PrivacyConfirmedAt, want.UpdatedAt
	want.Revision = 1
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("settings round trip:\n%+v\n%+v", got, want)
	}
	again, err := f.store.UpdateSettings(ctx, f.orgA, func(current Settings) (Settings, AuditEntry, error) {
		current.PrivacyConfirmed, current.PrivacyConfirmedBy, current.PrivacyConfirmedAt = false, "", time.Time{}
		return current, AuditEntry{Actor: f.actorA, Action: "ai.settings_update", TargetType: "organization", TargetID: f.orgA}, nil
	})
	if err != nil || again.Revision != 2 || again.PrivacyConfirmed || !again.PrivacyConfirmedAt.IsZero() || again.PrivacyConfirmedBy != "" {
		t.Fatalf("withdrawn confirmation: %+v %v", again, err)
	}
	trail := f.audits(f.orgA)
	if len(trail) != 2 || trail[0].Action != "ai.settings_update" || trail[0].ActorID != f.actorA.UserID || trail[0].TargetID != f.orgA || trail[0].Summary["provider"] != "celeris" {
		t.Fatalf("audit records of the changes: %+v", trail)
	}
	if other, err := f.store.Settings(ctx, f.orgB); err != nil || !reflect.DeepEqual(other, DefaultSettings()) || len(f.audits(f.orgB)) != 0 {
		t.Fatalf("settings leaked into another organisation: %+v %v", other, err)
	}
}

func suiteHealth(t *testing.T, f *fixture) {
	ctx := context.Background()
	if got, err := f.store.Health(ctx, f.orgA); err != nil || got != (Health{}) {
		t.Fatalf("health of a new organisation: %+v %v", got, err)
	}
	want := Health{State: ConnectionRateLimited, Halted: true, KeyID: "0123456789abcdef", PausedUntil: f.base.Add(time.Minute), LastErrorClass: "rate_limited", LastErrorAt: f.base}
	if err := f.store.SetHealth(ctx, f.orgA, want); err != nil {
		t.Fatal(err)
	}
	got, err := f.store.Health(ctx, f.orgA)
	if err != nil || !got.PausedUntil.Equal(want.PausedUntil) || !got.LastErrorAt.Equal(want.LastErrorAt) || got.State != want.State || !got.Halted || got.KeyID != want.KeyID || got.LastErrorClass != want.LastErrorClass {
		t.Fatalf("health round trip: %+v %v", got, err)
	}
	if err := f.store.SetHealth(ctx, f.orgA, Health{LastErrorClass: "rate_limited", LastErrorAt: f.base}); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.store.Health(ctx, f.orgA); got.State != "" || got.Halted || got.KeyID != "" || !got.PausedUntil.IsZero() || got.LastErrorClass != "rate_limited" {
		t.Fatalf("cleared health: %+v", got)
	}
	if other, _ := f.store.Health(ctx, f.orgB); other != (Health{}) {
		t.Fatalf("health leaked into another organisation: %+v", other)
	}
}

func suiteEnqueue(t *testing.T, f *fixture) {
	ctx := context.Background()
	first, second := f.sample(), f.sample()
	result := f.enqueue(f.orgA, f.siteA, f.agentA, f.base, first, first, second)
	if result.Accepted != 2 || result.Duplicates != 1 {
		t.Fatalf("duplicate inside a batch: %+v", result)
	}
	if again := f.enqueue(f.orgA, f.siteA, f.agentA, f.base.Add(time.Second), first); again.Accepted != 0 || again.Duplicates != 1 {
		t.Fatalf("duplicate in a later batch: %+v", again)
	}
	if other := f.enqueue(f.orgB, f.siteB, f.agentB, f.base, first); other.Accepted != 1 || other.Duplicates != 0 {
		t.Fatalf("an identifier of another organisation counted as a duplicate: %+v", other)
	}
	stored := f.listed(f.orgA, ReviewFilter{})
	if len(stored) != 2 || stored[0].ID != second.ID || stored[1].ID != first.ID {
		t.Fatalf("stored samples, newest first: %v", identifiers(stored))
	}
	kept := stored[1]
	if kept.Org != f.orgA || kept.SiteID != f.siteA || kept.AgentID != f.agentA || kept.State != StateQueued || kept.Attempts != 0 || !kept.ReceivedAt.Equal(f.base) || !kept.FinishedAt.IsZero() || kept.Scores != nil {
		t.Fatalf("stored review header: %+v", kept)
	}
	if !kept.Sample.At.Equal(first.At) {
		t.Fatalf("stored sample time: %v", kept.Sample.At)
	}
	kept.Sample.At = first.At
	if !reflect.DeepEqual(kept.Sample, first) {
		t.Fatalf("stored sample differs from the accepted one:\n%+v\n%+v", kept.Sample, first)
	}
	batch := []Queued{}
	for len(batch) < 6 {
		batch = append(batch, Queued{SiteID: f.siteA, AgentID: f.agentA, Sample: f.sample()})
	}
	capped, err := f.store.Enqueue(ctx, f.orgA, batch, IntakeLimits{Queue: 5, PerMinute: 1000}, f.base.Add(2*time.Second))
	if err != nil || capped.Accepted != 3 || capped.DroppedQueue != 3 || capped.DroppedMinute != 0 {
		t.Fatalf("queue cap of five with two queued: %+v %v", capped, err)
	}
	batch = batch[:0]
	for len(batch) < 4 {
		batch = append(batch, Queued{SiteID: f.siteA, AgentID: f.agentA, Sample: f.sample()})
	}
	limited, err := f.store.Enqueue(ctx, f.orgA, batch, IntakeLimits{Queue: 1000, PerMinute: 7}, f.base.Add(3*time.Second))
	if err != nil || limited.Accepted != 2 || limited.DroppedMinute != 2 {
		t.Fatalf("per-minute cap of seven with five received: %+v %v", limited, err)
	}
	later, err := f.store.Enqueue(ctx, f.orgA, batch[2:], IntakeLimits{Queue: 1000, PerMinute: 7}, f.base.Add(64*time.Second))
	if err != nil || later.Accepted != 2 {
		t.Fatalf("the per-minute cap must open after a minute: %+v %v", later, err)
	}
	counts, err := f.store.Counts(ctx, f.orgA)
	if err != nil || counts[StateQueued] != 9 {
		t.Fatalf("counts: %+v %v", counts, err)
	}
	if counts, _ := f.store.Counts(ctx, f.orgB); counts[StateQueued] != 1 {
		t.Fatalf("counts of the other organisation: %+v", counts)
	}
}

func suiteClaim(t *testing.T, f *fixture) {
	ctx := context.Background()
	one, two, three := f.sample(), f.sample(), f.sample()
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base, one)
	f.enqueue(f.orgB, f.siteB, f.agentB, f.base.Add(time.Second), two)
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base.Add(2*time.Second), three)
	now := f.base.Add(10 * time.Second)
	first := f.claim(now, time.Minute)
	if first == nil || first.ID != one.ID || first.Org != f.orgA || first.State != StateReviewing || first.Attempts != 1 || first.SiteID != f.siteA || first.Sample.Excerpt != one.Excerpt {
		t.Fatalf("the oldest sample must be claimed first: %+v", first)
	}
	second := f.claim(now, time.Hour)
	if second == nil || second.ID != two.ID || second.Org != f.orgB {
		t.Fatalf("claims must go oldest first across organisations: %+v", second)
	}
	if err := f.store.SetHealth(ctx, f.orgA, Health{State: ConnectionRateLimited, PausedUntil: now.Add(30 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if skipped := f.claim(now, time.Minute); skipped != nil {
		t.Fatalf("a sample of a paused organisation was claimed: %+v", skipped)
	}
	if early := f.claim(f.base.Add(-time.Hour), time.Minute); early != nil {
		t.Fatalf("a sample was claimed before it was received: %+v", early)
	}
	afterPause := now.Add(31 * time.Second)
	third := f.claim(afterPause, time.Minute)
	if third == nil || third.ID != three.ID {
		t.Fatalf("the pause must end at its time: %+v", third)
	}
	if none := f.claim(afterPause, time.Minute); none != nil {
		t.Fatalf("a leased sample was claimed again: %+v", none)
	}
	expired := now.Add(61 * time.Second)
	again := f.claim(expired, time.Minute)
	if again == nil || again.ID != one.ID || again.Attempts != 2 {
		t.Fatalf("a sample whose lease ran out must be claimed again, oldest first: %+v", again)
	}
	if err := f.store.Requeue(ctx, f.orgA, one.ID); err != nil {
		t.Fatalf("requeue failed: %v", err)
	}
	if err := f.store.Requeue(ctx, f.orgA, one.ID); err == nil {
		t.Fatal("a queued sample was requeued again")
	}
	back := f.claim(expired, time.Minute)
	if back == nil || back.ID != one.ID || back.Attempts != 3 {
		t.Fatalf("a requeued sample must be claimable at once: %+v", back)
	}
	for _, job := range []*Review{back, second, third} {
		if err := f.store.Finish(ctx, job.Org, job.ID, Outcome{State: StateFailed, ErrorClass: "internal", FinishedAt: expired}); err != nil {
			t.Fatalf("finish failed: %v", err)
		}
	}
	if left := f.claim(expired.Add(time.Hour), time.Minute); left != nil {
		t.Fatalf("a finished sample was claimed: %+v", left)
	}
}

func suitePostpone(t *testing.T, f *fixture) {
	ctx := context.Background()
	one := f.sample()
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base, one)
	now := f.base.Add(10 * time.Second)
	if err := f.store.Postpone(ctx, f.orgA, one.ID); err == nil {
		t.Fatal("a sample that was not claimed was postponed")
	}
	for round := range 2 * maxClaims {
		job := f.claim(now, time.Minute)
		if job == nil || job.ID != one.ID || job.Attempts != 1 {
			t.Fatalf("round %d: a postponed sample must be claimable at once and must not count the claim: %+v", round, job)
		}
		if err := f.store.Postpone(ctx, f.orgB, one.ID); err == nil {
			t.Fatal("another organisation postponed the sample")
		}
		if err := f.store.Postpone(ctx, f.orgA, one.ID); err != nil {
			t.Fatalf("postpone failed: %v", err)
		}
	}
	job := f.claim(now, time.Minute)
	if job == nil || job.Attempts != 1 {
		t.Fatalf("claim after the postponements: %+v", job)
	}
	if err := f.store.Requeue(ctx, f.orgA, one.ID); err != nil {
		t.Fatalf("requeue failed: %v", err)
	}
	if again := f.claim(now, time.Minute); again == nil || again.Attempts != 2 {
		t.Fatalf("a requeue keeps counting the claim: %+v", again)
	}
	if err := f.store.Finish(ctx, f.orgA, one.ID, Outcome{State: StateFailed, ErrorClass: "internal", FinishedAt: now}); err != nil {
		t.Fatalf("finish failed: %v", err)
	}
	if err := f.store.Postpone(ctx, f.orgA, one.ID); err == nil {
		t.Fatal("a finished sample was postponed")
	}
}

func suiteClaimConcurrently(t *testing.T, f *fixture) {
	const total = 24
	want := map[string]bool{}
	for index := 0; index < total; index++ {
		sample := f.sample()
		want[sample.ID] = true
		org, site, agent := f.orgA, f.siteA, f.agentA
		if index%2 == 1 {
			org, site, agent = f.orgB, f.siteB, f.agentB
		}
		f.enqueue(org, site, agent, f.base.Add(time.Duration(index)*time.Millisecond), sample)
	}
	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	failures := make(chan error, 8)
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				job, err := f.store.Claim(context.Background(), f.base.Add(time.Minute), time.Hour, nil)
				if err != nil {
					failures <- err
					return
				}
				if job == nil {
					return
				}
				mu.Lock()
				seen[job.ID]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("concurrent claim failed: %v", err)
	}
	if len(seen) != total {
		t.Fatalf("%d of %d samples were claimed", len(seen), total)
	}
	for id, times := range seen {
		if times != 1 || !want[id] {
			t.Fatalf("sample %s was claimed %d times", id, times)
		}
	}
}

func suiteFinishAndList(t *testing.T, f *fixture) {
	ctx := context.Background()
	done := f.reviewed(f.orgA, f.siteA, f.agentA, f.base, 0.25)
	foreign := f.reviewed(f.orgB, f.siteB, f.agentB, f.base.Add(time.Second), 0.5)
	queued := f.sample()
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base.Add(2*time.Second), queued)
	if err := f.store.Finish(ctx, f.orgA, done.ID, Outcome{State: StateFailed, FinishedAt: f.base}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a finished review was finished again: %v", err)
	}
	if err := f.store.Finish(ctx, f.orgB, queued.ID, Outcome{State: StateFailed, FinishedAt: f.base}); err == nil {
		t.Fatal("another organisation finished a review")
	}
	if err := f.store.Requeue(ctx, f.orgB, queued.ID); err == nil {
		t.Fatal("another organisation requeued a review")
	}
	all := f.listed(f.orgA, ReviewFilter{})
	if len(all) != 2 || all[0].ID != queued.ID || all[1].ID != done.ID || all[0].State != StateQueued {
		t.Fatalf("list of the organisation, newest first: %+v", identifiers(all))
	}
	stored := all[1]
	if stored.State != StateReviewed || stored.Scores["contradicts_field_use"] != 0.25 || len(stored.Scores) != 1 || stored.Provider != "celeris" || stored.Model != "celeris-1.1-decision" ||
		stored.InputTokens != 150 || stored.CachedInputTokens != 10 || stored.OutputTokens != 4 || stored.CostNanoUSD != 600_000 || stored.LatencyMS != 180 || stored.ErrorClass != "" || !stored.FinishedAt.Equal(f.base) || stored.Attempts != 1 {
		t.Fatalf("stored outcome: %+v", stored)
	}
	if only := f.listed(f.orgA, ReviewFilter{State: StateReviewed}); len(only) != 1 || only[0].ID != done.ID {
		t.Fatalf("state filter: %v", identifiers(only))
	}
	if page := f.listed(f.orgA, ReviewFilter{Limit: 1}); len(page) != 1 || page[0].ID != queued.ID {
		t.Fatalf("first page: %v", identifiers(page))
	}
	if page := f.listed(f.orgA, ReviewFilter{After: queued.ID, Limit: 5}); len(page) != 1 || page[0].ID != done.ID {
		t.Fatalf("second page: %v", identifiers(page))
	}
	if page := f.listed(f.orgA, ReviewFilter{After: foreign.ID}); len(page) != 0 {
		t.Fatalf("a cursor of another organisation returned rows: %v", identifiers(page))
	}
	if theirs := f.listed(f.orgB, ReviewFilter{}); len(theirs) != 1 || theirs[0].ID != foreign.ID || theirs[0].Org != f.orgB {
		t.Fatalf("list of the other organisation: %v", identifiers(theirs))
	}
	counts, err := f.store.Counts(ctx, f.orgA)
	if err != nil || counts[StateReviewed] != 1 || counts[StateQueued] != 1 || counts[StateFailed] != 0 {
		t.Fatalf("counts: %+v %v", counts, err)
	}
}

func suiteGroup(t *testing.T, f *fixture) {
	ctx := context.Background()
	key := GroupKey{SiteID: f.siteA, RouteID: "search-v1", Location: "query", Field: "q", Trigger: aisample.TriggerUncertain, Provider: "celeris", Model: "celeris-1.1-decision"}
	old := f.reviewed(f.orgA, f.siteA, f.agentA, f.base, 0.1)
	middle := f.reviewed(f.orgA, f.siteA, f.agentA, f.base.Add(10*time.Second), 0.2)
	newest := f.reviewed(f.orgA, f.siteA, f.agentA, f.base.Add(20*time.Second), 0.3)
	f.reviewed(f.orgA, f.siteA, f.agentA, f.base.Add(21*time.Second), 0.4, func(s *aisample.Sample) { s.RouteID = "other-v1" })
	f.reviewed(f.orgA, f.siteA, f.agentA, f.base.Add(22*time.Second), 0.4, func(s *aisample.Sample) { s.Field.Name = "note" })
	f.reviewed(f.orgA, f.siteA, f.agentA, f.base.Add(23*time.Second), 0.4, func(s *aisample.Sample) { s.Field.Location = "body" })
	f.reviewed(f.orgA, f.siteA, f.agentA, f.base.Add(24*time.Second), 0.4, func(s *aisample.Sample) { s.Trigger = aisample.TriggerRandom })
	f.reviewed(f.orgB, f.siteB, f.agentB, f.base.Add(25*time.Second), 0.4)
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base.Add(26*time.Second), f.sample())
	group, err := f.store.Group(ctx, f.orgA, key, f.base.Add(-time.Second), 100)
	if err != nil || len(group) != 3 || group[0].ID != newest.ID || group[1].ID != middle.ID || group[2].ID != old.ID {
		t.Fatalf("group, newest first: %v %v", identifiers(group), err)
	}
	if group[0].Scores["contradicts_field_use"] != 0.3 || group[0].Sample.Field.Length != 13 || group[0].Sample.Outline.Reason != "Q_LENGTH" {
		t.Fatalf("group member: %+v", group[0])
	}
	if since, _ := f.store.Group(ctx, f.orgA, key, f.base, 100); len(since) != 2 {
		t.Fatalf("a review finished exactly at the start of the window must be left out: %v", identifiers(since))
	}
	if limited, _ := f.store.Group(ctx, f.orgA, key, f.base.Add(-time.Second), 2); len(limited) != 2 || limited[0].ID != newest.ID {
		t.Fatalf("limit: %v", identifiers(limited))
	}
	for name, change := range map[string]func(*GroupKey){
		"another site":     func(k *GroupKey) { k.SiteID = f.siteB },
		"another provider": func(k *GroupKey) { k.Provider = "local" },
		"another model":    func(k *GroupKey) { k.Model = "celeris-2" },
	} {
		other := key
		change(&other)
		if found, _ := f.store.Group(ctx, f.orgA, other, f.base.Add(-time.Second), 100); len(found) != 0 {
			t.Fatalf("%s matched: %v", name, identifiers(found))
		}
	}
}

func suiteBudget(t *testing.T, f *fixture) {
	ctx := context.Background()
	month := monthKey(f.base)
	if _, err := f.store.Reserve(ctx, f.orgA, month, 0, 5000, f.base, time.Minute); err == nil {
		t.Fatal("an empty reservation was granted")
	}
	held, err := f.store.Reserve(ctx, f.orgA, month, 1000, 5000, f.base, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Reserve(ctx, f.orgA, month, 4001, 5000, f.base, time.Minute); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("a reservation above the remaining cap was granted: %v", err)
	}
	second, err := f.store.Reserve(ctx, f.orgA, month, 4000, 5000, f.base, time.Minute)
	if err != nil {
		t.Fatalf("a reservation that exactly fills the cap was refused: %v", err)
	}
	budget, err := f.store.Budget(ctx, f.orgA, month, f.base)
	if err != nil || budget.Month != month || budget.ReservedNanoUSD != 5000 || budget.SpentNanoUSD != 0 || budget.UnreconciledNanoUSD != 0 || budget.Used() != 5000 {
		t.Fatalf("budget with two reservations: %+v %v", budget, err)
	}
	if err := f.store.Settle(ctx, f.orgB, held, 1, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another organisation settled the reservation: %v", err)
	}
	if err := f.store.Release(ctx, f.orgB, held); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another organisation released the reservation: %v", err)
	}
	if err := f.store.Settle(ctx, f.orgA, held, 600, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Release(ctx, f.orgA, second); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Release(ctx, f.orgA, second); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a reservation was released twice: %v", err)
	}
	budget, _ = f.store.Budget(ctx, f.orgA, month, f.base)
	if budget.SpentNanoUSD != 600 || budget.ReservedNanoUSD != 0 || budget.UnreconciledNanoUSD != 0 {
		t.Fatalf("budget after settling: %+v", budget)
	}
	lost, err := f.store.Reserve(ctx, f.orgA, month, 1000, 5000, f.base, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := f.store.Reserve(ctx, f.orgA, month, 700, 5000, f.base, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Settle(ctx, f.orgA, unknown, 0, 700); err != nil {
		t.Fatal(err)
	}
	later := f.base.Add(2 * time.Minute)
	budget, _ = f.store.Budget(ctx, f.orgA, month, later)
	if budget.SpentNanoUSD != 600 || budget.UnreconciledNanoUSD != 1700 || budget.ReservedNanoUSD != 0 || budget.Used() != 2300 {
		t.Fatalf("an expired reservation and an unknown charge must be held: %+v", budget)
	}
	if _, err := f.store.Reserve(ctx, f.orgA, month, 2701, 5000, later, time.Minute); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("held amounts must count against the cap: %v", err)
	}
	if err := f.store.Settle(ctx, f.orgA, lost, 400, 0); err != nil {
		t.Fatalf("a late settlement was refused: %v", err)
	}
	budget, _ = f.store.Budget(ctx, f.orgA, month, later)
	if budget.SpentNanoUSD != 1000 || budget.UnreconciledNanoUSD != 700 {
		t.Fatalf("a late settlement must replace the held amount: %+v", budget)
	}
	if other, _ := f.store.Budget(ctx, f.orgB, month, later); other.Used() != 0 {
		t.Fatalf("budget of another organisation moved: %+v", other)
	}
	if next, _ := f.store.Budget(ctx, f.orgA, "2099-01", later); next.Used() != 0 || next.Month != "2099-01" {
		t.Fatalf("another month must start empty: %+v", next)
	}
}

func suiteBudgetConcurrently(t *testing.T, f *fixture) {
	ctx := context.Background()
	month := monthKey(f.base)
	var granted, refused atomic.Int64
	var wg sync.WaitGroup
	failures := make(chan error, 40)
	for worker := 0; worker < 40; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reservation, err := f.store.Reserve(ctx, f.orgA, month, 1000, 10_000, f.base, time.Minute)
			switch {
			case errors.Is(err, ErrBudgetExceeded):
				refused.Add(1)
				return
			case err != nil:
				failures <- err
				return
			}
			granted.Add(1)
			if err := f.store.Settle(ctx, f.orgA, reservation, 1000, 0); err != nil {
				failures <- err
			}
		}()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("concurrent reservation failed: %v", err)
	}
	budget, err := f.store.Budget(ctx, f.orgA, month, f.base)
	if err != nil || granted.Load() != 10 || refused.Load() != 30 || budget.SpentNanoUSD != 10_000 || budget.ReservedNanoUSD != 0 {
		t.Fatalf("forty reservations of 1000 under a cap of 10000: granted %d, refused %d, %+v %v", granted.Load(), refused.Load(), budget, err)
	}
}

func (f *fixture) recommendation(kind string) Recommendation {
	key := RecommendationKey{SiteID: f.siteA, RouteID: "search-v1", Location: "query", Field: "q", Kind: kind, Provider: "celeris", Model: "celeris-1.1-decision"}
	return Recommendation{
		ID: ids.New("rec_"), Key: key, Method: "GET", Route: "/search", ModelVersion: "1.1",
		Evaluation: Evaluation{Question: "contradicts_field_use", Reviews: 5, Agreeing: 4, SharePercent: 80, MeanScore: 0.12, MinScore: 0.05, MaxScore: 0.4, ScoreBound: 0.2, MinReviews: 5, MinSharePercent: 60, WindowStart: f.base.Add(-time.Hour), WindowEnd: f.base},
		Examples:   []Example{{SampleID: "smp_00000000000000000000000001", Excerpt: "garden chairs", Score: 0.05, Truncated: true}},
		Proposal:   &Proposal{Operation: OperationRaiseMaxLength, SiteID: f.siteA, RouteID: "search-v1", Location: "query", Field: "q", MaxLength: 260, ObservedReason: "Q_LENGTH"},
		CreatedAt:  f.base, UpdatedAt: f.base,
	}
}

func suiteRecommendations(t *testing.T, f *fixture) {
	ctx := context.Background()
	draft := f.recommendation(KindRuleMayBeTooStrict)
	created, err := f.store.UpsertOpenRecommendation(ctx, f.orgA, draft)
	if err != nil || created.ID != draft.ID || created.State != RecommendationOpen || created.Org != f.orgA {
		t.Fatalf("new recommendation: %+v %v", created, err)
	}
	if !created.Evaluation.WindowEnd.Equal(f.base) || created.Evaluation.Reviews != 5 || created.Evaluation.MeanScore != 0.12 || len(created.Examples) != 1 || created.Examples[0] != draft.Examples[0] || created.Proposal == nil || *created.Proposal != *draft.Proposal || created.ModelVersion != "1.1" || created.Method != "GET" || created.Route != "/search" {
		t.Fatalf("recommendation round trip: %+v", created)
	}
	noted, err := f.store.RecommendationFeedback(ctx, f.orgA, draft.ID, Feedback{Verdict: FeedbackUseful, Note: "matches support reports", By: f.actorA.UserID, At: f.base},
		AuditEntry{Actor: f.actorA, Action: "ai.recommendation_feedback", TargetType: "ai_recommendation", TargetID: draft.ID, Summary: map[string]any{"verdict": FeedbackUseful}})
	if err != nil || noted.Feedback == nil || noted.Feedback.Verdict != FeedbackUseful || noted.Feedback.Note != "matches support reports" || noted.Feedback.By != f.actorA.UserID || !noted.Feedback.At.Equal(f.base) {
		t.Fatalf("feedback: %+v %v", noted, err)
	}
	if _, err := f.store.RecommendationFeedback(ctx, f.orgB, draft.ID, Feedback{Verdict: FeedbackUseful, At: f.base}, AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another organisation left feedback: %v", err)
	}
	update := f.recommendation(KindRuleMayBeTooStrict)
	update.Evaluation.Reviews, update.Evaluation.Agreeing, update.Proposal, update.NoProposalReason = 9, 8, nil, "verdicts_differ_between_samples"
	update.CreatedAt, update.UpdatedAt = f.base.Add(time.Hour), f.base.Add(time.Hour)
	merged, err := f.store.UpsertOpenRecommendation(ctx, f.orgA, update)
	if err != nil || merged.ID != draft.ID || merged.Evaluation.Reviews != 9 || merged.Proposal != nil || merged.NoProposalReason != "verdicts_differ_between_samples" || !merged.CreatedAt.Equal(f.base) || !merged.UpdatedAt.Equal(f.base.Add(time.Hour)) || merged.Feedback == nil {
		t.Fatalf("an open recommendation must be refreshed in place and keep its feedback: %+v %v", merged, err)
	}
	stale := f.recommendation(KindRuleMayBeTooStrict)
	stale.Evaluation.Reviews, stale.Evaluation.Agreeing = 6, 5
	stale.CreatedAt, stale.UpdatedAt = f.base.Add(30*time.Minute), f.base.Add(30*time.Minute)
	kept, err := f.store.UpsertOpenRecommendation(ctx, f.orgA, stale)
	if err != nil || kept.ID != draft.ID || kept.Evaluation.Reviews != 9 || kept.Proposal != nil || !kept.UpdatedAt.Equal(f.base.Add(time.Hour)) {
		t.Fatalf("an evaluation that started before the stored one must not replace it: %+v %v", kept, err)
	}
	other := f.recommendation(KindFieldAcceptsContradiction)
	if second, err := f.store.UpsertOpenRecommendation(ctx, f.orgA, other); err != nil || second.ID != other.ID {
		t.Fatalf("another kind must get its own recommendation: %+v %v", second, err)
	}
	if cutoff, err := f.store.RecommendationCutoff(ctx, f.orgA, draft.Key); err != nil || !cutoff.IsZero() {
		t.Fatalf("cutoff before any decision: %v %v", cutoff, err)
	}
	all, err := f.store.Recommendations(ctx, f.orgA, RecommendationFilter{})
	if err != nil || len(all) != 2 || all[0].ID != other.ID || all[1].ID != draft.ID {
		t.Fatalf("list, newest first: %+v %v", all, err)
	}
	if page, _ := f.store.Recommendations(ctx, f.orgA, RecommendationFilter{After: other.ID, Limit: 5}); len(page) != 1 || page[0].ID != draft.ID {
		t.Fatalf("second page: %+v", page)
	}
	if theirs, _ := f.store.Recommendations(ctx, f.orgB, RecommendationFilter{}); len(theirs) != 0 {
		t.Fatalf("recommendations leaked: %+v", theirs)
	}
	if page, _ := f.store.Recommendations(ctx, f.orgB, RecommendationFilter{After: draft.ID}); len(page) != 0 {
		t.Fatalf("a cursor of another organisation returned rows: %+v", page)
	}
	if _, err := f.store.Recommendation(ctx, f.orgB, draft.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another organisation read the recommendation: %v", err)
	}
	decidedAt := f.base.Add(2 * time.Hour)
	entry := AuditEntry{Actor: f.actorA, Action: "ai.recommendation_dismiss", TargetType: "ai_recommendation", TargetID: draft.ID, Summary: map[string]any{"kind": KindRuleMayBeTooStrict}}
	if _, err := f.store.DecideRecommendation(ctx, f.orgB, draft.ID, Decision{State: RecommendationDismissed, By: f.actorB.UserID, At: decidedAt}, entry, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another organisation decided the recommendation: %v", err)
	}
	dismissed, err := f.store.DecideRecommendation(ctx, f.orgA, draft.ID, Decision{State: RecommendationDismissed, By: f.actorA.UserID, At: decidedAt, Note: "expected here"}, entry, nil)
	if err != nil || dismissed.State != RecommendationDismissed || dismissed.DecidedBy != f.actorA.UserID || !dismissed.DecidedAt.Equal(decidedAt) || dismissed.DecisionNote != "expected here" || dismissed.DraftRevision != 0 || dismissed.Feedback == nil {
		t.Fatalf("dismissal: %+v %v", dismissed, err)
	}
	if _, err := f.store.DecideRecommendation(ctx, f.orgA, draft.ID, Decision{State: RecommendationApproved, By: f.actorA.UserID, At: decidedAt}, entry, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("a closed recommendation was decided again: %v", err)
	}
	if cutoff, err := f.store.RecommendationCutoff(ctx, f.orgA, draft.Key); err != nil || !cutoff.Equal(decidedAt) {
		t.Fatalf("cutoff after the dismissal: %v %v", cutoff, err)
	}
	if cutoff, _ := f.store.RecommendationCutoff(ctx, f.orgA, other.Key); !cutoff.IsZero() {
		t.Fatalf("the decision moved the cutoff of another key: %v", cutoff)
	}
	fresh := f.recommendation(KindRuleMayBeTooStrict)
	fresh.CreatedAt, fresh.UpdatedAt = f.base.Add(3*time.Hour), f.base.Add(3*time.Hour)
	reopened, err := f.store.UpsertOpenRecommendation(ctx, f.orgA, fresh)
	if err != nil || reopened.ID != fresh.ID || reopened.State != RecommendationOpen || reopened.Feedback != nil {
		t.Fatalf("after a decision a new open recommendation must be created: %+v %v", reopened, err)
	}
	failure := errors.New("draft store is down")
	approve := AuditEntry{Actor: f.actorA, Action: "ai.recommendation_approve", TargetType: "ai_recommendation", TargetID: fresh.ID, Summary: map[string]any{"kind": KindRuleMayBeTooStrict}}
	if _, err := f.store.DecideRecommendation(ctx, f.orgA, fresh.ID, Decision{State: RecommendationApproved, By: f.actorA.UserID, At: decidedAt}, approve, func(Recommendation) (int64, error) { return 0, failure }); !errors.Is(err, failure) {
		t.Fatalf("a failed draft edit must return its error: %v", err)
	}
	if still, _ := f.store.Recommendation(ctx, f.orgA, fresh.ID); still.State != RecommendationOpen {
		t.Fatalf("a failed draft edit closed the recommendation: %+v", still)
	}
	approved, err := f.store.DecideRecommendation(ctx, f.orgA, fresh.ID, Decision{State: RecommendationApproved, By: f.actorA.UserID, At: f.base.Add(4 * time.Hour)}, approve, func(current Recommendation) (int64, error) {
		if current.ID != fresh.ID || current.Proposal == nil || current.Proposal.MaxLength != 260 {
			t.Errorf("the draft edit received another recommendation: %+v", current)
		}
		return 7, nil
	})
	if err != nil || approved.State != RecommendationApproved || approved.DraftRevision != 7 {
		t.Fatalf("approval: %+v %v", approved, err)
	}
	if only, _ := f.store.Recommendations(ctx, f.orgA, RecommendationFilter{State: RecommendationOpen}); len(only) != 1 || only[0].ID != other.ID {
		t.Fatalf("state filter: %+v", only)
	}
	trail := f.audits(f.orgA)
	actions := []string{}
	for _, record := range trail {
		actions = append(actions, record.Action)
	}
	if !reflect.DeepEqual(actions, []string{"ai.recommendation_feedback", "ai.recommendation_dismiss", "ai.recommendation_approve"}) {
		t.Fatalf("audit actions: %v", actions)
	}
	if last := trail[2]; last.TargetID != fresh.ID || last.ActorID != f.actorA.UserID || last.Summary["draft_revision"] != float64(7) || last.Summary["kind"] != KindRuleMayBeTooStrict {
		t.Fatalf("approval audit record: %+v", last)
	}
	if len(f.audits(f.orgB)) != 0 {
		t.Fatal("refused foreign requests wrote audit records")
	}
}

func suiteRecommendationsConcurrently(t *testing.T, f *fixture) {
	ctx := context.Background()
	var wg sync.WaitGroup
	failures := make(chan error, 12)
	for worker := 0; worker < 12; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.store.UpsertOpenRecommendation(ctx, f.orgA, f.recommendation(KindRuleMayBeTooStrict)); err != nil {
				failures <- err
			}
		}()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("concurrent upsert failed: %v", err)
	}
	open, err := f.store.Recommendations(ctx, f.orgA, RecommendationFilter{State: RecommendationOpen})
	if err != nil || len(open) != 1 {
		t.Fatalf("twelve upserts of one key left %d open recommendations: %v", len(open), err)
	}
	var applied, approved atomic.Int64
	outcomes := make(chan error, 12)
	for worker := 0; worker < 12; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.store.DecideRecommendation(ctx, f.orgA, open[0].ID, Decision{State: RecommendationApproved, By: f.actorA.UserID, At: f.base.Add(time.Hour)},
				AuditEntry{Actor: f.actorA, Action: "ai.recommendation_approve", TargetType: "ai_recommendation", TargetID: open[0].ID}, func(Recommendation) (int64, error) {
					applied.Add(1)
					time.Sleep(20 * time.Millisecond)
					return 3, nil
				})
			if err == nil {
				approved.Add(1)
			}
			outcomes <- err
		}()
	}
	wg.Wait()
	close(outcomes)
	for err := range outcomes {
		if err != nil && !errors.Is(err, ErrBusy) && !errors.Is(err, ErrConflict) {
			t.Fatalf("unexpected outcome of a concurrent decision: %v", err)
		}
	}
	if applied.Load() != 1 || approved.Load() != 1 || len(f.audits(f.orgA)) != 1 {
		t.Fatalf("twelve concurrent approvals: %d draft edits, %d approvals, %d audit records", applied.Load(), approved.Load(), len(f.audits(f.orgA)))
	}
}

func suiteAudit(t *testing.T, f *fixture) {
	ctx := context.Background()
	entry := AuditEntry{Actor: f.actorA, Action: "ai.test_run", TargetType: "organization", TargetID: f.orgA, Summary: map[string]any{"provider": "local", "outcome": "ok"}}
	if err := f.store.Audit(ctx, f.orgA, entry); err != nil {
		t.Fatal(err)
	}
	trail := f.audits(f.orgA)
	if len(trail) != 1 || trail[0].Action != "ai.test_run" || trail[0].ActorID != f.actorA.UserID || trail[0].Summary["outcome"] != "ok" || len(f.audits(f.orgB)) != 0 {
		t.Fatalf("audit record: %+v", trail)
	}
}

func suiteConnections(t *testing.T, f *fixture) {
	ctx := context.Background()
	if found, err := f.store.Connections(ctx, f.orgA); err != nil || len(found) != 0 {
		t.Fatalf("a new organisation has no connection: %+v %v", found, err)
	}
	if _, found, err := f.store.Connection(ctx, f.orgA, ProviderCompatible); err != nil || found {
		t.Fatalf("a missing connection: %v %v", found, err)
	}
	sealed := []byte("sealed-value-of-the-first-organisation-0001")
	entry := AuditEntry{Actor: f.actorA, Action: "ai.connection_update", TargetType: "organization", TargetID: f.orgA, Summary: map[string]any{"kind": ProviderCompatible, "key": "replaced"}}
	first, err := f.store.SaveConnection(ctx, f.orgA, ProviderCompatible, func(current Connection, found bool) (Connection, AuditEntry, error) {
		if found || current.Revision != 0 {
			t.Errorf("the first change should start from nothing: %+v", current)
		}
		return Connection{
			Address: "https://models.example.net/v1", DecisionModel: "judge-small", DraftModel: "writer-large", InputPriceNano: 2_000_000_000, OutputPriceNano: 6_500_000_000,
			SealedKey: sealed, KeyUpdatedAt: f.base, KeyUpdatedBy: f.actorA.UserID, UpdatedAt: f.base, UpdatedBy: f.actorA.UserID,
		}, entry, nil
	})
	if err != nil || first.Revision != 1 || first.Kind != ProviderCompatible {
		t.Fatalf("first change: %+v %v", first, err)
	}
	read, found, err := f.store.Connection(ctx, f.orgA, ProviderCompatible)
	if err != nil || !found || read.Address != "https://models.example.net/v1" || read.DecisionModel != "judge-small" || read.DraftModel != "writer-large" || read.InputPriceNano != 2_000_000_000 || read.OutputPriceNano != 6_500_000_000 ||
		string(read.SealedKey) != string(sealed) || !read.KeyUpdatedAt.Equal(f.base) || read.KeyUpdatedBy != f.actorA.UserID || !read.UpdatedAt.Equal(f.base) || read.UpdatedBy != f.actorA.UserID || read.Revision != 1 {
		t.Fatalf("stored connection: %+v %v %v", read, found, err)
	}
	refused := errors.New("refused")
	if _, err := f.store.SaveConnection(ctx, f.orgA, ProviderCompatible, func(current Connection, _ bool) (Connection, AuditEntry, error) {
		current.Address = "https://other.example.net/v1"
		return current, entry, refused
	}); !errors.Is(err, refused) {
		t.Fatalf("a refused change: %v", err)
	}
	second, err := f.store.SaveConnection(ctx, f.orgA, ProviderCompatible, func(current Connection, found bool) (Connection, AuditEntry, error) {
		if !found || current.Address != "https://models.example.net/v1" || current.Revision != 1 {
			t.Errorf("a refused change must leave the row alone: %+v", current)
		}
		current.SealedKey, current.KeyUpdatedAt, current.KeyUpdatedBy = nil, time.Time{}, ""
		current.UpdatedAt = f.base.Add(time.Hour)
		return current, AuditEntry{Actor: f.actorA, Action: "ai.connection_update", TargetType: "organization", TargetID: f.orgA, Summary: map[string]any{"kind": ProviderCompatible, "key": "removed"}}, nil
	})
	if err != nil || second.Revision != 2 || len(second.SealedKey) != 0 {
		t.Fatalf("second change: %+v %v", second, err)
	}
	if read, _, _ := f.store.Connection(ctx, f.orgA, ProviderCompatible); len(read.SealedKey) != 0 || !read.KeyUpdatedAt.IsZero() || read.KeyUpdatedBy != "" || read.Revision != 2 {
		t.Fatalf("a removed key: %+v", read)
	}
	other := []byte("sealed-value-of-the-second-organisation-002")
	if _, err := f.store.SaveConnection(ctx, f.orgB, ProviderCeleris, func(Connection, bool) (Connection, AuditEntry, error) {
		return Connection{SealedKey: other, KeyUpdatedAt: f.base, KeyUpdatedBy: f.actorB.UserID, UpdatedAt: f.base, UpdatedBy: f.actorB.UserID}, AuditEntry{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	mine, _ := f.store.Connections(ctx, f.orgA)
	theirs, _ := f.store.Connections(ctx, f.orgB)
	if len(mine) != 1 || mine[0].Kind != ProviderCompatible || len(theirs) != 1 || theirs[0].Kind != ProviderCeleris || string(theirs[0].SealedKey) != string(other) {
		t.Fatalf("connections must stay with their organisation: %+v %+v", mine, theirs)
	}
	if _, found, _ := f.store.Connection(ctx, f.orgB, ProviderCompatible); found {
		t.Fatal("an organisation read the connection of another")
	}
	if removed, err := f.store.DeleteConnection(ctx, f.orgB, ProviderCompatible, AuditEntry{Actor: f.actorB, Action: "ai.connection_delete"}); err != nil || removed {
		t.Fatalf("an organisation removed the connection of another: %v %v", removed, err)
	}
	removed, err := f.store.DeleteConnection(ctx, f.orgA, ProviderCompatible, AuditEntry{Actor: f.actorA, Action: "ai.connection_delete", TargetType: "organization", TargetID: f.orgA, Summary: map[string]any{"kind": ProviderCompatible}})
	if again, _ := f.store.DeleteConnection(ctx, f.orgA, ProviderCompatible, AuditEntry{Actor: f.actorA, Action: "ai.connection_delete"}); err != nil || !removed || again {
		t.Fatalf("removal: %v %v %v", removed, again, err)
	}
	fresh, err := f.store.SaveConnection(ctx, f.orgA, ProviderCompatible, func(_ Connection, found bool) (Connection, AuditEntry, error) {
		return Connection{Address: "https://models.example.net/v1", DecisionModel: "judge-small", DraftModel: "judge-small", UpdatedAt: f.base, UpdatedBy: f.actorA.UserID}, AuditEntry{}, nil
	})
	if err != nil || fresh.Revision != 1 {
		t.Fatalf("a connection stored again starts a new revision count: %+v %v", fresh, err)
	}
	trail := f.audits(f.orgA)
	if len(trail) != 3 || trail[0].Action != "ai.connection_update" || trail[0].Summary["key"] != "replaced" || trail[1].Summary["key"] != "removed" || trail[2].Action != "ai.connection_delete" || len(f.audits(f.orgB)) != 0 {
		t.Fatalf("audit records of connection changes: %+v", trail)
	}
}

var storeSuite = []struct {
	name string
	run  func(t *testing.T, f *fixture)
}{
	{"settings", suiteSettings},
	{"health", suiteHealth},
	{"enqueue", suiteEnqueue},
	{"claim", suiteClaim},
	{"postpone", suitePostpone},
	{"claim concurrently", suiteClaimConcurrently},
	{"finish and list", suiteFinishAndList},
	{"group", suiteGroup},
	{"budget", suiteBudget},
	{"budget concurrently", suiteBudgetConcurrently},
	{"recommendations", suiteRecommendations},
	{"recommendations concurrently", suiteRecommendationsConcurrently},
	{"audit", suiteAudit},
	{"connections", suiteConnections},
}

func TestMemoryStoreSuite(t *testing.T) {
	for _, item := range storeSuite {
		t.Run(item.name, func(t *testing.T) { item.run(t, memoryFixture(t)) })
	}
}

func TestPostgresStoreSuite(t *testing.T) {
	for _, item := range storeSuite {
		t.Run(item.name, func(t *testing.T) { item.run(t, postgresFixture(t)) })
	}
}
