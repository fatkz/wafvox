package review_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/policies"
	"wafcore/internal/control/review"
	"wafcore/internal/ids"
	"wafcore/internal/policy"
)

type mover interface {
	Now() time.Time
	Advance(d time.Duration)
}

type hostClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *hostClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *hostClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type steppedClock struct {
	inner mover
}

func (c steppedClock) Now() time.Time {
	return c.inner.Now()
}

func (c steppedClock) Sleep(ctx context.Context, d time.Duration) error {
	if d > 0 {
		c.inner.Advance(d)
	}
	return ctx.Err()
}

type fixedClassifier struct {
	provider string
	model    string
	score    float64
	cost     int64
	calls    int
}

func (c *fixedClassifier) Classify(_ context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
	c.calls++
	scores := map[string]float64{}
	for _, question := range req.Questions {
		scores[question.Name] = c.score
	}
	return ai.Classification{Scores: scores, Usage: ai.Usage{Provider: c.provider, Model: c.model, InputTokens: 150, OutputTokens: 4, CostNanoUSD: c.cost, Latency: 90 * time.Millisecond}}, nil
}

type fixedDrafter struct {
	calls int
}

func (d *fixedDrafter) Draft(context.Context, ai.DraftRequest) (ai.DraftResult, error) {
	d.calls++
	longest := 100
	draft := ai.PolicyDraft{Parameters: []ai.ParameterDraft{{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Required: true, MaxLength: &longest}}}
	return ai.DraftResult{Draft: draft, Usage: ai.Usage{Provider: review.ProviderCeleris, Model: "celeris-1", InputTokens: 900, OutputTokens: 300, CostNanoUSD: 2_000_000}}, nil
}

type fixedExternal struct {
	classifier *fixedClassifier
	drafter    *fixedDrafter
}

func (e fixedExternal) Classifier() ai.Classifier {
	return e.classifier
}

func (e fixedExternal) EstimateClassify(ai.ClassifyRequest) (int64, error) {
	return 1_000_000, nil
}

func (e fixedExternal) Drafter() ai.Drafter {
	return e.drafter
}

func (e fixedExternal) EstimateDraft(ai.DraftRequest) (int64, error) {
	return 5_000_000, nil
}

type world struct {
	t        *testing.T
	app      *core.App
	clock    mover
	tenant   coretest.Tenant
	site     coretest.Site
	agent    core.AgentIdentity
	owner    *core.Actor
	outsider *core.Actor
	local    *fixedClassifier
	external fixedExternal
	svc      *review.Service
	actions  func() string
	applied  *[]review.Proposal
}

func (w *world) models() {
	w.local = &fixedClassifier{provider: review.ProviderLocal, model: "local-rules-0", score: 0.02}
	w.external = fixedExternal{classifier: &fixedClassifier{provider: review.ProviderCeleris, model: "celeris-1.1-decision", score: 0.9, cost: 600_000}, drafter: &fixedDrafter{}}
}

func newHostWorld(t *testing.T) *world {
	t.Helper()
	const org, other, user = "0a000000-0000-4000-8000-00000000000a", "0b000000-0000-4000-8000-00000000000b", "c1000000-0000-4000-8000-000000000001"
	w := &world{t: t, clock: &hostClock{now: time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)}}
	w.tenant = coretest.Tenant{OrgID: org, UserID: user}
	w.site = coretest.Site{SiteID: "5a000000-0000-4000-8000-00000000000a"}
	w.agent = core.AgentIdentity{AgentID: "a1000000-0000-4000-8000-000000000001", OrgID: org, SiteID: w.site.SiteID}
	w.owner = &core.Actor{Kind: "user", UserID: user, OrgID: org, Role: core.RoleOwner}
	w.outsider = &core.Actor{Kind: "user", UserID: user, OrgID: other, Role: core.RoleOwner}
	w.models()
	store := review.NewMemory()
	w.actions = func() string {
		out := []string{}
		for _, record := range store.AuditTrail(org) {
			out = append(out, record.Action)
		}
		return strings.Join(out, ",")
	}
	w.applied = &[]review.Proposal{}
	svc, err := review.New(review.Deps{Store: store, Clock: steppedClock{inner: w.clock}, Local: w.local, External: w.external, KeyID: "0123456789abcdef", Drafts: hostEditor{applied: w.applied}})
	if err != nil {
		t.Fatal(err)
	}
	w.svc = svc
	return w
}

func value[T any](in T) *T {
	return &in
}

func noteRoute() policy.Route {
	shortest, longest := 1, 100
	return policy.Route{ID: "order-note-v1", Method: "POST", Path: "/orders/note", Mode: "enforce", Query: []policy.Param{}, AdditionalQuery: "reject",
		Body: &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{{Name: "note", Type: "string", Required: true, MinLength: &shortest, MaxLength: &longest}}}}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	app, clock := coretest.New(t)
	clock.Advance(60 * 365 * 24 * time.Hour)
	w := &world{t: t, app: app, clock: clock, tenant: coretest.NewTenant(t, app)}
	w.site = coretest.NewSite(t, app, w.tenant, "shop.example.com")
	w.agent = coretest.NewAgent(t, app, w.tenant, w.site)
	w.owner = &core.Actor{Kind: "user", UserID: w.tenant.UserID, OrgID: w.tenant.OrgID, Role: core.RoleOwner}
	stranger := coretest.NewTenant(t, app)
	w.outsider = &core.Actor{Kind: "user", UserID: stranger.UserID, OrgID: stranger.OrgID, Role: core.RoleOwner}
	w.models()
	w.actions = func() string {
		var actions string
		w.scalar("SELECT coalesce(string_agg(action, ',' ORDER BY id), '') FROM waf.audit_log WHERE action LIKE 'ai.%'", &actions)
		return actions
	}
	store := review.NewPostgres(app)
	ctx := context.Background()
	later := clock.Now().Add(100 * 365 * 24 * time.Hour)
	for {
		job, err := store.Claim(ctx, later, time.Second, nil)
		if err != nil {
			t.Fatalf("queue could not be emptied: %v", err)
		}
		if job == nil {
			break
		}
		if err := store.Finish(ctx, job.Org, job.ID, review.Outcome{State: review.StateExpired, ErrorClass: "expired", FinishedAt: clock.Now()}); err != nil {
			t.Fatalf("leftover sample could not be closed: %v", err)
		}
	}
	routes, err := json.Marshal([]policy.Route{noteRoute()})
	if err != nil {
		t.Fatal(err)
	}
	err = app.Tx(ctx, w.tenant.OrgID, w.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.policy_drafts (site_id, org_id, routes, updated_by, updated_at) VALUES ($1, $2, $3, $4, $5)", w.site.SiteID, w.tenant.OrgID, routes, w.tenant.UserID, clock.Now())
		return err
	})
	if err != nil {
		t.Fatalf("policy draft could not be created: %v", err)
	}
	svc, err := review.New(review.Deps{Store: store, Clock: steppedClock{inner: w.clock}, Local: w.local, External: w.external, KeyID: "0123456789abcdef", Drafts: policies.NewDraftEditor(app)})
	if err != nil {
		t.Fatal(err)
	}
	w.svc = svc
	return w
}

func (w *world) scalar(query string, into any, args ...any) {
	w.t.Helper()
	ctx := context.Background()
	err := w.app.Tx(ctx, w.tenant.OrgID, w.tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, args...).Scan(into)
	})
	if err != nil {
		w.t.Fatalf("query failed: %s: %v", query, err)
	}
}

func (w *world) note(length int) aisample.Sample {
	now := w.clock.Now()
	return aisample.Sample{
		ID: ids.NewAt("smp_", now), At: now, RouteID: "order-note-v1", PolicyVersion: "rev-1", Trigger: aisample.TriggerUncertain,
		Field:   aisample.Field{Name: "note", Location: "body", Type: "string", Length: length, Purpose: "Delivery note for the courier"},
		Excerpt: "please ring the bell twice",
		Outline: aisample.Outline{Method: "POST", Route: "/orders/note", BodyKind: "json", BodyBytes: length + 20, Action: "block", Reason: "NOTE_LENGTH",
			Params: []aisample.Shape{{Name: "note", Location: "body", Type: "string", Length: length}}},
	}
}

func (w *world) drain() int {
	w.t.Helper()
	handled := 0
	for handled < 500 {
		found, err := w.svc.ProcessNext(context.Background())
		if err != nil {
			w.t.Fatalf("worker step failed: %v", err)
		}
		if !found {
			return handled
		}
		handled++
	}
	w.t.Fatal("worker did not finish")
	return handled
}

type hostEditor struct {
	applied *[]review.Proposal
}

func (e hostEditor) Apply(_ context.Context, _ *core.Actor, change review.Proposal) (int64, error) {
	*e.applied = append(*e.applied, change)
	return 2, nil
}

func TestReviewFlowEndsInOneDraftEdit(t *testing.T) {
	w := newHostWorld(t)
	approvalFlow(t, w)
	if len(*w.applied) != 1 || (*w.applied)[0].MaxLength != 260 || (*w.applied)[0].RouteID != "order-note-v1" || (*w.applied)[0].SiteID != w.site.SiteID {
		t.Fatalf("draft edits: %+v", *w.applied)
	}
	if actions := w.actions(); actions != "ai.settings_update,ai.recommendation_approve" {
		t.Fatalf("audit actions: %s", actions)
	}
}

func TestPostgresReviewFlowEndsInADraftEditOnly(t *testing.T) {
	w := newWorld(t)
	approvalFlow(t, w)
	var routes string
	var revision int64
	w.scalar("SELECT routes::text FROM waf.policy_drafts WHERE site_id = $1", &routes, w.site.SiteID)
	w.scalar("SELECT revision FROM waf.policy_drafts WHERE site_id = $1", &revision, w.site.SiteID)
	if revision != 2 || !strings.Contains(routes, `"max_length": 260`) || strings.Contains(routes, `"max_length": 100`) {
		t.Fatalf("policy draft after the approval: revision %d, %s", revision, routes)
	}
	versions, rollouts := 0, 0
	w.scalar("SELECT count(*) FROM waf.policy_versions", &versions)
	w.scalar("SELECT count(*) FROM waf.policy_rollout WHERE active_version IS NOT NULL", &rollouts)
	if versions != 0 || rollouts != 0 {
		t.Fatalf("the approval published something: %d versions, %d active rollouts", versions, rollouts)
	}
	var actions string
	w.scalar("SELECT string_agg(action, ',' ORDER BY id) FROM waf.audit_log WHERE action LIKE 'ai.%' OR action = 'policy.draft_update'", &actions)
	if actions != "ai.settings_update,policy.draft_update,ai.recommendation_approve" {
		t.Fatalf("audit actions: %s", actions)
	}
	var summary string
	w.scalar("SELECT summary::text FROM waf.audit_log WHERE action = 'ai.recommendation_approve'", &summary)
	for _, expected := range []string{`"draft_revision": 2`, `"max_length": 260`, `"operation": "raise_max_length"`} {
		if !strings.Contains(summary, expected) {
			t.Fatalf("approval audit summary lacks %s: %s", expected, summary)
		}
	}
	if strings.Contains(summary, "ring the bell") {
		t.Fatalf("approval audit summary carries sample text: %s", summary)
	}
}

func approvalFlow(t *testing.T, w *world) {
	ctx := context.Background()
	sampling := &aisample.Sampling{Enabled: true, RandomPerMillion: 1000, UncertainPerMillion: 1_000_000, PerMinute: 600, Queue: 256}
	if view, err := w.svc.Settings(ctx, w.owner); err != nil || view.Provider != review.ProviderLocal || view.TrafficReview || view.Revision != 0 || !view.KeyInstalled {
		t.Fatalf("defaults from the database: %+v %v", view, err)
	}
	if reply, err := w.svc.Intake(ctx, &w.agent, []aisample.Sample{w.note(180)}); err != nil || reply.Refused != "TRAFFIC_REVIEW_DISABLED" || reply.Accepted != 0 {
		t.Fatalf("intake with default settings: %+v %v", reply, err)
	}
	saved, err := w.svc.UpdateSettings(ctx, w.owner, review.SettingsInput{TrafficReview: value(true), Sampling: sampling})
	if err != nil || !saved.TrafficReview || saved.Revision != 1 || saved.UpdatedBy == nil || *saved.UpdatedBy != w.tenant.UserID {
		t.Fatalf("settings change: %+v %v", saved, err)
	}
	batch := []aisample.Sample{}
	for _, length := range []int{180, 260, 240, 199, 251} {
		batch = append(batch, w.note(length))
	}
	reply, err := w.svc.Intake(ctx, &w.agent, append(batch, batch[0]))
	if err != nil || reply.Accepted != 5 || reply.Duplicates != 1 || !reply.Sampling.Enabled {
		t.Fatalf("intake: %+v %v", reply, err)
	}
	if handled := w.drain(); handled != 5 || w.local.calls != 5 || w.external.classifier.calls != 0 {
		t.Fatalf("worker handled %d samples with %d local and %d external calls", handled, w.local.calls, w.external.classifier.calls)
	}
	state, err := w.svc.Status(ctx, w.owner)
	if err != nil || state.Connection != review.ConnectionLocal || state.Reviews[review.StateReviewed] != 5 || state.QueueDepth != 0 || state.Spent != "0.000000000" {
		t.Fatalf("status after local reviews: %+v %v", state, err)
	}
	page, err := w.svc.Samples(ctx, w.owner, review.SampleQuery{Limit: 3})
	if err != nil || len(page.Items) != 3 || page.Next == nil || page.Items[0].State != review.StateReviewed || page.Items[0].SiteID != w.site.SiteID || page.Items[0].Cost != "0.000000000" {
		t.Fatalf("sample list: %+v %v", page, err)
	}
	recs, err := w.svc.Recommendations(ctx, w.owner, review.RecommendationQuery{})
	if err != nil || len(recs.Items) != 1 {
		t.Fatalf("recommendations: %+v %v", recs, err)
	}
	rec := recs.Items[0]
	if rec.Kind != review.KindRuleMayBeTooStrict || rec.Evaluation.Reviews != 5 || !rec.ProposedChange.Available || rec.ProposedChange.Change.MaxLength != 260 || rec.ProposedChange.Change.SiteID != w.site.SiteID || len(rec.Examples) != 3 {
		t.Fatalf("recommendation: %+v", rec)
	}

	outsider := w.outsider
	if theirs, err := w.svc.Recommendations(ctx, outsider, review.RecommendationQuery{}); err != nil || len(theirs.Items) != 0 {
		t.Fatalf("another organisation sees recommendations: %+v %v", theirs, err)
	}
	if _, err := w.svc.Approve(ctx, outsider, rec.ID); review.CodeOf(err) != "RECOMMENDATION_UNKNOWN" {
		t.Fatalf("another organisation approved the recommendation: %v", err)
	}
	if list, err := w.svc.Samples(ctx, outsider, review.SampleQuery{}); err != nil || len(list.Items) != 0 {
		t.Fatalf("another organisation sees samples: %+v %v", list, err)
	}

	approved, err := w.svc.Approve(ctx, w.owner, rec.ID)
	if err != nil || approved.State != review.RecommendationApproved || approved.DraftRevision == nil || *approved.DraftRevision != 2 {
		t.Fatalf("approval: %+v %v", approved, err)
	}
	if _, err := w.svc.Approve(ctx, w.owner, rec.ID); review.CodeOf(err) != "RECOMMENDATION_CLOSED" {
		t.Fatalf("second approval: %v", err)
	}
}

func TestExternalReviewAndDraftAssistShareOneBudget(t *testing.T) {
	sharedBudget(t, newHostWorld(t))
}

func TestPostgresExternalReviewAndDraftAssistShareOneBudget(t *testing.T) {
	sharedBudget(t, newWorld(t))
}

func sharedBudget(t *testing.T, w *world) {
	ctx := context.Background()
	in := review.SettingsInput{
		Provider: value(review.ProviderCeleris), ExternalCalls: value(true), Acknowledgement: value(review.ExternalAcknowledgement), PrivacyConfirmed: value(true),
		MonthlyCap: value("0.0080"), TrafficReview: value(true), DraftAssist: value(true),
		Sampling: &aisample.Sampling{Enabled: true, RandomPerMillion: 1000, UncertainPerMillion: 1_000_000, PerMinute: 600, Queue: 256},
	}
	saved, err := w.svc.UpdateSettings(ctx, w.owner, in)
	if err != nil || saved.Provider != review.ProviderCeleris || saved.MonthlyCap != "0.008000000" || saved.PrivacyConfirmedBy == nil || *saved.PrivacyConfirmedBy != w.tenant.UserID {
		t.Fatalf("switch to the external provider: %+v %v", saved, err)
	}
	assist, err := w.svc.DraftAssist(ctx, w.owner, ai.DraftRequest{Method: "GET", Path: "/search", Description: "Product search with a required q parameter."})
	if err != nil || !assist.Used || assist.Cost != "0.002000000" || w.external.drafter.calls != 1 {
		t.Fatalf("draft assist: %+v %v", assist, err)
	}
	batch := []aisample.Sample{}
	for len(batch) < 10 {
		batch = append(batch, w.note(180+len(batch)))
	}
	reply, err := w.svc.Intake(ctx, &w.agent, batch)
	if err != nil || reply.Accepted != 10 {
		t.Fatalf("intake: %+v %v", reply, err)
	}
	w.drain()
	state, err := w.svc.Status(ctx, w.owner)
	if err != nil {
		t.Fatal(err)
	}
	if state.Connection != review.ConnectionReady || state.Spent != "0.007400000" || state.Reserved != "0.000000000" || state.Unreconciled != "0.000000000" || state.Cap != "0.008000000" {
		t.Fatalf("one draft of 0.002 and nine reviews of 0.0006 are what a cap of 0.008 allows with an estimate of 0.001 per review: %+v", state)
	}
	if state.Reviews[review.StateReviewed] != 9 || state.Reviews[review.StateSkippedBudget] != 1 || w.external.classifier.calls != 9 {
		t.Fatalf("review states: %+v with %d calls", state.Reviews, w.external.classifier.calls)
	}
	later, err := w.svc.DraftAssist(ctx, w.owner, ai.DraftRequest{Method: "GET", Path: "/search", Description: "Product search with a required q parameter."})
	if err != nil || later.Used || later.Reason != "BUDGET_EXCEEDED" || w.external.drafter.calls != 1 {
		t.Fatalf("a draft above the remaining cap: %+v %v", later, err)
	}
	result, err := w.svc.Test(ctx, w.owner)
	if err != nil || result.Outcome != "budget" || w.external.classifier.calls != 9 {
		t.Fatalf("a test above the remaining cap: %+v %v", result, err)
	}
	if actions := w.actions(); actions != "ai.settings_update,ai.draft_assist,ai.draft_assist,ai.test_run" {
		t.Fatalf("audit actions: %s", actions)
	}
	if other, err := w.svc.Status(ctx, w.outsider); err != nil || other.Spent != "0.000000000" || other.Connection != review.ConnectionDisabled {
		t.Fatalf("status of another organisation: %+v %v", other, err)
	}
}
