package sitetest

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/policy"
)

type harness struct {
	t      *testing.T
	app    *core.App
	clock  *coretest.Clock
	mux    *http.ServeMux
	tenant coretest.Tenant
	site   coretest.Site
	agent  core.AgentIdentity
	owner  *coretest.Client
	base   string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	app, clock := coretest.New(t)
	mux := http.NewServeMux()
	Register(mux, app, Deps{Provider: func(context.Context, string) (string, error) { return "ready", nil }})
	h := &harness{t: t, app: app, clock: clock, mux: mux, tenant: coretest.NewTenant(t, app)}
	h.site = coretest.NewSite(t, app, h.tenant, coretest.Unique("shop")+".example.com")
	h.owner = coretest.Login(t, app, mux, h.tenant.UserID)
	h.base = "/api/v1/orgs/" + h.tenant.OrgID + "/sites/" + h.site.SiteID + "/protection-test"
	return h
}

func (h *harness) exec(query string, args ...any) {
	h.t.Helper()
	ctx := context.Background()
	if err := h.app.Tx(ctx, h.tenant.OrgID, h.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, query, args...)
		return err
	}); err != nil {
		h.t.Fatalf("statement failed: %v", err)
	}
}

func (h *harness) text(query string, args ...any) string {
	h.t.Helper()
	out := ""
	ctx := context.Background()
	if err := h.app.Tx(ctx, h.tenant.OrgID, h.tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, args...).Scan(&out)
	}); err != nil {
		h.t.Fatalf("query failed: %v", err)
	}
	return out
}

func (h *harness) verify() {
	h.exec("UPDATE waf.sites SET verified_at = $2 WHERE id = $1", h.site.SiteID, h.app.Now())
}

func (h *harness) connect() {
	h.t.Helper()
	if h.agent.AgentID == "" {
		h.agent = coretest.NewAgent(h.t, h.app, h.tenant, h.site)
	}
	h.exec("UPDATE waf.agents SET status = 'active', last_seen_at = $2 WHERE id = $1", h.agent.AgentID, h.app.Now())
}

func (h *harness) publish(routes []policy.Route) {
	h.t.Helper()
	bundle, err := json.Marshal(policy.Bundle{Format: 1, Version: "rev-1", Routes: routes})
	if err != nil {
		h.t.Fatal(err)
	}
	h.exec("UPDATE waf.policy_versions SET state = 'superseded' WHERE site_id = $1", h.site.SiteID)
	id := h.text(`INSERT INTO waf.policy_versions (org_id, site_id, serial, label, bundle, envelope, checksum, state, source, created_by, created_at)
		SELECT $1, $2, s.n, 'rev-' || s.n, $3, '\x00', repeat('a', 64), 'active', 'draft', $4, $5
		FROM (SELECT coalesce(max(v.serial), 0) + 1 AS n FROM waf.policy_versions v WHERE v.site_id = $2) s RETURNING id::text`,
		h.tenant.OrgID, h.site.SiteID, bundle, h.tenant.UserID, h.app.Now())
	h.exec(`INSERT INTO waf.policy_rollout (site_id, org_id, active_version, updated_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (site_id) DO UPDATE SET active_version = excluded.active_version, updated_at = excluded.updated_at`, h.site.SiteID, h.tenant.OrgID, id, h.app.Now())
}

func (h *harness) ready() {
	h.verify()
	h.connect()
	h.publish(shop())
}

func (h *harness) view(client *coretest.Client) View {
	h.t.Helper()
	var out View
	got := client.Do(http.MethodGet, h.base, nil)
	if got.Status != http.StatusOK {
		h.t.Fatalf("view: %d %s", got.Status, got.Body)
	}
	got.JSON(h.t, &out)
	return out
}

func (h *harness) start() RunView {
	h.t.Helper()
	var out RunView
	got := h.owner.Do(http.MethodPost, h.base+"/runs", nil)
	if got.Status != http.StatusAccepted {
		h.t.Fatalf("start: %d %s", got.Status, got.Body)
	}
	got.JSON(h.t, &out)
	return out
}

func (h *harness) read(id string) RunView {
	h.t.Helper()
	var out RunView
	got := h.owner.Do(http.MethodGet, h.base+"/runs/"+id, nil)
	if got.Status != http.StatusOK {
		h.t.Fatalf("read: %d %s", got.Status, got.Body)
	}
	got.JSON(h.t, &out)
	return out
}

func (h *harness) order(run string) Order {
	h.t.Helper()
	var order Order
	raw := h.text("SELECT c.payload::text FROM waf.agent_commands c JOIN waf.site_tests t ON t.command_id = c.id WHERE t.id = $1 AND c.kind = $2 AND c.state = 'queued'", run, CommandKind)
	if err := json.Unmarshal([]byte(raw), &order); err != nil {
		h.t.Fatal(err)
	}
	return order
}

func (h *harness) answer(run string, report any) {
	h.t.Helper()
	encoded, err := json.Marshal(report)
	if err != nil {
		h.t.Fatal(err)
	}
	h.exec(`UPDATE waf.agent_commands c SET state = 'done', agent_id = $3, delivered_at = $4, finished_at = $4, result = $2
		FROM waf.site_tests t WHERE t.command_id = c.id AND t.id = $1`, run, encoded, h.agent.AgentID, h.app.Now())
}

func (h *harness) fail(run, code string) {
	h.exec(`UPDATE waf.agent_commands c SET state = 'failed', error_code = $2, finished_at = $3 FROM waf.site_tests t WHERE t.command_id = c.id AND t.id = $1`, run, code, h.app.Now())
}

func agentReport(order Order, skip map[int]bool) Report {
	out := Report{Run: order.Run, PolicyVersion: "rev-1", Forwarding: true}
	for _, item := range order.Items {
		if skip[item.N] {
			continue
		}
		got := Outcome{N: item.N, Action: "allow", Origin: "policy", Reason: "POLICY_OK", Route: "search-v1", Mode: "enforce", WouldAction: "allow", Status: 200, MS: 0.8}
		hostile := strings.Contains(item.Query+item.Path+item.Body, "script") || strings.Contains(item.Query, "UNION") || strings.Contains(item.Path, "passwd") || strings.HasPrefix(item.Path, "/.env")
		switch {
		case hostile:
			got.Action, got.WouldAction, got.Origin, got.Reason, got.Status = "block", "block", "security", "SCRIPT_INJECTION", 403
		case item.Forward:
			got.Forwarded, got.OriginStatus = true, 200
		default:
			got.Status = 0
		}
		out.Items = append(out.Items, got)
	}
	return out
}

func TestRunNeedsASiteThatIsReady(t *testing.T) {
	h := newHarness(t)
	refused := func(code string, status int) {
		t.Helper()
		got := h.owner.Do(http.MethodPost, h.base+"/runs", nil)
		if got.Status != status || got.Code() != code {
			t.Fatalf("expected %d %s, got %d %s", status, code, got.Status, got.Body)
		}
	}
	first := h.view(h.owner)
	if first.Checklist != (Checklist{Provider: "ready"}) || first.Planned != 0 || first.Latest != nil || !first.CanRun || first.Hostname != h.site.Hostname || first.ListVersion != DefaultList().Version {
		t.Fatalf("a new site has nothing in place: %+v", first)
	}
	refused("SITE_NOT_VERIFIED", http.StatusConflict)
	h.verify()
	refused("NO_PUBLISHED_ROUTE", http.StatusConflict)
	h.publish([]policy.Route{{ID: "upload-v1", Method: "POST", Path: "/upload", Body: &policy.Body{Kind: policy.BodyMultipart}}})
	if skipped := h.view(h.owner); skipped.Checklist.PublishedRoutes != 1 || skipped.Planned != 0 || len(skipped.Skipped) != 1 || skipped.Skipped[0].Reason != "multipart" {
		t.Fatalf("a route that cannot be tested is named: %+v", skipped)
	}
	refused("NO_TESTABLE_ROUTE", http.StatusConflict)
	h.publish(shop())
	refused("AGENT_UNAVAILABLE", http.StatusServiceUnavailable)
	h.connect()
	ready := h.view(h.owner)
	if ready.Checklist != (Checklist{SiteVerified: true, AgentConnected: true, PublishedRoutes: 4, PolicyLabel: "rev-2", Provider: "ready"}) || ready.Planned < 40 || len(ready.Skipped) != 0 {
		t.Fatalf("a ready site: %+v", ready)
	}
	h.clock.Advance(2 * connectedWindow)
	refused("AGENT_UNAVAILABLE", http.StatusServiceUnavailable)
	if h.text("SELECT count(*)::text FROM waf.site_tests") != "0" || h.text("SELECT count(*)::text FROM waf.agent_commands") != "0" {
		t.Fatal("a refused start left a run or a command behind")
	}
}

func TestRunIsHandedToTheAgentAndItsOutcomesAreCounted(t *testing.T) {
	h := newHarness(t)
	h.ready()
	run := h.start()
	if run.State != StateRunning || run.Counts.Total < 40 || run.Counts.NotRun != run.Counts.Total || run.PolicyLabel != "rev-1" || run.ListVersion != DefaultList().Version || run.CreatedBy != h.tenant.UserID {
		t.Fatalf("a started run: %+v", run.Counts)
	}
	order := h.order(run.ID)
	if order.Run != run.ID || len(order.Items) != run.Counts.Total || len(order.Items) > MaxItems {
		t.Fatalf("the command for the agent: run %s, %d items", order.Run, len(order.Items))
	}
	forwarded := 0
	for _, item := range order.Items {
		if item.Forward && item.Method != http.MethodGet {
			t.Fatalf("a request that is not a GET would be forwarded: %+v", item)
		}
		if item.Forward {
			forwarded++
		}
	}
	lifetime := h.text("SELECT extract(epoch FROM c.expires_at - c.created_at)::int::text FROM waf.agent_commands c JOIN waf.site_tests t ON t.command_id = c.id WHERE t.id = $1", run.ID)
	if forwarded == 0 || lifetime != "90" {
		t.Fatalf("forwarded items %d, command lifetime %s s", forwarded, lifetime)
	}
	if again := h.owner.Do(http.MethodPost, h.base+"/runs", nil); again.Status != http.StatusConflict || again.Code() != "PROTECTION_TEST_RUNNING" {
		t.Fatalf("a second run while one is running: %d %s", again.Status, again.Body)
	}
	if waiting := h.read(run.ID); waiting.State != StateRunning || waiting.FinishedAt != nil {
		t.Fatalf("before the agent answers the run keeps running: %+v", waiting.State)
	}
	h.answer(run.ID, agentReport(order, map[int]bool{3: true}))
	partial := h.read(run.ID)
	if partial.State != StateIncomplete || partial.Counts.NotRun != 1 || partial.Items[3].Outcome != OutcomeNotRun || partial.FinishedAt == nil || !partial.Forwarding || partial.PolicyVersion != "rev-1" {
		t.Fatalf("a run with a missing item is incomplete and keeps what arrived: %+v", partial.Counts)
	}
	counts := partial.Counts
	if counts.HarmlessPassed == 0 || counts.AttacksRefused == 0 || counts.AttacksPassed == 0 || counts.HarmlessRefused != 0 || counts.Answered != counts.Forwarded || counts.Forwarded == 0 ||
		counts.HarmlessPassed+counts.HarmlessRefused+counts.AttacksRefused+counts.AttacksPassed+counts.AttacksObserved+counts.NotRun != counts.Total {
		t.Fatalf("counts: %+v", counts)
	}
	for _, item := range partial.Items {
		switch {
		case item.Word == "script-tag" && (item.Outcome != OutcomeAttackRefused || item.Forwarded || item.Reason != "SCRIPT_INJECTION" || item.Status != 403):
			t.Fatalf("a refused attack never reached the application: %+v", item)
		case item.Word == "baseline" && item.PlannedRoute == "search-v1" && (item.Outcome != OutcomeHarmlessPassed || !item.Forwarded || item.OriginStatus != 200):
			t.Fatalf("a harmless request reached the application: %+v", item)
		case item.Word == "sql-tautology" && item.Outcome != OutcomeAttackPassed:
			t.Fatalf("an attack the agent let through is an attack that passed: %+v", item)
		}
	}
	if limited := h.owner.Do(http.MethodPost, h.base+"/runs", nil); limited.Status != http.StatusTooManyRequests || limited.Code() != "PROTECTION_TEST_RATE_LIMITED" {
		t.Fatalf("a second run within a minute: %d %s", limited.Status, limited.Body)
	}
	h.clock.Advance(61 * time.Second)
	h.connect()
	second := h.start()
	h.answer(second.ID, agentReport(h.order(second.ID), nil))
	if done := h.read(second.ID); done.State != StateFinished || done.Counts.NotRun != 0 || done.FailureCode != "" {
		t.Fatalf("a run with every outcome is finished: %+v", done.Counts)
	}
	if latest := h.view(h.owner).Latest; latest == nil || latest.ID != second.ID || latest.State != StateFinished {
		t.Fatalf("the page shows the latest run: %+v", latest)
	}
	audit := h.text("SELECT string_agg(action || ' ' || summary::text, E'\n' ORDER BY id) FROM waf.audit_log WHERE action LIKE 'site.protection_%'")
	if strings.Count(audit, "site.protection_test ") != 2 || strings.Count(audit, "site.protection_result ") != 2 || !strings.Contains(audit, `"state": "incomplete"`) || !strings.Contains(audit, `"attacks_passed"`) {
		t.Fatalf("every run and its result are in the audit trail: %s", audit)
	}
}

func TestRunEndsWhenTheAgentDoesNotAnswerOrAnswersBadly(t *testing.T) {
	h := newHarness(t)
	h.ready()
	next := func() RunView {
		h.clock.Advance(61 * time.Second)
		h.connect()
		return h.start()
	}
	silent := h.start()
	h.clock.Advance(89 * time.Second)
	if waiting := h.read(silent.ID); waiting.State != StateRunning {
		t.Fatalf("inside its time the run keeps waiting: %s", waiting.State)
	}
	h.clock.Advance(2 * time.Second)
	if late := h.read(silent.ID); late.State != StateFailed || late.FailureCode != "AGENT_TIMEOUT" || late.Counts.NotRun != late.Counts.Total {
		t.Fatalf("a run without an answer ends after its time: %s %s", late.State, late.FailureCode)
	}
	busy := next()
	h.fail(busy.ID, "PROBE_BUSY")
	if got := h.read(busy.ID); got.State != StateFailed || got.FailureCode != "PROBE_BUSY" {
		t.Fatalf("a refusal of the agent is shown with its code: %s %s", got.State, got.FailureCode)
	}
	foreign := next()
	report := agentReport(h.order(foreign.ID), nil)
	report.Run = silent.ID
	h.answer(foreign.ID, report)
	if got := h.read(foreign.ID); got.State != StateFailed || got.FailureCode != "AGENT_RESULT_INVALID" {
		t.Fatalf("an answer for another run is not accepted: %s %s", got.State, got.FailureCode)
	}
	odd := next()
	h.answer(odd.ID, map[string]any{"run": odd.ID, "forwarding": false, "model_decision": "skipped", "items": []map[string]any{
		{"n": 0, "action": "allow", "status": 0, "reason": "POLICY_OK", "error": "not_forwarded"},
		{"n": 1, "action": "delete everything", "reason": "<script>", "route": strings.Repeat("r", 200)},
		{"n": 999, "action": "block"},
		{"n": 2, "error": "not_run"},
	}})
	got := h.read(odd.ID)
	if got.State != StateIncomplete || got.Forwarding || got.ModelDecision != "skipped" || got.Items[0].Outcome != OutcomeHarmlessPassed || got.Items[0].Error != "not_forwarded" ||
		got.Items[1].Outcome != OutcomeNotRun || got.Items[1].Reason != "" || got.Items[1].Route != "" || got.Items[2].Outcome != OutcomeNotRun {
		t.Fatalf("an answer is cleaned before it is stored and shown: %+v", got.Items[:3])
	}
	if stored := h.text("SELECT result::text FROM waf.site_tests WHERE id = $1", odd.ID); strings.Contains(stored, "script") || strings.Contains(stored, `"n": 999`) || strings.Contains(stored, "delete everything") {
		t.Fatalf("unclean values were stored: %s", stored)
	}
}

func TestOnlyPublishingRolesStartARunAndRunsStayWithTheirOrganisation(t *testing.T) {
	h := newHarness(t)
	h.ready()
	for role, may := range map[string]bool{core.RoleAdmin: true, core.RolePublisher: true, core.RoleDeveloper: false, core.RoleAnalyst: false, core.RoleReadOnly: false} {
		member := coretest.NewMember(t, h.app, h.tenant, role)
		client := coretest.Login(t, h.app, h.mux, member.UserID)
		if view := h.view(client); view.CanRun != may || view.Checklist.PublishedRoutes != 4 {
			t.Fatalf("%s reads the page: %+v", role, view.Checklist)
		}
		got := client.Do(http.MethodPost, h.base+"/runs", nil)
		if may && got.Status != http.StatusAccepted || !may && (got.Status != http.StatusForbidden || got.Code() != "PERMISSION_DENIED") {
			t.Fatalf("%s starts a run: %d %s", role, got.Status, got.Body)
		}
		if may {
			var run RunView
			got.JSON(t, &run)
			h.fail(run.ID, "PROBE_UNAVAILABLE")
			h.read(run.ID)
			h.clock.Advance(61 * time.Second)
			h.connect()
		}
	}
	run := h.start()
	other := coretest.NewTenant(t, h.app)
	stranger := coretest.Login(t, h.app, h.mux, other.UserID)
	for _, path := range []string{h.base, h.base + "/runs/" + run.ID} {
		if got := stranger.Do(http.MethodGet, path, nil); got.Status == http.StatusOK || strings.Contains(string(got.Body), run.ID) {
			t.Fatalf("another organisation read %s: %d", path, got.Status)
		}
	}
	if got := stranger.Do(http.MethodPost, h.base+"/runs", nil); got.Status == http.StatusAccepted {
		t.Fatal("another organisation started a run")
	}
	ctx := context.Background()
	seen := -1
	if err := h.app.Tx(ctx, other.OrgID, other.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM waf.site_tests").Scan(&seen)
	}); err != nil || seen != 0 {
		t.Fatalf("row-level security lets another organisation see %d runs: %v", seen, err)
	}
	if rule := h.text("SELECT confdeltype::text FROM pg_constraint WHERE conrelid = 'waf.site_tests'::regclass AND contype = 'f'"); rule != "c" {
		t.Fatalf("runs must be removed with their site and organisation, the rule is %q", rule)
	}
	if got := h.owner.Do(http.MethodGet, h.base+"/runs/"+h.site.SiteID, nil); got.Status != http.StatusNotFound || got.Code() != "PROTECTION_TEST_UNKNOWN" {
		t.Fatalf("an unknown run: %d %s", got.Status, got.Body)
	}
}

func TestOldRunsAreRemoved(t *testing.T) {
	h := newHarness(t)
	h.ready()
	for index := range 25 {
		h.exec(`INSERT INTO waf.site_tests (org_id, site_id, command_id, state, list_version, items, created_at, expires_at, finished_at)
			VALUES ($1, $2, gen_random_uuid(), 'finished', '2026-12-21.1', '[]'::jsonb, $3, $3, $3)`, h.tenant.OrgID, h.site.SiteID, h.app.Now().Add(-time.Duration(index+1)*time.Hour))
	}
	run := h.start()
	if kept := h.text("SELECT count(*)::text FROM waf.site_tests WHERE site_id = $1", h.site.SiteID); kept != "20" {
		t.Fatalf("%s runs are kept, the limit is 20", kept)
	}
	if h.text("SELECT count(*)::text FROM waf.site_tests WHERE id = $1", run.ID) != "1" {
		t.Fatal("the new run was removed")
	}
}

func TestWhatTheModelSaidIsKeptWithTheRunAndBadModelPartsAreRefused(t *testing.T) {
	h := newHarness(t)
	h.ready()
	run := h.start()
	order := h.order(run.ID)
	report := agentReport(order, nil)
	report.ModelDecision = "asked"
	if len(report.Items) < 14 {
		t.Fatalf("the plan is too short for this test: %d", len(report.Items))
	}
	good := map[int]Model{
		0: {State: "scored", Score: 0.93, Field: "query.q", WouldBlock: true, Blocked: true},
		1: {State: "scored", Score: 0.12, Field: "query.q"},
		2: {State: "not_asked"},
		3: {State: "unavailable"},
		4: {State: "scored", Score: 0.88, Field: "body.message", WouldBlock: true},
		5: {State: "refused"},
		6: {State: "unjudged", Field: "body.message", WouldBlock: true, Blocked: true},
	}
	bad := map[int]Model{
		7:  {State: "maybe", Score: 0.5, Field: "query.q"},
		8:  {State: "scored", Score: 1.5, Field: "query.q", WouldBlock: true},
		9:  {State: "scored", Score: -0.1, Field: "query.q"},
		10: {State: "scored", Score: 0.4, Field: "query.<script>"},
		11: {State: "scored", Score: 0.4, Field: "query." + strings.Repeat("q", 200)},
		12: {State: "scored", Score: 0.9, Field: "query.q", Blocked: true},
		13: {State: "not_asked", Score: 0.9, WouldBlock: true},
	}
	for index := range report.Items {
		n := report.Items[index].N
		if part, ok := good[n]; ok {
			report.Items[index].Model = &part
		}
		if part, ok := bad[n]; ok {
			report.Items[index].Model = &part
		}
	}
	h.answer(run.ID, report)
	got := h.read(run.ID)
	if got.State != StateFinished || got.ModelDecision != "asked" || got.Counts.ModelFlagged != 3 {
		t.Fatalf("a run with model parts: %s %q %+v", got.State, got.ModelDecision, got.Counts)
	}
	for _, item := range got.Items {
		part, kept := good[item.N]
		switch {
		case kept && (item.Model == nil || *item.Model != part):
			t.Fatalf("item %d: the model part %+v was not kept as %+v", item.N, item.Model, part)
		case !kept && item.Model != nil:
			t.Fatalf("item %d: a bad or missing model part was shown: %+v", item.N, item.Model)
		case item.Outcome == OutcomeNotRun:
			t.Fatalf("item %d: a bad model part must not cost the outcome: %+v", item.N, item)
		}
	}
	stored := h.text("SELECT result::text FROM waf.site_tests WHERE id = $1", run.ID)
	if !strings.Contains(stored, `"would_block": true`) || !strings.Contains(stored, `"not_asked"`) || strings.Contains(stored, "maybe") || strings.Contains(stored, "<script>") || strings.Contains(stored, "1.5") || strings.Contains(stored, "qqqq") {
		t.Fatalf("the stored result: %s", stored)
	}
	raw := h.owner.Do(http.MethodGet, h.base+"/runs/"+run.ID, nil)
	if !strings.Contains(string(raw.Body), `"model":null`) || !strings.Contains(string(raw.Body), `"model_flagged":3`) {
		t.Fatalf("items without a model part carry null: %s", raw.Body)
	}
	audit := h.text("SELECT summary::text FROM waf.audit_log WHERE action = 'site.protection_result' ORDER BY id DESC LIMIT 1")
	if !strings.Contains(audit, `"model_flagged": 3`) {
		t.Fatalf("the audit entry of the result: %s", audit)
	}
}
