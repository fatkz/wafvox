package sitetest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

const (
	StateRunning    = "running"
	StateFinished   = "finished"
	StateIncomplete = "incomplete"
	StateFailed     = "failed"

	OutcomeHarmlessPassed  = "harmless_passed"
	OutcomeHarmlessRefused = "harmless_refused"
	OutcomeAttackRefused   = "attack_refused"
	OutcomeAttackPassed    = "attack_passed"
	OutcomeAttackObserved  = "attack_observed"
	OutcomeNotRun          = "not_run"

	ProviderUnknown = "unknown"

	ModelScored   = "scored"
	ModelUnjudged = "unjudged"
	ModelNotAsked = "not_asked"

	defaultLifetime = 90 * time.Second
	connectedWindow = 90 * time.Second
	runWindow       = time.Minute
	keptRuns        = 20
	maxResultBytes  = 256 << 10
	storeDown       = "STORE_UNAVAILABLE"
)

var (
	machineWord = regexp.MustCompile(`^[A-Za-z0-9_.:-]{0,100}$`)
	actions     = map[string]bool{"allow": true, "block": true, "rate_limit": true}
	modelStates = map[string]bool{ModelScored: true, "unavailable": true, "refused": true, "busy": true, "paused": true, ModelUnjudged: true, ModelNotAsked: true}
	modelField  = regexp.MustCompile(`^(path|query|header|body)\.[A-Za-z0-9_.\[\]-]{1,128}$`)
)

type Deps struct {
	Provider func(ctx context.Context, org string) (string, error)
	List     *List
	Lifetime time.Duration
}

type service struct {
	app      *core.App
	provider func(ctx context.Context, org string) (string, error)
	list     List
	lifetime time.Duration
}

type problem struct {
	status int
	code   string
}

func (p *problem) Error() string {
	return p.code
}

func reject(status int, code string) error {
	return &problem{status: status, code: code}
}

func failed(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var known *problem
	if errors.As(err, &known) {
		core.Fail(w, known.status, known.code)
		return true
	}
	core.Fail(w, http.StatusServiceUnavailable, storeDown)
	return true
}

func Register(mux *http.ServeMux, app *core.App, deps Deps) {
	s := &service{app: app, provider: deps.Provider, lifetime: deps.Lifetime}
	if deps.List != nil {
		s.list = *deps.List
	} else {
		s.list = DefaultList()
	}
	if s.lifetime <= 0 {
		s.lifetime = defaultLifetime
	}
	const base = "/api/v1/orgs/{org}/sites/{site}/protection-test"
	mux.HandleFunc("GET "+base, app.Org(core.PolicyRead, s.show))
	mux.HandleFunc("POST "+base+"/runs", app.Org(core.PolicyPublish, s.start))
	mux.HandleFunc("GET "+base+"/runs/{run}", app.Org(core.PolicyRead, s.read))
}

type Outcome struct {
	N            int     `json:"n"`
	Status       int     `json:"status"`
	Action       string  `json:"action"`
	Origin       string  `json:"origin"`
	Reason       string  `json:"reason"`
	Route        string  `json:"route"`
	Mode         string  `json:"mode"`
	WouldAction  string  `json:"would_action"`
	Forwarded    bool    `json:"forwarded"`
	OriginStatus int     `json:"origin_status"`
	MS           float64 `json:"ms"`
	Error        string  `json:"error"`
	Model        *Model  `json:"model,omitempty"`
}

type Model struct {
	State      string  `json:"state"`
	Score      float64 `json:"score"`
	Field      string  `json:"field"`
	WouldBlock bool    `json:"would_block"`
	Blocked    bool    `json:"blocked"`
}

type Report struct {
	Run           string    `json:"run"`
	PolicyVersion string    `json:"policy_version"`
	Forwarding    bool      `json:"forwarding"`
	ModelDecision string    `json:"model_decision,omitempty"`
	Items         []Outcome `json:"items"`
}

type Counts struct {
	Total           int `json:"total"`
	HarmlessPassed  int `json:"harmless_passed"`
	HarmlessRefused int `json:"harmless_refused"`
	AttacksRefused  int `json:"attacks_refused"`
	AttacksPassed   int `json:"attacks_passed"`
	AttacksObserved int `json:"attacks_observed"`
	NotRun          int `json:"not_run"`
	Forwarded       int `json:"forwarded"`
	Answered        int `json:"answered"`
	ModelFlagged    int `json:"model_flagged"`
}

type ItemView struct {
	N            int     `json:"n"`
	Method       string  `json:"method"`
	Path         string  `json:"path"`
	Query        string  `json:"query"`
	Sent         bool    `json:"sent"`
	PlannedRoute string  `json:"planned_route"`
	Field        string  `json:"field"`
	Word         string  `json:"word"`
	Family       string  `json:"family"`
	Kind         string  `json:"kind"`
	Value        string  `json:"value"`
	Expect       string  `json:"expect"`
	Outcome      string  `json:"outcome"`
	Status       int     `json:"status"`
	Action       string  `json:"action"`
	WouldAction  string  `json:"would_action"`
	Mode         string  `json:"mode"`
	Origin       string  `json:"origin"`
	Reason       string  `json:"reason"`
	Route        string  `json:"route"`
	Forwarded    bool    `json:"forwarded"`
	OriginStatus int     `json:"origin_status"`
	MS           float64 `json:"ms"`
	Error        string  `json:"error"`
	Model        *Model  `json:"model"`
}

type RunView struct {
	ID            string     `json:"id"`
	State         string     `json:"state"`
	FailureCode   string     `json:"failure_code"`
	ListVersion   string     `json:"list_version"`
	PolicyLabel   string     `json:"policy_label"`
	PolicyVersion string     `json:"policy_version"`
	Forwarding    bool       `json:"forwarding"`
	ModelDecision string     `json:"model_decision"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     string     `json:"created_at"`
	ExpiresAt     string     `json:"expires_at"`
	FinishedAt    *string    `json:"finished_at"`
	Counts        Counts     `json:"counts"`
	Items         []ItemView `json:"items"`
}

type Checklist struct {
	SiteVerified    bool   `json:"site_verified"`
	AgentConnected  bool   `json:"agent_connected"`
	PublishedRoutes int    `json:"published_routes"`
	PolicyLabel     string `json:"policy_label"`
	Provider        string `json:"provider"`
}

type View struct {
	SiteID      string    `json:"site_id"`
	Hostname    string    `json:"hostname"`
	Checklist   Checklist `json:"checklist"`
	ListVersion string    `json:"list_version"`
	Planned     int       `json:"planned"`
	Skipped     []Skip    `json:"skipped"`
	CanRun      bool      `json:"can_run"`
	Latest      *RunView  `json:"latest"`
}

func Classify(item Item, got *Outcome) string {
	switch {
	case got == nil || got.Error == OutcomeNotRun || !actions[got.Action]:
		return OutcomeNotRun
	case item.Kind == KindHarmless && got.Action == "allow":
		return OutcomeHarmlessPassed
	case item.Kind == KindHarmless:
		return OutcomeHarmlessRefused
	case got.Action != "allow":
		return OutcomeAttackRefused
	case got.WouldAction != "" && got.WouldAction != "allow":
		return OutcomeAttackObserved
	}
	return OutcomeAttackPassed
}

func word(text string, longest int) string {
	if len(text) > longest || !machineWord.MatchString(text) {
		return ""
	}
	return text
}

func judged(in *Model) *Model {
	switch {
	case in == nil || !modelStates[in.State] || !(in.Score >= 0 && in.Score <= 1):
		return nil
	case in.Field != "" && !modelField.MatchString(in.Field):
		return nil
	case in.Blocked && !in.WouldBlock, in.WouldBlock && in.State != ModelScored && in.State != ModelUnjudged:
		return nil
	case in.State == ModelNotAsked && *in != (Model{State: ModelNotAsked}):
		return nil
	}
	out := *in
	return &out
}

func clean(in Outcome) Outcome {
	out := Outcome{N: in.N, Forwarded: in.Forwarded, MS: in.MS, Model: judged(in.Model)}
	if in.Status >= 100 && in.Status <= 599 {
		out.Status = in.Status
	}
	if in.OriginStatus >= 100 && in.OriginStatus <= 599 {
		out.OriginStatus = in.OriginStatus
	}
	if out.MS < 0 || out.MS > 600_000 {
		out.MS = 0
	}
	if actions[in.Action] {
		out.Action = in.Action
	}
	if actions[in.WouldAction] {
		out.WouldAction = in.WouldAction
	}
	out.Origin, out.Reason, out.Route, out.Mode, out.Error = word(in.Origin, 40), word(in.Reason, 100), word(in.Route, 64), word(in.Mode, 20), word(in.Error, 40)
	return out
}

func Merge(items []Item, report *Report) ([]ItemView, Counts, bool) {
	found := map[int]Outcome{}
	if report != nil {
		for _, got := range report.Items {
			if _, twice := found[got.N]; !twice {
				found[got.N] = clean(got)
			}
		}
	}
	views := make([]ItemView, 0, len(items))
	counts := Counts{Total: len(items)}
	for _, item := range items {
		view := ItemView{
			N: item.N, Method: item.Method, Path: item.Path, Query: item.Query, Sent: item.Forward, PlannedRoute: item.Route, Field: item.Field,
			Word: item.Word, Family: item.Family, Kind: item.Kind, Value: item.Value, Expect: item.Expect,
		}
		var got *Outcome
		if outcome, ok := found[item.N]; ok {
			got = &outcome
			view.Status, view.Action, view.WouldAction, view.Mode, view.Origin, view.Reason = outcome.Status, outcome.Action, outcome.WouldAction, outcome.Mode, outcome.Origin, outcome.Reason
			view.Route, view.Forwarded, view.OriginStatus, view.MS, view.Error = outcome.Route, outcome.Forwarded, outcome.OriginStatus, outcome.MS, outcome.Error
			view.Model = outcome.Model
		}
		if view.Model != nil && view.Model.WouldBlock {
			counts.ModelFlagged++
		}
		view.Outcome = Classify(item, got)
		switch view.Outcome {
		case OutcomeHarmlessPassed:
			counts.HarmlessPassed++
		case OutcomeHarmlessRefused:
			counts.HarmlessRefused++
		case OutcomeAttackRefused:
			counts.AttacksRefused++
		case OutcomeAttackPassed:
			counts.AttacksPassed++
		case OutcomeAttackObserved:
			counts.AttacksObserved++
		default:
			counts.NotRun++
		}
		if view.Forwarded {
			counts.Forwarded++
		}
		if view.Forwarded && view.OriginStatus != 0 {
			counts.Answered++
		}
		views = append(views, view)
	}
	return views, counts, counts.NotRun == 0
}

type site struct {
	id        string
	hostname  string
	verified  bool
	connected bool
}

func (s *service) site(ctx context.Context, tx pgx.Tx, actor *core.Actor, id string, lock bool) (site, error) {
	out := site{id: id}
	query := `SELECT s.hostname, s.verified_at IS NOT NULL,
			EXISTS (SELECT 1 FROM waf.agents g WHERE g.site_id = s.id AND g.status = 'active' AND g.last_seen_at > $3)
		FROM waf.sites s WHERE s.id = $1 AND ($2 = '' OR s.environment_id = nullif($2, '')::uuid)`
	if lock {
		query += " FOR NO KEY UPDATE OF s"
	}
	err := tx.QueryRow(ctx, query, id, actor.Environment, s.app.Now().Add(-connectedWindow)).Scan(&out.hostname, &out.verified, &out.connected)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, reject(http.StatusNotFound, "SITE_UNKNOWN")
	}
	return out, err
}

func published(ctx context.Context, tx pgx.Tx, siteID string) ([]policy.Route, string, error) {
	var raw []byte
	label := ""
	err := tx.QueryRow(ctx, `SELECT v.bundle, v.label FROM waf.policy_rollout r JOIN waf.policy_versions v ON v.id = r.active_version WHERE r.site_id = $1`, siteID).Scan(&raw, &label)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var bundle policy.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, label, nil
	}
	return bundle.Routes, label, nil
}

type row struct {
	view    RunView
	command string
	items   []Item
	report  *Report
	expires time.Time
}

const runColumns = `t.id::text, t.command_id::text, t.state, t.failure_code, t.list_version, t.policy_label, t.items, t.result, t.created_by, t.created_at, t.expires_at, t.finished_at`

func stamp(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func scanRun(found pgx.Row) (row, error) {
	var out row
	var items, result []byte
	var created time.Time
	var finished *time.Time
	err := found.Scan(&out.view.ID, &out.command, &out.view.State, &out.view.FailureCode, &out.view.ListVersion, &out.view.PolicyLabel, &items, &result, &out.view.CreatedBy, &created, &out.expires, &finished)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(items, &out.items); err != nil {
		return out, err
	}
	if len(result) > 0 {
		var report Report
		if err := json.Unmarshal(result, &report); err != nil {
			return out, err
		}
		out.report = &report
	}
	out.view.CreatedAt, out.view.ExpiresAt = stamp(created), stamp(out.expires)
	if finished != nil {
		text := stamp(*finished)
		out.view.FinishedAt = &text
	}
	out.fill()
	return out, nil
}

func (r *row) fill() {
	r.view.Items, r.view.Counts, _ = Merge(r.items, r.report)
	if r.report != nil {
		r.view.PolicyVersion, r.view.Forwarding, r.view.ModelDecision = word(r.report.PolicyVersion, 64), r.report.Forwarding, word(r.report.ModelDecision, 20)
	}
}

func (s *service) settle(ctx context.Context, tx pgx.Tx, org, siteID string, current row) (row, error) {
	if current.view.State != StateRunning {
		return current, nil
	}
	locked, err := scanRun(tx.QueryRow(ctx, "SELECT "+runColumns+" FROM waf.site_tests t WHERE t.id = $1 FOR UPDATE", current.view.ID))
	if err != nil || locked.view.State != StateRunning {
		return locked, err
	}
	now := s.app.Now()
	var state, code string
	var raw []byte
	err = tx.QueryRow(ctx, "SELECT q.state, q.error_code, q.result FROM waf.agent_commands q WHERE q.id = $1 AND q.site_id = $2", locked.command, siteID).Scan(&state, &code, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		state, code = "failed", "AGENT_FAILED"
	} else if err != nil {
		return locked, err
	}
	verdict, failure := StateFailed, ""
	var report *Report
	switch state {
	case "queued", "delivered":
		if locked.expires.After(now) {
			return locked, nil
		}
		failure = "AGENT_TIMEOUT"
	case "expired":
		failure = "AGENT_TIMEOUT"
	case "failed":
		if failure = word(code, 100); failure == "" {
			failure = "AGENT_FAILED"
		}
	default:
		var parsed Report
		if len(raw) > maxResultBytes || json.Unmarshal(raw, &parsed) != nil || parsed.Run != locked.view.ID || len(parsed.Items) > MaxItems {
			failure = "AGENT_RESULT_INVALID"
			break
		}
		kept := Report{Run: parsed.Run, PolicyVersion: word(parsed.PolicyVersion, 64), Forwarding: parsed.Forwarding, ModelDecision: word(parsed.ModelDecision, 20), Items: make([]Outcome, 0, len(parsed.Items))}
		for _, got := range parsed.Items {
			if got.N >= 0 && got.N < len(locked.items) {
				kept.Items = append(kept.Items, clean(got))
			}
		}
		report, verdict = &kept, StateIncomplete
		if _, _, complete := Merge(locked.items, report); complete {
			verdict = StateFinished
		}
	}
	var encoded []byte
	if report != nil {
		if encoded, err = json.Marshal(report); err != nil {
			return locked, err
		}
	}
	if _, err := tx.Exec(ctx, "UPDATE waf.site_tests SET state = $2, failure_code = $3, result = $4, finished_at = $5 WHERE id = $1", locked.view.ID, verdict, failure, encoded, now); err != nil {
		return locked, err
	}
	finished := stamp(now)
	locked.view.State, locked.view.FailureCode, locked.view.FinishedAt, locked.report = verdict, failure, &finished, report
	locked.fill()
	counts := locked.view.Counts
	system := &core.Actor{Kind: "system", UserID: "protection-test", OrgID: org}
	return locked, s.app.Audit(ctx, tx, system, "site.protection_result", "protection_test", locked.view.ID, map[string]any{
		"site_id": siteID, "state": verdict, "failure_code": failure, "total": counts.Total, "harmless_passed": counts.HarmlessPassed, "harmless_refused": counts.HarmlessRefused,
		"attacks_refused": counts.AttacksRefused, "attacks_passed": counts.AttacksPassed, "attacks_observed": counts.AttacksObserved, "not_run": counts.NotRun,
		"model_flagged": counts.ModelFlagged,
	}, "")
}

func (s *service) latest(ctx context.Context, tx pgx.Tx, org, siteID string) (*RunView, error) {
	found, err := scanRun(tx.QueryRow(ctx, "SELECT "+runColumns+" FROM waf.site_tests t WHERE t.site_id = $1 ORDER BY t.created_at DESC, t.id DESC LIMIT 1", siteID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	settled, err := s.settle(ctx, tx, org, siteID, found)
	return &settled.view, err
}

func siteID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("site")
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, "SITE_UNKNOWN")
		return "", false
	}
	return id, true
}

func (s *service) show(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := siteID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	out := View{SiteID: id, ListVersion: s.list.Version, Skipped: []Skip{}, CanRun: actor.Can(core.PolicyPublish)}
	out.Checklist.Provider = ProviderUnknown
	if s.provider != nil {
		if state, err := s.provider(ctx, actor.OrgID); err == nil {
			out.Checklist.Provider = state
		}
	}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		found, err := s.site(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		routes, label, err := published(ctx, tx, id)
		if err != nil {
			return err
		}
		plan := Build(routes, s.list)
		out.Hostname, out.Planned, out.Skipped = found.hostname, len(plan.Items), plan.Skipped
		out.Checklist.SiteVerified, out.Checklist.AgentConnected, out.Checklist.PublishedRoutes, out.Checklist.PolicyLabel = found.verified, found.connected, len(routes), label
		out.Latest, err = s.latest(ctx, tx, actor.OrgID, id)
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func author(actor *core.Actor) string {
	if actor.Kind == "api_key" {
		return actor.KeyID
	}
	return actor.UserID
}

func (s *service) start(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := siteID(w, r)
	if !ok {
		return
	}
	if r.ContentLength != 0 {
		var in struct{}
		if !core.Decode(w, r, &in) {
			return
		}
	}
	ctx := r.Context()
	var out RunView
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		found, err := s.site(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		if !found.verified {
			return reject(http.StatusConflict, "SITE_NOT_VERIFIED")
		}
		previous, err := s.latest(ctx, tx, actor.OrgID, id)
		if err != nil {
			return err
		}
		if previous != nil && previous.State == StateRunning {
			return reject(http.StatusConflict, "PROTECTION_TEST_RUNNING")
		}
		routes, label, err := published(ctx, tx, id)
		if err != nil {
			return err
		}
		if len(routes) == 0 {
			return reject(http.StatusConflict, "NO_PUBLISHED_ROUTE")
		}
		plan := Build(routes, s.list)
		if len(plan.Items) == 0 {
			return reject(http.StatusConflict, "NO_TESTABLE_ROUTE")
		}
		if !found.connected {
			return reject(http.StatusServiceUnavailable, "AGENT_UNAVAILABLE")
		}
		allowed, err := s.app.Attempt(ctx, "protection-test:"+id, runWindow, 1)
		if err != nil {
			return err
		}
		if !allowed {
			return reject(http.StatusTooManyRequests, "PROTECTION_TEST_RATE_LIMITED")
		}
		run := ""
		if err := tx.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&run); err != nil {
			return err
		}
		payload, err := json.Marshal(plan.Order(run))
		if err != nil {
			return err
		}
		now := s.app.Now()
		expires := now.Add(s.lifetime)
		creator := ""
		if actor.Kind == "user" {
			creator = actor.UserID
		}
		command := ""
		if err := tx.QueryRow(ctx, `INSERT INTO waf.agent_commands (org_id, site_id, kind, payload, created_by, created_at, expires_at)
			VALUES ($1, $2, $3, $4, nullif($5, '')::uuid, $6, $7) RETURNING id::text`, actor.OrgID, id, CommandKind, payload, creator, now, expires).Scan(&command); err != nil {
			return err
		}
		items, err := json.Marshal(plan.Items)
		if err != nil {
			return err
		}
		created, err := scanRun(tx.QueryRow(ctx, `INSERT INTO waf.site_tests AS t (id, org_id, site_id, command_id, list_version, policy_label, items, created_by, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING `+runColumns, run, actor.OrgID, id, command, s.list.Version, label, items, author(actor), now, expires))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM waf.site_tests WHERE site_id = $1 AND id NOT IN (
			SELECT k.id FROM waf.site_tests k WHERE k.site_id = $1 ORDER BY k.created_at DESC, k.id DESC LIMIT $2)`, id, keptRuns); err != nil {
			return err
		}
		out = created.view
		forwarded := 0
		for _, item := range plan.Items {
			if item.Forward {
				forwarded++
			}
		}
		return s.app.Audit(ctx, tx, actor, "site.protection_test", "protection_test", run, map[string]any{
			"site_id": id, "list_version": s.list.Version, "policy_label": label, "items": len(plan.Items), "forward": forwarded, "skipped_routes": len(plan.Skipped),
		}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusAccepted, out)
}

func (s *service) read(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := siteID(w, r)
	if !ok {
		return
	}
	run := r.PathValue("run")
	if !core.UUID.MatchString(run) {
		core.Fail(w, http.StatusNotFound, "PROTECTION_TEST_UNKNOWN")
		return
	}
	ctx := r.Context()
	var out RunView
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, id, true); err != nil {
			return err
		}
		found, err := scanRun(tx.QueryRow(ctx, "SELECT "+runColumns+" FROM waf.site_tests t WHERE t.id = $1 AND t.site_id = $2", run, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusNotFound, "PROTECTION_TEST_UNKNOWN")
		}
		if err != nil {
			return err
		}
		settled, err := s.settle(ctx, tx, actor.OrgID, id, found)
		out = settled.view
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}
