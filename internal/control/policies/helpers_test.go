package policies_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/fleet"
	"wafcore/internal/control/policies"
	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

const unknownID = "00000000-0000-4000-8000-000000000000"

type harness struct {
	t       *testing.T
	app     *core.App
	clock   *coretest.Clock
	handler http.Handler
	public  ed25519.PublicKey
}

func setup(t *testing.T) *harness {
	t.Helper()
	return setupCanary(t, 0)
}

func setupCanary(t *testing.T, canary int) *harness {
	t.Helper()
	app, clock := coretest.New(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	policies.Register(mux, mux, app, policies.Deps{Signer: private, Canary: canary})
	fleet.Register(nil, mux, app, fleet.Deps{})
	return &harness{t: t, app: app, clock: clock, handler: mux, public: public}
}

type kit struct {
	h      *harness
	tenant coretest.Tenant
	owner  *coretest.Client
	site   coretest.Site
	org    string
	base   string
}

func (h *harness) place(tenant coretest.Tenant, kind, hostname string) coretest.Site {
	h.t.Helper()
	site := coretest.Site{Hostname: hostname}
	ctx := context.Background()
	err := h.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "INSERT INTO waf.projects (org_id, name) VALUES ($1, $2) RETURNING id::text", tenant.OrgID, coretest.Unique("project")).Scan(&site.ProjectID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "INSERT INTO waf.environments (org_id, project_id, name, kind) VALUES ($1, $2, $3, $3) RETURNING id::text", tenant.OrgID, site.ProjectID, kind).Scan(&site.EnvironmentID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "INSERT INTO waf.sites (org_id, environment_id, name, hostname, profile, origin_url, ownership_token) VALUES ($1, $2, 'shop', $3, 'inline', 'https://origin.internal:8443', $4) RETURNING id::text",
			tenant.OrgID, site.EnvironmentID, hostname, coretest.Unique("ownership")).Scan(&site.SiteID)
	})
	if err != nil {
		h.t.Fatalf("could not create site: %v", err)
	}
	return site
}

func (h *harness) kit(tenant coretest.Tenant, owner *coretest.Client, kind string) *kit {
	h.t.Helper()
	site := h.place(tenant, kind, "shop.example.com")
	org := "/api/v1/orgs/" + tenant.OrgID
	return &kit{h: h, tenant: tenant, owner: owner, site: site, org: org, base: org + "/sites/" + site.SiteID + "/policy"}
}

func (h *harness) tenant(kind string) *kit {
	h.t.Helper()
	tenant := coretest.NewTenant(h.t, h.app)
	return h.kit(tenant, coretest.Login(h.t, h.app, h.handler, tenant.UserID), kind)
}

func (k *kit) sibling(kind string) *kit {
	k.h.t.Helper()
	return k.h.kit(k.tenant, k.owner, kind)
}

func (k *kit) member(role string) (*coretest.Client, coretest.Tenant) {
	k.h.t.Helper()
	member := coretest.NewMember(k.h.t, k.h.app, k.tenant, role)
	return coretest.Login(k.h.t, k.h.app, k.h.handler, member.UserID), member
}

func (k *kit) login(user string) *coretest.Client {
	k.h.t.Helper()
	return coretest.Login(k.h.t, k.h.app, k.h.handler, user)
}

func (k *kit) with(client *coretest.Client) *kit {
	out := *k
	out.owner = client
	return &out
}

func expect(t *testing.T, got coretest.Result, status int, code, what string) coretest.Result {
	t.Helper()
	if got.Status != status || code != "" && got.Code() != code {
		t.Fatalf("%s: expected %d %q, got %d %s", what, status, code, got.Status, got.Body)
	}
	return got
}

type draftView struct {
	Revision         int64          `json:"revision"`
	Routes           []policy.Route `json:"routes"`
	Paranoia         int            `json:"paranoia"`
	AnomalyThreshold int            `json:"anomaly_threshold"`
	UpdatedAt        *string        `json:"updated_at"`
	UpdatedBy        *string        `json:"updated_by"`
}

type failureView struct {
	Name           string `json:"name"`
	Expected       string `json:"expected"`
	ExpectedReason string `json:"expected_reason"`
	GotAction      string `json:"got_action"`
	GotReason      string `json:"got_reason"`
}

type summaryView struct {
	Total  int           `json:"total"`
	Passed int           `json:"passed"`
	Failed []failureView `json:"failed"`
}

type versionView struct {
	ID          string          `json:"id"`
	Serial      int64           `json:"serial"`
	Label       string          `json:"label"`
	State       string          `json:"state"`
	Source      string          `json:"source"`
	Note        string          `json:"note"`
	CreatedBy   string          `json:"created_by"`
	CreatedAt   string          `json:"created_at"`
	Checksum    string          `json:"checksum"`
	Routes      int             `json:"routes"`
	RollbackOf  *string         `json:"rollback_of"`
	TestedAt    *string         `json:"tested_at"`
	ApprovedBy  *string         `json:"approved_by"`
	ApprovedAt  *string         `json:"approved_at"`
	ActivatedAt *string         `json:"activated_at"`
	Bundle      json.RawMessage `json:"bundle"`
	TestSummary *summaryView    `json:"test_summary"`
}

type problemView struct {
	Error       string       `json:"error"`
	Code        string       `json:"code"`
	RequestID   string       `json:"request_id"`
	Detail      string       `json:"detail"`
	Revision    *int64       `json:"revision"`
	Agents      []string     `json:"agents"`
	Index       *int         `json:"index"`
	TestSummary *summaryView `json:"test_summary"`
}

type verdictView struct {
	Action       string `json:"action"`
	WouldAction  string `json:"would_action"`
	RouteID      string `json:"route_id"`
	Origin       string `json:"origin"`
	Severity     string `json:"severity"`
	ReasonCode   string `json:"reason_code"`
	RuleID       string `json:"rule_id"`
	Field        string `json:"field"`
	ClientStatus int    `json:"client_status"`
}

type simulatedView struct {
	Name    string       `json:"name"`
	Draft   *verdictView `json:"draft"`
	Active  *verdictView `json:"active"`
	Changed bool         `json:"changed"`
}

type pointerView struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Serial int64  `json:"serial"`
}

type agentView struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Connected      bool   `json:"connected"`
	PolicyVersion  string `json:"policy_version"`
	PolicySerial   int64  `json:"policy_serial"`
	PolicyError    string `json:"policy_error"`
	AssignedLabel  string `json:"assigned_label"`
	AssignedSerial int64  `json:"assigned_serial"`
	InCanary       bool   `json:"in_canary"`
}

type rolloutView struct {
	Active *pointerView `json:"active"`
	Canary *pointerView `json:"canary"`
	Shadow *pointerView `json:"shadow"`
	Agents []agentView  `json:"agents"`
}

type offerView struct {
	Serial   int64   `json:"serial"`
	Label    string  `json:"label"`
	Envelope *string `json:"envelope"`
}

type assignmentView struct {
	Active *offerView `json:"active"`
	Shadow *offerView `json:"shadow"`
}

type recordView struct {
	Name         string         `json:"name"`
	Request      map[string]any `json:"request"`
	ExpectAction string         `json:"expect_action"`
	ExpectReason string         `json:"expect_reason"`
	CreatedBy    string         `json:"created_by"`
	CreatedAt    string         `json:"created_at"`
}

func starterRoute(t *testing.T, id string) policy.Route {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatalf("could not read starter bundle: %v", err)
	}
	for _, route := range bundle.Routes {
		if route.ID == id {
			return route
		}
	}
	t.Fatalf("starter bundle has no %s route", id)
	return policy.Route{}
}

func searchRoute(t *testing.T, maxPage int64) policy.Route {
	t.Helper()
	route := starterRoute(t, "search-v1")
	query := append([]policy.Param(nil), route.Query...)
	for index := range query {
		if query[index].Name == "page" {
			query[index].Maximum = &maxPage
		}
	}
	route.Query = query
	return route
}

func probe(pairs ...string) map[string]any {
	query := []map[string]string{}
	for index := 0; index+1 < len(pairs); index += 2 {
		query = append(query, map[string]string{"name": pairs[index], "value": pairs[index+1]})
	}
	return map[string]any{"method": "GET", "path": "/search", "query": query}
}

func (k *kit) draft() draftView {
	k.h.t.Helper()
	var out draftView
	expect(k.h.t, k.owner.Do("GET", k.base+"/draft", nil), 200, "", "draft read").JSON(k.h.t, &out)
	return out
}

func (k *kit) put(route policy.Route) draftView {
	k.h.t.Helper()
	var out draftView
	body := map[string]any{"revision": k.draft().Revision, "route": route}
	expect(k.h.t, k.owner.Do("PUT", k.base+"/draft/routes/"+route.ID, body), 200, "", "route write").JSON(k.h.t, &out)
	return out
}

func (k *kit) record(name string, request map[string]any, action, reason string) {
	k.h.t.Helper()
	body := map[string]any{"request": request, "expect_action": action, "expect_reason": reason}
	expect(k.h.t, k.owner.Do("PUT", k.base+"/tests/"+url.PathEscape(name), body), 200, "", "test record")
}

func (k *kit) seed() {
	k.h.t.Helper()
	k.put(searchRoute(k.h.t, 100))
	k.record("search", probe("q", "book"), "allow", "POLICY_OK")
}

func (k *kit) build() versionView {
	k.h.t.Helper()
	var out versionView
	expect(k.h.t, k.owner.Do("POST", k.base+"/versions", nil), 201, "", "version creation").JSON(k.h.t, &out)
	return out
}

func (k *kit) tested() versionView {
	k.h.t.Helper()
	built := k.build()
	var out versionView
	expect(k.h.t, k.owner.Do("POST", k.base+"/versions/"+built.ID+"/test", nil), 200, "", "version test").JSON(k.h.t, &out)
	if out.State != "tested" {
		k.h.t.Fatalf("tested version did not move to tested status: %+v", out)
	}
	return out
}

func (k *kit) act(id, verb string, body any) versionView {
	k.h.t.Helper()
	var out versionView
	expect(k.h.t, k.owner.Do("POST", k.base+"/versions/"+id+"/"+verb, body), 200, "", "version action "+verb).JSON(k.h.t, &out)
	return out
}

type cancelView struct {
	Cancelled versionView  `json:"cancelled"`
	Restored  *versionView `json:"restored"`
}

func (k *kit) cancel(id string) cancelView {
	k.h.t.Helper()
	var out cancelView
	expect(k.h.t, k.owner.Do("POST", k.base+"/versions/"+id+"/cancel", nil), 200, "", "version cancel").JSON(k.h.t, &out)
	if out.Cancelled.ID != id {
		k.h.t.Fatalf("cancel response should carry the cancelled version: %+v", out)
	}
	return out
}

func (k *kit) full(id string) versionView {
	k.h.t.Helper()
	return k.act(id, "rollout", map[string]string{"step": "full"})
}

func (k *kit) canary(id string) versionView {
	k.h.t.Helper()
	return k.act(id, "rollout", map[string]string{"step": "canary"})
}

func (k *kit) activated() versionView {
	k.h.t.Helper()
	return k.full(k.tested().ID)
}

func (k *kit) version(id string) versionView {
	k.h.t.Helper()
	var out versionView
	expect(k.h.t, k.owner.Do("GET", k.base+"/versions/"+id, nil), 200, "", "version read").JSON(k.h.t, &out)
	return out
}

func (k *kit) rollout() rolloutView {
	k.h.t.Helper()
	var out rolloutView
	expect(k.h.t, k.owner.Do("GET", k.base+"/rollout", nil), 200, "", "rollout status").JSON(k.h.t, &out)
	return out
}

func (k *kit) simulate(against string, requests ...map[string]any) []simulatedView {
	k.h.t.Helper()
	body := map[string]any{"requests": requests}
	if against != "" {
		body["against"] = against
	}
	var out struct {
		Results []simulatedView `json:"results"`
	}
	expect(k.h.t, k.owner.Do("POST", k.base+"/simulate", body), 200, "", "simulation").JSON(k.h.t, &out)
	if len(out.Results) != len(requests) {
		k.h.t.Fatalf("simulation for %d requests returned %d results", len(requests), len(out.Results))
	}
	return out.Results
}

func problemOf(t *testing.T, got coretest.Result) problemView {
	t.Helper()
	var out problemView
	got.JSON(t, &out)
	return out
}

func (k *kit) agent() core.AgentIdentity {
	k.h.t.Helper()
	return coretest.NewAgent(k.h.t, k.h.app, k.tenant, k.site)
}

func (h *harness) as(agent core.AgentIdentity) *coretest.Client {
	return &coretest.Client{T: h.t, Handler: h.handler, Serial: agent.Serial}
}

func (h *harness) heartbeat(agent core.AgentIdentity) {
	h.t.Helper()
	body := map[string]string{"version": "1.4.0", "policy_version": "", "health": "ok"}
	expect(h.t, h.as(agent).Do("POST", "/agent/v1/heartbeat", body), 200, "", "heartbeat")
}

func report(applied int64, label string, shadow int64, failure string) map[string]any {
	return map[string]any{"applied_serial": applied, "applied_label": label, "shadow_serial": shadow, "error": failure}
}

func (h *harness) sync(agent core.AgentIdentity, applied int64, shadow int64, failure string) assignmentView {
	h.t.Helper()
	label := ""
	if applied > 0 {
		label = "rev-" + strconv.FormatInt(applied, 10)
	}
	var out assignmentView
	expect(h.t, h.as(agent).Do("POST", "/agent/v1/policy/sync", report(applied, label, shadow, failure)), 200, "", "policy sync").JSON(h.t, &out)
	return out
}

func (h *harness) open(k *kit, offer *offerView) *policy.Bundle {
	h.t.Helper()
	if offer == nil || offer.Envelope == nil {
		h.t.Fatalf("expected an envelope: %+v", offer)
	}
	bundle, err := policy.Open([]byte(*offer.Envelope), h.public, policy.Scope{Tenant: k.tenant.OrgID, Environment: k.site.EnvironmentID, Site: k.site.SiteID})
	if err != nil {
		h.t.Fatalf("could not open envelope: %v", err)
	}
	if bundle.Serial != offer.Serial || bundle.Version != offer.Label {
		h.t.Fatalf("envelope content does not match the assignment: %d %s / %+v", bundle.Serial, bundle.Version, offer)
	}
	return bundle
}

type auditRow struct {
	Action    string
	ActorType string
	ActorID   string
	TargetID  string
	Summary   string
	Reason    string
}

func (h *harness) audit(tenant coretest.Tenant) []auditRow {
	h.t.Helper()
	var out []auditRow
	ctx := context.Background()
	err := h.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT action, actor_type, actor_id, target_id, summary::text, reason FROM waf.audit_log ORDER BY id")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row auditRow
			if err := rows.Scan(&row.Action, &row.ActorType, &row.ActorID, &row.TargetID, &row.Summary, &row.Reason); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	if err != nil {
		h.t.Fatalf("could not read audit records: %v", err)
	}
	return out
}

func actions(rows []auditRow, action string) []auditRow {
	var out []auditRow
	for _, row := range rows {
		if row.Action == action {
			out = append(out, row)
		}
	}
	return out
}

func (h *harness) scalar(tenant coretest.Tenant, query string, into any, args ...any) {
	h.t.Helper()
	ctx := context.Background()
	err := h.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, args...).Scan(into)
	})
	if err != nil {
		h.t.Fatalf("query failed: %s: %v", query, err)
	}
}

func (h *harness) quietAlerts(tenant coretest.Tenant) {
	h.t.Helper()
	ctx := context.Background()
	err := h.app.Tx(ctx, tenant.OrgID, "", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO waf.alert_state (org_id, seeded) VALUES ($1, true) ON CONFLICT (org_id) DO UPDATE SET seeded = true", tenant.OrgID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE waf.alert_rules SET enabled = false WHERE org_id = $1", tenant.OrgID)
		return err
	})
	if err != nil {
		h.t.Fatalf("could not keep the organisation out of alert evaluation: %v", err)
	}
}

func (h *harness) count(tenant coretest.Tenant, table string) int {
	h.t.Helper()
	total := 0
	h.scalar(tenant, "SELECT count(*) FROM waf."+table, &total)
	return total
}

func (h *harness) apiKey(tenant coretest.Tenant, environment string, permissions ...string) *coretest.Client {
	h.t.Helper()
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		h.t.Fatal(err)
	}
	key := "wafk_" + hex.EncodeToString(raw)
	var scope any
	if environment != "" {
		scope = environment
	}
	ctx := context.Background()
	err := h.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.api_keys (org_id, environment_id, name, prefix, key_hash, permissions, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
			tenant.OrgID, scope, coretest.Unique("key"), key[:13], authn.HashToken(key), permissions, tenant.UserID, h.app.Now().Add(24*time.Hour))
		return err
	})
	if err != nil {
		h.t.Fatalf("could not create API key: %v", err)
	}
	return &coretest.Client{T: h.t, Handler: h.handler, Bearer: key}
}
