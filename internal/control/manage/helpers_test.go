package manage_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/manage"
	"wafcore/internal/ids"
	"wafcore/internal/waf"
)

const (
	unknownID = "00000000-0000-4000-8000-000000000000"
	canary    = "wafvox-canary-value-7f3a9c2e51b84d06"
	api       = "/management/v1"
	syncPath  = "/agent/v1/commands/sync"
	secretRef = "agent://secret/cloudflare-test"
)

var hidden = waf.Mask(map[string]string{"cookie": "-"})["cookie"]

type harness struct {
	t       *testing.T
	app     *core.App
	clock   *coretest.Clock
	handler http.Handler
}

func setup(t *testing.T) *harness {
	t.Helper()
	return setupWith(t, manage.Deps{Wait: 30 * time.Second, Poll: 5 * time.Millisecond})
}

func setupWith(t *testing.T, deps manage.Deps) *harness {
	t.Helper()
	app, clock := coretest.New(t)
	mux := http.NewServeMux()
	manage.Register(mux, mux, app, deps)
	return &harness{t: t, app: app, clock: clock, handler: mux}
}

type headed struct {
	next    http.Handler
	headers map[string]string
}

func (h headed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for name, value := range h.headers {
		r.Header.Set(name, value)
	}
	h.next.ServeHTTP(w, r)
}

func with(client *coretest.Client, name, value string) *coretest.Client {
	out := *client
	headers := map[string]string{}
	next := client.Handler
	if inner, ok := client.Handler.(headed); ok {
		next = inner.next
		for key, kept := range inner.headers {
			headers[key] = kept
		}
	}
	headers[name] = value
	out.Handler = headed{next: next, headers: headers}
	return &out
}

func match(client *coretest.Client, version int) *coretest.Client {
	return with(client, "If-Match", `"`+strconv.Itoa(version)+`"`)
}

type kit struct {
	h      *harness
	tenant coretest.Tenant
	owner  *coretest.Client
	site   coretest.Site
}

func (h *harness) tenant() *kit {
	h.t.Helper()
	tenant := coretest.NewTenant(h.t, h.app)
	k := &kit{h: h, tenant: tenant, site: coretest.NewSite(h.t, h.app, tenant, "shop.example.com")}
	k.owner = k.login(tenant.UserID)
	return k
}

func (k *kit) login(user string) *coretest.Client {
	k.h.t.Helper()
	return with(coretest.Login(k.h.t, k.h.app, k.h.handler, user), core.OrganizationHeader, k.tenant.OrgID)
}

func (k *kit) member(role string) (*coretest.Client, coretest.Tenant) {
	k.h.t.Helper()
	member := coretest.NewMember(k.h.t, k.h.app, k.tenant, role)
	return k.login(member.UserID), member
}

func (k *kit) sibling(hostname string) *kit {
	k.h.t.Helper()
	out := *k
	out.site = coretest.NewSite(k.h.t, k.h.app, k.tenant, hostname)
	return &out
}

func (k *kit) as(client *coretest.Client) *kit {
	out := *k
	out.owner = client
	return &out
}

func expect(t *testing.T, got coretest.Result, status int, code, what string) coretest.Result {
	t.Helper()
	if got.Status != status || code != "" && got.Code() != code {
		t.Fatalf("%s: want %d %q, got %d %s", what, status, code, got.Status, got.Body)
	}
	return got
}

type problemView struct {
	Error         string `json:"error"`
	Code          string `json:"code"`
	RequestID     string `json:"request_id"`
	Detail        string `json:"detail"`
	RestrictionID string `json:"restriction_id"`
	OperationID   string `json:"operation_id"`
}

func problemOf(t *testing.T, got coretest.Result) problemView {
	t.Helper()
	var out problemView
	got.JSON(t, &out)
	return out
}

type automationView struct {
	Enabled         bool     `json:"enabled"`
	Severity        string   `json:"severity"`
	WindowSeconds   int      `json:"window_seconds"`
	Threshold       int      `json:"threshold"`
	DistinctSignals int      `json:"distinct_signals"`
	TTLSeconds      int      `json:"ttl_seconds"`
	MaxNewPerMinute int      `json:"max_new_per_minute"`
	Exceptions      []string `json:"exceptions"`
}

type versionView struct {
	Version     int               `json:"version"`
	Mode        string            `json:"mode"`
	Status      string            `json:"status"`
	NetworkWide bool              `json:"network_wide"`
	Scope       waf.Scope         `json:"scope"`
	Settings    map[string]string `json:"settings"`
	Template    json.RawMessage   `json:"template"`
	Automation  automationView    `json:"automation"`
	Report      *waf.Report       `json:"report"`
	TestedAt    *string           `json:"tested_at"`
	TestedBy    *string           `json:"tested_by"`
	CreatedBy   string            `json:"created_by"`
	CreatedAt   string            `json:"created_at"`
}

type connectorView struct {
	ID                  string            `json:"id"`
	SiteID              string            `json:"site_id"`
	EnvironmentID       string            `json:"environment_id"`
	Environment         string            `json:"environment"`
	Slug                string            `json:"slug"`
	Provider            string            `json:"provider"`
	Name                string            `json:"name"`
	Region              string            `json:"region"`
	AgentGroup          string            `json:"agent_group"`
	State               string            `json:"state"`
	Health              string            `json:"health"`
	LatestVersion       int               `json:"latest_version"`
	ActiveVersion       *int              `json:"active_version"`
	Mode                string            `json:"mode"`
	ActiveMode          *string           `json:"active_mode"`
	NetworkWide         bool              `json:"network_wide"`
	Scope               waf.Scope         `json:"scope"`
	Settings            map[string]string `json:"settings"`
	Template            json.RawMessage   `json:"template"`
	Automation          automationView    `json:"automation"`
	VerifiedPermissions []string          `json:"verified_permissions"`
	MissingPermissions  []string          `json:"missing_permissions"`
	Plan                string            `json:"plan"`
	Quota               *waf.Quota        `json:"quota"`
	ScopeOK             *bool             `json:"scope_ok"`
	TestedVersion       *int              `json:"tested_version"`
	LastTestAt          *string           `json:"last_test_at"`
	Versions            []versionView     `json:"versions"`
	CreatedBy           string            `json:"created_by"`
	CreatedAt           string            `json:"created_at"`
	UpdatedAt           string            `json:"updated_at"`
}

func (c connectorView) version(t *testing.T, number int) versionView {
	t.Helper()
	for _, item := range c.Versions {
		if item.Version == number {
			return item
		}
	}
	t.Fatalf("connector view has no version %d: %+v", number, c.Versions)
	return versionView{}
}

type testView struct {
	ConnectorID string     `json:"connector_id"`
	Slug        string     `json:"slug"`
	Version     int        `json:"version"`
	Status      string     `json:"status"`
	Health      string     `json:"health"`
	TestedAt    string     `json:"tested_at"`
	Report      waf.Report `json:"report"`
}

type targetPlan struct {
	ConnectorID string           `json:"connector_id"`
	Slug        string           `json:"slug"`
	Version     int              `json:"version"`
	Provider    string           `json:"provider"`
	Mode        string           `json:"mode"`
	NetworkWide bool             `json:"network_wide"`
	Applicable  bool             `json:"applicable"`
	Issues      []map[string]any `json:"issues"`
	Steps       []waf.Step       `json:"steps"`
	Rollback    []waf.Step       `json:"rollback"`
}

type previewView struct {
	PreviewID     string    `json:"preview_id"`
	ExpiresAt     string    `json:"expires_at"`
	ApprovalToken string    `json:"approval_token"`
	SiteID        string    `json:"site_id"`
	Address       string    `json:"address"`
	RouteID       string    `json:"route_id"`
	Scope         waf.Scope `json:"scope"`
	TTLSeconds    int       `json:"ttl_seconds"`
	Reason        string    `json:"reason"`
	NetworkWide   bool      `json:"network_wide"`
	Local         struct {
		Applicable bool             `json:"applicable"`
		Issues     []map[string]any `json:"issues"`
	} `json:"local"`
	Targets []targetPlan `json:"targets"`
	Summary struct {
		Targets       int `json:"targets"`
		Applicable    int `json:"applicable"`
		NotApplicable int `json:"not_applicable"`
		NetworkWide   int `json:"network_wide"`
	} `json:"summary"`
}

type approvalView struct {
	RestrictionID string `json:"restriction_id"`
	LocalID       string `json:"local_id"`
	State         string `json:"state"`
	ExpiresAt     string `json:"expires_at"`
	Actions       []struct {
		ActionID    string `json:"action_id"`
		ConnectorID string `json:"connector_id"`
		Slug        string `json:"slug"`
		Provider    string `json:"provider"`
	} `json:"actions"`
	Rejected []struct {
		ConnectorID string `json:"connector_id"`
		Slug        string `json:"slug"`
		Provider    string `json:"provider"`
		Code        string `json:"code"`
	} `json:"rejected"`
}

type targetView struct {
	ActionID          string  `json:"action_id"`
	ConnectorID       string  `json:"connector_id"`
	Slug              string  `json:"slug"`
	ConnectorVersion  int     `json:"connector_version"`
	Provider          string  `json:"provider"`
	Mode              string  `json:"mode"`
	NetworkWide       bool    `json:"network_wide"`
	State             string  `json:"state"`
	VerificationLevel string  `json:"verification_level"`
	RemoteRef         string  `json:"remote_ref"`
	CheckedAt         *string `json:"checked_at"`
	ExpiresAt         string  `json:"expires_at"`
	RemainingSeconds  int     `json:"remaining_seconds"`
	Attempts          int     `json:"attempts"`
	ErrorCode         string  `json:"error_code"`
	Overdue           bool    `json:"overdue"`
}

type restrictionView struct {
	ID               string    `json:"id"`
	SiteID           string    `json:"site_id"`
	PreviewID        string    `json:"preview_id"`
	Address          string    `json:"address"`
	Scope            waf.Scope `json:"scope"`
	RouteID          string    `json:"route_id"`
	Reason           string    `json:"reason"`
	State            string    `json:"state"`
	NetworkWide      bool      `json:"network_wide"`
	LocalID          string    `json:"local_id"`
	ExpiresAt        string    `json:"expires_at"`
	RemainingSeconds int       `json:"remaining_seconds"`
	CreatedBy        string    `json:"created_by"`
	ApprovedBy       string    `json:"approved_by"`
	CreatedAt        string    `json:"created_at"`
	UpdatedAt        string    `json:"updated_at"`
	RevokeReason     string    `json:"revoke_reason"`
	RevokedBy        *string   `json:"revoked_by"`
	Local            *struct {
		State     string `json:"state"`
		StartsAt  string `json:"starts_at"`
		ExpiresAt string `json:"expires_at"`
	} `json:"local"`
	Targets []targetView `json:"targets"`
	Summary struct {
		Targets   int `json:"targets"`
		Confirmed int `json:"confirmed"`
		Pending   int `json:"pending"`
		Failed    int `json:"failed"`
		Overdue   int `json:"overdue"`
		Finished  int `json:"finished"`
	} `json:"summary"`
	Stale       bool   `json:"stale"`
	StaleReason string `json:"stale_reason"`
}

type receiptView struct {
	ActionID  string `json:"action_id"`
	ReceiptID string `json:"receipt_id"`
	Status    string `json:"status"`
}

type revokeView struct {
	RestrictionID string        `json:"restriction_id"`
	OperationID   string        `json:"operation_id"`
	State         string        `json:"state"`
	Receipts      []receiptView `json:"receipts"`
}

func (k *kit) scope() map[string]string {
	return map[string]string{"environment": "test", "host": k.site.Hostname, "method": "GET", "path": "/search"}
}

func (k *kit) cloudflare(slug string) map[string]any {
	return map[string]any{
		"site_id":  k.site.SiteID,
		"slug":     slug,
		"provider": "cloudflare",
		"name":     "Cloudflare / test",
		"scope":    k.scope(),
		"settings": map[string]any{"account_id": "acc-0001", "zone_id": "zone-0001", "list_id": "list-0001", "rule_id": "rule-0001", "token_ref": secretRef},
	}
}

func (k *kit) create(body map[string]any) connectorView {
	k.h.t.Helper()
	var out connectorView
	expect(k.h.t, k.owner.Do("POST", api+"/connectors", body), 201, "", "create connector").JSON(k.h.t, &out)
	return out
}

func (k *kit) view(id string) connectorView {
	k.h.t.Helper()
	var out connectorView
	expect(k.h.t, k.owner.Do("GET", api+"/connectors/"+id, nil), 200, "", "read connector").JSON(k.h.t, &out)
	return out
}

func (k *kit) listed(query string) []connectorView {
	k.h.t.Helper()
	var out struct {
		Connectors []connectorView `json:"connectors"`
	}
	expect(k.h.t, k.owner.Do("GET", api+"/connectors"+query, nil), 200, "", "list connectors").JSON(k.h.t, &out)
	return out.Connectors
}

func (k *kit) patch(id string, version int, body map[string]any) connectorView {
	k.h.t.Helper()
	var out connectorView
	expect(k.h.t, match(k.owner, version).Do("PATCH", api+"/connectors/"+id, body), 200, "", "update connector").JSON(k.h.t, &out)
	return out
}

func (k *kit) probe(id string, version int) testView {
	k.h.t.Helper()
	var out testView
	expect(k.h.t, k.owner.Do("POST", api+"/connectors/"+id+"/test", map[string]int{"version": version}), 200, "", "test connector").JSON(k.h.t, &out)
	return out
}

func (k *kit) activate(id string, version int) connectorView {
	k.h.t.Helper()
	var out connectorView
	expect(k.h.t, k.owner.Do("POST", api+"/connectors/"+id+"/activate", map[string]int{"version": version}), 200, "", "activate connector").JSON(k.h.t, &out)
	return out
}

func (k *kit) live(slug string) connectorView {
	k.h.t.Helper()
	created := k.create(k.cloudflare(slug))
	if tested := k.probe(created.ID, 1); tested.Status != "tested" {
		k.h.t.Fatalf("tested version must have status tested: %+v", tested)
	}
	return k.activate(created.ID, 1)
}

func (k *kit) previewBody(connectors ...string) map[string]any {
	if connectors == nil {
		connectors = []string{}
	}
	return map[string]any{
		"site_id":       k.site.SiteID,
		"address":       "203.0.113.25",
		"route_id":      "search-v1",
		"scope":         k.scope(),
		"ttl_seconds":   600,
		"reason":        "Verified attack source",
		"connector_ids": connectors,
	}
}

func (k *kit) preview(connectors ...string) previewView {
	k.h.t.Helper()
	var out previewView
	expect(k.h.t, k.owner.Do("POST", api+"/restrictions/preview", k.previewBody(connectors...)), 201, "", "preview restriction").JSON(k.h.t, &out)
	return out
}

func (k *kit) approve(preview previewView) approvalView {
	k.h.t.Helper()
	var out approvalView
	body := map[string]string{"approval_token": preview.ApprovalToken}
	expect(k.h.t, k.owner.Do("POST", api+"/restrictions/"+preview.PreviewID+"/approve", body), 202, "", "approve restriction").JSON(k.h.t, &out)
	return out
}

func (k *kit) restriction(id string) restrictionView {
	k.h.t.Helper()
	var out restrictionView
	expect(k.h.t, k.owner.Do("GET", api+"/restrictions/"+id, nil), 200, "", "read restriction").JSON(k.h.t, &out)
	return out
}

func (k *kit) restrictions(query string) []restrictionView {
	k.h.t.Helper()
	var out struct {
		Restrictions []restrictionView `json:"restrictions"`
	}
	expect(k.h.t, k.owner.Do("GET", api+"/restrictions"+query, nil), 200, "", "list restrictions").JSON(k.h.t, &out)
	return out.Restrictions
}

func async(client *coretest.Client, method, path string, body any) <-chan coretest.Result {
	out := make(chan coretest.Result, 1)
	own := *client
	go func() { out <- own.Do(method, path, body) }()
	return out
}

func await(t *testing.T, call <-chan coretest.Result, limit time.Duration) coretest.Result {
	t.Helper()
	select {
	case got := <-call:
		return got
	case <-time.After(6 * limit):
		t.Fatalf("request was not answered within %s", limit)
		return coretest.Result{}
	}
}

type order struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	ExpiresAt string          `json:"expires_at"`
}

func (o order) fields(t testing.TB) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(o.Payload, &out); err != nil {
		t.Fatalf("command payload is not a JSON object: %s", o.Payload)
	}
	return out
}

type answer struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Code   string `json:"code,omitempty"`
	Result any    `json:"result,omitempty"`
	skip   bool
}

type syncView struct {
	Commands []order `json:"commands"`
	Rejected []struct {
		ID   string `json:"id"`
		Code string `json:"code"`
	} `json:"rejected"`
}

type applied struct {
	localID   string
	address   string
	routeID   string
	expiresAt string
	startsAt  string
	actions   []map[string]any
	revoked   bool
	operation string
	reason    string
	receipts  []map[string]any
}

type fakeAgent struct {
	h            *harness
	identity     core.AgentIdentity
	client       *coretest.Client
	mu           sync.Mutex
	handlers     map[string]func(order) answer
	seen         []order
	configs      map[string]waf.Config
	restrictions map[string]*applied
	halt         string
	unmasked     bool
	rounds       atomic.Int64
	stop         chan struct{}
	done         chan struct{}
	once         sync.Once
	running      bool
}

func (a *fakeAgent) shutdown() {
	a.once.Do(func() {
		close(a.stop)
		if a.running {
			<-a.done
		}
	})
}

func (a *fakeAgent) unmask() {
	a.mu.Lock()
	a.unmasked = true
	a.mu.Unlock()
}

func (a *fakeAgent) mutate(restriction string, change func(record *applied)) {
	a.h.t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	record := a.restrictions[restriction]
	if record == nil {
		a.h.t.Fatalf("agent does not know this restriction: %s", restriction)
	}
	change(record)
}

func (k *kit) agent() *fakeAgent {
	k.h.t.Helper()
	identity := coretest.NewAgent(k.h.t, k.h.app, k.tenant, k.site)
	a := &fakeAgent{
		h:            k.h,
		identity:     identity,
		client:       &coretest.Client{T: k.h.t, Handler: k.h.handler, Serial: identity.Serial},
		handlers:     map[string]func(order) answer{},
		configs:      map[string]waf.Config{},
		restrictions: map[string]*applied{},
		stop:         make(chan struct{}),
		done:         make(chan struct{}),
	}
	a.defaults()
	return a
}

func (k *kit) serving() *fakeAgent {
	k.h.t.Helper()
	return k.agent().serve()
}

func (a *fakeAgent) raw(results []answer, wait, limit int) coretest.Result {
	if results == nil {
		results = []answer{}
	}
	return a.client.Do("POST", syncPath, map[string]any{"results": results, "wait_seconds": wait, "max": limit})
}

func (a *fakeAgent) sync(results []answer, wait, limit int) syncView {
	a.h.t.Helper()
	var out syncView
	expect(a.h.t, a.raw(results, wait, limit), 200, "", "command sync").JSON(a.h.t, &out)
	return out
}

func (a *fakeAgent) take(count int) []order {
	a.h.t.Helper()
	var out []order
	deadline := time.Now().Add(30 * time.Second)
	for len(out) < count {
		if time.Now().After(deadline) {
			a.h.t.Fatalf("agent expected %d commands, got %d", count, len(out))
		}
		out = append(out, a.sync(nil, 1, count-len(out)).Commands...)
	}
	return out
}

func (a *fakeAgent) on(kind string, handler func(order) answer) {
	a.mu.Lock()
	a.handlers[kind] = handler
	a.mu.Unlock()
}

func (a *fakeAgent) failing(kind, code string) {
	a.on(kind, func(o order) answer { return answer{ID: o.ID, OK: false, Code: code} })
}

func (a *fakeAgent) silent(kind string) {
	a.on(kind, func(o order) answer { return answer{skip: true} })
}

func (a *fakeAgent) received(kind string) []order {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []order
	for _, item := range a.seen {
		if item.Kind == kind {
			out = append(out, item)
		}
	}
	return out
}

func (a *fakeAgent) last(kind string) order {
	a.h.t.Helper()
	all := a.received(kind)
	if len(all) == 0 {
		a.h.t.Fatalf("agent did not receive a %s command", kind)
	}
	return all[len(all)-1]
}

func (a *fakeAgent) reply(o order) answer {
	a.mu.Lock()
	a.seen = append(a.seen, o)
	handler := a.handlers[o.Kind]
	a.mu.Unlock()
	if handler == nil {
		return answer{ID: o.ID, OK: false, Code: "COMMAND_UNKNOWN"}
	}
	return handler(o)
}

func (a *fakeAgent) serve() *fakeAgent {
	a.h.t.Helper()
	a.sync(nil, 0, 1)
	a.running = true
	go func() {
		defer close(a.done)
		var pending []answer
		for {
			select {
			case <-a.stop:
				return
			default:
			}
			got := a.raw(pending, 0, 10)
			if got.Status != 200 {
				a.h.t.Errorf("agent sync failed: %d %s", got.Status, got.Body)
				return
			}
			var view syncView
			if err := json.Unmarshal(got.Body, &view); err != nil {
				a.h.t.Errorf("agent sync response could not be decoded: %s", got.Body)
				return
			}
			pending = nil
			for _, item := range view.Commands {
				if reply := a.reply(item); !reply.skip {
					pending = append(pending, reply)
				}
			}
			a.rounds.Add(1)
			if len(pending) == 0 {
				time.Sleep(8 * time.Millisecond)
			}
		}
	}()
	a.h.t.Cleanup(a.shutdown)
	return a
}

func (a *fakeAgent) settle() {
	a.h.t.Helper()
	target := a.rounds.Load() + 2
	deadline := time.Now().Add(30 * time.Second)
	for a.rounds.Load() < target {
		if time.Now().After(deadline) {
			a.h.t.Fatalf("agent loop is not advancing")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func report(at time.Time) waf.Report {
	return waf.Report{
		Reachable:   true,
		Authorized:  true,
		Granted:     []string{"lists.read", "lists.write"},
		Missing:     []string{},
		Plan:        "enterprise",
		Quota:       &waf.Quota{Used: 3, Limit: 10000},
		ScopeOK:     true,
		ScopeIssues: []waf.Limit{},
		Capabilities: waf.Capabilities{
			ReadMembership: true, Block: true, Remove: true, LocalExpiry: true, RouteScope: true, IPv4: true, IPv6: true,
			Limits:      []waf.Limit{{Code: "LIST_ITEM_LIMIT", Detail: "10000 entries per list"}},
			Permissions: []string{"lists.read", "lists.write"},
		},
		CheckedAt: at.UTC(),
	}
}

func (a *fakeAgent) reports(change func(*waf.Report)) {
	a.on("connector.test", func(o order) answer {
		out := report(a.h.clock.Now())
		if change != nil {
			change(&out)
		}
		return answer{ID: o.ID, OK: true, Result: map[string]any{"report": out}}
	})
}

func (a *fakeAgent) headers() map[string]string {
	raw := map[string]string{"Authorization": "Bearer " + canary, "X-Api-Key": canary, "Content-Type": "application/json", "Idempotency-Key": "act_demo_000001-ban"}
	if a.unmasked {
		raw["X-Upstream-Secret"] = canary
		return raw
	}
	return waf.Mask(raw)
}

func (a *fakeAgent) defaults() {
	a.reports(nil)
	a.on("connector.put", func(o order) answer {
		var in struct {
			Config waf.Config `json:"config"`
		}
		if err := json.Unmarshal(o.Payload, &in); err != nil || in.Config.Validate() != nil {
			return answer{ID: o.ID, OK: false, Code: "CONFIG_INVALID"}
		}
		a.mu.Lock()
		a.configs[in.Config.ID] = in.Config
		a.mu.Unlock()
		return answer{ID: o.ID, OK: true, Result: map[string]any{}}
	})
	a.on("connector.remove", func(o order) answer {
		var in struct {
			ID string `json:"id"`
		}
		json.Unmarshal(o.Payload, &in)
		a.mu.Lock()
		delete(a.configs, in.ID)
		a.mu.Unlock()
		return answer{ID: o.ID, OK: true, Result: map[string]any{}}
	})
	a.on("restriction.preview", func(o order) answer {
		var in struct {
			Address    string `json:"address"`
			Connectors []struct {
				ID      string `json:"id"`
				Version int    `json:"version"`
			} `json:"connectors"`
		}
		json.Unmarshal(o.Payload, &in)
		targets := []map[string]any{}
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, item := range in.Connectors {
			cfg := a.configs[item.ID]
			url := "https://api.cloudflare.com/client/v4/accounts/acc-0001/rules/lists/list-0001/items"
			targets = append(targets, map[string]any{
				"connector_id": item.ID, "version": item.Version, "provider": cfg.Provider, "mode": cfg.Mode, "applicable": true, "issues": []any{},
				"steps": []waf.Step{
					{Operation: "status", Method: "GET", URL: url + "?search=" + in.Address, Headers: a.headers()},
					{Operation: "add", Method: "POST", URL: url, Headers: a.headers(), Body: []map[string]any{{"ip": in.Address, "comment": "wafvox:demo/test act_demo_000001"}}, Note: "Adds a single address"},
				},
				"rollback": []waf.Step{{Operation: "remove", Method: "DELETE", URL: url, Headers: a.headers(), Body: map[string]any{"items": []map[string]string{{"id": "{remote_id}"}}}}},
			})
		}
		return answer{ID: o.ID, OK: true, Result: map[string]any{"local": map[string]any{"applicable": true, "issues": []any{}}, "targets": targets}}
	})
	a.on("restriction.apply", func(o order) answer {
		var in struct {
			RestrictionID string `json:"restriction_id"`
			Address       string `json:"address"`
			RouteID       string `json:"route_id"`
			ExpiresAt     string `json:"expires_at"`
			Connectors    []struct {
				ID      string `json:"id"`
				Version int    `json:"version"`
			} `json:"connectors"`
		}
		json.Unmarshal(o.Payload, &in)
		a.mu.Lock()
		defer a.mu.Unlock()
		if known := a.restrictions[in.RestrictionID]; known != nil {
			return answer{ID: o.ID, OK: true, Result: map[string]any{"local_id": known.localID, "actions": briefs(known.actions), "rejected": []any{}}}
		}
		record := &applied{localID: ids.New("rst_"), address: in.Address, routeID: in.RouteID, expiresAt: in.ExpiresAt, startsAt: a.h.clock.Now().UTC().Format(time.RFC3339)}
		for _, item := range in.Connectors {
			cfg := a.configs[item.ID]
			record.actions = append(record.actions, map[string]any{
				"action_id": ids.New("act_"), "provider": cfg.Provider, "parent_id": in.RestrictionID, "connector_id": item.ID, "connector_version": item.Version,
				"verification_level": "membership_checked", "reason_code": "MANUAL_OPERATOR", "route_id": in.RouteID, "state": "confirmed", "expires_at": in.ExpiresAt,
				"checked_at": record.startsAt, "remote_ref": "rem-" + item.ID, "attempts": 1, "overdue": false, "mode": cfg.Mode,
			})
		}
		a.restrictions[in.RestrictionID] = record
		return answer{ID: o.ID, OK: true, Result: map[string]any{"local_id": record.localID, "actions": briefs(record.actions), "rejected": []any{}}}
	})
	a.on("restriction.get", func(o order) answer {
		var in struct {
			RestrictionID string `json:"restriction_id"`
		}
		json.Unmarshal(o.Payload, &in)
		a.mu.Lock()
		defer a.mu.Unlock()
		record := a.restrictions[in.RestrictionID]
		if record == nil {
			return answer{ID: o.ID, OK: false, Code: "RESTRICTION_UNKNOWN"}
		}
		state := "active"
		if record.revoked {
			state = "revoked"
		}
		return answer{ID: o.ID, OK: true, Result: map[string]any{
			"local":   map[string]any{"state": state, "starts_at": record.startsAt, "expires_at": record.expiresAt},
			"actions": record.actions,
		}}
	})
	a.on("restriction.revoke", func(o order) answer {
		var in struct {
			RestrictionID string `json:"restriction_id"`
			OperationID   string `json:"operation_id"`
			Reason        string `json:"reason"`
		}
		json.Unmarshal(o.Payload, &in)
		a.mu.Lock()
		defer a.mu.Unlock()
		record := a.restrictions[in.RestrictionID]
		if record == nil {
			return answer{ID: o.ID, OK: false, Code: "RESTRICTION_UNKNOWN"}
		}
		if record.operation == in.OperationID {
			status := "duplicate"
			if record.reason != in.Reason {
				status = "conflict"
			}
			out := []map[string]any{}
			for _, item := range record.receipts {
				out = append(out, map[string]any{"action_id": item["action_id"], "receipt_id": item["receipt_id"], "status": status})
			}
			return answer{ID: o.ID, OK: true, Result: map[string]any{"receipts": out}}
		}
		record.revoked, record.operation, record.reason, record.receipts = true, in.OperationID, in.Reason, nil
		for _, item := range record.actions {
			item["state"], item["verification_level"] = "revoked", "removal_checked"
			record.receipts = append(record.receipts, map[string]any{"action_id": item["action_id"], "receipt_id": ids.New("rcp_"), "status": "accepted"})
		}
		if record.receipts == nil {
			record.receipts = []map[string]any{}
		}
		return answer{ID: o.ID, OK: true, Result: map[string]any{"receipts": record.receipts}}
	})
	a.on("enforcement.halt", func(o order) answer {
		var in struct {
			Level string `json:"level"`
		}
		json.Unmarshal(o.Payload, &in)
		a.mu.Lock()
		previous := a.halt
		a.halt = in.Level
		a.mu.Unlock()
		return answer{ID: o.ID, OK: true, Result: map[string]any{"halt": in.Level, "previous": previous}}
	})
	a.on("enforcement.resume", func(o order) answer {
		a.mu.Lock()
		previous := a.halt
		a.halt = ""
		a.mu.Unlock()
		return answer{ID: o.ID, OK: true, Result: map[string]any{"halt": "", "previous": previous}}
	})
	a.on("enforcement.stats", func(o order) answer {
		a.mu.Lock()
		halt := a.halt
		a.mu.Unlock()
		return answer{ID: o.ID, OK: true, Result: stats(halt)}
	})
}

func briefs(actions []map[string]any) []map[string]any {
	out := []map[string]any{}
	for _, item := range actions {
		out = append(out, map[string]any{"action_id": item["action_id"], "connector_id": item["connector_id"]})
	}
	return out
}

func stats(halt string) map[string]any {
	return map[string]any{
		"halt": halt, "reason": "", "depth": map[string]int{"cloudflare:acc-0001": 2}, "adds": 1, "removals": 1, "verifications": 0,
		"oldest_age_seconds": 4, "overdue_removals": 0, "paused_connectors": []string{},
		"alerts": []map[string]any{{"id": "alr_01", "kind": "REMOVAL_OVERDUE", "severity": "critical", "action_id": "act_demo_000001", "connector_id": "cf-main", "code": "REMOVAL_OVERDUE", "at": "2026-12-17T18:00:00Z", "open": true}},
	}
}

type auditRow struct {
	Action     string
	ActorType  string
	ActorID    string
	TargetType string
	TargetID   string
	Summary    string
	Reason     string
}

func (r auditRow) fields(t *testing.T) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(r.Summary), &out); err != nil {
		t.Fatalf("audit summary is not JSON: %s", r.Summary)
	}
	return out
}

func (h *harness) audit(tenant coretest.Tenant) []auditRow {
	h.t.Helper()
	var out []auditRow
	ctx := context.Background()
	err := h.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT action, actor_type, actor_id, target_type, target_id, summary::text, reason FROM waf.audit_log ORDER BY id")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row auditRow
			if err := rows.Scan(&row.Action, &row.ActorType, &row.ActorID, &row.TargetType, &row.TargetID, &row.Summary, &row.Reason); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	if err != nil {
		h.t.Fatalf("audit rows could not be read: %v", err)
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

func (h *harness) only(tenant coretest.Tenant, action string) auditRow {
	h.t.Helper()
	rows := actions(h.audit(tenant), action)
	if len(rows) != 1 {
		h.t.Fatalf("expected exactly one audit row for %s: %+v", action, rows)
	}
	return rows[0]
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

func (h *harness) count(tenant coretest.Tenant, table string) int {
	h.t.Helper()
	total := 0
	h.scalar(tenant, "SELECT count(*) FROM waf."+table, &total)
	return total
}

type commandRow struct {
	ID        string
	Kind      string
	State     string
	Payload   string
	Result    string
	ErrorCode string
	AgentID   string
}

func (h *harness) commands(tenant coretest.Tenant) []commandRow {
	h.t.Helper()
	var out []commandRow
	ctx := context.Background()
	err := h.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id::text, kind, state, payload::text, coalesce(result::text, ''), error_code, coalesce(agent_id::text, '') FROM waf.agent_commands ORDER BY created_at, id")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row commandRow
			if err := rows.Scan(&row.ID, &row.Kind, &row.State, &row.Payload, &row.Result, &row.ErrorCode, &row.AgentID); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	if err != nil {
		h.t.Fatalf("commands could not be read: %v", err)
	}
	return out
}

func (h *harness) command(tenant coretest.Tenant, id string) commandRow {
	h.t.Helper()
	for _, row := range h.commands(tenant) {
		if row.ID == id {
			return row
		}
	}
	h.t.Fatalf("command not found: %s", id)
	return commandRow{}
}

func (h *harness) enqueue(k *kit, kind string, payload any, life time.Duration) string {
	h.t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		h.t.Fatal(err)
	}
	id := ""
	h.scalar(k.tenant, "INSERT INTO waf.agent_commands (org_id, site_id, kind, payload, created_by, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text",
		&id, k.tenant.OrgID, k.site.SiteID, kind, encoded, k.tenant.UserID, h.app.Now(), h.app.Now().Add(life))
	return id
}

func (h *harness) apiKey(k *kit, environment string, permissions ...string) *coretest.Client {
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
	err := h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO waf.api_keys (org_id, environment_id, name, prefix, key_hash, permissions, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
			k.tenant.OrgID, scope, coretest.Unique("key"), key[:13], authn.HashToken(key), permissions, k.tenant.UserID, h.app.Now().Add(24*time.Hour))
		return err
	})
	if err != nil {
		h.t.Fatalf("API key could not be created: %v", err)
	}
	return with(&coretest.Client{T: h.t, Handler: h.handler, Bearer: key}, core.OrganizationHeader, k.tenant.OrgID)
}

func roundTrip(t *testing.T, value any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(encoded, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func leaks(t *testing.T, what string, text string) {
	t.Helper()
	if strings.Contains(text, canary) {
		t.Fatalf("%s carries the secret value: %s", what, text)
	}
}
