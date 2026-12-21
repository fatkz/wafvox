package agentcmd

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/enforce"
	"wafcore/internal/engine"
	"wafcore/internal/starter"
	"wafcore/internal/waf"
	"wafcore/internal/waf/registry"
	"wafcore/internal/waf/tasks"
)

type bench struct {
	t        *testing.T
	exec     *Executor
	registry *registry.MemoryStore
	tasks    *tasks.Service
	engine   *enforce.Engine
	cache    *enforce.Cache
	now      time.Time
	mu       sync.Mutex
	seen     []string
	account  string
	fail     string
}

func (b *bench) clock() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.now
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func config(id string, version int) waf.Config {
	return waf.Config{ID: id, Version: version, Provider: "cloudflare", Name: "Search list", Mode: waf.ModeLive, Scope: scope(), Settings: map[string]string{"account_id": "a1", "token_ref": "agent://secret/cf"}}
}

func newBench(t *testing.T, worker bool) *bench {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatalf("starter policy: %v", err)
	}
	snapshot, err := engine.Compile(bundle)
	if err != nil {
		t.Fatalf("policy could not be compiled: %v", err)
	}
	t.Cleanup(snapshot.Close)
	b := &bench{t: t, registry: registry.NewMemoryStore(), cache: enforce.NewCache(), now: time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC), account: "cloudflare:a1"}
	b.engine = enforce.New(enforce.NewMemoryStore(), enforce.Config{Now: b.clock})
	b.tasks, err = tasks.New(tasks.Config{Store: tasks.NewMemoryStore(), Now: b.clock, WorkerID: "test", Resolve: func(context.Context, string, string, string, int) (waf.Connector, error) {
		return denying{}, nil
	}})
	if err != nil {
		t.Fatalf("job service: %v", err)
	}
	b.exec, err = New(Deps{
		Tenant: "demo", Environment: "test", Registry: b.registry, Tasks: b.tasks, Engine: b.engine, Cache: b.cache, Snapshot: func() *engine.Snapshot { return snapshot },
		Protected: func(ip string) bool { return strings.HasPrefix(ip, "10.") }, Now: b.clock, Wait: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("executor: %v", err)
	}
	if worker {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			for ctx.Err() == nil {
				b.registry.Serve(ctx, "demo", "test", 50*time.Millisecond, b.serve)
			}
		}()
		t.Cleanup(func() { cancel(); <-done })
	}
	return b
}

func (b *bench) serve(_ context.Context, kind string, payload json.RawMessage) (any, string) {
	b.mu.Lock()
	b.seen = append(b.seen, kind)
	failure, account := b.fail, b.account
	b.mu.Unlock()
	if failure != "" {
		return nil, failure
	}
	switch kind {
	case KindDescribe:
		return Description{Account: account, Capabilities: waf.Capabilities{Block: true, Remove: true, ReadMembership: true, RouteScope: true, IPv4: true, IPv6: true}}, ""
	case KindTest:
		return map[string]any{"report": waf.Report{Reachable: true, Authorized: true, ScopeOK: true, Granted: []string{"lists:read"}, CheckedAt: b.clock()}}, ""
	case KindPreview:
		var in PreviewRequest
		json.Unmarshal(payload, &in)
		targets := []Target{}
		for _, ref := range in.Connectors {
			targets = append(targets, Target{ConnectorID: ref.ID, Version: ref.Version, Provider: "cloudflare", Mode: "live", Applicable: true, Issues: []string{}, Steps: []waf.Step{{Operation: "add", Method: "POST", URL: "https://api.example.invalid/items"}}, Rollback: []waf.Step{}})
		}
		return map[string]any{"targets": targets}, ""
	}
	return nil, "KIND_UNKNOWN"
}

func (b *bench) run(kind string, payload any) (map[string]any, string) {
	b.t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		b.t.Fatalf("body: %v", err)
	}
	out := b.exec.Run(context.Background(), agentlink.Command{ID: "cmd_1", Kind: kind, Payload: data})
	if out.ID != "cmd_1" || out.OK != (out.Code == "") {
		b.t.Fatalf("inconsistent result: %+v", out)
	}
	if !out.OK {
		return nil, out.Code
	}
	encoded, _ := json.Marshal(out.Result)
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		b.t.Fatalf("result is not an object: %s", encoded)
	}
	return decoded, ""
}

func (b *bench) connect(id string, version int) {
	b.t.Helper()
	if _, code := b.run("connector.put", map[string]any{"config": config(id, version), "automation": map[string]any{"enabled": true, "max_new_per_minute": 5, "exceptions": []string{"203.0.113.200/32"}}}); code != "" {
		b.t.Fatalf("connection could not be saved: %s", code)
	}
}

func (b *bench) apply(id, address string, ttl time.Duration, refs ...Reference) (map[string]any, string) {
	return b.run("restriction.apply", map[string]any{
		"restriction_id": id, "address": address, "scope": scope(), "route_id": "search-v1", "reason_code": "MANUAL_OPERATOR",
		"expires_at": b.clock().Add(ttl), "connectors": refs, "actor": "operator@example.com",
	})
}

func TestUnknownAndExpiredCommandsAreRefused(t *testing.T) {
	b := newBench(t, false)
	if _, code := b.run("shell.exec", map[string]string{"line": "id"}); code != "KIND_UNKNOWN" {
		t.Fatalf("unknown command code %q", code)
	}
	out := b.exec.Run(context.Background(), agentlink.Command{ID: "cmd_2", Kind: "enforcement.stats", Payload: json.RawMessage(`{}`), ExpiresAt: b.clock().Add(-time.Second)})
	if out.OK || out.Code != "COMMAND_EXPIRED" || out.ID != "cmd_2" {
		t.Fatalf("expired command was executed: %+v", out)
	}
	for _, kind := range []string{"connector.put", "connector.test", "restriction.preview", "restriction.apply", "restriction.revoke", "enforcement.halt"} {
		broken := b.exec.Run(context.Background(), agentlink.Command{ID: "cmd_3", Kind: kind, Payload: json.RawMessage(`{"config":`)})
		if broken.OK || (broken.Code != "PAYLOAD_INVALID" && broken.Code != "CONNECTOR_INVALID") {
			t.Errorf("%s accepted a malformed body: %+v", kind, broken)
		}
	}
}

func TestConnectorIsStoredOnlyAfterWorkerDescribesIt(t *testing.T) {
	b := newBench(t, false)
	if _, code := b.run("connector.put", map[string]any{"config": config("cf_search", 1), "automation": map[string]any{"enabled": false}}); code != "WORKER_UNAVAILABLE" {
		t.Fatalf("code without a worker is %q", code)
	}
	if entries, _ := b.registry.List(context.Background(), "demo", "test"); len(entries) != 0 {
		t.Fatalf("connection was saved without worker validation: %+v", entries)
	}
	b = newBench(t, true)
	b.connect("cf_search", 1)
	entry, found, err := b.registry.Get(context.Background(), "demo", "test", "cf_search")
	if err != nil || !found || entry.Account != "cloudflare:a1" || !entry.Capabilities.RouteScope || !entry.Automation.Enabled || entry.Automation.MaxNewPerMinute != 5 || entry.Config.Settings["token_ref"] != "agent://secret/cf" {
		t.Fatalf("unexpected record: %+v %v %v", entry, found, err)
	}
	bad := config("cf_search", 2)
	bad.Settings["token_ref"] = "plain-secret-value"
	if _, code := b.run("connector.put", map[string]any{"config": bad, "automation": map[string]any{}}); code != "CONNECTOR_INVALID" {
		t.Fatalf("setting carrying a secret value was accepted: %q", code)
	}
	b.mu.Lock()
	b.fail = "EGRESS_HOST_NOT_ALLOWED"
	b.mu.Unlock()
	if _, code := b.run("connector.put", map[string]any{"config": config("cf_other", 1), "automation": map[string]any{}}); code != "EGRESS_HOST_NOT_ALLOWED" {
		t.Fatalf("worker rejection was not propagated: %q", code)
	}
	b.mu.Lock()
	b.fail = ""
	b.mu.Unlock()
	if _, code := b.run("connector.remove", map[string]string{"id": "cf_search"}); code != "" {
		t.Fatalf("removal: %s", code)
	}
	if _, found, _ := b.registry.Get(context.Background(), "demo", "test", "cf_search"); found {
		t.Fatal("removed connection is still present")
	}
}

func TestConnectorTestRelaysTheWorkerReport(t *testing.T) {
	b := newBench(t, true)
	out, code := b.run("connector.test", map[string]any{"config": config("cf_search", 1)})
	if code != "" {
		t.Fatalf("test: %s", code)
	}
	report, _ := out["report"].(map[string]any)
	if report["reachable"] != true || report["authorized"] != true || report["scope_ok"] != true {
		t.Fatalf("report was not propagated: %v", out)
	}
	if entries, _ := b.registry.List(context.Background(), "demo", "test"); len(entries) != 0 {
		t.Fatal("test command activated the connection")
	}
}

func TestPreviewReportsLocalApplicabilityWithoutTouchingState(t *testing.T) {
	b := newBench(t, true)
	b.connect("cf_search", 1)
	request := func(address, host, path, route string, ttl int, refs ...Reference) (map[string]any, string) {
		return b.run("restriction.preview", map[string]any{"address": address, "scope": waf.Scope{Environment: "test", Host: host, Method: "GET", Path: path}, "route_id": route, "reason_code": "MANUAL_OPERATOR", "ttl_seconds": ttl, "connectors": refs})
	}
	out, code := request("203.0.113.7", "shop.example.com", "/search", "search-v1", 600, Reference{ID: "cf_search", Version: 1})
	if code != "" {
		t.Fatalf("preview: %s", code)
	}
	local, _ := out["local"].(map[string]any)
	targets, _ := out["targets"].([]any)
	if local["applicable"] != true || len(targets) != 1 {
		t.Fatalf("unexpected preview: %v", out)
	}
	for name, tc := range map[string]struct {
		address, host, path, route string
		issue                      string
	}{
		"protected address": {"10.0.0.8", "shop.example.com", "/search", "search-v1", "ADDRESS_PROTECTED"},
		"other hostname":    {"203.0.113.7", "other.example.com", "/search", "search-v1", "HOST_NOT_SERVED"},
		"unknown route":     {"203.0.113.7", "shop.example.com", "/missing", "search-v1", "ROUTE_UNKNOWN"},
		"route ID mismatch": {"203.0.113.7", "shop.example.com", "/search", "orders-create-v1", "ROUTE_UNKNOWN"},
	} {
		out, code := request(tc.address, tc.host, tc.path, tc.route, 600)
		local, _ := out["local"].(map[string]any)
		issues, _ := local["issues"].([]any)
		if code != "" || local["applicable"] != false || len(issues) == 0 || issues[0] != tc.issue {
			t.Errorf("%s: %q %v", name, code, out)
		}
	}
	for name, address := range map[string]string{"network range": "203.0.113.0/24", "text": "everyone", "zoned": "fe80::1%eth0", "non-canonical": "203.000.113.7", "mapped": "::ffff:203.0.113.7"} {
		if _, code := request(address, "shop.example.com", "/search", "search-v1", 600); code != "ADDRESS_INVALID" {
			t.Errorf("%s address was accepted: %q", name, code)
		}
	}
	for _, ttl := range []int{0, 59, 3601} {
		if _, code := request("203.0.113.7", "shop.example.com", "/search", "search-v1", ttl); code != "PAYLOAD_INVALID" {
			t.Errorf("duration %d was accepted: %q", ttl, code)
		}
	}
	if items, _ := b.engine.Restrictions(context.Background(), "demo", "test", 10); len(items) != 0 {
		t.Fatalf("preview created a local restriction: %+v", items)
	}
	if actions, _ := b.tasks.List(context.Background(), "demo", "test", 10); len(actions) != 0 {
		t.Fatalf("preview scheduled an external action: %+v", actions)
	}
}

func TestApplyStartsLocalRestrictionFirstAndPlansOneChildPerConnector(t *testing.T) {
	b := newBench(t, true)
	b.connect("cf_search", 1)
	b.connect("cf_backup", 3)
	out, code := b.apply("3f2b8c1e-9d4a-4f6b-8a1c-2e5d7f9b0c11", "203.0.113.7", 10*time.Minute,
		Reference{ID: "cf_search", Version: 1}, Reference{ID: "cf_backup", Version: 2}, Reference{ID: "cf_missing", Version: 1})
	if code != "" {
		t.Fatalf("apply: %s", code)
	}
	if out["local_id"] != "rst_3f2b8c1e9d4a4f6b8a1c2e5d7f9b0c11" {
		t.Fatalf("local ID %v", out["local_id"])
	}
	actions, _ := out["actions"].([]any)
	rejected, _ := out["rejected"].([]any)
	if len(actions) != 1 || len(rejected) != 2 {
		t.Fatalf("unexpected target distribution: %v", out)
	}
	codes := map[string]string{}
	for _, item := range rejected {
		entry := item.(map[string]any)
		codes[entry["connector_id"].(string)] = entry["code"].(string)
	}
	if codes["cf_backup"] != "CONNECTOR_VERSION_MISMATCH" || codes["cf_missing"] != "CONNECTOR_UNKNOWN" {
		t.Fatalf("rejection codes: %v", codes)
	}
	items, _ := b.engine.Restrictions(context.Background(), "demo", "test", 10)
	if len(items) != 1 || items[0].Kind != "ip" || items[0].Subject != "203.0.113.7" || items[0].Route != "/search" || !items[0].ExpiresAt.Equal(b.clock().Add(10*time.Minute)) {
		t.Fatalf("unexpected local restriction: %+v", items)
	}
	if hit, found := b.cache.Load().Match("shop.example.com", "GET", "/search", "", "203.0.113.7", b.clock()); !found || hit.Kind != "ip" || hit.ID != items[0].ID {
		t.Fatalf("local restriction did not reach the request path: %+v %v", hit, found)
	}
	children, _ := b.tasks.Children(context.Background(), "demo", "test", items[0].ID)
	if len(children) != 1 || children[0].ConnectorID != "cf_search" || children[0].Account != "cloudflare:a1" || children[0].State != tasks.StatePending || !children[0].ExpiresAt.Equal(items[0].ExpiresAt) || children[0].IP != "203.0.113.7" {
		t.Fatalf("unexpected child action: %+v", children)
	}
	again, code := b.apply("3f2b8c1e-9d4a-4f6b-8a1c-2e5d7f9b0c11", "203.0.113.7", 30*time.Minute, Reference{ID: "cf_search", Version: 1})
	if code != "" {
		t.Fatalf("repeated apply: %s", code)
	}
	repeated, _ := again["actions"].([]any)
	after, _ := b.tasks.Children(context.Background(), "demo", "test", items[0].ID)
	if len(repeated) != 1 || repeated[0].(map[string]any)["action_id"] != children[0].ActionID || len(after) != 1 || !after[0].ExpiresAt.Equal(items[0].ExpiresAt) {
		t.Fatalf("repeated command opened a second action or extended the duration: %v %+v", again, after)
	}
}

func TestApplyRefusesExceptionsScopeMismatchAndProtectedAddresses(t *testing.T) {
	b := newBench(t, true)
	b.connect("cf_search", 1)
	out, code := b.apply("aaaaaaaa-0000-4000-8000-000000000001", "203.0.113.200", 10*time.Minute, Reference{ID: "cf_search", Version: 1})
	rejected, _ := out["rejected"].([]any)
	if code != "" || len(rejected) != 1 || rejected[0].(map[string]any)["code"] != "ADDRESS_EXCEPTED" {
		t.Fatalf("exempt address was sent to the target: %q %v", code, out)
	}
	if _, code := b.apply("aaaaaaaa-0000-4000-8000-000000000002", "10.1.2.3", 10*time.Minute, Reference{ID: "cf_search", Version: 1}); code != "ADDRESS_PROTECTED" {
		t.Fatalf("protected address was restricted: %q", code)
	}
	other, code := b.run("restriction.apply", map[string]any{
		"restriction_id": "aaaaaaaa-0000-4000-8000-000000000003", "address": "203.0.113.9", "scope": waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/catalog.json"},
		"route_id": "catalog-v1", "reason_code": "MANUAL_OPERATOR", "expires_at": b.clock().Add(10 * time.Minute), "connectors": []Reference{{ID: "cf_search", Version: 1}}, "actor": "operator@example.com",
	})
	rejected, _ = other["rejected"].([]any)
	if code != "" || len(rejected) != 1 || rejected[0].(map[string]any)["code"] != "SCOPE_MISMATCH" {
		t.Fatalf("another route's restriction was sent to this connection: %q %v", code, other)
	}
	if actions, _ := b.tasks.List(context.Background(), "demo", "test", 10); len(actions) != 0 {
		t.Fatalf("an action was opened for rejected targets: %+v", actions)
	}
	if _, code := b.apply("short", "203.0.113.9", 10*time.Minute); code != "PAYLOAD_INVALID" {
		t.Fatalf("short ID was accepted: %q", code)
	}
}

func TestGetCombinesLocalStateWithEveryChild(t *testing.T) {
	b := newBench(t, true)
	b.connect("cf_search", 1)
	b.connect("cf_backup", 1)
	id := "bbbbbbbb-0000-4000-8000-000000000001"
	if _, code := b.apply(id, "2001:db8::7", 10*time.Minute, Reference{ID: "cf_search", Version: 1}, Reference{ID: "cf_backup", Version: 1}); code != "" {
		t.Fatalf("apply: %s", code)
	}
	out, code := b.run("restriction.get", map[string]string{"restriction_id": id})
	if code != "" {
		t.Fatalf("read: %s", code)
	}
	local, _ := out["local"].(map[string]any)
	actions, _ := out["actions"].([]any)
	if local["state"] != "active" || len(actions) != 2 {
		t.Fatalf("unexpected combined view: %v", out)
	}
	for _, item := range actions {
		action := item.(map[string]any)
		for _, field := range []string{"action_id", "connector_id", "provider", "mode", "state", "verification_level", "expires_at", "attempts", "overdue"} {
			if _, ok := action[field]; !ok {
				t.Errorf("child action is missing field %s: %v", field, action)
			}
		}
		if action["state"] != "pending" || action["mode"] != "live" {
			t.Errorf("unexpected child action state: %v", action)
		}
	}
	missing, code := b.run("restriction.get", map[string]string{"restriction_id": "cccccccc-0000-4000-8000-000000000009"})
	if code != "" || missing["local"] != nil || len(missing["actions"].([]any)) != 0 {
		t.Fatalf("unknown restriction: %q %v", code, missing)
	}
}

func TestRevokeEndsLocalRestrictionAndQueuesEveryRemoval(t *testing.T) {
	b := newBench(t, true)
	b.connect("cf_search", 1)
	id := "dddddddd-0000-4000-8000-000000000001"
	if _, code := b.apply(id, "203.0.113.7", 10*time.Minute, Reference{ID: "cf_search", Version: 1}); code != "" {
		t.Fatalf("apply: %s", code)
	}
	for name, body := range map[string]map[string]string{
		"no reason":       {"restriction_id": id, "operation_id": "op_0123456789ab", "reason": "", "actor": "a"},
		"short reason":    {"restriction_id": id, "operation_id": "op_0123456789ab", "reason": "x", "actor": "a"},
		"short operation": {"restriction_id": id, "operation_id": "op", "reason": "False alarm, customer verified", "actor": "a"},
		"with line break": {"restriction_id": id, "operation_id": "op_0123456789ab", "reason": "False\nalarm", "actor": "a"},
	} {
		if _, code := b.run("restriction.revoke", body); code != "PAYLOAD_INVALID" {
			t.Errorf("%s revoke was accepted: %q", name, code)
		}
	}
	body := map[string]string{"restriction_id": id, "operation_id": "op_0123456789ab", "reason": "False alarm, customer verified", "actor": "operator@example.com"}
	out, code := b.run("restriction.revoke", body)
	receipts, _ := out["receipts"].([]any)
	if code != "" || len(receipts) != 1 || receipts[0].(map[string]any)["status"] != "accepted" {
		t.Fatalf("revoke: %q %v", code, out)
	}
	if _, found := b.cache.Load().Match("shop.example.com", "GET", "/search", "", "203.0.113.7", b.clock()); found {
		t.Fatal("reverted restriction stayed on the request path")
	}
	items, _ := b.engine.Restrictions(context.Background(), "demo", "test", 10)
	if len(items) != 1 || items[0].State != "revoked" {
		t.Fatalf("local restriction was not reverted: %+v", items)
	}
	children, _ := b.tasks.Children(context.Background(), "demo", "test", "rst_"+strings.ReplaceAll(id, "-", ""))
	if len(children) != 1 || children[0].State != tasks.StateRevoked || children[0].RevokeReason != "False alarm, customer verified" {
		t.Fatalf("child action was not reverted: %+v", children)
	}
	again, code := b.run("restriction.revoke", body)
	repeated, _ := again["receipts"].([]any)
	if code != "" || len(repeated) != 1 || repeated[0].(map[string]any)["status"] != "duplicate" || repeated[0].(map[string]any)["receipt_id"] != receipts[0].(map[string]any)["receipt_id"] {
		t.Fatalf("repeated revoke: %q %v", code, again)
	}
}

func TestHaltResumeAndStatsExposeQueueState(t *testing.T) {
	b := newBench(t, true)
	b.connect("cf_search", 1)
	if _, code := b.run("enforcement.halt", map[string]string{"level": "everything", "reason": "Provider outage", "actor": "a"}); code != "HALT_INVALID" {
		t.Fatalf("unknown level was accepted: %q", code)
	}
	if out, code := b.run("enforcement.halt", map[string]string{"level": "adds", "reason": "Provider outage", "actor": "operator@example.com"}); code != "" || out["previous"] != "" {
		t.Fatalf("halt: %q %v", code, out)
	}
	if _, code := b.apply("eeeeeeee-0000-4000-8000-000000000001", "203.0.113.7", 10*time.Minute, Reference{ID: "cf_search", Version: 1}); code != "" {
		t.Fatalf("local restriction could not be applied during the halt: %s", code)
	}
	stats, code := b.run("enforcement.stats", map[string]string{})
	if code != "" || stats["halt"] != "adds" || stats["reason"] != "Provider outage" || stats["adds"].(float64) != 1 {
		t.Fatalf("metrics: %q %v", code, stats)
	}
	for _, field := range []string{"depth", "removals", "verifications", "oldest_age_seconds", "overdue_removals", "paused_connectors", "alerts"} {
		if _, ok := stats[field]; !ok {
			t.Errorf("metrics are missing %s", field)
		}
	}
	if out, code := b.run("enforcement.resume", map[string]string{"actor": "operator@example.com"}); code != "" || out["previous"] != "adds" {
		t.Fatalf("resume: %q %v", code, out)
	}
	if stats, _ := b.run("enforcement.stats", map[string]string{}); stats["halt"] != "" {
		t.Fatalf("halt was not lifted: %v", stats)
	}
}

func TestAddressParsingKeepsCanonicalSingleHosts(t *testing.T) {
	for text, want := range map[string]string{"203.0.113.7": "203.0.113.7", "2001:db8::7": "2001:db8::7"} {
		addr, err := single(text)
		if err != nil || addr != netip.MustParseAddr(want) {
			t.Errorf("%s: %v %v", text, addr, err)
		}
	}
	for _, text := range []string{"", " 203.0.113.7", "203.0.113.7 ", "2001:DB8::7", "2001:db8:0::7", "203.0.113.7/32"} {
		if _, err := single(text); err == nil {
			t.Errorf("non-canonical address was accepted: %q", text)
		}
	}
}

type denying struct {
	waf.Connector
}

func (denying) Provider() string {
	return "cloudflare"
}

func (denying) Account() string {
	return "cloudflare:a1"
}

func (denying) Capabilities() waf.Capabilities {
	return waf.Capabilities{Block: true, Remove: true, ReadMembership: true, RouteScope: true, IPv4: true, IPv6: true}
}

func (denying) Add(context.Context, waf.Member) (waf.Status, error) {
	return waf.Status{}, waf.Fail(waf.Auth, "TOKEN_REJECTED")
}

func (b *bench) paused() []string {
	b.t.Helper()
	stats, err := b.tasks.Stats(context.Background(), "demo", "test")
	if err != nil {
		b.t.Fatalf("statistics: %v", err)
	}
	return stats.PausedConnectors
}

func (b *bench) pause(id string) {
	b.t.Helper()
	if _, code := b.apply("ffffffff-0000-4000-8000-"+strings.Repeat("0", 11)+"1", "203.0.113.7", 10*time.Minute, Reference{ID: id, Version: 1}); code != "" {
		b.t.Fatalf("apply: %s", code)
	}
	if _, err := b.tasks.Step(context.Background(), "demo", "test"); err != nil {
		b.t.Fatalf("worker step: %v", err)
	}
	if paused := b.paused(); len(paused) != 1 || paused[0] != id {
		b.t.Fatalf("an authorisation failure did not pause the connector: %v", paused)
	}
}

func TestReactivationResumesAConnectorPausedByAnAuthorisationFailure(t *testing.T) {
	b := newBench(t, true)
	b.connect("cf_search", 1)
	b.pause("cf_search")
	b.mu.Lock()
	b.fail = "TOKEN_REJECTED"
	b.mu.Unlock()
	if _, code := b.run("connector.put", map[string]any{"config": config("cf_search", 1), "automation": map[string]any{}}); code != "TOKEN_REJECTED" {
		t.Fatalf("a rejected activation returned %q", code)
	}
	if paused := b.paused(); len(paused) != 1 {
		t.Fatalf("a failed activation resumed the connector: %v", paused)
	}
	b.mu.Lock()
	b.fail = ""
	b.mu.Unlock()
	b.connect("cf_search", 1)
	if paused := b.paused(); len(paused) != 0 {
		t.Fatalf("activation did not resume the connector: %v", paused)
	}
}

func TestPassingTestOfTheActiveVersionResumesAPausedConnector(t *testing.T) {
	b := newBench(t, true)
	b.connect("cf_search", 1)
	b.pause("cf_search")
	if _, code := b.run("connector.test", map[string]any{"config": config("cf_search", 2)}); code != "" {
		t.Fatalf("test: %s", code)
	}
	if paused := b.paused(); len(paused) != 1 {
		t.Fatalf("a test of a version that is not active resumed the connector: %v", paused)
	}
	if _, code := b.run("connector.test", map[string]any{"config": config("cf_other", 1)}); code != "" {
		t.Fatalf("test: %s", code)
	}
	if paused := b.paused(); len(paused) != 1 {
		t.Fatalf("a test of another connector resumed this one: %v", paused)
	}
	if _, code := b.run("connector.test", map[string]any{"config": config("cf_search", 1)}); code != "" {
		t.Fatalf("test: %s", code)
	}
	if paused := b.paused(); len(paused) != 0 {
		t.Fatalf("a passing test of the active version did not resume the connector: %v", paused)
	}
}
