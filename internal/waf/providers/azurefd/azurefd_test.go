package azurefd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/azurefd/azurefdfake"
)

var start = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

const (
	policyPath  = "/subscriptions/" + azurefdfake.Subscription + "/resourceGroups/" + azurefdfake.ResourceGroup + "/providers/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/" + azurefdfake.PolicyName
	policyQuery = "api-version=2026-04-01"
	tokenPath   = "/" + azurefdfake.Tenant + "/oauth2/v2.0/token"
)

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) Advance(step time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(step)
}

type vault struct {
	mu     sync.Mutex
	values map[string][]byte
	calls  int
	fail   bool
}

func (v *vault) Resolve(_ context.Context, ref string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	value, ok := v.values[ref]
	if v.fail || !ok {
		return nil, errors.New("vault closed: " + ref)
	}
	return value, nil
}

func (v *vault) count() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

type rig struct {
	clock  *clock
	fake   *azurefdfake.Server
	vault  *vault
	conn   *connector
	cfg    waf.Config
	deps   waf.Deps
	server *httptest.Server
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: azurefdfake.Host, Method: azurefdfake.Method, Path: azurefdfake.Path}
}

func member(ip string) waf.Member {
	return waf.Member{ActionID: "act_01KCA0010099", OperationID: "act_01KCA0010099-add", IP: netip.MustParseAddr(ip), Scope: scope(), ReasonCode: "REPEATED_VERIFIED_HIGH", RequestedAt: start, ExpiresAt: start.Add(10 * time.Minute)}
}

func claimed(ip string) waf.Member {
	m := member(ip)
	m.Claimed = true
	m.RemoteRef = waf.Prefix(m.IP)
	return m
}

func newRig(t *testing.T, wrap ...func(http.Handler) http.Handler) *rig {
	t.Helper()
	c := &clock{at: start}
	fake := azurefdfake.New(c.Now, azurefdfake.WithPrefix("/sim/azure"))
	handler := fake.Handler()
	for _, layer := range wrap {
		handler = layer(handler)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	v := &vault{values: map[string][]byte{azurefdfake.IdentityRef: fake.Identity()}}
	cfg := waf.Config{ID: "afd_demo_search", Version: 1, Provider: Provider, Name: "Front Door / test", Mode: waf.ModeLive, Scope: scope(), Settings: fake.Settings()}
	deps := waf.Deps{HTTP: server.Client(), Secrets: v, Now: c.Now, Endpoint: server.URL + "/sim/azure", Owner: "wafvox:demo/test"}
	opened, err := waf.Open(cfg, deps)
	if err != nil {
		t.Fatalf("connector could not be opened: %v", err)
	}
	conn, ok := opened.(*connector)
	if !ok {
		t.Fatalf("unexpected connector type: %T", opened)
	}
	conn.pause = func(_ context.Context, wait time.Duration) error {
		c.Advance(wait)
		return nil
	}
	return &rig{clock: c, fake: fake, vault: v, conn: conn, cfg: cfg, deps: deps, server: server}
}

func wantFailure(t *testing.T, err error, kind waf.Kind, code string) {
	t.Helper()
	if err == nil || waf.KindOf(err) != kind || waf.CodeOf(err) != code {
		t.Fatalf("unexpected error: %v (kind=%q code=%q), want %q/%q", err, waf.KindOf(err), waf.CodeOf(err), kind, code)
	}
}

func wantStatus(t *testing.T, got waf.Status, presence waf.Presence, owner waf.Owner, evidence string) {
	t.Helper()
	if got.Presence != presence || got.Owner != owner || got.Evidence != evidence {
		t.Fatalf("unexpected status: %+v, want %s/%s/%s", got, presence, owner, evidence)
	}
}

func hasIssue(report waf.Report, code string) bool {
	return slices.ContainsFunc(report.ScopeIssues, func(l waf.Limit) bool { return l.Code == code })
}

func hasLimit(limits []waf.Limit, code string) bool {
	return slices.ContainsFunc(limits, func(l waf.Limit) bool { return l.Code == code })
}

func puts(fake *azurefdfake.Server) []azurefdfake.Request {
	var out []azurefdfake.Request
	for _, request := range fake.Requests() {
		if request.Method == http.MethodPut {
			out = append(out, request)
		}
	}
	return out
}

func bodyDocument(t *testing.T, text string) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil {
		t.Fatalf("body could not be read: %v", err)
	}
	return out
}

func ipCondition(policy map[string]any) map[string]any {
	return azurefdfake.Condition(azurefdfake.Rule(policy, azurefdfake.RuleName), "IPMatch", "")
}

func withValue(policy map[string]any, values ...string) map[string]any {
	condition := ipCondition(policy)
	list, _ := condition["matchValue"].([]any)
	for _, value := range values {
		list = append(list, value)
	}
	condition["matchValue"] = list
	return policy
}

func TestSettingsAreValidatedStrictly(t *testing.T) {
	r := newRig(t)
	if r.conn.Provider() != "azure_front_door" || r.conn.Account() != "azure_front_door:"+azurefdfake.Subscription+":"+azurefdfake.PolicyName {
		t.Fatalf("unexpected identity: %s %s", r.conn.Provider(), r.conn.Account())
	}
	if !slices.Contains(waf.Providers(), Provider) {
		t.Fatal("provider is not registered")
	}
	bad := map[string]func(*waf.Config, *waf.Deps){
		"missing key":           func(c *waf.Config, _ *waf.Deps) { delete(c.Settings, "rule_name") },
		"extra key":             func(c *waf.Config, _ *waf.Deps) { c.Settings["profile"] = "x" },
		"tenant format":         func(c *waf.Config, _ *waf.Deps) { c.Settings["tenant"] = "common" },
		"subscription format":   func(c *waf.Config, _ *waf.Deps) { c.Settings["subscription"] = "sub-1" },
		"resource group":        func(c *waf.Config, _ *waf.Deps) { c.Settings["resource_group"] = "rg/../x" },
		"resource group ending": func(c *waf.Config, _ *waf.Deps) { c.Settings["resource_group"] = "rg." },
		"policy name":           func(c *waf.Config, _ *waf.Deps) { c.Settings["policy_name"] = "shop-waf?x" },
		"rule name":             func(c *waf.Config, _ *waf.Deps) { c.Settings["rule_name"] = "1Rule" },
		"plain key":             func(c *waf.Config, _ *waf.Deps) { c.Settings["identity_ref"] = "client-secret" },
		"another provider":      func(c *waf.Config, _ *waf.Deps) { c.Provider = "cloudflare" },
		"endpoint scheme":       func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "file:///etc/passwd" },
		"endpoint query":        func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "http://127.0.0.1/x?y=1" },
		"no client":             func(_ *waf.Config, d *waf.Deps) { d.HTTP = nil },
	}
	for name, mutate := range bad {
		cfg := r.cfg
		cfg.Settings = r.fake.Settings()
		deps := r.deps
		mutate(&cfg, &deps)
		if conn, err := New(cfg, deps); err == nil || conn != nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if r.vault.count() != 0 || len(r.fake.Requests()) != 0 {
		t.Fatal("vault or network was used during setup")
	}
}

func TestCapabilitiesReportProductLimits(t *testing.T) {
	r := newRig(t)
	caps := r.conn.Capabilities()
	if !caps.Block || !caps.Remove || !caps.ReadMembership || !caps.RouteScope || !caps.LocalExpiry || !caps.IPv4 || !caps.IPv6 {
		t.Fatalf("capabilities are missing: %+v", caps)
	}
	if caps.ProviderExpiry || caps.NotifyOnly || caps.PublishList {
		t.Fatalf("unsupported capability was reported: %+v", caps)
	}
	for _, code := range []string{"WHOLE_POLICY_WRITE", "NO_ENTRY_METADATA", "IP_RANGE_LIMIT", "PLACEHOLDER_VALUE_REQUIRED"} {
		if !hasLimit(caps.Limits, code) {
			t.Errorf("limit was not reported: %s", code)
		}
	}
	for _, permission := range []string{"Microsoft.Network/frontDoorWebApplicationFirewallPolicies/read", "Microsoft.Network/frontDoorWebApplicationFirewallPolicies/write"} {
		if !slices.Contains(caps.Permissions, permission) {
			t.Errorf("permission was not reported: %s", permission)
		}
	}
	if _, err := r.conn.Members(context.Background()); waf.KindOf(err) != waf.Unsupported || waf.CodeOf(err) != "MEMBER_LISTING_NOT_SUPPORTED" {
		t.Fatalf("unexpected member listing: %v", err)
	}
}

func TestAddSendsExactWireCalls(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24", "203.0.113.9")
	before := r.fake.Policy()
	etag := r.fake.ETag()
	got, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if got.RemoteRef != "192.0.2.25/32" || !got.CheckedAt.Equal(r.clock.Now()) || got.Operation != "" || !got.ProviderExpiry.IsZero() {
		t.Fatalf("unexpected add result: %+v", got)
	}
	requests := r.fake.Requests()
	if len(requests) != 4 {
		t.Fatalf("unexpected request count: %d", len(requests))
	}
	first := requests[0]
	form, err := url.ParseQuery(first.Body)
	if first.Method != "POST" || first.Path != tokenPath || first.Query != "" || err != nil || first.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Fatalf("unexpected token request: %s %s", first.Method, first.Path)
	}
	if len(form) != 4 || form.Get("grant_type") != "client_credentials" || form.Get("client_id") != azurefdfake.ClientID || form.Get("client_secret") != azurefdfake.ClientSecret || form.Get("scope") != "https://management.azure.com/.default" {
		t.Fatal("unexpected token form")
	}
	tokens := r.fake.Tokens()
	if len(tokens) != 1 {
		t.Fatalf("unexpected token count: %d", len(tokens))
	}
	for i, method := range []string{"GET", "PUT", "GET"} {
		request := requests[i+1]
		if request.Method != method || request.Path != policyPath || request.Query != policyQuery || request.Header.Get("Authorization") != "Bearer "+tokens[0] || request.Header.Get("Accept") != "application/json" {
			t.Fatalf("unexpected request %d: %s %s?%s", i+1, request.Method, request.Path, request.Query)
		}
		if method == "GET" && (request.Body != "" || request.Header.Get("If-Match") != "") {
			t.Fatalf("read request %d carries a body or condition", i+1)
		}
	}
	write := requests[2]
	if write.Header.Get("If-Match") != etag || write.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("unexpected write headers: %q %q", write.Header.Get("If-Match"), write.Header.Get("Content-Type"))
	}
	sent := bodyDocument(t, write.Body)
	if sent["etag"] != etag {
		t.Fatalf("unexpected etag in body: %v", sent["etag"])
	}
	delete(sent, "etag")
	want := withValue(before, "192.0.2.25/32")
	if !reflect.DeepEqual(sent, want) {
		a, _ := json.Marshal(sent)
		b, _ := json.Marshal(want)
		t.Fatalf("written policy differs from expected:\n%s\n%s", a, b)
	}
	if !reflect.DeepEqual(r.fake.Policy(), want) {
		t.Fatal("the remaining parts of the policy changed")
	}
	if !slices.Equal(r.fake.Values(), []string{azurefdfake.Placeholder, "198.51.100.0/24", "203.0.113.9", "192.0.2.25/32"}) || r.fake.Writes() != 1 {
		t.Fatalf("unexpected value list: %v", r.fake.Values())
	}
}

func TestRemoveDeletesOnlyTheClaimedEntry(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24")
	if _, err := r.conn.Add(context.Background(), member("192.0.2.25")); err != nil {
		t.Fatalf("add failed: %v", err)
	}
	r.fake.Seed("203.0.113.9")
	before := r.fake.Policy()
	etag := r.fake.ETag()
	skip := len(r.fake.Requests())
	got, err := r.conn.Remove(context.Background(), claimed("192.0.2.25"))
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if !got.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("unexpected check time: %v", got.CheckedAt)
	}
	requests := r.fake.Requests()[skip:]
	if len(requests) != 3 || requests[0].Method != "GET" || requests[1].Method != "PUT" || requests[2].Method != "GET" || requests[1].Header.Get("If-Match") != etag {
		t.Fatalf("unexpected removal requests: %d", len(requests))
	}
	sent := bodyDocument(t, requests[1].Body)
	delete(sent, "etag")
	condition := ipCondition(before)
	condition["matchValue"] = []any{azurefdfake.Placeholder, "198.51.100.0/24", "203.0.113.9"}
	if !reflect.DeepEqual(sent, before) || !reflect.DeepEqual(r.fake.Policy(), before) {
		t.Fatal("removal did not remove only its own value")
	}
	writes := r.fake.Writes()
	got, err = r.conn.Remove(context.Background(), claimed("192.0.2.25"))
	if err != nil {
		t.Fatalf("repeated removal failed: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if r.fake.Writes() != writes {
		t.Fatal("wrote for a missing entry")
	}
	if _, err := r.conn.Remove(context.Background(), claimed("203.0.113.9")); err != nil {
		t.Fatalf("bare-format entry could not be removed: %v", err)
	}
	if !slices.Equal(r.fake.Values(), []string{azurefdfake.Placeholder, "198.51.100.0/24"}) {
		t.Fatalf("unexpected value list: %v", r.fake.Values())
	}
}

func TestIPv6Values(t *testing.T) {
	r := newRig(t)
	got, err := r.conn.Add(context.Background(), member("2001:db8::25"))
	if err != nil {
		t.Fatalf("IPv6 add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if got.RemoteRef != "2001:db8::25/128" || !slices.Equal(r.fake.Values(), []string{azurefdfake.Placeholder, "2001:db8::25/128"}) {
		t.Fatalf("unexpected IPv6 entry: %+v %v", got, r.fake.Values())
	}
	state, err := r.conn.Status(context.Background(), claimed("2001:db8::25"))
	if err != nil {
		t.Fatalf("IPv6 status failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	r.fake.Seed("2001:db8:ffff::/48")
	wide, err := r.conn.Add(context.Background(), member("2001:db8:ffff::7"))
	if err != nil {
		t.Fatalf("wide IPv6 range failed: %v", err)
	}
	wantStatus(t, wide, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	mapped, err := r.conn.Add(context.Background(), member("::ffff:192.0.2.77"))
	if err != nil || mapped.RemoteRef != "192.0.2.77/32" {
		t.Fatalf("mapped address was not written canonically: %+v %v", mapped, err)
	}
	gone, err := r.conn.Remove(context.Background(), claimed("2001:db8::25"))
	if err != nil {
		t.Fatalf("IPv6 removal failed: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if !slices.Equal(r.fake.Values(), []string{azurefdfake.Placeholder, "2001:db8:ffff::/48", "192.0.2.77/32"}) {
		t.Fatalf("unexpected value list: %v", r.fake.Values())
	}
}

func TestProvisioningIsPolledUntilSucceeded(t *testing.T) {
	r := newRig(t)
	r.fake.Delay(30 * time.Second)
	m := member("192.0.2.25")
	got, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	if got.Operation != "provisioning" || got.RemoteRef != "192.0.2.25/32" {
		t.Fatalf("unexpected pending operation: %+v", got)
	}
	reads := 0
	for _, request := range r.fake.Requests() {
		if request.Method == "GET" {
			reads++
		}
	}
	if reads < 3 || reads > 9 {
		t.Fatalf("unexpected poll count: %d", reads)
	}
	if waited := r.clock.Now().Sub(start); waited <= 0 || waited > 10*time.Second {
		t.Fatalf("retry delay out of bounds: %s", waited)
	}
	m.Claimed, m.RemoteRef, m.Pending = true, got.RemoteRef, got.Operation
	state, err := r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	wantStatus(t, state, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	_, err = r.conn.Add(context.Background(), member("192.0.2.26"))
	wantFailure(t, err, waf.Conflict, "PROVISIONING_IN_PROGRESS")
	if len(puts(r.fake)) != 1 {
		t.Fatal("write attempted while an update was in progress")
	}
	r.clock.Advance(31 * time.Second)
	lost := m
	lost.Pending = ""
	state, err = r.conn.Status(context.Background(), lost)
	if err != nil {
		t.Fatalf("completed status failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if state.Operation != "" || !state.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("unexpected completed status: %+v", state)
	}
	gone, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("asynchronous removal failed: %v", err)
	}
	wantStatus(t, gone, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	state, err = r.conn.Status(context.Background(), m)
	if err != nil || state.Presence != waf.Pending {
		t.Fatalf("unexpected in-progress removal: %+v %v", state, err)
	}
	r.clock.Advance(31 * time.Second)
	state, err = r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status after removal failed: %v", err)
	}
	wantStatus(t, state, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)

	failed := newRig(t)
	failed.fake.FailNextProvisioning()
	_, err = failed.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Temporary, "PROVISIONING_FAILED")
	if !slices.Equal(failed.fake.Values(), []string{azurefdfake.Placeholder}) {
		t.Fatalf("failed deployment left a value: %v", failed.fake.Values())
	}
	again, err := failed.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("retry after failed deployment: %v", err)
	}
	wantStatus(t, again, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
}

func TestResponseLostAfterApply(t *testing.T) {
	r := newRig(t)
	r.fake.DropNextWrite()
	m := member("192.0.2.25")
	_, err := r.conn.Add(context.Background(), m)
	wantFailure(t, err, waf.Unknown, "RESPONSE_LOST")
	if !slices.Equal(r.fake.Values(), []string{azurefdfake.Placeholder, "192.0.2.25/32"}) || r.fake.Writes() != 1 {
		t.Fatalf("write was not applied: %v", r.fake.Values())
	}
	unclaimed, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("retry without owner failed: %v", err)
	}
	wantStatus(t, unclaimed, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	m.Claimed = true
	retried, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	wantStatus(t, retried, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if retried.RemoteRef != "192.0.2.25/32" || r.fake.Writes() != 1 {
		t.Fatalf("retry wrote a second time: %+v writes=%d", retried, r.fake.Writes())
	}
}

func TestRateLimitCarriesRetryAfter(t *testing.T) {
	r := newRig(t)
	if _, err := r.conn.Status(context.Background(), member("192.0.2.25")); err != nil {
		t.Fatalf("warm-up failed: %v", err)
	}
	r.fake.FailNext(http.StatusTooManyRequests, "17")
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	var failure *waf.Error
	if !errors.As(err, &failure) || failure.RetryAfter != 17*time.Second {
		t.Fatalf("unexpected retry delay: %+v", failure)
	}
	r.fake.FailAfter(1, http.StatusTooManyRequests, "9")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	if !errors.As(err, &failure) || failure.RetryAfter != 9*time.Second {
		t.Fatalf("unexpected write rate limit: %+v", failure)
	}
	r.fake.FailNext(http.StatusServiceUnavailable, "")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	if r.fake.Writes() != 0 {
		t.Fatal("wrote after an error")
	}
}

func TestStaleETagIsAConflict(t *testing.T) {
	r := newRig(t)
	stale := r.fake.ETag()
	r.fake.ModifyBeforeNextWrite(func(policy map[string]any) { withValue(policy, "203.0.113.50/32") })
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Conflict, "VERSION_CONFLICT")
	if r.fake.LastIfMatch() != stale || r.fake.Writes() != 0 {
		t.Fatalf("unexpected conditional write: %q", r.fake.LastIfMatch())
	}
	if !slices.Equal(r.fake.Values(), []string{azurefdfake.Placeholder, "203.0.113.50/32"}) {
		t.Fatalf("customer change was overwritten: %v", r.fake.Values())
	}
	fresh := r.fake.ETag()
	got, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if r.fake.LastIfMatch() != fresh || !slices.Equal(r.fake.Values(), []string{azurefdfake.Placeholder, "203.0.113.50/32", "192.0.2.25/32"}) {
		t.Fatalf("retry did not use the current etag: %v", r.fake.Values())
	}
	r.fake.ModifyBeforeNextWrite(func(policy map[string]any) { withValue(policy, "203.0.113.51/32") })
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25"))
	wantFailure(t, err, waf.Conflict, "VERSION_CONFLICT")
	if !slices.Contains(r.fake.Values(), "192.0.2.25/32") || !slices.Contains(r.fake.Values(), "203.0.113.51/32") {
		t.Fatalf("conflicting removal was applied: %v", r.fake.Values())
	}
}

func TestMissingETagDisablesWrites(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("192.0.2.25/32")
	r.fake.OmitETag()
	_, err := r.conn.Add(context.Background(), member("192.0.2.26"))
	wantFailure(t, err, waf.Unsupported, "CONCURRENCY_NOT_GUARANTEED")
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25"))
	wantFailure(t, err, waf.Unsupported, "CONCURRENCY_NOT_GUARANTEED")
	if len(puts(r.fake)) != 0 {
		t.Fatal("write attempted without an etag")
	}
	state, err := r.conn.Status(context.Background(), claimed("192.0.2.25"))
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil || report.Capabilities.Block || report.Capabilities.Remove || !hasLimit(report.Capabilities.Limits, "CONCURRENCY_NOT_GUARANTEED") {
		t.Fatalf("missing etag was not reported: %+v %v", report.Capabilities, err)
	}
}

func TestQuotaExceededIsRejected(t *testing.T) {
	r := newRig(t)
	values := make([]string, 0, 599)
	for i := range 599 {
		values = append(values, fmt.Sprintf("198.51.%d.%d/32", 100+i/250, 1+i%250))
	}
	r.fake.Seed(values...)
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	if len(puts(r.fake)) != 0 {
		t.Fatal("write attempted to a full list")
	}
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil || report.Quota == nil || report.Quota.Used != 600 || report.Quota.Limit != 600 {
		t.Fatalf("unexpected quota report: %+v %v", report.Quota, err)
	}

	small := newRig(t)
	small.fake.SetQuota(1)
	_, err = small.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Rejected, "REQUEST_REJECTED")
	if !slices.Equal(small.fake.Values(), []string{azurefdfake.Placeholder}) {
		t.Fatalf("rejected write was applied: %v", small.fake.Values())
	}
}

func TestRevokedCredentialIsAnAuthFailure(t *testing.T) {
	r := newRig(t)
	if _, err := r.conn.Add(context.Background(), member("192.0.2.25")); err != nil {
		t.Fatalf("add failed: %v", err)
	}
	token := r.fake.Tokens()[0]
	r.fake.Revoke()
	_, err := r.conn.Status(context.Background(), claimed("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "IDENTITY_REJECTED")
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), azurefdfake.ClientSecret) || strings.Contains(err.Error(), "AADSTS") {
		t.Fatal("error text contains a secret value")
	}
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "IDENTITY_REJECTED")
	if !slices.Contains(r.fake.Values(), "192.0.2.25/32") {
		t.Fatal("wrote with a revoked credential")
	}
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || report.Authorized || report.ScopeOK {
		t.Fatalf("unexpected revoked credential probe: %+v %v", report, err)
	}
}

func TestCustomerEntriesAreNeverClaimedOrRemoved(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("192.0.2.25/32", "198.51.100.0/24", "203.0.113.9")
	seeded := r.fake.Values()
	for _, ip := range []string{"192.0.2.25", "198.51.100.7", "203.0.113.9"} {
		got, err := r.conn.Add(context.Background(), member(ip))
		if err != nil {
			t.Fatalf("%s add failed: %v", ip, err)
		}
		wantStatus(t, got, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
		if got.RemoteRef != "" {
			t.Fatalf("%s customer entry was claimed: %+v", ip, got)
		}
		state, err := r.conn.Status(context.Background(), member(ip))
		if err != nil || state.Presence != waf.Present || state.Owner == waf.OwnerOurs {
			t.Fatalf("unexpected %s status: %+v %v", ip, state, err)
		}
		gone, err := r.conn.Remove(context.Background(), member(ip))
		if err != nil || gone.Owner == waf.OwnerOurs || gone.Evidence == waf.EvidenceAccepted {
			t.Fatalf("unexpected %s removal: %+v %v", ip, gone, err)
		}
	}
	if _, err := r.conn.Remove(context.Background(), claimed("198.51.100.7")); err != nil {
		t.Fatalf("wide range removal failed: %v", err)
	}
	wrong := claimed("192.0.2.25")
	wrong.RemoteRef = "192.0.2.99/32"
	kept, err := r.conn.Remove(context.Background(), wrong)
	if err != nil {
		t.Fatalf("removal with a mismatched reference failed: %v", err)
	}
	wantStatus(t, kept, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	if len(puts(r.fake)) != 0 || !slices.Equal(r.fake.Values(), seeded) {
		t.Fatalf("customer entries were touched: %v", r.fake.Values())
	}
}

func TestMemberMustMatchConnectionScope(t *testing.T) {
	r := newRig(t)
	other := member("192.0.2.25")
	other.Scope.Host = "admin.example.com"
	_, err := r.conn.Add(context.Background(), other)
	wantFailure(t, err, waf.Rejected, "SCOPE_MISMATCH")
	loop := member("192.0.2.25")
	loop.IP = netip.MustParseAddr("169.254.1.1")
	_, err = r.conn.Add(context.Background(), loop)
	wantFailure(t, err, waf.Rejected, "MEMBER_INVALID")
	if len(r.fake.Requests()) != 0 {
		t.Fatal("network was used for an invalid member")
	}
}

func TestScopeIsVerifiedReadOnly(t *testing.T) {
	r := newRig(t)
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !report.Reachable || !report.Authorized || !report.ScopeOK || len(report.ScopeIssues) != 0 || len(report.Missing) != 0 {
		t.Fatalf("unexpected probe report: %+v", report)
	}
	if report.Plan != "Premium_AzureFrontDoor" || report.Quota == nil || report.Quota.Used != 1 || report.Quota.Limit != 600 || !report.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("unexpected plan or quota: %q %+v", report.Plan, report.Quota)
	}
	if !report.Capabilities.Block || !hasLimit(report.Capabilities.Limits, "MATCH_VARIABLE_SOCKET_ADDR") || hasLimit(report.Capabilities.Limits, "MATCH_VARIABLE_REMOTE_ADDR") {
		t.Fatalf("match variable was not reported: %+v", report.Capabilities.Limits)
	}
	if !slices.Contains(report.Granted, "Microsoft.Network/frontDoorWebApplicationFirewallPolicies/read") || !slices.Contains(report.Granted, "Microsoft.Cdn/profiles/securityPolicies/read") {
		t.Fatalf("unexpected permission report: %v", report.Granted)
	}
	wanted := []string{
		policyPath + "?" + policyQuery,
		"/subscriptions/" + azurefdfake.Subscription + "/resourcegroups/rg-shop/providers/Microsoft.Cdn/profiles/shopfd/securitypolicies/shopsec?api-version=2026-10-01",
		"/subscriptions/" + azurefdfake.Subscription + "/resourcegroups/rg-shop/providers/Microsoft.Cdn/profiles/shopfd/customdomains/shop-domain?api-version=2026-10-01",
	}
	var seen []string
	for _, request := range r.fake.Requests()[1:] {
		if request.Method != "GET" || request.Body != "" {
			t.Fatalf("probe wrote: %s %s", request.Method, request.Path)
		}
		seen = append(seen, request.Path+"?"+request.Query)
	}
	if !slices.Equal(seen, wanted) {
		t.Fatalf("unexpected probe requests: %v", seen)
	}

	remote := newRig(t)
	remote.fake.Edit(func(policy map[string]any) { ipCondition(policy)["matchVariable"] = "RemoteAddr" })
	report, err = remote.conn.Test(context.Background(), scope())
	if err != nil || !report.ScopeOK || !hasLimit(report.Capabilities.Limits, "MATCH_VARIABLE_REMOTE_ADDR") {
		t.Fatalf("RemoteAddr was not reported: %+v %v", report, err)
	}

	classic := newRig(t)
	classic.fake.ClearLinks()
	classic.fake.LinkFrontendEndpoint("shop-fe", azurefdfake.Host)
	classic.fake.Edit(func(policy map[string]any) {
		condition := azurefdfake.Condition(azurefdfake.Rule(policy, azurefdfake.RuleName), "Equal", "RequestUri")
		condition["operator"] = "RegEx"
		condition["matchValue"] = []any{`^/search(\?.*)?$`}
	})
	report, err = classic.conn.Test(context.Background(), scope())
	if err != nil || !report.ScopeOK {
		t.Fatalf("classic endpoint and regular expression were not accepted: %+v %v", report.ScopeIssues, err)
	}
	last := classic.fake.Requests()
	if got := last[len(last)-1]; !strings.Contains(got.Path, "/frontendendpoints/shop-fe") || got.Query != "api-version=2019-05-01" {
		t.Fatalf("unexpected classic endpoint request: %s?%s", got.Path, got.Query)
	}

	elsewhere := scope()
	elsewhere.Path = "/login"
	report, err = r.conn.Test(context.Background(), elsewhere)
	if err != nil || report.ScopeOK || !hasIssue(report, "PATH_NOT_BOUND") {
		t.Fatalf("another scope was accepted: %+v %v", report, err)
	}
}

func TestScopeRejections(t *testing.T) {
	rule := func(change func(rule map[string]any)) func(*azurefdfake.Server) {
		return func(f *azurefdfake.Server) {
			f.Edit(func(policy map[string]any) { change(azurefdfake.Rule(policy, azurefdfake.RuleName)) })
		}
	}
	condition := func(operator, variable string, change func(condition map[string]any)) func(*azurefdfake.Server) {
		return rule(func(rule map[string]any) { change(azurefdfake.Condition(rule, operator, variable)) })
	}
	settings := func(name, value string) func(*azurefdfake.Server) {
		return func(f *azurefdfake.Server) {
			f.Edit(func(policy map[string]any) {
				policy["properties"].(map[string]any)["policySettings"].(map[string]any)[name] = value
			})
		}
	}
	extra := map[string]any{"matchVariable": "Cookies", "selector": "beta", "operator": "Equal", "negateCondition": false, "matchValue": []any{"1"}, "transforms": []any{}}
	second := map[string]any{"matchVariable": "RemoteAddr", "selector": nil, "operator": "IPMatch", "negateCondition": false, "matchValue": []any{"203.0.113.0/24"}, "transforms": []any{}}
	cases := []struct {
		name   string
		mutate func(*azurefdfake.Server)
		code   string
		guard  bool
	}{
		{"no rule", func(f *azurefdfake.Server) {
			f.Edit(func(policy map[string]any) {
				custom := policy["properties"].(map[string]any)["customRules"].(map[string]any)
				custom["rules"] = custom["rules"].([]any)[:1]
			})
		}, "RULE_NOT_FOUND", true},
		{"disabled rule", rule(func(rule map[string]any) { rule["enabledState"] = "Disabled" }), "RULE_DISABLED", false},
		{"allowing rule", rule(func(rule map[string]any) { rule["action"] = "Allow" }), "RULE_NOT_BLOCK", true},
		{"log rule", rule(func(rule map[string]any) { rule["action"] = "Log" }), "RULE_NOT_BLOCK", true},
		{"rate limit rule", rule(func(rule map[string]any) { rule["ruleType"] = "RateLimitRule" }), "RULE_TYPE_UNSUPPORTED", true},
		{"negated address condition", condition("IPMatch", "", func(c map[string]any) { c["negateCondition"] = true }), "IP_CONDITION_NEGATED", true},
		{"no address condition", condition("IPMatch", "", func(c map[string]any) { c["operator"] = "GeoMatch"; c["matchValue"] = []any{"TR"} }), "IP_CONDITION_MISSING", true},
		{"two address conditions", rule(func(rule map[string]any) { rule["matchConditions"] = append(rule["matchConditions"].([]any), second) }), "IP_CONDITION_AMBIGUOUS", true},
		{"another hostname", condition("Equal", "RequestHeader", func(c map[string]any) { c["matchValue"] = []any{"admin.example.com"} }), "HOST_NOT_BOUND", true},
		{"two hostnames", condition("Equal", "RequestHeader", func(c map[string]any) { c["matchValue"] = []any{"shop.example.com", "admin.example.com"} }), "HOST_NOT_BOUND", true},
		{"negated hostname", condition("Equal", "RequestHeader", func(c map[string]any) { c["negateCondition"] = true }), "HOST_NOT_BOUND", true},
		{"hostname contains", condition("Equal", "RequestHeader", func(c map[string]any) { c["operator"] = "Contains" }), "HOST_NOT_BOUND", true},
		{"another header", condition("Equal", "RequestHeader", func(c map[string]any) { c["selector"] = "X-Forwarded-Host" }), "HOST_NOT_BOUND", true},
		{"another method", condition("Equal", "RequestMethod", func(c map[string]any) { c["matchValue"] = []any{"POST"} }), "METHOD_NOT_BOUND", true},
		{"another path", condition("Equal", "RequestUri", func(c map[string]any) { c["matchValue"] = []any{"/login"} }), "PATH_NOT_BOUND", true},
		{"path prefix", condition("Equal", "RequestUri", func(c map[string]any) { c["operator"] = "BeginsWith" }), "PATH_NOT_BOUND", true},
		{"path transformation", condition("Equal", "RequestUri", func(c map[string]any) { c["transforms"] = []any{"UrlDecode"} }), "PATH_NOT_BOUND", true},
		{"extra condition", rule(func(rule map[string]any) { rule["matchConditions"] = append(rule["matchConditions"].([]any), extra) }), "RULE_CONDITION_EXTRA", false},
		{"detection mode", settings("mode", "Detection"), "POLICY_DETECTION_ONLY", false},
		{"disabled policy", settings("enabledState", "Disabled"), "POLICY_DISABLED", false},
		{"attached to another site", func(f *azurefdfake.Server) { f.LinkSecurityPolicy("adminsec", "admin.example.com", "/*") }, "POLICY_SHARED", false},
		{"two domains in one association", func(f *azurefdfake.Server) {
			f.SetAssociations(azurefdfake.SecurityPolicy, azurefdfake.PolicyID(), azurefdfake.Association{Domains: []string{f.DomainID("customdomains", azurefdfake.Domain, azurefdfake.Host), f.DomainID("afdendpoints", "admin-endpoint", "admin-abc.z01.azurefd.net")}, Patterns: []string{"/*"}})
		}, "POLICY_SHARED", false},
		{"no association", func(f *azurefdfake.Server) { f.ClearLinks() }, "HOST_NOT_LINKED", false},
		{"routing rule association", func(f *azurefdfake.Server) { f.LinkRoutingRule("legacy") }, "LINK_NOT_VERIFIABLE", false},
		{"path not covered", func(f *azurefdfake.Server) {
			f.SetAssociations(azurefdfake.SecurityPolicy, azurefdfake.PolicyID(), azurefdfake.Association{Domains: []string{f.DomainID("customdomains", azurefdfake.Domain, azurefdfake.Host)}, Patterns: []string{"/admin/*"}})
		}, "PATH_NOT_LINKED", false},
		{"another policy association", func(f *azurefdfake.Server) {
			f.SetAssociations(azurefdfake.SecurityPolicy, strings.Replace(azurefdfake.PolicyID(), azurefdfake.PolicyName, "otherwaf", 1), azurefdfake.Association{Domains: []string{f.DomainID("customdomains", azurefdfake.Domain, azurefdfake.Host)}, Patterns: []string{"/*"}})
		}, "LINK_NOT_VERIFIABLE", false},
		{"associations unreadable", func(f *azurefdfake.Server) { f.Deny("links") }, "LINKS_NOT_VERIFIED", false},
	}
	for _, c := range cases {
		r := newRig(t)
		c.mutate(r.fake)
		report, err := r.conn.Test(context.Background(), scope())
		if err != nil {
			t.Errorf("%s: probe returned an error: %v", c.name, err)
			continue
		}
		if report.ScopeOK || !hasIssue(report, c.code) || !report.Reachable || !report.Authorized {
			t.Errorf("%s: %s was not reported: %+v", c.name, c.code, report.ScopeIssues)
		}
		_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
		switch {
		case c.guard && (waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "SCOPE_NOT_BOUND"):
			t.Errorf("%s: write to a rule with a broken binding was not rejected: %v", c.name, err)
		case c.guard && len(puts(r.fake)) != 0:
			t.Errorf("%s: wrote to a rule with a broken binding", c.name)
		case !c.guard && err != nil:
			t.Errorf("%s: add failed: %v", c.name, err)
		}
	}
}

func TestRemoveStillWorksWhenBindingChanged(t *testing.T) {
	r := newRig(t)
	if _, err := r.conn.Add(context.Background(), member("192.0.2.25")); err != nil {
		t.Fatalf("add failed: %v", err)
	}
	r.fake.Edit(func(policy map[string]any) {
		azurefdfake.Condition(azurefdfake.Rule(policy, azurefdfake.RuleName), "Equal", "RequestMethod")["matchValue"] = []any{"POST"}
	})
	state, err := r.conn.Status(context.Background(), claimed("192.0.2.25"))
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	gone, err := r.conn.Remove(context.Background(), claimed("192.0.2.25"))
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if !slices.Equal(r.fake.Values(), []string{azurefdfake.Placeholder}) {
		t.Fatalf("our own entry was not cleaned up: %v", r.fake.Values())
	}
}

func TestPermissionsAndReachabilityAreReported(t *testing.T) {
	r := newRig(t)
	r.fake.Deny("links")
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil || !slices.Contains(report.Missing, "Microsoft.Cdn/profiles/securityPolicies/read") || !slices.Contains(report.Granted, "Microsoft.Network/frontDoorWebApplicationFirewallPolicies/read") {
		t.Fatalf("unexpected permission report: %+v %v", report, err)
	}
	denied := newRig(t)
	denied.fake.Deny("read")
	report, err = denied.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || !report.Authorized || report.ScopeOK || !slices.Contains(report.Missing, "Microsoft.Network/frontDoorWebApplicationFirewallPolicies/read") {
		t.Fatalf("unexpected missing read permission: %+v %v", report, err)
	}
	_, err = denied.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "PERMISSION_DENIED")

	writer := newRig(t)
	writer.fake.Deny("write")
	_, err = writer.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "PERMISSION_DENIED")

	failing := newRig(t)
	failing.fake.FailAfter(1, http.StatusInternalServerError, "")
	report, err = failing.conn.Test(context.Background(), scope())
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	if report.ScopeOK {
		t.Fatal("partially read associations confirmed the scope")
	}

	down := newRig(t)
	down.server.Close()
	report, err = down.conn.Test(context.Background(), scope())
	if err != nil || report.Reachable || report.Authorized || report.ScopeOK {
		t.Fatalf("unexpected unreachable endpoint: %+v %v", report, err)
	}
	_, err = down.conn.Add(context.Background(), member("192.0.2.25"))
	if waf.KindOf(err) != waf.Temporary {
		t.Fatalf("connection error was not treated as temporary: %v", err)
	}

	bad := scope()
	bad.Host = "*.example.com"
	_, err = r.conn.Test(context.Background(), bad)
	wantFailure(t, err, waf.Rejected, "SCOPE_INVALID")
}

func TestTruncatedReadIsNeverAbsent(t *testing.T) {
	cut := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || !strings.Contains(strings.ToLower(r.URL.Path), "frontdoorwebapplicationfirewallpolicies") {
				next.ServeHTTP(w, r)
				return
			}
			recorder := httptest.NewRecorder()
			next.ServeHTTP(recorder, r)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", recorder.Header().Get("ETag"))
			w.WriteHeader(recorder.Code)
			w.Write(recorder.Body.Bytes()[:recorder.Body.Len()/2])
		})
	}
	r := newRig(t, cut)
	r.fake.Seed("192.0.2.25/32")
	_, err := r.conn.Add(context.Background(), member("192.0.2.77"))
	wantFailure(t, err, waf.Temporary, "RESPONSE_MALFORMED")
	_, err = r.conn.Status(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Temporary, "RESPONSE_MALFORMED")
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25"))
	wantFailure(t, err, waf.Temporary, "RESPONSE_MALFORMED")

	huge := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || !strings.Contains(strings.ToLower(r.URL.Path), "frontdoorwebapplicationfirewallpolicies") {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write(bytes.Repeat([]byte(" "), 1<<20))
			w.Write([]byte(`{"etag":"x"}`))
		})
	}
	big := newRig(t, huge)
	_, err = big.conn.Add(context.Background(), member("192.0.2.77"))
	wantFailure(t, err, waf.Rejected, "RESPONSE_TOO_LARGE")
	if len(puts(r.fake))+len(puts(big.fake)) != 0 {
		t.Fatal("wrote after a partial read")
	}
}

func TestPreviewMasksSecretsAndSendsNothing(t *testing.T) {
	r := newRig(t)
	m := member("192.0.2.25")
	add, err := r.conn.Preview(waf.OpAdd, m)
	if err != nil {
		t.Fatalf("preview failed: %v", err)
	}
	status, err := r.conn.Preview(waf.OpStatus, m)
	if err != nil {
		t.Fatalf("status preview failed: %v", err)
	}
	remove, err := r.conn.Preview(waf.OpRemove, m)
	if err != nil {
		t.Fatalf("removal preview failed: %v", err)
	}
	if len(r.fake.Requests()) != 0 || r.vault.count() != 0 {
		t.Fatal("preview used the network or the vault")
	}
	methods := func(steps []waf.Step) string {
		var out []string
		for _, step := range steps {
			out = append(out, step.Method)
		}
		return strings.Join(out, " ")
	}
	if methods(add) != "POST GET PUT GET" || methods(status) != "POST GET" || methods(remove) != "POST GET PUT GET" {
		t.Fatalf("unexpected preview steps: %q %q %q", methods(add), methods(status), methods(remove))
	}
	root := r.deps.Endpoint
	if add[0].URL != root+tokenPath || add[1].URL != root+policyPath+"?"+policyQuery || add[2].URL != add[1].URL || remove[2].URL != add[1].URL {
		t.Fatalf("unexpected preview addresses: %s %s", add[0].URL, add[2].URL)
	}
	if add[2].Headers["If-Match"] == "" || add[2].Headers["Content-Type"] != "application/json" {
		t.Fatalf("conditional write was not previewed: %+v", add[2].Headers)
	}
	for _, steps := range [][]waf.Step{add, status, remove} {
		for i, step := range steps {
			if i > 0 && step.Headers["Authorization"] != "Bearer [REDACTED]" {
				t.Fatalf("authorization header was not masked: %q", step.Headers["Authorization"])
			}
		}
	}
	raw, err := json.Marshal([][]waf.Step{add, status, remove})
	if err != nil {
		t.Fatalf("preview could not be encoded: %v", err)
	}
	text := string(raw)
	for _, secret := range []string{azurefdfake.ClientSecret, "eyJ0"} {
		if strings.Contains(text, secret) {
			t.Fatalf("preview contains a secret value: %s", secret)
		}
	}
	if !strings.Contains(text, "192.0.2.25/32") || !strings.Contains(text, azurefdfake.RuleName) {
		t.Fatalf("preview does not show the change: %s", text)
	}
	if _, err := r.conn.Preview("purge", m); waf.KindOf(err) != waf.Rejected {
		t.Fatalf("unknown operation was previewed: %v", err)
	}
}

func TestTokenIsCachedAndRefreshedBeforeExpiry(t *testing.T) {
	r := newRig(t)
	m := member("192.0.2.25")
	for range 3 {
		if _, err := r.conn.Status(context.Background(), m); err != nil {
			t.Fatalf("status failed: %v", err)
		}
	}
	if r.fake.TokenCalls() != 1 || r.vault.count() != 1 {
		t.Fatalf("token was not cached: %d %d", r.fake.TokenCalls(), r.vault.count())
	}
	r.clock.Advance(3538 * time.Second)
	if _, err := r.conn.Status(context.Background(), m); err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if r.fake.TokenCalls() != 1 {
		t.Fatalf("token was refreshed early: %d", r.fake.TokenCalls())
	}
	r.clock.Advance(2 * time.Second)
	if _, err := r.conn.Status(context.Background(), m); err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if r.fake.TokenCalls() != 2 || r.vault.count() != 2 || len(r.fake.Tokens()) != 2 {
		t.Fatalf("token was not refreshed before expiry: %d %d", r.fake.TokenCalls(), r.vault.count())
	}
	requests := r.fake.Requests()
	if requests[len(requests)-1].Header.Get("Authorization") == requests[1].Header.Get("Authorization") {
		t.Fatal("refreshed token was not used")
	}
	r.fake.Restart()
	if _, err := r.conn.Status(context.Background(), m); err != nil {
		t.Fatalf("status after restart failed: %v", err)
	}
	if r.fake.TokenCalls() != 3 {
		t.Fatalf("invalid token was not refreshed: %d", r.fake.TokenCalls())
	}

	short := newRig(t)
	short.fake.SetTokenLifetime(30 * time.Second)
	for range 2 {
		if _, err := short.conn.Status(context.Background(), m); err != nil {
			t.Fatalf("status with a short-lived token failed: %v", err)
		}
	}
	if short.fake.TokenCalls() != 2 {
		t.Fatalf("short-lived token was reused: %d", short.fake.TokenCalls())
	}
}

func TestSecretsNeverAppearInErrors(t *testing.T) {
	r := newRig(t)
	r.vault.values[azurefdfake.IdentityRef] = []byte(`{"client_id":"` + azurefdfake.ClientID + `","client_secret":"S3CR3T-wrong-value"}`)
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "IDENTITY_REJECTED")
	if strings.Contains(err.Error(), "S3CR3T") || strings.Contains(err.Error(), "AADSTS") || strings.Contains(err.Error(), "invalid_client") {
		t.Fatal("error text contains a secret value or the provider response")
	}
	before := len(r.fake.Requests())
	for _, value := range []string{`S3CR3T-not-json`, `{"client_id":"` + azurefdfake.ClientID + `"}`, `{"client_id":"not-a-guid","client_secret":"S3CR3T"}`, `{"client_id":"` + azurefdfake.ClientID + `","client_secret":7}`} {
		r.vault.values[azurefdfake.IdentityRef] = []byte(value)
		_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
		wantFailure(t, err, waf.Auth, "IDENTITY_INVALID")
		if strings.Contains(err.Error(), "S3CR3T") {
			t.Fatal("error text contains a secret value")
		}
	}
	r.vault.fail = true
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "SECRET_UNAVAILABLE")
	if strings.Contains(err.Error(), "vault") || strings.Contains(err.Error(), "agent://") {
		t.Fatal("error text contains vault detail")
	}
	if len(r.fake.Requests()) != before {
		t.Fatal("network was used with an invalid credential")
	}
}
