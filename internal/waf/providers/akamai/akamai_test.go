package akamai_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/akamai"
	"wafcore/internal/waf/providers/akamai/akamaifake"
)

const (
	contract     = "3-WAFVOX1"
	group        = int64(123456)
	listID       = "123456_WAFVOXBLOCK"
	policyID     = "wvx1_139571"
	clientToken  = "akab-client" + "token-EXAMPLE1"
	clientSecret = "c2VjcmV0LUVYQU1Q" + "TEUtY2xpZW50LXNlY3JldA=="
	accessToken  = "akab-access" + "token-EXAMPLE2"
	apiHost      = "akab-wafvoxdemo.luna.akamaiapis.net"
	owner        = "wafvox:demo/test"
	marker       = "wafvox:demo/test act_01KCA0010099"
	ref          = "agent://secret/akamai-demo"
	listPath     = "/client-list/v1/lists/" + listID
	ruleID       = int64(60036360)
)

var start = time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

type vault map[string][]byte

func (v vault) Resolve(_ context.Context, name string) ([]byte, error) {
	if value, ok := v[name]; ok {
		return value, nil
	}
	return nil, errors.New("no vault entry")
}

func secret(host, clientSecret string) []byte {
	encoded, _ := json.Marshal(map[string]string{"host": host, "client_token": clientToken, "client_secret": clientSecret, "access_token": accessToken})
	return encoded
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func settings(network string) map[string]string {
	return map[string]string{"contract": contract, "group": "123456", "list_id": listID, "network": network, "policy": policyID, "edgegrid_ref": ref}
}

func config(network string) waf.Config {
	return waf.Config{ID: "ak_demo_search", Version: 1, Provider: "akamai_client_lists", Name: "Akamai / test", Mode: waf.ModeDryRun, Scope: scope(), Settings: settings(network)}
}

func member(ip string) waf.Member {
	return waf.Member{ActionID: "act_01KCA0010099", OperationID: "op_01KCA0010099_add", IP: netip.MustParseAddr(ip), Scope: scope(), ReasonCode: "REPEATED_VERIFIED_HIGH", RequestedAt: start, ExpiresAt: start.Add(30 * time.Minute)}
}

func rule() akamaifake.CustomRule {
	return akamaifake.CustomRule{ID: ruleID, Name: "wafvox search", Operation: "AND", Conditions: []akamaifake.Condition{
		{Type: "clientListMatch", PositiveMatch: true, Value: []string{listID}},
		{Type: "hostMatch", PositiveMatch: true, Value: []string{"shop.example.com"}},
		{Type: "requestMethodMatch", PositiveMatch: true, Value: []string{"GET"}},
		{Type: "pathMatch", PositiveMatch: true, Value: []string{"/search"}},
	}}
}

func appsec(rules ...akamaifake.CustomRule) akamaifake.Config {
	return akamaifake.Config{ID: 43253, StagingVersion: 7, ProductionVersion: 6, Policies: []string{"oth1_1", policyID}, Rules: rules, Actions: map[string]map[int64]string{policyID: {ruleID: "deny"}}}
}

type harness struct {
	fake   *akamaifake.Server
	server *httptest.Server
	clock  *clock
	vault  vault
	deps   waf.Deps
	conn   waf.Connector
}

func setup(t *testing.T) *harness {
	t.Helper()
	h := &harness{clock: &clock{at: start}}
	h.fake = akamaifake.New(func() time.Time { return start })
	h.fake.AddClient(clientToken, clientSecret, accessToken)
	h.fake.SeedList(listID, contract, group, "IP")
	h.fake.SetConfig(akamaifake.Config{ID: 111, StagingVersion: 2, Policies: []string{"zzz9_1"}})
	h.fake.SetConfig(akamaifake.Config{ID: 222, ProductionVersion: 4, Policies: []string{"yyy9_1"}})
	h.fake.SetConfig(appsec(rule(), akamaifake.CustomRule{ID: 5, Name: "other", Operation: "AND", Conditions: []akamaifake.Condition{{Type: "pathMatch", PositiveMatch: true, Value: []string{"/admin"}}}}))
	h.server = httptest.NewServer(h.fake.Handler())
	t.Cleanup(h.server.Close)
	h.vault = vault{ref: secret(apiHost, clientSecret)}
	h.deps = waf.Deps{HTTP: h.server.Client(), Secrets: h.vault, Now: h.clock.Now, Endpoint: h.server.URL, Owner: owner}
	h.conn = h.open(t, "STAGING")
	return h
}

func (h *harness) open(t *testing.T, network string) waf.Connector {
	t.Helper()
	conn, err := akamai.New(config(network), h.deps)
	if err != nil {
		t.Fatalf("connector could not be created: %v", err)
	}
	return conn
}

func clean(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, hidden := range []string{clientSecret, clientToken, accessToken, "EXAMPLE"} {
		if strings.Contains(err.Error(), hidden) || strings.Contains(waf.CodeOf(err), hidden) {
			t.Fatalf("error text carries a secret value: %v", err)
		}
	}
}

func wantKind(t *testing.T, err error, kind waf.Kind, code string) {
	t.Helper()
	clean(t, err)
	if waf.KindOf(err) != kind || (code != "" && waf.CodeOf(err) != code) {
		t.Fatalf("want error %s/%s, got %s/%s (%v)", kind, code, waf.KindOf(err), waf.CodeOf(err), err)
	}
}

func sameJSON(t *testing.T, got []byte, want string) {
	t.Helper()
	var a, b any
	if err := json.Unmarshal(got, &a); err != nil {
		t.Fatalf("body is not JSON: %s", got)
	}
	if err := json.Unmarshal([]byte(want), &b); err != nil {
		t.Fatalf("expected body is malformed: %v", err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("body differs:\n got  %s\n want %s", got, want)
	}
}

func itemValues(items []akamaifake.Item) []string {
	out := []string{}
	for _, item := range items {
		out = append(out, item.Value)
	}
	return out
}

func TestRegistrationAndIdentity(t *testing.T) {
	h := setup(t)
	opened, err := waf.Open(config("PRODUCTION"), h.deps)
	if err != nil {
		t.Fatalf("registered provider could not be opened: %v", err)
	}
	if opened.Provider() != "akamai_client_lists" || opened.Account() != "akamai_client_lists:"+contract+":PRODUCTION" || h.conn.Account() != "akamai_client_lists:"+contract+":STAGING" {
		t.Fatalf("identity or queue lane is wrong: %s %s", opened.Provider(), opened.Account())
	}
	caps := opened.Capabilities()
	if !caps.Block || !caps.Remove || !caps.ReadMembership || !caps.RouteScope || !caps.IPv4 || !caps.IPv6 || caps.ProviderExpiry || !caps.LocalExpiry || caps.NotifyOnly || caps.PublishList {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if len(caps.Permissions) == 0 || len(caps.Limits) == 0 {
		t.Fatal("permissions and limits must not be empty")
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("setup must not touch the network")
	}
}

func TestSettingsValidation(t *testing.T) {
	h := setup(t)
	bad := map[string]func(map[string]string){
		"missing key":       func(s map[string]string) { delete(s, "policy") },
		"extra key":         func(s map[string]string) { s["host"] = apiHost },
		"two networks":      func(s map[string]string) { s["network"] = "STAGING,PRODUCTION" },
		"lowercase network": func(s map[string]string) { s["network"] = "staging" },
		"group":             func(s map[string]string) { s["group"] = "grp_123" },
		"list id":           func(s map[string]string) { s["list_id"] = "../123_X" },
		"policy":            func(s map[string]string) { s["policy"] = "policy one" },
		"contract":          func(s map[string]string) { s["contract"] = "3-ABC/../x" },
		"plain key":         func(s map[string]string) { s["edgegrid_ref"] = clientSecret },
	}
	for name, mutate := range bad {
		cfg := config("STAGING")
		mutate(cfg.Settings)
		if _, err := akamai.New(cfg, h.deps); err == nil {
			t.Errorf("%s was accepted", name)
		} else {
			clean(t, err)
		}
	}
	empty := h.deps
	empty.Secrets = vault{}
	conn, err := akamai.New(config("STAGING"), empty)
	if err != nil {
		t.Fatalf("secret must not be resolved during setup: %v", err)
	}
	_, err = conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "SECRET_UNAVAILABLE")
	broken := h.deps
	broken.Secrets = vault{ref: []byte(`{"host":"` + apiHost + `","client_token":"` + clientToken + `"}`)}
	conn, _ = akamai.New(config("STAGING"), broken)
	_, err = conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "SECRET_INVALID")
	for _, host := range []string{"akab-x.luna.akamaiapis.net.evil.example", "evil.example", "127.0.0.1:8080", "akab-x.luna.akamaiapis.net/path", ""} {
		direct := waf.Deps{HTTP: h.deps.HTTP, Secrets: vault{ref: secret(host, clientSecret)}, Now: h.clock.Now, Owner: owner}
		conn, err = akamai.New(config("STAGING"), direct)
		if err != nil {
			t.Fatal(err)
		}
		_, err = conn.Status(context.Background(), member("192.0.2.25"))
		if waf.KindOf(err) != waf.Auth || waf.CodeOf(err) != "SECRET_INVALID" {
			t.Errorf("hostname %q was accepted: %v", host, err)
		}
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("network was reached with an invalid secret")
	}
}

func TestAddSendsExactSignedRequests(t *testing.T) {
	h := setup(t)
	h.fake.SeedItem(listID, akamaifake.Item{Value: "198.51.100.0/24", Description: "customer"})
	status, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	if status.Presence != waf.Present || status.Owner != waf.OwnerOurs || status.Evidence != waf.EvidenceMembership || status.RemoteRef != "192.0.2.25" || !status.CheckedAt.Equal(start) || !status.ProviderExpiry.Equal(start.Add(30*time.Minute)) {
		t.Fatalf("unexpected add result: %+v", status)
	}
	requests := h.fake.Requests()
	want := []string{"GET " + listPath + "?includeItems=true", "POST " + listPath + "/items", "POST " + listPath + "/activations", "GET " + listPath + "?includeItems=true"}
	if len(requests) != len(want) {
		t.Fatalf("expected %d calls, got %d", len(want), len(requests))
	}
	shape := regexp.MustCompile(`^EG1-HMAC-SHA256 client_token=` + clientToken + `;access_token=` + accessToken + `;timestamp=20270203T10:00:00\+0000;nonce=[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12};signature=[A-Za-z0-9+/]{43}=$`)
	nonces := map[string]bool{}
	for i, request := range requests {
		if request.Method+" "+request.Path != want[i] {
			t.Fatalf("unexpected call %d: %s %s", i, request.Method, request.Path)
		}
		authorization := request.Header.Get("Authorization")
		if !shape.MatchString(authorization) {
			t.Fatalf("unexpected signature header on call %d", i)
		}
		nonces[authorization[strings.Index(authorization, "nonce="):strings.Index(authorization, ";signature")]] = true
		if request.Method == http.MethodPost && request.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected content type on call %d", i)
		}
		if strings.Contains(string(request.Body), clientSecret) {
			t.Fatal("secret key is in the body")
		}
	}
	if len(nonces) != len(requests) {
		t.Fatal("nonce must not repeat")
	}
	sameJSON(t, requests[1].Body, `{"append":[{"value":"192.0.2.25","description":"`+marker+`","expirationDate":"2027-02-03T10:30:00Z","tags":[]}],"update":[],"delete":[]}`)
	sameJSON(t, requests[2].Body, `{"action":"ACTIVATE","network":"STAGING","comments":"`+marker+`","notificationRecipients":[],"siebelTicketId":""}`)
	items := h.fake.Items(listID)
	if len(items) != 2 || items[0].Value != "198.51.100.0/24" || items[0].Description != "customer" || items[1].Value != "192.0.2.25" || items[1].Description != marker {
		t.Fatalf("unexpected list: %+v", items)
	}
	if !reflect.DeepEqual(h.fake.Active(listID, "STAGING"), []string{"198.51.100.0/24", "192.0.2.25"}) {
		t.Fatalf("unexpected STAGING active content: %v", h.fake.Active(listID, "STAGING"))
	}
}

func TestIPv6AndMembersListing(t *testing.T) {
	h := setup(t)
	h.fake.SeedItem(listID, akamaifake.Item{Value: "203.0.113.9", Description: "customer note"})
	h.fake.SeedItem(listID, akamaifake.Item{Value: "2001:db8:ffff::/48"})
	m := member("2001:db8::25")
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Present || status.RemoteRef != "2001:db8::25" {
		t.Fatalf("IPv6 add: %+v %v", status, err)
	}
	if _, err := h.conn.Add(context.Background(), member("192.0.2.25")); err != nil {
		t.Fatal(err)
	}
	members, err := h.conn.Members(context.Background())
	if err != nil || len(members) != 2 || members[0].IP != netip.MustParseAddr("2001:db8::25") || members[0].Owner != waf.OwnerOurs || members[0].RemoteRef != "2001:db8::25" || members[1].IP != netip.MustParseAddr("192.0.2.25") {
		t.Fatalf("only our entries must be listed: %+v %v", members, err)
	}
	got, err := h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Present || got.Owner != waf.OwnerOurs || got.Evidence != waf.EvidenceMembership {
		t.Fatalf("a marked entry must count as ours even without a claim: %+v %v", got, err)
	}
	m.Claimed, m.RemoteRef = true, status.RemoteRef
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Absent || removed.Evidence != waf.EvidenceRemoval || !removed.CheckedAt.Equal(start) {
		t.Fatalf("IPv6 removal: %+v %v", removed, err)
	}
	if !reflect.DeepEqual(itemValues(h.fake.Items(listID)), []string{"203.0.113.9", "2001:db8:ffff::/48", "192.0.2.25"}) || !reflect.DeepEqual(h.fake.Active(listID, "STAGING"), []string{"203.0.113.9", "2001:db8:ffff::/48", "192.0.2.25"}) {
		t.Fatalf("list after removal: %v active %v", itemValues(h.fake.Items(listID)), h.fake.Active(listID, "STAGING"))
	}
	requests := h.fake.Requests()
	sameJSON(t, requests[len(requests)-3].Body, `{"append":[],"update":[],"delete":[{"value":"2001:db8::25"}]}`)
	writes, activations := h.fake.Writes(), len(h.fake.Activations())
	again, err := h.conn.Remove(context.Background(), m)
	if err != nil || again.Presence != waf.Absent || again.Evidence != waf.EvidenceRemoval || h.fake.Writes() != writes || len(h.fake.Activations()) != activations {
		t.Fatalf("repeated removal must not write: %+v %v", again, err)
	}
}

func TestActivationIsPendingUntilActive(t *testing.T) {
	h := setup(t)
	h.fake.DelayActivation(true)
	m := member("192.0.2.25")
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Pending || status.Evidence != waf.EvidenceAccepted || status.Operation != "activation:1001" || status.Owner != waf.OwnerOurs || status.RemoteRef != "192.0.2.25" {
		t.Fatalf("add must be pending while activation is in progress: %+v %v", status, err)
	}
	m.Claimed, m.RemoteRef, m.Pending = true, status.RemoteRef, status.Operation
	got, err := h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Pending || got.Operation != "activation:1001" || got.Evidence != waf.EvidenceAccepted {
		t.Fatalf("status while activation is in progress: %+v %v", got, err)
	}
	retried, err := h.conn.Add(context.Background(), m)
	if err != nil || retried.Presence != waf.Pending || retried.Operation != "activation:1001" || h.fake.Writes() != 1 || len(h.fake.Activations()) != 1 {
		t.Fatalf("pending activation must not be repeated: %+v %v", retried, err)
	}
	h.fake.CompleteActivations()
	m.Pending = ""
	got, err = h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Present || got.Owner != waf.OwnerOurs || got.Evidence != waf.EvidenceMembership {
		t.Fatalf("status once activated: %+v %v", got, err)
	}
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Pending || removed.Operation != "activation:1002" || removed.Evidence != waf.EvidenceAccepted {
		t.Fatalf("removal must be pending until activated: %+v %v", removed, err)
	}
	if !reflect.DeepEqual(h.fake.Active(listID, "STAGING"), []string{"192.0.2.25"}) {
		t.Fatal("removal appears gone from the network before activation")
	}
	got, err = h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Pending || got.Operation != "activation:1002" {
		t.Fatalf("status must be pending before the removal is activated: %+v %v", got, err)
	}
	again, err := h.conn.Remove(context.Background(), m)
	if err != nil || again.Presence != waf.Pending || len(h.fake.Activations()) != 2 {
		t.Fatalf("pending removal must not be repeated: %+v %v", again, err)
	}
	h.fake.CompleteActivations()
	got, err = h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Absent {
		t.Fatalf("status once the removal is activated: %+v %v", got, err)
	}
}

func TestLostResponsesAreUnknownAndRetriesAreSafe(t *testing.T) {
	h := setup(t)
	h.fake.DropNextWrite()
	m := member("192.0.2.25")
	_, err := h.conn.Add(context.Background(), m)
	wantKind(t, err, waf.Unknown, "RESPONSE_LOST")
	if h.fake.Writes() != 1 || len(h.fake.Activations()) != 0 {
		t.Fatal("the add should have been applied and no activation requested")
	}
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerOurs || h.fake.Writes() != 1 || len(h.fake.Activations()) != 1 {
		t.Fatalf("retry must only complete the activation: %+v %v", status, err)
	}
	h.fake.DropNextActivation()
	other := member("192.0.2.26")
	_, err = h.conn.Add(context.Background(), other)
	wantKind(t, err, waf.Unknown, "RESPONSE_LOST")
	status, err = h.conn.Add(context.Background(), other)
	if err != nil || status.Presence != waf.Present || h.fake.Writes() != 2 || len(h.fake.Activations()) != 2 {
		t.Fatalf("retry must not write when the activation response is lost: %+v %v", status, err)
	}
	h.server.Close()
	_, err = h.conn.Add(context.Background(), member("192.0.2.27"))
	wantKind(t, err, waf.Temporary, "")
}

func TestRateLimitConflictQuotaAndPartialRead(t *testing.T) {
	h := setup(t)
	h.fake.FailNext(http.StatusTooManyRequests, "5")
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.RateLimited, "RATE_LIMITED")
	var failure *waf.Error
	if !errors.As(err, &failure) || failure.RetryAfter != 5*time.Second {
		t.Fatalf("retry delay was not carried: %+v", failure)
	}
	h.fake.FailNext(http.StatusBadGateway, "")
	_, err = h.conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	h.fake.DelayActivation(true)
	first, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil || first.Presence != waf.Pending {
		t.Fatalf("first add: %+v %v", first, err)
	}
	_, err = h.conn.Add(context.Background(), member("192.0.2.26"))
	wantKind(t, err, waf.Conflict, "VERSION_CONFLICT")
	h.fake.CompleteActivations()
	h.fake.DelayActivation(false)
	second, err := h.conn.Add(context.Background(), member("192.0.2.26"))
	if err != nil || second.Presence != waf.Present || h.fake.Writes() != 2 || len(h.fake.Activations()) != 2 {
		t.Fatalf("rerun after conflict: %+v %v", second, err)
	}
	h.fake.SetQuota(2)
	_, err = h.conn.Add(context.Background(), member("192.0.2.27"))
	wantKind(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	if len(h.fake.Items(listID)) != 2 {
		t.Fatal("list changed on quota overrun")
	}
	h.fake.SetQuota(0)
	h.fake.TruncateItems(1)
	_, err = h.conn.Status(context.Background(), member("192.0.2.26"))
	wantKind(t, err, waf.Temporary, "PARTIAL_READ")
	_, err = h.conn.Add(context.Background(), member("192.0.2.28"))
	wantKind(t, err, waf.Temporary, "PARTIAL_READ")
	if h.fake.Writes() != 2 {
		t.Fatal("wrote after an incomplete read")
	}
}

func TestRevokedWrongSecretAndSkewAreAuthErrors(t *testing.T) {
	h := setup(t)
	h.vault[ref] = secret(apiHost, "d3JvbmcxLUVYQU1QTEUtc2VjcmV0")
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	h.vault[ref] = secret(apiHost, clientSecret)
	h.fake.Revoke(clientToken)
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	report, err := h.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || report.Authorized || report.ScopeOK {
		t.Fatalf("revoked client report: %+v %v", report, err)
	}
	h.fake.AddClient(clientToken, clientSecret, accessToken)
	h.clock.Advance(2 * time.Minute)
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	h.clock.Advance(-4 * time.Minute)
	_, err = h.conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	if h.fake.Writes() != 0 {
		t.Fatal("wrote on a credential error")
	}
}

func TestCustomerEntriesAreNeverClaimedOrRemoved(t *testing.T) {
	for name, seeded := range map[string]akamaifake.Item{
		"exact entry without note": {Value: "192.0.2.25"},
		"exact entry with mask":    {Value: "192.0.2.25/32", Description: "customer block"},
		"similar marker":           {Value: "192.0.2.25", Description: "wafvox:demo/testing act_01KCA0010099"},
		"wide range":               {Value: "192.0.2.0/24", Description: "customer network"},
		"marked wide network":      {Value: "192.0.2.0/24", Description: marker},
	} {
		h := setup(t)
		h.fake.SeedItem(listID, seeded)
		m := member("192.0.2.25")
		status, err := h.conn.Add(context.Background(), m)
		if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerForeign {
			t.Fatalf("%s: customer entry was claimed: %+v %v", name, status, err)
		}
		m.Claimed, m.RemoteRef = true, seeded.Value
		removed, err := h.conn.Remove(context.Background(), m)
		if err != nil || removed.Presence != waf.Present || removed.Owner != waf.OwnerForeign {
			t.Fatalf("%s: customer entry must not be removed: %+v %v", name, removed, err)
		}
		members, err := h.conn.Members(context.Background())
		if err != nil || len(members) != 0 {
			t.Fatalf("%s: customer entry is in the member list: %+v %v", name, members, err)
		}
		if h.fake.Writes() != 0 || len(h.fake.Activations()) != 0 || !reflect.DeepEqual(itemValues(h.fake.Items(listID)), []string{seeded.Value}) {
			t.Fatalf("%s: customer entry was touched", name)
		}
	}
}

func TestScopeAndListRejection(t *testing.T) {
	h := setup(t)
	m := member("192.0.2.25")
	m.Scope.Host = "other.example.com"
	for name, call := range map[string]func() (waf.Status, error){
		"add":    func() (waf.Status, error) { return h.conn.Add(context.Background(), m) },
		"status": func() (waf.Status, error) { return h.conn.Status(context.Background(), m) },
		"remove": func() (waf.Status, error) { return h.conn.Remove(context.Background(), m) },
	} {
		if _, err := call(); waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "SCOPE_MISMATCH" {
			t.Fatalf("%s: another scope must be rejected: %v", name, err)
		}
	}
	if _, err := h.conn.Test(context.Background(), m.Scope); waf.CodeOf(err) != "SCOPE_MISMATCH" {
		t.Fatalf("probe with another scope must be rejected: %v", err)
	}
	bad := member("192.0.2.25")
	bad.ExpiresAt = bad.RequestedAt
	if _, err := h.conn.Add(context.Background(), bad); waf.CodeOf(err) != "MEMBER_INVALID" {
		t.Fatalf("invalid member must be rejected: %v", err)
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("scope rejection reached the network")
	}
	h.fake.SeedList(listID, "3-OTHER", group, "IP")
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "LIST_SCOPE_MISMATCH")
	h.fake.SeedList(listID, contract, 99, "IP")
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "LIST_SCOPE_MISMATCH")
	h.fake.SeedList(listID, contract, group, "GEO")
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "LIST_TYPE_UNSUPPORTED")
	h.fake.SeedList(listID, contract, group, "IP")
	h.fake.SetReadOnly(listID, true)
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "LIST_READ_ONLY")
	if h.fake.Writes() != 0 {
		t.Fatal("wrote to a rejected list")
	}
}

func TestStagingAndProductionStaySeparate(t *testing.T) {
	h := setup(t)
	production := h.open(t, "PRODUCTION")
	m := member("192.0.2.25")
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Present {
		t.Fatalf("STAGING add: %+v %v", status, err)
	}
	for _, activation := range h.fake.Activations() {
		if activation.Network != "STAGING" {
			t.Fatalf("STAGING connector activated network %s", activation.Network)
		}
	}
	if len(h.fake.Active(listID, "PRODUCTION")) != 0 {
		t.Fatal("PRODUCTION active content changed")
	}
	m.Claimed, m.RemoteRef = true, status.RemoteRef
	got, err := production.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Pending || got.Evidence != waf.EvidenceNone || got.Operation != "" {
		t.Fatalf("an entry not active on PRODUCTION must not count as present: %+v %v", got, err)
	}
	if len(h.fake.Activations()) != 1 {
		t.Fatal("status query requested an activation")
	}
	promoted, err := production.Add(context.Background(), m)
	if err != nil || promoted.Presence != waf.Present || h.fake.Writes() != 1 {
		t.Fatalf("PRODUCTION connector must activate only its own network: %+v %v", promoted, err)
	}
	activations := h.fake.Activations()
	if len(activations) != 2 || activations[1].Network != "PRODUCTION" || !reflect.DeepEqual(h.fake.Active(listID, "PRODUCTION"), []string{"192.0.2.25"}) {
		t.Fatalf("unexpected PRODUCTION activation: %+v", activations)
	}
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Absent {
		t.Fatalf("STAGING removal: %+v %v", removed, err)
	}
	if !reflect.DeepEqual(h.fake.Active(listID, "PRODUCTION"), []string{"192.0.2.25"}) || len(h.fake.Active(listID, "STAGING")) != 0 {
		t.Fatal("STAGING removal touched PRODUCTION active content")
	}
	got, err = production.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Pending {
		t.Fatalf("removal must not count as absent on PRODUCTION before activation: %+v %v", got, err)
	}
	finished, err := production.Remove(context.Background(), m)
	if err != nil || finished.Presence != waf.Absent || finished.Evidence != waf.EvidenceRemoval || len(h.fake.Active(listID, "PRODUCTION")) != 0 {
		t.Fatalf("PRODUCTION removal must activate its own network: %+v %v", finished, err)
	}
}

func TestUntimelyActivationKeepsOnlyLocalRestriction(t *testing.T) {
	h := setup(t)
	short := member("192.0.2.25")
	short.ExpiresAt = start.Add(10 * time.Minute)
	_, err := h.conn.Add(context.Background(), short)
	wantKind(t, err, waf.Unsupported, "ACTIVATION_NOT_TIMELY")
	for _, request := range h.fake.Requests() {
		if request.Method != http.MethodGet {
			t.Fatalf("wrote for an activation that cannot finish in time: %s %s", request.Method, request.Path)
		}
	}
	for _, held := range []string{"PENDING_APPROVAL", "FAILED", "DEACTIVATED"} {
		h := setup(t)
		h.fake.SeedItem(listID, akamaifake.Item{Value: "203.0.113.9", Description: "customer"})
		h.fake.HoldActivation(held)
		_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
		wantKind(t, err, waf.Unsupported, "ACTIVATION_NOT_TIMELY")
		if !reflect.DeepEqual(itemValues(h.fake.Items(listID)), []string{"203.0.113.9"}) || !reflect.DeepEqual(h.fake.Active(listID, "STAGING"), []string{"203.0.113.9"}) {
			t.Fatalf("%s: add awaiting approval must be rolled back: %v", held, itemValues(h.fake.Items(listID)))
		}
	}
	h = setup(t)
	h.fake.DelayActivation(true)
	m := member("192.0.2.25")
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Pending {
		t.Fatalf("add: %+v %v", status, err)
	}
	h.clock.Advance(20 * time.Second)
	m.Claimed, m.Pending = true, status.Operation
	late, err := h.conn.Status(context.Background(), m)
	if err != nil || late.Presence != waf.Pending || late.Evidence != waf.EvidenceAccepted {
		t.Fatalf("an entry that is not activated must not count as present: %+v %v", late, err)
	}
}

func issues(report waf.Report) string {
	codes := []string{}
	for _, issue := range report.ScopeIssues {
		codes = append(codes, issue.Code)
	}
	return strings.Join(codes, ",")
}

func TestScopeReport(t *testing.T) {
	h := setup(t)
	for _, network := range []string{"STAGING", "PRODUCTION"} {
		report, err := h.open(t, network).Test(context.Background(), scope())
		if err != nil || !report.Reachable || !report.Authorized || !report.ScopeOK || len(report.ScopeIssues) != 0 || !report.CheckedAt.Equal(start) || len(report.Granted) == 0 || len(report.Missing) != 0 {
			t.Fatalf("%s: report with correct binding: %+v %v", network, report, err)
		}
	}
	versions := map[string]bool{}
	for _, request := range h.fake.Requests() {
		if request.Method != http.MethodGet {
			t.Fatalf("probe wrote: %s %s", request.Method, request.Path)
		}
		if strings.Contains(request.Path, "/security-policies/"+policyID+"/custom-rules") {
			versions[request.Path] = true
		}
	}
	if !versions["/appsec/v1/configs/43253/versions/7/security-policies/"+policyID+"/custom-rules"] || !versions["/appsec/v1/configs/43253/versions/6/security-policies/"+policyID+"/custom-rules"] {
		t.Fatalf("each network must read its own active version: %v", versions)
	}
	change := func(mutate func(*akamaifake.CustomRule)) func(*akamaifake.Server) {
		return func(f *akamaifake.Server) {
			r := rule()
			mutate(&r)
			f.SetConfig(appsec(r))
		}
	}
	cases := map[string]struct {
		mutate func(*akamaifake.Server)
		code   string
	}{
		"alert action": {func(f *akamaifake.Server) {
			c := appsec(rule())
			c.Actions[policyID][ruleID] = "alert"
			f.SetConfig(c)
		}, "RULE_ACTION_NOT_DENY"},
		"no action": {func(f *akamaifake.Server) {
			c := appsec(rule())
			c.Actions = nil
			f.SetConfig(c)
		}, "RULE_ACTION_NOT_DENY"},
		"no path condition": {change(func(r *akamaifake.CustomRule) { r.Conditions = r.Conditions[:3] }), "RULE_SCOPE_MISMATCH"},
		"extra path":        {change(func(r *akamaifake.CustomRule) { r.Conditions[3].Value = []string{"/search", "/login"} }), "RULE_SCOPE_MISMATCH"},
		"wildcard path": {change(func(r *akamaifake.CustomRule) {
			r.Conditions[3].Value = []string{"/search*"}
			r.Conditions[3].ValueWildcard = true
		}), "RULE_SCOPE_MISMATCH"},
		"or operation":   {change(func(r *akamaifake.CustomRule) { r.Operation = "OR" }), "RULE_SCOPE_MISMATCH"},
		"negative match": {change(func(r *akamaifake.CustomRule) { r.Conditions[0].PositiveMatch = false }), "RULE_SCOPE_MISMATCH"},
		"XFF header":     {change(func(r *akamaifake.CustomRule) { r.Conditions[0].UseXFF = true }), "RULE_SCOPE_MISMATCH"},
		"extra list":     {change(func(r *akamaifake.CustomRule) { r.Conditions[0].Value = []string{listID, "9_OTHER"} }), "RULE_SCOPE_MISMATCH"},
		"extra condition": {change(func(r *akamaifake.CustomRule) {
			r.Conditions = append(r.Conditions, akamaifake.Condition{Type: "requestHeaderMatch", PositiveMatch: true, Value: []string{"x"}})
		}), "RULE_SCOPE_MISMATCH"},
		"expired rule": {change(func(r *akamaifake.CustomRule) { r.Expired = true }), "RULE_DISABLED"},
		"sampling":     {change(func(r *akamaifake.CustomRule) { r.SamplingRate = 10 }), "RULE_DISABLED"},
		"no rule": {func(f *akamaifake.Server) {
			f.SetConfig(appsec(akamaifake.CustomRule{ID: ruleID, Name: "x", Operation: "AND", Conditions: []akamaifake.Condition{{Type: "pathMatch", PositiveMatch: true, Value: []string{"/search"}}}}))
		}, "RULE_NOT_BOUND"},
		"second rule": {func(f *akamaifake.Server) {
			f.SetConfig(appsec(rule(), akamaifake.CustomRule{ID: 9, Name: "broad", Operation: "AND", Conditions: []akamaifake.Condition{{Type: "clientListMatch", PositiveMatch: true, Value: []string{listID}}}}))
		}, "LIST_SHARED_WITH_OTHER_RULES"},
		"IP firewall": {func(f *akamaifake.Server) {
			c := appsec(rule())
			c.BlockedLists = map[string][]string{policyID: {listID}}
			f.SetConfig(c)
		}, "LIST_SHARED_WITH_OTHER_RULES"},
		"policy absent on this network": {func(f *akamaifake.Server) {
			c := appsec(rule())
			c.StagingVersion = 0
			f.SetConfig(c)
		}, "POLICY_NOT_FOUND"},
		"another contract": {func(f *akamaifake.Server) { f.SeedList(listID, "3-OTHER", group, "IP") }, "LIST_SCOPE_MISMATCH"},
		"geo list":         {func(f *akamaifake.Server) { f.SeedList(listID, contract, group, "GEO") }, "LIST_TYPE_UNSUPPORTED"},
	}
	for name, c := range cases {
		h := setup(t)
		c.mutate(h.fake)
		report, err := h.conn.Test(context.Background(), scope())
		if err != nil || report.ScopeOK || !strings.Contains(issues(report), c.code) {
			t.Fatalf("%s: expected %s, got %q (%v)", name, c.code, issues(report), err)
		}
		if h.fake.Writes() != 0 || len(h.fake.Activations()) != 0 {
			t.Fatalf("%s: probe wrote", name)
		}
	}
	h = setup(t)
	stagingOnly := rule()
	stagingOnly.StagingOnly = true
	h.fake.SetConfig(appsec(stagingOnly))
	if report, err := h.conn.Test(context.Background(), scope()); err != nil || !report.ScopeOK {
		t.Fatalf("STAGING-only rule is valid on the STAGING network: %+v %v", report, err)
	}
	if report, err := h.open(t, "PRODUCTION").Test(context.Background(), scope()); err != nil || report.ScopeOK || !strings.Contains(issues(report), "RULE_DISABLED") {
		t.Fatalf("STAGING-only rule is invalid on PRODUCTION: %+v %v", report, err)
	}
	h.server.Close()
	report, err := h.conn.Test(context.Background(), scope())
	if err != nil || report.Reachable || report.ScopeOK {
		t.Fatalf("unreachable provider report: %+v %v", report, err)
	}
}

func TestPreviewMasksSecretsAndStaysOffline(t *testing.T) {
	h := setup(t)
	m := member("192.0.2.25")
	for operation, want := range map[string][]string{
		waf.OpAdd:    {"GET", "POST", "POST", "GET", "GET"},
		waf.OpStatus: {"GET", "GET"},
		waf.OpRemove: {"GET", "POST", "POST", "GET", "GET"},
	} {
		steps, err := h.conn.Preview(operation, m)
		if err != nil || len(steps) != len(want) {
			t.Fatalf("%s preview: %d steps %v", operation, len(steps), err)
		}
		for i, step := range steps {
			if step.Method != want[i] || !strings.HasPrefix(step.URL, h.server.URL+"/client-list/v1/") || step.Headers["Authorization"] != "EG1-HMAC-SHA256 [REDACTED]" || step.Operation != operation {
				t.Fatalf("unexpected %s preview step: %+v", operation, step)
			}
			encoded, _ := json.Marshal(step)
			for _, hidden := range []string{clientSecret, clientToken, accessToken} {
				if strings.Contains(string(encoded), hidden) {
					t.Fatal("preview carries a secret value")
				}
			}
		}
	}
	steps, _ := h.conn.Preview(waf.OpAdd, m)
	items, _ := json.Marshal(steps[1].Body)
	activation, _ := json.Marshal(steps[2].Body)
	if steps[1].URL != h.server.URL+listPath+"/items" || !strings.Contains(string(items), `"192.0.2.25"`) || !strings.Contains(string(items), marker) || !strings.Contains(string(activation), `"network":"STAGING"`) {
		t.Fatalf("unexpected add preview bodies: %s %s", items, activation)
	}
	if _, err := h.conn.Preview("purge", m); err == nil {
		t.Fatal("unknown operation was previewed")
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("preview reached the network")
	}
	production, err := akamai.New(config("PRODUCTION"), waf.Deps{HTTP: h.deps.HTTP, Secrets: vault{}, Now: h.clock.Now, Owner: owner})
	if err != nil {
		t.Fatal(err)
	}
	steps, err = production.Preview(waf.OpStatus, m)
	if err != nil || steps[0].URL != "https://{edgegrid_ref.host}"+listPath+"?includeItems=true" || steps[1].URL != "https://{edgegrid_ref.host}"+listPath+"/environments/PRODUCTION/status" {
		t.Fatalf("official root expected: %+v %v", steps, err)
	}
}

func TestFakeWorksBehindPrefix(t *testing.T) {
	fake := akamaifake.New(func() time.Time { return start }, akamaifake.WithPrefix("/sim/akamai"))
	fake.AddClient(clientToken, clientSecret, accessToken)
	fake.SeedList(listID, contract, group, "IP")
	for name, handler := range map[string]http.Handler{"prefix kept": fake.Handler(), "prefix stripped": http.StripPrefix("/sim/akamai", fake.Handler())} {
		mux := http.NewServeMux()
		mux.Handle("/sim/akamai/", handler)
		server := httptest.NewServer(mux)
		deps := waf.Deps{HTTP: server.Client(), Secrets: vault{ref: secret(apiHost, clientSecret)}, Now: func() time.Time { return start }, Endpoint: server.URL + "/sim/akamai", Owner: owner}
		conn, err := akamai.New(config("STAGING"), deps)
		if err != nil {
			t.Fatal(err)
		}
		status, err := conn.Status(context.Background(), member("192.0.2.25"))
		server.Close()
		if err != nil || status.Presence != waf.Absent {
			t.Fatalf("%s: status on prefixed server: %+v %v", name, status, err)
		}
	}
}
