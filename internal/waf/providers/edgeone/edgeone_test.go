package edgeone_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/edgeone"
	"wafcore/internal/waf/providers/edgeone/edgeonefake"
)

const (
	zoneID    = "zone-2c2r77pc3796"
	groupID   = int64(38300)
	ruleID    = "1492837231"
	secretID  = "AKIDz8krbsJ5yKBZQpn" + "74WFkmLPx3EXAMPLE"
	secretKey = "Gu5t9xGARNpq86cd98" + "joQYCN3EXAMPLEKEY"
	owner     = "wafvox:demo/test"
	ref       = "agent://secret/edgeone-demo"
	groupName = "wafvox-block"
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

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func condition() string {
	return "${http.request.ip} in ${security.ip_group['38300'@'" + zoneID + "']} and ${http.request.host} in ['shop.example.com'] and ${http.request.method} in ['GET'] and ${http.request.uri.path} in ['/search']"
}

func settings() map[string]string {
	return map[string]string{"zone_id": zoneID, "ip_group_id": "38300", "rule_id": ruleID, "credential_ref": ref}
}

func config() waf.Config {
	return waf.Config{ID: "eo_demo_search", Version: 1, Provider: "tencent_edgeone", Name: "EdgeOne / test", Mode: waf.ModeDryRun, Scope: scope(), Settings: settings()}
}

func member(ip string) waf.Member {
	return waf.Member{ActionID: "act_01KCA0010099", OperationID: "op_01KCA0010099_add", IP: netip.MustParseAddr(ip), Scope: scope(), ReasonCode: "REPEATED_VERIFIED_HIGH", RequestedAt: start, ExpiresAt: start.Add(10 * time.Minute)}
}

type harness struct {
	fake   *edgeonefake.Server
	server *httptest.Server
	clock  *clock
	vault  vault
	deps   waf.Deps
	conn   waf.Connector
}

func setup(t *testing.T) *harness {
	t.Helper()
	h := &harness{clock: &clock{at: start}}
	h.fake = edgeonefake.New(func() time.Time { return start })
	h.fake.AddCredential(secretID, secretKey)
	h.fake.SeedGroup(zoneID, groupID, groupName)
	h.fake.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "wafvox search", Condition: condition(), Action: "Deny", Enabled: "on", RuleType: "PreciseMatchRule"})
	h.server = httptest.NewServer(h.fake.Handler())
	t.Cleanup(h.server.Close)
	h.vault = vault{ref: []byte(`{"secret_id":"` + secretID + `","secret_key":"` + secretKey + `"}`)}
	h.deps = waf.Deps{HTTP: h.server.Client(), Secrets: h.vault, Now: h.clock.Now, Endpoint: h.server.URL, Owner: owner}
	conn, err := edgeone.New(config(), h.deps)
	if err != nil {
		t.Fatalf("connector could not be created: %v", err)
	}
	h.conn = conn
	return h
}

func clean(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, secret := range []string{secretKey, secretID, "EXAMPLEKEY"} {
		if strings.Contains(err.Error(), secret) || strings.Contains(waf.CodeOf(err), secret) {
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

func TestRegistrationAndIdentity(t *testing.T) {
	h := setup(t)
	opened, err := waf.Open(config(), h.deps)
	if err != nil {
		t.Fatalf("registered provider could not be opened: %v", err)
	}
	if opened.Provider() != "tencent_edgeone" || opened.Account() != "tencent_edgeone:"+zoneID {
		t.Fatalf("identity or queue lane is wrong: %s %s", opened.Provider(), opened.Account())
	}
	caps := opened.Capabilities()
	if !caps.Block || !caps.Remove || !caps.ReadMembership || !caps.RouteScope || !caps.IPv4 || !caps.IPv6 || !caps.ProviderExpiry || !caps.LocalExpiry || caps.NotifyOnly || caps.PublishList {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if len(caps.Permissions) == 0 || len(caps.Limits) == 0 {
		t.Fatal("permissions and limits must not be empty")
	}
	if _, err := opened.Members(context.Background()); waf.KindOf(err) != waf.Unsupported || waf.CodeOf(err) != "MEMBER_LISTING_NOT_SUPPORTED" {
		t.Fatalf("member listing must not be supported: %v", err)
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("setup and capability query must not touch the network")
	}
}

func TestSettingsValidation(t *testing.T) {
	h := setup(t)
	bad := map[string]func(map[string]string){
		"missing key":       func(s map[string]string) { delete(s, "rule_id") },
		"extra key":         func(s map[string]string) { s["region"] = "ap-guangzhou" },
		"zone id":           func(s map[string]string) { s["zone_id"] = "2c2r77pc3796" },
		"group id":          func(s map[string]string) { s["ip_group_id"] = "ipg-1" },
		"zero group":        func(s map[string]string) { s["ip_group_id"] = "0" },
		"rule id":           func(s map[string]string) { s["rule_id"] = "a b" },
		"plain key":         func(s map[string]string) { s["credential_ref"] = secretKey },
		"foreign reference": func(s map[string]string) { s["credential_ref"] = "https://vault.example/x" },
	}
	for name, mutate := range bad {
		cfg := config()
		cfg.Settings = settings()
		mutate(cfg.Settings)
		if _, err := edgeone.New(cfg, h.deps); err == nil {
			t.Errorf("%s was accepted", name)
		} else {
			clean(t, err)
		}
	}
	cfg := config()
	cfg.Provider = "oci_waf"
	if _, err := edgeone.New(cfg, h.deps); err == nil {
		t.Error("another provider ID was accepted")
	}
	empty := h.deps
	empty.Secrets = vault{}
	conn, err := edgeone.New(config(), empty)
	if err != nil {
		t.Fatalf("secret must not be resolved during setup: %v", err)
	}
	_, err = conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "SECRET_UNAVAILABLE")
	broken := h.deps
	broken.Secrets = vault{ref: []byte(`{"secret_id":"` + secretID + `"}`)}
	conn, _ = edgeone.New(config(), broken)
	_, err = conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "SECRET_INVALID")
	if len(h.fake.Requests()) != 0 {
		t.Fatal("network was reached with an invalid secret")
	}
}

func TestAddSendsExactSignedRequests(t *testing.T) {
	h := setup(t)
	h.fake.SeedEntry(zoneID, groupID, "198.51.100.0/24")
	status, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	if status.Presence != waf.Present || status.Owner != waf.OwnerOurs || status.Evidence != waf.EvidenceMembership || status.RemoteRef != "192.0.2.25" || !status.CheckedAt.Equal(start) || !status.ProviderExpiry.Equal(start.Add(10*time.Minute)) {
		t.Fatalf("unexpected add result: %+v", status)
	}
	requests := h.fake.Requests()
	if len(requests) != 3 {
		t.Fatalf("expected three calls, got %d", len(requests))
	}
	wantActions := []string{"DescribeSecurityIPGroup", "ModifySecurityIPGroup", "DescribeSecurityIPGroup"}
	for i, request := range requests {
		if request.Method != http.MethodPost || request.Path != "/" || request.Action != wantActions[i] {
			t.Fatalf("unexpected call %d: %s %s %s", i, request.Method, request.Path, request.Action)
		}
		if request.Header.Get("Content-Type") != "application/json; charset=utf-8" || request.Header.Get("X-TC-Version") != "2022-09-01" || request.Header.Get("X-TC-Timestamp") != strconv.FormatInt(start.Unix(), 10) {
			t.Fatalf("unexpected headers on call %d: %v", i, request.Header)
		}
		prefix := "TC3-HMAC-SHA256 Credential=" + secretID + "/2027-02-03/teo/tc3_request, SignedHeaders=content-type;host, Signature="
		authorization := request.Header.Get("Authorization")
		if !strings.HasPrefix(authorization, prefix) || len(authorization) != len(prefix)+64 {
			t.Fatalf("unexpected signature header on call %d", i)
		}
		if strings.Contains(string(request.Body), secretKey) {
			t.Fatal("secret key is in the body")
		}
	}
	sameJSON(t, requests[0].Body, `{"ZoneId":"`+zoneID+`","GroupIds":[38300]}`)
	sameJSON(t, requests[1].Body, `{"ZoneId":"`+zoneID+`","Mode":"append","IPGroup":{"GroupId":38300,"Name":"`+groupName+`","Content":["192.0.2.25"],"IPExpireInfo":[{"ExpireTime":"2027-02-03T10:10:00Z","IPList":["192.0.2.25"]}]}}`)
	entries := h.fake.Entries(zoneID, groupID)
	if len(entries) != 2 || entries[0].Value != "198.51.100.0/24" || entries[1].Value != "192.0.2.25" || !entries[1].Expire.Equal(start.Add(10*time.Minute)) {
		t.Fatalf("unexpected group content: %+v", entries)
	}
}

func TestAddAndRemoveIPv6(t *testing.T) {
	h := setup(t)
	m := member("2001:db8::25")
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Present || status.RemoteRef != "2001:db8::25" {
		t.Fatalf("IPv6 add: %+v %v", status, err)
	}
	m.Claimed, m.RemoteRef = true, status.RemoteRef
	got, err := h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Present || got.Owner != waf.OwnerOurs || got.Evidence != waf.EvidenceMembership {
		t.Fatalf("IPv6 status: %+v %v", got, err)
	}
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Absent || removed.Evidence != waf.EvidenceRemoval || !removed.CheckedAt.Equal(start) {
		t.Fatalf("IPv6 removal: %+v %v", removed, err)
	}
	if len(h.fake.Values(zoneID, groupID)) != 0 {
		t.Fatal("IPv6 entry stayed in the group")
	}
	requests := h.fake.Requests()
	sameJSON(t, requests[len(requests)-2].Body, `{"ZoneId":"`+zoneID+`","Mode":"remove","IPGroup":{"GroupId":38300,"Name":"`+groupName+`","Content":["2001:db8::25"]}}`)
	mapped := member("::ffff:192.0.2.77")
	status, err = h.conn.Add(context.Background(), mapped)
	if err != nil || status.RemoteRef != "192.0.2.77" {
		t.Fatalf("mapped address must be written as bare IPv4: %+v %v", status, err)
	}
}

func TestStatusReadsMembership(t *testing.T) {
	h := setup(t)
	m := member("192.0.2.25")
	got, err := h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Absent || got.Owner != waf.OwnerUnknown {
		t.Fatalf("status on an empty group: %+v %v", got, err)
	}
	h.fake.SeedEntry(zoneID, groupID, "192.0.2.25/32")
	got, err = h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Present || got.Owner != waf.OwnerUnknown || got.RemoteRef != "192.0.2.25/32" {
		t.Fatalf("an entry without a claim must have unknown ownership: %+v %v", got, err)
	}
	if h.fake.Writes() != 0 {
		t.Fatal("status query wrote")
	}
}

func TestLostResponseIsUnknownAndRetryIsSafe(t *testing.T) {
	h := setup(t)
	h.fake.DropNextWrite()
	m := member("192.0.2.25")
	_, err := h.conn.Add(context.Background(), m)
	wantKind(t, err, waf.Unknown, "RESPONSE_LOST")
	if h.fake.Writes() != 1 {
		t.Fatal("the write should have been applied at the provider")
	}
	m.Claimed = true
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerOurs || status.RemoteRef != "192.0.2.25" {
		t.Fatalf("retry must recognize our entry: %+v %v", status, err)
	}
	if h.fake.Writes() != 1 {
		t.Fatal("retry wrote a second time")
	}
}

func TestUnreachableProviderIsTemporary(t *testing.T) {
	h := setup(t)
	h.server.Close()
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Temporary, "")
	report, err := h.conn.Test(context.Background(), scope())
	if err != nil || report.Reachable || report.ScopeOK {
		t.Fatalf("unreachable provider report: %+v %v", report, err)
	}
}

func TestCustomerEntriesAreNeverClaimedOrRemoved(t *testing.T) {
	for name, seeded := range map[string]string{"exact entry": "192.0.2.25", "exact entry with mask": "192.0.2.25/32", "wide range": "192.0.2.0/24"} {
		h := setup(t)
		h.fake.SeedEntry(zoneID, groupID, seeded)
		m := member("192.0.2.25")
		status, err := h.conn.Add(context.Background(), m)
		if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerForeign {
			t.Fatalf("%s: customer entry was claimed: %+v %v", name, status, err)
		}
		removed, err := h.conn.Remove(context.Background(), m)
		if err != nil || removed.Presence != waf.Present || removed.Owner != waf.OwnerForeign {
			t.Fatalf("%s: removal without a claim: %+v %v", name, removed, err)
		}
		if h.fake.Writes() != 0 || !reflect.DeepEqual(h.fake.Values(zoneID, groupID), []string{seeded}) {
			t.Fatalf("%s: customer entry was touched: %v", name, h.fake.Values(zoneID, groupID))
		}
	}
	h := setup(t)
	h.fake.SeedEntry(zoneID, groupID, "2001:db8::/32")
	m := member("2001:db8::25")
	m.Claimed = true
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Present || removed.Owner != waf.OwnerForeign || h.fake.Writes() != 0 {
		t.Fatalf("a wide IPv6 range must not be removed even when claimed: %+v %v", removed, err)
	}
}

func TestRemoveDeletesOnlyOwnEntryAndKeepsOrder(t *testing.T) {
	h := setup(t)
	h.fake.SeedEntry(zoneID, groupID, "203.0.113.9")
	h.fake.SeedEntry(zoneID, groupID, "198.51.100.0/24")
	m := member("192.0.2.25")
	status, err := h.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	h.fake.SeedEntry(zoneID, groupID, "203.0.113.10")
	m.Claimed, m.RemoteRef = true, status.RemoteRef
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Absent || removed.Evidence != waf.EvidenceRemoval {
		t.Fatalf("removal: %+v %v", removed, err)
	}
	if !reflect.DeepEqual(h.fake.Values(zoneID, groupID), []string{"203.0.113.9", "198.51.100.0/24", "203.0.113.10"}) {
		t.Fatalf("customer entries changed: %v", h.fake.Values(zoneID, groupID))
	}
	writes := h.fake.Writes()
	again, err := h.conn.Remove(context.Background(), m)
	if err != nil || again.Presence != waf.Absent || again.Evidence != waf.EvidenceRemoval || h.fake.Writes() != writes {
		t.Fatalf("repeated removal must not write: %+v %v", again, err)
	}
	for _, request := range h.fake.Requests() {
		if strings.Contains(string(request.Body), `"update"`) {
			t.Fatal("shared group was written in update mode")
		}
	}
}

func TestSlowPropagationIsPendingUntilVisible(t *testing.T) {
	h := setup(t)
	h.fake.DelayVisibility(2)
	m := member("192.0.2.25")
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Pending || status.Evidence != waf.EvidenceAccepted || !strings.HasPrefix(status.Operation, "append:") || status.Owner != waf.OwnerOurs {
		t.Fatalf("an invisible write must count as pending: %+v %v", status, err)
	}
	m.Claimed, m.Pending = true, status.Operation
	got, err := h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Pending || got.Operation != status.Operation {
		t.Fatalf("status while propagation is in progress: %+v %v", got, err)
	}
	got, err = h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Present || got.Owner != waf.OwnerOurs || got.Evidence != waf.EvidenceMembership {
		t.Fatalf("status once propagation finishes: %+v %v", got, err)
	}
	m.Pending = ""
	h.fake.DelayVisibility(1)
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Pending || !strings.HasPrefix(removed.Operation, "remove:") || removed.Evidence != waf.EvidenceAccepted {
		t.Fatalf("an invisible removal must count as pending: %+v %v", removed, err)
	}
	m.Pending = removed.Operation
	got, err = h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Absent {
		t.Fatalf("status once the removal has propagated: %+v %v", got, err)
	}
}

func TestRateLimitCarriesRetryAfter(t *testing.T) {
	h := setup(t)
	h.fake.FailNext(http.StatusTooManyRequests, "7")
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.RateLimited, "RATE_LIMITED")
	var failure *waf.Error
	if !errors.As(err, &failure) || failure.RetryAfter != 7*time.Second {
		t.Fatalf("retry delay was not carried: %+v", failure)
	}
	h.fake.FailNextCode("RequestLimitExceeded.UinLimitExceeded")
	_, err = h.conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.RateLimited, "RATE_LIMITED")
	h.fake.FailNext(http.StatusServiceUnavailable, "")
	_, err = h.conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	h.fake.FailNextCode("InternalError.ProxyServer")
	_, err = h.conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	if h.fake.Writes() != 0 {
		t.Fatal("wrote during an error")
	}
}

func TestConcurrentModificationIsConflict(t *testing.T) {
	h := setup(t)
	h.fake.FailNextCode("ResourceInUse")
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Conflict, "RESOURCE_BUSY")
	h.fake.SetInlineLimit(2)
	h.fake.SetPageLimit(2)
	for _, value := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"} {
		h.fake.SeedEntry(zoneID, groupID, value)
	}
	h.fake.ShrinkTotalWhilePaging()
	_, err = h.conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Conflict, "LIST_CHANGED_DURING_READ")
}

func TestQuotaExceededIsRejected(t *testing.T) {
	h := setup(t)
	h.fake.SeedEntry(zoneID, groupID, "203.0.113.1")
	h.fake.SetQuota(1)
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	if !reflect.DeepEqual(h.fake.Values(zoneID, groupID), []string{"203.0.113.1"}) {
		t.Fatal("group changed on quota overrun")
	}
}

func TestRevokedAndWrongKeyAreAuthErrors(t *testing.T) {
	h := setup(t)
	h.vault[ref] = []byte(`{"secret_id":"` + secretID + `","secret_key":"wrong-key-EXAMPLEKEY-0000000000"}`)
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	h.vault[ref] = []byte(`{"secret_id":"` + secretID + `","secret_key":"` + secretKey + `"}`)
	h.fake.Revoke(secretID)
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	report, err := h.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || report.Authorized || report.ScopeOK {
		t.Fatalf("revoked key report: %+v %v", report, err)
	}
	h.fake.AddCredential(secretID, secretKey)
	h.fake.FailNextCode("UnauthorizedOperation.CamUnauthorized")
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "PERMISSION_DENIED")
	if h.fake.Writes() != 0 {
		t.Fatal("unauthorized call wrote")
	}
}

func TestSkewedClockSignatureIsAuthError(t *testing.T) {
	h := setup(t)
	h.clock.Advance(11 * time.Minute)
	m := member("192.0.2.25")
	m.ExpiresAt = m.ExpiresAt.Add(time.Hour)
	_, err := h.conn.Add(context.Background(), m)
	wantKind(t, err, waf.Auth, "SIGNATURE_EXPIRED")
	h.clock.Advance(-22 * time.Minute)
	_, err = h.conn.Status(context.Background(), m)
	wantKind(t, err, waf.Auth, "SIGNATURE_EXPIRED")
}

func TestLargeGroupIsReadThroughEveryPage(t *testing.T) {
	h := setup(t)
	h.fake.SetInlineLimit(3)
	h.fake.SetPageLimit(3)
	for i := range 7 {
		h.fake.SeedEntry(zoneID, groupID, "203.0.113."+strconv.Itoa(i+1))
	}
	h.fake.SeedEntry(zoneID, groupID, "192.0.2.25")
	m := member("192.0.2.25")
	got, err := h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Present {
		t.Fatalf("the entry on the last page must be found: %+v %v", got, err)
	}
	actions := []string{}
	for _, request := range h.fake.Requests() {
		actions = append(actions, request.Action)
	}
	if !reflect.DeepEqual(actions, []string{"DescribeSecurityIPGroup", "DescribeSecurityIPGroupContent", "DescribeSecurityIPGroupContent", "DescribeSecurityIPGroupContent"}) {
		t.Fatalf("paged read expected: %v", actions)
	}
	sameJSON(t, h.fake.Requests()[2].Body, `{"ZoneId":"`+zoneID+`","GroupId":38300,"Limit":2000,"Offset":3}`)
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Owner != waf.OwnerForeign || h.fake.Writes() != 0 {
		t.Fatalf("a customer entry on the last page must not be claimed: %+v %v", status, err)
	}
}

func TestMissingPageIsNotAbsence(t *testing.T) {
	h := setup(t)
	h.fake.SetInlineLimit(3)
	h.fake.SetPageLimit(3)
	for i := range 7 {
		h.fake.SeedEntry(zoneID, groupID, "203.0.113."+strconv.Itoa(i+1))
	}
	h.fake.SeedEntry(zoneID, groupID, "192.0.2.25")
	h.fake.BreakPage(3)
	m := member("192.0.2.25")
	_, err := h.conn.Status(context.Background(), m)
	wantKind(t, err, waf.Temporary, "PARTIAL_READ")
	_, err = h.conn.Add(context.Background(), m)
	wantKind(t, err, waf.Temporary, "PARTIAL_READ")
	m.Claimed = true
	_, err = h.conn.Remove(context.Background(), m)
	wantKind(t, err, waf.Temporary, "PARTIAL_READ")
	if h.fake.Writes() != 0 {
		t.Fatal("wrote with a missing page")
	}
}

func TestScopeMismatchIsRejectedWithoutNetwork(t *testing.T) {
	h := setup(t)
	m := member("192.0.2.25")
	m.Scope.Path = "/"
	for name, call := range map[string]func() (waf.Status, error){
		"add":    func() (waf.Status, error) { return h.conn.Add(context.Background(), m) },
		"status": func() (waf.Status, error) { return h.conn.Status(context.Background(), m) },
		"remove": func() (waf.Status, error) { return h.conn.Remove(context.Background(), m) },
	} {
		if _, err := call(); waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "SCOPE_MISMATCH" {
			t.Fatalf("%s: wide scope must be rejected: %v", name, err)
		}
	}
	bad := member("192.0.2.25")
	bad.IP = netip.MustParseAddr("127.0.0.1")
	if _, err := h.conn.Add(context.Background(), bad); waf.CodeOf(err) != "MEMBER_INVALID" {
		t.Fatalf("invalid member must be rejected: %v", err)
	}
	if _, err := h.conn.Test(context.Background(), waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/"}); waf.CodeOf(err) != "SCOPE_MISMATCH" {
		t.Fatalf("probe with another scope must be rejected: %v", err)
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("scope rejection reached the network")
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
	report, err := h.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || !report.Authorized || !report.ScopeOK || len(report.ScopeIssues) != 0 || !report.CheckedAt.Equal(start) || len(report.Granted) == 0 || len(report.Missing) != 0 {
		t.Fatalf("report with correct binding: %+v %v", report, err)
	}
	if h.fake.Writes() != 0 {
		t.Fatal("probe wrote")
	}
	cases := map[string]struct {
		mutate func(*edgeonefake.Server)
		code   string
	}{
		"monitor action": {func(f *edgeonefake.Server) {
			f.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "r", Condition: condition(), Action: "Monitor", Enabled: "on", RuleType: "PreciseMatchRule"})
		}, "RULE_ACTION_NOT_DENY"},
		"disabled rule": {func(f *edgeonefake.Server) {
			f.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "r", Condition: condition(), Action: "Deny", Enabled: "off", RuleType: "PreciseMatchRule"})
		}, "RULE_DISABLED"},
		"no path limit": {func(f *edgeonefake.Server) {
			f.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "r", Condition: strings.Replace(condition(), " and ${http.request.uri.path} in ['/search']", "", 1), Action: "Deny", Enabled: "on", RuleType: "PreciseMatchRule"})
		}, "RULE_SCOPE_MISMATCH"},
		"another path": {func(f *edgeonefake.Server) {
			f.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "r", Condition: strings.Replace(condition(), "'/search'", "'/search','/login'", 1), Action: "Deny", Enabled: "on", RuleType: "PreciseMatchRule"})
		}, "RULE_SCOPE_MISMATCH"},
		"or condition": {func(f *edgeonefake.Server) {
			f.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "r", Condition: condition() + " or ${http.request.ip.asn} in ['132203']", Action: "Deny", Enabled: "on", RuleType: "PreciseMatchRule"})
		}, "RULE_SCOPE_MISMATCH"},
		"IP block": {func(f *edgeonefake.Server) {
			f.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "r", Condition: condition(), Action: "Deny", BlockIP: true, Enabled: "on", RuleType: "PreciseMatchRule"})
		}, "RULE_BLOCKS_WHOLE_IP"},
		"basic rule": {func(f *edgeonefake.Server) {
			f.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "r", Condition: condition(), Action: "Deny", Enabled: "on", RuleType: "BasicAccessRule"})
		}, "RULE_TYPE_NOT_ROUTE_SCOPED"},
		"no rule": {func(f *edgeonefake.Server) { f.RemoveRule(zoneID, ruleID) }, "RULE_NOT_BOUND"},
		"second rule": {func(f *edgeonefake.Server) {
			f.SetRule(zoneID, edgeonefake.Rule{ID: "777", Name: "broad", Condition: "${http.request.ip} in ${security.ip_group['38300'@'" + zoneID + "']}", Action: "Deny", Enabled: "on", RuleType: "PreciseMatchRule"})
		}, "LIST_SHARED_WITH_OTHER_RULES"},
		"DDoS reference": {func(f *edgeonefake.Server) {
			f.AddReference(zoneID, groupID, edgeonefake.Reference{EntityType: "DDoS.L4Proxy", EntityID: "sid-1", SubEntityType: "DDoS.L4Proxy.IpAccessControl", SubEntityName: "block"})
		}, "LIST_SHARED_WITH_OTHER_RULES"},
		"no group": {func(f *edgeonefake.Server) { f.SeedGroup(zoneID, 1, "x") }, ""},
	}
	for name, c := range cases {
		h := setup(t)
		c.mutate(h.fake)
		report, err := h.conn.Test(context.Background(), scope())
		if name == "no group" {
			if err != nil || !report.ScopeOK {
				t.Fatalf("%s: an unrelated group must not break the scope: %+v %v", name, report, err)
			}
			continue
		}
		if err != nil || report.ScopeOK || !strings.Contains(issues(report), c.code) {
			t.Fatalf("%s: expected %s, got %q (%v)", name, c.code, issues(report), err)
		}
	}
	h = setup(t)
	missing := config()
	missing.Settings = settings()
	missing.Settings["ip_group_id"] = "999"
	conn, _ := edgeone.New(missing, h.deps)
	report, err = conn.Test(context.Background(), scope())
	if err != nil || report.ScopeOK || !strings.Contains(issues(report), "IP_GROUP_NOT_FOUND") {
		t.Fatalf("missing group report: %+v %v", report, err)
	}
	_, err = conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "IP_GROUP_NOT_FOUND")
}

func TestHostPolicyRuleIsAcceptedOnlyForTheSameHost(t *testing.T) {
	h := setup(t)
	hostCondition := strings.Replace(condition(), " and ${http.request.host} in ['shop.example.com']", "", 1)
	h.fake.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "r", Condition: hostCondition, Action: "Deny", Enabled: "on", RuleType: "PreciseMatchRule", Entity: "Host", Host: "shop.example.com"})
	report, err := h.conn.Test(context.Background(), scope())
	if err != nil || !report.ScopeOK {
		t.Fatalf("a rule in the hostname policy must be accepted: %+v %v", report, err)
	}
	h.fake.SetRule(zoneID, edgeonefake.Rule{ID: ruleID, Name: "r", Condition: hostCondition, Action: "Deny", Enabled: "on", RuleType: "PreciseMatchRule", Entity: "Host", Host: "other.example.com"})
	report, err = h.conn.Test(context.Background(), scope())
	if err != nil || report.ScopeOK {
		t.Fatalf("another hostname's policy must not be accepted: %+v %v", report, err)
	}
}

func TestPreviewMasksSecretsAndStaysOffline(t *testing.T) {
	h := setup(t)
	m := member("192.0.2.25")
	for operation, want := range map[string][]string{
		waf.OpAdd:    {"DescribeSecurityIPGroup", "ModifySecurityIPGroup", "DescribeSecurityIPGroup"},
		waf.OpStatus: {"DescribeSecurityIPGroup"},
		waf.OpRemove: {"DescribeSecurityIPGroup", "ModifySecurityIPGroup", "DescribeSecurityIPGroup"},
	} {
		steps, err := h.conn.Preview(operation, m)
		if err != nil || len(steps) != len(want) {
			t.Fatalf("%s preview: %d steps %v", operation, len(steps), err)
		}
		for i, step := range steps {
			if step.Method != http.MethodPost || step.URL != h.server.URL+"/" || step.Headers["X-TC-Action"] != want[i] || step.Headers["Authorization"] != "TC3-HMAC-SHA256 [REDACTED]" || step.Operation != operation {
				t.Fatalf("unexpected %s preview step: %+v", operation, step)
			}
			encoded, _ := json.Marshal(step)
			if strings.Contains(string(encoded), secretKey) || strings.Contains(string(encoded), secretID) {
				t.Fatal("preview carries a secret value")
			}
		}
	}
	steps, _ := h.conn.Preview(waf.OpAdd, m)
	encoded, _ := json.Marshal(steps[1].Body)
	if !strings.Contains(string(encoded), `"Mode":"append"`) || !strings.Contains(string(encoded), `"192.0.2.25"`) || !strings.Contains(string(encoded), "2027-02-03T10:10:00Z") {
		t.Fatalf("unexpected add preview body: %s", encoded)
	}
	if _, err := h.conn.Preview("purge", m); err == nil {
		t.Fatal("unknown operation was previewed")
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("preview reached the network")
	}
	production, err := edgeone.New(config(), waf.Deps{HTTP: h.deps.HTTP, Secrets: vault{}, Now: h.clock.Now, Owner: owner})
	if err != nil {
		t.Fatal(err)
	}
	steps, err = production.Preview(waf.OpStatus, m)
	if err != nil || steps[0].URL != "https://teo.tencentcloudapi.com/" {
		t.Fatalf("official root expected: %+v %v", steps, err)
	}
}

func TestExpiredMemberIsNotWritten(t *testing.T) {
	h := setup(t)
	h.clock.Advance(4 * time.Minute)
	m := member("192.0.2.25")
	m.ExpiresAt = start.Add(3 * time.Minute)
	_, err := h.conn.Add(context.Background(), m)
	wantKind(t, err, waf.Rejected, "MEMBER_EXPIRED")
	if len(h.fake.Requests()) != 0 {
		t.Fatal("network was reached for an expired member")
	}
}

func TestFakeWorksBehindPrefix(t *testing.T) {
	fake := edgeonefake.New(func() time.Time { return start }, edgeonefake.WithPrefix("/sim/edgeone"))
	fake.AddCredential(secretID, secretKey)
	fake.SeedGroup(zoneID, groupID, groupName)
	mux := http.NewServeMux()
	mux.Handle("/sim/edgeone/", fake.Handler())
	server := httptest.NewServer(mux)
	defer server.Close()
	deps := waf.Deps{HTTP: server.Client(), Secrets: vault{ref: []byte(`{"secret_id":"` + secretID + `","secret_key":"` + secretKey + `"}`)}, Now: func() time.Time { return start }, Endpoint: server.URL + "/sim/edgeone", Owner: owner}
	conn, err := edgeone.New(config(), deps)
	if err != nil {
		t.Fatal(err)
	}
	status, err := conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil || status.Presence != waf.Present {
		t.Fatalf("add on prefixed server: %+v %v", status, err)
	}
}
