package ociwaf_test

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/ociwaf"
	"wafcore/internal/waf/providers/ociwaf/ociwaffake"
)

const (
	region      = "eu-frankfurt-1"
	compartment = "ocid1.compartment.oc1..aaaaaaaawafvoxdemocompartment0000000000000000000000000001"
	otherComp   = "ocid1.compartment.oc1..aaaaaaaawafvoxothercompartment000000000000000000000000002"
	listID      = "ocid1.webappfirewallnetworkaddresslist.oc1.eu-frankfurt-1.amaaaaaawafvoxlist000000000000000000000000000000000001"
	policyID    = "ocid1.webappfirewallpolicy.oc1.eu-frankfurt-1.amaaaaaawafvoxpolicy0000000000000000000000000000000001"
	tenancy     = "ocid1.tenancy.oc1..aaaaaaaawafvoxtenancy00000000000000000000000000000000001"
	user        = "ocid1.user.oc1..aaaaaaaawafvoxuser00000000000000000000000000000000000001"
	owner       = "wafvox:demo/test"
	ref         = "agent://secret/oci-demo"
	listPath    = "/20210930/networkAddressLists/" + listID
)

var (
	start = time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)

	keyOnce   sync.Once
	goodKey   []byte
	wrongKey  []byte
	goodKeyID string
	goodPub   *rsa.PublicKey
)

func keys(t *testing.T) {
	t.Helper()
	keyOnce.Do(func() {
		scratch := ociwaffake.New(func() time.Time { return start })
		goodKey = scratch.Principal(tenancy, user)
		var good, other map[string]string
		if err := json.Unmarshal(goodKey, &good); err != nil {
			panic(err)
		}
		block, _ := pem.Decode([]byte(good["private_key_pem"]))
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			panic(err)
		}
		goodPub = &parsed.(*rsa.PrivateKey).PublicKey
		goodKeyID = tenancy + "/" + user + "/" + good["fingerprint"]
		if err := json.Unmarshal(scratch.Principal(tenancy, user), &other); err != nil {
			panic(err)
		}
		other["fingerprint"] = good["fingerprint"]
		wrongKey, _ = json.Marshal(other)
	})
}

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
	return "i_equals(http.request.host, 'shop.example.com') && http.request.method == 'GET' && http.request.url.path == '/search' && address_in_network_address_list(connection.source.address, ['" + listID + "'])"
}

func settings() map[string]string {
	return map[string]string{"region": region, "compartment_id": compartment, "network_address_list_id": listID, "policy_id": policyID, "principal_ref": ref}
}

func config() waf.Config {
	return waf.Config{ID: "oci_demo_search", Version: 1, Provider: "oci_waf", Name: "OCI WAF / test", Mode: waf.ModeDryRun, Scope: scope(), Settings: settings()}
}

func member(ip string) waf.Member {
	return waf.Member{ActionID: "act_01KCA0010099", OperationID: "op_01KCA0010099_add", IP: netip.MustParseAddr(ip), Scope: scope(), ReasonCode: "REPEATED_VERIFIED_HIGH", RequestedAt: start, ExpiresAt: start.Add(10 * time.Minute)}
}

func policy(rules ...ociwaffake.Rule) ociwaffake.Policy {
	if rules == nil {
		rules = []ociwaffake.Rule{{Name: "wafvox-search", ActionName: "block403", Condition: condition()}}
	}
	return ociwaffake.Policy{ID: policyID, Compartment: compartment, State: "ACTIVE", Actions: []ociwaffake.Action{{Name: "block403", Type: "RETURN_HTTP_RESPONSE", Code: 403}, {Name: "allow", Type: "ALLOW"}, {Name: "check", Type: "CHECK"}}, Rules: rules}
}

type harness struct {
	fake   *ociwaffake.Server
	server *httptest.Server
	clock  *clock
	vault  vault
	deps   waf.Deps
	conn   waf.Connector
}

func setup(t *testing.T) *harness {
	t.Helper()
	keys(t)
	h := &harness{clock: &clock{at: start}}
	h.fake = ociwaffake.New(func() time.Time { return start })
	h.fake.AddKey(goodKeyID, goodPub)
	h.fake.SeedList(listID, compartment)
	h.fake.SetPolicy(policy())
	h.fake.AttachFirewall(policyID, compartment, "ACTIVE")
	h.server = httptest.NewServer(h.fake.Handler())
	t.Cleanup(h.server.Close)
	h.vault = vault{ref: goodKey}
	h.deps = waf.Deps{HTTP: h.server.Client(), Secrets: h.vault, Now: h.clock.Now, Endpoint: h.server.URL, Owner: owner}
	conn, err := ociwaf.New(config(), h.deps)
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
	for _, secret := range []string{"PRIVATE KEY", "MII", tenancy, user} {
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
	if opened.Provider() != "oci_waf" || opened.Account() != "oci_waf:"+region+":"+listID {
		t.Fatalf("identity or queue lane is wrong: %s %s", opened.Provider(), opened.Account())
	}
	caps := opened.Capabilities()
	if !caps.Block || !caps.Remove || !caps.ReadMembership || !caps.RouteScope || !caps.IPv4 || !caps.IPv6 || caps.ProviderExpiry || !caps.LocalExpiry || caps.NotifyOnly || caps.PublishList {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if len(caps.Permissions) == 0 || len(caps.Limits) == 0 {
		t.Fatal("permissions and limits must not be empty")
	}
	if _, err := opened.Members(context.Background()); waf.KindOf(err) != waf.Unsupported || waf.CodeOf(err) != "MEMBER_LISTING_NOT_SUPPORTED" {
		t.Fatalf("member listing must not be supported: %v", err)
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("setup must not touch the network")
	}
}

func TestSettingsValidation(t *testing.T) {
	h := setup(t)
	bad := map[string]func(map[string]string){
		"missing key":    func(s map[string]string) { delete(s, "policy_id") },
		"extra key":      func(s map[string]string) { s["tenancy"] = tenancy },
		"region":         func(s map[string]string) { s["region"] = "eu-frankfurt-1.evil.example" },
		"compartment id": func(s map[string]string) { s["compartment_id"] = "compartment-1" },
		"list id":        func(s map[string]string) { s["network_address_list_id"] = policyID },
		"policy id":      func(s map[string]string) { s["policy_id"] = listID },
		"plain key":      func(s map[string]string) { s["principal_ref"] = "-----BEGIN " + "PRIVATE KEY-----" },
	}
	for name, mutate := range bad {
		cfg := config()
		cfg.Settings = settings()
		mutate(cfg.Settings)
		if _, err := ociwaf.New(cfg, h.deps); err == nil {
			t.Errorf("%s was accepted", name)
		} else {
			clean(t, err)
		}
	}
	empty := h.deps
	empty.Secrets = vault{}
	conn, err := ociwaf.New(config(), empty)
	if err != nil {
		t.Fatalf("secret must not be resolved during setup: %v", err)
	}
	_, err = conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "SECRET_UNAVAILABLE")
	for name, secret := range map[string]string{
		"malformed JSON":        `{"tenancy":`,
		"malformed key":         `{"tenancy":"` + tenancy + `","user":"` + user + `","fingerprint":"aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99","private_key_pem":"-----BEGIN ` + `PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}`,
		"malformed fingerprint": strings.Replace(string(goodKey), `"fingerprint":"`, `"fingerprint":"zz`, 1),
		"malformed tenancy":     strings.Replace(string(goodKey), "ocid1.tenancy", "ocid1.bucket", 1),
	} {
		broken := h.deps
		broken.Secrets = vault{ref: []byte(secret)}
		conn, _ = ociwaf.New(config(), broken)
		_, err = conn.Status(context.Background(), member("192.0.2.25"))
		if waf.KindOf(err) != waf.Auth || waf.CodeOf(err) != "SECRET_INVALID" {
			t.Errorf("%s: expected SECRET_INVALID: %v", name, err)
		}
		clean(t, err)
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("network was reached with an invalid secret")
	}
}

func TestAddSendsExactSignedRequests(t *testing.T) {
	h := setup(t)
	h.fake.SeedAddress(listID, "198.51.100.0/24")
	h.fake.SeedAddress(listID, "203.0.113.9")
	before := h.fake.ETag(listID)
	status, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	if status.Presence != waf.Present || status.Owner != waf.OwnerOurs || status.Evidence != waf.EvidenceMembership || status.RemoteRef != "192.0.2.25/32" || !status.CheckedAt.Equal(start) || !status.ProviderExpiry.IsZero() {
		t.Fatalf("unexpected add result: %+v", status)
	}
	requests := h.fake.Requests()
	if len(requests) != 4 {
		t.Fatalf("expected four calls, got %d", len(requests))
	}
	date := start.Format(http.TimeFormat)
	read := regexp.MustCompile(`^Signature version="1",keyId="` + regexp.QuoteMeta(goodKeyID) + `",algorithm="rsa-sha256",headers="\(request-target\) host date",signature="[A-Za-z0-9+/]+=*"$`)
	write := regexp.MustCompile(`^Signature version="1",keyId="` + regexp.QuoteMeta(goodKeyID) + `",algorithm="rsa-sha256",headers="\(request-target\) host date x-content-sha256 content-type content-length",signature="[A-Za-z0-9+/]+=*"$`)
	if requests[0].Method != http.MethodGet || requests[0].Path != listPath || requests[0].Header.Get("Date") != date || !read.MatchString(requests[0].Header.Get("Authorization")) || len(requests[0].Body) != 0 {
		t.Fatalf("unexpected read call: %s %s %v", requests[0].Method, requests[0].Path, requests[0].Header)
	}
	put := requests[1]
	sum := sha256.Sum256(put.Body)
	if put.Method != http.MethodPut || put.Path != listPath || put.Header.Get("If-Match") != before || put.Header.Get("Content-Type") != "application/json" || put.Header.Get("X-Content-Sha256") != base64.StdEncoding.EncodeToString(sum[:]) || put.Header.Get("Date") != date || !write.MatchString(put.Header.Get("Authorization")) {
		t.Fatalf("unexpected write call: %s %s %v", put.Method, put.Path, put.Header)
	}
	sameJSON(t, put.Body, `{"type":"ADDRESSES","addresses":["198.51.100.0/24","203.0.113.9","192.0.2.25/32"]}`)
	if requests[2].Method != http.MethodGet || !strings.HasPrefix(requests[2].Path, "/20210930/workRequests/ocid1.webappfirewallworkrequest.") {
		t.Fatalf("work request was not polled: %s %s", requests[2].Method, requests[2].Path)
	}
	if requests[3].Method != http.MethodGet || requests[3].Path != listPath {
		t.Fatalf("no verification read: %s %s", requests[3].Method, requests[3].Path)
	}
	if !reflect.DeepEqual(h.fake.Addresses(listID), []string{"198.51.100.0/24", "203.0.113.9", "192.0.2.25/32"}) {
		t.Fatalf("unexpected list: %v", h.fake.Addresses(listID))
	}
}

func TestAddStatusRemoveIPv6(t *testing.T) {
	h := setup(t)
	h.fake.SeedAddress(listID, "2001:db8:ffff::/48")
	m := member("2001:db8::25")
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Present || status.RemoteRef != "2001:db8::25/128" {
		t.Fatalf("IPv6 add: %+v %v", status, err)
	}
	unclaimed, err := h.conn.Status(context.Background(), m)
	if err != nil || unclaimed.Presence != waf.Present || unclaimed.Owner != waf.OwnerUnknown {
		t.Fatalf("a status without a claim must have unknown ownership: %+v %v", unclaimed, err)
	}
	m.Claimed, m.RemoteRef = true, status.RemoteRef
	got, err := h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Present || got.Owner != waf.OwnerOurs || got.Evidence != waf.EvidenceMembership {
		t.Fatalf("IPv6 status: %+v %v", got, err)
	}
	before := h.fake.ETag(listID)
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Absent || removed.Evidence != waf.EvidenceRemoval || !removed.CheckedAt.Equal(start) {
		t.Fatalf("IPv6 removal: %+v %v", removed, err)
	}
	if !reflect.DeepEqual(h.fake.Addresses(listID), []string{"2001:db8:ffff::/48"}) {
		t.Fatalf("customer range must be kept: %v", h.fake.Addresses(listID))
	}
	requests := h.fake.Requests()
	put := requests[len(requests)-3]
	if put.Method != http.MethodPut || put.Header.Get("If-Match") != before {
		t.Fatalf("removal must be written conditionally: %s %v", put.Method, put.Header)
	}
	sameJSON(t, put.Body, `{"type":"ADDRESSES","addresses":["2001:db8:ffff::/48"]}`)
	writes := h.fake.Writes()
	again, err := h.conn.Remove(context.Background(), m)
	if err != nil || again.Presence != waf.Absent || again.Evidence != waf.EvidenceRemoval || h.fake.Writes() != writes {
		t.Fatalf("repeated removal must not write: %+v %v", again, err)
	}
}

func TestWorkRequestIsPolledUntilActive(t *testing.T) {
	h := setup(t)
	h.fake.DelayWork(2)
	m := member("192.0.2.25")
	status, err := h.conn.Add(context.Background(), m)
	if err != nil || status.Presence != waf.Pending || status.Evidence != waf.EvidenceAccepted || !strings.HasPrefix(status.Operation, "ocid1.webappfirewallworkrequest.") || status.Owner != waf.OwnerOurs {
		t.Fatalf("add must be pending while the work request is in progress: %+v %v", status, err)
	}
	m.Claimed, m.RemoteRef, m.Pending = true, status.RemoteRef, status.Operation
	got, err := h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Pending || got.Operation != status.Operation {
		t.Fatalf("status while the work request is in progress: %+v %v", got, err)
	}
	got, err = h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Present || got.Owner != waf.OwnerOurs || got.Evidence != waf.EvidenceMembership {
		t.Fatalf("status once the work request finishes: %+v %v", got, err)
	}
	h.fake.DelayWork(5)
	m.Pending = ""
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Pending || removed.Evidence != waf.EvidenceAccepted || removed.Operation == "" {
		t.Fatalf("removal must be pending while the work request is in progress: %+v %v", removed, err)
	}
	restarted, err := h.conn.Status(context.Background(), m)
	if err != nil || restarted.Presence != waf.Pending {
		t.Fatalf("UPDATING state must count as pending when there is no operation ID: %+v %v", restarted, err)
	}
	busy, err := h.conn.Add(context.Background(), member("192.0.2.99"))
	if busy.Presence != "" {
		t.Fatalf("must not write to a list that is updating: %+v", busy)
	}
	wantKind(t, err, waf.Conflict, "LIST_BUSY")
	h.fake.CompleteWork()
	got, err = h.conn.Status(context.Background(), m)
	if err != nil || got.Presence != waf.Absent {
		t.Fatalf("status once the removal finishes: %+v %v", got, err)
	}
}

func TestFailedWorkRequestIsRetryable(t *testing.T) {
	h := setup(t)
	h.fake.FailNextWork()
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Temporary, "WORK_REQUEST_FAILED")
	status, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil || status.Presence != waf.Present || h.fake.Writes() != 1 {
		t.Fatalf("retry after failed work: %+v %v", status, err)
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
	if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerOurs || status.RemoteRef != "192.0.2.25/32" || h.fake.Writes() != 1 {
		t.Fatalf("retry must recognize our entry and not write: %+v %v", status, err)
	}
	h.server.Close()
	_, err = h.conn.Add(context.Background(), member("192.0.2.26"))
	wantKind(t, err, waf.Temporary, "")
}

func TestStaleETagIsConflictAndNothingIsLost(t *testing.T) {
	h := setup(t)
	h.fake.SeedAddress(listID, "203.0.113.9")
	h.fake.ForceConflict()
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Conflict, "VERSION_CONFLICT")
	if h.fake.Writes() != 0 || !reflect.DeepEqual(h.fake.Addresses(listID), []string{"203.0.113.9"}) {
		t.Fatalf("list changed on conflict: %v", h.fake.Addresses(listID))
	}
	status, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil || status.Presence != waf.Present {
		t.Fatalf("rerun must succeed: %+v %v", status, err)
	}
	m := member("192.0.2.25")
	m.Claimed = true
	h.fake.ForceConflict()
	_, err = h.conn.Remove(context.Background(), m)
	wantKind(t, err, waf.Conflict, "VERSION_CONFLICT")
	if !reflect.DeepEqual(h.fake.Addresses(listID), []string{"203.0.113.9", "192.0.2.25/32"}) {
		t.Fatalf("conflicting removal changed the list: %v", h.fake.Addresses(listID))
	}
}

func TestRateLimitQuotaAndOutage(t *testing.T) {
	h := setup(t)
	h.fake.FailNext(http.StatusTooManyRequests, "12")
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.RateLimited, "RATE_LIMITED")
	var failure *waf.Error
	if !errors.As(err, &failure) || failure.RetryAfter != 12*time.Second {
		t.Fatalf("retry delay was not carried: %+v", failure)
	}
	h.fake.FailNext(http.StatusServiceUnavailable, "")
	_, err = h.conn.Status(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	h.fake.SeedAddress(listID, "203.0.113.1")
	h.fake.SetQuota(1)
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	if !reflect.DeepEqual(h.fake.Addresses(listID), []string{"203.0.113.1"}) {
		t.Fatal("list changed on quota overrun")
	}
}

func TestRevokedWrongKeyAndSkewAreAuthErrors(t *testing.T) {
	h := setup(t)
	h.vault[ref] = wrongKey
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	h.vault[ref] = goodKey
	h.fake.Revoke(goodKeyID)
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	report, err := h.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || report.Authorized || report.ScopeOK {
		t.Fatalf("revoked key report: %+v %v", report, err)
	}
	h.fake.AddKey(goodKeyID, goodPub)
	h.clock.Advance(6 * time.Minute)
	m := member("192.0.2.25")
	m.ExpiresAt = m.ExpiresAt.Add(time.Hour)
	_, err = h.conn.Add(context.Background(), m)
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	h.clock.Advance(-12 * time.Minute)
	_, err = h.conn.Status(context.Background(), m)
	wantKind(t, err, waf.Auth, "AUTH_REJECTED")
	if h.fake.Writes() != 0 {
		t.Fatal("wrote on a credential error")
	}
}

func TestCustomerEntriesAreNeverClaimedOrRemoved(t *testing.T) {
	for name, seeded := range map[string]string{"exact entry": "192.0.2.25/32", "entry without mask": "192.0.2.25", "wide range": "192.0.2.0/24"} {
		h := setup(t)
		h.fake.SeedAddress(listID, seeded)
		m := member("192.0.2.25")
		status, err := h.conn.Add(context.Background(), m)
		if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerForeign {
			t.Fatalf("%s: customer entry was claimed: %+v %v", name, status, err)
		}
		removed, err := h.conn.Remove(context.Background(), m)
		if err != nil || removed.Presence != waf.Present || removed.Owner != waf.OwnerForeign {
			t.Fatalf("%s: removal without a claim: %+v %v", name, removed, err)
		}
		if h.fake.Writes() != 0 || !reflect.DeepEqual(h.fake.Addresses(listID), []string{seeded}) {
			t.Fatalf("%s: customer entry was touched: %v", name, h.fake.Addresses(listID))
		}
	}
	h := setup(t)
	h.fake.SeedAddress(listID, "2001:db8::/32")
	m := member("2001:db8::25")
	m.Claimed = true
	removed, err := h.conn.Remove(context.Background(), m)
	if err != nil || removed.Presence != waf.Present || removed.Owner != waf.OwnerForeign || h.fake.Writes() != 0 {
		t.Fatalf("a wide range must not be removed even when claimed: %+v %v", removed, err)
	}
}

func TestScopeAndCompartmentRejection(t *testing.T) {
	h := setup(t)
	m := member("192.0.2.25")
	m.Scope.Method = "POST"
	if _, err := h.conn.Add(context.Background(), m); waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "SCOPE_MISMATCH" {
		t.Fatalf("another scope must be rejected: %v", err)
	}
	if _, err := h.conn.Remove(context.Background(), m); waf.CodeOf(err) != "SCOPE_MISMATCH" {
		t.Fatalf("removal with another scope must be rejected: %v", err)
	}
	if _, err := h.conn.Test(context.Background(), m.Scope); waf.CodeOf(err) != "SCOPE_MISMATCH" {
		t.Fatalf("probe with another scope must be rejected: %v", err)
	}
	bad := member("192.0.2.25")
	bad.ActionID = "short"
	if _, err := h.conn.Add(context.Background(), bad); waf.CodeOf(err) != "MEMBER_INVALID" {
		t.Fatalf("invalid member must be rejected: %v", err)
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("scope rejection reached the network")
	}
	h.fake.SeedList(listID, otherComp)
	_, err := h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "COMPARTMENT_MISMATCH")
	h.fake.SeedList(listID, compartment)
	h.fake.SetListType(listID, "VCN_ADDRESSES")
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "LIST_TYPE_UNSUPPORTED")
	h.fake.SeedList(listID, compartment)
	h.fake.SetListState(listID, "DELETED")
	_, err = h.conn.Add(context.Background(), member("192.0.2.25"))
	wantKind(t, err, waf.Rejected, "LIST_NOT_ACTIVE")
	if h.fake.Writes() != 0 {
		t.Fatal("wrote to a rejected list")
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
	for i := range 3 {
		h.fake.SetPolicy(ociwaffake.Policy{ID: policyID + "x" + strconv.Itoa(i), Compartment: compartment, State: "ACTIVE", Rules: []ociwaffake.Rule{{Name: "other", ActionName: "allow", Condition: "http.request.method == 'POST'"}}})
	}
	h.fake.SetPageSize(2)
	report, err := h.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || !report.Authorized || !report.ScopeOK || len(report.ScopeIssues) != 0 || !report.CheckedAt.Equal(start) || len(report.Granted) == 0 || len(report.Missing) != 0 {
		t.Fatalf("report with correct binding: %+v %v", report, err)
	}
	paged := false
	for _, request := range h.fake.Requests() {
		if request.Method != http.MethodGet {
			t.Fatalf("probe wrote: %s %s", request.Method, request.Path)
		}
		paged = paged || strings.Contains(request.Path, "page=page-2")
	}
	if !paged {
		t.Fatal("policy list was not paged")
	}
	good := ociwaffake.Rule{Name: "wafvox-search", ActionName: "block403", Condition: condition()}
	cases := map[string]struct {
		mutate func(*ociwaffake.Server)
		code   string
	}{
		"allow action": {func(f *ociwaffake.Server) {
			f.SetPolicy(policy(ociwaffake.Rule{Name: "r", ActionName: "allow", Condition: condition()}))
		}, "RULE_ACTION_NOT_BLOCK"},
		"check action": {func(f *ociwaffake.Server) {
			f.SetPolicy(policy(ociwaffake.Rule{Name: "r", ActionName: "check", Condition: condition()}))
		}, "RULE_ACTION_NOT_BLOCK"},
		"no path limit": {func(f *ociwaffake.Server) {
			f.SetPolicy(policy(ociwaffake.Rule{Name: "r", ActionName: "block403", Condition: strings.Replace(condition(), " && http.request.url.path == '/search'", "", 1)}))
		}, "RULE_SCOPE_MISMATCH"},
		"prefix path": {func(f *ociwaffake.Server) {
			f.SetPolicy(policy(ociwaffake.Rule{Name: "r", ActionName: "block403", Condition: strings.Replace(condition(), "http.request.url.path == '/search'", "starts_with(http.request.url.path, '/search')", 1)}))
		}, "RULE_SCOPE_MISMATCH"},
		"or condition": {func(f *ociwaffake.Server) {
			f.SetPolicy(policy(ociwaffake.Rule{Name: "r", ActionName: "block403", Condition: condition() + " || http.request.method == 'POST'"}))
		}, "RULE_SCOPE_MISMATCH"},
		"another list present too": {func(f *ociwaffake.Server) {
			f.SetPolicy(policy(ociwaffake.Rule{Name: "r", ActionName: "block403", Condition: strings.Replace(condition(), "['"+listID+"']", "['"+listID+"', '"+listID+"x']", 1)}))
		}, "RULE_SCOPE_MISMATCH"},
		"no rule": {func(f *ociwaffake.Server) {
			f.SetPolicy(policy(ociwaffake.Rule{Name: "r", ActionName: "block403", Condition: "http.request.method == 'GET'"}))
		}, "RULE_NOT_BOUND"},
		"rate limit rule": {func(f *ociwaffake.Server) {
			f.SetPolicy(policy(good, ociwaffake.Rule{Module: "requestRateLimiting", Name: "rl", ActionName: "block403", Condition: "address_in_network_address_list(connection.source.address, ['" + listID + "'])"}))
		}, "LIST_SHARED_WITH_OTHER_RULES"},
		"another policy": {func(f *ociwaffake.Server) {
			f.SetPolicy(ociwaffake.Policy{ID: policyID + "y", Compartment: compartment, State: "ACTIVE", Rules: []ociwaffake.Rule{{Name: "wide", ActionName: "b", Condition: "address_in_network_address_list(connection.source.address, ['" + listID + "'])"}}})
		}, "LIST_SHARED_WITH_OTHER_RULES"},
		"no attached firewall": {func(f *ociwaffake.Server) { f.DetachFirewalls(policyID) }, "POLICY_NOT_ATTACHED"},
		"deleted policy": {func(f *ociwaffake.Server) {
			p := policy()
			p.State = "DELETED"
			f.SetPolicy(p)
		}, "POLICY_NOT_ACTIVE"},
		"another compartment": {func(f *ociwaffake.Server) { f.SeedList(listID, otherComp) }, "COMPARTMENT_MISMATCH"},
		"VCN list":            {func(f *ociwaffake.Server) { f.SetListType(listID, "VCN_ADDRESSES") }, "LIST_TYPE_UNSUPPORTED"},
		"list not active":     {func(f *ociwaffake.Server) { f.SetListState(listID, "FAILED") }, "LIST_NOT_ACTIVE"},
	}
	for name, c := range cases {
		h := setup(t)
		c.mutate(h.fake)
		report, err := h.conn.Test(context.Background(), scope())
		if err != nil || report.ScopeOK || !strings.Contains(issues(report), c.code) {
			t.Fatalf("%s: expected %s, got %q (%v)", name, c.code, issues(report), err)
		}
		if h.fake.Writes() != 0 {
			t.Fatalf("%s: probe wrote", name)
		}
	}
	h = setup(t)
	h.server.Close()
	report, err = h.conn.Test(context.Background(), scope())
	if err != nil || report.Reachable || report.ScopeOK {
		t.Fatalf("unreachable provider report: %+v %v", report, err)
	}
}

func TestPreviewMasksSecretsAndStaysOffline(t *testing.T) {
	h := setup(t)
	m := member("192.0.2.25")
	for operation, want := range map[string][]string{
		waf.OpAdd:    {"GET", "PUT", "GET", "GET"},
		waf.OpStatus: {"GET"},
		waf.OpRemove: {"GET", "PUT", "GET", "GET"},
	} {
		steps, err := h.conn.Preview(operation, m)
		if err != nil || len(steps) != len(want) {
			t.Fatalf("%s preview: %d steps %v", operation, len(steps), err)
		}
		for i, step := range steps {
			if step.Method != want[i] || !strings.HasPrefix(step.URL, h.server.URL+"/20210930/") || step.Headers["Authorization"] != "Signature [REDACTED]" || step.Operation != operation {
				t.Fatalf("unexpected %s preview step: %+v", operation, step)
			}
			encoded, _ := json.Marshal(step)
			if strings.Contains(string(encoded), "PRIVATE KEY") || strings.Contains(string(encoded), tenancy) {
				t.Fatal("preview carries a secret value")
			}
		}
	}
	steps, _ := h.conn.Preview(waf.OpAdd, m)
	encoded, _ := json.Marshal(steps[1].Body)
	if steps[1].URL != h.server.URL+listPath || steps[1].Headers["if-match"] == "" || !strings.Contains(string(encoded), `"192.0.2.25/32"`) || !strings.Contains(string(encoded), `"ADDRESSES"`) {
		t.Fatalf("unexpected add preview step: %+v %s", steps[1], encoded)
	}
	if _, err := h.conn.Preview("purge", m); err == nil {
		t.Fatal("unknown operation was previewed")
	}
	if len(h.fake.Requests()) != 0 {
		t.Fatal("preview reached the network")
	}
	production, err := ociwaf.New(config(), waf.Deps{HTTP: h.deps.HTTP, Secrets: vault{}, Now: h.clock.Now, Owner: owner})
	if err != nil {
		t.Fatal(err)
	}
	steps, err = production.Preview(waf.OpStatus, m)
	if err != nil || steps[0].URL != "https://waf.eu-frankfurt-1.oci.oraclecloud.com"+listPath {
		t.Fatalf("official root expected: %+v %v", steps, err)
	}
}

func TestFakeWorksBehindPrefix(t *testing.T) {
	keys(t)
	fake := ociwaffake.New(func() time.Time { return start }, ociwaffake.WithPrefix("/sim/oci"))
	fake.AddKey(goodKeyID, goodPub)
	fake.SeedList(listID, compartment)
	for name, handler := range map[string]http.Handler{"prefix kept": fake.Handler(), "prefix stripped": http.StripPrefix("/sim/oci", fake.Handler())} {
		mux := http.NewServeMux()
		mux.Handle("/sim/oci/", handler)
		server := httptest.NewServer(mux)
		deps := waf.Deps{HTTP: server.Client(), Secrets: vault{ref: goodKey}, Now: func() time.Time { return start }, Endpoint: server.URL + "/sim/oci", Owner: owner}
		conn, err := ociwaf.New(config(), deps)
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
