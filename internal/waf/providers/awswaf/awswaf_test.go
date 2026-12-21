package awswaf

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/awswaf/awswaffake"
)

const (
	owner       = "wafvox:demo/test"
	roleRef     = "agent://secret/aws-demo"
	firstAction = "act_01KCA0010099"
	nextAction  = "act_01KCA0010100"
	ours        = "192.0.2.25/32"
)

var start = time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)

type vault map[string][]byte

func (v vault) Resolve(_ context.Context, ref string) ([]byte, error) {
	if raw, ok := v[ref]; ok {
		return raw, nil
	}
	return nil, errors.New("no vault entry")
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

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type rig struct {
	t     *testing.T
	fake  *awswaffake.Server
	web   *httptest.Server
	clock *clock
	conn  waf.Connector
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func config() waf.Config {
	return waf.Config{
		ID:       "aws_demo_search",
		Version:  1,
		Provider: "aws_waf",
		Name:     "AWS WAF / test",
		Mode:     waf.ModeLive,
		Scope:    scope(),
		Settings: map[string]string{
			"scope":       "REGIONAL",
			"region":      awswaffake.Region,
			"ip_set_name": awswaffake.IPSetName,
			"ip_set_id":   awswaffake.IPSetID,
			"web_acl_id":  awswaffake.WebACLName + "/" + awswaffake.WebACLID,
			"rule_id":     awswaffake.RuleName,
			"role_ref":    roleRef,
		},
	}
}

func keys(session string) []byte {
	out := map[string]string{"access_key_id": awswaffake.AccessKeyID, "secret_access_key": awswaffake.SecretKey}
	if session != "" {
		out["session_token"] = session
	}
	raw, _ := json.Marshal(out)
	return raw
}

func member(ip, action string) waf.Member {
	return waf.Member{
		ActionID:    action,
		OperationID: action + "-ban",
		IP:          netip.MustParseAddr(ip),
		Scope:       scope(),
		ReasonCode:  "REPEATED_VERIFIED_HIGH",
		RequestedAt: start,
		ExpiresAt:   start.Add(10 * time.Minute),
	}
}

func claimed(ip, action, ref string) waf.Member {
	m := member(ip, action)
	m.Claimed = true
	m.RemoteRef = ref
	return m
}

func newRig(t *testing.T, options ...awswaffake.Option) *rig {
	t.Helper()
	r := &rig{t: t, clock: &clock{at: start}}
	r.fake = awswaffake.New(r.clock.Now, options...)
	r.web = httptest.NewServer(r.fake.Handler())
	t.Cleanup(r.web.Close)
	r.conn = r.open(config(), keys(""))
	return r
}

func (r *rig) deps(secret []byte) waf.Deps {
	client := r.web.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return waf.Deps{HTTP: client, Secrets: vault{roleRef: secret}, Now: r.clock.Now, Endpoint: r.web.URL, Owner: owner}
}

func (r *rig) open(cfg waf.Config, secret []byte) waf.Connector {
	r.t.Helper()
	conn, err := New(cfg, r.deps(secret))
	if err != nil {
		r.t.Fatalf("connector could not be opened: %v", err)
	}
	return conn
}

func (r *rig) operations() []string {
	var out []string
	for _, call := range r.fake.Calls() {
		out = append(out, call.Operation)
	}
	return out
}

func wantOperations(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected request sequence: %q (want %q)", got, want)
	}
}

func wantStatus(t *testing.T, got waf.Status, presence waf.Presence, who waf.Owner, ref, evidence string) {
	t.Helper()
	if got.Presence != presence || got.Owner != who || got.RemoteRef != ref || got.Evidence != evidence {
		t.Fatalf("unexpected status: %+v (want %s/%s/%q/%s)", got, presence, who, ref, evidence)
	}
	if evidence != waf.EvidenceAccepted && !got.CheckedAt.Equal(start) {
		t.Fatalf("check time does not come from the clock: %v", got.CheckedAt)
	}
}

func wantFailure(t *testing.T, err error, kind waf.Kind, code string) {
	t.Helper()
	var failure *waf.Error
	if !errors.As(err, &failure) {
		t.Fatalf("expected a classified error: %v", err)
	}
	if failure.Kind != kind || failure.Code != code {
		t.Fatalf("unexpected error class: %s/%s (want %s/%s)", failure.Kind, failure.Code, kind, code)
	}
}

func retryAfter(t *testing.T, err error) time.Duration {
	t.Helper()
	var failure *waf.Error
	if !errors.As(err, &failure) {
		t.Fatalf("expected a classified error: %v", err)
	}
	return failure.RetryAfter
}

type update struct {
	Name        string   `json:"Name"`
	Scope       string   `json:"Scope"`
	ID          string   `json:"Id"`
	Addresses   []string `json:"Addresses"`
	Description string   `json:"Description"`
	LockToken   string   `json:"LockToken"`
}

func decodeUpdate(t *testing.T, call awswaffake.Call) update {
	t.Helper()
	var out update
	decoder := json.NewDecoder(strings.NewReader(call.Body))
	decoder.DisallowUnknownFields()
	if call.Operation != "UpdateIPSet" || decoder.Decode(&out) != nil {
		t.Fatalf("unexpected update body: %s %s", call.Operation, call.Body)
	}
	return out
}

func TestIdentityCapabilitiesAndRegistration(t *testing.T) {
	r := newRig(t)
	if r.conn.Provider() != "aws_waf" || r.conn.Account() != "aws_waf:eu-central-1:REGIONAL:"+awswaffake.IPSetID {
		t.Fatalf("identity or queue lane is wrong: %q %q", r.conn.Provider(), r.conn.Account())
	}
	caps := r.conn.Capabilities()
	if !caps.Block || !caps.Remove || !caps.ReadMembership || !caps.RouteScope || !caps.IPv4 || !caps.IPv6 || !caps.LocalExpiry {
		t.Fatalf("capabilities are missing: %+v", caps)
	}
	if caps.ProviderExpiry || caps.NotifyOnly || caps.PublishList {
		t.Fatalf("unsupported capability was reported: %+v", caps)
	}
	if !slices.Equal(caps.Permissions, []string{"wafv2:GetIPSet", "wafv2:UpdateIPSet", "wafv2:GetWebACL"}) {
		t.Fatalf("minimum permission set is wrong: %q", caps.Permissions)
	}
	codes := regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	listing := false
	for _, limit := range caps.Limits {
		listing = listing || limit.Code == "MEMBER_LISTING_NOT_SUPPORTED"
		if !codes.MatchString(limit.Code) || limit.Detail == "" {
			t.Fatalf("limit entry is invalid: %+v", limit)
		}
	}
	if !listing {
		t.Fatalf("member listing limit was not reported: %+v", caps.Limits)
	}
	_, err := r.conn.Members(context.Background())
	wantFailure(t, err, waf.Unsupported, "MEMBER_LISTING_NOT_SUPPORTED")
	if len(r.fake.Calls()) != 0 {
		t.Fatal("unsupported listing made a network request")
	}
	if !slices.Contains(waf.Providers(), "aws_waf") {
		t.Fatal("provider is not in the registry")
	}
	opened, err := waf.Open(config(), r.deps(keys("")))
	if err != nil || opened.Provider() != "aws_waf" {
		t.Fatalf("could not be opened from the registry: %v", err)
	}
}

func TestSigningMatchesPublishedVectors(t *testing.T) {
	const secret = "wJalrXUtnFEMI" + "/K7MDENG+bPxRfiCYEXAMPLEKEY"
	if got := hex.EncodeToString(signingKey(secret, "20150830", "us-east-1", "iam")); got != "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9" {
		t.Fatalf("signing key derivation is wrong: %s", got)
	}
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	cred := credential{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secret}
	vanilla, err := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	sign(vanilla, nil, cred, "us-east-1", "service", at)
	if want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"; vanilla.Header.Get("Authorization") != want {
		t.Fatalf("get-vanilla signature is wrong: %s", vanilla.Header.Get("Authorization"))
	}
	if vanilla.Header.Get("X-Amz-Date") != "20150830T123600Z" {
		t.Fatalf("date header is wrong: %s", vanilla.Header.Get("X-Amz-Date"))
	}
	post, err := http.NewRequest(http.MethodPost, "https://example.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	sign(post, nil, cred, "us-east-1", "service", at)
	if !strings.HasSuffix(post.Header.Get("Authorization"), "Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b") {
		t.Fatalf("post-vanilla signature is wrong: %s", post.Header.Get("Authorization"))
	}
	listing, err := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	if err != nil {
		t.Fatal(err)
	}
	listing.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	sign(listing, nil, cred, "us-east-1", "iam", at)
	if want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"; listing.Header.Get("Authorization") != want {
		t.Fatalf("documented example signature is wrong: %s", listing.Header.Get("Authorization"))
	}
}

func TestAddReadsModifiesWritesAndVerifies(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24", "203.0.113.7/32")
	token := r.fake.LockToken()
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, ours, waf.EvidenceMembership)
	wantOperations(t, r.operations(), "GetIPSet", "UpdateIPSet", "GetIPSet")
	calls := r.fake.Calls()
	authorization := regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=` + awswaffake.AccessKeyID + `/20270203/eu-central-1/wafv2/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=[0-9a-f]{64}$`)
	for i, call := range calls {
		if call.Path != "/" || call.Header.Get("Content-Type") != "application/x-amz-json-1.1" || call.Header.Get("X-Amz-Target") != "AWSWAF_20190729."+call.Operation {
			t.Fatalf("unexpected envelope on request %d: %+v", i+1, call.Header)
		}
		if call.Header.Get("X-Amz-Date") != "20270203T100000Z" || !authorization.MatchString(call.Header.Get("Authorization")) {
			t.Fatalf("unexpected signature on request %d: %q", i+1, call.Header.Get("Authorization"))
		}
		if call.Header.Get("X-Amz-Security-Token") != "" {
			t.Fatalf("request %d carries a session token with permanent credentials", i+1)
		}
	}
	read := `{"Name":"` + awswaffake.IPSetName + `","Scope":"REGIONAL","Id":"` + awswaffake.IPSetID + `"}`
	if calls[0].Body != read || calls[2].Body != read {
		t.Fatalf("unexpected read body: %s", calls[0].Body)
	}
	sent := decodeUpdate(t, calls[1])
	if sent.Name != awswaffake.IPSetName || sent.Scope != "REGIONAL" || sent.ID != awswaffake.IPSetID || sent.LockToken != token {
		t.Fatalf("unexpected update id or lock: %+v", sent)
	}
	if want := []string{"198.51.100.0/24", "203.0.113.7/32", ours}; !slices.Equal(sent.Addresses, want) || !slices.Equal(r.fake.Addresses(), want) {
		t.Fatalf("unexpected address list: %q", sent.Addresses)
	}
	if sent.Description != "set managed by wafvox" || r.fake.Description() != sent.Description {
		t.Fatalf("set description was not preserved: %q", r.fake.Description())
	}
	if r.fake.Updates() != 1 {
		t.Fatalf("expected a single update: %d", r.fake.Updates())
	}
}

func TestAddressFamilyMustMatchTheSet(t *testing.T) {
	r := newRig(t, awswaffake.WithFamily("IPV6"))
	r.fake.Seed("2001:db8:ffff::/48")
	got, err := r.conn.Add(context.Background(), member("2001:db8::25", firstAction))
	if err != nil {
		t.Fatalf("IPv6 add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, "2001:db8::25/128", waf.EvidenceMembership)
	if want := []string{"2001:db8:ffff::/48", "2001:db8::25/128"}; !slices.Equal(r.fake.Addresses(), want) {
		t.Fatalf("unexpected IPv6 address list: %q", r.fake.Addresses())
	}
	r.fake.ResetCalls()
	_, err = r.conn.Add(context.Background(), member("192.0.2.25", nextAction))
	wantFailure(t, err, waf.Unsupported, "ADDRESS_FAMILY_NOT_SUPPORTED")
	_, err = r.conn.Status(context.Background(), member("192.0.2.25", nextAction))
	wantFailure(t, err, waf.Unsupported, "ADDRESS_FAMILY_NOT_SUPPORTED")
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25", nextAction, ours))
	wantFailure(t, err, waf.Unsupported, "ADDRESS_FAMILY_NOT_SUPPORTED")
	wantOperations(t, r.operations(), "GetIPSet", "GetIPSet", "GetIPSet")
	v4 := newRig(t)
	_, err = v4.conn.Add(context.Background(), member("2001:db8::25", firstAction))
	wantFailure(t, err, waf.Unsupported, "ADDRESS_FAMILY_NOT_SUPPORTED")
	mapped, err := v4.conn.Add(context.Background(), member("::ffff:192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("mapped address could not be added: %v", err)
	}
	wantStatus(t, mapped, waf.Present, waf.OwnerOurs, ours, waf.EvidenceMembership)
	if r.fake.Updates() != 1 || v4.fake.Updates() != 1 {
		t.Fatal("wrote on a family mismatch")
	}
}

func TestTemporaryCredentialsSignTheSessionToken(t *testing.T) {
	r := newRig(t, awswaffake.WithSessionToken())
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	temporary := r.open(config(), keys(awswaffake.SessionToken))
	r.fake.ResetCalls()
	got, err := temporary.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add with temporary credentials failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, ours, waf.EvidenceMembership)
	for i, call := range r.fake.Calls() {
		if call.Header.Get("X-Amz-Security-Token") != awswaffake.SessionToken || !strings.Contains(call.Header.Get("Authorization"), "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target,") {
			t.Fatalf("request %d does not sign the session token: %q", i+1, call.Header.Get("Authorization"))
		}
	}
}

func TestFakeRejectsWrongSecretAndClockSkew(t *testing.T) {
	r := newRig(t)
	wrong, _ := json.Marshal(map[string]string{"access_key_id": awswaffake.AccessKeyID, "secret_access_key": "other/secret+key0000000000000000000000002"})
	_, err := r.open(config(), wrong).Status(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	unknown, _ := json.Marshal(map[string]string{"access_key_id": "AKIA" + "UNKNOWN000000002", "secret_access_key": awswaffake.SecretKey})
	_, err = r.open(config(), unknown).Status(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	late := &clock{at: start.Add(16 * time.Minute)}
	deps := r.deps(keys(""))
	deps.Now = late.Now
	skewed, err := New(config(), deps)
	if err != nil {
		t.Fatalf("connector could not be opened: %v", err)
	}
	_, err = skewed.Status(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	other := config()
	other.Settings["region"] = "eu-west-1"
	_, err = r.open(other, keys("")).Status(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	if _, err = r.conn.Status(context.Background(), member("192.0.2.25", firstAction)); err != nil {
		t.Fatalf("correct signature was rejected: %v", err)
	}
}

func TestStaleLockTokenIsAConflictAndRerunKeepsCustomerChange(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24")
	r.fake.ConcurrentChange("203.0.113.99/32")
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Conflict, "VERSION_CONFLICT")
	if r.fake.Updates() != 0 || !slices.Equal(r.fake.Addresses(), []string{"198.51.100.0/24", "203.0.113.99/32"}) {
		t.Fatalf("write with a stale lock was applied: %q", r.fake.Addresses())
	}
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("rerun failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, ours, waf.EvidenceMembership)
	if want := []string{"198.51.100.0/24", "203.0.113.99/32", ours}; !slices.Equal(r.fake.Addresses(), want) {
		t.Fatalf("concurrent customer change was lost: %q", r.fake.Addresses())
	}
	r.fake.ConcurrentChange("")
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25", firstAction, ours))
	wantFailure(t, err, waf.Conflict, "VERSION_CONFLICT")
	if r.fake.Updates() != 1 || len(r.fake.Addresses()) != 3 {
		t.Fatalf("removal with a stale lock was applied: %q", r.fake.Addresses())
	}
}

func TestRetryAfterLostResponseDoesNotCreateASecondEntry(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24")
	r.fake.DropResponse()
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Unknown, "RESPONSE_LOST")
	if want := []string{"198.51.100.0/24", ours}; r.fake.Updates() != 1 || !slices.Equal(r.fake.Addresses(), want) {
		t.Fatalf("the write should have been applied: %q", r.fake.Addresses())
	}
	blind, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("retry returned an error: %v", err)
	}
	wantStatus(t, blind, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	got, err := r.conn.Add(context.Background(), claimed("192.0.2.25", firstAction, ""))
	if err != nil {
		t.Fatalf("claimed retry returned an error: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, ours, waf.EvidenceMembership)
	if want := []string{"198.51.100.0/24", ours}; r.fake.Updates() != 1 || !slices.Equal(r.fake.Addresses(), want) {
		t.Fatalf("retry produced a second entry or write: %q", r.fake.Addresses())
	}
	r.fake.DropResponse()
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25", firstAction, ours))
	wantFailure(t, err, waf.Unknown, "RESPONSE_LOST")
	gone, err := r.conn.Remove(context.Background(), claimed("192.0.2.25", firstAction, ours))
	if err != nil {
		t.Fatalf("removal retry returned an error: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	if r.fake.Updates() != 2 || !slices.Equal(r.fake.Addresses(), []string{"198.51.100.0/24"}) {
		t.Fatalf("removal retry wrote again: %q", r.fake.Addresses())
	}
}

func TestThrottlingAndOutagesKeepTheirRetryClass(t *testing.T) {
	r := newRig(t)
	r.fake.FailNext(http.StatusTooManyRequests, "TooManyRequestsException", "7")
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	if wait := retryAfter(t, err); wait != 7*time.Second {
		t.Fatalf("unexpected retry delay: %v", wait)
	}
	r.fake.FailNext(http.StatusBadRequest, "ThrottlingException", "")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	r.fake.FailNext(http.StatusBadRequest, "com.amazonaws.wafv2#ThrottlingException", "3")
	_, err = r.conn.Status(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	if wait := retryAfter(t, err); wait != 3*time.Second {
		t.Fatalf("unexpected retry delay: %v", wait)
	}
	r.fake.FailNext(http.StatusInternalServerError, "WAFInternalErrorException", "")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	r.fake.FailNext(http.StatusBadRequest, "WAFUnavailableEntityException", "")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	r.fake.FailNext(http.StatusBadRequest, "WAFInvalidParameterException", "")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Rejected, "REQUEST_REJECTED")
	if r.fake.Updates() != 0 {
		t.Fatal("wrote after an error response")
	}
}

func TestCustomerAddressIsNeverClaimedOrRewritten(t *testing.T) {
	r := newRig(t)
	r.fake.Seed(ours, "198.51.100.0/24")
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add attempt returned an error: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	status, err := r.conn.Status(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, status, waf.Present, waf.OwnerUnknown, "", waf.EvidenceMembership)
	wide, err := r.conn.Add(context.Background(), member("198.51.100.9", firstAction))
	if err != nil {
		t.Fatalf("add attempt returned an error: %v", err)
	}
	wantStatus(t, wide, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	covered, err := r.conn.Status(context.Background(), claimed("198.51.100.9", firstAction, "198.51.100.9/32"))
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, covered, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	if r.fake.Updates() != 0 || !slices.Equal(r.fake.Addresses(), []string{ours, "198.51.100.0/24"}) {
		t.Fatalf("wrote while customer addresses were present: %q", r.fake.Addresses())
	}
}

func TestSecondActionForSameAddressReusesOurEntry(t *testing.T) {
	r := newRig(t)
	first, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("first add failed: %v", err)
	}
	r.fake.ResetCalls()
	second, err := r.conn.Add(context.Background(), claimed("192.0.2.25", nextAction, first.RemoteRef))
	if err != nil {
		t.Fatalf("second add failed: %v", err)
	}
	wantStatus(t, second, waf.Present, waf.OwnerOurs, first.RemoteRef, waf.EvidenceMembership)
	wantOperations(t, r.operations(), "GetIPSet")
	if r.fake.Updates() != 1 || !slices.Equal(r.fake.Addresses(), []string{ours}) {
		t.Fatalf("second action wrote: %q", r.fake.Addresses())
	}
	status, err := r.conn.Status(context.Background(), claimed("192.0.2.25", nextAction, first.RemoteRef))
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, status, waf.Present, waf.OwnerOurs, ours, waf.EvidenceMembership)
}

func TestStatusReadsMembershipWithoutWriting(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24")
	got, err := r.conn.Status(context.Background(), claimed("192.0.2.25", firstAction, ours))
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceMembership)
	wantOperations(t, r.operations(), "GetIPSet")
	if r.fake.Updates() != 0 {
		t.Fatal("status read wrote")
	}
}

func TestRemoveDropsOnlyOurAddress(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24", "203.0.113.7/32")
	added, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	r.fake.Seed("203.0.113.8/32")
	token := r.fake.LockToken()
	r.fake.ResetCalls()
	got, err := r.conn.Remove(context.Background(), claimed("192.0.2.25", firstAction, added.RemoteRef))
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	wantOperations(t, r.operations(), "GetIPSet", "UpdateIPSet", "GetIPSet")
	sent := decodeUpdate(t, r.fake.Calls()[1])
	want := []string{"198.51.100.0/24", "203.0.113.7/32", "203.0.113.8/32"}
	if !slices.Equal(sent.Addresses, want) || !slices.Equal(r.fake.Addresses(), want) || sent.LockToken != token {
		t.Fatalf("unexpected removal update: %+v", sent)
	}
	if r.fake.Description() != "set managed by wafvox" {
		t.Fatalf("set description was not preserved: %q", r.fake.Description())
	}
	again, err := r.conn.Remove(context.Background(), claimed("192.0.2.25", firstAction, added.RemoteRef))
	if err != nil {
		t.Fatalf("repeated removal returned an error: %v", err)
	}
	wantStatus(t, again, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	if r.fake.Updates() != 2 {
		t.Fatalf("repeated removal wrote: %d", r.fake.Updates())
	}
	alone := newRig(t)
	alone.fake.SetDescription("")
	if _, err := alone.conn.Add(context.Background(), member("192.0.2.25", firstAction)); err != nil {
		t.Fatalf("add failed: %v", err)
	}
	alone.fake.ResetCalls()
	if _, err := alone.conn.Remove(context.Background(), claimed("192.0.2.25", firstAction, ours)); err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	body := alone.fake.Calls()[1].Body
	if !strings.Contains(body, `"Addresses":[]`) || strings.Contains(body, "Description") || len(alone.fake.Addresses()) != 0 {
		t.Fatalf("unexpected empty set update: %s", body)
	}
}

func TestRemoveLeavesAddressesThatAreNotOurs(t *testing.T) {
	r := newRig(t)
	r.fake.Seed(ours, "198.51.100.0/24")
	unclaimed, err := r.conn.Remove(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("removal attempt returned an error: %v", err)
	}
	wantStatus(t, unclaimed, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	mismatch, err := r.conn.Remove(context.Background(), claimed("192.0.2.25", firstAction, "192.0.2.26/32"))
	if err != nil {
		t.Fatalf("removal attempt returned an error: %v", err)
	}
	wantStatus(t, mismatch, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	gone, err := r.conn.Remove(context.Background(), claimed("198.51.100.9", firstAction, "198.51.100.9/32"))
	if err != nil {
		t.Fatalf("removal attempt returned an error: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	if r.fake.Updates() != 0 || !slices.Equal(r.fake.Addresses(), []string{ours, "198.51.100.0/24"}) {
		t.Fatalf("an address that is not ours was touched: %q", r.fake.Addresses())
	}
}

func TestQuotaExhaustionIsRejectedWithStableCode(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24", "203.0.113.7/32")
	r.fake.SetQuota(2)
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	if r.fake.Updates() != 0 || len(r.fake.Addresses()) != 2 {
		t.Fatalf("address was added while the quota was full: %q", r.fake.Addresses())
	}
}

func TestRevokedCredentialIsAnAuthFailureEverywhere(t *testing.T) {
	r := newRig(t)
	r.fake.Seed(ours)
	r.fake.Revoke()
	m := claimed("192.0.2.25", firstAction, ours)
	_, err := r.conn.Add(context.Background(), m)
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	_, err = r.conn.Status(context.Background(), m)
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	_, err = r.conn.Remove(context.Background(), m)
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe report returned an error: %v", err)
	}
	if !report.Reachable || report.Authorized || report.ScopeOK || len(report.Granted) != 0 {
		t.Fatalf("unexpected revoked credential report: %+v", report)
	}
	if r.fake.Updates() != 0 {
		t.Fatal("unauthorized request wrote")
	}
}

func TestTruncatedResponseIsAnErrorNeverAbsence(t *testing.T) {
	r := newRig(t)
	r.fake.Seed(ours)
	r.fake.Truncate(1)
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Temporary, "RESPONSE_TRUNCATED")
	r.fake.Truncate(1)
	_, err = r.conn.Status(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Temporary, "RESPONSE_TRUNCATED")
	r.fake.Truncate(1)
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25", firstAction, ours))
	wantFailure(t, err, waf.Temporary, "RESPONSE_TRUNCATED")
	if r.fake.Updates() != 0 {
		t.Fatal("wrote after a truncated response")
	}
	r.fake.Truncate(2)
	_, err = r.conn.Add(context.Background(), member("192.0.2.26", nextAction))
	wantFailure(t, err, waf.Unknown, "RESPONSE_LOST")
	if r.fake.Updates() != 1 {
		t.Fatalf("the write whose response was cut should have been applied: %d", r.fake.Updates())
	}
}

func TestDelayedVisibilityIsReportedAsAccepted(t *testing.T) {
	r := newRig(t)
	r.fake.DelayVisibility(1)
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Pending, waf.OwnerOurs, ours, waf.EvidenceAccepted)
	if got.Operation == "" {
		t.Fatal("no trace of the accepted change")
	}
	m := claimed("192.0.2.25", firstAction, got.RemoteRef)
	m.Pending = got.Operation
	later, err := r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, later, waf.Present, waf.OwnerOurs, ours, waf.EvidenceMembership)
	gone, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	wantStatus(t, gone, waf.Pending, waf.OwnerOurs, ours, waf.EvidenceAccepted)
	final, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("removal retry failed: %v", err)
	}
	wantStatus(t, final, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	if r.fake.Updates() != 2 {
		t.Fatalf("expected two updates: %d", r.fake.Updates())
	}
}

func TestScopeReportForCorrectlyBoundRule(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24", ours)
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !report.Reachable || !report.Authorized || !report.ScopeOK || len(report.ScopeIssues) != 0 || len(report.Missing) != 0 {
		t.Fatalf("unexpected report for the correct rule: %+v", report)
	}
	if !slices.Equal(report.Granted, []string{"wafv2:GetIPSet", "wafv2:GetWebACL"}) {
		t.Fatalf("unexpected proven permissions: %q", report.Granted)
	}
	if report.Quota == nil || report.Quota.Used != 2 || report.Quota.Limit != 10000 || !report.CheckedAt.Equal(start) {
		t.Fatalf("unexpected quota or time: %+v", report)
	}
	if !report.Capabilities.IPv4 || report.Capabilities.IPv6 || !report.Capabilities.RouteScope {
		t.Fatalf("report capabilities do not reflect the set family: %+v", report.Capabilities)
	}
	wantOperations(t, r.operations(), "GetIPSet", "GetWebACL")
	if want := `{"Name":"` + awswaffake.WebACLName + `","Scope":"REGIONAL","Id":"` + awswaffake.WebACLID + `"}`; r.fake.Calls()[1].Body != want {
		t.Fatalf("unexpected web ACL read body: %s", r.fake.Calls()[1].Body)
	}
	if r.fake.Updates() != 0 {
		t.Fatal("probe wrote")
	}
	raw, err := json.Marshal(report)
	if err != nil || strings.Contains(string(raw), "null") {
		t.Fatalf("report JSON carries an empty field: %s", raw)
	}
	byARN := config()
	byARN.Settings["web_acl_id"] = r.fake.WebACLARN()
	r.fake.ResetCalls()
	report, err = r.open(byARN, keys("")).Test(context.Background(), scope())
	if err != nil || !report.ScopeOK {
		t.Fatalf("probe with ARN failed: %+v %v", report, err)
	}
	if want := `{"Name":"` + awswaffake.WebACLName + `","Scope":"REGIONAL","Id":"` + awswaffake.WebACLID + `"}`; r.fake.Calls()[1].Body != want {
		t.Fatalf("unexpected web ACL read body with ARN: %s", r.fake.Calls()[1].Body)
	}
	v6 := newRig(t, awswaffake.WithFamily("IPV6"))
	report, err = v6.conn.Test(context.Background(), scope())
	if err != nil || !report.ScopeOK || report.Capabilities.IPv4 || !report.Capabilities.IPv6 {
		t.Fatalf("unexpected IPv6 set report: %+v %v", report, err)
	}
}

func TestScopeReportNamesEveryBindingProblem(t *testing.T) {
	bind := func(s *awswaffake.Server, statement map[string]any) {
		s.SetRules(awswaffake.Managed(), awswaffake.NewRule(awswaffake.RuleName, 10, "Block", statement))
	}
	exact := func(s *awswaffake.Server) []map[string]any {
		return []map[string]any{awswaffake.Reference(s.ARN()), awswaffake.Match("host", "shop.example.com"), awswaffake.Match("method", "GET"), awswaffake.Match("path", "/search")}
	}
	loose := func(field, key string, value any) map[string]any {
		statement := awswaffake.Match(field, map[string]string{"host": "shop.example.com", "method": "GET", "path": "/search"}[field])
		statement["ByteMatchStatement"].(map[string]any)[key] = value
		return statement
	}
	cases := []struct {
		name    string
		prepare func(*awswaffake.Server)
		code    string
	}{
		{"another path", func(s *awswaffake.Server) { s.SetScope("shop.example.com", "GET", "/checkout") }, "RULE_PATH_MISMATCH"},
		{"another hostname", func(s *awswaffake.Server) { s.SetScope("api.example.com", "GET", "/search") }, "RULE_HOST_MISMATCH"},
		{"another method", func(s *awswaffake.Server) { s.SetScope("shop.example.com", "POST", "/search") }, "RULE_METHOD_MISMATCH"},
		{"counting rule", func(s *awswaffake.Server) {
			s.SetRules(awswaffake.NewRule(awswaffake.RuleName, 10, "Count", awswaffake.And(exact(s)...)))
		}, "RULE_NOT_BLOCKING"},
		{"allowing rule", func(s *awswaffake.Server) {
			s.SetRules(awswaffake.NewRule(awswaffake.RuleName, 10, "Allow", awswaffake.And(exact(s)...)))
		}, "RULE_NOT_BLOCKING"},
		{"no rule", func(s *awswaffake.Server) {
			s.SetRules(awswaffake.Managed(), awswaffake.ScopedRule("other-rule", "arn:aws:wafv2:eu-central-1:123456789012:regional/ipset/other/0a1b2c3d-3333-4aaa-8bbb-000000000003", "shop.example.com", "GET", "/search"))
		}, "RULE_NOT_FOUND"},
		{"shared set", func(s *awswaffake.Server) {
			s.SetRules(awswaffake.ScopedRule(awswaffake.RuleName, s.ARN(), "shop.example.com", "GET", "/search"), awswaffake.NewRule("general-block", 20, "Block", awswaffake.Reference(s.ARN())))
		}, "IP_SET_SHARED"},
		{"nested shared set", func(s *awswaffake.Server) {
			nested := map[string]any{"RateBasedStatement": map[string]any{"Limit": 100, "AggregateKeyType": "IP", "ScopeDownStatement": map[string]any{"NotStatement": map[string]any{"Statement": awswaffake.Reference(s.ARN())}}}}
			s.SetRules(awswaffake.ScopedRule(awswaffake.RuleName, s.ARN(), "shop.example.com", "GET", "/search"), awswaffake.NewRule("rate-limit", 20, "Block", nested))
		}, "IP_SET_SHARED"},
		{"uninspectable rule group", func(s *awswaffake.Server) {
			group := awswaffake.NewRule("custom-group", 20, "Block", map[string]any{"RuleGroupReferenceStatement": map[string]any{"ARN": "arn:aws:wafv2:eu-central-1:123456789012:regional/rulegroup/custom/0a1b2c3d-4444-4aaa-8bbb-000000000004"}})
			s.SetRules(awswaffake.ScopedRule(awswaffake.RuleName, s.ARN(), "shop.example.com", "GET", "/search"), group)
		}, "RULE_GROUP_NOT_INSPECTED"},
		{"unscoped rule", func(s *awswaffake.Server) { bind(s, awswaffake.Reference(s.ARN())) }, "RULE_PATH_MISMATCH"},
		{"rule containing or", func(s *awswaffake.Server) {
			list := make([]any, 0, 4)
			for _, one := range exact(s) {
				list = append(list, one)
			}
			bind(s, map[string]any{"OrStatement": map[string]any{"Statements": list}})
		}, "RULE_STATEMENT_NOT_EXACT"},
		{"extra condition", func(s *awswaffake.Server) {
			bind(s, awswaffake.And(append(exact(s), map[string]any{"GeoMatchStatement": map[string]any{"CountryCodes": []string{"TR"}}})...))
		}, "RULE_STATEMENT_NOT_EXACT"},
		{"path prefix", func(s *awswaffake.Server) {
			bind(s, awswaffake.And(awswaffake.Reference(s.ARN()), awswaffake.Match("host", "shop.example.com"), awswaffake.Match("method", "GET"), loose("path", "PositionalConstraint", "STARTS_WITH")))
		}, "RULE_PATH_MISMATCH"},
		{"path transformation", func(s *awswaffake.Server) {
			bind(s, awswaffake.And(awswaffake.Reference(s.ARN()), awswaffake.Match("host", "shop.example.com"), awswaffake.Match("method", "GET"), loose("path", "TextTransformations", []any{map[string]any{"Priority": 0, "Type": "URL_DECODE"}})))
		}, "RULE_PATH_MISMATCH"},
		{"forwarded address", func(s *awswaffake.Server) {
			forwarded := map[string]any{"IPSetReferenceStatement": map[string]any{"ARN": s.ARN(), "IPSetForwardedIPConfig": map[string]any{"HeaderName": "X-Forwarded-For", "FallbackBehavior": "MATCH", "Position": "FIRST"}}}
			bind(s, awswaffake.And(forwarded, awswaffake.Match("host", "shop.example.com"), awswaffake.Match("method", "GET"), awswaffake.Match("path", "/search")))
		}, "RULE_STATEMENT_NOT_EXACT"},
		{"rule bound to another set", func(s *awswaffake.Server) {
			s.SetRules(awswaffake.ScopedRule(awswaffake.RuleName, "arn:aws:wafv2:eu-central-1:123456789012:regional/ipset/other/0a1b2c3d-3333-4aaa-8bbb-000000000003", "shop.example.com", "GET", "/search"))
		}, "RULE_IP_SET_NOT_REFERENCED"},
		{"web ACL unreadable", func(s *awswaffake.Server) { s.Deny("GetWebACL") }, "WEB_ACL_NOT_READABLE"},
		{"set unreadable", func(s *awswaffake.Server) { s.Deny("GetIPSet") }, "IP_SET_NOT_READABLE"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.prepare(r.fake)
			report, err := r.conn.Test(context.Background(), scope())
			if err != nil {
				t.Fatalf("probe returned an error: %v", err)
			}
			if report.ScopeOK || !report.Reachable || !report.Authorized {
				t.Fatalf("scope was considered correct: %+v", report)
			}
			found := false
			for _, issue := range report.ScopeIssues {
				found = found || issue.Code == c.code
				if issue.Detail == "" {
					t.Fatalf("scope issue without detail: %+v", issue)
				}
			}
			if !found {
				t.Fatalf("expected %s: %+v", c.code, report.ScopeIssues)
			}
			if r.fake.Updates() != 0 {
				t.Fatal("probe wrote")
			}
		})
	}
	t.Run("missing permissions", func(t *testing.T) {
		r := newRig(t)
		r.fake.Deny("GetIPSet")
		r.fake.Deny("GetWebACL")
		report, err := r.conn.Test(context.Background(), scope())
		if err != nil {
			t.Fatalf("probe returned an error: %v", err)
		}
		if !slices.Equal(report.Missing, []string{"wafv2:GetIPSet", "wafv2:GetWebACL"}) || len(report.Granted) != 0 || report.Quota != nil {
			t.Fatalf("unexpected missing permissions: %+v", report)
		}
	})
	t.Run("missing resources", func(t *testing.T) {
		r := newRig(t)
		cfg := config()
		cfg.Settings["ip_set_id"] = "0a1b2c3d-9999-4aaa-8bbb-000000000009"
		cfg.Settings["web_acl_id"] = "other-acl/0a1b2c3d-8888-4aaa-8bbb-000000000008"
		report, err := r.open(cfg, keys("")).Test(context.Background(), scope())
		if err != nil {
			t.Fatalf("probe returned an error: %v", err)
		}
		codes := make([]string, 0, len(report.ScopeIssues))
		for _, issue := range report.ScopeIssues {
			codes = append(codes, issue.Code)
		}
		if report.ScopeOK || !slices.Contains(codes, "IP_SET_NOT_FOUND") || !slices.Contains(codes, "WEB_ACL_NOT_FOUND") {
			t.Fatalf("unexpected missing resource report: %q", codes)
		}
	})
}

func TestScopeReportCannotProveTemplatedPaths(t *testing.T) {
	r := newRig(t)
	templated := scope()
	templated.Path = "/users/{id}"
	r.fake.SetScope(templated.Host, templated.Method, templated.Path)
	report, err := r.conn.Test(context.Background(), templated)
	if err != nil {
		t.Fatalf("probe returned an error: %v", err)
	}
	if report.ScopeOK || len(report.ScopeIssues) != 1 || report.ScopeIssues[0].Code != "PATH_TEMPLATE_NOT_PROVABLE" {
		t.Fatalf("templated path was considered proven: %+v", report.ScopeIssues)
	}
}

func TestCloudFrontScopeUsesTheGlobalEndpointRegion(t *testing.T) {
	r := newRig(t, awswaffake.WithScope("CLOUDFRONT"), awswaffake.WithRegion("us-east-1"))
	cfg := config()
	cfg.Settings["scope"] = "CLOUDFRONT"
	cfg.Settings["region"] = "us-east-1"
	conn := r.open(cfg, keys(""))
	if conn.Account() != "aws_waf:us-east-1:CLOUDFRONT:"+awswaffake.IPSetID {
		t.Fatalf("queue lane is wrong: %q", conn.Account())
	}
	got, err := conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, ours, waf.EvidenceMembership)
	calls := r.fake.Calls()
	if !strings.Contains(calls[0].Body, `"Scope":"CLOUDFRONT"`) || !strings.Contains(calls[0].Header.Get("Authorization"), "/us-east-1/wafv2/aws4_request") {
		t.Fatalf("unexpected CLOUDFRONT request: %s", calls[0].Body)
	}
	report, err := conn.Test(context.Background(), scope())
	if err != nil || !report.ScopeOK {
		t.Fatalf("unexpected CLOUDFRONT scope report: %+v %v", report, err)
	}
}

func TestAddRefusesMembersOutsideTheConnectionScope(t *testing.T) {
	r := newRig(t)
	other := member("192.0.2.25", firstAction)
	other.Scope.Host = "api.example.com"
	_, err := r.conn.Add(context.Background(), other)
	wantFailure(t, err, waf.Rejected, "SCOPE_MISMATCH")
	invalid := member("192.0.2.25", firstAction)
	invalid.ExpiresAt = start
	_, err = r.conn.Add(context.Background(), invalid)
	wantFailure(t, err, waf.Rejected, "MEMBER_INVALID")
	_, err = r.conn.Status(context.Background(), waf.Member{})
	wantFailure(t, err, waf.Rejected, "MEMBER_INVALID")
	if len(r.fake.Calls()) != 0 {
		t.Fatalf("network request was made for an invalid member: %q", r.operations())
	}
}

func TestPreviewListsExactStepsWithoutNetworkOrSecrets(t *testing.T) {
	resolved := 0
	deps := waf.Deps{
		HTTP: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			t.Error("preview made a network request")
			return nil, errors.New("no network")
		})},
		Secrets: secretsFunc(func() ([]byte, error) {
			resolved++
			return keys(awswaffake.SessionToken), nil
		}),
		Now:   func() time.Time { return start },
		Owner: owner,
	}
	conn, err := New(config(), deps)
	if err != nil {
		t.Fatalf("connector could not be opened: %v", err)
	}
	type shape struct{ target, body string }
	check := func(operation string, m waf.Member, want []shape) {
		t.Helper()
		steps, err := conn.Preview(operation, m)
		if err != nil {
			t.Fatalf("%s preview failed: %v", operation, err)
		}
		if len(steps) != len(want) {
			t.Fatalf("%s: expected %d steps: %+v", operation, len(want), steps)
		}
		for i, step := range steps {
			raw, err := json.Marshal(step.Body)
			if err != nil {
				t.Fatalf("step body could not be encoded: %v", err)
			}
			if step.Operation != operation || step.Method != "POST" || step.URL != "https://wafv2.eu-central-1.amazonaws.com/" || string(raw) != want[i].body {
				t.Fatalf("unexpected %s step %d: %s %s %s", operation, i+1, step.Method, step.URL, raw)
			}
			if step.Headers["X-Amz-Target"] != "AWSWAF_20190729."+want[i].target || step.Headers["Content-Type"] != "application/x-amz-json-1.1" {
				t.Fatalf("unexpected headers on step %d: %+v", i+1, step.Headers)
			}
			if step.Headers["Authorization"] != "AWS4-HMAC-SHA256 [REDACTED]" || step.Headers["X-Amz-Security-Token"] != "[REDACTED]" {
				t.Fatalf("secret headers are not masked on step %d: %+v", i+1, step.Headers)
			}
		}
		all, _ := json.Marshal(steps)
		for _, secret := range []string{awswaffake.SecretKey, awswaffake.SessionToken, awswaffake.AccessKeyID} {
			if bytes.Contains(all, []byte(secret)) {
				t.Fatalf("preview carries a secret value: %s", all)
			}
		}
	}
	read := `{"Name":"` + awswaffake.IPSetName + `","Scope":"REGIONAL","Id":"` + awswaffake.IPSetID + `"}`
	head := `{"Name":"` + awswaffake.IPSetName + `","Scope":"REGIONAL","Id":"` + awswaffake.IPSetID + `","Addresses":`
	m := member("192.0.2.25", firstAction)
	check(waf.OpAdd, m, []shape{
		{"GetIPSet", read},
		{"UpdateIPSet", head + `["{existing_addresses}","192.0.2.25/32"],"LockToken":"{lock_token}"}`},
		{"GetIPSet", read},
	})
	check(waf.OpStatus, m, []shape{{"GetIPSet", read}})
	check(waf.OpRemove, m, []shape{
		{"GetIPSet", read},
		{"UpdateIPSet", head + `["{existing_addresses_without:192.0.2.25/32}"],"LockToken":"{lock_token}"}`},
		{"GetIPSet", read},
	})
	if _, err := conn.Preview("purge", m); waf.KindOf(err) != waf.Unsupported {
		t.Fatalf("unknown operation was not rejected: %v", err)
	}
	if _, err := conn.Preview(waf.OpAdd, waf.Member{}); waf.KindOf(err) != waf.Rejected {
		t.Fatalf("preview without an address was not rejected: %v", err)
	}
	if resolved != 0 {
		t.Fatal("preview consulted the vault")
	}
}

type secretsFunc func() ([]byte, error)

func (f secretsFunc) Resolve(context.Context, string) ([]byte, error) {
	return f()
}

func TestSettingsAreValidatedStrictly(t *testing.T) {
	const raw = "aws-raw-secret-value-7b1c93"
	deps := waf.Deps{HTTP: http.DefaultClient, Secrets: vault{}, Now: func() time.Time { return start }, Owner: owner}
	const account = "arn:aws:wafv2:eu-central-1:123456789012:"
	bad := map[string]func(*waf.Config, *waf.Deps){
		"unknown key":                 func(c *waf.Config, _ *waf.Deps) { c.Settings["web_acl_name"] = "shop-acl" },
		"missing key":                 func(c *waf.Config, _ *waf.Deps) { delete(c.Settings, "ip_set_name") },
		"secret instead of reference": func(c *waf.Config, _ *waf.Deps) { c.Settings["role_ref"] = raw },
		"extra secret key":            func(c *waf.Config, _ *waf.Deps) { c.Settings["secret_access_key"] = raw },
		"lowercase scope":             func(c *waf.Config, _ *waf.Deps) { c.Settings["scope"] = "regional" },
		"malformed region":            func(c *waf.Config, _ *waf.Deps) { c.Settings["region"] = "Frankfurt" },
		"CLOUDFRONT outside region":   func(c *waf.Config, _ *waf.Deps) { c.Settings["scope"] = "CLOUDFRONT" },
		"malformed set id":            func(c *waf.Config, _ *waf.Deps) { c.Settings["ip_set_id"] = "wafvox-block" },
		"malformed set name":          func(c *waf.Config, _ *waf.Deps) { c.Settings["ip_set_name"] = "wafvox block" },
		"bare web ACL id":             func(c *waf.Config, _ *waf.Deps) { c.Settings["web_acl_id"] = awswaffake.WebACLID },
		"ARN of another region": func(c *waf.Config, _ *waf.Deps) {
			c.Settings["web_acl_id"] = "arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/shop-acl/" + awswaffake.WebACLID
		},
		"ARN of another scope": func(c *waf.Config, _ *waf.Deps) {
			c.Settings["web_acl_id"] = account + "global/webacl/shop-acl/" + awswaffake.WebACLID
		},
		"ARN that is not a web ACL": func(c *waf.Config, _ *waf.Deps) {
			c.Settings["web_acl_id"] = account + "regional/ipset/shop-acl/" + awswaffake.WebACLID
		},
		"web ACL with secret value":      func(c *waf.Config, _ *waf.Deps) { c.Settings["web_acl_id"] = raw },
		"malformed rule name":            func(c *waf.Config, _ *waf.Deps) { c.Settings["rule_id"] = "rule name" },
		"another provider":               func(c *waf.Config, _ *waf.Deps) { c.Provider = "cloudflare" },
		"invalid scope path":             func(c *waf.Config, _ *waf.Deps) { c.Scope.Path = "search" },
		"no network client":              func(_ *waf.Config, d *waf.Deps) { d.HTTP = nil },
		"no vault":                       func(_ *waf.Config, d *waf.Deps) { d.Secrets = nil },
		"no clock":                       func(_ *waf.Config, d *waf.Deps) { d.Now = nil },
		"invalid local address":          func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "file:///tmp/aws" },
		"local address with credentials": func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "http://user:" + raw + "@127.0.0.1:1" },
		"empty settings":                 func(c *waf.Config, _ *waf.Deps) { c.Settings = nil },
		"CLOUDFRONT regional ARN": func(c *waf.Config, _ *waf.Deps) {
			c.Settings["scope"], c.Settings["region"], c.Settings["web_acl_id"] = "CLOUDFRONT", "us-east-1", "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/shop-acl/"+awswaffake.WebACLID
		},
	}
	for name, mutate := range bad {
		cfg, d := config(), deps
		mutate(&cfg, &d)
		conn, err := New(cfg, d)
		if err == nil || conn != nil {
			t.Errorf("%s was accepted", name)
			continue
		}
		if strings.Contains(err.Error(), raw) {
			t.Errorf("%s error carries the secret value: %v", name, err)
		}
	}
	good := map[string]func(*waf.Config){
		"name and id": func(*waf.Config) {},
		"regional ARN": func(c *waf.Config) {
			c.Settings["web_acl_id"] = account + "regional/webacl/shop-acl/" + awswaffake.WebACLID
		},
		"CLOUDFRONT ARN": func(c *waf.Config) {
			c.Settings["scope"], c.Settings["region"], c.Settings["web_acl_id"] = "CLOUDFRONT", "us-east-1", "arn:aws:wafv2:us-east-1:123456789012:global/webacl/shop-acl/"+awswaffake.WebACLID
		},
		"CLOUDFRONT short": func(c *waf.Config) { c.Settings["scope"], c.Settings["region"] = "CLOUDFRONT", "us-east-1" },
		"China partition ARN": func(c *waf.Config) {
			c.Settings["region"], c.Settings["web_acl_id"] = "cn-north-1", "arn:aws-cn:wafv2:cn-north-1:123456789012:regional/webacl/shop-acl/"+awswaffake.WebACLID
		},
		"GovCloud region": func(c *waf.Config) { c.Settings["region"] = "us-gov-west-1" },
		"underscored names": func(c *waf.Config) {
			c.Settings["ip_set_name"], c.Settings["rule_id"] = "wafvox_block_1", "Wafvox_Search-Block"
		},
		"no owner marker":        func(*waf.Config) {},
		"prefixed local address": func(*waf.Config) {},
	}
	for name, mutate := range good {
		cfg, d := config(), deps
		mutate(&cfg)
		switch name {
		case "no owner marker":
			d.Owner = ""
		case "prefixed local address":
			d.Endpoint = "http://127.0.0.1:1/aws/"
		}
		if _, err := New(cfg, d); err != nil {
			t.Errorf("%s was rejected: %v", name, err)
		}
	}
}

func TestVaultCredentialShapeIsChecked(t *testing.T) {
	const secret = "aws-live-secret-" + "41d0c7e2a9"
	cases := map[string][]byte{
		"not JSON":                []byte(secret),
		"unknown field":           []byte(`{"access_key_id":"` + awswaffake.AccessKeyID + `","secret_access_key":"` + secret + `","role_arn":"x"}`),
		"missing secret":          []byte(`{"access_key_id":"` + awswaffake.AccessKeyID + `"}`),
		"malformed key":           []byte(`{"access_key_id":"akia bad","secret_access_key":"` + secret + `"}`),
		"secret with line break":  []byte(`{"access_key_id":"` + awswaffake.AccessKeyID + `","secret_access_key":"` + secret + `\r\nX-Evil: 1"}`),
		"session with line break": []byte(`{"access_key_id":"` + awswaffake.AccessKeyID + `","secret_access_key":"` + secret + `","session_token":"a\nb"}`),
		"extra document":          []byte(`{"access_key_id":"` + awswaffake.AccessKeyID + `","secret_access_key":"` + secret + `"}{}`),
	}
	for name, raw := range cases {
		calls := 0
		conn, err := New(config(), waf.Deps{
			HTTP: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
				calls++
				return nil, errors.New("no network")
			})},
			Secrets: vault{roleRef: raw},
			Now:     func() time.Time { return start },
			Owner:   owner,
		})
		if err != nil {
			t.Fatalf("connector could not be opened: %v", err)
		}
		_, err = conn.Status(context.Background(), member("192.0.2.25", firstAction))
		var failure *waf.Error
		if !errors.As(err, &failure) || failure.Kind != waf.Auth || failure.Code != "SECRET_INVALID" {
			t.Errorf("%s: expected SECRET_INVALID: %v", name, err)
			continue
		}
		if calls != 0 || strings.Contains(fmt.Sprintf("%v %#v", err, failure), secret) {
			t.Errorf("%s: a request was sent or the secret leaked", name)
		}
	}
	conn, err := New(config(), waf.Deps{HTTP: http.DefaultClient, Secrets: vault{}, Now: func() time.Time { return start }, Owner: owner})
	if err != nil {
		t.Fatalf("connector could not be opened: %v", err)
	}
	_, err = conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Auth, "SECRET_UNAVAILABLE")
}

func TestErrorsNeverCarrySecretsOrProviderText(t *testing.T) {
	leak := func(err error) {
		t.Helper()
		var failure *waf.Error
		if err == nil || !errors.As(err, &failure) {
			t.Fatalf("expected a classified error: %v", err)
		}
		text := fmt.Sprintf("%v %+v %#v", err, err, failure)
		for _, secret := range []string{awswaffake.SecretKey, awswaffake.SessionToken, awswaffake.AccessKeyID, "leakage"} {
			if strings.Contains(text, secret) {
				t.Fatalf("error carries a secret value or provider text: %s", text)
			}
		}
	}
	echo := func(req *http.Request) string {
		return req.Header.Get("Authorization") + " " + req.Header.Get("X-Amz-Security-Token")
	}
	transports := map[string]roundTrip{
		"connection error": func(req *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("leakage %s", echo(req))
		},
		"error body": func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusBadRequest)
			rec.WriteString(`{"__type":"leakage ` + echo(req) + `","message":"leakage ` + echo(req) + `"}`)
			return rec.Result(), nil
		},
		"unrecognized error type": func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.Header().Set("X-Amzn-Errortype", "Leakage_"+req.Header.Get("X-Amz-Security-Token"))
			rec.WriteHeader(http.StatusBadRequest)
			return rec.Result(), nil
		},
		"malformed body": func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteString(`{"IPSet":"leakage ` + echo(req))
			return rec.Result(), nil
		},
	}
	m := claimed("192.0.2.25", firstAction, ours)
	for name, transport := range transports {
		t.Run(name, func(t *testing.T) {
			conn, err := New(config(), waf.Deps{HTTP: &http.Client{Transport: transport}, Secrets: vault{roleRef: keys(awswaffake.SessionToken)}, Now: func() time.Time { return start }, Owner: owner})
			if err != nil {
				t.Fatalf("connector could not be opened: %v", err)
			}
			_, err = conn.Add(context.Background(), m)
			leak(err)
			_, err = conn.Status(context.Background(), m)
			leak(err)
			_, err = conn.Remove(context.Background(), m)
			leak(err)
			report, err := conn.Test(context.Background(), scope())
			if err != nil {
				leak(err)
			}
			raw, _ := json.Marshal(report)
			for _, secret := range []string{awswaffake.SecretKey, awswaffake.SessionToken, "leakage"} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Fatalf("report carries a secret value: %s", raw)
				}
			}
		})
	}
}

func canned(t *testing.T, status int, body string, seen *[]*http.Request) waf.Connector {
	t.Helper()
	transport := roundTrip(func(req *http.Request) (*http.Response, error) {
		if seen != nil {
			*seen = append(*seen, req)
		}
		rec := httptest.NewRecorder()
		rec.WriteHeader(status)
		rec.WriteString(body)
		return rec.Result(), nil
	})
	conn, err := New(config(), waf.Deps{HTTP: &http.Client{Transport: transport}, Secrets: vault{roleRef: keys("")}, Now: func() time.Time { return start }, Owner: owner})
	if err != nil {
		t.Fatalf("connector could not be opened: %v", err)
	}
	return conn
}

func TestMalformedAndOversizedRepliesAreErrors(t *testing.T) {
	set := func(fields string) string {
		return `{"IPSet":{` + fields + `},"LockToken":"00000000-0000-4000-8000-000000000001"}`
	}
	head := `"Name":"` + awswaffake.IPSetName + `","Id":"` + awswaffake.IPSetID + `","ARN":"arn:aws:wafv2:eu-central-1:123456789012:regional/ipset/x/y","IPAddressVersion":"IPV4",`
	cases := []struct {
		name string
		body string
		kind waf.Kind
		code string
	}{
		{"body over the limit", set(head+`"Addresses":[]`) + strings.Repeat(" ", 1<<20), waf.Rejected, "RESPONSE_TOO_LARGE"},
		{"unparseable address", set(head + `"Addresses":["192.0.2.25"]`), waf.Temporary, "RESPONSE_INVALID"},
		{"another set", set(`"Name":"other","Id":"` + awswaffake.IPSetID + `","ARN":"arn:x","IPAddressVersion":"IPV4","Addresses":[]`), waf.Temporary, "RESPONSE_INVALID"},
		{"unknown family", set(`"Name":"` + awswaffake.IPSetName + `","Id":"` + awswaffake.IPSetID + `","ARN":"arn:x","IPAddressVersion":"IPV5","Addresses":[]`), waf.Temporary, "RESPONSE_INVALID"},
		{"no lock token", `{"IPSet":{` + head + `"Addresses":[]}}`, waf.Temporary, "RESPONSE_INVALID"},
		{"no set", `{"LockToken":"00000000-0000-4000-8000-000000000001"}`, waf.Temporary, "RESPONSE_INVALID"},
		{"wrong type", set(head + `"Addresses":"192.0.2.25/32"`), waf.Temporary, "RESPONSE_INVALID"},
		{"extra document", set(head+`"Addresses":[]`) + `{}`, waf.Temporary, "RESPONSE_INVALID"},
	}
	m := claimed("192.0.2.25", firstAction, ours)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn := canned(t, http.StatusOK, c.body, nil)
			_, err := conn.Status(context.Background(), m)
			wantFailure(t, err, c.kind, c.code)
			_, err = conn.Add(context.Background(), m)
			wantFailure(t, err, c.kind, c.code)
			_, err = conn.Remove(context.Background(), m)
			wantFailure(t, err, c.kind, c.code)
		})
	}
	moved := canned(t, http.StatusFound, ``, nil)
	_, err := moved.Status(context.Background(), m)
	wantFailure(t, err, waf.Rejected, "UNEXPECTED_STATUS")
}

func TestEveryCallCarriesABoundedDeadline(t *testing.T) {
	var seen []*http.Request
	body := `{"IPSet":{"Name":"` + awswaffake.IPSetName + `","Id":"` + awswaffake.IPSetID + `","ARN":"arn:aws:wafv2:eu-central-1:123456789012:regional/ipset/x/y","IPAddressVersion":"IPV4","Addresses":["2001:db8::/32"]},"LockToken":"00000000-0000-4000-8000-000000000001"}`
	conn := canned(t, http.StatusOK, body, &seen)
	before := time.Now()
	if _, err := conn.Status(context.Background(), member("192.0.2.25", firstAction)); err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	if len(seen) != 1 {
		t.Fatalf("expected a single request: %d", len(seen))
	}
	req := seen[0]
	deadline, ok := req.Context().Deadline()
	if !ok || deadline.Sub(before) > 11*time.Second || deadline.Before(before) {
		t.Fatalf("request has no deadline or it is longer than 10 seconds: %v", deadline.Sub(before))
	}
	if req.Method != http.MethodPost || req.URL.String() != "https://wafv2.eu-central-1.amazonaws.com/" {
		t.Fatalf("request does not go to the official endpoint: %s %s", req.Method, req.URL)
	}
	china := config()
	china.Settings["region"] = "cn-north-1"
	steps, err := mustOpen(t, china).Preview(waf.OpStatus, member("192.0.2.25", firstAction))
	if err != nil || steps[0].URL != "https://wafv2.cn-north-1.amazonaws.com.cn/" {
		t.Fatalf("unexpected China partition endpoint: %+v %v", steps, err)
	}
}

func mustOpen(t *testing.T, cfg waf.Config) waf.Connector {
	t.Helper()
	conn, err := New(cfg, waf.Deps{HTTP: http.DefaultClient, Secrets: vault{}, Now: func() time.Time { return start }, Owner: owner})
	if err != nil {
		t.Fatalf("connector could not be opened: %v", err)
	}
	return conn
}

func TestUnreachableProviderIsTemporary(t *testing.T) {
	r := newRig(t)
	r.web.Close()
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Temporary, "CONNECT_FAILED")
	report, err := r.conn.Test(context.Background(), scope())
	wantFailure(t, err, waf.Temporary, "CONNECT_FAILED")
	if report.Reachable || report.Authorized || report.ScopeOK {
		t.Fatalf("unexpected unreachable provider report: %+v", report)
	}
}

func TestFakeWorksBehindAPathPrefix(t *testing.T) {
	for name, strip := range map[string]bool{"prefixed": false, "prefix removed": true} {
		t.Run(name, func(t *testing.T) {
			at := &clock{at: start}
			fake := awswaffake.New(at.Now, awswaffake.WithPrefix("/aws"))
			mux := http.NewServeMux()
			if strip {
				mux.Handle("/aws/", http.StripPrefix("/aws", fake.Handler()))
			} else {
				mux.Handle("/aws/", fake.Handler())
			}
			web := httptest.NewServer(mux)
			defer web.Close()
			conn, err := New(config(), waf.Deps{HTTP: web.Client(), Secrets: vault{roleRef: keys("")}, Now: at.Now, Endpoint: web.URL + "/aws", Owner: owner})
			if err != nil {
				t.Fatalf("connector could not be opened: %v", err)
			}
			got, err := conn.Add(context.Background(), member("192.0.2.25", firstAction))
			if err != nil || got.Presence != waf.Present || got.Owner != waf.OwnerOurs {
				t.Fatalf("add behind a prefix failed: %+v %v", got, err)
			}
			if calls := fake.Calls(); len(calls) != 3 || calls[0].Path != "/" {
				t.Fatalf("prefix was not stripped: %+v", calls)
			}
		})
	}
}
