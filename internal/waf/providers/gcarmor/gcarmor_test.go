package gcarmor

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/gcarmor/gcarmorfake"
)

var start = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

var sharedKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

var uuidShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

const groupPath = "/v1/projects/wafvox-demo/locations/global/addressGroups/wafvox-blocklist"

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
	fake   *gcarmorfake.Server
	vault  *vault
	conn   *connector
	cfg    waf.Config
	deps   waf.Deps
	server *httptest.Server
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: gcarmorfake.Host, Method: gcarmorfake.Method, Path: gcarmorfake.Path}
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
	fake := gcarmorfake.New(c.Now, gcarmorfake.WithPrefix("/sim/gcp"), gcarmorfake.WithKey(sharedKey()))
	handler := fake.Handler()
	for _, layer := range wrap {
		handler = layer(handler)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	v := &vault{values: map[string][]byte{gcarmorfake.IdentityRef: fake.KeyJSON()}}
	cfg := waf.Config{ID: "gca_demo_search", Version: 1, Provider: Provider, Name: "Cloud Armor / test", Mode: waf.ModeLive, Scope: scope(), Settings: fake.Settings()}
	deps := waf.Deps{HTTP: server.Client(), Secrets: v, Now: c.Now, Endpoint: server.URL + "/sim/gcp", Owner: "wafvox:demo/test"}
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

func apiRequests(fake *gcarmorfake.Server) []gcarmorfake.Request {
	var out []gcarmorfake.Request
	for _, request := range fake.Requests() {
		if request.Path != "/token" {
			out = append(out, request)
		}
	}
	return out
}

func TestSettingsAreValidatedStrictly(t *testing.T) {
	r := newRig(t)
	if r.conn.Provider() != "google_cloud_armor" || r.conn.Account() != "google_cloud_armor:wafvox-demo" {
		t.Fatalf("unexpected identity: %s %s", r.conn.Provider(), r.conn.Account())
	}
	if !slices.Contains(waf.Providers(), Provider) {
		t.Fatal("provider is not registered")
	}
	if r.vault.count() != 0 || len(r.fake.Requests()) != 0 {
		t.Fatal("vault or network was used during setup")
	}
	bad := map[string]func(*waf.Config, *waf.Deps){
		"missing key":          func(c *waf.Config, _ *waf.Deps) { delete(c.Settings, "policy") },
		"extra key":            func(c *waf.Config, _ *waf.Deps) { c.Settings["zone"] = "x" },
		"organization scope":   func(c *waf.Config, _ *waf.Deps) { c.Settings["project"] = "organizations/123456" },
		"project format":       func(c *waf.Config, _ *waf.Deps) { c.Settings["project"] = "Bad_Project" },
		"regional location":    func(c *waf.Config, _ *waf.Deps) { c.Settings["location"] = "europe-west1" },
		"group name":           func(c *waf.Config, _ *waf.Deps) { c.Settings["group_name"] = "9group/../x" },
		"policy name":          func(c *waf.Config, _ *waf.Deps) { c.Settings["policy"] = "Shop_Policy" },
		"priority text":        func(c *waf.Config, _ *waf.Deps) { c.Settings["priority"] = "abc" },
		"priority negative":    func(c *waf.Config, _ *waf.Deps) { c.Settings["priority"] = "-1" },
		"priority default":     func(c *waf.Config, _ *waf.Deps) { c.Settings["priority"] = "2147483647" },
		"priority zero prefix": func(c *waf.Config, _ *waf.Deps) { c.Settings["priority"] = "01" },
		"plain key":            func(c *waf.Config, _ *waf.Deps) { c.Settings["identity_ref"] = "{\"type\":\"service_account\"}" },
		"another provider":     func(c *waf.Config, _ *waf.Deps) { c.Provider = "cloudflare" },
		"endpoint scheme":      func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "ftp://127.0.0.1/x" },
		"endpoint query":       func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "http://127.0.0.1/x?y=1" },
		"no clock":             func(_ *waf.Config, d *waf.Deps) { d.Now = nil },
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
		t.Fatal("vault or network was used during validation")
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
	for _, code := range []string{"CLOUD_ARMOR_ENTERPRISE_REQUIRED", "PROJECT_SCOPE_ONLY", "SINGLE_ADDRESS_FAMILY", "NO_ENTRY_METADATA"} {
		if !hasLimit(caps.Limits, code) {
			t.Errorf("limit was not reported: %s", code)
		}
	}
	for _, permission := range []string{"networksecurity.addressGroups.get", "networksecurity.addressGroups.update", "compute.securityPolicies.get"} {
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
	m := member("192.0.2.25")
	got, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if got.RemoteRef != "192.0.2.25/32" || !got.CheckedAt.Equal(r.clock.Now()) || !got.ProviderExpiry.IsZero() {
		t.Fatalf("unexpected add result: %+v", got)
	}
	requests := r.fake.Requests()
	if len(requests) != 5 {
		t.Fatalf("unexpected request count: %d", len(requests))
	}
	tokens := r.fake.Tokens()
	if len(tokens) != 1 {
		t.Fatalf("unexpected token count: %d", len(tokens))
	}
	first := requests[0]
	form, err := url.ParseQuery(first.Body)
	if first.Method != "POST" || first.Path != "/token" || first.Query != "" || err != nil || first.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || len(form) != 2 || form.Get("grant_type") != gcarmorfake.GrantType || strings.Count(form.Get("assertion"), ".") != 2 {
		t.Fatalf("unexpected token request: %s %s", first.Method, first.Path)
	}
	assertion := r.fake.LastAssertion()
	want := gcarmorfake.Assertion{Algorithm: "RS256", Type: "JWT", KeyID: gcarmorfake.KeyID, Issuer: gcarmorfake.Email, Scope: gcarmorfake.Scope, Audience: gcarmorfake.Audience, IssuedAt: start.Unix(), Expires: start.Unix() + 3600}
	if assertion != want {
		t.Fatalf("unexpected JWT claim: %+v", assertion)
	}
	expected := []struct{ method, path string }{
		{"GET", groupPath},
		{"POST", groupPath + ":addItems"},
		{"GET", "/v1/projects/wafvox-demo/locations/global/operations/"},
		{"GET", groupPath},
	}
	for i, wanted := range expected {
		request := requests[i+1]
		if request.Method != wanted.method || request.Query != "" || request.Header.Get("Authorization") != "Bearer "+tokens[0] || request.Header.Get("Accept") != "application/json" {
			t.Fatalf("unexpected request %d: %s %s?%s", i+1, request.Method, request.Path, request.Query)
		}
		if i == 2 {
			if !strings.HasPrefix(request.Path, wanted.path) || len(request.Path) == len(wanted.path) {
				t.Fatalf("unexpected operation path: %s", request.Path)
			}
			continue
		}
		if request.Path != wanted.path {
			t.Fatalf("unexpected path on request %d: %s", i+1, request.Path)
		}
	}
	write := requests[2]
	var body struct {
		Items     []string `json:"items"`
		RequestID string   `json:"requestId"`
	}
	if err := json.Unmarshal([]byte(write.Body), &body); err != nil || write.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("add body could not be read: %v", err)
	}
	if !slices.Equal(body.Items, []string{"192.0.2.25/32"}) || !uuidShape.MatchString(body.RequestID) {
		t.Fatalf("unexpected add body: %s", write.Body)
	}
	if write.Body != `{"items":["192.0.2.25/32"],"requestId":"`+body.RequestID+`"}` {
		t.Fatalf("add body has extra fields: %s", write.Body)
	}
	if requests[1].Body != "" || requests[3].Body != "" || requests[4].Body != "" {
		t.Fatal("read request carries a body")
	}
	if !slices.Equal(r.fake.Items(), []string{"192.0.2.25/32"}) || r.fake.Writes() != 1 {
		t.Fatalf("unexpected group content: %v", r.fake.Items())
	}

	again := newRig(t)
	if _, err := again.conn.Add(context.Background(), m); err != nil {
		t.Fatalf("second add failed: %v", err)
	}
	other := member("192.0.2.26")
	other.OperationID = "act_01KCA0010100-add"
	if _, err := again.conn.Add(context.Background(), other); err != nil {
		t.Fatalf("third add failed: %v", err)
	}
	var ids []string
	for _, request := range again.fake.Requests() {
		if strings.HasSuffix(request.Path, ":addItems") {
			var sent struct {
				RequestID string `json:"requestId"`
			}
			json.Unmarshal([]byte(request.Body), &sent)
			ids = append(ids, sent.RequestID)
		}
	}
	if len(ids) != 2 || ids[0] != body.RequestID || ids[1] == body.RequestID || !uuidShape.MatchString(ids[1]) {
		t.Fatalf("request ID is not derived from the action ID: %v", ids)
	}
}

func TestRemoveDeletesOnlyTheClaimedEntry(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24", "203.0.113.9")
	if _, err := r.conn.Add(context.Background(), member("192.0.2.25")); err != nil {
		t.Fatalf("add failed: %v", err)
	}
	before := len(r.fake.Requests())
	m := claimed("192.0.2.25")
	m.OperationID = "act_01KCA0010099-unban"
	got, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if !got.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("unexpected check time: %v", got.CheckedAt)
	}
	requests := r.fake.Requests()[before:]
	if len(requests) != 4 || requests[0].Method != "GET" || requests[0].Path != groupPath || requests[1].Method != "POST" || requests[1].Path != groupPath+":removeItems" || requests[2].Method != "GET" || !strings.Contains(requests[2].Path, "/operations/") || requests[3].Path != groupPath {
		t.Fatalf("unexpected removal requests: %d", len(requests))
	}
	var body struct {
		Items     []string `json:"items"`
		RequestID string   `json:"requestId"`
	}
	if err := json.Unmarshal([]byte(requests[1].Body), &body); err != nil || !slices.Equal(body.Items, []string{"192.0.2.25/32"}) || !uuidShape.MatchString(body.RequestID) {
		t.Fatalf("unexpected removal body: %s", requests[1].Body)
	}
	if !slices.Equal(r.fake.Items(), []string{"198.51.100.0/24", "203.0.113.9"}) {
		t.Fatalf("customer entries changed: %v", r.fake.Items())
	}
	writes := r.fake.Writes()
	got, err = r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("repeated removal failed: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if r.fake.Writes() != writes {
		t.Fatal("wrote for a missing entry")
	}

	bare := claimed("203.0.113.9")
	if _, err := r.conn.Remove(context.Background(), bare); err != nil {
		t.Fatalf("bare-format entry could not be removed: %v", err)
	}
	last := r.fake.Requests()
	sent := ""
	for _, request := range last {
		if strings.HasSuffix(request.Path, ":removeItems") {
			sent = request.Body
		}
	}
	if !strings.Contains(sent, `"items":["203.0.113.9"]`) || !slices.Equal(r.fake.Items(), []string{"198.51.100.0/24"}) {
		t.Fatalf("entry was not removed in its stored form: %s %v", sent, r.fake.Items())
	}
}

func TestIPv6GroupAndFamilyMismatch(t *testing.T) {
	r := newRig(t)
	r.fake.SetType("IPV6")
	got, err := r.conn.Add(context.Background(), member("2001:db8::25"))
	if err != nil {
		t.Fatalf("IPv6 add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if got.RemoteRef != "2001:db8::25/128" || !slices.Equal(r.fake.Items(), []string{"2001:db8::25/128"}) {
		t.Fatalf("unexpected IPv6 entry: %+v %v", got, r.fake.Items())
	}
	state, err := r.conn.Status(context.Background(), claimed("2001:db8::25"))
	if err != nil {
		t.Fatalf("IPv6 status failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	writes := r.fake.Writes()
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Unsupported, "ADDRESS_FAMILY_MISMATCH")
	if r.fake.Writes() != writes {
		t.Fatal("wrote on a family mismatch")
	}
	gone, err := r.conn.Remove(context.Background(), claimed("2001:db8::25"))
	if err != nil {
		t.Fatalf("IPv6 removal failed: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if len(r.fake.Items()) != 0 {
		t.Fatalf("IPv6 entry was not removed: %v", r.fake.Items())
	}

	four := newRig(t)
	mapped, err := four.conn.Add(context.Background(), member("::ffff:192.0.2.77"))
	if err != nil || mapped.RemoteRef != "192.0.2.77/32" || !slices.Equal(four.fake.Items(), []string{"192.0.2.77/32"}) {
		t.Fatalf("mapped address was not written canonically: %+v %v %v", mapped, four.fake.Items(), err)
	}
}

func TestAsynchronousOperationCompletesLater(t *testing.T) {
	r := newRig(t)
	r.fake.Delay(30 * time.Second)
	m := member("192.0.2.25")
	got, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	if !strings.HasPrefix(got.Operation, "projects/wafvox-demo/locations/global/operations/") || got.RemoteRef != "192.0.2.25/32" {
		t.Fatalf("unexpected pending operation: %+v", got)
	}
	if len(r.fake.Items()) != 0 {
		t.Fatal("membership appeared before the operation finished")
	}
	polls := 0
	for _, request := range r.fake.Requests() {
		if strings.Contains(request.Path, "/operations/") {
			polls++
		}
	}
	if polls < 2 || polls > 8 {
		t.Fatalf("unexpected poll count: %d", polls)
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
	if state.Operation != got.Operation {
		t.Fatalf("pending operation name was lost: %q", state.Operation)
	}
	lost := m
	lost.Pending = ""
	state, err = r.conn.Status(context.Background(), lost)
	if err != nil {
		t.Fatalf("status without operation failed: %v", err)
	}
	wantStatus(t, state, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
	foreign := m
	foreign.Pending = "projects/other-project/locations/global/operations/operation-1"
	before := len(r.fake.Requests())
	if _, err := r.conn.Status(context.Background(), foreign); err != nil {
		t.Fatalf("status with a foreign operation name failed: %v", err)
	}
	for _, request := range r.fake.Requests()[before:] {
		if strings.Contains(request.Path, "other-project") {
			t.Fatal("foreign operation name was followed")
		}
	}
	r.clock.Advance(31 * time.Second)
	state, err = r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("completed status failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if state.Operation != "" || state.RemoteRef != "192.0.2.25/32" || !state.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("unexpected completed status: %+v", state)
	}
	state, err = r.conn.Status(context.Background(), lost)
	if err != nil {
		t.Fatalf("status after restart failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)

	r.fake.Delay(30 * time.Second)
	gone, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("asynchronous removal failed: %v", err)
	}
	wantStatus(t, gone, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	if gone.Operation == "" || gone.Operation == got.Operation {
		t.Fatalf("unexpected removal operation name: %q", gone.Operation)
	}
	r.clock.Advance(31 * time.Second)
	m.Pending = gone.Operation
	state, err = r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status after removal failed: %v", err)
	}
	wantStatus(t, state, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
}

func TestLostOperationFallsBackToMembership(t *testing.T) {
	r := newRig(t)
	r.fake.Delay(30 * time.Second)
	m := member("192.0.2.25")
	got, err := r.conn.Add(context.Background(), m)
	if err != nil || got.Presence != waf.Pending {
		t.Fatalf("unexpected add: %+v %v", got, err)
	}
	r.fake.Restart()
	m.Claimed, m.RemoteRef, m.Pending = true, got.RemoteRef, got.Operation
	state, err := r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status with a lost operation failed: %v", err)
	}
	wantStatus(t, state, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
	r.fake.Delay(0)
	r.clock.Advance(time.Minute)
	again, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("re-add failed: %v", err)
	}
	wantStatus(t, again, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if !slices.Equal(r.fake.Items(), []string{"192.0.2.25/32"}) {
		t.Fatalf("unexpected group content: %v", r.fake.Items())
	}
}

func TestFailedOperationIsReported(t *testing.T) {
	r := newRig(t)
	r.fake.FailNextOperation(9)
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Rejected, "OPERATION_FAILED")
	r.fake.FailNextOperation(8)
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Rejected, "OPERATION_FAILED")
	if r.fake.Writes() != 1 {
		t.Fatalf("retry within the same window started a new operation: %d", r.fake.Writes())
	}
	r.clock.Advance(time.Minute)
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	if r.fake.Writes() != 2 {
		t.Fatalf("a new request ID was not used in the next window: %d", r.fake.Writes())
	}
	r.clock.Advance(time.Minute)
	got, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("retry after failed operation: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	r.fake.Seed("203.0.113.200/32")
	if _, err := r.conn.Remove(context.Background(), claimed("192.0.2.25")); err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	r.clock.Advance(time.Minute)
	got, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("removed entry could not be re-added with the same action ID: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if !slices.Equal(r.fake.Items(), []string{"203.0.113.200/32", "192.0.2.25/32"}) {
		t.Fatalf("unexpected group content: %v", r.fake.Items())
	}
}

func TestResponseLostAfterApply(t *testing.T) {
	r := newRig(t)
	r.fake.DropNextWrite()
	m := member("192.0.2.25")
	_, err := r.conn.Add(context.Background(), m)
	wantFailure(t, err, waf.Unknown, "RESPONSE_LOST")
	if !slices.Equal(r.fake.Items(), []string{"192.0.2.25/32"}) || r.fake.Writes() != 1 {
		t.Fatalf("write was not applied: %v", r.fake.Items())
	}
	unclaimed, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("retry without owner failed: %v", err)
	}
	wantStatus(t, unclaimed, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	if unclaimed.RemoteRef != "" {
		t.Fatalf("entry without evidence was claimed: %+v", unclaimed)
	}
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
	if r.fake.Writes() != 0 {
		t.Fatal("wrote under the rate limit")
	}
	r.fake.FailNext(http.StatusServiceUnavailable, "")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	if r.fake.Writes() != 0 {
		t.Fatal("wrote after a read error")
	}
}

func TestConcurrentModificationIsAConflict(t *testing.T) {
	r := newRig(t)
	r.fake.ConflictNextWrite()
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Conflict, "VERSION_CONFLICT")
	if len(r.fake.Items()) != 0 {
		t.Fatal("membership appeared on conflict")
	}
	got, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if r.fake.Writes() != 1 {
		t.Fatalf("unexpected write count: %d", r.fake.Writes())
	}
}

func TestQuotaExceededIsRejected(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.1/32", "198.51.100.2/32")
	r.fake.SetCapacity(2)
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	for _, request := range r.fake.Requests() {
		if request.Method == "POST" && request.Path != "/token" {
			t.Fatal("write attempted to a full group")
		}
	}
	r.fake.SetCapacity(100)
	r.fake.FailNextWrite(http.StatusRequestEntityTooLarge)
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	if len(r.fake.Items()) != 2 {
		t.Fatalf("group changed on quota error: %v", r.fake.Items())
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
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal("error text contains a secret value")
	}
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "IDENTITY_REJECTED")
	if !slices.Equal(r.fake.Items(), []string{"192.0.2.25/32"}) {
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
	seeded := r.fake.Items()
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
	wide, err := r.conn.Remove(context.Background(), claimed("198.51.100.7"))
	if err != nil || wide.Presence == waf.Pending {
		t.Fatalf("unexpected wide range removal: %+v %v", wide, err)
	}
	wrong := claimed("192.0.2.25")
	wrong.RemoteRef = "192.0.2.99/32"
	kept, err := r.conn.Remove(context.Background(), wrong)
	if err != nil {
		t.Fatalf("removal with a mismatched reference failed: %v", err)
	}
	wantStatus(t, kept, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	state, err := r.conn.Status(context.Background(), wrong)
	if err != nil || state.Owner == waf.OwnerOurs {
		t.Fatalf("mismatched reference was claimed: %+v %v", state, err)
	}
	if r.fake.Writes() != 0 || !slices.Equal(r.fake.Items(), seeded) {
		t.Fatalf("customer entries were touched: writes=%d %v", r.fake.Writes(), r.fake.Items())
	}
}

func TestMemberMustMatchConnectionScope(t *testing.T) {
	r := newRig(t)
	other := member("192.0.2.25")
	other.Scope.Path = "/login"
	_, err := r.conn.Add(context.Background(), other)
	wantFailure(t, err, waf.Rejected, "SCOPE_MISMATCH")
	loop := member("192.0.2.25")
	loop.IP = netip.MustParseAddr("127.0.0.1")
	_, err = r.conn.Add(context.Background(), loop)
	wantFailure(t, err, waf.Rejected, "MEMBER_INVALID")
	_, err = r.conn.Remove(context.Background(), other)
	wantFailure(t, err, waf.Rejected, "SCOPE_MISMATCH")
	if len(r.fake.Requests()) != 0 {
		t.Fatal("network was used for an invalid member")
	}
}

func TestScopeIsVerifiedReadOnly(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0/24", "203.0.113.9")
	r.fake.AddReference(gcarmorfake.Reference{SecurityPolicy: gcarmorfake.PolicyURL(gcarmorfake.Policy), RulePriority: gcarmorfake.Priority})
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !report.Reachable || !report.Authorized || !report.ScopeOK || len(report.ScopeIssues) != 0 || len(report.Missing) != 0 {
		t.Fatalf("unexpected probe report: %+v", report)
	}
	if report.Plan != "CA_ENTERPRISE_PAYGO" || report.Quota == nil || report.Quota.Used != 2 || report.Quota.Limit != 100 || !report.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("unexpected plan or quota: %+v %+v", report.Plan, report.Quota)
	}
	if !report.Capabilities.IPv4 || report.Capabilities.IPv6 || !report.Capabilities.RouteScope || !hasLimit(report.Capabilities.Limits, "CLOUD_ARMOR_ENTERPRISE_REQUIRED") {
		t.Fatalf("unexpected capability report: %+v", report.Capabilities)
	}
	for _, permission := range []string{"networksecurity.addressGroups.get", "networksecurity.addressGroups.update", "compute.securityPolicies.get", "compute.projects.get"} {
		if !slices.Contains(report.Granted, permission) {
			t.Errorf("permission is not in the report: %s", permission)
		}
	}
	pages := 0
	for _, request := range apiRequests(r.fake) {
		switch {
		case strings.HasSuffix(request.Path, ":listReferences"):
			pages++
			if pages == 2 && !strings.Contains(request.Query, "pageToken=ref-1") {
				t.Fatalf("second page was requested without a token: %s", request.Query)
			}
		case strings.HasSuffix(request.Path, ":testIamPermissions"):
			if request.Method != "POST" || !strings.Contains(request.Body, "networksecurity.addressGroups.update") {
				t.Fatalf("unexpected permission probe: %s", request.Body)
			}
		case request.Method != "GET":
			t.Fatalf("probe wrote: %s %s", request.Method, request.Path)
		}
	}
	if pages != 2 || r.fake.Writes() != 0 {
		t.Fatalf("references were not paged: pages=%d writes=%d", pages, r.fake.Writes())
	}
	elsewhere := scope()
	elsewhere.Host = "admin.example.com"
	report, err = r.conn.Test(context.Background(), elsewhere)
	if err != nil || report.ScopeOK || !hasIssue(report, "HOST_NOT_BOUND") {
		t.Fatalf("another scope was accepted: %+v %v", report, err)
	}
}

func TestScopeRejections(t *testing.T) {
	bound := gcarmorfake.Expression(gcarmorfake.Group, gcarmorfake.Host, gcarmorfake.Method, gcarmorfake.Path)
	rule := func(action, expression string, preview bool) func(*gcarmorfake.Server) {
		return func(f *gcarmorfake.Server) {
			f.SetRule(gcarmorfake.Rule{Priority: gcarmorfake.Priority, Action: action, Expression: expression, Preview: preview})
		}
	}
	cases := []struct {
		name   string
		mutate func(*gcarmorfake.Server)
		code   string
	}{
		{"another hostname", rule("deny(403)", gcarmorfake.Expression(gcarmorfake.Group, "other.example.com", "GET", "/search"), false), "HOST_NOT_BOUND"},
		{"another method", rule("deny(403)", gcarmorfake.Expression(gcarmorfake.Group, gcarmorfake.Host, "POST", "/search"), false), "METHOD_NOT_BOUND"},
		{"another path", rule("deny(403)", gcarmorfake.Expression(gcarmorfake.Group, gcarmorfake.Host, "GET", "/login"), false), "PATH_NOT_BOUND"},
		{"no path condition", rule("deny(403)", "evaluateAddressGroup('wafvox-blocklist', origin.ip) && request.headers['host'] == 'shop.example.com' && request.method == 'GET'", false), "PATH_NOT_BOUND"},
		{"group only", rule("deny(403)", "evaluateAddressGroup('wafvox-blocklist', origin.ip)", false), "HOST_NOT_BOUND"},
		{"preview rule", rule("deny(403)", bound, true), "RULE_PREVIEW_ONLY"},
		{"allowing rule", rule("allow", bound, false), "RULE_NOT_DENY"},
		{"rate limit rule", rule("throttle", bound, false), "RULE_NOT_DENY"},
		{"expression containing or", rule("deny(403)", bound+" || origin.region_code == 'TR'", false), "RULE_EXPRESSION_NOT_PROVABLE"},
		{"extra condition", rule("deny(403)", bound+" && origin.region_code == 'TR'", false), "RULE_EXPRESSION_NOT_PROVABLE"},
		{"negated group", rule("deny(403)", "!"+bound, false), "RULE_EXPRESSION_NOT_PROVABLE"},
		{"exclusion list", rule("deny(403)", strings.Replace(bound, "origin.ip)", "origin.ip, ['192.0.2.0/24'])", 1), false), "RULE_EXPRESSION_NOT_PROVABLE"},
		{"another group", rule("deny(403)", gcarmorfake.Expression("other-group", gcarmorfake.Host, "GET", "/search"), false), "GROUP_NOT_REFERENCED"},
		{"organization group", rule("deny(403)", strings.Replace(bound, "evaluateAddressGroup", "evaluateOrganizationAddressGroup", 1), false), "ORGANIZATION_GROUP_MIXED"},
		{"user address", rule("deny(403)", strings.Replace(bound, "origin.ip", "origin.user_ip", 1), false), "ADDRESS_SOURCE_NOT_PROVEN"},
		{"rule without expression", rule("deny(403)", "", false), "RULE_EXPRESSION_MISSING"},
		{"no rule", func(f *gcarmorfake.Server) { f.RemoveRule(gcarmorfake.Priority) }, "RULE_NOT_FOUND"},
		{"used by another policy", func(f *gcarmorfake.Server) {
			f.AddReference(gcarmorfake.Reference{SecurityPolicy: gcarmorfake.PolicyURL("admin-policy"), RulePriority: 10})
		}, "LIST_SHARED"},
		{"used by a firewall", func(f *gcarmorfake.Server) {
			f.AddReference(gcarmorfake.Reference{FirewallPolicy: "projects/wafvox-demo/locations/global/firewallPolicies/core", RulePriority: 5})
		}, "LIST_SHARED"},
		{"second rule in the same policy", func(f *gcarmorfake.Server) {
			f.SetRule(gcarmorfake.Rule{Priority: 900, Action: "deny(403)", Expression: "evaluateAddressGroup('wafvox-blocklist', origin.ip)"})
		}, "LIST_SHARED"},
		{"purpose mismatch", func(f *gcarmorfake.Server) { f.SetPurpose("DEFAULT") }, "GROUP_PURPOSE_UNSUPPORTED"},
		{"standard tier", func(f *gcarmorfake.Server) { f.SetTier("CA_STANDARD") }, "ENTERPRISE_REQUIRED"},
		{"tier not reported", func(f *gcarmorfake.Server) { f.SetTier("") }, "ENTERPRISE_REQUIRED"},
		{"edge policy", func(f *gcarmorfake.Server) { f.SetPolicyType("CLOUD_ARMOR_EDGE") }, "POLICY_TYPE_UNSUPPORTED"},
		{"rule unreadable", func(f *gcarmorfake.Server) { f.Deny("compute.securityPolicies.get") }, "RULE_NOT_VERIFIED"},
		{"references unreadable", func(f *gcarmorfake.Server) { f.Deny("references") }, "REFERENCES_NOT_VERIFIED"},
		{"tier unreadable", func(f *gcarmorfake.Server) { f.Deny("compute.projects.get") }, "ENTERPRISE_NOT_VERIFIED"},
		{"group unreadable", func(f *gcarmorfake.Server) { f.Deny("networksecurity.addressGroups.get") }, "GROUP_NOT_VERIFIED"},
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
		if r.fake.Writes() != 0 {
			t.Errorf("%s: probe wrote", c.name)
		}
	}
}

func TestPermissionsAndReachabilityAreReported(t *testing.T) {
	r := newRig(t)
	r.fake.Deny("networksecurity.addressGroups.update")
	r.fake.Deny("compute.securityPolicies.get")
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !slices.Contains(report.Missing, "networksecurity.addressGroups.update") || !slices.Contains(report.Missing, "compute.securityPolicies.get") || slices.Contains(report.Granted, "networksecurity.addressGroups.update") || !slices.Contains(report.Granted, "networksecurity.addressGroups.get") {
		t.Fatalf("unexpected permission report: granted=%v missing=%v", report.Granted, report.Missing)
	}

	failing := newRig(t)
	failing.fake.AddReference(gcarmorfake.Reference{SecurityPolicy: gcarmorfake.PolicyURL(gcarmorfake.Policy), RulePriority: gcarmorfake.Priority})
	failing.fake.FailAfter(4, http.StatusInternalServerError, "")
	report, err = failing.conn.Test(context.Background(), scope())
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	if report.ScopeOK {
		t.Fatal("partially read references confirmed the scope")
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
	bad.Method = "TRACE"
	_, err = r.conn.Test(context.Background(), bad)
	wantFailure(t, err, waf.Rejected, "SCOPE_INVALID")
}

func TestTruncatedReadIsNeverAbsent(t *testing.T) {
	cut := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/addressGroups/"+gcarmorfake.Group) {
				next.ServeHTTP(w, r)
				return
			}
			recorder := httptest.NewRecorder()
			next.ServeHTTP(recorder, r)
			w.Header().Set("Content-Type", "application/json")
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
	if r.fake.Writes() != 0 {
		t.Fatal("wrote after a partial read")
	}

	huge := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/addressGroups/"+gcarmorfake.Group) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"name":"x","items":["` + strings.Repeat("1", 1<<20) + `"]}`))
		})
	}
	big := newRig(t, huge)
	_, err = big.conn.Add(context.Background(), member("192.0.2.77"))
	wantFailure(t, err, waf.Rejected, "RESPONSE_TOO_LARGE")
	if big.fake.Writes() != 0 {
		t.Fatal("wrote after a read over the limit")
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
	if methods(add) != "POST GET POST GET GET" || methods(status) != "POST GET" || methods(remove) != "POST GET POST GET GET" {
		t.Fatalf("unexpected preview steps: %q %q %q", methods(add), methods(status), methods(remove))
	}
	root := r.deps.Endpoint
	if add[0].URL != root+"/token" || add[1].URL != root+groupPath || add[2].URL != root+groupPath+":addItems" || remove[2].URL != root+groupPath+":removeItems" || add[4].URL != root+groupPath {
		t.Fatalf("unexpected preview addresses: %s %s", add[2].URL, remove[2].URL)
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
	for _, secret := range []string{"PRIVATE KEY", "ya29.", "eyJ", gcarmorfake.KeyID} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("preview contains a secret value: %s", secret)
		}
	}
	if _, err := r.conn.Add(context.Background(), m); err != nil {
		t.Fatalf("add failed: %v", err)
	}
	var sent string
	for _, request := range r.fake.Requests() {
		if strings.HasSuffix(request.Path, ":addItems") {
			sent = request.Body
		}
	}
	previewed, _ := json.Marshal(add[2].Body)
	if string(previewed) != sent {
		t.Fatalf("preview is not the same as the real body: %s / %s", previewed, sent)
	}
	if _, err := r.conn.Preview("purge", m); waf.KindOf(err) != waf.Rejected {
		t.Fatalf("unknown operation was previewed: %v", err)
	}
	loop := m
	loop.IP = netip.MustParseAddr("127.0.0.1")
	if _, err := r.conn.Preview(waf.OpAdd, loop); waf.KindOf(err) != waf.Rejected {
		t.Fatalf("invalid member was previewed: %v", err)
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
	if r.fake.TokenCalls() != 2 || r.vault.count() != 2 {
		t.Fatalf("token was not refreshed before expiry: %d %d", r.fake.TokenCalls(), r.vault.count())
	}
	if got := r.fake.LastAssertion(); got.IssuedAt != r.clock.Now().Unix() || got.Expires != r.clock.Now().Unix()+3600 {
		t.Fatalf("refreshed claim does not use the fake clock: %+v", got)
	}
	requests := apiRequests(r.fake)
	last := requests[len(requests)-1].Header.Get("Authorization")
	first := requests[0].Header.Get("Authorization")
	if last == first || len(r.fake.Tokens()) != 2 {
		t.Fatal("refreshed token was not used")
	}

	r.fake.Restart()
	if _, err := r.conn.Status(context.Background(), m); err != nil {
		t.Fatalf("status after restart failed: %v", err)
	}
	if r.fake.TokenCalls() != 3 {
		t.Fatalf("invalid token was not refreshed: %d", r.fake.TokenCalls())
	}
}

func TestSecretsNeverAppearInErrors(t *testing.T) {
	r := newRig(t)
	garbage, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "a@b.iam.gserviceaccount.com", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("SECRETMATERIAL")}))})
	r.vault.values[gcarmorfake.IdentityRef] = garbage
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "IDENTITY_INVALID")
	if strings.Contains(err.Error(), "U0VDUkVU") || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal("error text contains the key")
	}
	var key map[string]string
	json.Unmarshal(r.fake.KeyJSON(), &key)
	key["token_uri"] = "https://attacker.example.net/token"
	redirected, _ := json.Marshal(key)
	r.vault.values[gcarmorfake.IdentityRef] = redirected
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "IDENTITY_INVALID")
	key["token_uri"] = gcarmorfake.Audience
	key["type"] = "authorized_user"
	user, _ := json.Marshal(key)
	r.vault.values[gcarmorfake.IdentityRef] = user
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "IDENTITY_INVALID")
	r.vault.fail = true
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "SECRET_UNAVAILABLE")
	if strings.Contains(err.Error(), "vault") || strings.Contains(err.Error(), "agent://") {
		t.Fatal("error text contains vault detail")
	}
	if len(r.fake.Requests()) != 0 {
		t.Fatal("network was used with an invalid credential")
	}

	other := newRig(t)
	stranger, _ := rsa.GenerateKey(rand.Reader, 2048)
	wrong := gcarmorfake.New(other.clock.Now, gcarmorfake.WithKey(stranger))
	other.vault.values[gcarmorfake.IdentityRef] = wrong.KeyJSON()
	_, err = other.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "IDENTITY_REJECTED")
	if strings.Contains(err.Error(), "invalid_grant") || strings.Contains(err.Error(), "Invalid") {
		t.Fatal("error text contains the provider response")
	}
}
