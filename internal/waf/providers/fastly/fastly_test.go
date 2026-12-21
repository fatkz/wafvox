package fastly

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/fastly/fastlyfake"
)

var start = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

const (
	owner       = "wafvox:demo/test"
	marker      = owner + " act_01KCA0010099"
	aclPath     = "/service/" + fastlyfake.ServiceID + "/acl/" + fastlyfake.ACLID
	versionPath = "/service/" + fastlyfake.ServiceID + "/version/7"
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
	fake   *fastlyfake.Server
	vault  *vault
	conn   *connector
	cfg    waf.Config
	deps   waf.Deps
	server *httptest.Server
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: fastlyfake.Host, Method: fastlyfake.Method, Path: fastlyfake.Path}
}

func member(ip string) waf.Member {
	return waf.Member{ActionID: "act_01KCA0010099", OperationID: "act_01KCA0010099-add", IP: netip.MustParseAddr(ip), Scope: scope(), ReasonCode: "REPEATED_VERIFIED_HIGH", RequestedAt: start, ExpiresAt: start.Add(10 * time.Minute)}
}

func claimed(ip, ref string) waf.Member {
	m := member(ip)
	m.Claimed = true
	m.RemoteRef = ref
	return m
}

func newRig(t *testing.T, wrap ...func(http.Handler) http.Handler) *rig {
	t.Helper()
	c := &clock{at: start}
	fake := fastlyfake.New(c.Now, fastlyfake.WithPrefix("/sim/fastly"))
	handler := fake.Handler()
	for _, layer := range wrap {
		handler = layer(handler)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	v := &vault{values: map[string][]byte{fastlyfake.TokenRef: []byte(fastlyfake.Token + "\n")}}
	cfg := waf.Config{ID: "fastly_demo_search", Version: 1, Provider: Provider, Name: "Fastly / test", Mode: waf.ModeLive, Scope: scope(), Settings: fake.Settings()}
	deps := waf.Deps{HTTP: server.Client(), Secrets: v, Now: c.Now, Endpoint: server.URL + "/sim/fastly", Owner: owner}
	opened, err := waf.Open(cfg, deps)
	if err != nil {
		t.Fatalf("connector could not be opened: %v", err)
	}
	conn, ok := opened.(*connector)
	if !ok {
		t.Fatalf("unexpected connector type: %T", opened)
	}
	return &rig{clock: c, fake: fake, vault: v, conn: conn, cfg: cfg, deps: deps, server: server}
}

func wantFailure(t *testing.T, err error, kind waf.Kind, code string) {
	t.Helper()
	if err == nil || waf.KindOf(err) != kind || waf.CodeOf(err) != code {
		t.Fatalf("unexpected error: %v (kind=%q code=%q), want %q/%q", err, waf.KindOf(err), waf.CodeOf(err), kind, code)
	}
}

func wantStatus(t *testing.T, got waf.Status, presence waf.Presence, own waf.Owner, evidence string) {
	t.Helper()
	if got.Presence != presence || got.Owner != own || got.Evidence != evidence {
		t.Fatalf("unexpected status: %+v, want %s/%s/%s", got, presence, own, evidence)
	}
}

func hasIssue(report waf.Report, code string) bool {
	return slices.ContainsFunc(report.ScopeIssues, func(l waf.Limit) bool { return l.Code == code })
}

func hasLimit(limits []waf.Limit, code string) bool {
	return slices.ContainsFunc(limits, func(l waf.Limit) bool { return l.Code == code })
}

func ids(fake *fastlyfake.Server) []string {
	var out []string
	for _, entry := range fake.Entries() {
		out = append(out, entry.ID)
	}
	return out
}

func countMethod(fake *fastlyfake.Server, method string) int {
	total := 0
	for _, request := range fake.Requests() {
		if request.Method == method {
			total++
		}
	}
	return total
}

func TestSettingsAreValidatedStrictly(t *testing.T) {
	r := newRig(t)
	if r.conn.Provider() != "fastly_edge_acl" || r.conn.Account() != "fastly_edge_acl:"+fastlyfake.ServiceID {
		t.Fatalf("unexpected identity: %s %s", r.conn.Provider(), r.conn.Account())
	}
	if !slices.Contains(waf.Providers(), Provider) {
		t.Fatal("provider is not registered")
	}
	bad := map[string]func(*waf.Config, *waf.Deps){
		"missing key":            func(c *waf.Config, _ *waf.Deps) { delete(c.Settings, "condition_id") },
		"extra key":              func(c *waf.Config, _ *waf.Deps) { c.Settings["version"] = "7" },
		"service id":             func(c *waf.Config, _ *waf.Deps) { c.Settings["service_id"] = "abc/../def" },
		"service short":          func(c *waf.Config, _ *waf.Deps) { c.Settings["service_id"] = "abc" },
		"list id":                func(c *waf.Config, _ *waf.Deps) { c.Settings["acl_id"] = "list?x=1" },
		"condition name control": func(c *waf.Config, _ *waf.Deps) { c.Settings["condition_id"] = "a\tb" },
		"condition name long":    func(c *waf.Config, _ *waf.Deps) { c.Settings["condition_id"] = strings.Repeat("k", 256) },
		"plain key":              func(c *waf.Config, _ *waf.Deps) { c.Settings["token_ref"] = fastlyfake.Token },
		"another provider":       func(c *waf.Config, _ *waf.Deps) { c.Provider = "cloudflare" },
		"endpoint scheme":        func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "gopher://127.0.0.1" },
		"endpoint query":         func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "http://127.0.0.1/x#y" },
		"no owner":               func(_ *waf.Config, d *waf.Deps) { d.Owner = "" },
		"owner with line break":  func(_ *waf.Config, d *waf.Deps) { d.Owner = "wafvox\nx" },
		"no vault":               func(_ *waf.Config, d *waf.Deps) { d.Secrets = nil },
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

func TestCapabilitiesNeverClaimEnforcement(t *testing.T) {
	r := newRig(t)
	caps := r.conn.Capabilities()
	if !caps.Block || !caps.Remove || !caps.ReadMembership || !caps.RouteScope || !caps.LocalExpiry || !caps.IPv4 || !caps.IPv6 {
		t.Fatalf("capabilities are missing: %+v", caps)
	}
	if caps.ProviderExpiry || caps.NotifyOnly || caps.PublishList {
		t.Fatalf("unsupported capability was reported: %+v", caps)
	}
	for _, code := range []string{"ENFORCEMENT_NOT_OBSERVED", "ACL_ENTRY_LIMIT", "WRITE_RATE_LIMIT"} {
		if !hasLimit(caps.Limits, code) {
			t.Errorf("limit was not reported: %s", code)
		}
	}
	if len(caps.Permissions) == 0 {
		t.Fatal("required permission was not reported")
	}
}

func TestAddSendsExactWireCalls(t *testing.T) {
	r := newRig(t)
	got, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	entries := r.fake.Entries()
	if len(entries) != 1 || entries[0].IP != "192.0.2.25" || entries[0].Subnet != 32 || entries[0].Negated || entries[0].Comment != marker {
		t.Fatalf("unexpected list entry: %+v", entries)
	}
	if got.RemoteRef != entries[0].ID || !got.CheckedAt.Equal(r.clock.Now()) || got.Operation != "" || !got.ProviderExpiry.IsZero() {
		t.Fatalf("unexpected add result: %+v", got)
	}
	requests := r.fake.Requests()
	if len(requests) != 3 {
		t.Fatalf("unexpected request count: %d", len(requests))
	}
	expected := []struct{ method, path, query, body string }{
		{"GET", aclPath + "/entries", "direction=ascend&page=1&per_page=100&sort=created", ""},
		{"POST", aclPath + "/entry", "", `{"ip":"192.0.2.25","subnet":32,"negated":0,"comment":"` + marker + `"}`},
		{"GET", aclPath + "/entry/" + entries[0].ID, "", ""},
	}
	for i, wanted := range expected {
		request := requests[i]
		if request.Method != wanted.method || request.Path != wanted.path || request.Query != wanted.query || request.Body != wanted.body {
			t.Fatalf("unexpected request %d: %s %s?%s %s", i, request.Method, request.Path, request.Query, request.Body)
		}
		if request.Header.Get("Fastly-Key") != fastlyfake.Token || request.Header.Get("Accept") != "application/json" || request.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected headers on request %d", i)
		}
		if (request.Header.Get("Content-Type") == "application/json") != (wanted.method == "POST") {
			t.Fatalf("unexpected content type on request %d: %q", i, request.Header.Get("Content-Type"))
		}
	}
	if r.vault.count() != 1 {
		t.Fatalf("unexpected vault call count: %d", r.vault.count())
	}
	again, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("repeated add failed: %v", err)
	}
	wantStatus(t, again, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if again.RemoteRef != entries[0].ID || r.fake.Writes() != 1 {
		t.Fatalf("repeated add wrote: %+v", again)
	}
}

func TestReadsConsumeEveryPage(t *testing.T) {
	r := newRig(t)
	for i := range 230 {
		r.fake.Seed(fmt.Sprintf("198.51.%d.%d", 100+i/200, 1+i%200), 32, false, "customer")
	}
	mine := r.fake.Seed("192.0.2.25", 32, false, marker)
	for i := range 19 {
		r.fake.Seed(fmt.Sprintf("203.0.113.%d", 1+i), -1, false, "")
	}
	other := r.fake.Seed("2001:db8::25", 128, false, owner+" act_01KCA0010100")
	state, err := r.conn.Status(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if state.RemoteRef != mine {
		t.Fatalf("unexpected entry id: %s", state.RemoteRef)
	}
	var queries []string
	for _, request := range r.fake.Requests() {
		queries = append(queries, request.Query)
	}
	if !slices.Equal(queries, []string{"direction=ascend&page=1&per_page=100&sort=created", "direction=ascend&page=2&per_page=100&sort=created", "direction=ascend&page=3&per_page=100&sort=created"}) {
		t.Fatalf("unexpected paging: %v", queries)
	}
	members, err := r.conn.Members(context.Background())
	if err != nil {
		t.Fatalf("member listing failed: %v", err)
	}
	want := []waf.Remote{{IP: netip.MustParseAddr("192.0.2.25"), RemoteRef: mine, Owner: waf.OwnerOurs}, {IP: netip.MustParseAddr("2001:db8::25"), RemoteRef: other, Owner: waf.OwnerOurs}}
	if !slices.Equal(members, want) {
		t.Fatalf("unexpected member list: %+v", members)
	}

	exact := newRig(t)
	for i := range 100 {
		exact.fake.Seed(fmt.Sprintf("198.51.100.%d", 1+i), 32, false, "customer")
	}
	state, err = exact.conn.Status(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("full page status failed: %v", err)
	}
	wantStatus(t, state, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
	if len(exact.fake.Requests()) != 2 {
		t.Fatalf("next page was not requested after a full page: %d", len(exact.fake.Requests()))
	}

	failing := newRig(t)
	for i := range 150 {
		failing.fake.Seed(fmt.Sprintf("198.51.100.%d", 1+i), 32, false, "customer")
	}
	failing.fake.Seed("192.0.2.25", 32, false, "customer")
	failing.fake.FailAfter(1, http.StatusBadGateway, "")
	_, err = failing.conn.Status(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	failing.fake.FailAfter(1, http.StatusBadGateway, "")
	_, err = failing.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	failing.fake.FailAfter(1, http.StatusBadGateway, "")
	_, err = failing.conn.Members(context.Background())
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	if failing.fake.Writes() != 0 {
		t.Fatal("wrote after a partial read")
	}
}

func TestRemoveDeletesOnlyOurEntry(t *testing.T) {
	r := newRig(t)
	customer := r.fake.Seed("198.51.100.0", 24, false, "office")
	added, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	skip := len(r.fake.Requests())
	unclaimed, err := r.conn.Remove(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("removal without owner failed: %v", err)
	}
	wantStatus(t, unclaimed, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if countMethod(r.fake, "DELETE") != 0 {
		t.Fatal("unclaimed member was removed")
	}
	skip = len(r.fake.Requests())
	got, err := r.conn.Remove(context.Background(), claimed("192.0.2.25", added.RemoteRef))
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if !got.CheckedAt.Equal(r.clock.Now()) {
		t.Fatalf("unexpected check time: %v", got.CheckedAt)
	}
	requests := r.fake.Requests()[skip:]
	if len(requests) != 3 || requests[0].Method != "GET" || requests[0].Path != aclPath+"/entries" || requests[1].Method != "DELETE" || requests[1].Path != aclPath+"/entry/"+added.RemoteRef || requests[1].Body != "" || requests[1].Query != "" || requests[2].Method != "GET" || requests[2].Path != aclPath+"/entries" {
		t.Fatalf("unexpected removal requests: %d", len(requests))
	}
	if !slices.Equal(ids(r.fake), []string{customer}) {
		t.Fatalf("customer entry changed: %v", ids(r.fake))
	}
	writes := r.fake.Writes()
	got, err = r.conn.Remove(context.Background(), claimed("192.0.2.25", added.RemoteRef))
	if err != nil {
		t.Fatalf("repeated removal failed: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if r.fake.Writes() != writes {
		t.Fatal("wrote for a missing entry")
	}

	raced := newRig(t)
	entry, err := raced.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	raced.fake.BeforeNextWrite(func(s *fastlyfake.Server) { s.DeleteLocked(entry.RemoteRef) })
	got, err = raced.conn.Remove(context.Background(), claimed("192.0.2.25", entry.RemoteRef))
	if err != nil {
		t.Fatalf("concurrently deleted entry returned an error: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)

	stale := newRig(t)
	stale.fake.Seed("192.0.2.25", 32, false, marker)
	duplicate := stale.fake.Seed("192.0.2.26", 32, false, marker)
	got, err = stale.conn.Remove(context.Background(), claimed("192.0.2.25", "ENT9999999999999999999"))
	if err != nil {
		t.Fatalf("removal with a stale reference failed: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if !slices.Equal(ids(stale.fake), []string{duplicate}) {
		t.Fatalf("marked entry was not cleaned up or another one was removed: %v", ids(stale.fake))
	}
	kept, err := stale.conn.Remove(context.Background(), claimed("192.0.2.25", duplicate))
	if err != nil {
		t.Fatalf("removal with a reference belonging to another address failed: %v", err)
	}
	if kept.Presence == waf.Pending || !slices.Equal(ids(stale.fake), []string{duplicate}) {
		t.Fatalf("another address's entry was removed: %+v %v", kept, ids(stale.fake))
	}
}

func TestIPv6Entries(t *testing.T) {
	r := newRig(t)
	got, err := r.conn.Add(context.Background(), member("2001:db8::25"))
	if err != nil {
		t.Fatalf("IPv6 add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if body := r.fake.Requests()[1].Body; body != `{"ip":"2001:db8::25","subnet":128,"negated":0,"comment":"`+marker+`"}` {
		t.Fatalf("unexpected IPv6 body: %s", body)
	}
	r.fake.Seed("2001:db8:ffff::", 48, false, "customer")
	wide, err := r.conn.Add(context.Background(), member("2001:db8:ffff::7"))
	if err != nil {
		t.Fatalf("wide IPv6 range failed: %v", err)
	}
	wantStatus(t, wide, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	mapped, err := r.conn.Add(context.Background(), member("::ffff:192.0.2.77"))
	if err != nil {
		t.Fatalf("mapped address failed: %v", err)
	}
	entries := r.fake.Entries()
	if last := entries[len(entries)-1]; last.IP != "192.0.2.77" || last.Subnet != 32 || mapped.RemoteRef != last.ID {
		t.Fatalf("mapped address was not written canonically: %+v", last)
	}
	state, err := r.conn.Status(context.Background(), claimed("2001:db8::25", got.RemoteRef))
	if err != nil {
		t.Fatalf("IPv6 status failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	gone, err := r.conn.Remove(context.Background(), claimed("2001:db8::25", got.RemoteRef))
	if err != nil {
		t.Fatalf("IPv6 removal failed: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
}

func TestDelayedVisibilityIsPendingNotPresent(t *testing.T) {
	r := newRig(t)
	r.fake.Delay(30 * time.Second)
	m := member("192.0.2.25")
	got, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	if got.RemoteRef == "" || got.Operation != "entry:"+got.RemoteRef {
		t.Fatalf("unexpected pending operation: %+v", got)
	}
	m.Claimed, m.RemoteRef, m.Pending = true, got.RemoteRef, got.Operation
	state, err := r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	wantStatus(t, state, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	lost := m
	lost.Pending = ""
	state, err = r.conn.Status(context.Background(), lost)
	if err != nil {
		t.Fatalf("status without operation failed: %v", err)
	}
	wantStatus(t, state, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
	r.clock.Advance(31 * time.Second)
	state, err = r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("completed status failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if state.Operation != "" || state.RemoteRef != got.RemoteRef {
		t.Fatalf("unexpected completed status: %+v", state)
	}
	state, err = r.conn.Status(context.Background(), lost)
	if err != nil {
		t.Fatalf("status after restart failed: %v", err)
	}
	wantStatus(t, state, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if r.fake.Writes() != 1 {
		t.Fatalf("unexpected write count: %d", r.fake.Writes())
	}
}

func TestResponseLostAfterApply(t *testing.T) {
	r := newRig(t)
	r.fake.DropNextWrite()
	m := member("192.0.2.25")
	_, err := r.conn.Add(context.Background(), m)
	wantFailure(t, err, waf.Unknown, "RESPONSE_LOST")
	if len(r.fake.Entries()) != 1 || r.fake.Writes() != 1 {
		t.Fatalf("write was not applied: %+v", r.fake.Entries())
	}
	retried, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	wantStatus(t, retried, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if retried.RemoteRef != r.fake.Entries()[0].ID || r.fake.Writes() != 1 {
		t.Fatalf("retry wrote a second time: %+v writes=%d", retried, r.fake.Writes())
	}
	r.fake.DropNextWrite()
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25", retried.RemoteRef))
	wantFailure(t, err, waf.Unknown, "RESPONSE_LOST")
	gone, err := r.conn.Remove(context.Background(), claimed("192.0.2.25", retried.RemoteRef))
	if err != nil {
		t.Fatalf("removal retry failed: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
	if r.fake.Writes() != 2 {
		t.Fatalf("removal retry wrote again: %d", r.fake.Writes())
	}
}

func TestRateLimitCarriesRetryAfter(t *testing.T) {
	r := newRig(t)
	r.fake.FailNext(http.StatusTooManyRequests, "17")
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	var failure *waf.Error
	if !errors.As(err, &failure) || failure.RetryAfter != 17*time.Second {
		t.Fatalf("unexpected retry delay: %+v", failure)
	}
	r.fake.LimitUntil(start.Add(2 * time.Minute))
	_, err = r.conn.Status(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	if !errors.As(err, &failure) || failure.RetryAfter != 2*time.Minute {
		t.Fatalf("reset time was not used: %+v", failure)
	}
	r.fake.FailAfter(1, http.StatusTooManyRequests, "5")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	if r.fake.Writes() != 0 {
		t.Fatal("wrote under the rate limit")
	}
}

func TestConcurrentCustomerEntryIsAConflict(t *testing.T) {
	r := newRig(t)
	r.fake.BeforeNextWrite(func(s *fastlyfake.Server) { s.SeedLocked("192.0.2.25", 32, false, "customer added") })
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Conflict, "VERSION_CONFLICT")
	if r.fake.Writes() != 0 {
		t.Fatal("write was applied on conflict")
	}
	got, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	if got.RemoteRef != "" || len(r.fake.Entries()) != 1 || r.fake.Writes() != 0 {
		t.Fatalf("customer entry was claimed: %+v", got)
	}
}

func TestQuotaExceededIsRejected(t *testing.T) {
	r := newRig(t)
	for i := range 1000 {
		r.fake.Seed(fmt.Sprintf("198.51.%d.%d", 100+i/250, 1+i%250), 32, false, "customer")
	}
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	if len(r.fake.Entries()) != 1000 || countMethod(r.fake, "GET") != 11 {
		t.Fatalf("unexpected quota read: %d entries %d reads", len(r.fake.Entries()), countMethod(r.fake, "GET"))
	}

	small := newRig(t)
	small.fake.Seed("198.51.100.1", 32, false, "customer")
	small.fake.SetQuota(1)
	_, err = small.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Rejected, "REQUEST_REJECTED")
	if strings.Contains(err.Error(), "Exceeding") {
		t.Fatal("error text contains the provider response")
	}
}

func TestRevokedCredentialIsAnAuthFailure(t *testing.T) {
	r := newRig(t)
	added, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	r.fake.Revoke()
	_, err = r.conn.Status(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	if strings.Contains(err.Error(), fastlyfake.Token) || strings.Contains(err.Error(), "credentials") {
		t.Fatal("error text contains a secret value or the provider response")
	}
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25", added.RemoteRef))
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	_, err = r.conn.Add(context.Background(), member("192.0.2.26"))
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	if len(r.fake.Entries()) != 1 {
		t.Fatal("wrote with a revoked credential")
	}
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil || !report.Reachable || report.Authorized || report.ScopeOK {
		t.Fatalf("unexpected revoked credential probe: %+v %v", report, err)
	}
}

func TestCustomerEntriesAreNeverClaimedOrRemoved(t *testing.T) {
	r := newRig(t)
	exact := r.fake.Seed("192.0.2.25", 32, false, "security team")
	r.fake.Seed("198.51.100.0", 24, false, "")
	r.fake.Seed("203.0.113.9", -1, false, "not: "+marker)
	r.fake.Seed("203.0.113.10", 32, false, owner)
	r.fake.Seed("203.0.113.11", 32, false, owner+"x act_01KCA0010099")
	seeded := ids(r.fake)
	for _, ip := range []string{"192.0.2.25", "198.51.100.7", "203.0.113.9", "203.0.113.10", "203.0.113.11"} {
		got, err := r.conn.Add(context.Background(), member(ip))
		if err != nil {
			t.Fatalf("%s add failed: %v", ip, err)
		}
		wantStatus(t, got, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
		if got.RemoteRef != "" {
			t.Fatalf("%s customer entry was claimed: %+v", ip, got)
		}
		state, err := r.conn.Status(context.Background(), claimed(ip, exact))
		if err != nil || state.Presence != waf.Present || state.Owner != waf.OwnerForeign {
			t.Fatalf("unexpected %s status: %+v %v", ip, state, err)
		}
		gone, err := r.conn.Remove(context.Background(), claimed(ip, ""))
		if err != nil || gone.Owner == waf.OwnerOurs || gone.Presence == waf.Pending {
			t.Fatalf("unexpected %s removal: %+v %v", ip, gone, err)
		}
	}
	kept, err := r.conn.Remove(context.Background(), claimed("192.0.2.25", exact))
	if err != nil {
		t.Fatalf("removal with a customer reference failed: %v", err)
	}
	wantStatus(t, kept, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	members, err := r.conn.Members(context.Background())
	if err != nil || len(members) != 0 {
		t.Fatalf("customer entries were counted as members: %+v %v", members, err)
	}
	if r.fake.Writes() != 0 || !slices.Equal(ids(r.fake), seeded) {
		t.Fatalf("customer entries were touched: writes=%d", r.fake.Writes())
	}

	excepted := newRig(t)
	excepted.fake.Seed("198.51.100.0", 24, false, "blocked network")
	excepted.fake.Seed("198.51.100.7", 32, true, "exception")
	_, err = excepted.conn.Add(context.Background(), member("198.51.100.7"))
	wantFailure(t, err, waf.Rejected, "CUSTOMER_EXCEPTION")
	state, err := excepted.conn.Status(context.Background(), member("198.51.100.7"))
	if err != nil {
		t.Fatalf("exception status failed: %v", err)
	}
	wantStatus(t, state, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
	if excepted.fake.Writes() != 0 {
		t.Fatal("customer exception was overwritten")
	}
}

func TestMemberMustMatchConnectionScope(t *testing.T) {
	r := newRig(t)
	other := member("192.0.2.25")
	other.Scope.Method = "POST"
	_, err := r.conn.Add(context.Background(), other)
	wantFailure(t, err, waf.Rejected, "SCOPE_MISMATCH")
	loop := member("192.0.2.25")
	loop.IP = netip.MustParseAddr("::1")
	_, err = r.conn.Add(context.Background(), loop)
	wantFailure(t, err, waf.Rejected, "MEMBER_INVALID")
	bad := claimed("192.0.2.25", "../../../service/x")
	_, err = r.conn.Remove(context.Background(), bad)
	wantFailure(t, err, waf.Rejected, "REMOTE_REF_INVALID")
	if len(r.fake.Requests()) != 0 || r.vault.count() != 0 {
		t.Fatal("network or vault was used for an invalid member")
	}
}

func TestScopeIsVerifiedReadOnly(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.0", 24, false, "office")
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !report.Reachable || !report.Authorized || !report.ScopeOK || len(report.ScopeIssues) != 0 || len(report.Missing) != 0 {
		t.Fatalf("unexpected probe report: %+v", report)
	}
	if report.Quota == nil || report.Quota.Used != 1 || report.Quota.Limit != 1000 || !report.CheckedAt.Equal(r.clock.Now()) || !hasLimit(report.Capabilities.Limits, "ENFORCEMENT_NOT_OBSERVED") {
		t.Fatalf("unexpected quota or limit: %+v", report)
	}
	var seen []string
	for _, request := range r.fake.Requests() {
		if request.Method != "GET" || request.Body != "" {
			t.Fatalf("probe wrote: %s %s", request.Method, request.Path)
		}
		seen = append(seen, request.Path)
	}
	wanted := []string{"/tokens/self", "/service/" + fastlyfake.ServiceID, versionPath + "/acl", versionPath + "/condition", versionPath + "/response_object", versionPath + "/snippet", versionPath + "/vcl", aclPath + "/entries"}
	if !slices.Equal(seen, wanted) {
		t.Fatalf("unexpected probe requests: %v", seen)
	}
	elsewhere := scope()
	elsewhere.Method = "POST"
	report, err = r.conn.Test(context.Background(), elsewhere)
	if err != nil || report.ScopeOK || !hasIssue(report, "METHOD_NOT_BOUND") {
		t.Fatalf("another scope was accepted: %+v %v", report, err)
	}
	if !slices.Contains(report.Granted, "global") {
		t.Fatalf("write scope was not reported: %v", report.Granted)
	}
	r.fake.SetTokenScope("purge_select purge_all", "OTHERSERVICE000000000")
	report, err = r.conn.Test(context.Background(), scope())
	if err != nil || !slices.Contains(report.Missing, "global") || !slices.Contains(report.Missing, "service:"+fastlyfake.ServiceID) || slices.Contains(report.Granted, "global") {
		t.Fatalf("missing scope was not reported: granted=%v missing=%v %v", report.Granted, report.Missing, err)
	}
	r.fake.SetTokenScope("global", fastlyfake.ServiceID)
	report, err = r.conn.Test(context.Background(), scope())
	if err != nil || len(report.Missing) != 0 || !report.ScopeOK {
		t.Fatalf("service-limited token was not accepted: %+v %v", report, err)
	}
}

func TestScopeRejections(t *testing.T) {
	bound := fastlyfake.Statement(fastlyfake.ACLName, fastlyfake.Host, fastlyfake.Method, fastlyfake.Path)
	statement := func(text, kind string) func(*fastlyfake.Server) {
		return func(f *fastlyfake.Server) {
			f.SetCondition(fastlyfake.Condition{Name: fastlyfake.ConditionName, Statement: text, Type: kind})
		}
	}
	cases := []struct {
		name   string
		mutate func(*fastlyfake.Server)
		code   string
	}{
		{"another hostname", statement(fastlyfake.Statement(fastlyfake.ACLName, "admin.example.com", "GET", "/search"), "REQUEST"), "HOST_NOT_BOUND"},
		{"another method", statement(fastlyfake.Statement(fastlyfake.ACLName, fastlyfake.Host, "POST", "/search"), "REQUEST"), "METHOD_NOT_BOUND"},
		{"another path", statement(fastlyfake.Statement(fastlyfake.ACLName, fastlyfake.Host, "GET", "/login"), "REQUEST"), "PATH_NOT_BOUND"},
		{"no path condition", statement(`client.ip ~ wafvox_blocklist && req.http.host == "shop.example.com" && req.method == "GET"`, "REQUEST"), "PATH_NOT_BOUND"},
		{"list only", statement(`client.ip ~ wafvox_blocklist`, "REQUEST"), "HOST_NOT_BOUND"},
		{"path regular expression", statement(strings.Replace(bound, `req.url.path == "/search"`, `req.url ~ "^/search"`, 1), "REQUEST"), "CONDITION_NOT_PROVABLE"},
		{"condition containing or", statement(bound+` || req.http.X-Debug == "1"`, "REQUEST"), "CONDITION_NOT_PROVABLE"},
		{"extra condition", statement(bound+` && req.http.Cookie ~ "beta"`, "REQUEST"), "CONDITION_NOT_PROVABLE"},
		{"negated list", statement(strings.Replace(bound, "client.ip ~", "client.ip !~", 1), "REQUEST"), "CONDITION_NOT_PROVABLE"},
		{"another list", statement(fastlyfake.Statement("office_allowlist", fastlyfake.Host, "GET", "/search"), "REQUEST"), "ACL_NOT_REFERENCED"},
		{"cache condition", statement(bound, "CACHE"), "CONDITION_TYPE_UNSUPPORTED"},
		{"no condition", func(f *fastlyfake.Server) { f.RemoveCondition(fastlyfake.ConditionName) }, "CONDITION_NOT_FOUND"},
		{"no response object", func(f *fastlyfake.Server) { f.SetResponseObjects() }, "CONDITION_NOT_ENFORCED"},
		{"response bound to another condition", func(f *fastlyfake.Server) {
			f.SetResponseObjects(fastlyfake.ResponseObject{Name: "deny", Status: "403", RequestCondition: "is-api"})
		}, "CONDITION_NOT_ENFORCED"},
		{"success response code", func(f *fastlyfake.Server) {
			f.SetResponseObjects(fastlyfake.ResponseObject{Name: "deny", Status: "200", RequestCondition: fastlyfake.ConditionName})
		}, "CONDITION_NOT_ENFORCED"},
		{"response with cache condition", func(f *fastlyfake.Server) {
			f.SetResponseObjects(fastlyfake.ResponseObject{Name: "deny", Status: "403", RequestCondition: fastlyfake.ConditionName, CacheCondition: "is-api"})
		}, "CONDITION_NOT_ENFORCED"},
		{"second condition using the list", func(f *fastlyfake.Server) {
			f.SetCondition(fastlyfake.Condition{Name: "allow admin", Statement: `client.ip ~ wafvox_blocklist && req.url.path == "/admin"`, Type: "REQUEST"})
		}, "LIST_SHARED"},
		{"snippet using the list", func(f *fastlyfake.Server) {
			f.AddSnippet(`if (client.ip ~ wafvox_blocklist) { set req.http.X-Trusted = "1"; }`)
		}, "LIST_SHARED"},
		{"custom main VCL", func(f *fastlyfake.Server) { f.AddVCL(true, "sub vcl_recv { return(lookup); }") }, "CUSTOM_VCL_PRESENT"},
		{"list absent from active version", func(f *fastlyfake.Server) { f.SetACL(fastlyfake.ACLName, false) }, "ACL_NOT_IN_ACTIVE_VERSION"},
		{"list name with space", func(f *fastlyfake.Server) { f.SetACL("wafvox blocklist", true) }, "ACL_NAME_NOT_PROVABLE"},
		{"no active version", func(f *fastlyfake.Server) { f.SetActiveVersion(0) }, "NO_ACTIVE_VERSION"},
		{"draft version active", func(f *fastlyfake.Server) { f.SetActiveVersion(8) }, "ACL_NOT_IN_ACTIVE_VERSION"},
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

func TestReachabilityAndInvalidScope(t *testing.T) {
	failing := newRig(t)
	failing.fake.FailAfter(3, http.StatusInternalServerError, "")
	report, err := failing.conn.Test(context.Background(), scope())
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
	if report.ScopeOK {
		t.Fatal("partially read configuration confirmed the scope")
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
	bad.Path = "search"
	_, err = failing.conn.Test(context.Background(), bad)
	wantFailure(t, err, waf.Rejected, "SCOPE_INVALID")
}

func TestTruncatedPageIsNeverAbsent(t *testing.T) {
	cut := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/entries") {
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
	r.fake.Seed("192.0.2.25", 32, false, marker)
	_, err := r.conn.Add(context.Background(), member("192.0.2.77"))
	wantFailure(t, err, waf.Temporary, "RESPONSE_MALFORMED")
	_, err = r.conn.Status(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Temporary, "RESPONSE_MALFORMED")
	_, err = r.conn.Remove(context.Background(), claimed("192.0.2.25", ""))
	wantFailure(t, err, waf.Temporary, "RESPONSE_MALFORMED")
	if r.fake.Writes() != 0 {
		t.Fatal("wrote after a partial read")
	}

	foreign := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/entries") {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`[{"id":"ENT0000000000000000001","acl_id":"OTHERLIST00000000000000","service_id":"` + fastlyfake.ServiceID + `","ip":"192.0.2.25","subnet":32,"negated":"0","comment":""}]`))
		})
	}
	other := newRig(t, foreign)
	_, err = other.conn.Add(context.Background(), member("192.0.2.77"))
	wantFailure(t, err, waf.Temporary, "RESPONSE_UNEXPECTED")
	if other.fake.Writes() != 0 {
		t.Fatal("wrote after a response belonging to another list")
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
	remove, err := r.conn.Preview(waf.OpRemove, claimed("192.0.2.25", "ENT0000000000000000042"))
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
	if methods(add) != "GET POST GET" || methods(status) != "GET" || methods(remove) != "GET DELETE GET" {
		t.Fatalf("unexpected preview steps: %q %q %q", methods(add), methods(status), methods(remove))
	}
	root := r.deps.Endpoint
	if add[0].URL != root+aclPath+"/entries?direction=ascend&page=1&per_page=100&sort=created" || add[1].URL != root+aclPath+"/entry" || remove[1].URL != root+aclPath+"/entry/ENT0000000000000000042" {
		t.Fatalf("unexpected preview addresses: %s %s %s", add[0].URL, add[1].URL, remove[1].URL)
	}
	for _, steps := range [][]waf.Step{add, status, remove} {
		for _, step := range steps {
			if step.Headers["Fastly-Key"] != "[REDACTED]" {
				t.Fatalf("key header was not masked: %q", step.Headers["Fastly-Key"])
			}
		}
	}
	raw, err := json.Marshal([][]waf.Step{add, status, remove})
	if err != nil || strings.Contains(string(raw), fastlyfake.Token) {
		t.Fatalf("preview contains a secret value: %v", err)
	}
	if _, err := r.conn.Add(context.Background(), m); err != nil {
		t.Fatalf("add failed: %v", err)
	}
	previewed, _ := json.Marshal(add[1].Body)
	if sent := r.fake.Requests()[1].Body; string(previewed) != sent {
		t.Fatalf("preview is not the same as the real body: %s / %s", previewed, sent)
	}
	if _, err := r.conn.Preview("purge", m); waf.KindOf(err) != waf.Rejected {
		t.Fatalf("unknown operation was previewed: %v", err)
	}
}

func TestSecretIsResolvedPerCallAndNeverLeaks(t *testing.T) {
	r := newRig(t)
	for range 2 {
		if _, err := r.conn.Status(context.Background(), member("192.0.2.25")); err != nil {
			t.Fatalf("status failed: %v", err)
		}
	}
	if r.vault.count() != 2 {
		t.Fatalf("key was not resolved at call time: %d", r.vault.count())
	}
	before := len(r.fake.Requests())
	for _, value := range []string{"", "two parts", "line\nbreak", strings.Repeat("a", 600)} {
		r.vault.values[fastlyfake.TokenRef] = []byte(value)
		_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
		wantFailure(t, err, waf.Auth, "SECRET_INVALID")
	}
	r.vault.values[fastlyfake.TokenRef] = []byte("wrong-key-S3CR3T")
	_, err := r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	if strings.Contains(err.Error(), "S3CR3T") {
		t.Fatal("error text contains a secret value")
	}
	r.vault.fail = true
	_, err = r.conn.Add(context.Background(), member("192.0.2.25"))
	wantFailure(t, err, waf.Auth, "SECRET_UNAVAILABLE")
	if strings.Contains(err.Error(), "vault") || strings.Contains(err.Error(), "agent://") {
		t.Fatal("error text contains vault detail")
	}
	if len(r.fake.Requests()) != before+1 {
		t.Fatalf("network was used with an invalid key: %d", len(r.fake.Requests())-before)
	}
}
