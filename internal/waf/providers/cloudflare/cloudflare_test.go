package cloudflare

import (
	"context"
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
	"wafcore/internal/waf/providers/cloudflare/cloudflarefake"
)

const (
	owner       = "wafvox:demo/test"
	vaultRef    = "agent://secret/cf-demo"
	firstAction = "act_01KCA0010099"
	nextAction  = "act_01KCA0010100"
	itemsPath   = "/accounts/" + cloudflarefake.AccountID + "/rules/lists/" + cloudflarefake.ListID + "/items"
	listPath    = "/accounts/" + cloudflarefake.AccountID + "/rules/lists/" + cloudflarefake.ListID
	opsPath     = "/accounts/" + cloudflarefake.AccountID + "/rules/lists/bulk_operations/"
	rulesetPath = "/zones/" + cloudflarefake.ZoneID + "/rulesets/phases/http_request_firewall_custom/entrypoint"
)

var (
	start   = time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)
	opShape = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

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
	fake  *cloudflarefake.Server
	web   *httptest.Server
	clock *clock
	conn  *connector
	waits []time.Duration
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func config() waf.Config {
	return waf.Config{
		ID:       "cf_demo_search",
		Version:  1,
		Provider: "cloudflare",
		Name:     "Cloudflare / test",
		Mode:     waf.ModeLive,
		Scope:    scope(),
		Settings: map[string]string{
			"account_id": cloudflarefake.AccountID,
			"zone_id":    cloudflarefake.ZoneID,
			"list_id":    cloudflarefake.ListID,
			"rule_id":    cloudflarefake.RuleID,
			"token_ref":  vaultRef,
		},
	}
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

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, clock: &clock{at: start}}
	r.fake = cloudflarefake.New(r.clock.Now)
	r.web = httptest.NewServer(r.fake.Handler())
	t.Cleanup(r.web.Close)
	r.conn = r.open(r.web.URL)
	return r
}

func (r *rig) deps(endpoint string) waf.Deps {
	client := r.web.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return waf.Deps{HTTP: client, Secrets: vault{vaultRef: []byte(cloudflarefake.Token)}, Now: r.clock.Now, Endpoint: endpoint, Owner: owner}
}

func (r *rig) open(endpoint string) *connector {
	r.t.Helper()
	made, err := New(config(), r.deps(endpoint))
	if err != nil {
		r.t.Fatalf("connector could not be opened: %v", err)
	}
	conn, ok := made.(*connector)
	if !ok || conn == nil {
		r.t.Fatal("unexpected connector type")
	}
	conn.pause = func(_ context.Context, wait time.Duration) error {
		r.waits = append(r.waits, wait)
		return nil
	}
	return conn
}

func (r *rig) shapes() []string {
	var out []string
	for _, call := range r.fake.Calls() {
		line := call.Method + " " + call.Path
		if call.Query != "" {
			line += "?" + call.Query
		}
		out = append(out, line)
	}
	return out
}

func (r *rig) count(method, prefix string) int {
	total := 0
	for _, call := range r.fake.Calls() {
		if call.Method == method && strings.HasPrefix(call.Path, prefix) {
			total++
		}
	}
	return total
}

func (r *rig) item(ip string) cloudflarefake.Item {
	r.t.Helper()
	for _, item := range r.fake.Items() {
		if item.IP == ip {
			return item
		}
	}
	r.t.Fatalf("fake list has no %s", ip)
	return cloudflarefake.Item{}
}

func wantShapes(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected request sequence:\n  got: %q\n  want: %q", got, want)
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

func TestIdentityCapabilitiesAndRegistration(t *testing.T) {
	r := newRig(t)
	if r.conn.Provider() != "cloudflare" || r.conn.Account() != "cloudflare:"+cloudflarefake.AccountID {
		t.Fatalf("identity or queue lane is wrong: %q %q", r.conn.Provider(), r.conn.Account())
	}
	caps := r.conn.Capabilities()
	if !caps.Block || !caps.Remove || !caps.ReadMembership || !caps.RouteScope || !caps.IPv4 || !caps.IPv6 || !caps.LocalExpiry {
		t.Fatalf("capabilities are missing: %+v", caps)
	}
	if caps.ProviderExpiry || caps.NotifyOnly || caps.PublishList {
		t.Fatalf("unsupported capability was reported: %+v", caps)
	}
	if !slices.Equal(caps.Permissions, []string{"Account Filter Lists Edit", "Zone WAF Read"}) {
		t.Fatalf("minimum permission set is wrong: %q", caps.Permissions)
	}
	codes := regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	if len(caps.Limits) == 0 {
		t.Fatal("limits were not reported")
	}
	for _, limit := range caps.Limits {
		if !codes.MatchString(limit.Code) || limit.Detail == "" {
			t.Fatalf("limit entry is invalid: %+v", limit)
		}
	}
	if !slices.Contains(waf.Providers(), "cloudflare") {
		t.Fatal("provider is not in the registry")
	}
	opened, err := waf.Open(config(), r.deps(r.web.URL))
	if err != nil || opened.Provider() != "cloudflare" {
		t.Fatalf("could not be opened from the registry: %v", err)
	}
}

func TestAddWritesOneMarkedItemAndFixesItsID(t *testing.T) {
	r := newRig(t)
	customer := r.fake.Seed("198.51.100.7", "customer entry")
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	mine := r.item("192.0.2.25")
	wantStatus(t, got, waf.Present, waf.OwnerOurs, mine.ID, waf.EvidenceMembership)
	if mine.Comment != owner+" "+firstAction {
		t.Fatalf("owner marker is wrong: %q", mine.Comment)
	}
	calls := r.fake.Calls()
	if len(calls) != 5 {
		t.Fatalf("expected five requests: %q", r.shapes())
	}
	operation := strings.TrimPrefix(calls[3].Path, opsPath)
	if !opShape.MatchString(operation) {
		t.Fatalf("unexpected bulk operation poll: %q", calls[3].Path)
	}
	wantShapes(t, r.shapes(), []string{
		"GET " + itemsPath + "?search=192.0.2.25",
		"GET " + itemsPath + "?per_page=500",
		"POST " + itemsPath,
		"GET " + opsPath + operation,
		"GET " + itemsPath + "?search=192.0.2.25",
	})
	for i, call := range calls {
		if call.Header.Get("Authorization") != "Bearer "+cloudflarefake.Token {
			t.Fatalf("authorization header is wrong on request %d", i+1)
		}
		if call.Method == http.MethodGet && (call.Body != "" || call.Header.Get("Content-Type") != "") {
			t.Fatalf("read request %d carries a body", i+1)
		}
	}
	if calls[2].Header.Get("Content-Type") != "application/json" {
		t.Fatalf("write request content type is wrong: %q", calls[2].Header.Get("Content-Type"))
	}
	if want := `[{"ip":"192.0.2.25","comment":"` + owner + ` ` + firstAction + `"}]`; calls[2].Body != want {
		t.Fatalf("unexpected add body: %s", calls[2].Body)
	}
	if r.fake.Writes() != 1 || r.fake.Replaces() != 0 {
		t.Fatalf("unexpected write count: %d writes, %d full replacements", r.fake.Writes(), r.fake.Replaces())
	}
	if kept := r.item("198.51.100.7"); kept.ID != customer || kept.Comment != "customer entry" || len(r.fake.Items()) != 2 {
		t.Fatalf("customer entry changed: %+v", r.fake.Items())
	}
}

func TestAddHandlesIPv6AndMappedAddresses(t *testing.T) {
	r := newRig(t)
	got, err := r.conn.Add(context.Background(), member("2001:db8::25", firstAction))
	if err != nil {
		t.Fatalf("IPv6 add failed: %v", err)
	}
	mine := r.item("2001:db8::25")
	wantStatus(t, got, waf.Present, waf.OwnerOurs, mine.ID, waf.EvidenceMembership)
	calls := r.fake.Calls()
	if calls[0].Query != "search=2001%3Adb8%3A%3A25" {
		t.Fatalf("unexpected IPv6 search query: %q", calls[0].Query)
	}
	if want := `[{"ip":"2001:db8::25","comment":"` + owner + ` ` + firstAction + `"}]`; calls[2].Body != want {
		t.Fatalf("unexpected IPv6 add body: %s", calls[2].Body)
	}
	mapped, err := r.conn.Add(context.Background(), member("::ffff:192.0.2.25", nextAction))
	if err != nil {
		t.Fatalf("mapped address could not be added: %v", err)
	}
	wantStatus(t, mapped, waf.Present, waf.OwnerOurs, r.item("192.0.2.25").ID, waf.EvidenceMembership)
	status, err := r.conn.Status(context.Background(), member("2001:db8::25", firstAction))
	if err != nil {
		t.Fatalf("IPv6 status could not be read: %v", err)
	}
	wantStatus(t, status, waf.Present, waf.OwnerOurs, mine.ID, waf.EvidenceMembership)
}

func TestStatusReadsMembershipWithoutWriting(t *testing.T) {
	r := newRig(t)
	got, err := r.conn.Status(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceMembership)
	wantShapes(t, r.shapes(), []string{
		"GET " + itemsPath + "?search=192.0.2.25",
		"GET " + itemsPath + "?per_page=500",
	})
	id := r.fake.Seed("192.0.2.25", owner+" "+firstAction)
	r.fake.ResetCalls()
	got, err = r.conn.Status(context.Background(), member("192.0.2.25", nextAction))
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, id, waf.EvidenceMembership)
	wantShapes(t, r.shapes(), []string{"GET " + itemsPath + "?search=192.0.2.25"})
	if r.fake.Writes() != 0 {
		t.Fatal("status read wrote")
	}
}

func TestSearchPagesAreFollowedToTheEnd(t *testing.T) {
	r := newRig(t)
	r.fake.PageCap(1)
	r.fake.Seed("192.0.2.250", "customer")
	r.fake.Seed("192.0.2.251", "customer")
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, r.item("192.0.2.25").ID, waf.EvidenceMembership)
	calls := r.fake.Calls()
	if len(calls) != 9 {
		t.Fatalf("expected nine requests: %q", r.shapes())
	}
	for _, i := range []int{1, 3, 7, 8} {
		if !strings.Contains(calls[i].Query, "cursor=") {
			t.Fatalf("request %d carries no cursor: %q", i+1, calls[i].Query)
		}
	}
	for _, i := range []int{0, 1, 6, 7, 8} {
		if !strings.Contains(calls[i].Query, "search=192.0.2.25") || strings.Contains(calls[i].Query, "per_page") {
			t.Fatalf("request %d does not keep the search query: %q", i+1, calls[i].Query)
		}
	}
	for _, i := range []int{2, 3} {
		if !strings.Contains(calls[i].Query, "per_page=500") || strings.Contains(calls[i].Query, "search") {
			t.Fatalf("request %d is not a full scan: %q", i+1, calls[i].Query)
		}
	}
}

func TestCoveringRangeOnTheLastPageStillCounts(t *testing.T) {
	r := newRig(t)
	r.fake.PageCap(2)
	for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"} {
		r.fake.Seed(ip, "customer")
	}
	r.fake.Seed("192.0.2.0/24", "customer range")
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add attempt returned an error: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	if r.count(http.MethodGet, itemsPath) != 4 || r.fake.Writes() != 0 || len(r.fake.Items()) != 5 {
		t.Fatalf("unexpected scan or write count: %q", r.shapes())
	}
}

func TestTruncatedPageIsAnErrorNeverAbsence(t *testing.T) {
	r := newRig(t)
	r.fake.PageCap(1)
	r.fake.Seed("10.0.0.1", "customer")
	r.fake.Seed("192.0.2.0/24", "customer range")
	r.fake.TruncatePage(3)
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Temporary, "RESPONSE_TRUNCATED")
	if r.fake.Writes() != 0 {
		t.Fatal("wrote after a truncated page")
	}
	r.fake.TruncatePage(1)
	_, err = r.conn.Status(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Temporary, "RESPONSE_TRUNCATED")
	r.fake.TruncatePage(1)
	_, err = r.conn.Members(context.Background())
	wantFailure(t, err, waf.Temporary, "RESPONSE_TRUNCATED")
}

func TestDelayedBulkOperationIsPolledUntilItCompletes(t *testing.T) {
	r := newRig(t)
	r.fake.Delay(2)
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, r.item("192.0.2.25").ID, waf.EvidenceMembership)
	if polls := r.count(http.MethodGet, opsPath); polls != 3 || len(r.waits) != 2 {
		t.Fatalf("unexpected poll count: %d polls, %d waits", polls, len(r.waits))
	}
}

func TestRunningOperationIsReportedPendingAndResolvedLater(t *testing.T) {
	r := newRig(t)
	r.fake.Delay(-1)
	m := member("192.0.2.25", firstAction)
	got, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	wantStatus(t, got, waf.Pending, waf.OwnerOurs, "", waf.EvidenceAccepted)
	if !opShape.MatchString(got.Operation) || len(r.fake.Items()) != 0 {
		t.Fatalf("unexpected pending operation: %+v", got)
	}
	if polls := r.count(http.MethodGet, opsPath); polls != 6 || len(r.waits) != 5 {
		t.Fatalf("unexpected poll budget: %d polls, %d waits", polls, len(r.waits))
	}
	m.Pending = got.Operation
	r.fake.ResetCalls()
	again, err := r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, again, waf.Pending, waf.OwnerOurs, "", waf.EvidenceAccepted)
	if again.Operation != got.Operation {
		t.Fatalf("pending operation id changed: %q", again.Operation)
	}
	wantShapes(t, r.shapes(), []string{"GET " + opsPath + got.Operation})
	restarted := r.open(r.web.URL)
	blind, err := restarted.Status(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("restarted connector could not read: %v", err)
	}
	wantStatus(t, blind, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceMembership)
	hinted, err := restarted.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status with hint could not be read: %v", err)
	}
	wantStatus(t, hinted, waf.Pending, waf.OwnerOurs, "", waf.EvidenceAccepted)
	r.fake.Release()
	done, err := r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	mine := r.item("192.0.2.25")
	wantStatus(t, done, waf.Present, waf.OwnerOurs, mine.ID, waf.EvidenceMembership)
	if done.Operation != "" {
		t.Fatalf("finished operation is still reported: %q", done.Operation)
	}
	seen, err := restarted.Status(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("restarted connector could not read: %v", err)
	}
	wantStatus(t, seen, waf.Present, waf.OwnerOurs, mine.ID, waf.EvidenceMembership)
	if r.fake.Writes() != 1 {
		t.Fatalf("expected a single write: %d", r.fake.Writes())
	}
}

func TestForgottenOperationFallsBackToMembership(t *testing.T) {
	r := newRig(t)
	r.fake.Delay(-1)
	m := member("192.0.2.25", firstAction)
	got, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	m.Pending = got.Operation
	r.fake.Restart()
	after, err := r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status could not be read after the forgotten operation: %v", err)
	}
	wantStatus(t, after, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceMembership)
	r.fake.Delay(0)
	retried, err := r.conn.Add(context.Background(), m)
	if err != nil {
		t.Fatalf("re-add failed: %v", err)
	}
	wantStatus(t, retried, waf.Present, waf.OwnerOurs, r.item("192.0.2.25").ID, waf.EvidenceMembership)
}

func TestSecondBulkOperationIsNotStartedWhileOneIsPending(t *testing.T) {
	r := newRig(t)
	r.fake.Delay(-1)
	first, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil || first.Presence != waf.Pending {
		t.Fatalf("first add should have stayed pending: %+v %v", first, err)
	}
	other := r.open(r.web.URL)
	r.fake.ResetCalls()
	_, err = other.Add(context.Background(), member("192.0.2.26", nextAction))
	wantFailure(t, err, waf.Conflict, "BULK_OPERATION_PENDING")
	if r.count(http.MethodPost, itemsPath) != 1 || r.fake.Writes() != 1 || r.fake.Pending() != 1 {
		t.Fatalf("unexpected provider rejection: %q", r.shapes())
	}
	r.fake.ResetCalls()
	_, err = r.conn.Add(context.Background(), member("192.0.2.26", nextAction))
	wantFailure(t, err, waf.Conflict, "BULK_OPERATION_PENDING")
	wantShapes(t, r.shapes(), []string{"GET " + opsPath + first.Operation})
	r.fake.ResetCalls()
	claimed := member("192.0.2.25", firstAction)
	claimed.Claimed = true
	_, err = r.conn.Remove(context.Background(), claimed)
	wantFailure(t, err, waf.Conflict, "BULK_OPERATION_PENDING")
	wantShapes(t, r.shapes(), []string{"GET " + opsPath + first.Operation})
	r.fake.ResetCalls()
	again, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("retry of the same member returned an error: %v", err)
	}
	wantStatus(t, again, waf.Pending, waf.OwnerOurs, "", waf.EvidenceAccepted)
	if again.Operation != first.Operation || r.count(http.MethodPost, itemsPath) != 0 {
		t.Fatalf("retry started a new operation: %+v %q", again, r.shapes())
	}
	r.fake.Release()
	done, err := r.conn.Add(context.Background(), member("192.0.2.26", nextAction))
	if err != nil {
		t.Fatalf("add failed once the operation finished: %v", err)
	}
	wantStatus(t, done, waf.Present, waf.OwnerOurs, r.item("192.0.2.26").ID, waf.EvidenceMembership)
	if len(r.fake.Items()) != 2 {
		t.Fatalf("expected two entries: %+v", r.fake.Items())
	}
}

func TestRetryAfterLostResponseDoesNotCreateASecondEntry(t *testing.T) {
	r := newRig(t)
	r.fake.DropResponse()
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Unknown, "RESPONSE_LOST")
	if len(r.fake.Items()) != 1 || r.fake.Writes() != 1 {
		t.Fatalf("the write should have been applied: %+v", r.fake.Items())
	}
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, r.item("192.0.2.25").ID, waf.EvidenceMembership)
	if len(r.fake.Items()) != 1 || r.fake.Writes() != 1 {
		t.Fatalf("retry produced a second entry or write: %+v, %d writes", r.fake.Items(), r.fake.Writes())
	}
	claimed := member("192.0.2.25", firstAction)
	claimed.Claimed = true
	claimed.RemoteRef = got.RemoteRef
	r.fake.DropResponse()
	_, err = r.conn.Remove(context.Background(), claimed)
	wantFailure(t, err, waf.Unknown, "RESPONSE_LOST")
	gone, err := r.conn.Remove(context.Background(), claimed)
	if err != nil {
		t.Fatalf("removal retry failed: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	if r.fake.Writes() != 2 {
		t.Fatalf("removal retry wrote again: %d", r.fake.Writes())
	}
}

func TestRateLimitCarriesRetryAfter(t *testing.T) {
	r := newRig(t)
	r.fake.FailNext(http.StatusTooManyRequests, "7")
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	if wait := retryAfter(t, err); wait != 7*time.Second {
		t.Fatalf("unexpected retry delay: %v", wait)
	}
	r.fake.FailWrite(http.StatusTooManyRequests, "120", "rate limited")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.RateLimited, "RATE_LIMITED")
	if wait := retryAfter(t, err); wait != 2*time.Minute {
		t.Fatalf("unexpected retry delay on write: %v", wait)
	}
	if r.fake.Writes() != 0 || len(r.fake.Items()) != 0 {
		t.Fatal("write was applied under the rate limit")
	}
	r.fake.FailNext(http.StatusServiceUnavailable, "")
	_, err = r.conn.Status(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Temporary, "PROVIDER_UNAVAILABLE")
}

func TestCustomerEntryIsNeverClaimedOrOverwritten(t *testing.T) {
	r := newRig(t)
	id := r.fake.Seed("192.0.2.25", "customer note")
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add attempt returned an error: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	if kept := r.item("192.0.2.25"); kept.ID != id || kept.Comment != "customer note" || r.fake.Writes() != 0 {
		t.Fatalf("customer entry was touched: %+v", kept)
	}
	status, err := r.conn.Status(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, status, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	r.fake.Seed("198.51.100.0/24", "customer range")
	wide, err := r.conn.Add(context.Background(), member("198.51.100.99", firstAction))
	if err != nil {
		t.Fatalf("add attempt returned an error: %v", err)
	}
	wantStatus(t, wide, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	r.fake.SeedRaw("2001:db8:0:0:0:0:0:25", "customer long form")
	long, err := r.conn.Add(context.Background(), member("2001:db8::25", firstAction))
	if err != nil {
		t.Fatalf("add attempt returned an error: %v", err)
	}
	wantStatus(t, long, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	r.fake.Seed("2001:db8:ffff::/48", "customer v6 range")
	wide6, err := r.conn.Add(context.Background(), member("2001:db8:ffff::9", firstAction))
	if err != nil {
		t.Fatalf("add attempt returned an error: %v", err)
	}
	wantStatus(t, wide6, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	r.fake.Seed("203.0.113.0/24", owner+" manually added range")
	marked, err := r.conn.Add(context.Background(), member("203.0.113.5", firstAction))
	if err != nil {
		t.Fatalf("add attempt returned an error: %v", err)
	}
	wantStatus(t, marked, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	if r.fake.Writes() != 0 || len(r.fake.Items()) != 5 {
		t.Fatalf("wrote while a foreign entry was present: %d writes", r.fake.Writes())
	}
}

func TestSecondActionForSameAddressReusesOurEntry(t *testing.T) {
	r := newRig(t)
	first, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("first add failed: %v", err)
	}
	r.fake.ResetCalls()
	second, err := r.conn.Add(context.Background(), member("192.0.2.25", nextAction))
	if err != nil {
		t.Fatalf("second add failed: %v", err)
	}
	wantStatus(t, second, waf.Present, waf.OwnerOurs, first.RemoteRef, waf.EvidenceMembership)
	wantShapes(t, r.shapes(), []string{"GET " + itemsPath + "?search=192.0.2.25"})
	if mine := r.item("192.0.2.25"); r.fake.Writes() != 1 || mine.Comment != owner+" "+firstAction {
		t.Fatalf("second action changed the entry: %+v", mine)
	}
}

func TestRemoveDeletesOnlyOurItemByID(t *testing.T) {
	r := newRig(t)
	customer := r.fake.Seed("198.51.100.7", "customer entry")
	added, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	m := member("192.0.2.25", firstAction)
	m.Claimed = true
	m.RemoteRef = added.RemoteRef
	r.fake.ResetCalls()
	got, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	calls := r.fake.Calls()
	if len(calls) != 4 {
		t.Fatalf("expected four requests: %q", r.shapes())
	}
	operation := strings.TrimPrefix(calls[2].Path, opsPath)
	wantShapes(t, r.shapes(), []string{
		"GET " + itemsPath + "?search=192.0.2.25",
		"DELETE " + itemsPath,
		"GET " + opsPath + operation,
		"GET " + itemsPath + "?search=192.0.2.25",
	})
	if want := `{"items":[{"id":"` + added.RemoteRef + `"}]}`; calls[1].Body != want || calls[1].Header.Get("Content-Type") != "application/json" {
		t.Fatalf("unexpected removal request: %s", calls[1].Body)
	}
	items := r.fake.Items()
	if len(items) != 1 || items[0].ID != customer || r.fake.Replaces() != 0 {
		t.Fatalf("only our entry should have been removed: %+v", items)
	}
	again, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("repeated removal returned an error: %v", err)
	}
	wantStatus(t, again, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	if r.fake.Writes() != 2 {
		t.Fatalf("repeated removal wrote: %d", r.fake.Writes())
	}
}

func TestOurEntryIsFoundEvenWhenTheSearchSpellingDiffers(t *testing.T) {
	r := newRig(t)
	id := r.fake.SeedRaw("2001:db8:0:0:0:0:0:25", owner+" "+firstAction)
	m := member("2001:db8::25", firstAction)
	m.Claimed = true
	m.RemoteRef = id
	status, err := r.conn.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	wantStatus(t, status, waf.Present, waf.OwnerOurs, id, waf.EvidenceMembership)
	again, err := r.conn.Add(context.Background(), member("2001:db8::25", nextAction))
	if err != nil {
		t.Fatalf("add attempt returned an error: %v", err)
	}
	wantStatus(t, again, waf.Present, waf.OwnerOurs, id, waf.EvidenceMembership)
	r.fake.ResetCalls()
	gone, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	if len(r.fake.Items()) != 0 || r.fake.Writes() != 1 || r.count(http.MethodGet, itemsPath) != 3 {
		t.Fatalf("our entry in a different notation was not removed: %+v %q", r.fake.Items(), r.shapes())
	}
}

func TestRemoveLeavesEntriesThatAreNoLongerOurs(t *testing.T) {
	r := newRig(t)
	added, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	r.fake.Seed("192.0.2.25", "customer took over")
	m := member("192.0.2.25", firstAction)
	m.Claimed = true
	m.RemoteRef = added.RemoteRef
	got, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("removal attempt returned an error: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership)
	if r.fake.Writes() != 1 || r.item("192.0.2.25").Comment != "customer took over" {
		t.Fatal("an entry that is no longer ours was removed or changed")
	}
	r.fake.Delete(added.RemoteRef)
	r.fake.Seed("192.0.2.0/24", "customer range")
	gone, err := r.conn.Remove(context.Background(), m)
	if err != nil {
		t.Fatalf("removal attempt returned an error: %v", err)
	}
	wantStatus(t, gone, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval)
	if r.fake.Writes() != 1 || len(r.fake.Items()) != 1 {
		t.Fatal("customer range was touched")
	}
	other, err := r.conn.Add(context.Background(), member("203.0.113.9", nextAction))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	unclaimed := member("203.0.113.9", nextAction)
	unclaimed.RemoteRef = other.RemoteRef
	kept, err := r.conn.Remove(context.Background(), unclaimed)
	if err != nil {
		t.Fatalf("removal attempt returned an error: %v", err)
	}
	wantStatus(t, kept, waf.Present, waf.OwnerOurs, other.RemoteRef, waf.EvidenceMembership)
	if r.fake.Writes() != 2 || len(r.fake.Items()) != 2 {
		t.Fatal("unclaimed member was removed")
	}
}

func TestQuotaExhaustionIsRejectedWithStableCode(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.7", "customer entry")
	r.fake.SetQuota(1)
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	if len(r.fake.Items()) != 1 {
		t.Fatalf("entry was added while the quota was full: %+v", r.fake.Items())
	}
	r.fake.SetQuota(0)
	r.fake.FailWrite(http.StatusBadRequest, "", "exceeded the maximum number of items")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	r.fake.FailWrite(http.StatusBadRequest, "", "invalid ip")
	_, err = r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Rejected, "REQUEST_REJECTED")
}

func TestFailedBulkOperationIsRejectedAndForgotten(t *testing.T) {
	r := newRig(t)
	r.fake.FailOperation("internal validation error")
	_, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	wantFailure(t, err, waf.Rejected, "BULK_OPERATION_FAILED")
	if len(r.fake.Items()) != 0 {
		t.Fatalf("failed operation left an entry: %+v", r.fake.Items())
	}
	got, err := r.conn.Add(context.Background(), member("192.0.2.25", firstAction))
	if err != nil {
		t.Fatalf("add could not be made after the failed operation: %v", err)
	}
	wantStatus(t, got, waf.Present, waf.OwnerOurs, r.item("192.0.2.25").ID, waf.EvidenceMembership)
}

func canned(t *testing.T, status int, body string, seen *[]*http.Request) *connector {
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
	made, err := New(config(), waf.Deps{HTTP: &http.Client{Transport: transport}, Secrets: vault{vaultRef: []byte(cloudflarefake.Token)}, Now: func() time.Time { return start }, Owner: owner})
	if err != nil {
		t.Fatalf("connector could not be opened: %v", err)
	}
	return made.(*connector)
}

func TestMalformedAndOversizedRepliesAreErrors(t *testing.T) {
	m := member("192.0.2.25", firstAction)
	cases := []struct {
		name string
		body string
		kind waf.Kind
		code string
	}{
		{"body over the limit", `{"success":true,"result":[]` + strings.Repeat(" ", 1<<20) + `}`, waf.Rejected, "RESPONSE_TOO_LARGE"},
		{"unparseable address", `{"success":true,"result":[{"id":"34b12448945f11eaa1b71c4d701ab86e","ip":"not-an-address"}]}`, waf.Temporary, "RESPONSE_INVALID"},
		{"item without id", `{"success":true,"result":[{"ip":"192.0.2.25"}]}`, waf.Temporary, "RESPONSE_INVALID"},
		{"object-shaped result", `{"success":true,"result":{"0":{"id":"34b12448945f11eaa1b71c4d701ab86e","ip":"192.0.2.25"}}}`, waf.Temporary, "RESPONSE_INVALID"},
		{"no success field", `{"result":[]}`, waf.Temporary, "RESPONSE_INVALID"},
		{"extra document", `{"success":true,"result":[]}{"success":true}`, waf.Temporary, "RESPONSE_INVALID"},
		{"self-referencing cursor", `{"success":true,"result":[],"result_info":{"cursors":{"after":"same"}}}`, waf.Temporary, "PAGINATION_LOOP"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn := canned(t, http.StatusOK, c.body, nil)
			_, err := conn.Status(context.Background(), m)
			wantFailure(t, err, c.kind, c.code)
			_, err = conn.Add(context.Background(), m)
			wantFailure(t, err, c.kind, c.code)
		})
	}
	empty := canned(t, http.StatusOK, `{"success":true,"result":null}`, nil)
	got, err := empty.Status(context.Background(), m)
	if err != nil {
		t.Fatalf("empty result was treated as an error: %v", err)
	}
	wantStatus(t, got, waf.Absent, waf.OwnerUnknown, "", waf.EvidenceMembership)
	moved := canned(t, http.StatusFound, ``, nil)
	_, err = moved.Status(context.Background(), m)
	wantFailure(t, err, waf.Rejected, "UNEXPECTED_STATUS")
}

func TestEveryCallCarriesABoundedDeadline(t *testing.T) {
	var seen []*http.Request
	conn := canned(t, http.StatusOK, `{"success":true,"result":[]}`, &seen)
	before := time.Now()
	if _, err := conn.Status(context.Background(), member("192.0.2.25", firstAction)); err != nil {
		t.Fatalf("status could not be read: %v", err)
	}
	if len(seen) != 2 {
		t.Fatalf("expected two requests: %d", len(seen))
	}
	for i, req := range seen {
		deadline, ok := req.Context().Deadline()
		if !ok || deadline.Sub(before) > 11*time.Second || deadline.Before(before) {
			t.Fatalf("request %d has no deadline or it is longer than 10 seconds: %v", i+1, deadline.Sub(before))
		}
		if req.Header.Get("Accept") != "application/json" || req.URL.Host != "api.cloudflare.com" || !strings.HasPrefix(req.URL.Path, "/client/v4/accounts/") || req.URL.Scheme != "https" {
			t.Fatalf("request %d does not go to the official root: %s", i+1, req.URL)
		}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if pause(cancelled, time.Minute) == nil {
		t.Fatal("cancelled wait did not return an error")
	}
	if err := pause(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("short wait returned an error: %v", err)
	}
}

func TestRevokedTokenIsAnAuthFailureEverywhere(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("192.0.2.25", owner+" "+firstAction)
	r.fake.Revoke()
	m := member("192.0.2.25", firstAction)
	m.Claimed = true
	_, err := r.conn.Add(context.Background(), m)
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	_, err = r.conn.Status(context.Background(), m)
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	_, err = r.conn.Remove(context.Background(), m)
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	_, err = r.conn.Members(context.Background())
	wantFailure(t, err, waf.Auth, "AUTH_REJECTED")
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe report returned an error: %v", err)
	}
	if !report.Reachable || report.Authorized || report.ScopeOK || len(report.Granted) != 0 {
		t.Fatalf("unexpected revoked token report: %+v", report)
	}
	if r.fake.Writes() != 0 || len(r.fake.Items()) != 1 {
		t.Fatal("unauthorized request wrote")
	}
}

func TestScopeReportForCorrectlyBoundRule(t *testing.T) {
	r := newRig(t)
	r.fake.Seed("198.51.100.7", "customer entry")
	r.fake.Seed("192.0.2.25", owner+" "+firstAction)
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !report.Reachable || !report.Authorized || !report.ScopeOK || len(report.ScopeIssues) != 0 || len(report.Missing) != 0 {
		t.Fatalf("unexpected report for the correct rule: %+v", report)
	}
	if !slices.Equal(report.Granted, []string{"Account Filter Lists Read", "Zone WAF Read"}) {
		t.Fatalf("unexpected proven permissions: %q", report.Granted)
	}
	if report.Quota == nil || report.Quota.Used != 2 || report.Quota.Limit != 10000 || !report.CheckedAt.Equal(start) {
		t.Fatalf("unexpected quota or time: %+v", report)
	}
	if !report.Capabilities.RouteScope || !slices.Equal(report.Capabilities.Permissions, r.conn.Capabilities().Permissions) {
		t.Fatalf("report capabilities are missing: %+v", report.Capabilities)
	}
	wantShapes(t, r.shapes(), []string{"GET /user/tokens/verify", "GET " + listPath, "GET " + rulesetPath})
	if r.fake.Writes() != 0 {
		t.Fatal("probe wrote")
	}
	raw, err := json.Marshal(report)
	if err != nil || strings.Contains(string(raw), "null") {
		t.Fatalf("report JSON carries an empty field: %s", raw)
	}
}

func TestScopeReportAcceptsEquivalentSpellingAndLaterSkip(t *testing.T) {
	r := newRig(t)
	r.fake.SetRules(
		cloudflarefake.Rule{ID: cloudflarefake.RuleID, Action: "block", Enabled: true, Expression: `ip.src in $wafvox_block && (http.request.uri.path == "/search" && http.request.method == "GET") && http.host == "shop.example.com"`},
		cloudflarefake.Rule{ID: "11111111111111111111111111111111", Action: "skip", Enabled: true, Expression: `http.request.uri.path eq "/health"`},
		cloudflarefake.Rule{ID: "22222222222222222222222222222222", Action: "block", Enabled: true, Expression: `ip.src in $wafvox_block_other`},
	)
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !report.ScopeOK || len(report.ScopeIssues) != 0 {
		t.Fatalf("equivalent notation was rejected: %+v", report.ScopeIssues)
	}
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

func TestScopeReportFallsBackToAccountOwnedTokenVerification(t *testing.T) {
	r := newRig(t)
	r.fake.AccountOwnedToken(true)
	report, err := r.conn.Test(context.Background(), scope())
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !report.Authorized || !report.ScopeOK {
		t.Fatalf("account token was not recognized: %+v", report)
	}
	wantShapes(t, r.shapes(), []string{
		"GET /user/tokens/verify",
		"GET /accounts/" + cloudflarefake.AccountID + "/tokens/verify",
		"GET " + listPath,
		"GET " + rulesetPath,
	})
	r.fake.SetTokenStatus("disabled")
	report, err = r.conn.Test(context.Background(), scope())
	if err != nil || report.Authorized || report.ScopeOK {
		t.Fatalf("disabled token was considered authorized: %+v %v", report, err)
	}
}

func TestScopeReportNamesEveryBindingProblem(t *testing.T) {
	good := cloudflarefake.Rule{ID: cloudflarefake.RuleID, Action: "block", Enabled: true, Expression: cloudflarefake.Expression(cloudflarefake.Host, cloudflarefake.Method, cloudflarefake.Path, cloudflarefake.ListName)}
	variant := func(change func(*cloudflarefake.Rule)) cloudflarefake.Rule {
		rule := good
		change(&rule)
		return rule
	}
	cases := []struct {
		name    string
		prepare func(*cloudflarefake.Server)
		code    string
	}{
		{"another path", func(s *cloudflarefake.Server) { s.SetScope("shop.example.com", "GET", "/checkout") }, "RULE_PATH_MISMATCH"},
		{"another hostname", func(s *cloudflarefake.Server) { s.SetScope("api.example.com", "GET", "/search") }, "RULE_HOST_MISMATCH"},
		{"another method", func(s *cloudflarefake.Server) { s.SetScope("shop.example.com", "POST", "/search") }, "RULE_METHOD_MISMATCH"},
		{"disabled rule", func(s *cloudflarefake.Server) {
			s.SetRules(variant(func(r *cloudflarefake.Rule) { r.Enabled = false }))
		}, "RULE_DISABLED"},
		{"non-blocking rule", func(s *cloudflarefake.Server) {
			s.SetRules(variant(func(r *cloudflarefake.Rule) { r.Action = "managed_challenge" }))
		}, "RULE_NOT_BLOCKING"},
		{"no rule", func(s *cloudflarefake.Server) {
			s.SetRules(variant(func(r *cloudflarefake.Rule) { r.ID = "11111111111111111111111111111111" }))
		}, "RULE_NOT_FOUND"},
		{"list shared in the same zone", func(s *cloudflarefake.Server) {
			s.SetRules(good, cloudflarefake.Rule{ID: "11111111111111111111111111111111", Action: "block", Enabled: true, Expression: `ip.src in $wafvox_block`})
		}, "LIST_SHARED"},
		{"list shared elsewhere", func(s *cloudflarefake.Server) { s.ExternalReferences(1) }, "LIST_SHARED"},
		{"skip rule that runs first", func(s *cloudflarefake.Server) {
			s.SetRules(cloudflarefake.Rule{ID: "11111111111111111111111111111111", Action: "skip", Enabled: true, Expression: `http.host eq "shop.example.com"`}, good)
		}, "SKIP_RULE_BEFORE"},
		{"expression containing or", func(s *cloudflarefake.Server) {
			s.SetRules(variant(func(r *cloudflarefake.Rule) {
				r.Expression = `(http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in $wafvox_block) or (http.request.uri.path eq "/login" and ip.src in $wafvox_block)`
			}))
		}, "RULE_EXPRESSION_NOT_EXACT"},
		{"path prefix", func(s *cloudflarefake.Server) {
			s.SetRules(variant(func(r *cloudflarefake.Rule) {
				r.Expression = `(http.host eq "shop.example.com" and http.request.method eq "GET" and starts_with(http.request.uri.path, "/search") and ip.src in $wafvox_block)`
			}))
		}, "RULE_EXPRESSION_NOT_EXACT"},
		{"rule not bound to the list", func(s *cloudflarefake.Server) {
			s.SetRules(variant(func(r *cloudflarefake.Rule) {
				r.Expression = `(http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search")`
			}))
		}, "RULE_LIST_NOT_REFERENCED"},
		{"rule without path", func(s *cloudflarefake.Server) {
			s.SetRules(variant(func(r *cloudflarefake.Rule) {
				r.Expression = `(http.host eq "shop.example.com" and http.request.method eq "GET" and ip.src in $wafvox_block)`
			}))
		}, "RULE_PATH_MISMATCH"},
		{"not an ip list", func(s *cloudflarefake.Server) { s.SetListKind("hostname") }, "LIST_KIND_NOT_IP"},
		{"list unreadable", func(s *cloudflarefake.Server) { s.Deny("lists") }, "LIST_NOT_READABLE"},
		{"ruleset unreadable", func(s *cloudflarefake.Server) { s.Deny("rulesets") }, "RULESET_NOT_READABLE"},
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
			if r.fake.Writes() != 0 {
				t.Fatal("probe wrote")
			}
		})
	}
	t.Run("missing permissions", func(t *testing.T) {
		r := newRig(t)
		r.fake.Deny("lists")
		r.fake.Deny("rulesets")
		report, err := r.conn.Test(context.Background(), scope())
		if err != nil {
			t.Fatalf("probe returned an error: %v", err)
		}
		if !slices.Equal(report.Missing, []string{"Account Filter Lists Edit", "Zone WAF Read"}) || len(report.Granted) != 0 {
			t.Fatalf("unexpected missing permissions: %+v", report)
		}
	})
}

func TestExpressionBindingAnalysis(t *testing.T) {
	cases := []struct {
		expression string
		codes      []string
	}{
		{`(http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in $wafvox_block)`, nil},
		{`http.host eq "shop.example.com" and ((http.request.method eq "GET")) and http.request.uri.path eq "/search" and ip.src in $wafvox_block`, nil},
		{`http.host eq "SHOP.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in $wafvox_block`, []string{"RULE_HOST_MISMATCH"}},
		{`http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in $wafvox_block2`, []string{"RULE_LIST_NOT_REFERENCED"}},
		{`http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and not ip.src in $wafvox_block`, []string{"RULE_EXPRESSION_NOT_EXACT"}},
		{`http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in $wafvox_block and ip.src.country eq "TR"`, []string{"RULE_EXPRESSION_NOT_EXACT"}},
		{`http.host eq "shop.example.com" and http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in $wafvox_block`, []string{"RULE_EXPRESSION_NOT_EXACT"}},
		{`http.host ne "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in $wafvox_block`, []string{"RULE_EXPRESSION_NOT_EXACT"}},
		{`http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search\" or true" and ip.src in $wafvox_block`, []string{"RULE_PATH_MISMATCH"}},
		{`http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in {192.0.2.0/24}`, []string{"RULE_EXPRESSION_NOT_EXACT"}},
		{`(http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in $wafvox_block`, []string{"RULE_EXPRESSION_NOT_EXACT"}},
		{`http.host eq "shop.example.com" and http.request.method eq "POST" and http.request.uri.path eq "/checkout" and ip.src in $wafvox_block`, []string{"RULE_METHOD_MISMATCH", "RULE_PATH_MISMATCH"}},
		{``, []string{"RULE_EXPRESSION_NOT_EXACT"}},
	}
	for _, c := range cases {
		got := bound(c.expression, "wafvox_block", scope())
		if !slices.Equal(got, c.codes) {
			t.Errorf("%s: %q (want %q)", c.expression, got, c.codes)
		}
	}
}

func TestMembersListsOnlyMarkedSingleAddresses(t *testing.T) {
	r := newRig(t)
	r.fake.PageCap(2)
	r.fake.Seed("198.51.100.7", "customer entry")
	v4 := r.fake.Seed("192.0.2.25", owner+" "+firstAction)
	v6 := r.fake.Seed("2001:db8::25", owner+" "+nextAction)
	r.fake.Seed("203.0.113.0/24", owner+" manually added range")
	r.fake.Seed("192.0.2.26", owner+"X "+firstAction)
	got, err := r.conn.Members(context.Background())
	if err != nil {
		t.Fatalf("members could not be read: %v", err)
	}
	want := []waf.Remote{
		{IP: netip.MustParseAddr("192.0.2.25"), RemoteRef: v4, Owner: waf.OwnerOurs},
		{IP: netip.MustParseAddr("2001:db8::25"), RemoteRef: v6, Owner: waf.OwnerOurs},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected member list: %+v", got)
	}
	if r.count(http.MethodGet, itemsPath) != 3 || r.fake.Writes() != 0 {
		t.Fatalf("unexpected member scan: %q", r.shapes())
	}
}

func TestAddRefusesMembersOutsideTheConnectionScope(t *testing.T) {
	r := newRig(t)
	other := member("192.0.2.25", firstAction)
	other.Scope.Path = "/checkout"
	_, err := r.conn.Add(context.Background(), other)
	wantFailure(t, err, waf.Rejected, "SCOPE_MISMATCH")
	invalid := member("192.0.2.25", firstAction)
	invalid.ActionID = "short"
	_, err = r.conn.Add(context.Background(), invalid)
	wantFailure(t, err, waf.Rejected, "MEMBER_INVALID")
	spaced := member("192.0.2.25", "act 01KCA0010099 x")
	_, err = r.conn.Add(context.Background(), spaced)
	wantFailure(t, err, waf.Rejected, "MEMBER_INVALID")
	if len(r.fake.Calls()) != 0 {
		t.Fatalf("network request was made for an invalid member: %q", r.shapes())
	}
}

func TestPreviewListsExactStepsWithoutNetworkOrSecrets(t *testing.T) {
	deps := waf.Deps{
		HTTP: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			t.Error("preview made a network request")
			return nil, errors.New("no network")
		})},
		Secrets: vault{},
		Now:     func() time.Time { return start },
		Owner:   owner,
	}
	conn, err := New(config(), deps)
	if err != nil {
		t.Fatalf("connector could not be opened: %v", err)
	}
	const root = "https://api.cloudflare.com/client/v4"
	m := member("192.0.2.25", firstAction)
	steps, err := conn.Preview(waf.OpAdd, m)
	if err != nil {
		t.Fatalf("add preview failed: %v", err)
	}
	type shape struct{ method, url, body string }
	check := func(steps []waf.Step, operation string, want []shape) {
		t.Helper()
		if len(steps) != len(want) {
			t.Fatalf("%s: expected %d steps: %+v", operation, len(want), steps)
		}
		for i, step := range steps {
			body := ""
			if step.Body != nil {
				raw, err := json.Marshal(step.Body)
				if err != nil {
					t.Fatalf("step body could not be encoded: %v", err)
				}
				body = string(raw)
			}
			if step.Operation != operation || step.Method != want[i].method || step.URL != want[i].url || body != want[i].body {
				t.Fatalf("unexpected %s step %d: %s %s %s", operation, i+1, step.Method, step.URL, body)
			}
			if step.Headers["Authorization"] != "Bearer [REDACTED]" {
				t.Fatalf("authorization header is not masked on step %d: %q", i+1, step.Headers["Authorization"])
			}
			if (body != "") != (step.Headers["Content-Type"] == "application/json") {
				t.Fatalf("content type does not match the body on step %d", i+1)
			}
		}
	}
	items := root + itemsPath
	poll := root + opsPath + "{operation_id}"
	check(steps, waf.OpAdd, []shape{
		{"GET", items + "?search=192.0.2.25", ""},
		{"GET", items + "?per_page=500", ""},
		{"POST", items, `[{"ip":"192.0.2.25","comment":"` + owner + ` ` + firstAction + `"}]`},
		{"GET", poll, ""},
		{"GET", items + "?search=192.0.2.25", ""},
	})
	status, err := conn.Preview(waf.OpStatus, m)
	if err != nil {
		t.Fatalf("status preview failed: %v", err)
	}
	check(status, waf.OpStatus, []shape{
		{"GET", items + "?search=192.0.2.25", ""},
		{"GET", items + "?per_page=500", ""},
	})
	remove, err := conn.Preview(waf.OpRemove, m)
	if err != nil {
		t.Fatalf("removal preview failed: %v", err)
	}
	check(remove, waf.OpRemove, []shape{
		{"GET", items + "?search=192.0.2.25", ""},
		{"GET", items + "?per_page=500", ""},
		{"DELETE", items, `{"items":[{"id":"{owned_item_id}"}]}`},
		{"GET", poll, ""},
		{"GET", items + "?search=192.0.2.25", ""},
	})
	m.RemoteRef = "34b12448945f11eaa1b71c4d701ab86e"
	m.IP = netip.MustParseAddr("2001:db8::25")
	remove, err = conn.Preview(waf.OpRemove, m)
	if err != nil {
		t.Fatalf("removal preview failed: %v", err)
	}
	check(remove, waf.OpRemove, []shape{
		{"GET", items + "?search=2001%3Adb8%3A%3A25", ""},
		{"GET", items + "?per_page=500", ""},
		{"DELETE", items, `{"items":[{"id":"34b12448945f11eaa1b71c4d701ab86e"}]}`},
		{"GET", poll, ""},
		{"GET", items + "?search=2001%3Adb8%3A%3A25", ""},
	})
	if _, err := conn.Preview("purge", m); waf.KindOf(err) != waf.Unsupported {
		t.Fatalf("unknown operation was not rejected: %v", err)
	}
	if _, err := conn.Preview(waf.OpAdd, waf.Member{}); waf.KindOf(err) != waf.Rejected {
		t.Fatalf("preview without an address was not rejected: %v", err)
	}
}

func TestSettingsAreValidatedStrictly(t *testing.T) {
	const raw = "cf-raw-secret-value-9d2f41"
	deps := waf.Deps{HTTP: http.DefaultClient, Secrets: vault{}, Now: func() time.Time { return start }, Owner: owner}
	cases := map[string]func(*waf.Config, *waf.Deps){
		"unknown key":                    func(c *waf.Config, _ *waf.Deps) { c.Settings["list_name"] = "wafvox_block" },
		"missing key":                    func(c *waf.Config, _ *waf.Deps) { delete(c.Settings, "rule_id") },
		"secret instead of reference":    func(c *waf.Config, _ *waf.Deps) { c.Settings["token_ref"] = raw },
		"malformed account":              func(c *waf.Config, _ *waf.Deps) { c.Settings["account_id"] = "A1" },
		"malformed list":                 func(c *waf.Config, _ *waf.Deps) { c.Settings["list_id"] = strings.Repeat("g", 32) },
		"credential with secret value":   func(c *waf.Config, _ *waf.Deps) { c.Settings["zone_id"] = raw },
		"another provider":               func(c *waf.Config, _ *waf.Deps) { c.Provider = "aws_waf" },
		"invalid scope":                  func(c *waf.Config, _ *waf.Deps) { c.Scope.Method = "FETCH" },
		"no network client":              func(_ *waf.Config, d *waf.Deps) { d.HTTP = nil },
		"no vault":                       func(_ *waf.Config, d *waf.Deps) { d.Secrets = nil },
		"no clock":                       func(_ *waf.Config, d *waf.Deps) { d.Now = nil },
		"no owner marker":                func(_ *waf.Config, d *waf.Deps) { d.Owner = "" },
		"owner with space":               func(_ *waf.Config, d *waf.Deps) { d.Owner = "wafvox demo" },
		"invalid local address":          func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "ftp://127.0.0.1/" },
		"local address with query":       func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "http://127.0.0.1:1/?x=" + raw },
		"local address with credentials": func(_ *waf.Config, d *waf.Deps) { d.Endpoint = "http://user:" + raw + "@127.0.0.1:1" },
		"empty settings":                 func(c *waf.Config, _ *waf.Deps) { c.Settings = nil },
		"uppercase id":                   func(c *waf.Config, _ *waf.Deps) { c.Settings["rule_id"] = strings.ToUpper(cloudflarefake.RuleID) },
		"extra secret key":               func(c *waf.Config, _ *waf.Deps) { c.Settings["api_key"] = raw },
	}
	for name, mutate := range cases {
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
	if _, err := New(config(), deps); err != nil {
		t.Fatalf("valid settings were rejected: %v", err)
	}
}

func TestErrorsNeverCarrySecretsOrProviderText(t *testing.T) {
	const secret = "cf-live-token-" + "5c1e7a90b2"
	leak := func(err error) {
		t.Helper()
		var failure *waf.Error
		if err == nil || !errors.As(err, &failure) {
			t.Fatalf("expected a classified error: %v", err)
		}
		text := fmt.Sprintf("%v %+v %#v", err, err, failure)
		if strings.Contains(text, secret) || strings.Contains(text, "leakage") {
			t.Fatalf("error carries a secret value or provider text: %s", text)
		}
	}
	transports := map[string]roundTrip{
		"connection error": func(req *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("leakage %s", req.Header.Get("Authorization"))
		},
		"error body": func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusBadRequest)
			rec.WriteString(`{"success":false,"errors":[{"code":10000,"message":"leakage ` + req.Header.Get("Authorization") + `"}],"messages":[],"result":null}`)
			return rec.Result(), nil
		},
		"malformed body": func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteString(`{"success":true,"result":"leakage ` + req.Header.Get("Authorization"))
			return rec.Result(), nil
		},
		"failed envelope": func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteString(`{"success":false,"errors":[{"code":1,"message":"leakage ` + req.Header.Get("Authorization") + `"}],"result":null}`)
			return rec.Result(), nil
		},
	}
	m := member("192.0.2.25", firstAction)
	m.Claimed = true
	for name, transport := range transports {
		t.Run(name, func(t *testing.T) {
			conn, err := New(config(), waf.Deps{HTTP: &http.Client{Transport: transport}, Secrets: vault{vaultRef: []byte(secret)}, Now: func() time.Time { return start }, Owner: owner})
			if err != nil {
				t.Fatalf("connector could not be opened: %v", err)
			}
			_, err = conn.Add(context.Background(), m)
			leak(err)
			_, err = conn.Status(context.Background(), m)
			leak(err)
			_, err = conn.Remove(context.Background(), m)
			leak(err)
			_, err = conn.Members(context.Background())
			leak(err)
			report, err := conn.Test(context.Background(), scope())
			if err != nil {
				leak(err)
			}
			raw, _ := json.Marshal(report)
			if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "leakage") {
				t.Fatalf("report carries a secret value: %s", raw)
			}
		})
	}
	t.Run("vault error", func(t *testing.T) {
		calls := 0
		conn, err := New(config(), waf.Deps{
			HTTP: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
				calls++
				return nil, errors.New("no network")
			})},
			Secrets: vault{},
			Now:     func() time.Time { return start },
			Owner:   owner,
		})
		if err != nil {
			t.Fatalf("connector could not be opened: %v", err)
		}
		_, err = conn.Add(context.Background(), m)
		wantFailure(t, err, waf.Auth, "SECRET_UNAVAILABLE")
		if calls != 0 {
			t.Fatal("request was sent without a token")
		}
	})
	t.Run("malformed token", func(t *testing.T) {
		conn, err := New(config(), waf.Deps{
			HTTP: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
				t.Error("request was sent with a malformed token")
				return nil, errors.New("no network")
			})},
			Secrets: vault{vaultRef: []byte("two parts\r\nX-Evil: 1")},
			Now:     func() time.Time { return start },
			Owner:   owner,
		})
		if err != nil {
			t.Fatalf("connector could not be opened: %v", err)
		}
		_, err = conn.Status(context.Background(), m)
		wantFailure(t, err, waf.Auth, "SECRET_INVALID")
	})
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
			fake := cloudflarefake.New(at.Now, cloudflarefake.WithPrefix("/cf"))
			mux := http.NewServeMux()
			if strip {
				mux.Handle("/cf/", http.StripPrefix("/cf", fake.Handler()))
			} else {
				mux.Handle("/cf/", fake.Handler())
			}
			web := httptest.NewServer(mux)
			defer web.Close()
			conn, err := New(config(), waf.Deps{HTTP: web.Client(), Secrets: vault{vaultRef: []byte(cloudflarefake.Token)}, Now: at.Now, Endpoint: web.URL + "/cf/", Owner: owner})
			if err != nil {
				t.Fatalf("connector could not be opened: %v", err)
			}
			got, err := conn.Add(context.Background(), member("192.0.2.25", firstAction))
			if err != nil || got.Presence != waf.Present || got.Owner != waf.OwnerOurs {
				t.Fatalf("add behind a prefix failed: %+v %v", got, err)
			}
			if calls := fake.Calls(); len(calls) == 0 || calls[0].Path != itemsPath {
				t.Fatalf("prefix was not stripped: %+v", calls)
			}
		})
	}
}
