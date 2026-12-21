package pulltest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
	"wafcore/internal/waf/feed/feedfake"
)

const (
	Owner      = "wafvox:demo/test"
	DevicesRef = "agent://secret/pull-devices"
	BindingRef = "agent://secret/pull-binding"
	ListName   = "wafvox_block"
)

var (
	Epoch   = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	Names   = []string{"fw-ist-1", "fw-ank-1"}
	Secrets = []string{"c2VjcmV0LWlzdGFuYnVsLTAx", "c2VjcmV0LWFua2FyYS0wMDAy"}

	codeShape = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
)

type Harness struct {
	Provider string
	Open     waf.Factory
	Access   func(cfg waf.Config) (feedID, ref string, err error)
	Settings func(name, devicesRef, bindingRef string, refresh int) map[string]string
	Account  func(name string) string
	Device   func(now func() time.Time) *feedfake.Device
	Secure   bool
	Refresh  int
}

type Clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type Vault struct {
	mu     sync.Mutex
	values map[string]string
	broken bool
	calls  int
}

func (v *Vault) Resolve(_ context.Context, ref string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	value, ok := v.values[ref]
	if v.broken || !ok {
		return nil, errors.New("vault did not respond")
	}
	return []byte(value), nil
}

func (v *Vault) Set(ref, value string) {
	v.mu.Lock()
	v.values[ref] = value
	v.mu.Unlock()
}

func (v *Vault) Break(broken bool) {
	v.mu.Lock()
	v.broken = broken
	v.mu.Unlock()
}

func (v *Vault) Calls() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

type gate struct {
	feed.Store
	mu     sync.Mutex
	closed bool
}

func (g *gate) shut(closed bool) {
	g.mu.Lock()
	g.closed = closed
	g.mu.Unlock()
}

func (g *gate) Snapshot(ctx context.Context, space feed.Space, feedID string) (feed.Snapshot, error) {
	g.mu.Lock()
	closed := g.closed
	g.mu.Unlock()
	if closed {
		return feed.Snapshot{}, errors.New("store closed: secret-detail")
	}
	return g.Store.Snapshot(ctx, space, feedID)
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func forbidden(t *testing.T) *http.Client {
	return &http.Client{Transport: transport(func(request *http.Request) (*http.Response, error) {
		t.Errorf("pull connector sent an outbound request: %s", request.URL.Host)
		return nil, errors.New("outbound requests are forbidden")
	})}
}

type Lab struct {
	T         *testing.T
	Harness   Harness
	Clock     *Clock
	Vault     *Vault
	Publisher *feed.Publisher
	Server    *httptest.Server
	Config    waf.Config
	FeedID    string
	URL       string
	Connector waf.Connector
	Devices   []*feedfake.Device
	store     *gate
	actions   int
	pending   map[netip.Addr]string
}

func Scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func Config(h Harness) waf.Config {
	return waf.Config{
		ID: "pull_demo_search", Version: 1, Provider: h.Provider, Name: "Pull list / test", Mode: waf.ModeLive, Scope: Scope(),
		Settings: h.Settings(ListName, DevicesRef, BindingRef, h.Refresh),
	}
}

func NewLab(t *testing.T, h Harness, devices int, create bool) *Lab {
	t.Helper()
	l := &Lab{T: t, Harness: h, Clock: &Clock{now: Epoch}, Config: Config(h), store: &gate{Store: feed.NewMemoryStore()}, pending: map[netip.Addr]string{}}
	pairs := make([]string, devices)
	for i := range devices {
		pairs[i] = Names[i] + ":" + Secrets[i]
	}
	l.Vault = &Vault{values: map[string]string{DevicesRef: strings.Join(pairs, ","), BindingRef: "block-policy-42"}}
	feedID, ref, err := h.Access(l.Config)
	if err != nil || ref != DevicesRef || feedID == "" {
		t.Fatalf("list access details could not be extracted: %q %q error=%v", feedID, ref, err)
	}
	l.FeedID = feedID
	l.Publisher = feed.New(l.store, "demo", "test", l.Clock.Now)
	if create {
		if _, err := l.Publisher.Create(context.Background(), feedID); err != nil {
			t.Fatalf("list could not be created: %v", err)
		}
	}
	lookup := feed.Vault(l.Vault, func(id string) (string, bool) { return DevicesRef, id == feedID })
	handler := l.Publisher.Handler(feed.Any(feed.Basic(lookup), feed.Bearer(lookup)))
	if h.Secure {
		l.Server = httptest.NewTLSServer(handler)
	} else {
		l.Server = httptest.NewServer(handler)
	}
	t.Cleanup(l.Server.Close)
	l.URL = l.Server.URL + "/feeds/" + feedID + ".txt"
	for i := range devices {
		device := h.Device(l.Clock.Now)
		device.Configure(l.URL, Names[i], Secrets[i])
		device.SetClient(l.Server.Client())
		l.Devices = append(l.Devices, device)
	}
	l.Connector = l.Open(l.Publisher)
	return l
}

func (l *Lab) Deps(feeds waf.Feeds) waf.Deps {
	return waf.Deps{HTTP: forbidden(l.T), Secrets: l.Vault, Now: l.Clock.Now, Endpoint: l.Server.URL, Owner: Owner, Feeds: feeds}
}

func (l *Lab) Open(feeds waf.Feeds) waf.Connector {
	l.T.Helper()
	connector, err := l.Harness.Open(l.Config, l.Deps(feeds))
	if err != nil {
		l.T.Fatalf("connector could not be opened: %v", err)
	}
	return connector
}

func (l *Lab) Member(ip string) waf.Member {
	l.actions++
	action := fmt.Sprintf("act_01KCA001%04d", l.actions)
	now := l.Clock.Now()
	return waf.Member{ActionID: action, OperationID: action + "-add", IP: netip.MustParseAddr(ip), Scope: l.Config.Scope, ReasonCode: "REPEATED_VERIFIED_HIGH", RequestedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
}

func (l *Lab) threaded(member waf.Member) waf.Member {
	if member.Pending == "" {
		member.Pending = l.pending[member.IP.Unmap()]
	}
	return member
}

func (l *Lab) Forget(ip netip.Addr) {
	delete(l.pending, ip.Unmap())
}

func (l *Lab) checked(member waf.Member, status waf.Status, err error, what string) waf.Status {
	l.T.Helper()
	if err != nil {
		l.T.Fatalf("%s failed: %v", what, err)
	}
	if status.Presence == waf.Absent {
		l.Forget(member.IP)
	} else if status.Operation != "" {
		l.pending[member.IP.Unmap()] = status.Operation
	}
	if status.Evidence == waf.EvidenceEnforcement || status.Evidence == "" {
		l.T.Fatalf("%s claimed enforcement evidence or returned without evidence: %+v", what, status)
	}
	if !status.CheckedAt.Equal(l.Clock.Now()) {
		l.T.Fatalf("%s check time %s, expected %s", what, status.CheckedAt, l.Clock.Now())
	}
	return status
}

func (l *Lab) Add(member waf.Member) waf.Status {
	l.T.Helper()
	status, err := l.Connector.Add(context.Background(), l.threaded(member))
	return l.checked(member, status, err, "add")
}

func (l *Lab) Status(member waf.Member) waf.Status {
	l.T.Helper()
	status, err := l.Connector.Status(context.Background(), l.threaded(member))
	return l.checked(member, status, err, "status query")
}

func (l *Lab) Remove(member waf.Member) waf.Status {
	l.T.Helper()
	status, err := l.Connector.Remove(context.Background(), l.threaded(member))
	return l.checked(member, status, err, "removal")
}

func (l *Lab) Refresh(device int) {
	l.T.Helper()
	if err := l.Devices[device].Refresh(context.Background()); err != nil {
		l.T.Fatalf("device %d could not pull the list: %v (%s)", device, err, l.Devices[device].State().Outcome)
	}
	if state := l.Devices[device].State(); state.Invalid != 0 || state.Overflow != 0 {
		l.T.Fatalf("device %d could not load the published rows: invalid=%d overflow=%d", device, state.Invalid, state.Overflow)
	}
}

func (l *Lab) Feed() (waf.Feed, []waf.FeedEntry) {
	l.T.Helper()
	current, entries, err := l.Publisher.Entries(context.Background(), l.FeedID)
	if err != nil {
		l.T.Fatalf("list could not be read: %v", err)
	}
	return current, entries
}

func (l *Lab) Lines() []string {
	l.T.Helper()
	_, entries := l.Feed()
	lines := make([]string, len(entries))
	for i, entry := range entries {
		lines[i] = entry.IP.String()
	}
	return lines
}

func (l *Lab) Stale() time.Duration {
	return 3 * time.Duration(l.Harness.Refresh) * time.Second
}

func Expect(t *testing.T, got waf.Status, presence waf.Presence, owner waf.Owner, evidence, operation, ref string) {
	t.Helper()
	if got.Presence != presence || got.Owner != owner || got.Evidence != evidence || got.Operation != operation || got.RemoteRef != ref || !got.ProviderExpiry.IsZero() {
		t.Fatalf("state %+v, expected presence=%s owner=%s evidence=%s operation=%q reference=%q", got, presence, owner, evidence, operation, ref)
	}
}

func Failed(t *testing.T, err error, kind waf.Kind, code string) {
	t.Helper()
	if waf.KindOf(err) != kind || waf.CodeOf(err) != code || strings.Contains(fmt.Sprint(err), "secret-detail") {
		t.Fatalf("error %v (%s/%s), expected %s/%s", err, waf.KindOf(err), waf.CodeOf(err), kind, code)
	}
}

func codes(limits []waf.Limit) []string {
	out := make([]string, len(limits))
	for i, limit := range limits {
		out[i] = limit.Code
	}
	return out
}

func Run(t *testing.T, h Harness) {
	t.Run("add publish pull membership", func(t *testing.T) { flowCase(t, h) })
	t.Run("route scope is not supported", func(t *testing.T) { scopeCase(t, h) })
	t.Run("worker restart", func(t *testing.T) { restartCase(t, h) })
	t.Run("list refresh", func(t *testing.T) { refreshCase(t, h) })
	t.Run("stale device", func(t *testing.T) { offlineCase(t, h) })
	t.Run("stale cache", func(t *testing.T) { staleCase(t, h) })
	t.Run("removal verification", func(t *testing.T) { removalCase(t, h) })
	t.Run("removal on a busy list", func(t *testing.T) { busyCase(t, h) })
	t.Run("direction of the pending operation", func(t *testing.T) { directionCase(t, h) })
	t.Run("a download is not enforcement", func(t *testing.T) { evidenceCase(t, h) })
	t.Run("foreign marker", func(t *testing.T) { foreignCase(t, h) })
	t.Run("two actions one row", func(t *testing.T) { sharedCase(t, h) })
	t.Run("address formats", func(t *testing.T) { formatCase(t, h) })
	t.Run("preview without network", func(t *testing.T) { previewCase(t, h) })
	t.Run("multiple devices", func(t *testing.T) { fleetCase(t, h) })
	t.Run("wrong credentials", func(t *testing.T) { credentialCase(t, h) })
	t.Run("member list", func(t *testing.T) { membersCase(t, h) })
	t.Run("error classes", func(t *testing.T) { errorCase(t, h) })
	t.Run("unpublished list", func(t *testing.T) { unpublishedCase(t, h) })
}

func flowCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	ip := netip.MustParseAddr("192.0.2.25")
	if l.Connector.Provider() != h.Provider || l.Connector.Account() != h.Account(ListName) {
		t.Fatalf("provider %q account %q, expected %q %q", l.Connector.Provider(), l.Connector.Account(), h.Provider, h.Account(ListName))
	}
	m := l.Member("192.0.2.25")
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceNone, "", "")
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:1", "")
	Expect(t, l.Add(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	Expect(t, l.Status(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	if l.Devices[0].Blocks(ip) {
		t.Fatalf("device blocks the address without pulling the list")
	}
	if fetches, err := l.Publisher.Fetches(context.Background(), l.FeedID); err != nil || len(fetches) != 1 || fetches[0].Version != 1 {
		t.Fatalf("add changed the download record: %+v error=%v", fetches, err)
	}
	l.Refresh(0)
	if !slices.Equal(l.Devices[0].Enforced(), []string{"192.0.2.25"}) || !l.Devices[0].Blocks(ip) {
		t.Fatalf("device does not apply the new list: %v", l.Devices[0].Enforced())
	}
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	Expect(t, l.Add(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	current, entries := l.Feed()
	if current.Version != 2 || len(entries) != 1 || entries[0].Marker != Owner+" "+m.ActionID || entries[0].Since != 2 {
		t.Fatalf("unexpected list: %+v %+v", current, entries)
	}
}

func scopeCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	ctx := context.Background()
	caps := l.Connector.Capabilities()
	if caps.RouteScope || caps.ProviderExpiry || caps.NotifyOnly || !caps.PublishList || !caps.ReadMembership || !caps.Block || !caps.Remove || !caps.LocalExpiry || !caps.IPv4 || !caps.IPv6 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	for _, code := range []string{"ROUTE_SCOPE_NOT_SUPPORTED", "ENFORCEMENT_NOT_VERIFIABLE", "PULL_SCHEDULE", "FEED_ENTRY_LIMIT"} {
		if !slices.Contains(codes(caps.Limits), code) {
			t.Fatalf("%s limit was not reported: %v", code, codes(caps.Limits))
		}
	}
	for _, limit := range caps.Limits {
		if !codeShape.MatchString(limit.Code) || len(limit.Detail) < 20 {
			t.Fatalf("limit record is missing: %+v", limit)
		}
	}
	if caps.Permissions == nil || len(caps.Permissions) != 0 {
		t.Fatalf("pull connector must not require a provider permission: %v", caps.Permissions)
	}
	l.Add(l.Member("192.0.2.25"))
	before, _ := l.Feed()
	report, err := l.Connector.Test(ctx, l.Config.Scope)
	if err != nil {
		t.Fatalf("test failed: %v", err)
	}
	if !report.Reachable || !report.Authorized || report.ScopeOK || !report.CheckedAt.Equal(l.Clock.Now()) || !reflect.DeepEqual(report.Capabilities, caps) {
		t.Fatalf("unexpected test report: %+v", report)
	}
	if report.Quota == nil || report.Quota.Used != 1 || report.Quota.Limit != feed.MaxEntries || report.Granted == nil || report.Missing == nil || len(report.Granted)+len(report.Missing) != 0 {
		t.Fatalf("unexpected quota or permission information: %+v", report)
	}
	for _, code := range []string{"ROUTE_SCOPE_NOT_SUPPORTED", "POLICY_BINDING_NOT_VERIFIED", "DEVICE_NEVER_FETCHED"} {
		if !slices.Contains(codes(report.ScopeIssues), code) {
			t.Fatalf("%s scope issue was not reported: %v", code, codes(report.ScopeIssues))
		}
	}
	raw, _ := json.Marshal(report)
	for _, hidden := range []string{Names[0], Secrets[0], "block-policy-42"} {
		if strings.Contains(string(raw), hidden) {
			t.Fatalf("test report carries vault content: %s", hidden)
		}
	}
	after, _ := l.Feed()
	fetches, _ := l.Publisher.Fetches(ctx, l.FeedID)
	if after != before || len(fetches) != 0 {
		t.Fatalf("test is not read-only: %+v → %+v, downloads=%v", before, after, fetches)
	}
	l.Refresh(0)
	report, _ = l.Connector.Test(ctx, l.Config.Scope)
	if slices.Contains(codes(report.ScopeIssues), "DEVICE_NEVER_FETCHED") || slices.Contains(codes(report.ScopeIssues), "DEVICE_STALE") || report.ScopeOK {
		t.Fatalf("a device that pulled the list was counted as missing or the scope was confirmed: %+v", report)
	}
	l.Clock.Advance(l.Stale() + time.Second)
	report, _ = l.Connector.Test(ctx, l.Config.Scope)
	if !slices.Contains(codes(report.ScopeIssues), "DEVICE_STALE") {
		t.Fatalf("stale device was not reported: %v", codes(report.ScopeIssues))
	}
	elsewhere := l.Config.Scope
	elsewhere.Path = "/checkout"
	report, _ = l.Connector.Test(ctx, elsewhere)
	if !slices.Contains(codes(report.ScopeIssues), "SCOPE_MISMATCH") || report.ScopeOK {
		t.Fatalf("no warning for another scope: %v", codes(report.ScopeIssues))
	}
	bound := false
	for _, value := range l.Config.Settings {
		bound = bound || value == BindingRef
	}
	if slices.Contains(codes(report.ScopeIssues), "POLICY_REFERENCE_UNRESOLVED") {
		t.Fatalf("a readable policy reference was counted as a problem: %v", codes(report.ScopeIssues))
	}
	l.Vault.Break(true)
	report, err = l.Connector.Test(ctx, l.Config.Scope)
	if err != nil || report.Authorized || !report.Reachable || report.ScopeOK || slices.Contains(codes(report.ScopeIssues), "POLICY_REFERENCE_UNRESOLVED") != bound {
		t.Fatalf("unexpected report during the vault outage: %+v error=%v", report, err)
	}
	l.Vault.Break(false)
	l.store.shut(true)
	report, err = l.Connector.Test(ctx, l.Config.Scope)
	if err != nil || report.Reachable || report.ScopeOK || report.Quota != nil {
		t.Fatalf("unexpected report during the store outage: %+v error=%v", report, err)
	}
}

func restartCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	ctx := context.Background()
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	l.Publisher = feed.New(l.store, "demo", "test", l.Clock.Now)
	l.Connector = l.Open(l.Publisher)
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	l.Forget(m.IP)
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	Expect(t, l.Add(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	if current, _ := l.Feed(); current.Version != 2 || current.Members != 1 {
		t.Fatalf("replay after restart changed the list: %+v", current)
	}
	members, err := l.Connector.Members(ctx)
	if err != nil || len(members) != 1 || members[0].IP != m.IP || members[0].Owner != waf.OwnerOurs || members[0].RemoteRef != "192.0.2.25" {
		t.Fatalf("members after restart %+v error=%v", members, err)
	}
	Expect(t, l.Add(l.Member("2001:db8::1")), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:3", "2001:db8::1")
	l.Refresh(0)
	if !l.Devices[0].Blocks(netip.MustParseAddr("2001:db8::1")) || !l.Devices[0].Blocks(m.IP) {
		t.Fatalf("device could not get the list after restart: %v", l.Devices[0].Enforced())
	}
}

func refreshCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Refresh(0)
	if state := l.Devices[0].State(); state.Downloads != 1 || state.Unchanged != 0 || state.Version != 2 {
		t.Fatalf("unexpected first pull: %+v", state)
	}
	step := 2 * time.Duration(h.Refresh) * time.Second
	for round := range 3 {
		l.Clock.Advance(step)
		l.Refresh(0)
		if state := l.Devices[0].State(); state.Downloads != 1 || state.Unchanged != round+1 || state.Outcome != "NOT_MODIFIED" {
			t.Fatalf("refresh %d did not get a conditional confirmation: %+v", round+1, state)
		}
		Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	}
	n := l.Member("203.0.113.9")
	l.Add(n)
	Expect(t, l.Status(n), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:3", "203.0.113.9")
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	l.Refresh(0)
	if state := l.Devices[0].State(); state.Downloads != 2 || state.Version != 3 || !slices.Equal(state.Enforced, []string{"192.0.2.25", "203.0.113.9"}) {
		t.Fatalf("changed list was not downloaded again: %+v", state)
	}
	Expect(t, l.Status(n), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:3", "203.0.113.9")
}

func offlineCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Refresh(0)
	l.Devices[0].SetOffline(true)
	l.Clock.Advance(l.Stale())
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	l.Clock.Advance(time.Second)
	Expect(t, l.Status(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2 DEVICE_STALE", "192.0.2.25")
	if err := l.Devices[0].Refresh(context.Background()); !errors.Is(err, feedfake.ErrOffline) {
		t.Fatalf("offline device pulled the list: %v", err)
	}
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "remove:3", "")
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3 DEVICE_STALE", "")
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3 DEVICE_STALE", "")
	if !l.Devices[0].Blocks(m.IP) {
		t.Fatalf("offline device dropped the old list")
	}
	l.Devices[0].SetOffline(false)
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:3", "")
	if l.Devices[0].Blocks(m.IP) {
		t.Fatalf("device still blocks the removed address")
	}
}

func staleCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Refresh(0)
	requests := l.Devices[0].State().Requests
	l.Devices[0].SetStale(true)
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "remove:3", "")
	l.Refresh(0)
	if state := l.Devices[0].State(); state.Requests != requests || !l.Devices[0].Blocks(m.IP) {
		t.Fatalf("device with a stale cache reached the publisher or dropped the list: %+v", state)
	}
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3", "")
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3", "")
	l.Clock.Advance(l.Stale() + time.Second)
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3 DEVICE_STALE", "")
	l.Devices[0].SetStale(false)
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:3", "")
}

func removalCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "remove:3", "")
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3", "")
	if len(l.Lines()) != 0 || !l.Devices[0].Blocks(m.IP) {
		t.Fatalf("unexpected removal publication: rows=%v", l.Lines())
	}
	l.Refresh(0)
	if l.Devices[0].Blocks(m.IP) || len(l.Devices[0].Enforced()) != 0 {
		t.Fatalf("address was not lifted when the device pulled the new list: %v", l.Devices[0].Enforced())
	}
	Expect(t, l.Status(m), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:3", "")
	Expect(t, l.Remove(m), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:3", "")
	if current, _ := l.Feed(); current.Version != 3 {
		t.Fatalf("repeated removal produced a new version: %+v", current)
	}
}

type narrow struct {
	waf.Feeds
}

func busyCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	a, b := l.Member("192.0.2.25"), l.Member("203.0.113.9")
	l.Add(a)
	l.Refresh(0)
	l.Remove(a)
	l.Refresh(0)
	l.Add(b)
	removal := a
	removal.Pending = "remove:3"
	Expect(t, l.Status(removal), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:3", "")
	Expect(t, l.Status(b), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:4", "203.0.113.9")
	exact := l.Connector
	l.Connector = l.Open(narrow{l.Publisher})
	Expect(t, l.Status(removal), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:4", "")
	l.Refresh(0)
	Expect(t, l.Status(removal), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:4", "")
	l.Connector = exact
	Expect(t, l.Status(a), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:3", "")
	Expect(t, l.Status(b), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:4", "203.0.113.9")
	Expect(t, l.Add(a), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:5", "192.0.2.25")
	Expect(t, l.Status(a), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:5", "192.0.2.25")
}

func directionCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	ctx := context.Background()
	m := l.Member("192.0.2.25")
	Expect(t, l.Add(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	if _, err := l.Publisher.Drop(ctx, l.FeedID, m.IP); err != nil {
		t.Fatalf("row could not be removed externally: %v", err)
	}
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceNone, "", "")
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceNone, "", "")
	Expect(t, l.Add(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:4", "192.0.2.25")
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "remove:5", "")
	if _, err := l.Publisher.Put(ctx, l.FeedID, m.IP, Owner+" "+m.ActionID); err != nil {
		t.Fatalf("row could not be re-added externally: %v", err)
	}
	Expect(t, l.Status(m), waf.Pending, waf.OwnerOurs, waf.EvidenceNone, "", "192.0.2.25")
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Pending, waf.OwnerOurs, waf.EvidenceNone, "", "192.0.2.25")
	l.Forget(m.IP)
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:6", "192.0.2.25")
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "remove:7", "")
	l.Forget(m.IP)
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceNone, "", "")
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:7", "")
	l.Refresh(0)
	l.Forget(m.IP)
	Expect(t, l.Status(m), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:7", "")
}

func evidenceCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	m := l.Member("192.0.2.25")
	l.Devices[0].SetPolicy(false)
	l.Add(m)
	l.Refresh(0)
	if !slices.Equal(l.Devices[0].Cached(), []string{"192.0.2.25"}) || len(l.Devices[0].Enforced()) != 0 || l.Devices[0].Blocks(m.IP) {
		t.Fatalf("unexpected device without a policy: cache=%v applied=%v", l.Devices[0].Cached(), l.Devices[0].Enforced())
	}
	status := l.Status(m)
	Expect(t, status, waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	l.Devices[0].Reset()
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	l.Clock.Advance(l.Stale() + time.Second)
	Expect(t, l.Status(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2 DEVICE_STALE", "192.0.2.25")
}

func foreignCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	ctx := context.Background()
	manual, near := netip.MustParseAddr("192.0.2.25"), netip.MustParseAddr("203.0.113.9")
	if _, err := l.Publisher.Put(ctx, l.FeedID, manual, "customer: added manually"); err != nil {
		t.Fatalf("customer row could not be added: %v", err)
	}
	if _, err := l.Publisher.Put(ctx, l.FeedID, near, Owner+"ing act_01KCA0019999"); err != nil {
		t.Fatalf("row with a similar marker could not be added: %v", err)
	}
	_, seeded := l.Feed()
	m, n := l.Member("192.0.2.25"), l.Member("203.0.113.9")
	Expect(t, l.Add(m), waf.Present, waf.OwnerForeign, waf.EvidenceFeed, "", "192.0.2.25")
	Expect(t, l.Add(n), waf.Present, waf.OwnerForeign, waf.EvidenceFeed, "", "203.0.113.9")
	Expect(t, l.Status(m), waf.Present, waf.OwnerForeign, waf.EvidenceFeed, "", "192.0.2.25")
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Present, waf.OwnerForeign, waf.EvidenceFeed, "", "192.0.2.25")
	m.Claimed, m.RemoteRef = true, "192.0.2.25"
	for _, pending := range []string{"", "add:2", "remove:2"} {
		m.Pending = pending
		Expect(t, l.Status(m), waf.Present, waf.OwnerForeign, waf.EvidenceFeed, "", "192.0.2.25")
		Expect(t, l.Remove(m), waf.Present, waf.OwnerForeign, waf.EvidenceFeed, "", "192.0.2.25")
	}
	Expect(t, l.Remove(n), waf.Present, waf.OwnerForeign, waf.EvidenceFeed, "", "203.0.113.9")
	current, entries := l.Feed()
	if current.Version != 3 || !slices.Equal(entries, seeded) {
		t.Fatalf("customer rows were touched: %+v %+v", current, entries)
	}
	members, err := l.Connector.Members(ctx)
	if err != nil || members == nil || len(members) != 0 {
		t.Fatalf("customer rows were counted as ours: %+v error=%v", members, err)
	}
}

func sharedCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	one, two := l.Member("192.0.2.25"), l.Member("192.0.2.25")
	Expect(t, l.Add(one), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	Expect(t, l.Add(two), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	current, entries := l.Feed()
	if current.Version != 2 || len(entries) != 1 || entries[0].Marker != Owner+" "+one.ActionID {
		t.Fatalf("two actions produced two rows or a new version: %+v %+v", current, entries)
	}
	l.Refresh(0)
	if !slices.Equal(l.Devices[0].Cached(), []string{"192.0.2.25"}) {
		t.Fatalf("device did not see a single row: %v", l.Devices[0].Cached())
	}
	Expect(t, l.Status(one), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	Expect(t, l.Status(two), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	Expect(t, l.Remove(two), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "remove:3", "")
	Expect(t, l.Status(one), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3", "")
	one.Pending = "add:2"
	Expect(t, l.Status(one), waf.Pending, waf.OwnerUnknown, waf.EvidenceNone, "", "")
}

func formatCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	inputs := []string{"2001:db8::1", "192.0.2.25", "::ffff:198.51.100.7", "2001:0db8:0000:0000:0000:0000:0000:00ff", "9.9.9.9", "10.0.0.1"}
	refs := []string{"2001:db8::1", "192.0.2.25", "198.51.100.7", "2001:db8::ff", "9.9.9.9", "10.0.0.1"}
	members := make([]waf.Member, len(inputs))
	for i, input := range inputs {
		members[i] = l.Member(input)
		Expect(t, l.Add(members[i]), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:"+strconv.Itoa(i+2), refs[i])
	}
	l.Refresh(0)
	want := []string{"9.9.9.9", "10.0.0.1", "192.0.2.25", "198.51.100.7", "2001:db8::1", "2001:db8::ff"}
	if !slices.Equal(l.Devices[0].Cached(), want) || !slices.Equal(l.Lines(), want) {
		t.Fatalf("published rows %v / device %v, expected %v", l.Lines(), l.Devices[0].Cached(), want)
	}
	for i, member := range members {
		Expect(t, l.Status(member), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:"+strconv.Itoa(i+2), refs[i])
		if !l.Devices[0].Blocks(member.IP) {
			t.Fatalf("device does not block address %s", member.IP)
		}
	}
	twin := members[2]
	twin.IP = netip.MustParseAddr("198.51.100.7")
	Expect(t, l.Status(twin), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:4", "198.51.100.7")
	if l.Devices[0].Blocks(netip.MustParseAddr("198.51.100.8")) || l.Devices[0].Blocks(netip.MustParseAddr("2001:db8::2")) {
		t.Fatalf("device blocks an unpublished address")
	}
	before, _ := l.Feed()
	for _, bad := range []string{"127.0.0.1", "0.0.0.0", "::1", "224.0.0.1", "169.254.1.1"} {
		member := l.Member("192.0.2.1")
		member.IP = netip.MustParseAddr(bad)
		_, err := l.Connector.Add(context.Background(), member)
		Failed(t, err, waf.Rejected, "MEMBER_INVALID")
	}
	if after, _ := l.Feed(); after != before {
		t.Fatalf("invalid address changed the list: %+v", after)
	}
}

type trap struct {
	t *testing.T
}

func (x trap) Put(context.Context, string, netip.Addr, string) (waf.Feed, error) {
	x.t.Errorf("preview wrote to the list")
	return waf.Feed{}, errors.New("forbidden")
}

func (x trap) Drop(context.Context, string, netip.Addr) (waf.Feed, error) {
	x.t.Errorf("preview deleted from the list")
	return waf.Feed{}, errors.New("forbidden")
}

func (x trap) Entries(context.Context, string) (waf.Feed, []waf.FeedEntry, error) {
	x.t.Errorf("preview read the list")
	return waf.Feed{}, nil, errors.New("forbidden")
}

func (x trap) Fetches(context.Context, string) ([]waf.FeedFetch, error) {
	x.t.Errorf("preview read the download record")
	return nil, errors.New("forbidden")
}

func previewCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	connector := l.Open(trap{t})
	calls := l.Vault.Calls()
	m := l.Member("::ffff:198.51.100.7")
	for _, operation := range []string{waf.OpAdd, waf.OpStatus, waf.OpRemove} {
		steps, err := connector.Preview(operation, m)
		if err != nil || len(steps) != 1 {
			t.Fatalf("%s preview %+v error=%v", operation, steps, err)
		}
		step := steps[0]
		if step.Operation != operation || step.Method != http.MethodGet || step.URL != l.URL || !strings.HasSuffix(step.Headers["Authorization"], " [REDACTED]") {
			t.Fatalf("unexpected %s preview step: %+v", operation, step)
		}
		if !strings.Contains(step.Note, "on its own schedule") || !strings.Contains(step.Note, "No outbound request is sent") || !strings.Contains(step.Note, strconv.Itoa(h.Refresh)) {
			t.Fatalf("%s preview note does not explain the pull schedule: %q", operation, step.Note)
		}
		raw, _ := json.Marshal(step)
		text := string(raw)
		if strings.Contains(text, Secrets[0]) || strings.Contains(text, Names[0]) || strings.Contains(text, "block-policy") {
			t.Fatalf("%s preview carries vault content: %s", operation, text)
		}
		wanted := map[string]string{waf.OpAdd: `"add":"198.51.100.7"`, waf.OpRemove: `"remove":"198.51.100.7"`}[operation]
		if (wanted == "") != (step.Body == nil) || !strings.Contains(text, wanted) {
			t.Fatalf("unexpected %s preview body: %s", operation, text)
		}
	}
	if _, err := connector.Preview("purge", m); waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "OPERATION_UNKNOWN" {
		t.Fatalf("unknown operation was previewed: %v", err)
	}
	bad := m
	bad.IP = netip.Addr{}
	if _, err := connector.Preview(waf.OpAdd, bad); waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "MEMBER_INVALID" {
		t.Fatalf("invalid address was previewed: %v", err)
	}
	deps := l.Deps(trap{t})
	deps.Endpoint = ""
	offline, err := h.Open(l.Config, deps)
	if err != nil {
		t.Fatalf("connector without an endpoint address could not be opened: %v", err)
	}
	steps, err := offline.Preview(waf.OpAdd, m)
	if err != nil || len(steps) != 1 || steps[0].URL != "https://{feed_host}/feeds/"+l.FeedID+".txt" {
		t.Fatalf("unexpected preview without an endpoint address: %+v error=%v", steps, err)
	}
	deps.Endpoint = "https://agent.example.com/prefix/"
	prefixed, err := h.Open(l.Config, deps)
	if err != nil {
		t.Fatalf("connector could not be opened with a prefixed endpoint address: %v", err)
	}
	if steps, err := prefixed.Preview(waf.OpRemove, m); err != nil || len(steps) != 1 || steps[0].URL != "https://agent.example.com/prefix/feeds/"+l.FeedID+".txt" {
		t.Fatalf("unexpected prefixed preview address: %+v error=%v", steps, err)
	}
	if l.Vault.Calls() != calls {
		t.Fatalf("preview went to the vault")
	}
}

func fleetCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 2, true)
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	l.Refresh(1)
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "remove:3", "")
	l.Refresh(1)
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3", "")
	if !l.Devices[0].Blocks(m.IP) || l.Devices[1].Blocks(m.IP) {
		t.Fatalf("unexpected device states")
	}
	l.Clock.Advance(l.Stale() + time.Second)
	l.Refresh(1)
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3 DEVICE_STALE", "")
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval, "remove:3", "")
}

func credentialCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	ctx := context.Background()
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Devices[0].SetCredentials(Names[0], "c2VjcmV0LXdyb25nMC0wMDAw")
	if err := l.Devices[0].Refresh(ctx); !errors.Is(err, feedfake.ErrAuth) || l.Devices[0].State().Outcome != "AUTH_FAILED" {
		t.Fatalf("device with a wrong password was not rejected: %v", err)
	}
	l.Devices[0].SetCredentials(Names[1], Secrets[1])
	if err := l.Devices[0].Refresh(ctx); !errors.Is(err, feedfake.ErrAuth) {
		t.Fatalf("device not on the list was not rejected: %v", err)
	}
	if fetches, err := l.Publisher.Fetches(ctx, l.FeedID); err != nil || len(fetches) != 0 || len(l.Devices[0].Cached()) != 0 {
		t.Fatalf("rejected device made a download: %+v error=%v", fetches, err)
	}
	Expect(t, l.Status(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	l.Devices[0].SetCredentials(Names[0], Secrets[0])
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
}

func membersCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	ctx := context.Background()
	empty, err := l.Connector.Members(ctx)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("members on an empty list %+v error=%v", empty, err)
	}
	for _, ip := range []string{"2001:db8::1", "203.0.113.9", "192.0.2.25"} {
		l.Add(l.Member(ip))
	}
	if _, err := l.Publisher.Put(ctx, l.FeedID, netip.MustParseAddr("198.51.100.7"), "customer: added manually"); err != nil {
		t.Fatalf("customer row could not be added: %v", err)
	}
	members, err := l.Connector.Members(ctx)
	want := []waf.Remote{
		{IP: netip.MustParseAddr("192.0.2.25"), RemoteRef: "192.0.2.25", Owner: waf.OwnerOurs},
		{IP: netip.MustParseAddr("203.0.113.9"), RemoteRef: "203.0.113.9", Owner: waf.OwnerOurs},
		{IP: netip.MustParseAddr("2001:db8::1"), RemoteRef: "2001:db8::1", Owner: waf.OwnerOurs},
	}
	if err != nil || !slices.Equal(members, want) {
		t.Fatalf("members %+v, expected %+v error=%v", members, want, err)
	}
}

type broken struct {
	waf.Feeds
	put error
}

func (b broken) Put(context.Context, string, netip.Addr, string) (waf.Feed, error) {
	return waf.Feed{}, b.put
}

type faulty struct {
	waf.Feeds
	drop    error
	fetches error
	gone    error
}

func (f faulty) Drop(ctx context.Context, feedID string, ip netip.Addr) (waf.Feed, error) {
	if f.drop != nil {
		return waf.Feed{}, f.drop
	}
	return f.Feeds.Drop(ctx, feedID, ip)
}

func (f faulty) Fetches(ctx context.Context, feedID string) ([]waf.FeedFetch, error) {
	if f.fetches != nil {
		return nil, f.fetches
	}
	return f.Feeds.Fetches(ctx, feedID)
}

func (f faulty) Gone(context.Context, string, netip.Addr) (int64, error) {
	return 0, f.gone
}

type intruder struct {
	waf.Feeds
	marker string
}

func (i intruder) Put(ctx context.Context, feedID string, ip netip.Addr, _ string) (waf.Feed, error) {
	if i.marker == "" {
		return waf.Feed{ID: feedID, Version: 99}, nil
	}
	return i.Feeds.Put(ctx, feedID, ip, i.marker)
}

func errorCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, true)
	ctx := context.Background()
	m := l.Member("192.0.2.25")
	l.Vault.Break(true)
	Expect(t, l.Add(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2", "192.0.2.25")
	_, err := l.Connector.Status(ctx, m)
	Failed(t, err, waf.Temporary, "SECRET_UNAVAILABLE")
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "remove:3", "")
	if lines := l.Lines(); len(lines) != 0 {
		t.Fatalf("vault outage blocked the removal of the expired row: %v", lines)
	}
	_, err = l.Connector.Remove(ctx, m)
	Failed(t, err, waf.Temporary, "SECRET_UNAVAILABLE")
	l.Vault.Break(false)
	Expect(t, l.Add(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:4", "192.0.2.25")
	for _, value := range []string{"", "fw-ist-1", "fw-ist-1:short", Names[0] + ":" + Secrets[0] + "," + Names[0] + ":" + Secrets[1]} {
		l.Vault.Set(DevicesRef, value)
		_, err = l.Connector.Status(ctx, m)
		Failed(t, err, waf.Rejected, "DEVICE_LIST_INVALID")
	}
	l.Vault.Set(DevicesRef, Names[0]+":"+Secrets[0])
	l.store.shut(true)
	_, err = l.Connector.Add(ctx, l.Member("203.0.113.9"))
	Failed(t, err, waf.Temporary, "FEED_STORE_UNAVAILABLE")
	_, err = l.Connector.Status(ctx, m)
	Failed(t, err, waf.Temporary, "FEED_STORE_UNAVAILABLE")
	_, err = l.Connector.Remove(ctx, m)
	Failed(t, err, waf.Temporary, "FEED_STORE_UNAVAILABLE")
	_, err = l.Connector.Members(ctx)
	Failed(t, err, waf.Temporary, "FEED_STORE_UNAVAILABLE")
	l.store.shut(false)
	stranger := l.Member("203.0.113.9")
	stranger.Scope.Path = "/checkout"
	for name, call := range map[string]func(context.Context, waf.Member) (waf.Status, error){"add": l.Connector.Add, "status": l.Connector.Status, "removal": l.Connector.Remove} {
		if _, err := call(ctx, stranger); waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "SCOPE_MISMATCH" {
			t.Fatalf("%s was accepted for a member with another scope: %v", name, err)
		}
		short := l.Member("203.0.113.9")
		short.ActionID = "short"
		if _, err := call(ctx, short); waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "MEMBER_INVALID" {
			t.Fatalf("%s was accepted for an invalid member: %v", name, err)
		}
	}
	full := l.Open(broken{Feeds: l.Publisher, put: waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")})
	_, err = full.Add(ctx, l.Member("203.0.113.9"))
	Failed(t, err, waf.Rejected, "QUOTA_EXCEEDED")
	raw := l.Open(broken{Feeds: l.Publisher, put: errors.New("connection dropped: secret-detail")})
	_, err = raw.Add(ctx, l.Member("203.0.113.9"))
	Failed(t, err, waf.Temporary, "FEED_UNAVAILABLE")
	down := errors.New("connection dropped: secret-detail")
	_, err = l.Open(faulty{Feeds: l.Publisher, drop: down}).Remove(ctx, m)
	Failed(t, err, waf.Temporary, "FEED_UNAVAILABLE")
	blind := l.Open(faulty{Feeds: l.Publisher, fetches: down})
	_, err = blind.Status(ctx, m)
	Failed(t, err, waf.Temporary, "FEED_UNAVAILABLE")
	if report, err := blind.Test(ctx, l.Config.Scope); err != nil || report.Reachable || report.Quota != nil || report.ScopeOK {
		t.Fatalf("unexpected report while the download record is unreadable: %+v error=%v", report, err)
	}
	_, err = l.Open(faulty{Feeds: l.Publisher, gone: down}).Status(ctx, l.Member("203.0.113.77"))
	Failed(t, err, waf.Temporary, "FEED_UNAVAILABLE")
	if current, _ := l.Feed(); current.Version != 4 || current.Members != 1 {
		t.Fatalf("failed calls changed the list: %+v", current)
	}
	lost := l.Open(intruder{Feeds: l.Publisher})
	_, err = lost.Add(ctx, l.Member("203.0.113.9"))
	Failed(t, err, waf.Conflict, "FEED_CHANGED")
	raced := l.Open(intruder{Feeds: l.Publisher, marker: "customer: cut in"})
	status, err := raced.Add(ctx, l.Member("203.0.113.9"))
	if err != nil {
		t.Fatalf("add with an intervening row returned an error: %v", err)
	}
	Expect(t, status, waf.Present, waf.OwnerForeign, waf.EvidenceFeed, "", "203.0.113.9")
}

func unpublishedCase(t *testing.T, h Harness) {
	l := NewLab(t, h, 1, false)
	ctx := context.Background()
	m := l.Member("192.0.2.25")
	if err := l.Devices[0].Refresh(ctx); !errors.Is(err, feedfake.ErrMissing) {
		t.Fatalf("unpublished list was served to the device: %v", err)
	}
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceNone, "", "")
	Expect(t, l.Remove(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceNone, "remove:0 FEED_NOT_PUBLISHED", "")
	Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceNone, "remove:0 FEED_NOT_PUBLISHED", "")
	report, err := l.Connector.Test(ctx, l.Config.Scope)
	if err != nil || !report.Reachable || report.ScopeOK || !slices.Contains(codes(report.ScopeIssues), "FEED_NOT_PUBLISHED") {
		t.Fatalf("unexpected unpublished list report: %+v error=%v", report, err)
	}
	if members, err := l.Connector.Members(ctx); err != nil || len(members) != 0 {
		t.Fatalf("a member appeared on the unpublished list: %+v error=%v", members, err)
	}
	if current, _ := l.Feed(); current.Version != 0 {
		t.Fatalf("read calls created the list: %+v", current)
	}
	Expect(t, l.Add(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:1", "192.0.2.25")
	l.Refresh(0)
	Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:1", "192.0.2.25")
}

func Document(t *testing.T, name string, required ...string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "providers", name+".md"))
	if err != nil {
		t.Fatalf("provider document could not be read: %v", err)
	}
	text := string(raw)
	lines := strings.Split(text, "\n")
	status := 0
	for _, line := range lines {
		if line == "Status: local contract passed" {
			status++
		}
	}
	if status != 1 {
		t.Fatalf("the status line must occur exactly once in document %s, found %d times", name, status)
	}
	required = append(required,
		"a device without a licence cannot count as live-tested",
		"A download is not evidence of enforcement",
		"## What cannot be verified",
		"ROUTE_SCOPE_NOT_SUPPORTED",
		"DEVICE_STALE",
		"Audit date: 2026-12-18",
		"https://",
	)
	for _, phrase := range required {
		if !strings.Contains(text, phrase) {
			t.Errorf("expected phrase is missing in document %s: %q", name, phrase)
		}
	}
	for _, claim := range []string{"verified live", "tested live", "Status: live"} {
		if strings.Contains(text, claim) {
			t.Errorf("document %s claims live verification: %q", name, claim)
		}
	}
}
