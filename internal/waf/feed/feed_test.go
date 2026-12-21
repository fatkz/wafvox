package feed_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/ids"
	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
	"wafcore/internal/waf/feed/storetest"
)

const (
	list      = "block_list"
	other     = "second_list"
	ghost     = "third_list"
	textPlain = "text/plain; charset=utf-8"
)

var (
	secretIst = base64.StdEncoding.EncodeToString([]byte("secret-istanbul-01"))
	secretAnk = base64.StdEncoding.EncodeToString([]byte("secret-ankara-0002"))
	secretIzm = base64.StdEncoding.EncodeToString([]byte("secret-izmir-00003"))
)

var epoch = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

func unique(prefix string) string {
	return ids.New(prefix + "_")
}

func TestMemoryStore(t *testing.T) {
	storetest.Run(t, storetest.Harness{Store: feed.NewMemoryStore(), Unique: unique})
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type vault struct {
	mu     sync.Mutex
	values map[string]string
	broken bool
	calls  int
}

func (v *vault) Resolve(_ context.Context, ref string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	value, ok := v.values[ref]
	if v.broken || !ok {
		return nil, errors.New("vault did not respond")
	}
	return []byte(value), nil
}

func (v *vault) set(ref, value string) {
	v.mu.Lock()
	v.values[ref] = value
	v.mu.Unlock()
}

func (v *vault) breakdown(broken bool) {
	v.mu.Lock()
	v.broken = broken
	v.mu.Unlock()
}

type flaky struct {
	feed.Store
	mu       sync.Mutex
	reads    bool
	writes   bool
	fetching bool
	lagging  *feed.Snapshot
}

func (f *flaky) lag(snapshot *feed.Snapshot) {
	f.mu.Lock()
	f.lagging = snapshot
	f.mu.Unlock()
}

var errStore = errors.New("store connection dropped: secret-detail")

func (f *flaky) fail(reads, writes, fetching bool) {
	f.mu.Lock()
	f.reads, f.writes, f.fetching = reads, writes, fetching
	f.mu.Unlock()
}

func (f *flaky) state() (bool, bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads, f.writes, f.fetching
}

func (f *flaky) Create(ctx context.Context, space feed.Space, feedID string, now time.Time) (int64, error) {
	if _, writes, _ := f.state(); writes {
		return 0, errStore
	}
	return f.Store.Create(ctx, space, feedID, now)
}

func (f *flaky) Put(ctx context.Context, space feed.Space, feedID string, ip netip.Addr, marker string, now time.Time, limit int) (int64, error) {
	if _, writes, _ := f.state(); writes {
		return 0, errStore
	}
	return f.Store.Put(ctx, space, feedID, ip, marker, now, limit)
}

func (f *flaky) Drop(ctx context.Context, space feed.Space, feedID string, ip netip.Addr, now time.Time) (int64, error) {
	if _, writes, _ := f.state(); writes {
		return 0, errStore
	}
	return f.Store.Drop(ctx, space, feedID, ip, now)
}

func (f *flaky) Snapshot(ctx context.Context, space feed.Space, feedID string) (feed.Snapshot, error) {
	if reads, _, _ := f.state(); reads {
		return feed.Snapshot{}, errStore
	}
	f.mu.Lock()
	lagging := f.lagging
	f.mu.Unlock()
	if lagging != nil {
		return feed.Snapshot{Version: lagging.Version, PublishedAt: lagging.PublishedAt, Entries: slices.Clone(lagging.Entries)}, nil
	}
	return f.Store.Snapshot(ctx, space, feedID)
}

func (f *flaky) Gone(ctx context.Context, space feed.Space, feedID string, ip netip.Addr) (int64, error) {
	if reads, _, _ := f.state(); reads {
		return 0, errStore
	}
	return f.Store.Gone(ctx, space, feedID, ip)
}

func (f *flaky) Fetched(ctx context.Context, space feed.Space, feedID string, fetch waf.FeedFetch) error {
	if _, _, fetching := f.state(); fetching {
		return errStore
	}
	return f.Store.Fetched(ctx, space, feedID, fetch)
}

func (f *flaky) Fetches(ctx context.Context, space feed.Space, feedID string) ([]waf.FeedFetch, error) {
	if reads, _, _ := f.state(); reads {
		return nil, errStore
	}
	return f.Store.Fetches(ctx, space, feedID)
}

type rig struct {
	t      *testing.T
	clock  *clock
	store  *flaky
	pub    *feed.Publisher
	vault  *vault
	server *httptest.Server
	client *http.Client
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, clock: &clock{now: epoch}, store: &flaky{Store: feed.NewMemoryStore()}}
	r.pub = feed.New(r.store, "demo", "test", r.clock.Now)
	r.vault = &vault{values: map[string]string{
		"agent://secret/fw-devices":    "fw-ist-1:" + secretIst + ",fw-ank-1:" + secretAnk,
		"agent://secret/other-devices": "fw-izm-1:" + secretIzm,
	}}
	refs := map[string]string{list: "agent://secret/fw-devices", other: "agent://secret/other-devices", ghost: "agent://secret/fw-devices"}
	lookup := feed.Vault(r.vault, func(feedID string) (string, bool) {
		ref, ok := refs[feedID]
		return ref, ok
	})
	r.server = httptest.NewServer(r.pub.Handler(feed.Any(feed.Basic(lookup), feed.Bearer(lookup))))
	t.Cleanup(r.server.Close)
	r.client = r.server.Client()
	r.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return r
}

type reply struct {
	status int
	header http.Header
	body   string
	broken bool
}

func basic(name, secret string) func(*http.Request) {
	return func(request *http.Request) { request.SetBasicAuth(name, secret) }
}

func bearer(token string) func(*http.Request) {
	return func(request *http.Request) { request.Header.Set("Authorization", "Bearer "+token) }
}

func match(etag string) func(*http.Request) {
	return func(request *http.Request) { request.Header.Set("If-None-Match", etag) }
}

func (r *rig) call(method, path string, edits ...func(*http.Request)) reply {
	r.t.Helper()
	request, err := http.NewRequest(method, r.server.URL+path, nil)
	if err != nil {
		r.t.Fatalf("request could not be built: %v", err)
	}
	for _, edit := range edits {
		edit(request)
	}
	response, err := r.client.Do(request)
	if err != nil {
		return reply{broken: true}
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return reply{status: response.StatusCode, header: response.Header, body: string(body), broken: err != nil}
}

func (r *rig) get(feedID string, edits ...func(*http.Request)) reply {
	r.t.Helper()
	return r.call(http.MethodGet, "/feeds/"+feedID+".txt", edits...)
}

func (r *rig) put(feedID, ip string) waf.Feed {
	r.t.Helper()
	out, err := r.pub.Put(context.Background(), feedID, netip.MustParseAddr(ip), "wafvox:demo/test act_01KCA0010099")
	if err != nil {
		r.t.Fatalf("address could not be published: %v", err)
	}
	return out
}

func (r *rig) drop(feedID, ip string) waf.Feed {
	r.t.Helper()
	out, err := r.pub.Drop(context.Background(), feedID, netip.MustParseAddr(ip))
	if err != nil {
		r.t.Fatalf("address could not be removed: %v", err)
	}
	return out
}

func (r *rig) fetches(feedID string) []waf.FeedFetch {
	r.t.Helper()
	out, err := r.pub.Fetches(context.Background(), feedID)
	if err != nil {
		r.t.Fatalf("download record could not be read: %v", err)
	}
	return out
}

func quoted(body string) string {
	sum := sha256.Sum256([]byte(body))
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func plain(header http.Header) string {
	names := make([]string, 0, len(header))
	for name, values := range header {
		if name != "Date" {
			names = append(names, name+"="+strings.Join(values, "|"))
		}
	}
	slices.Sort(names)
	return strings.Join(names, "\n")
}

func refused(t *testing.T, got reply, status int) {
	t.Helper()
	if got.broken || got.status != status || got.body != "" || got.header.Get("ETag") != "" || got.header.Get("X-Feed-Version") != "" || got.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("rejection response %d body=%q header=%v, expected %d and an empty body", got.status, got.body, got.header, status)
	}
}

func TestFeedIsCanonicalSortedTextWithVersionHeaders(t *testing.T) {
	r := newRig(t)
	for _, ip := range []string{"203.0.113.9", "2001:db8::10", "192.0.2.25", "2001:db8::2", "::ffff:198.51.100.7", "10.0.0.1", "9.9.9.9", "2001:0db8:0000:0000:0000:0000:0000:00ff"} {
		r.put(list, ip)
	}
	want := "9.9.9.9\n10.0.0.1\n192.0.2.25\n198.51.100.7\n203.0.113.9\n2001:db8::2\n2001:db8::10\n2001:db8::ff\n"
	got := r.get(list, basic("fw-ist-1", secretIst))
	if got.broken || got.status != http.StatusOK || got.body != want {
		t.Fatalf("list body %d %q, expected %q", got.status, got.body, want)
	}
	if got.header.Get("Content-Type") != textPlain || got.header.Get("ETag") != quoted(want) || got.header.Get("X-Feed-Version") != "8" || got.header.Get("Cache-Control") != "no-store" || got.header.Get("Content-Length") != strconv.Itoa(len(want)) {
		t.Fatalf("unexpected list headers: %v", got.header)
	}
	current, entries, err := r.pub.Entries(context.Background(), list)
	if err != nil || `"`+current.Digest+`"` != got.header.Get("ETag") || current.Version != 8 || current.Members != 8 || len(entries) != 8 {
		t.Fatalf("published digest does not match the served body: %+v error=%v", current, err)
	}
	for i, line := range strings.Split(strings.TrimSuffix(want, "\n"), "\n") {
		if entries[i].IP.String() != line {
			t.Fatalf("member %d is %s, row in the body is %s", i, entries[i].IP, line)
		}
	}
}

func TestConditionalGetConfirmsTheCurrentBodyOnly(t *testing.T) {
	r := newRig(t)
	r.put(list, "192.0.2.25")
	auth := basic("fw-ist-1", secretIst)
	fresh := r.get(list, auth)
	etag := fresh.header.Get("ETag")
	if fresh.status != http.StatusOK || etag != quoted("192.0.2.25\n") {
		t.Fatalf("unexpected first download: %d %v", fresh.status, fresh.header)
	}
	for name, value := range map[string]string{"exact": etag, "weak": "W/" + etag, "list": `"other", ` + etag, "gapless list": `W/"other",` + etag} {
		got := r.get(list, auth, match(value))
		if got.broken || got.status != http.StatusNotModified || got.body != "" || got.header.Get("ETag") != etag || got.header.Get("X-Feed-Version") != "1" || got.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s conditional request %d %q %v", name, got.status, got.body, got.header)
		}
	}
	for name, value := range map[string]string{"old digest": quoted("old"), "star": "*", "unquoted": strings.Trim(etag, `"`), "empty": ""} {
		if got := r.get(list, auth, match(value)); got.status != http.StatusOK || got.body != "192.0.2.25\n" {
			t.Fatalf("conditional request with %s did not return the full body: %d %q", name, got.status, got.body)
		}
	}
	r.put(list, "2001:db8::1")
	changed := r.get(list, auth, match(etag))
	if changed.status != http.StatusOK || changed.body != "192.0.2.25\n2001:db8::1\n" || changed.header.Get("ETag") == etag || changed.header.Get("X-Feed-Version") != "2" {
		t.Fatalf("changed list was confirmed with the old digest: %d %q %v", changed.status, changed.body, changed.header)
	}
	r.drop(list, "2001:db8::1")
	if back := r.get(list, auth, match(etag)); back.status != http.StatusNotModified || back.header.Get("X-Feed-Version") != "3" {
		t.Fatalf("list that returned to the same content was not confirmed: %d %v", back.status, back.header)
	}
}

func TestAuthenticationIsRequiredAndRevealsNothing(t *testing.T) {
	r := newRig(t)
	r.put(list, "192.0.2.25")
	r.put(other, "203.0.113.9")
	denied := map[string][]func(*http.Request){
		"no credentials":            nil,
		"wrong password":            {basic("fw-ist-1", "c2VjcmV0LXdyb25nMC0wMDAw")},
		"wrong device name":         {basic("fw-none-1", secretIst)},
		"another device's password": {basic("fw-ist-1", secretAnk)},
		"another list's device":     {basic("fw-izm-1", secretIzm)},
		"empty password":            {basic("fw-ist-1", "")},
		"password prefix":           {basic("fw-ist-1", secretIst[:len(secretIst)-1])},
		"password extension":        {basic("fw-ist-1", secretIst+"x")},
		"wrong key":                 {bearer("c2VjcmV0LXdyb25nMC0wMDAw")},
		"another list's key":        {bearer(secretIzm)},
		"malformed header":          {func(request *http.Request) { request.Header.Set("Authorization", "Basic !!!") }},
		"unknown scheme":            {func(request *http.Request) { request.Header.Set("Authorization", "Digest "+secretIst) }},
		"empty key":                 {func(request *http.Request) { request.Header.Set("Authorization", "Bearer ") }},
	}
	var shape string
	for name, edits := range denied {
		for _, feedID := range []string{list, ghost, "undefined_list"} {
			got := r.get(feedID, edits...)
			refused(t, got, http.StatusUnauthorized)
			challenges := got.header.Values("WWW-Authenticate")
			if len(challenges) != 2 || !strings.HasPrefix(challenges[0], "Basic ") || !strings.HasPrefix(challenges[1], "Bearer") {
				t.Fatalf("%s: credential call is missing: %v", name, challenges)
			}
			if shape == "" {
				shape = plain(got.header)
			}
			if plain(got.header) != shape {
				t.Fatalf("%s / %s: rejection response is distinguishable: %q, expected %q", name, feedID, plain(got.header), shape)
			}
		}
	}
	if len(r.fetches(list)) != 0 {
		t.Fatalf("rejected request was counted as a download: %+v", r.fetches(list))
	}
	if got := r.get(list, basic("fw-ank-1", secretAnk)); got.status != http.StatusOK || got.body != "192.0.2.25\n" {
		t.Fatalf("correct password was rejected: %d %q", got.status, got.body)
	}
	if got := r.get(list, bearer(secretIst)); got.status != http.StatusOK || got.body != "192.0.2.25\n" {
		t.Fatalf("correct key was rejected: %d %q", got.status, got.body)
	}
	if got := r.get(other, bearer(secretIzm)); got.status != http.StatusOK || got.body != "203.0.113.9\n" {
		t.Fatalf("second list's device was rejected: %d %q", got.status, got.body)
	}
	fetched := r.fetches(list)
	if len(fetched) != 2 || fetched[0].Device != "fw-ank-1" || fetched[1].Device != "fw-ist-1" {
		t.Fatalf("download record devices %+v, expected fw-ank-1 and fw-ist-1", fetched)
	}
}

func TestCredentialComparisonCoversEveryEntryAndLength(t *testing.T) {
	credentials := make([]feed.Credential, feed.MaxDevices)
	for i := range credentials {
		credentials[i] = feed.Credential{Device: fmt.Sprintf("fw-%02d", i), Secret: fmt.Sprintf("c2VjcmV0LW5vZGVzLTAw%02d", i)}
	}
	calls := 0
	lookup := func(context.Context, string) ([]feed.Credential, error) {
		calls++
		return credentials, nil
	}
	ask := func(authorize feed.Authorizer, edit func(*http.Request)) (string, bool) {
		request := httptest.NewRequest(http.MethodGet, "/feeds/"+list+".txt", nil)
		edit(request)
		return authorize(request, list)
	}
	for _, i := range []int{0, 1, 15, 30, 31} {
		c := credentials[i]
		if device, ok := ask(feed.Basic(lookup), basic(c.Device, c.Secret)); !ok || device != c.Device {
			t.Fatalf("device %d was not recognised by password: %q %v", i, device, ok)
		}
		if device, ok := ask(feed.Bearer(lookup), bearer(c.Secret)); !ok || device != c.Device {
			t.Fatalf("device %d was not recognised by key: %q %v", i, device, ok)
		}
		neighbour := credentials[(i+1)%len(credentials)]
		wrong := map[string]func(*http.Request){
			"neighbour's password":           basic(c.Device, neighbour.Secret),
			"neighbour's name":               basic(neighbour.Device, c.Secret),
			"truncated":                      basic(c.Device, c.Secret[:len(c.Secret)-1]),
			"extended":                       basic(c.Device, c.Secret+"0"),
			"different with the same length": basic(c.Device, strings.Repeat("x", len(c.Secret))),
			"empty":                          basic(c.Device, ""),
			"key prefix":                     bearer(c.Secret[:8]),
		}
		for name, edit := range wrong {
			if device, ok := ask(feed.Any(feed.Basic(lookup), feed.Bearer(lookup)), edit); ok || device != "" {
				t.Fatalf("%[2]s was accepted for device %[1]d: %[3]q", i, name, device)
			}
		}
	}
	before := calls
	if device, ok := ask(feed.Any(feed.Basic(lookup), feed.Bearer(lookup)), func(*http.Request) {}); ok || device != "" || calls != before {
		t.Fatalf("request without credentials went to the vault or was accepted: %q %v calls=%d", device, ok, calls-before)
	}
}

func TestVaultOutageIsUnavailableNotDenied(t *testing.T) {
	r := newRig(t)
	r.put(list, "192.0.2.25")
	r.vault.breakdown(true)
	refused(t, r.get(list, basic("fw-ist-1", secretIst)), http.StatusServiceUnavailable)
	refused(t, r.get(list, bearer(secretIst)), http.StatusServiceUnavailable)
	refused(t, r.get(list), http.StatusUnauthorized)
	r.vault.breakdown(false)
	r.vault.set("agent://secret/fw-devices", "fw-ist-1 "+secretIst)
	refused(t, r.get(list, basic("fw-ist-1", secretIst)), http.StatusServiceUnavailable)
	r.vault.set("agent://secret/fw-devices", "fw-ist-1:"+secretIst)
	if got := r.get(list, basic("fw-ist-1", secretIst)); got.status != http.StatusOK {
		t.Fatalf("list was not served when the vault recovered: %d", got.status)
	}
	if fetched := r.fetches(list); len(fetched) != 1 {
		t.Fatalf("a download record was created during the vault outage: %+v", fetched)
	}
}

func TestCustomAuthorizerCanDeferChallengeAndIsValidated(t *testing.T) {
	store := feed.NewMemoryStore()
	pub := feed.New(store, "demo", "test", func() time.Time { return epoch })
	if _, err := pub.Create(context.Background(), list); err != nil {
		t.Fatalf("list could not be created: %v", err)
	}
	ask := func(authorize feed.Authorizer) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		pub.Handler(authorize).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/feeds/"+list+".txt", nil))
		return recorder
	}
	undecided := ask(func(request *http.Request, _ string) (string, bool) {
		feed.Unavailable(request)
		return "", false
	})
	if undecided.Code != http.StatusServiceUnavailable || undecided.Body.Len() != 0 {
		t.Fatalf("undecidable request returned %d", undecided.Code)
	}
	challenged := ask(func(request *http.Request, _ string) (string, bool) {
		feed.Challenge(request, `Basic realm="private"`)
		feed.Challenge(request, `Basic realm="private"`)
		return "", false
	})
	if challenged.Code != http.StatusUnauthorized || len(challenged.Header().Values("WWW-Authenticate")) != 1 || challenged.Header().Get("WWW-Authenticate") != `Basic realm="private"` {
		t.Fatalf("unexpected credential call: %d %v", challenged.Code, challenged.Header())
	}
	for _, device := range []string{"", "Upper Name", "a b", strings.Repeat("a", 64), "fw\n1"} {
		named := ask(func(*http.Request, string) (string, bool) { return device, true })
		if named.Code != http.StatusUnauthorized || named.Body.Len() != 0 {
			t.Fatalf("list was served with the invalid device name %q: %d", device, named.Code)
		}
	}
	if fetches, err := pub.Fetches(context.Background(), list); err != nil || len(fetches) != 0 {
		t.Fatalf("invalid device name was recorded: %+v error=%v", fetches, err)
	}
	ok := ask(func(request *http.Request, feedID string) (string, bool) {
		feed.Unavailable(request)
		return "fw-ist-1", feedID == list
	})
	if ok.Code != http.StatusOK || ok.Header().Get("X-Feed-Version") != "1" {
		t.Fatalf("list was not served to the accepted device: %d", ok.Code)
	}
}

func TestFetchLogRecordsServedAndConfirmedVersions(t *testing.T) {
	r := newRig(t)
	r.put(list, "192.0.2.25")
	ist, ank := basic("fw-ist-1", secretIst), basic("fw-ank-1", secretAnk)
	want := func(expected ...waf.FeedFetch) {
		t.Helper()
		got := r.fetches(list)
		if len(got) != len(expected) {
			t.Fatalf("download record %+v, expected %+v", got, expected)
		}
		for i, item := range expected {
			if got[i].Device != item.Device || got[i].Version != item.Version || !got[i].At.Equal(item.At) {
				t.Fatalf("download record %d is %+v, expected %+v", i, got[i], item)
			}
		}
	}
	want()
	first := r.get(list, ist)
	want(waf.FeedFetch{Device: "fw-ist-1", Version: 1, At: epoch})
	r.clock.Advance(30 * time.Second)
	r.put(list, "2001:db8::1")
	want(waf.FeedFetch{Device: "fw-ist-1", Version: 1, At: epoch})
	second := r.get(list, ank)
	want(waf.FeedFetch{Device: "fw-ank-1", Version: 2, At: epoch.Add(30 * time.Second)}, waf.FeedFetch{Device: "fw-ist-1", Version: 1, At: epoch})
	r.clock.Advance(30 * time.Second)
	if got := r.get(list, ist, match(first.header.Get("ETag"))); got.status != http.StatusOK {
		t.Fatalf("request with an old digest returned %d", got.status)
	}
	want(waf.FeedFetch{Device: "fw-ank-1", Version: 2, At: epoch.Add(30 * time.Second)}, waf.FeedFetch{Device: "fw-ist-1", Version: 2, At: epoch.Add(time.Minute)})
	r.clock.Advance(30 * time.Second)
	if got := r.get(list, ank, match(second.header.Get("ETag"))); got.status != http.StatusNotModified {
		t.Fatalf("request with the current digest returned %d", got.status)
	}
	want(waf.FeedFetch{Device: "fw-ank-1", Version: 2, At: epoch.Add(90 * time.Second)}, waf.FeedFetch{Device: "fw-ist-1", Version: 2, At: epoch.Add(time.Minute)})
	r.clock.Advance(time.Hour)
	r.get(list, basic("fw-ist-1", secretAnk))
	r.get(ghost, ist)
	r.call(http.MethodPost, "/feeds/"+list+".txt", ist)
	want(waf.FeedFetch{Device: "fw-ank-1", Version: 2, At: epoch.Add(90 * time.Second)}, waf.FeedFetch{Device: "fw-ist-1", Version: 2, At: epoch.Add(time.Minute)})
	if got := r.fetches(ghost); len(got) != 0 {
		t.Fatalf("a download record was created for a non-existent list: %+v", got)
	}
}

func TestStoreFailureNeverBecomesAnEmptyList(t *testing.T) {
	r := newRig(t)
	r.put(list, "192.0.2.25")
	if _, err := r.pub.Create(context.Background(), other); err != nil {
		t.Fatalf("list could not be created: %v", err)
	}
	ist, izm := basic("fw-ist-1", secretIst), basic("fw-izm-1", secretIzm)
	etag := r.get(list, ist).header.Get("ETag")
	ctx := context.Background()
	r.store.fail(true, false, false)
	refused(t, r.get(list, ist), http.StatusServiceUnavailable)
	refused(t, r.get(list, ist, match(etag)), http.StatusServiceUnavailable)
	refused(t, r.get(other, izm), http.StatusServiceUnavailable)
	refused(t, r.get(ghost, ist), http.StatusServiceUnavailable)
	if _, _, err := r.pub.Entries(ctx, list); waf.KindOf(err) != waf.Temporary || waf.CodeOf(err) != "FEED_STORE_UNAVAILABLE" || strings.Contains(err.Error(), "secret-detail") {
		t.Fatalf("read error was not classified: %v", err)
	}
	if _, err := r.pub.Fetches(ctx, list); waf.KindOf(err) != waf.Temporary || waf.CodeOf(err) != "FEED_STORE_UNAVAILABLE" {
		t.Fatalf("download record error was not classified: %v", err)
	}
	if _, err := r.pub.Gone(ctx, list, netip.MustParseAddr("192.0.2.25")); waf.KindOf(err) != waf.Temporary || waf.CodeOf(err) != "FEED_STORE_UNAVAILABLE" {
		t.Fatalf("removal trace error was not classified: %v", err)
	}
	if out, err := r.pub.Put(ctx, list, netip.MustParseAddr("2001:db8::1"), "wafvox:demo/test act_2"); waf.KindOf(err) != waf.Temporary || out.Version != 0 {
		t.Fatalf("publish counted as successful although the digest could not be read: %+v error=%v", out, err)
	}
	r.store.fail(false, true, false)
	for name, err := range map[string]error{
		"add":      second(r.pub.Put(ctx, list, netip.MustParseAddr("203.0.113.9"), "wafvox:demo/test act_3")),
		"removal":  second(r.pub.Drop(ctx, list, netip.MustParseAddr("192.0.2.25"))),
		"creation": second(r.pub.Create(ctx, ghost)),
	} {
		if waf.KindOf(err) != waf.Temporary || waf.CodeOf(err) != "FEED_STORE_UNAVAILABLE" || strings.Contains(err.Error(), "secret-detail") {
			t.Fatalf("%s error was not classified: %v", name, err)
		}
	}
	r.store.fail(false, false, true)
	before := r.fetches(list)
	if got := r.get(list, ist); !got.broken {
		t.Fatalf("body was delivered in full although the download could not be recorded: %d %q", got.status, got.body)
	}
	refused(t, r.get(list, ist, match(r.get(list, basic("fw-ank-1", secretAnk)).header.Get("ETag"))), http.StatusServiceUnavailable)
	refused(t, r.get(other, izm), http.StatusServiceUnavailable)
	if after := r.fetches(list); !slices.Equal(after, before) || len(r.fetches(other)) != 0 {
		t.Fatalf("unrecordable download was recorded: %+v", after)
	}
	r.store.fail(false, false, false)
	if got := r.get(list, ist); got.broken || got.status != http.StatusOK || got.body != "192.0.2.25\n2001:db8::1\n" {
		t.Fatalf("list is incomplete when the store recovered: %d %q", got.status, got.body)
	}
}

func second(_ waf.Feed, err error) error {
	return err
}

func TestPublicationNeverReportsABodyOlderThanItsOwnChange(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.put(list, "192.0.2.25")
	old, err := r.store.Store.Snapshot(ctx, feed.Space{Tenant: "demo", Environment: "test"}, list)
	if err != nil || old.Version != 1 {
		t.Fatalf("snapshot could not be taken: %+v error=%v", old, err)
	}
	r.store.lag(&old)
	for name, call := range map[string]func() (waf.Feed, error){
		"add": func() (waf.Feed, error) {
			return r.pub.Put(ctx, list, netip.MustParseAddr("2001:db8::1"), "wafvox:demo/test act_2")
		},
		"removal": func() (waf.Feed, error) { return r.pub.Drop(ctx, list, netip.MustParseAddr("192.0.2.25")) },
	} {
		out, err := call()
		if waf.KindOf(err) != waf.Temporary || waf.CodeOf(err) != "FEED_STORE_UNAVAILABLE" || out.Version != 0 || out.Digest != "" {
			t.Fatalf("%s counted as published with a lagging snapshot: %+v error=%v", name, out, err)
		}
	}
	r.store.lag(nil)
	current, entries, err := r.pub.Entries(ctx, list)
	if err != nil || current.Version != 3 || len(entries) != 1 || entries[0].IP.String() != "2001:db8::1" || current.Digest != strings.Trim(quoted("2001:db8::1\n"), `"`) {
		t.Fatalf("changes were not written to the store: %+v %+v error=%v", current, entries, err)
	}
	if again, err := r.pub.Put(ctx, list, netip.MustParseAddr("2001:db8::1"), "wafvox:demo/test act_2"); err != nil || again != current {
		t.Fatalf("repeated call did not return the current publication: %+v error=%v", again, err)
	}
}

func TestEmptyListIsServedOnlyAfterExplicitCreate(t *testing.T) {
	r := newRig(t)
	ist := basic("fw-ist-1", secretIst)
	refused(t, r.get(list, ist), http.StatusNotFound)
	r.drop(list, "192.0.2.25")
	refused(t, r.get(list, ist), http.StatusNotFound)
	if len(r.fetches(list)) != 0 {
		t.Fatalf("a download record was created for an unpublished list")
	}
	made, err := r.pub.Create(context.Background(), list)
	if err != nil || made.Version != 1 || made.Members != 0 {
		t.Fatalf("list could not be created: %+v error=%v", made, err)
	}
	empty := r.get(list, ist)
	if empty.broken || empty.status != http.StatusOK || empty.body != "" || empty.header.Get("ETag") != quoted("") || empty.header.Get("X-Feed-Version") != "1" || empty.header.Get("Content-Type") != textPlain || empty.header.Get("Content-Length") != "0" {
		t.Fatalf("explicitly created empty list %d %q %v", empty.status, empty.body, empty.header)
	}
	r.put(list, "192.0.2.25")
	r.drop(list, "192.0.2.25")
	drained := r.get(list, ist)
	if drained.status != http.StatusOK || drained.body != "" || drained.header.Get("X-Feed-Version") != "3" || drained.header.Get("ETag") != quoted("") {
		t.Fatalf("list whose last member was removed %d %q %v", drained.status, drained.body, drained.header)
	}
	if fetched := r.fetches(list); len(fetched) != 1 || fetched[0].Version != 3 {
		t.Fatalf("empty list download was not recorded: %+v", fetched)
	}
}

func TestUnknownFeedLooksTheSameWhetherMissingOrForeign(t *testing.T) {
	r := newRig(t)
	foreign := feed.New(r.store, "other", "test", r.clock.Now)
	staging := feed.New(r.store, "demo", "staging", r.clock.Now)
	for _, pub := range []*feed.Publisher{foreign, staging} {
		if _, err := pub.Put(context.Background(), other, netip.MustParseAddr("203.0.113.9"), "neighbour"); err != nil {
			t.Fatalf("neighbouring list could not be built: %v", err)
		}
	}
	r.put(list, "192.0.2.25")
	missing := r.get(ghost, basic("fw-ist-1", secretIst))
	notOurs := r.get(other, basic("fw-izm-1", secretIzm))
	refused(t, missing, http.StatusNotFound)
	refused(t, notOurs, http.StatusNotFound)
	if plain(missing.header) != plain(notOurs.header) {
		t.Fatalf("a missing list and another tenant's list are distinguishable: %q / %q", plain(missing.header), plain(notOurs.header))
	}
	if fetches, err := foreign.Fetches(context.Background(), other); err != nil || len(fetches) != 0 {
		t.Fatalf("another tenant's download record was affected: %+v error=%v", fetches, err)
	}
}

func TestTenantsAndFeedsAreIsolatedOverHTTP(t *testing.T) {
	r := newRig(t)
	foreign := feed.New(r.store, "other", "test", r.clock.Now)
	lookup := func(context.Context, string) ([]feed.Credential, error) {
		return []feed.Credential{{Device: "fw-ist-1", Secret: secretIst}}, nil
	}
	server := httptest.NewServer(foreign.Handler(feed.Basic(lookup)))
	defer server.Close()
	r.put(list, "192.0.2.25")
	r.put(other, "198.51.100.7")
	if _, err := foreign.Put(context.Background(), list, netip.MustParseAddr("203.0.113.9"), "neighbour"); err != nil {
		t.Fatalf("neighbouring list could not be built: %v", err)
	}
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/feeds/"+list+".txt", nil)
	request.SetBasicAuth("fw-ist-1", secretIst)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("neighbouring publisher could not be reached: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || string(body) != "203.0.113.9\n" {
		t.Fatalf("neighbouring tenant did not serve its own list: %d %q", response.StatusCode, body)
	}
	if got := r.get(list, basic("fw-ist-1", secretIst)); got.body != "192.0.2.25\n" {
		t.Fatalf("tenant list was affected by the neighbour: %q", got.body)
	}
	if got := r.get(other, basic("fw-izm-1", secretIzm)); got.body != "198.51.100.7\n" {
		t.Fatalf("unexpected second list: %q", got.body)
	}
	refused(t, r.get(other, basic("fw-ist-1", secretIst)), http.StatusUnauthorized)
	refused(t, r.get(list, basic("fw-izm-1", secretIzm)), http.StatusUnauthorized)
	mine, theirs := r.fetches(list), r.fetches(other)
	far, err := foreign.Fetches(context.Background(), list)
	if err != nil || len(mine) != 1 || mine[0].Device != "fw-ist-1" || len(theirs) != 1 || theirs[0].Device != "fw-izm-1" || len(far) != 1 || far[0].Version != 1 {
		t.Fatalf("download records were mixed up: %+v %+v %+v error=%v", mine, theirs, far, err)
	}
}

func TestOnlyGetOnTheExactFeedPath(t *testing.T) {
	r := newRig(t)
	r.put(list, "192.0.2.25")
	ist := basic("fw-ist-1", secretIst)
	for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		got := r.call(method, "/feeds/"+list+".txt", ist)
		refused(t, got, http.StatusMethodNotAllowed)
		if got.header.Get("Allow") != "GET" {
			t.Fatalf("allowed method was not reported for %s: %v", method, got.header)
		}
	}
	for _, path := range []string{"/", "/feeds/", "/feeds/" + list, "/feeds/" + list + ".txt/extra", "/feeds/a/" + list + ".txt", "/feeds/" + list + ".csv", "/prefix/feeds/" + list + ".txt", "/feeds/Block.txt", "/feeds/ab.txt", "/feeds/" + strings.Repeat("a", 65) + ".txt", "/feeds/..%2f" + list + ".txt"} {
		refused(t, r.call(http.MethodGet, path, ist), http.StatusNotFound)
	}
	if got := r.call(http.MethodGet, "/feeds/"+list+".txt?v=1", ist); got.status != http.StatusOK || got.body != "192.0.2.25\n" {
		t.Fatalf("request with a query parameter was rejected: %d", got.status)
	}
	if fetched := r.fetches(list); len(fetched) != 1 {
		t.Fatalf("only a successful GET must count as a download: %+v", fetched)
	}
}

func TestIdentifiersAddressesMarkersAndQuotaAreBounded(t *testing.T) {
	store := feed.NewMemoryStore()
	pub := feed.New(store, "demo", "test", func() time.Time { return epoch })
	ctx := context.Background()
	addr := netip.MustParseAddr("192.0.2.25")
	rejected := func(what string, err error, code string) {
		t.Helper()
		if waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != code {
			t.Fatalf("%s: error %v, expected %s", what, err, code)
		}
	}
	for _, id := range []string{"", "ab", "Abc", "1abc", "a b", "list.txt", "list/sub", strings.Repeat("a", 65), "d\u00e9bris"} {
		rejected("creation "+id, second(pub.Create(ctx, id)), "FEED_ID_INVALID")
		rejected("add "+id, second(pub.Put(ctx, id, addr, "m")), "FEED_ID_INVALID")
		rejected("removal "+id, second(pub.Drop(ctx, id, addr)), "FEED_ID_INVALID")
		_, _, err := pub.Entries(ctx, id)
		rejected("read "+id, err, "FEED_ID_INVALID")
		_, err = pub.Fetches(ctx, id)
		rejected("download record "+id, err, "FEED_ID_INVALID")
		_, err = pub.Gone(ctx, id, addr)
		rejected("removal trace "+id, err, "FEED_ID_INVALID")
	}
	for _, id := range []string{"abc", "a-b_c9", strings.Repeat("a", 64)} {
		if out, err := pub.Create(ctx, id); err != nil || out.Version != 1 || out.ID != id {
			t.Fatalf("valid id %q was rejected: %+v error=%v", id, out, err)
		}
	}
	zoned, _ := netip.ParseAddr("fe80::1%eth0")
	for _, bad := range []netip.Addr{{}, zoned, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"), netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("ff02::1"), netip.MustParseAddr("169.254.1.1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("::ffff:127.0.0.1")} {
		rejected("add "+bad.String(), second(pub.Put(ctx, list, bad, "m")), "FEED_ADDRESS_INVALID")
		rejected("removal "+bad.String(), second(pub.Drop(ctx, list, bad)), "FEED_ADDRESS_INVALID")
		_, err := pub.Gone(ctx, list, bad)
		rejected("removal trace "+bad.String(), err, "FEED_ADDRESS_INVALID")
	}
	for _, marker := range []string{"", "a\nb", "a\rb", "a\x00b", "a\tb", strings.Repeat("m", 257), "broken \xff"} {
		rejected(fmt.Sprintf("marker %q", marker), second(pub.Put(ctx, list, addr, marker)), "FEED_MARKER_INVALID")
	}
	if out, _, err := pub.Entries(ctx, list); err != nil || out.Version != 0 {
		t.Fatalf("rejected requests created the list: %+v error=%v", out, err)
	}
	space := feed.Space{Tenant: "demo", Environment: "test"}
	fill := func(i int) netip.Addr {
		return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	for i := range feed.MaxEntries - 1 {
		if _, err := store.Put(ctx, space, list, fill(i), "wafvox:demo/test seed", epoch, feed.MaxEntries); err != nil {
			t.Fatalf("member %d could not be added: %v", i, err)
		}
	}
	last, err := pub.Put(ctx, list, addr, strings.Repeat("m", 256))
	if err != nil || last.Members != feed.MaxEntries || last.Version != feed.MaxEntries {
		t.Fatalf("last member at the limit was rejected: version=%d members=%d error=%v", last.Version, last.Members, err)
	}
	rejected("add above the limit", second(pub.Put(ctx, list, netip.MustParseAddr("2001:db8::1"), "m")), "QUOTA_EXCEEDED")
	if again, err := pub.Put(ctx, list, addr, "m"); err != nil || again.Version != last.Version || again.Digest != last.Digest {
		t.Fatalf("existing member was republished on a full list: %+v error=%v", again, err)
	}
	if out, err := pub.Drop(ctx, list, fill(0)); err != nil || out.Members != feed.MaxEntries-1 {
		t.Fatalf("member could not be removed from a full list: %+v error=%v", out, err)
	}
	if out, err := pub.Put(ctx, list, netip.MustParseAddr("2001:db8::1"), "m"); err != nil || out.Members != feed.MaxEntries {
		t.Fatalf("member could not be added to the freed slot: %+v error=%v", out, err)
	}
}

func TestConcurrentFetchesAlwaysSeeAVersionWithItsOwnBody(t *testing.T) {
	r := newRig(t)
	r.put(list, "192.0.2.25")
	type sample struct {
		version int64
		etag    string
		body    string
	}
	var (
		mu      sync.Mutex
		samples []sample
		fails   []string
		writers sync.WaitGroup
		readers sync.WaitGroup
	)
	note := func(format string, args ...any) {
		mu.Lock()
		fails = append(fails, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	done := make(chan struct{})
	pubs := []*feed.Publisher{r.pub, feed.New(r.store, "demo", "test", r.clock.Now)}
	for w := range 2 {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for i := range 100 {
				ip := netip.AddrFrom4([4]byte{203, 0, 113, byte(1 + (w*100+i)%200)})
				if _, err := pubs[w].Put(context.Background(), list, ip, "wafvox:demo/test act_race"); err != nil {
					note("publish error: %v", err)
				}
				if i%3 == 0 {
					if _, err := pubs[1-w].Drop(context.Background(), list, ip); err != nil {
						note("removal error: %v", err)
					}
				}
			}
		}()
	}
	for d, edit := range []func(*http.Request){basic("fw-ist-1", secretIst), bearer(secretAnk)} {
		readers.Add(1)
		go func() {
			defer readers.Done()
			last, etag := int64(0), ""
			for {
				select {
				case <-done:
					return
				default:
				}
				got := r.get(list, edit, match(etag))
				version, err := strconv.ParseInt(got.header.Get("X-Feed-Version"), 10, 64)
				if got.broken || err != nil || version < last || (got.status != http.StatusOK && got.status != http.StatusNotModified) {
					note("device %d received an invalid response: status=%d version=%q previous=%d", d, got.status, got.header.Get("X-Feed-Version"), last)
					return
				}
				last = version
				if got.status == http.StatusNotModified {
					if got.header.Get("ETag") != etag {
						note("device %d was confirmed with another digest", d)
					}
					continue
				}
				etag = got.header.Get("ETag")
				if etag != quoted(got.body) {
					note("body received by device %d does not match its digest (version %d)", d, version)
				}
				mu.Lock()
				samples = append(samples, sample{version: version, etag: etag, body: got.body})
				mu.Unlock()
			}
		}()
	}
	writers.Wait()
	close(done)
	readers.Wait()
	if len(fails) > 0 {
		t.Fatalf("concurrent download errors: %s", strings.Join(fails, "; "))
	}
	seen := map[int64]string{}
	for _, item := range samples {
		if old, ok := seen[item.version]; ok && old != item.etag {
			t.Fatalf("version %d was served with two different bodies", item.version)
		}
		seen[item.version] = item.etag
	}
	final, entries, err := r.pub.Entries(context.Background(), list)
	if err != nil || final.Version != 1+200+68 || final.Members != len(entries) || len(samples) == 0 {
		t.Fatalf("unexpected list after the race: %+v sample=%d error=%v", final, len(samples), err)
	}
	for _, fetch := range r.fetches(list) {
		if fetch.Version < 1 || fetch.Version > final.Version {
			t.Fatalf("download record is out of range: %+v", fetch)
		}
	}
}

func TestCredentialListFormat(t *testing.T) {
	got, err := feed.ParseCredentials([]byte(" fw-ist-1:" + secretIst + " ,\n fw.ank_2:" + secretAnk + "\n"))
	want := []feed.Credential{{Device: "fw-ist-1", Secret: secretIst}, {Device: "fw.ank_2", Secret: secretAnk}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("device list %+v error=%v", got, err)
	}
	many := make([]string, feed.MaxDevices+1)
	for i := range many {
		many[i] = fmt.Sprintf("fw-%02d:c2VjcmV0LW5vZGVzLTAw%02d", i, i)
	}
	if _, err := feed.ParseCredentials([]byte(strings.Join(many[:feed.MaxDevices], ","))); err != nil {
		t.Fatalf("maximum device count was rejected: %v", err)
	}
	bad := map[string]string{
		"empty":                "",
		"whitespace only":      " \n",
		"no colon":             "fw-ist-1",
		"empty name":           ":" + secretIst,
		"upper-case name":      "FW-IST-1:" + secretIst,
		"name with spaces":     "fw ist:" + secretIst,
		"long name":            strings.Repeat("a", 64) + ":" + secretIst,
		"short password":       "fw-ist-1:short-secret",
		"long password":        "fw-ist-1:" + strings.Repeat("a", 129),
		"password with spaces": "fw-ist-1:c2VjcmV0 LWlzdGFuYnVsLTAx",
		"with colon":           "fw-ist-1:c2VjcmV0:LWlzdGFuYnVsLTAx",
		"empty item":           "fw-ist-1:" + secretIst + ",",
		"duplicate name":       "fw-ist-1:" + secretIst + ",fw-ist-1:" + secretAnk,
		"duplicate password":   "fw-ist-1:" + secretIst + ",fw-ank-1:" + secretIst,
		"too many devices":     strings.Join(many, ","),
		"control character":    "fw-ist-1:" + secretIst + "\x00",
	}
	for name, raw := range bad {
		got, err := feed.ParseCredentials([]byte(raw))
		if err == nil || got != nil {
			t.Errorf("%s was accepted: %+v", name, got)
			continue
		}
		if strings.Contains(err.Error(), "c2Vj") || strings.Contains(err.Error(), "fw-ist") {
			t.Errorf("%s error carries vault content: %v", name, err)
		}
	}
}

func TestPublisherNeedsStoreClockAndSpace(t *testing.T) {
	now := func() time.Time { return epoch }
	for name, build := range map[string]func(){
		"store":       func() { feed.New(nil, "demo", "test", now) },
		"clock":       func() { feed.New(feed.NewMemoryStore(), "demo", "test", nil) },
		"tenant":      func() { feed.New(feed.NewMemoryStore(), "", "test", now) },
		"environment": func() { feed.New(feed.NewMemoryStore(), "demo", "", now) },
		"authenticator": func() {
			feed.New(feed.NewMemoryStore(), "demo", "test", now).Handler(nil)
		},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("publisher was built with a missing %s", name)
				}
			}()
			build()
		}()
	}
}
