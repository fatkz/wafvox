package feedfake_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf/feed/feedfake"
)

var epoch = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

const name = "fw-ist-1"

var secret = base64.StdEncoding.EncodeToString([]byte("secret-istanbul-01"))

type origin struct {
	mu      sync.Mutex
	body    string
	version string
	edit    func(http.Header)
	etag    func(string) string
	seen    []http.Header
}

func (o *origin) set(body, version string) {
	o.mu.Lock()
	o.body, o.version = body, version
	o.mu.Unlock()
}

func (o *origin) request(index int) http.Header {
	o.mu.Lock()
	defer o.mu.Unlock()
	if index < 0 {
		index += len(o.seen)
	}
	return o.seen[index]
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.seen = append(o.seen, r.Header.Clone())
	sum := sha256.Sum256([]byte(o.body))
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	if o.etag != nil {
		etag = o.etag(etag)
	}
	header := w.Header()
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("ETag", etag)
	header.Set("X-Feed-Version", o.version)
	if o.edit != nil {
		o.edit(header)
	}
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write([]byte(o.body))
}

func strict(line string) (feedfake.Entry, feedfake.Kind) {
	if strings.HasPrefix(line, "#") {
		return feedfake.Entry{}, feedfake.Skip
	}
	entry, ok := feedfake.Span(line)
	if !ok {
		return feedfake.Entry{}, feedfake.Invalid
	}
	return entry, feedfake.Load
}

func device(t *testing.T, source *origin, scheme string, options ...feedfake.Option) (*feedfake.Device, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(source)
	t.Cleanup(server.Close)
	d := feedfake.New(func() time.Time { return epoch }, feedfake.Rules{Product: "testing", Scheme: scheme, Agent: "testing/1", Parse: strict, Capacity: 3}, options...)
	d.Configure(server.URL+"/feeds/block_list.txt", name, secret)
	d.SetClient(server.Client())
	return d, server
}

func TestDeviceSendsCredentialsHonoursETagAndKeepsItsCopy(t *testing.T) {
	source := &origin{body: "192.0.2.25\n2001:db8::1\n", version: "4"}
	d, _ := device(t, source, feedfake.Basic)
	if state := d.State(); state.Outcome != "NEVER_FETCHED" || len(state.Cached) != 0 || len(state.Enforced) != 0 {
		t.Fatalf("a device that never pulled appeared populated: %+v", state)
	}
	if err := d.Refresh(context.Background()); err != nil {
		t.Fatalf("list could not be pulled: %v", err)
	}
	state := d.State()
	if state.Version != 4 || state.Downloads != 1 || state.Outcome != "DOWNLOADED" || !state.FetchedAt.Equal(epoch) || !slices.Equal(state.Enforced, []string{"192.0.2.25", "2001:db8::1"}) {
		t.Fatalf("unexpected first pull: %+v", state)
	}
	first := source.request(0)
	if user, pass, ok := (&http.Request{Header: first}).BasicAuth(); !ok || user != name || pass != secret || first.Get("User-Agent") != "testing/1" || first.Get("If-None-Match") != "" {
		t.Fatalf("unexpected first request headers: %v", first)
	}
	source.set(source.body, "5")
	if err := d.Refresh(context.Background()); err != nil {
		t.Fatalf("conditional pull failed: %v", err)
	}
	state = d.State()
	if state.Version != 5 || state.Downloads != 1 || state.Unchanged != 1 || state.Outcome != "NOT_MODIFIED" || source.request(1).Get("If-None-Match") != state.ETag {
		t.Fatalf("unexpected conditional pull: %+v", state)
	}
	source.set("203.0.113.9\n# comment\n198.51.100.0/24\n192.0.2.1-192.0.2.9\n2001:db8::/64\nbroken row\n", "6")
	if err := d.Refresh(context.Background()); err != nil {
		t.Fatalf("changed list could not be pulled: %v", err)
	}
	state = d.State()
	if state.Downloads != 2 || state.Invalid != 1 || state.Overflow != 1 || !slices.Equal(state.Cached, []string{"203.0.113.9", "198.51.100.0/24", "192.0.2.1-192.0.2.9"}) {
		t.Fatalf("unexpected row classification: %+v", state)
	}
	for text, want := range map[string]bool{"203.0.113.9": true, "198.51.100.77": true, "192.0.2.5": true, "::ffff:192.0.2.5": true, "192.0.2.10": false, "2001:db8::1": false} {
		if d.Blocks(netip.MustParseAddr(text)) != want {
			t.Errorf("blocking for %s must be %v", text, want)
		}
	}
	d.SetPolicy(false)
	if len(d.Enforced()) != 0 || d.Blocks(netip.MustParseAddr("203.0.113.9")) || len(d.Cached()) != 3 {
		t.Fatalf("device without a policy applies the list")
	}
	d.SetPolicy(true)
	d.SetScheme(feedfake.Bearer)
	source.set("192.0.2.25\n", "7")
	if err := d.Refresh(context.Background()); err != nil || source.request(-1).Get("Authorization") != "Bearer "+secret {
		t.Fatalf("unexpected keyed request: %v", err)
	}
	d.Reset()
	if state := d.State(); state.Version != 0 || state.ETag != "" || len(state.Cached) != 0 || state.Outcome != "NEVER_FETCHED" {
		t.Fatalf("reset device kept its copy: %+v", state)
	}
}

func TestDeviceRejectsResponsesThatBreakThePublishingContract(t *testing.T) {
	violations := map[string]func(*origin){
		"content type":        func(o *origin) { o.edit = func(h http.Header) { h.Set("Content-Type", "text/html") } },
		"cache header":        func(o *origin) { o.edit = func(h http.Header) { h.Del("Cache-Control") } },
		"version header":      func(o *origin) { o.version = "" },
		"zero version":        func(o *origin) { o.version = "0" },
		"digest mismatch":     func(o *origin) { o.etag = func(string) string { return `"` + strings.Repeat("0", 64) + `"` } },
		"unquoted digest":     func(o *origin) { o.etag = func(etag string) string { return strings.Trim(etag, `"`) } },
		"carriage return":     func(o *origin) { o.body = "192.0.2.26\r\n" },
		"missing final line":  func(o *origin) { o.body = "192.0.2.26" },
		"no digest header":    func(o *origin) { o.edit = func(h http.Header) { h.Del("ETag") } },
		"weak digest":         func(o *origin) { o.etag = func(etag string) string { return "W/" + etag } },
		"non-numeric version": func(o *origin) { o.version = "four" },
	}
	for label, breakIt := range violations {
		source := &origin{body: "192.0.2.25\n", version: "1"}
		d, _ := device(t, source, feedfake.Basic)
		if err := d.Refresh(context.Background()); err != nil {
			t.Fatalf("%s: first pull failed: %v", label, err)
		}
		source.mu.Lock()
		source.body, source.version = "192.0.2.26\n", "2"
		breakIt(source)
		source.mu.Unlock()
		err := d.Refresh(context.Background())
		state := d.State()
		if !errors.Is(err, feedfake.ErrContract) || state.Outcome != "CONTRACT_VIOLATION" || state.Version != 1 || !slices.Equal(state.Enforced, []string{"192.0.2.25"}) {
			t.Errorf("%s: contract violation was not caught or the old copy was corrupted: %v %+v", label, err, state)
		}
	}
}

func TestDeviceFailureModesKeepOrDropTheCopyByProductRule(t *testing.T) {
	for _, clears := range []bool{false, true} {
		source := &origin{body: "192.0.2.25\n", version: "1"}
		status := http.StatusOK
		var mu sync.Mutex
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			code := status
			mu.Unlock()
			if code != http.StatusOK {
				w.WriteHeader(code)
				return
			}
			source.ServeHTTP(w, r)
		}))
		d := feedfake.New(func() time.Time { return epoch }, feedfake.Rules{Product: "testing", Scheme: feedfake.Basic, Parse: strict, Capacity: 10, SecureOnly: true, AuthClears: clears})
		d.Configure(server.URL+"/feeds/block_list.txt", name, secret)
		d.SetClient(server.Client())
		ip := netip.MustParseAddr("192.0.2.25")
		if err := d.Refresh(context.Background()); !errors.Is(err, feedfake.ErrInsecure) || d.State().Requests != 0 {
			t.Fatalf("password was sent to an unencrypted address: %v", err)
		}
		d.AllowPlain()
		if err := d.Refresh(context.Background()); err != nil || !d.Blocks(ip) {
			t.Fatalf("list could not be pulled: %v", err)
		}
		set := func(code int) {
			mu.Lock()
			status = code
			mu.Unlock()
		}
		for code, want := range map[int]error{http.StatusNotFound: feedfake.ErrMissing, http.StatusServiceUnavailable: feedfake.ErrServer, http.StatusFound: feedfake.ErrServer} {
			set(code)
			if err := d.Refresh(context.Background()); !errors.Is(err, want) || !d.Blocks(ip) {
				t.Fatalf("last copy was not kept on a %d response: %v", code, err)
			}
		}
		set(http.StatusUnauthorized)
		if err := d.Refresh(context.Background()); !errors.Is(err, feedfake.ErrAuth) || d.Blocks(ip) == clears || len(d.Cached()) != 1 {
			t.Fatalf("unexpected behaviour on credential rejection (drops=%v): %v", clears, err)
		}
		set(http.StatusOK)
		d.SetOffline(true)
		before := d.State().Requests
		if err := d.Refresh(context.Background()); !errors.Is(err, feedfake.ErrOffline) || d.State().Requests != before {
			t.Fatalf("offline device sent a request: %v", err)
		}
		d.SetOffline(false)
		d.SetStale(true)
		if err := d.Refresh(context.Background()); err != nil || d.State().Requests != before {
			t.Fatalf("device with a stale cache sent a request: %v", err)
		}
		d.SetStale(false)
		if err := d.Refresh(context.Background()); err != nil || !d.Blocks(ip) || d.State().Outcome != "NOT_MODIFIED" {
			t.Fatalf("recovered device did not apply the list: %v %+v", err, d.State())
		}
		server.Close()
		if err := d.Refresh(context.Background()); !errors.Is(err, feedfake.ErrServer) || !d.Blocks(ip) || d.State().Outcome != "UNREACHABLE" {
			t.Fatalf("last copy was not kept with an unreachable publisher: %v", err)
		}
		d.Configure("", name, secret)
		if err := d.Refresh(context.Background()); !errors.Is(err, feedfake.ErrUnconfigured) {
			t.Fatalf("device without an address tried to pull: %v", err)
		}
	}
}

func TestControlSurfaceWorksBehindAPrefix(t *testing.T) {
	source := &origin{body: "192.0.2.25\n", version: "3"}
	d, _ := device(t, source, feedfake.Basic, feedfake.WithPrefix("/sim/fortigate/"))
	control := httptest.NewServer(d.Handler())
	defer control.Close()
	call := func(method, path, body string) (int, feedfake.State) {
		t.Helper()
		request, _ := http.NewRequest(method, control.URL+path, strings.NewReader(body))
		response, err := control.Client().Do(request)
		if err != nil {
			t.Fatalf("control surface could not be reached: %v", err)
		}
		defer response.Body.Close()
		var state feedfake.State
		json.NewDecoder(response.Body).Decode(&state)
		return response.StatusCode, state
	}
	if code, state := call(http.MethodGet, "/sim/fortigate/state", ""); code != http.StatusOK || state.Product != "testing" || state.Outcome != "NEVER_FETCHED" || !state.Policy {
		t.Fatalf("unexpected status endpoint: %d %+v", code, state)
	}
	if code, state := call(http.MethodPost, "/sim/fortigate/refresh", ""); code != http.StatusOK || state.Version != 3 || !slices.Equal(state.Enforced, []string{"192.0.2.25"}) {
		t.Fatalf("unexpected refresh endpoint: %d %+v", code, state)
	}
	if code, state := call(http.MethodPut, "/sim/fortigate/knobs", `{"offline":true,"policy":false}`); code != http.StatusOK || !state.Offline || state.Policy || state.Stale || len(state.Enforced) != 0 || len(state.Cached) != 1 {
		t.Fatalf("unexpected settings endpoint: %d %+v", code, state)
	}
	if code, state := call(http.MethodPost, "/sim/fortigate/refresh", ""); code != http.StatusBadGateway || state.Outcome != "OFFLINE" {
		t.Fatalf("unexpected offline refresh: %d %+v", code, state)
	}
	if code, _ := call(http.MethodPut, "/sim/fortigate/knobs", `{"unknown":true}`); code != http.StatusBadRequest {
		t.Fatalf("unknown setting was accepted: %d", code)
	}
	for _, path := range []string{"/state", "/sim/state", "/sim/fortigate/", "/sim/fortigate/state/extra"} {
		if code, _ := call(http.MethodGet, path, ""); code != http.StatusNotFound {
			t.Fatalf("path %s outside the prefix responded: %d", path, code)
		}
	}
	if code, _ := call(http.MethodDelete, "/sim/fortigate/state", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("disallowed method was accepted: %d", code)
	}
}

func TestSpanParsesAddressesSubnetsAndRanges(t *testing.T) {
	good := map[string][2]string{
		"192.0.2.25":              {"192.0.2.25", "192.0.2.25"},
		"192.0.2.77/24":           {"192.0.2.0", "192.0.2.255"},
		"192.0.2.1-192.0.2.9":     {"192.0.2.1", "192.0.2.9"},
		"2001:db8::1":             {"2001:db8::1", "2001:db8::1"},
		"2001:db8::5/126":         {"2001:db8::4", "2001:db8::7"},
		"2001:db8::1-2001:db8::9": {"2001:db8::1", "2001:db8::9"},
		"0.0.0.0/0":               {"0.0.0.0", "255.255.255.255"},
	}
	for token, want := range good {
		entry, ok := feedfake.Span(token)
		if !ok || entry.From.String() != want[0] || entry.To.String() != want[1] {
			t.Errorf("range of %q is %s-%s, expected %s-%s", token, entry.From, entry.To, want[0], want[1])
		}
	}
	for _, token := range []string{"", "192.0.2", "192.0.2.9-192.0.2.1", "192.0.2.1-2001:db8::1", "192.0.2.0/33", "fe80::1%eth0", "sample.example.com", "192.0.2.1-", "192.0.2.1 - 192.0.2.9"} {
		if entry, ok := feedfake.Span(token); ok {
			t.Errorf("%q was counted as valid: %+v", token, entry)
		}
	}
}
