package panos_test

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
	"wafcore/internal/waf/feed/feedfake"
	"wafcore/internal/waf/feed/pull/pulltest"
	"wafcore/internal/waf/providers/panos"
	"wafcore/internal/waf/providers/panos/panosfake"
)

func settings(name, devicesRef, bindingRef string, refresh int) map[string]string {
	return map[string]string{"device_ref": devicesRef, "edl_name": name, "rule_ref": bindingRef, "refresh_seconds": strconv.Itoa(refresh)}
}

func harness() pulltest.Harness {
	return pulltest.Harness{
		Provider: "panos", Open: panos.New, Access: panos.Access, Settings: settings,
		Account: func(name string) string { return "panos:" + name },
		Device:  func(now func() time.Time) *feedfake.Device { return panosfake.New(now) },
		Secure:  true,
		Refresh: 300,
	}
}

type vault struct{}

func (vault) Resolve(context.Context, string) ([]byte, error) {
	return nil, errors.New("the vault is not used in this test")
}

func deps() waf.Deps {
	now := func() time.Time { return pulltest.Epoch }
	return waf.Deps{HTTP: http.DefaultClient, Secrets: vault{}, Now: now, Owner: pulltest.Owner, Feeds: feed.New(feed.NewMemoryStore(), "demo", "test", now)}
}

func TestPullContract(t *testing.T) {
	pulltest.Run(t, harness())
}

func TestSettingsAreValidatedStrictly(t *testing.T) {
	good := pulltest.Config(harness())
	connector, err := waf.Open(good, deps())
	if err != nil || connector.Provider() != "panos" || connector.Account() != "panos:wafvox_block" || !slices.Contains(waf.Providers(), "panos") {
		t.Fatalf("registered provider could not be opened: %v", err)
	}
	for _, refresh := range []string{"300", "3600", "86400", "604800", "2592000"} {
		cfg := pulltest.Config(harness())
		cfg.Settings["refresh_seconds"] = refresh
		if _, err := panos.New(cfg, deps()); err != nil {
			t.Errorf("valid check interval %s was rejected: %v", refresh, err)
		}
	}
	for _, name := range []string{"WAFVOX-Block", "wafvox_block", "E1", strings.Repeat("a", 32)} {
		cfg := pulltest.Config(harness())
		cfg.Settings["edl_name"] = name
		connector, err := panos.New(cfg, deps())
		if err != nil || connector.Account() != "panos:"+name {
			t.Errorf("valid EDL name %q was rejected: %v", name, err)
		}
	}
	bad := map[string]func(*waf.Config){
		"missing setting":          func(c *waf.Config) { delete(c.Settings, "rule_ref") },
		"extra setting":            func(c *waf.Config) { c.Settings["feed_id"] = "wafvox_block" },
		"plain device credentials": func(c *waf.Config) { c.Settings["device_ref"] = "fw-ist-1:c2VjcmV0LWlzdGFuYnVsLTAx" },
		"plain rule":               func(c *waf.Config) { c.Settings["rule_ref"] = "block-rule" },
		"long EDL name":            func(c *waf.Config) { c.Settings["edl_name"] = strings.Repeat("a", 33) },
		"EDL name with space":      func(c *waf.Config) { c.Settings["edl_name"] = "wafvox block" },
		"starting with a hyphen":   func(c *waf.Config) { c.Settings["edl_name"] = "-wafvox" },
		"EDL name with path":       func(c *waf.Config) { c.Settings["edl_name"] = "../wafvox" },
		"non-ASCII EDL name":       func(c *waf.Config) { c.Settings["edl_name"] = "wafvox_café" },
		"one-minute check":         func(c *waf.Config) { c.Settings["refresh_seconds"] = "60" },
		"intermediate value":       func(c *waf.Config) { c.Settings["refresh_seconds"] = "600" },
		"not a number":             func(c *waf.Config) { c.Settings["refresh_seconds"] = "hourly" },
		"leading zero":             func(c *waf.Config) { c.Settings["refresh_seconds"] = "0300" },
		"another provider":         func(c *waf.Config) { c.Provider = "fortigate" },
		"templated":                func(c *waf.Config) { c.Template = []byte(`{"version":1}`) },
	}
	for name, mutate := range bad {
		cfg := pulltest.Config(harness())
		mutate(&cfg)
		if connector, err := panos.New(cfg, deps()); err == nil || connector != nil {
			t.Errorf("%s was accepted", name)
		}
		if feedID, ref, err := panos.Access(cfg); err == nil || feedID != "" || ref != "" {
			t.Errorf("access details were produced for %s: %q %q", name, feedID, ref)
		}
	}
	d := deps()
	d.Feeds = nil
	if connector, err := panos.New(good, d); err == nil || connector != nil {
		t.Errorf("connector was opened without a list publisher")
	}
}

func TestFeedIdentifierIsDerivedFromTheListNameWithoutCollisions(t *testing.T) {
	shape := regexp.MustCompile(`^[a-z][a-z0-9_-]{2,63}$`)
	seen := map[string]string{}
	for _, name := range []string{"WAFVOX-Block", "wafvox-block", "Wafvox-Block", "wafvox_block", "E1", "e1", strings.Repeat("A", 32), strings.Repeat("a", 32), "0", "a-b", "a_b"} {
		id, err := panos.FeedID(name)
		if err != nil || !shape.MatchString(id) || !strings.HasPrefix(id, "edl-"+strings.ToLower(name)+"-") {
			t.Fatalf("list ID for %q is %q err=%v", name, id, err)
		}
		if again, _ := panos.FeedID(name); again != id {
			t.Fatalf("list ID for %q is not stable: %q / %q", name, id, again)
		}
		if other, ok := seen[id]; ok {
			t.Fatalf("%q and %q mapped to the same list ID: %q", name, other, id)
		}
		seen[id] = name
	}
	for _, name := range []string{"", strings.Repeat("a", 33), "a b", "a/b", "a.b", "-a"} {
		if id, err := panos.FeedID(name); err == nil || id != "" {
			t.Errorf("an ID was produced for invalid EDL name %q: %q", name, id)
		}
	}
	cfg := pulltest.Config(harness())
	cfg.Settings["edl_name"] = "WAFVOX-Block"
	want, _ := panos.FeedID("WAFVOX-Block")
	if feedID, ref, err := panos.Access(cfg); err != nil || feedID != want || ref != pulltest.DevicesRef {
		t.Fatalf("list access details %q %q err=%v", feedID, ref, err)
	}
}

func TestDeviceParserFollowsEDLLineSyntax(t *testing.T) {
	cases := map[string]feedfake.Kind{
		"192.0.2.25":                      feedfake.Load,
		"192.0.2.25/32":                   feedfake.Load,
		"192.0.2.0/24 ; internal network": feedfake.Load,
		"2001:db8:123:1::1 #test address": feedfake.Load,
		"2001:db8:123:1::/64 description": feedfake.Load,
		"192.0.2.40-192.0.2.50":           feedfake.Load,
		"":                                feedfake.Skip,
		"#comment only":                   feedfake.Invalid,
		"192.0.2.25;adjacent":             feedfake.Invalid,
		"http://192.0.2.25":               feedfake.Invalid,
		"[2001:db8::1]":                   feedfake.Invalid,
		"sample.example.com":              feedfake.Invalid,
		"192.0.2.50-192.0.2.40":           feedfake.Invalid,
	}
	for line, want := range cases {
		if _, kind := panosfake.Parse(line); kind != want {
			t.Errorf("line %q is in class %d, want %d", line, kind, want)
		}
	}
}

func TestClientAuthenticationIsSentOnlyToHTTPS(t *testing.T) {
	plain := harness()
	plain.Secure = false
	l := pulltest.NewLab(t, plain, 1, true)
	l.Add(l.Member("192.0.2.25"))
	if err := l.Devices[0].Refresh(context.Background()); !errors.Is(err, feedfake.ErrInsecure) {
		t.Fatalf("device sent the password to an unencrypted address: %v", err)
	}
	if state := l.Devices[0].State(); state.Requests != 0 || state.Outcome != "INSECURE_SOURCE" {
		t.Fatalf("a request went to an unencrypted address: %+v", state)
	}
	if fetches, err := l.Publisher.Fetches(context.Background(), l.FeedID); err != nil || len(fetches) != 0 {
		t.Fatalf("a download record was created from an unencrypted address: %+v err=%v", fetches, err)
	}
	l.Devices[0].AllowPlain()
	l.Refresh(0)
	if !slices.Equal(l.Devices[0].Enforced(), []string{"192.0.2.25"}) {
		t.Fatalf("list could not be fetched in lab mode: %v", l.Devices[0].Enforced())
	}
}

func TestAuthenticationFailureStopsEnforcementButOutageKeepsTheOldCopy(t *testing.T) {
	l := pulltest.NewLab(t, harness(), 1, true)
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Refresh(0)
	l.Devices[0].SetCredentials(pulltest.Names[0], "c2VjcmV0LXdyb25nMS0wMDAw")
	if err := l.Devices[0].Refresh(context.Background()); !errors.Is(err, feedfake.ErrAuth) {
		t.Fatalf("device with a wrong password was not rejected: %v", err)
	}
	if l.Devices[0].Blocks(m.IP) || len(l.Devices[0].Enforced()) != 0 || !slices.Equal(l.Devices[0].Cached(), []string{"192.0.2.25"}) {
		t.Fatalf("a firewall whose credentials were rejected kept enforcing the list: %v", l.Devices[0].Enforced())
	}
	pulltest.Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	l.Clock.Advance(l.Stale() + time.Second)
	pulltest.Expect(t, l.Status(m), waf.Pending, waf.OwnerOurs, waf.EvidenceFeed, "add:2 DEVICE_STALE", "192.0.2.25")
	l.Devices[0].SetCredentials(pulltest.Names[0], pulltest.Secrets[0])
	l.Refresh(0)
	if !l.Devices[0].Blocks(m.IP) || l.Devices[0].State().Outcome != "NOT_MODIFIED" {
		t.Fatalf("a firewall whose credentials were fixed did not enforce the list: %+v", l.Devices[0].State())
	}
	pulltest.Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	l.Server.Close()
	if err := l.Devices[0].Refresh(context.Background()); !errors.Is(err, feedfake.ErrServer) || !l.Devices[0].Blocks(m.IP) {
		t.Fatalf("a firewall unable to reach the publisher dropped the last list: %v", err)
	}
}

func TestListCapacityIsSharedAndReported(t *testing.T) {
	l := pulltest.NewLab(t, harness(), 1, true)
	limits := l.Connector.Capabilities().Limits
	for _, code := range []string{"EDL_CAPACITY_SHARED", "EDL_HTTPS_REQUIRED", "EDL_AUTH_FAILURE_STOPS_ENFORCEMENT"} {
		if !slices.ContainsFunc(limits, func(limit waf.Limit) bool { return limit.Code == code && len(limit.Detail) > 20 }) {
			t.Fatalf("limit %s was not reported: %+v", code, limits)
		}
	}
	if panosfake.Capacity != feed.MaxEntries {
		t.Fatalf("capacity of the smallest model is %d, publishing limit is %d", panosfake.Capacity, feed.MaxEntries)
	}
}

func TestDocumentationStatesWhatWasAndWasNotVerified(t *testing.T) {
	pulltest.Document(t, "panos", "docs.paloaltonetworks.com", "External Dynamic List", "50 000", "Client Authentication", "ceases to enforce")
}
