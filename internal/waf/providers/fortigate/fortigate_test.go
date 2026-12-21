package fortigate_test

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
	"wafcore/internal/waf/feed/feedfake"
	"wafcore/internal/waf/feed/pull/pulltest"
	"wafcore/internal/waf/providers/fortigate"
	"wafcore/internal/waf/providers/fortigate/fortigatefake"
)

func settings(name, devicesRef, bindingRef string, refresh int) map[string]string {
	return map[string]string{"device_ref": devicesRef, "feed_id": name, "policy_ref": bindingRef, "refresh_seconds": strconv.Itoa(refresh)}
}

func harness() pulltest.Harness {
	return pulltest.Harness{
		Provider: "fortigate", Open: fortigate.New, Access: fortigate.Access, Settings: settings,
		Account: func(name string) string { return "fortigate:" + name },
		Device:  func(now func() time.Time) *feedfake.Device { return fortigatefake.New(now) },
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
	if err != nil || connector.Provider() != "fortigate" || connector.Account() != "fortigate:wafvox_block" || !slices.Contains(waf.Providers(), "fortigate") {
		t.Fatalf("registered provider could not be opened: %v", err)
	}
	if feedID, ref, err := fortigate.Access(good); err != nil || feedID != "wafvox_block" || ref != pulltest.DevicesRef {
		t.Fatalf("list access details %q %q err=%v", feedID, ref, err)
	}
	for _, refresh := range []string{"60", "300", "3600", "2592000"} {
		cfg := pulltest.Config(harness())
		cfg.Settings["refresh_seconds"], cfg.Template = refresh, []byte(" null\n")
		if _, err := fortigate.New(cfg, deps()); err != nil {
			t.Errorf("valid refresh interval %s was rejected: %v", refresh, err)
		}
	}
	bad := map[string]func(*waf.Config){
		"missing setting":          func(c *waf.Config) { delete(c.Settings, "policy_ref") },
		"extra setting":            func(c *waf.Config) { c.Settings["edl_name"] = "wafvox_block" },
		"plain device credentials": func(c *waf.Config) { c.Settings["device_ref"] = "fw-ist-1:c2VjcmV0LWlzdGFuYnVsLTAx" },
		"plain policy":             func(c *waf.Config) { c.Settings["policy_ref"] = "42" },
		"uppercase list":           func(c *waf.Config) { c.Settings["feed_id"] = "Wafvox_Block" },
		"short list":               func(c *waf.Config) { c.Settings["feed_id"] = "ab" },
		"list with extension":      func(c *waf.Config) { c.Settings["feed_id"] = "wafvox_block.txt" },
		"list with path":           func(c *waf.Config) { c.Settings["feed_id"] = "../wafvox_block" },
		"zero refresh":             func(c *waf.Config) { c.Settings["refresh_seconds"] = "0" },
		"shorter than a minute":    func(c *waf.Config) { c.Settings["refresh_seconds"] = "59" },
		"not a whole minute":       func(c *waf.Config) { c.Settings["refresh_seconds"] = "90" },
		"longer than thirty days":  func(c *waf.Config) { c.Settings["refresh_seconds"] = "2592060" },
		"not a number":             func(c *waf.Config) { c.Settings["refresh_seconds"] = "5m" },
		"signed number":            func(c *waf.Config) { c.Settings["refresh_seconds"] = "+300" },
		"leading zero":             func(c *waf.Config) { c.Settings["refresh_seconds"] = "0300" },
		"decimal":                  func(c *waf.Config) { c.Settings["refresh_seconds"] = "300.0" },
		"another provider":         func(c *waf.Config) { c.Provider = "panos" },
		"invalid mode":             func(c *waf.Config) { c.Mode = "enforce" },
		"invalid scope":            func(c *waf.Config) { c.Scope.Host = "*.example.com" },
		"templated":                func(c *waf.Config) { c.Template = []byte(`{"version":1}`) },
	}
	for name, mutate := range bad {
		cfg := pulltest.Config(harness())
		mutate(&cfg)
		if connector, err := fortigate.New(cfg, deps()); err == nil || connector != nil {
			t.Errorf("%s was accepted", name)
		}
		if name != "invalid mode" && name != "invalid scope" {
			if feedID, ref, err := fortigate.Access(cfg); err == nil || feedID != "" || ref != "" {
				t.Errorf("access details were produced for %s: %q %q", name, feedID, ref)
			}
		}
	}
	missing := map[string]func(*waf.Deps){
		"list publisher":        func(d *waf.Deps) { d.Feeds = nil },
		"vault":                 func(d *waf.Deps) { d.Secrets = nil },
		"clock":                 func(d *waf.Deps) { d.Now = nil },
		"owner marker":          func(d *waf.Deps) { d.Owner = "" },
		"owner with line break": func(d *waf.Deps) { d.Owner = "wafvox:demo/test\nx" },
		"endpoint address":      func(d *waf.Deps) { d.Endpoint = "ftp://publish.example.com" },
		"endpoint with query":   func(d *waf.Deps) { d.Endpoint = "https://publish.example.com/?a=1" },
	}
	for name, mutate := range missing {
		d := deps()
		mutate(&d)
		if connector, err := fortigate.New(good, d); err == nil || connector != nil {
			t.Errorf("connector was opened with a missing or invalid %s", name)
		}
	}
}

func TestDeviceParserFollowsFortiOSListFormat(t *testing.T) {
	cases := map[string]feedfake.Kind{
		"192.0.2.25":               feedfake.Load,
		" 192.0.2.25 ":             feedfake.Load,
		"192.0.2.0/24":             feedfake.Load,
		"172.200.1.4/16":           feedfake.Load,
		"192.0.2.1-192.0.2.9":      feedfake.Load,
		"2001:db8::1":              feedfake.Load,
		"2001:db8::/64":            feedfake.Load,
		"2001:db8::1-2001:db8::9":  feedfake.Load,
		"":                         feedfake.Skip,
		"# comment":                feedfake.Skip,
		"   # indented comment":    feedfake.Skip,
		"192.0.2.25 # inline":      feedfake.Invalid,
		"[2001:db8::1]":            feedfake.Invalid,
		"http://192.0.2.25":        feedfake.Invalid,
		"192.0.2.9-192.0.2.1":      feedfake.Invalid,
		"192.0.2.1-2001:db8::1":    feedfake.Invalid,
		"sample.example.com":       feedfake.Invalid,
		"192.0.2.0/33":             feedfake.Invalid,
		"192.0.2.25/32 192.0.2.26": feedfake.Invalid,
	}
	for line, want := range cases {
		if _, kind := fortigatefake.Parse(line); kind != want {
			t.Errorf("line %q is in class %d, want %d", line, kind, want)
		}
	}
	network, _ := fortigatefake.Parse("172.200.1.4/16")
	if !network.Contains(netip.MustParseAddr("172.200.255.9")) || network.Contains(netip.MustParseAddr("172.201.0.1")) || network.Contains(netip.MustParseAddr("2001:db8::1")) {
		t.Fatalf("unexpected subnet range: %+v", network)
	}
	span, _ := fortigatefake.Parse("2001:db8::1-2001:db8::9")
	if !span.Contains(netip.MustParseAddr("2001:db8::5")) || span.Contains(netip.MustParseAddr("2001:db8::a")) {
		t.Fatalf("unexpected address range: %+v", span)
	}
}

func TestDeviceKeepsLastListWhenFeedIsRefusedOrUnreachable(t *testing.T) {
	l := pulltest.NewLab(t, harness(), 1, true)
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Refresh(0)
	l.Remove(m)
	l.Devices[0].SetCredentials(pulltest.Names[0], "c2VjcmV0LXdyb25nMS0wMDAw")
	if err := l.Devices[0].Refresh(context.Background()); !errors.Is(err, feedfake.ErrAuth) || !l.Devices[0].Blocks(m.IP) {
		t.Fatalf("rejected device did not keep the last list: %v", err)
	}
	l.Devices[0].SetCredentials(pulltest.Names[0], pulltest.Secrets[0])
	l.Server.Close()
	if err := l.Devices[0].Refresh(context.Background()); !errors.Is(err, feedfake.ErrServer) || !l.Devices[0].Blocks(m.IP) {
		t.Fatalf("device unable to reach the publisher did not keep the last list: %v", err)
	}
	pulltest.Expect(t, l.Status(m), waf.Pending, waf.OwnerUnknown, waf.EvidenceFeed, "remove:3", "")
}

func TestEntriesBeyondTheDeviceLimitAreDownloadedButNotEnforced(t *testing.T) {
	l := pulltest.NewLab(t, harness(), 1, true)
	l.Devices[0].SetCapacity(2)
	members := []waf.Member{l.Member("192.0.2.25"), l.Member("198.51.100.7"), l.Member("203.0.113.9")}
	for _, member := range members {
		l.Add(member)
	}
	if err := l.Devices[0].Refresh(context.Background()); err != nil {
		t.Fatalf("device could not fetch the list: %v", err)
	}
	state := l.Devices[0].State()
	if state.Overflow != 1 || !slices.Equal(state.Enforced, []string{"192.0.2.25", "198.51.100.7"}) || l.Devices[0].Blocks(members[2].IP) {
		t.Fatalf("line over the limit is applied or was not counted: %+v", state)
	}
	last := l.Status(members[2])
	pulltest.Expect(t, last, waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:4", "203.0.113.9")
	limits := l.Connector.Capabilities().Limits
	if !slices.ContainsFunc(limits, func(limit waf.Limit) bool {
		return limit.Code == "DEVICE_ENTRY_LIMIT" && strings.Contains(limit.Detail, "300 000")
	}) {
		t.Fatalf("device line limit was not reported: %+v", limits)
	}
}

func TestDocumentationStatesWhatWasAndWasNotVerified(t *testing.T) {
	pulltest.Document(t, "fortigate", "docs.fortinet.com", "FortiOS 7.6", "refresh-rate", "HTTP basic authentication", "300 000")
}
