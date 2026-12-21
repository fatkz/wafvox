package customfeed_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
	"wafcore/internal/waf/feed/feedfake"
	"wafcore/internal/waf/feed/pull/pulltest"
	"wafcore/internal/waf/providers/customfeed"
	"wafcore/internal/waf/providers/customfeed/customfeedfake"
)

func settings(name, devicesRef, _ string, refresh int) map[string]string {
	return map[string]string{"feed_id": name, "consumer_ref": devicesRef, "refresh_seconds": strconv.Itoa(refresh)}
}

func harness() pulltest.Harness {
	return pulltest.Harness{
		Provider: "custom_feed", Open: customfeed.New, Access: customfeed.Access, Settings: settings,
		Account: func(name string) string { return "custom_feed:" + name },
		Device:  func(now func() time.Time) *feedfake.Device { return customfeedfake.New(now) },
		Refresh: 30,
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
	if err != nil || connector.Provider() != "custom_feed" || connector.Account() != "custom_feed:wafvox_block" || !slices.Contains(waf.Providers(), "custom_feed") {
		t.Fatalf("registered provider could not be opened: %v", err)
	}
	if feedID, ref, err := customfeed.Access(good); err != nil || feedID != "wafvox_block" || ref != pulltest.DevicesRef {
		t.Fatalf("list access details %q %q err=%v", feedID, ref, err)
	}
	for _, refresh := range []string{"10", "30", "300", "2592000"} {
		cfg := pulltest.Config(harness())
		cfg.Settings["refresh_seconds"] = refresh
		if _, err := customfeed.New(cfg, deps()); err != nil {
			t.Errorf("valid refresh interval %s was rejected: %v", refresh, err)
		}
	}
	bad := map[string]func(*waf.Config){
		"missing setting":            func(c *waf.Config) { delete(c.Settings, "consumer_ref") },
		"extra setting":              func(c *waf.Config) { c.Settings["policy_ref"] = pulltest.BindingRef },
		"plain consumer credentials": func(c *waf.Config) { c.Settings["consumer_ref"] = "consumer:c2VjcmV0LWlzdGFuYnVsLTAx" },
		"uppercase list":             func(c *waf.Config) { c.Settings["feed_id"] = "Wafvox_Block" },
		"short list":                 func(c *waf.Config) { c.Settings["feed_id"] = "ab" },
		"refresh too frequent":       func(c *waf.Config) { c.Settings["refresh_seconds"] = "9" },
		"longer than thirty days":    func(c *waf.Config) { c.Settings["refresh_seconds"] = "2592001" },
		"not a number":               func(c *waf.Config) { c.Settings["refresh_seconds"] = "30s" },
		"another provider":           func(c *waf.Config) { c.Provider = "custom_rest" },
		"templated":                  func(c *waf.Config) { c.Template = []byte(`{"version":1,"connector":"custom_feed"}`) },
	}
	for name, mutate := range bad {
		cfg := pulltest.Config(harness())
		mutate(&cfg)
		if connector, err := customfeed.New(cfg, deps()); err == nil || connector != nil {
			t.Errorf("%s was accepted", name)
		}
		if feedID, ref, err := customfeed.Access(cfg); err == nil || feedID != "" || ref != "" {
			t.Errorf("access details were produced for %s: %q %q", name, feedID, ref)
		}
	}
	d := deps()
	d.Feeds = nil
	if connector, err := customfeed.New(good, d); err == nil || connector != nil {
		t.Errorf("connector was opened without a list publisher")
	}
}

func TestConsumerMayPresentBearerTokenOrBasicCredentials(t *testing.T) {
	l := pulltest.NewLab(t, harness(), 2, true)
	m := l.Member("192.0.2.25")
	l.Add(m)
	l.Refresh(0)
	l.Devices[1].SetScheme(feedfake.Basic)
	l.Refresh(1)
	pulltest.Expect(t, l.Status(m), waf.Present, waf.OwnerOurs, waf.EvidenceMembership, "add:2", "192.0.2.25")
	fetches, err := l.Publisher.Fetches(context.Background(), l.FeedID)
	if err != nil || len(fetches) != 2 || fetches[0].Device != pulltest.Names[1] || fetches[1].Device != pulltest.Names[0] {
		t.Fatalf("the two credential schemes were not bound to the same consumer names: %+v err=%v", fetches, err)
	}
	l.Devices[1].SetCredentials("other-name", pulltest.Secrets[1])
	if err := l.Devices[1].Refresh(context.Background()); !errors.Is(err, feedfake.ErrAuth) {
		t.Fatalf("basic credential with the wrong name was accepted: %v", err)
	}
	l.Devices[0].SetCredentials("other-name", pulltest.Secrets[0])
	l.Refresh(0)
}

func TestConsumerParserAcceptsOnlyPublishedLineFormat(t *testing.T) {
	cases := map[string]feedfake.Kind{
		"192.0.2.25":           feedfake.Load,
		"2001:db8::1":          feedfake.Load,
		"":                     feedfake.Invalid,
		" 192.0.2.25":          feedfake.Invalid,
		"192.0.2.25/32":        feedfake.Invalid,
		"# comment":            feedfake.Invalid,
		"192.0.2.25 # comment": feedfake.Invalid,
		"2001:0db8::1":         feedfake.Invalid,
		"2001:DB8::1":          feedfake.Invalid,
		"::ffff:192.0.2.25":    feedfake.Invalid,
		"[2001:db8::1]":        feedfake.Invalid,
		"192.0.2.1-192.0.2.9":  feedfake.Invalid,
	}
	for line, want := range cases {
		if _, kind := customfeedfake.Parse(line); kind != want {
			t.Errorf("line %q is in class %d, want %d", line, kind, want)
		}
	}
}

func TestDocumentationStatesWhatWasAndWasNotVerified(t *testing.T) {
	pulltest.Document(t, "custom_feed", "ETag", "If-None-Match", "X-Feed-Version", "50 000", "Bearer")
}
