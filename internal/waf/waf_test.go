package waf

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

var now = time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)

func scope() Scope {
	return Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func TestHTTPStatusesMapToRetryClasses(t *testing.T) {
	cases := []struct {
		status int
		retry  string
		kind   Kind
		code   string
		wait   time.Duration
	}{
		{429, "7", RateLimited, "RATE_LIMITED", 7 * time.Second},
		{429, "", RateLimited, "RATE_LIMITED", 0},
		{429, now.Add(90 * time.Second).UTC().Format(http.TimeFormat), RateLimited, "RATE_LIMITED", 90 * time.Second},
		{429, "999999999999", RateLimited, "RATE_LIMITED", time.Hour},
		{401, "", Auth, "AUTH_REJECTED", 0},
		{403, "", Auth, "AUTH_REJECTED", 0},
		{409, "", Conflict, "VERSION_CONFLICT", 0},
		{412, "", Conflict, "VERSION_CONFLICT", 0},
		{408, "", Temporary, "PROVIDER_UNAVAILABLE", 0},
		{500, "", Temporary, "PROVIDER_UNAVAILABLE", 0},
		{503, "", Temporary, "PROVIDER_UNAVAILABLE", 0},
		{400, "", Rejected, "REQUEST_REJECTED", 0},
		{404, "", Rejected, "REQUEST_REJECTED", 0},
	}
	for _, c := range cases {
		err := FromHTTP(c.status, c.retry, now)
		if err == nil || err.Kind != c.kind || err.Code != c.code || err.RetryAfter != c.wait {
			t.Errorf("%d %q: %+v", c.status, c.retry, err)
		}
	}
	for _, status := range []int{200, 201, 202, 204, 304} {
		if FromHTTP(status, "", now) != nil {
			t.Errorf("%d errors counted", status)
		}
	}
	if KindOf(nil) != "" || KindOf(errors.New("network")) != Temporary || CodeOf(errors.New("network")) != "TRANSPORT_FAILED" || CodeOf(Fail(Rejected, "bad code")) != "PROVIDER_ERROR" {
		t.Fatal("unexpected error classification")
	}
	wrapped := errors.Join(errors.New("parent"), Fail(Unknown, "RESPONSE_LOST"))
	if KindOf(wrapped) != Unknown || CodeOf(wrapped) != "RESPONSE_LOST" {
		t.Fatal("wrapped error was not recognised")
	}
}

func TestConfigAcceptsOnlyVaultReferencesAndSaneScope(t *testing.T) {
	good := Config{ID: "cf_demo_search", Version: 1, Provider: "cloudflare", Name: "Cloudflare / test", Mode: ModeDryRun, Scope: scope(), Settings: map[string]string{"account_id": "a1", "token_ref": "agent://secret/cf-demo"}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Config){
		"plain key":             func(c *Config) { c.Settings["token_ref"] = "sk_live_abcdef" },
		"other vault":           func(c *Config) { c.Settings["token_ref"] = "https://vault.example/key" },
		"mode":                  func(c *Config) { c.Mode = "enforce" },
		"version":               func(c *Config) { c.Version = 0 },
		"id":                    func(c *Config) { c.ID = "A B" },
		"ad":                    func(c *Config) { c.Name = "a\nb" },
		"domain":                func(c *Config) { c.Scope.Host = "*.example.com" },
		"method":                func(c *Config) { c.Scope.Method = "TRACE" },
		"path":                  func(c *Config) { c.Scope.Path = "search?x=1" },
		"setting name":          func(c *Config) { c.Settings["Bad Name"] = "x" },
		"value with line break": func(c *Config) { c.Settings["zone_id"] = "a\r\nX-Evil: 1" },
	}
	for name, mutate := range bad {
		cfg := good
		cfg.Settings = map[string]string{"account_id": "a1", "token_ref": "agent://secret/cf-demo"}
		mutate(&cfg)
		if cfg.Validate() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestMemberMustBeASingleRoutableAddress(t *testing.T) {
	member := Member{ActionID: "act_01KCA0010099", OperationID: "act_01KCA0010099-add", IP: netip.MustParseAddr("192.0.2.25"), Scope: scope(), RequestedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	if err := member.Validate(); err != nil {
		t.Fatal(err)
	}
	if Prefix(member.IP) != "192.0.2.25/32" || Prefix(netip.MustParseAddr("2001:db8::1")) != "2001:db8::1/128" || Prefix(netip.MustParseAddr("::ffff:192.0.2.25")) != "192.0.2.25/32" {
		t.Fatal("unexpected single address prefix")
	}
	for _, text := range []string{"0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "::", "::1", "fe80::1%eth0"} {
		bad := member
		bad.IP, _ = netip.ParseAddr(text)
		if bad.Validate() == nil {
			t.Errorf("%s was accepted", text)
		}
	}
	late := member
	late.ExpiresAt = now
	if late.Validate() == nil {
		t.Fatal("membership without expiry was accepted")
	}
	if member.Remaining(now.Add(4*time.Minute)) != 6*time.Minute {
		t.Fatal("unexpected remaining duration")
	}
}

func TestMaskHidesCredentialsButKeepsSchemes(t *testing.T) {
	got := Mask(map[string]string{"Authorization": "Bearer abc.def", "X-API-Key": "k-123", "Idempotency-Key": "act-1-add", "Fastly-Key": "f", "Cookie": "a=b"})
	want := map[string]string{"Authorization": "Bearer [REDACTED]", "X-API-Key": "[REDACTED]", "Idempotency-Key": "act-1-add", "Fastly-Key": "[REDACTED]", "Cookie": "[REDACTED]"}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s: %q", name, got[name])
		}
	}
}

type nothing struct{}

func (nothing) Resolve(context.Context, string) ([]byte, error) { return nil, errors.New("none") }

func TestOpenRefusesUnknownProviderAndMissingDependencies(t *testing.T) {
	cfg := Config{ID: "cf_demo_search", Version: 1, Provider: "unknown", Name: "x", Mode: ModeDryRun, Scope: scope()}
	if _, err := Open(cfg, Deps{HTTP: http.DefaultClient, Secrets: nothing{}, Now: time.Now}); err == nil {
		t.Fatal("unknown provider was opened")
	}
	if _, err := Open(cfg, Deps{}); err == nil {
		t.Fatal("connector without dependencies was opened")
	}
}
