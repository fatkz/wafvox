package core

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientAddressBehindTrustedProxy(t *testing.T) {
	t.Cleanup(func() { TrustProxies(nil) })
	cases := []struct {
		name      string
		trusted   []string
		remote    string
		forwarded []string
		want      string
	}{
		{"header is ignored when there is no trusted proxy", nil, "172.31.248.3:5000", []string{"203.0.113.9"}, "172.31.248.3"},
		{"header sent by an untrusted peer is ignored", []string{"172.31.248.0/29"}, "198.51.100.4:5000", []string{"203.0.113.9"}, "198.51.100.4"},
		{"address reported by the trusted proxy is used", []string{"172.31.248.0/29"}, "172.31.248.3:5000", []string{"203.0.113.9"}, "203.0.113.9"},
		{"forged value added by the client is skipped", []string{"172.31.248.0/29"}, "172.31.248.3:5000", []string{"192.0.2.1, 203.0.113.9"}, "203.0.113.9"},
		{"multiple header lines are joined", []string{"172.31.248.0/29"}, "172.31.248.3:5000", []string{"192.0.2.1", "203.0.113.9"}, "203.0.113.9"},
		{"trusted proxies in the chain are skipped", []string{"172.31.248.0/29"}, "172.31.248.3:5000", []string{"203.0.113.9, 172.31.248.4"}, "203.0.113.9"},
		{"malformed value falls back to the peer address", []string{"172.31.248.0/29"}, "172.31.248.3:5000", []string{"203.0.113.9, broken"}, "172.31.248.3"},
		{"peer address stays when there is no header", []string{"172.31.248.0/29"}, "172.31.248.3:5000", nil, "172.31.248.3"},
		{"peer address stays when there are only trusted addresses", []string{"172.31.248.0/29"}, "172.31.248.3:5000", []string{"172.31.248.4"}, "172.31.248.3"},
		{"IPv6 client address is preserved", []string{"172.31.248.0/29"}, "172.31.248.3:5000", []string{"2001:db8::7"}, "2001:db8::7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prefixes := []netip.Prefix{}
			for _, item := range tc.trusted {
				prefixes = append(prefixes, netip.MustParsePrefix(item))
			}
			TrustProxies(prefixes)
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.remote
			for _, value := range tc.forwarded {
				r.Header.Add("X-Forwarded-For", value)
			}
			if got := ClientIP(r).String(); got != tc.want {
				t.Fatalf("client address %s, expected %s", got, tc.want)
			}
		})
	}
}

func TestAllowedOrigins(t *testing.T) {
	app := &App{origin: "https://api.example.test", origins: map[string]bool{"https://panel.example.test": true}}
	cases := []struct {
		name   string
		origin string
		site   string
		want   bool
	}{
		{"own origin", "https://api.example.test", "same-origin", true},
		{"allowed panel origin", "https://panel.example.test", "same-origin", true},
		{"foreign origin", "https://evil.example.test", "", false},
		{"cross-site request from an allowed origin", "https://panel.example.test", "cross-site", false},
		{"client without header", "", "", true},
		{"subdomain of an allowed origin", "https://x.panel.example.test", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", nil)
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.site != "" {
				r.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if got := app.sameOrigin(r); got != tc.want {
				t.Fatalf("result %v, expected %v", got, tc.want)
			}
		})
	}
}

func TestOriginListIsValidated(t *testing.T) {
	for _, bad := range []string{"http://panel.example.test", "https://panel.example.test/path", "https://", "panel.example.test", "https://user@panel.example.test"} {
		if _, err := parseOrigins([]string{bad}); err == nil {
			t.Errorf("invalid origin was accepted: %q", bad)
		}
	}
	got, err := parseOrigins([]string{"https://panel.example.test", " https://localhost:8447 ", ""})
	if err != nil || len(got) != 2 || !got["https://localhost:8447"] {
		t.Fatalf("origin list: %v %v", got, err)
	}
}
