package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"wafcore/internal/agentcmd"
	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/cloudflare/cloudflarefake"
)

type discoverVault map[string][]byte

func (v discoverVault) Resolve(_ context.Context, ref string) ([]byte, error) {
	if raw, ok := v[ref]; ok {
		return raw, nil
	}
	return nil, errors.New("no vault entry")
}

func TestDiscoverCommandReadsResourcesThroughTheProviderEndpoint(t *testing.T) {
	fake := cloudflarefake.New(time.Now)
	web := httptest.NewServer(fake.Handler())
	t.Cleanup(web.Close)
	rt := &runtime{endpoints: map[string]string{"cloudflare": web.URL}, deps: waf.Deps{HTTP: web.Client(), Secrets: discoverVault{"agent://secret/cf": []byte(cloudflarefake.Token)}, Now: time.Now, Owner: "wafvox:demo/test"}}
	payload, _ := json.Marshal(agentcmd.DiscoverRequest{Provider: "cloudflare", Settings: map[string]string{"token_ref": "agent://secret/cf", "account_id": cloudflarefake.AccountID}})
	result, code := rt.handle(context.Background(), agentcmd.KindDiscover, payload)
	if code != "" {
		t.Fatalf("discovery failed: %s", code)
	}
	found, ok := result.(waf.Discovery)
	if !ok || len(found.Resources) != 2 {
		t.Fatalf("the zone and the list of the account were expected: %+v", result)
	}
	for _, call := range fake.Calls() {
		if call.Method != http.MethodGet {
			t.Fatalf("discovery must be read-only, saw %s %s", call.Method, call.Path)
		}
	}
	if fake.Writes() != 0 {
		t.Fatal("discovery wrote to the provider")
	}
	for name, tc := range map[string]struct {
		request any
		code    string
	}{
		"provider without discovery": {agentcmd.DiscoverRequest{Provider: "haproxy", Settings: map[string]string{}}, "DISCOVERY_NOT_SUPPORTED"},
		"missing provider":           {agentcmd.DiscoverRequest{Settings: map[string]string{}}, "PAYLOAD_INVALID"},
		"raw credential":             {agentcmd.DiscoverRequest{Provider: "cloudflare", Settings: map[string]string{"token_ref": cloudflarefake.Token}}, "SETTINGS_INVALID"},
		"unknown vault entry":        {agentcmd.DiscoverRequest{Provider: "cloudflare", Settings: map[string]string{"token_ref": "agent://secret/other"}}, "SECRET_UNAVAILABLE"},
		"not an object":              {"cloudflare", "PAYLOAD_INVALID"},
	} {
		raw, _ := json.Marshal(tc.request)
		if _, code := rt.handle(context.Background(), agentcmd.KindDiscover, raw); code != tc.code {
			t.Fatalf("%s: want %s, got %q", name, tc.code, code)
		}
	}
}
