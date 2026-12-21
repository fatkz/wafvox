package agentcmd

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"wafcore/internal/waf"
)

func discoverBench(t *testing.T, answer func(DiscoverRequest) (any, string)) (*bench, *[]DiscoverRequest) {
	t.Helper()
	b := newBench(t, false)
	seen := &[]DiscoverRequest{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			b.registry.Serve(ctx, "demo", "test", 50*time.Millisecond, func(_ context.Context, kind string, payload json.RawMessage) (any, string) {
				if kind != KindDiscover {
					return nil, "KIND_UNKNOWN"
				}
				var in DiscoverRequest
				if json.Unmarshal(payload, &in) != nil {
					return nil, "PAYLOAD_INVALID"
				}
				b.mu.Lock()
				*seen = append(*seen, in)
				b.mu.Unlock()
				return answer(in)
			})
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	return b, seen
}

func TestDiscoverIsForwardedToTheWorkerAndNormalised(t *testing.T) {
	b, seen := discoverBench(t, func(in DiscoverRequest) (any, string) {
		if in.Provider == "haproxy" {
			return nil, "DISCOVERY_NOT_SUPPORTED"
		}
		if in.Settings["account_id"] == "" {
			return map[string]any{}, ""
		}
		return waf.Discovery{Resources: []waf.Resource{{Kind: "list", ID: "l1", Name: "deny", Selectable: true, Settings: map[string]string{"list_id": "l1"}}}, Issues: []waf.Limit{{Code: "ZONE_ID_REQUIRED", Detail: "pick a zone"}}}, ""
	})
	out, code := b.run(KindDiscover, map[string]any{"provider": "cloudflare", "settings": map[string]string{"token_ref": "agent://secret/cf", "account_id": "a1"}})
	if code != "" {
		t.Fatalf("discovery failed: %s", code)
	}
	resources, _ := out["resources"].([]any)
	issues, _ := out["issues"].([]any)
	if len(resources) != 1 || len(issues) != 1 || out["truncated"] != false {
		t.Fatalf("the worker answer must be returned as it is: %+v", out)
	}
	b.mu.Lock()
	sent := (*seen)[0]
	b.mu.Unlock()
	if sent.Provider != "cloudflare" || sent.Settings["token_ref"] != "agent://secret/cf" || sent.Settings["account_id"] != "a1" {
		t.Fatalf("the worker must receive the provider and the settings: %+v", sent)
	}
	empty, code := b.run(KindDiscover, map[string]any{"provider": "cloudflare", "settings": map[string]string{"token_ref": "agent://secret/cf"}})
	if code != "" || empty["resources"] == nil || empty["issues"] == nil {
		t.Fatalf("an empty answer must carry empty lists: %+v %s", empty, code)
	}
	if _, code := b.run(KindDiscover, map[string]any{"provider": "haproxy", "settings": map[string]string{}}); code != "DISCOVERY_NOT_SUPPORTED" {
		t.Fatalf("a provider without discovery must be reported: %s", code)
	}
}

func TestDiscoverRefusesBadPayloadsBeforeTheWorker(t *testing.T) {
	b, seen := discoverBench(t, func(DiscoverRequest) (any, string) { return waf.Discovery{}, "" })
	many := map[string]string{}
	for index := range 33 {
		many["key_"+string(rune('a'+index%26))+string(rune('a'+index/26))] = "x"
	}
	for name, tc := range map[string]struct {
		payload any
		code    string
	}{
		"raw credential":    {map[string]any{"provider": "cloudflare", "settings": map[string]string{"token_ref": "plain-token-value"}}, "SECRET_NOT_ALLOWED"},
		"missing provider":  {map[string]any{"settings": map[string]string{}}, "PAYLOAD_INVALID"},
		"provider as path":  {map[string]any{"provider": "../cloudflare", "settings": map[string]string{}}, "PAYLOAD_INVALID"},
		"too many settings": {map[string]any{"provider": "cloudflare", "settings": many}, "PAYLOAD_INVALID"},
		"not an object":     {[]string{"cloudflare"}, "PAYLOAD_INVALID"},
	} {
		if _, code := b.run(KindDiscover, tc.payload); code != tc.code {
			t.Fatalf("%s: want %s, got %q", name, tc.code, code)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(*seen) != 0 {
		t.Fatalf("refused payloads must not reach the worker: %+v", *seen)
	}
	idle := newBench(t, false)
	if _, code := idle.run(KindDiscover, map[string]any{"provider": "cloudflare", "settings": map[string]string{"token_ref": "agent://secret/cf"}}); code != "WORKER_UNAVAILABLE" {
		t.Fatalf("discovery without a worker must fail clearly: %s", code)
	}
}
