package registrytest

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/registry"
)

func Sample(id string) registry.Entry {
	return registry.Entry{Config: waf.Config{ID: id, Version: 1, Provider: "cloudflare", Name: "Cloudflare / test", Mode: waf.ModeDryRun,
		Scope: waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}, Settings: map[string]string{"account_id": "a1", "token_ref": "agent://secret/cf-demo"}},
		Automation: registry.Automation{Enabled: true, MaxNewPerMinute: 10, Exceptions: []string{"198.51.100.0/24", "203.0.113.9"}}, UpdatedAt: time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)}
}

func Run(t *testing.T, store registry.Store, unique func(string) string) {
	ctx := context.Background()
	tenant, environment := unique("tenant"), unique("environment")

	t.Run("connection record is written, read, listed and deleted", func(t *testing.T) {
		for _, id := range []string{"cf_search", "aws_search"} {
			if err := store.Put(ctx, tenant, environment, Sample(id)); err != nil {
				t.Fatal(err)
			}
		}
		found, ok, err := store.Get(ctx, tenant, environment, "cf_search")
		if err != nil || !ok || found.Config.Settings["token_ref"] != "agent://secret/cf-demo" || !found.Automation.Enabled || !found.UpdatedAt.Equal(Sample("x").UpdatedAt) {
			t.Fatalf("record could not be read: %+v %v %v", found, ok, err)
		}
		list, err := store.List(ctx, tenant, environment)
		if err != nil || len(list) != 2 || list[0].Config.ID != "aws_search" || list[1].Config.ID != "cf_search" {
			t.Fatalf("unexpected list: %+v %v", list, err)
		}
		newer := Sample("cf_search")
		newer.Config.Version = 2
		if err := store.Put(ctx, tenant, environment, newer); err != nil {
			t.Fatal(err)
		}
		if found, _, _ := store.Get(ctx, tenant, environment, "cf_search"); found.Config.Version != 2 {
			t.Fatalf("new version was not written: %+v", found.Config)
		}
		if err := store.Remove(ctx, tenant, environment, "cf_search"); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := store.Get(ctx, tenant, environment, "cf_search"); ok {
			t.Fatal("deleted record was readable")
		}
	})

	t.Run("another tenant and environment do not see it", func(t *testing.T) {
		for _, pair := range [][2]string{{unique("tenant"), environment}, {tenant, unique("environment")}} {
			list, err := store.List(ctx, pair[0], pair[1])
			if err != nil || len(list) != 0 {
				t.Fatalf("another scope saw a record: %+v %v", list, err)
			}
		}
	})

	t.Run("invalid record and plain key are rejected", func(t *testing.T) {
		bad := Sample("cf_bad")
		bad.Config.Settings["token_ref"] = "plain-text-key"
		if store.Put(ctx, tenant, environment, bad) == nil {
			t.Fatal("plain key was accepted")
		}
		bad = Sample("cf_bad")
		bad.Automation.Exceptions = []string{"everyone"}
		if store.Put(ctx, tenant, environment, bad) == nil {
			t.Fatal("invalid exception was accepted")
		}
		bad = Sample("cf_bad")
		bad.Automation.MaxNewPerMinute = 500
		if store.Put(ctx, tenant, environment, bad) == nil {
			t.Fatal("invalid rate limit was accepted")
		}
	})

	t.Run("new blocks per minute limit is applied", func(t *testing.T) {
		at := time.Date(2027, 2, 3, 10, 0, 30, 0, time.UTC)
		scope := unique("environment")
		for attempt := range 5 {
			ok, err := store.Admit(ctx, tenant, scope, "cf_search", 3, at.Add(time.Duration(attempt)*time.Second))
			if err != nil || ok != (attempt < 3) {
				t.Fatalf("attempt %d: %v %v", attempt+1, ok, err)
			}
		}
		if ok, err := store.Admit(ctx, tenant, scope, "cf_search", 3, at.Add(time.Minute)); err != nil || !ok {
			t.Fatalf("limit was not reset in the next minute: %v %v", ok, err)
		}
		if ok, _ := store.Admit(ctx, tenant, scope, "aws_search", 3, at); !ok {
			t.Fatal("another connection shared the same counter")
		}
		if ok, _ := store.Admit(ctx, tenant, scope, "cf_search", 0, at); !ok {
			t.Fatal("connection without a limit was rejected")
		}
	})

	t.Run("call reaches the worker and returns its response", func(t *testing.T) {
		scope := unique("environment")
		serving, cancel := context.WithCancel(ctx)
		defer cancel()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for serving.Err() == nil {
				store.Serve(serving, tenant, scope, 200*time.Millisecond, func(_ context.Context, kind string, payload json.RawMessage) (any, string) {
					if kind != "connector.test" {
						return nil, "KIND_UNKNOWN"
					}
					var in map[string]string
					json.Unmarshal(payload, &in)
					return map[string]string{"echo": in["id"]}, ""
				})
			}
		}()
		result, code, err := store.Call(ctx, tenant, scope, "connector.test", map[string]string{"id": "cf_search"}, 3*time.Second)
		if err != nil || code != "" || string(result) != `{"echo":"cf_search"}` {
			t.Fatalf("call response: %s %q %v", result, code, err)
		}
		_, code, err = store.Call(ctx, tenant, scope, "unknown", map[string]string{}, 3*time.Second)
		if err != nil || code != "KIND_UNKNOWN" {
			t.Fatalf("error code was not carried: %q %v", code, err)
		}
		cancel()
		wg.Wait()
	})

	t.Run("call is bounded by a timeout when there is no worker", func(t *testing.T) {
		started := time.Now()
		_, _, err := store.Call(ctx, tenant, unique("environment"), "connector.test", map[string]string{}, 300*time.Millisecond)
		if !errors.Is(err, registry.ErrNoWorker) || time.Since(started) > 3*time.Second {
			t.Fatalf("call without a worker: %v, duration %s", err, time.Since(started))
		}
	})
}
