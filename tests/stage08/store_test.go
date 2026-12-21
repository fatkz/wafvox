package stage08

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/enforce"
	"wafcore/internal/enforce/storetest"
	"wafcore/internal/guard"
	"wafcore/internal/session"
	"wafcore/internal/session/revoketest"
	"wafcore/tests/kit"
)

var serial atomic.Int64

func unique(prefix string) string {
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), serial.Add(1))
}

func TestCountersOnValkeyMatchEveryFixtureScenario(t *testing.T) {
	client := kit.Redis(t)
	storetest.Run(t, storetest.Harness{Store: enforce.NewRedisStore(client), Unique: unique, Reopen: func() enforce.Store { return enforce.NewRedisStore(kit.Redis(t)) }})
}

func TestSessionRevocationsOnValkey(t *testing.T) {
	revoketest.Run(t, session.NewRedisRevocations(kit.Redis(t)), unique)
}

func TestAbuseEvidenceOnValkeyExpiresAndIsScoped(t *testing.T) {
	store := guard.NewRedisEvidence(kit.Redis(t))
	ctx := t.Context()
	tenant, environment := unique("tenant"), unique("environment")
	now := time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)
	item := guard.Evidence{IP: "203.0.113.7", Dedicated: true, Note: "Analyst confirmed", By: "operator", At: now, Until: now.Add(10 * time.Minute)}
	if err := store.Put(ctx, tenant, environment, item); err != nil {
		t.Fatal(err)
	}
	found, ok, err := store.Get(ctx, tenant, environment, "203.0.113.7", now.Add(9*time.Minute))
	if err != nil || !ok || !found.Dedicated || found.By != "operator" || !found.Until.Equal(item.Until) {
		t.Fatalf("could not read the evidence: %+v %v %v", found, ok, err)
	}
	if _, ok, _ := store.Get(ctx, tenant, environment, "203.0.113.7", now.Add(10*time.Minute)); ok {
		t.Fatal("expired evidence was treated as valid")
	}
	if _, ok, _ := store.Get(ctx, unique("tenant"), environment, "203.0.113.7", now); ok {
		t.Fatal("another tenant saw the evidence")
	}
	if list, err := store.List(ctx, tenant, environment, now); err != nil || len(list) != 1 {
		t.Fatalf("evidence list: %v %v", list, err)
	}
	for name, bad := range map[string]guard.Evidence{
		"not an address": {IP: "example", Note: "Analyst confirmed", By: "operator", At: now, Until: now.Add(time.Minute)},
		"no expiry":      {IP: "203.0.113.8", Note: "Analyst confirmed", By: "operator", At: now, Until: now},
		"no author":      {IP: "203.0.113.8", Note: "Analyst confirmed", At: now, Until: now.Add(time.Minute)},
	} {
		if err := store.Put(ctx, tenant, environment, bad); err == nil {
			t.Errorf("evidence with %s was accepted", name)
		}
	}
	if err := store.Delete(ctx, tenant, environment, "203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := store.Get(ctx, tenant, environment, "203.0.113.7", now); ok {
		t.Fatal("deleted evidence could still be read")
	}
}
