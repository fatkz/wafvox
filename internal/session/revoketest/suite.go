package revoketest

import (
	"context"
	"strings"
	"testing"
	"time"

	"wafcore/internal/session"
)

func Run(t *testing.T, store session.Revocations, unique func(string) string) {
	ctx := context.Background()
	tenant, environment := unique("tenant"), unique("env")
	now := time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)
	first, second := strings.Repeat("a1", 32), strings.Repeat("b2", 32)

	t.Run("revoked session is listed until it expires", func(t *testing.T) {
		if err := store.Revoke(ctx, tenant, environment, first, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := store.Revoke(ctx, tenant, environment, second, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		listed, err := store.Listed(ctx, tenant, environment, now)
		if err != nil || len(listed) != 2 || !listed[first].Equal(now.Add(time.Hour)) {
			t.Fatalf("unexpected list: %v %v", listed, err)
		}
		listed, _ = store.Listed(ctx, tenant, environment, now.Add(time.Minute))
		if len(listed) != 1 || listed[first].IsZero() {
			t.Fatalf("expired revocation stayed in the list: %v", listed)
		}
		listed, _ = store.Listed(ctx, tenant, environment, now.Add(time.Hour))
		if len(listed) != 0 {
			t.Fatalf("revocation is still active at the expiry instant: %v", listed)
		}
	})

	t.Run("a shorter repeat revocation does not pull the expiry back", func(t *testing.T) {
		if err := store.Revoke(ctx, tenant, environment, first, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		listed, _ := store.Listed(ctx, tenant, environment, now.Add(30*time.Minute))
		if len(listed) != 1 {
			t.Fatalf("revocation expiry was shortened: %v", listed)
		}
	})

	t.Run("other tenant and environment do not see it", func(t *testing.T) {
		for _, pair := range [][2]string{{unique("tenant"), environment}, {tenant, unique("env")}} {
			listed, err := store.Listed(ctx, pair[0], pair[1], now)
			if err != nil || len(listed) != 0 {
				t.Fatalf("another scope saw the revocation: %v %v", listed, err)
			}
		}
	})

	t.Run("invalid input is rejected", func(t *testing.T) {
		for _, bad := range [][3]string{{"", environment, first}, {tenant, "", first}, {tenant, environment, "raw-id"}, {tenant, environment, strings.ToUpper(first)}} {
			if err := store.Revoke(ctx, bad[0], bad[1], bad[2], now.Add(time.Hour)); err == nil {
				t.Fatalf("invalid revocation was accepted: %v", bad)
			}
		}
	})

	t.Run("change reaches another listener and the local list", func(t *testing.T) {
		scope := unique("env")
		watch, cancel := context.WithCancel(ctx)
		defer cancel()
		changes, err := store.Changes(watch, tenant, scope)
		if err != nil {
			t.Fatal(err)
		}
		deny := session.NewDenylist()
		clock := func() time.Time { return now }
		go deny.Run(watch, store, tenant, scope, time.Hour, clock)
		time.Sleep(100 * time.Millisecond)
		if deny.Revoked(first, now) {
			t.Fatal("session that was not revoked was rejected")
		}
		if err := store.Revoke(ctx, tenant, scope, first, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		select {
		case <-changes:
		case <-time.After(3 * time.Second):
			t.Fatal("change notification did not arrive")
		}
		deadline := time.Now().Add(3 * time.Second)
		for !deny.Revoked(first, now) {
			if time.Now().After(deadline) {
				t.Fatal("local list did not see the revocation")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if deny.Revoked(first, now.Add(time.Hour)) || deny.Revoked(second, now) {
			t.Fatal("local list misjudged the expiry instant or another session")
		}
		cancel()
		select {
		case _, open := <-changes:
			if open {
				select {
				case _, open = <-changes:
				case <-time.After(3 * time.Second):
				}
				if open {
					t.Fatal("channel was not closed when the context ended")
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatal("channel was not closed when the context ended")
		}
	})
}
