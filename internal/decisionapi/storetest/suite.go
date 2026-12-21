package storetest

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"wafcore/internal/decisionapi"
)

type Harness struct {
	Store   decisionapi.Store
	Now     func() time.Time
	Advance func(time.Duration)
	Unique  func(prefix string) string
}

func Run(t *testing.T, h Harness) {
	ctx := context.Background()
	scope := decisionapi.Scope{Tenant: "demo", Environment: h.Unique("env")}
	other := decisionapi.Scope{Tenant: "other", Environment: scope.Environment}

	t.Run("first reservation wins and a replay gets the same response", func(t *testing.T) {
		request, decision := h.Unique("req"), h.Unique("dec")
		first, err := h.Store.Reserve(ctx, scope, request, "print-1", []byte(`{"a":1}`), []byte(`{"record":1}`), decision)
		if err != nil || !first.Won || string(first.Payload) != `{"a":1}` {
			t.Fatalf("first reservation: %+v %v", first, err)
		}
		second, err := h.Store.Reserve(ctx, scope, request, "print-2", []byte(`{"a":2}`), []byte(`{"record":2}`), h.Unique("dec"))
		if err != nil || second.Won || second.Fingerprint != "print-1" || string(second.Payload) != `{"a":1}` {
			t.Fatalf("second reservation did not return the first: %+v %v", second, err)
		}
		record, ok, err := h.Store.Record(ctx, scope, decision)
		if err != nil || !ok || string(record) != `{"record":1}` {
			t.Fatalf("decision record: %q %v %v", record, ok, err)
		}
		replay, ok, err := h.Store.Replay(ctx, scope, request)
		if err != nil || !ok || string(replay) != `{"a":1}` {
			t.Fatalf("replay record: %q %v %v", replay, ok, err)
		}
		foreign, err := h.Store.Reserve(ctx, other, request, "print-3", []byte(`{"a":3}`), []byte(`{}`), h.Unique("dec"))
		if err != nil || !foreign.Won {
			t.Fatalf("another scope was blocked by the same ID: %+v %v", foreign, err)
		}
		if _, ok, _ := h.Store.Record(ctx, other, decision); ok {
			t.Fatal("decision record was read from another scope")
		}
		if _, ok, _ := h.Store.Replay(ctx, scope, h.Unique("req")); ok {
			t.Fatal("a replay record was returned for an unknown request")
		}
	})

	t.Run("single winner under concurrent reservation", func(t *testing.T) {
		request := h.Unique("req")
		const workers = 32
		results := make([]decisionapi.Reservation, workers)
		var group sync.WaitGroup
		for i := range workers {
			group.Add(1)
			go func() {
				defer group.Done()
				payload := []byte(fmt.Sprintf(`{"n":%d}`, i))
				got, err := h.Store.Reserve(ctx, scope, request, fmt.Sprintf("iz-%d", i), payload, payload, h.Unique("dec"))
				if err != nil {
					t.Errorf("reservation error: %v", err)
				}
				results[i] = got
			}()
		}
		group.Wait()
		winners := 0
		for _, got := range results {
			if got.Won {
				winners++
			}
			if !bytes.Equal(got.Payload, results[0].Payload) || got.Fingerprint != results[0].Fingerprint {
				t.Fatalf("responses differ: %q and %q", got.Payload, results[0].Payload)
			}
		}
		if winners != 1 {
			t.Fatalf("winner count %d", winners)
		}
	})

	if h.Advance != nil {
		t.Run("ID can be reused after expiry", func(t *testing.T) {
			request, decision := h.Unique("req"), h.Unique("dec")
			if got, _ := h.Store.Reserve(ctx, scope, request, "print-1", []byte(`1`), []byte(`1`), decision); !got.Won {
				t.Fatal("first reservation was not taken")
			}
			h.Advance(decisionapi.ReplayTTL - time.Second)
			if got, _ := h.Store.Reserve(ctx, scope, request, "print-2", []byte(`2`), []byte(`2`), h.Unique("dec")); got.Won {
				t.Fatal("ID was reused before expiry")
			}
			h.Advance(2 * time.Second)
			if got, _ := h.Store.Reserve(ctx, scope, request, "print-2", []byte(`2`), []byte(`2`), h.Unique("dec")); !got.Won || string(got.Payload) != `2` {
				t.Fatalf("reservation was not taken after expiry: %+v", got)
			}
			if _, ok, _ := h.Store.Record(ctx, scope, decision); !ok {
				t.Fatal("decision record was deleted together with the replay window")
			}
			h.Advance(decisionapi.RecordTTL)
			if _, ok, _ := h.Store.Record(ctx, scope, decision); ok {
				t.Fatal("decision record is still present after its lifetime")
			}
		})
	}

	entry := func(event, decision, fingerprint, content string) decisionapi.OutcomeEntry {
		return decisionapi.OutcomeEntry{EventID: event, DecisionID: decision, Fingerprint: fingerprint, Content: content, Receipt: h.Unique("rcp"), Entry: []byte(`{"event":"` + event + `"}`)}
	}

	t.Run("outcome queue deduplicates", func(t *testing.T) {
		queue := decisionapi.Scope{Tenant: "demo", Environment: h.Unique("queue")}
		event, decision := h.Unique("evt"), h.Unique("dec")
		first := entry(event, decision, "print-1", "content-1")
		receipt, status, err := h.Store.Enqueue(ctx, queue, first)
		if err != nil || status != decisionapi.Accepted || receipt != first.Receipt {
			t.Fatalf("first delivery: %q %v %v", receipt, status, err)
		}
		again, status, _ := h.Store.Enqueue(ctx, queue, entry(event, decision, "print-1", "content-1"))
		if status != decisionapi.Duplicate || again != first.Receipt {
			t.Fatalf("same event: %q %v", again, status)
		}
		if _, status, _ := h.Store.Enqueue(ctx, queue, entry(event, decision, "print-2", "content-1")); status != decisionapi.Conflict {
			t.Fatalf("same event ID with different content: %v", status)
		}
		sameContent, status, _ := h.Store.Enqueue(ctx, queue, entry(h.Unique("evt"), decision, "print-3", "content-1"))
		if status != decisionapi.Duplicate || sameContent != first.Receipt {
			t.Fatalf("second event for the same decision: %q %v", sameContent, status)
		}
		if _, status, _ := h.Store.Enqueue(ctx, queue, entry(h.Unique("evt"), decision, "print-4", "content-2")); status != decisionapi.Conflict {
			t.Fatalf("same decision with a different outcome: %v", status)
		}
		items, err := h.Store.Outcomes(ctx, queue, 10)
		if err != nil || len(items) != 1 || string(items[0]) != string(first.Entry) {
			t.Fatalf("queue content: %q %v", items, err)
		}
		if items, _ := h.Store.Outcomes(ctx, other, 10); len(items) != 0 {
			t.Fatalf("another scope's queue is not empty: %d", len(items))
		}
	})

	if h.Advance != nil {
		t.Run("outcome queue forgets entries after their lifetime", func(t *testing.T) {
			queue := decisionapi.Scope{Tenant: "demo", Environment: h.Unique("queue")}
			old := entry(h.Unique("evt"), h.Unique("dec"), "print-1", "content-1")
			if _, status, err := h.Store.Enqueue(ctx, queue, old); err != nil || status != decisionapi.Accepted {
				t.Fatalf("first delivery: %v %v", status, err)
			}
			h.Advance(decisionapi.QueueTTL - time.Second)
			kept := entry(h.Unique("evt"), h.Unique("dec"), "print-2", "content-2")
			if _, status, err := h.Store.Enqueue(ctx, queue, kept); err != nil || status != decisionapi.Accepted {
				t.Fatalf("second delivery: %v %v", status, err)
			}
			if items, _ := h.Store.Outcomes(ctx, queue, 10); len(items) != 2 {
				t.Fatalf("an entry was dropped before its lifetime ended: %d entries", len(items))
			}
			h.Advance(2 * time.Second)
			fresh := entry(h.Unique("evt"), h.Unique("dec"), "print-3", "content-3")
			if _, status, err := h.Store.Enqueue(ctx, queue, fresh); err != nil || status != decisionapi.Accepted {
				t.Fatalf("third delivery: %v %v", status, err)
			}
			items, err := h.Store.Outcomes(ctx, queue, 10)
			if err != nil || len(items) != 2 || string(items[0]) != string(kept.Entry) || string(items[1]) != string(fresh.Entry) {
				t.Fatalf("queue after the lifetime of its first entry: %q %v", items, err)
			}
		})
	}

	t.Run("single entry under concurrent delivery", func(t *testing.T) {
		queue := decisionapi.Scope{Tenant: "demo", Environment: h.Unique("queue")}
		event, decision := h.Unique("evt"), h.Unique("dec")
		const workers = 16
		statuses := make([]decisionapi.Status, workers)
		receipts := make([]string, workers)
		var group sync.WaitGroup
		for i := range workers {
			group.Add(1)
			go func() {
				defer group.Done()
				var err error
				receipts[i], statuses[i], err = h.Store.Enqueue(ctx, queue, entry(event, decision, "print", "content"))
				if err != nil {
					t.Errorf("delivery error: %v", err)
				}
			}()
		}
		group.Wait()
		accepted := 0
		for i, status := range statuses {
			if status == decisionapi.Accepted {
				accepted++
			} else if status != decisionapi.Duplicate {
				t.Fatalf("unexpected status %v", status)
			}
			if receipts[i] != receipts[0] {
				t.Fatalf("receipt IDs differ: %q %q", receipts[i], receipts[0])
			}
		}
		if items, _ := h.Store.Outcomes(ctx, queue, 100); accepted != 1 || len(items) != 1 {
			t.Fatalf("accepted %d, queue %d", accepted, len(items))
		}
	})

	action := func(id string, ttl time.Duration) decisionapi.Action {
		return decisionapi.Action{ActionID: id, Provider: "local", RouteID: "search-v1", State: decisionapi.StatePending, ExpiresAt: h.Now().Add(ttl).UTC().Truncate(time.Millisecond), ReasonCode: "MANUAL", VerificationLevel: "none"}
	}

	t.Run("action record and expiry", func(t *testing.T) {
		id := h.Unique("act")
		if created, err := h.Store.PutAction(ctx, scope, action(id, time.Hour)); err != nil || !created {
			t.Fatalf("action could not be created: %v %v", created, err)
		}
		if created, _ := h.Store.PutAction(ctx, scope, action(id, time.Minute)); created {
			t.Fatal("a second action was created with the same ID")
		}
		got, ok, err := h.Store.Action(ctx, scope, id, h.Now())
		if err != nil || !ok || got.State != decisionapi.StatePending || got.Provider != "local" || got.RouteID != "search-v1" || got.ReasonCode != "MANUAL" || got.CheckedAt != nil {
			t.Fatalf("action: %+v %v %v", got, ok, err)
		}
		if _, ok, _ := h.Store.Action(ctx, other, id, h.Now()); ok {
			t.Fatal("action was read from another scope")
		}
		if _, ok, _ := h.Store.Action(ctx, scope, h.Unique("act"), h.Now()); ok {
			t.Fatal("unknown action was found")
		}
		late := h.Now().Add(2 * time.Hour)
		expired, _, _ := h.Store.Action(ctx, scope, id, late)
		if expired.State != decisionapi.StateExpired || expired.CheckedAt != nil || expired.VerificationLevel != "none" || !expired.ExpiresAt.Equal(got.ExpiresAt) {
			t.Fatalf("expired action: %+v", expired)
		}
		if _, status, _ := h.Store.Revoke(ctx, scope, decisionapi.RevokeRequest{ActionID: id, OperationID: h.Unique("op"), Fingerprint: "iz", Receipt: h.Unique("rcp"), Now: late}); status != decisionapi.Conflict {
			t.Fatalf("expired action could be revoked: %v", status)
		}
	})

	t.Run("revocation deduplicates and completes", func(t *testing.T) {
		id, op := h.Unique("act"), h.Unique("op")
		if _, status, _ := h.Store.Revoke(ctx, scope, decisionapi.RevokeRequest{ActionID: id, OperationID: h.Unique("op"), Fingerprint: "iz", Receipt: "r", Now: h.Now()}); status != decisionapi.Missing {
			t.Fatalf("unknown action: %v", status)
		}
		h.Store.PutAction(ctx, scope, action(id, time.Hour))
		request := decisionapi.RevokeRequest{ActionID: id, OperationID: op, Fingerprint: "print-1", Receipt: h.Unique("rcp"), Reason: "test", Caller: "tester", Now: h.Now()}
		receipt, status, err := h.Store.Revoke(ctx, scope, request)
		if err != nil || status != decisionapi.Accepted || receipt != request.Receipt {
			t.Fatalf("revoke: %q %v %v", receipt, status, err)
		}
		if got, _, _ := h.Store.Action(ctx, scope, id, h.Now()); got.State != decisionapi.StateRevoking {
			t.Fatalf("state %s", got.State)
		}
		repeat := request
		repeat.Receipt = h.Unique("rcp")
		if again, status, _ := h.Store.Revoke(ctx, scope, repeat); status != decisionapi.Duplicate || again != request.Receipt {
			t.Fatalf("same operation ID: %q %v", again, status)
		}
		changed := repeat
		changed.Fingerprint = "print-2"
		if _, status, _ := h.Store.Revoke(ctx, scope, changed); status != decisionapi.Conflict {
			t.Fatalf("same ID with different data: %v", status)
		}
		elsewhere := repeat
		elsewhere.ActionID = h.Unique("act")
		h.Store.PutAction(ctx, scope, action(elsewhere.ActionID, time.Hour))
		if _, status, _ := h.Store.Revoke(ctx, scope, elsewhere); status != decisionapi.Conflict {
			t.Fatalf("same ID for another action: %v", status)
		}
		fresh := request
		fresh.OperationID, fresh.Receipt = h.Unique("op"), h.Unique("rcp")
		if _, status, _ := h.Store.Revoke(ctx, scope, fresh); status != decisionapi.Conflict {
			t.Fatalf("second request for an action being revoked: %v", status)
		}
		if _, err := h.Store.Settle(ctx, scope, h.Now()); err != nil {
			t.Fatal(err)
		}
		done, _, _ := h.Store.Action(ctx, scope, id, h.Now())
		if done.State != decisionapi.StateRevoked || done.CheckedAt == nil || done.VerificationLevel != "removal_checked" {
			t.Fatalf("completed action: %+v", done)
		}
		if untouched, _, _ := h.Store.Action(ctx, scope, elsewhere.ActionID, h.Now()); untouched.State != decisionapi.StatePending {
			t.Fatalf("unrelated action changed: %s", untouched.State)
		}
		if again, status, _ := h.Store.Revoke(ctx, scope, repeat); status != decisionapi.Duplicate || again != request.Receipt {
			t.Fatalf("same ID after completion: %q %v", again, status)
		}
	})

	t.Run("single acceptance under concurrent revocation", func(t *testing.T) {
		id := h.Unique("act")
		h.Store.PutAction(ctx, scope, action(id, time.Hour))
		const workers = 16
		statuses := make([]decisionapi.Status, workers)
		var group sync.WaitGroup
		for i := range workers {
			group.Add(1)
			go func() {
				defer group.Done()
				_, statuses[i], _ = h.Store.Revoke(ctx, scope, decisionapi.RevokeRequest{ActionID: id, OperationID: h.Unique("op"), Fingerprint: "iz", Receipt: h.Unique("rcp"), Now: h.Now()})
			}()
		}
		group.Wait()
		accepted := 0
		for _, status := range statuses {
			if status == decisionapi.Accepted {
				accepted++
			}
		}
		if accepted != 1 {
			t.Fatalf("accepted revocation count %d", accepted)
		}
	})
}
