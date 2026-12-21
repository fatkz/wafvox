package decisionapi_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/decisionapi"
	"wafcore/internal/decisionapi/storetest"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newClock() *clock {
	return &clock{now: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)}
}

var sequence atomic.Int64

func unique(prefix string) string {
	return fmt.Sprintf("%s_%012d", prefix, sequence.Add(1))
}

func TestMemoryStoreConformance(t *testing.T) {
	c := newClock()
	storetest.Run(t, storetest.Harness{Store: decisionapi.NewMemoryStore(c.Now), Now: c.Now, Advance: c.Advance, Unique: unique})
}

func TestMemoryQueueRejectsWhenFull(t *testing.T) {
	c := newClock()
	store := decisionapi.NewMemoryStore(c.Now)
	store.SetQueueLimit(2)
	scope := decisionapi.Scope{Tenant: "demo", Environment: "test"}
	for i := range 2 {
		entry := decisionapi.OutcomeEntry{EventID: unique("evt"), DecisionID: unique("dec"), Fingerprint: "print", Content: "content", Receipt: unique("rcp"), Entry: []byte(`{}`)}
		if _, status, _ := store.Enqueue(context.Background(), scope, entry); status != decisionapi.Accepted {
			t.Fatalf("delivery %d: %v", i, status)
		}
	}
	entry := decisionapi.OutcomeEntry{EventID: unique("evt"), DecisionID: unique("dec"), Fingerprint: "print", Content: "content", Receipt: unique("rcp"), Entry: []byte(`{}`)}
	if _, status, _ := store.Enqueue(context.Background(), scope, entry); status != decisionapi.Full {
		t.Fatalf("full queue accepted a delivery: %v", status)
	}
	if items, _ := store.Outcomes(context.Background(), scope, 10); len(items) != 2 {
		t.Fatalf("queue length %d", len(items))
	}
}

func TestMemoryQueueAcceptsAgainOnceItsEntriesHaveAgedOut(t *testing.T) {
	c := newClock()
	store := decisionapi.NewMemoryStore(c.Now)
	store.SetQueueLimit(2)
	scope := decisionapi.Scope{Tenant: "demo", Environment: "test"}
	deliver := func() decisionapi.Status {
		entry := decisionapi.OutcomeEntry{EventID: unique("evt"), DecisionID: unique("dec"), Fingerprint: "print", Content: "content", Receipt: unique("rcp"), Entry: []byte(`{}`)}
		_, status, err := store.Enqueue(context.Background(), scope, entry)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	if first, second, third := deliver(), deliver(), deliver(); first != decisionapi.Accepted || second != decisionapi.Accepted || third != decisionapi.Full {
		t.Fatalf("filling the queue: %v %v %v", first, second, third)
	}
	c.Advance(decisionapi.QueueTTL + time.Second)
	if status := deliver(); status != decisionapi.Accepted {
		t.Fatalf("delivery after every entry aged out: %v", status)
	}
	if items, _ := store.Outcomes(context.Background(), scope, 10); len(items) != 1 {
		t.Fatalf("queue length %d", len(items))
	}
}
