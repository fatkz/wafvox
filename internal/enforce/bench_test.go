package enforce_test

import (
	"context"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/enforce"
)

func BenchmarkTableMatchHit(b *testing.B) {
	table, hit := populated()
	at := dawn.Add(time.Minute)
	b.ReportAllocs()
	for b.Loop() {
		if got, ok := table.Match(shopHost, "GET", shopRoute, "A", clientIP, at); !ok || got.ID != hit.ID {
			b.Fatalf("want a match")
		}
	}
}

func BenchmarkTableMatchMiss(b *testing.B) {
	table, _ := populated()
	at := dawn.Add(time.Minute)
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := table.Match(shopHost, "GET", shopRoute, "unknown", clientIP, at); ok {
			b.Fatalf("want a miss")
		}
	}
}

func BenchmarkTableMatchEmpty(b *testing.B) {
	table := enforce.NewTable(nil)
	at := dawn.Add(time.Minute)
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := table.Match(shopHost, "GET", shopRoute, "unknown", clientIP, at); ok {
			b.Fatalf("want a miss")
		}
	}
}

func BenchmarkMemoryObserve(b *testing.B) {
	const sessions, addresses = 512, 64
	var ticks atomic.Int64
	now := func() time.Time { return dawn.Add(time.Duration(ticks.Load()) * time.Millisecond) }
	engine := enforce.New(enforce.NewMemoryStore(), enforce.Config{Now: now})
	guards := enforce.Guards{DedicatedIP: true, IndependentEvidence: true, ScopeSupported: true, AutomationEnabled: true, Targets: []string{"waf-a"}}
	sessionNames, addressNames := make([]string, sessions), make([]string, addresses)
	for i := range sessionNames {
		sessionNames[i] = "session-" + strconv.Itoa(i)
	}
	for i := range addressNames {
		addressNames[i] = "198.51.100." + strconv.Itoa(i)
	}
	eventIDs, requestIDs := make([]string, b.N), make([]string, b.N)
	for i := range b.N {
		eventIDs[i], requestIDs[i] = "evt_"+strconv.Itoa(i), "req_"+strconv.Itoa(i)
	}
	event := enforce.Event{
		Scope: enforce.Scope{Tenant: "demo", Environment: "test", Host: shopHost, Method: "GET", Route: shopRoute, Family: "xss", Severity: "HIGH"},
		Mode:  "enforce", Origin: "security", Action: "block", Applied: "block", ApprovedRule: true, IPVerified: true,
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		ticks.Add(1)
		event.EventID, event.RequestID, event.At = eventIDs[i], requestIDs[i], now()
		event.Session, event.IP = sessionNames[i%sessions], addressNames[i%addresses]
		if verdict, err := engine.Observe(ctx, event, guards); err != nil || !verdict.Counted {
			b.Fatalf("event was not counted: %+v %v", verdict, err)
		}
	}
}

func BenchmarkIneligible(b *testing.B) {
	event := enforce.Event{
		Scope: enforce.Scope{Tenant: "demo", Environment: "test", Host: shopHost, Method: "GET", Route: shopRoute, Family: "xss", Severity: "HIGH"},
		Mode:  "enforce", Origin: "active_restriction", Action: "block", Applied: "block", ApprovedRule: true,
	}
	b.ReportAllocs()
	for b.Loop() {
		if enforce.Ineligible(event, nil) == "" {
			b.Fatalf("want an exclusion")
		}
	}
}
