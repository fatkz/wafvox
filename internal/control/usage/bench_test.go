package usage

import (
	"context"
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

func benchService(b *testing.B) (*Service, time.Time) {
	b.Helper()
	now := time.Date(2027, 3, 10, 10, 0, 30, 0, time.UTC)
	svc, err := New(Deps{Store: NewMemory(), Now: func() time.Time { return now }, Limits: Limits{RequestsPerMinute: 1 << 30, InFlight: 64, StoredRows: 1 << 40}})
	if err != nil {
		b.Fatal(err)
	}
	return svc, now
}

func benchMinute(epoch string, seq uint64, at time.Time) usagewire.Minute {
	return record(epoch, seq, at,
		route("search-v1", usagewire.Counts{Allowed: 900, Observed: 4, BlockedSecurity: 6, BlockedValidation: 20, Forwarded: 904, OriginFailed: 1}),
		route("orders-create-v1", usagewire.Counts{Allowed: 120, BlockedPolicy: 2, Forwarded: 120}),
		route(usagewire.OtherRoute, usagewire.Counts{Allowed: 30, Unavailable: 1, Forwarded: 30}))
}

func BenchmarkIntakeNewMinute(b *testing.B) {
	svc, now := benchService(b)
	ctx := context.Background()
	agent := agentOf(orgA, siteOne, agent1)
	epoch := newEpoch()
	at := now.Truncate(time.Minute).Add(-time.Minute)
	b.ReportAllocs()
	b.ResetTimer()
	for index := range b.N {
		if _, err := svc.Intake(ctx, agent, usagewire.Batch{Minutes: []usagewire.Minute{benchMinute(epoch, uint64(index+1), at)}}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkIntakeRepeatedMinute(b *testing.B) {
	svc, now := benchService(b)
	ctx := context.Background()
	agent := agentOf(orgA, siteOne, agent1)
	batch := usagewire.Batch{Minutes: []usagewire.Minute{benchMinute(newEpoch(), 1, now.Truncate(time.Minute).Add(-time.Minute))}}
	if _, err := svc.Intake(ctx, agent, batch); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if reply, err := svc.Intake(ctx, agent, batch); err != nil || reply.Duplicates != 1 {
			b.Fatal(err)
		}
	}
}

func BenchmarkIntakeAdmission(b *testing.B) {
	doors := newDoors()
	limits := Limits{RequestsPerMinute: 1 << 30, InFlight: 4}
	now := time.Date(2027, 3, 10, 10, 0, 30, 0, time.UTC)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if code := doors.enter(orgA, now, limits); code != "" {
			b.Fatal(code)
		}
		doors.leave(orgA)
	}
}
