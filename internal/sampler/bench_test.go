package sampler

import (
	"testing"
	"time"

	"wafcore/internal/aisample"
)

func BenchmarkWants(b *testing.B) {
	r := build(b, settings(1_000, 500_000), nil)
	if !r.Active() {
		b.Fatalf("sampling did not start active")
	}
	b.Run("allowed", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			r.Wants("allow", "allow", "policy")
		}
	})
	b.Run("security block", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			r.Wants("block", "block", "security")
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				r.Wants("allow", "block", "validation")
			}
		})
	})
	off := build(b, aisample.Sampling{}, nil)
	b.Run("off", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			off.Wants("allow", "allow", "policy")
		}
	})
}

func BenchmarkOffer(b *testing.B) {
	c := Candidate{
		RouteID: "orders-v2", PolicyVersion: "rev-7", Method: "POST", Route: "/orders/{id}", BodyKind: "json", BodyBytes: 420,
		Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "POLICY_OK",
		Params: []Param{
			{Name: "id", Location: "path", Type: "integer", Value: "90210"},
			{Name: "expand", Location: "query", Type: "boolean", Value: "true"},
			{Name: "note", Location: "body", Type: "string", Review: true, Value: "leave the parcel behind the green gate, ring twice"},
			{Name: "title", Location: "body", Type: "string", Review: true, Value: "Garden chairs"},
			{Name: "amount", Location: "body", Type: "number", Value: "19.99"},
			{Name: "comment", Location: "body", Type: "string", Review: true, Value: "thanks"},
		},
	}
	b.Run("accepted", func(b *testing.B) {
		limits := settings(1_000_000, 0)
		limits.Queue = aisample.MaxQueue
		r := build(b, limits, nil)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			r.clock.Advance(time.Second)
			if !r.Offer(c, aisample.TriggerRandom) {
				b.Fatalf("offer %d was refused: %+v", i, r.Stats())
			}
			if i%1024 == 1023 {
				b.StopTimer()
				r.Configure(aisample.Sampling{})
				r.Configure(limits)
				b.StartTimer()
			}
		}
	})
	b.Run("queue full", func(b *testing.B) {
		limits := settings(1_000_000, 0)
		limits.Queue = 1
		r := build(b, limits, nil)
		r.Offer(c, aisample.TriggerRandom)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			r.Offer(c, aisample.TriggerRandom)
		}
	})
	b.Run("rate limited", func(b *testing.B) {
		limits := settings(1_000_000, 0)
		limits.PerMinute, limits.Queue = 1, aisample.MaxQueue
		r := build(b, limits, nil)
		r.Offer(c, aisample.TriggerRandom)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			r.Offer(c, aisample.TriggerRandom)
		}
	})
	b.Run("off", func(b *testing.B) {
		r := build(b, aisample.Sampling{}, nil)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			r.Offer(c, aisample.TriggerRandom)
		}
	})
}
