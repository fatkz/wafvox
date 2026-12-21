package usage

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func BenchmarkObserve(b *testing.B) {
	forwarded := Observation{Class: Allowed, Forwarded: true, Engine: 40 * time.Microsecond, Total: 3 * ms, Upstream: 2 * ms}
	blocked := Observation{Class: BlockedSecurity, Engine: 60 * time.Microsecond, Total: 90 * time.Microsecond}
	ids := make([]string, 64)
	for i := range ids {
		ids[i] = fmt.Sprintf("route-%02d", i)
	}
	b.Run("forwarded", func(b *testing.B) {
		m := NewMeter()
		o := forwarded
		o.Route = m.Bind("rev-7", ids).Route(ids[0])
		b.ReportAllocs()
		for b.Loop() {
			m.Observe(o)
		}
	})
	b.Run("blocked", func(b *testing.B) {
		m := NewMeter()
		o := blocked
		o.Route = m.Bind("rev-7", ids).Route(ids[0])
		b.ReportAllocs()
		for b.Loop() {
			m.Observe(o)
		}
	})
	b.Run("with route lookup", func(b *testing.B) {
		m := NewMeter()
		m.Bind("rev-7", ids)
		o := forwarded
		b.ReportAllocs()
		for b.Loop() {
			o.Route = m.Table().Route("route-17")
			m.Observe(o)
		}
	})
	b.Run("parallel one route", func(b *testing.B) {
		m := NewMeter()
		o := forwarded
		o.Route = m.Bind("rev-7", ids).Route(ids[0])
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				m.Observe(o)
			}
		})
	})
	b.Run("parallel many routes", func(b *testing.B) {
		m := NewMeter()
		table := m.Bind("rev-7", ids)
		var next atomic.Uint32
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			o := forwarded
			o.Route = table.Route(ids[int(next.Add(1))%len(ids)])
			for pb.Next() {
				m.Observe(o)
			}
		})
	})
	b.Run("while sealing", func(b *testing.B) {
		m := NewMeter()
		o := forwarded
		o.Route = m.Bind("rev-7", ids).Route(ids[0])
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-stop:
					return
				default:
					m.Seal(start)
					time.Sleep(100 * time.Microsecond)
				}
			}
		}()
		b.ReportAllocs()
		for b.Loop() {
			m.Observe(o)
		}
		close(stop)
		<-done
	})
}

func BenchmarkRequestPath(b *testing.B) {
	now := &clock{at: start}
	event := func(route string) Event { return sample(route, start, 1) }
	b.Run("allowed", func(b *testing.B) {
		m := NewMeter()
		m.Bind("rev-7", []string{"search-v1", "orders-v1"})
		q := queue(4096, now.Now, 0, nil)
		source := event("search-v1")
		b.ReportAllocs()
		for b.Loop() {
			route := m.Table().Route("search-v1")
			o := Observation{Route: route, Class: Allowed, Forwarded: true, Engine: 40 * time.Microsecond, Total: 3 * ms, Upstream: 2 * ms}
			m.Observe(o)
			if q.Wants(o) {
				e := source
				q.Offer(route, &e)
			}
		}
	})
	b.Run("blocked event queued", func(b *testing.B) {
		m := NewMeter()
		m.Bind("rev-7", []string{"search-v1", "orders-v1"})
		q := queue(4096, now.Now, 0, nil)
		source := event("search-v1")
		var scratch Event
		b.ReportAllocs()
		for b.Loop() {
			route := m.Table().Route("search-v1")
			o := Observation{Route: route, Class: BlockedSecurity, Engine: 60 * time.Microsecond, Total: 90 * time.Microsecond}
			m.Observe(o)
			if q.Wants(o) {
				e := source
				if !q.Offer(route, &e) {
					b.Fatalf("an offer was refused: %+v", q.counts())
				}
			}
			q.pop(&scratch)
		}
	})
	b.Run("blocked queue full", func(b *testing.B) {
		m := NewMeter()
		m.Bind("rev-7", []string{"search-v1", "orders-v1"})
		q := queue(64, now.Now, 0, nil)
		source := event("search-v1")
		flood(q, m.Table().Route("search-v1"), "search-v1", start, 64)
		b.ReportAllocs()
		for b.Loop() {
			route := m.Table().Route("search-v1")
			o := Observation{Route: route, Class: BlockedSecurity, Engine: 60 * time.Microsecond, Total: 90 * time.Microsecond}
			m.Observe(o)
			if q.Wants(o) {
				e := source
				q.Offer(route, &e)
			}
		}
	})
	b.Run("blocked queue full parallel", func(b *testing.B) {
		m := NewMeter()
		ids := make([]string, 16)
		for i := range ids {
			ids[i] = fmt.Sprintf("route-%02d", i)
		}
		table := m.Bind("rev-7", ids)
		q := queue(64, now.Now, 0, nil)
		for _, id := range ids {
			flood(q, table.Route(id), id, start, 64)
		}
		var next atomic.Uint32
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			id := ids[int(next.Add(1))%len(ids)]
			source := event(id)
			for pb.Next() {
				route := m.Table().Route(id)
				o := Observation{Route: route, Class: BlockedSecurity, Engine: 60 * time.Microsecond, Total: 90 * time.Microsecond}
				m.Observe(o)
				if q.Wants(o) {
					e := source
					q.Offer(route, &e)
				}
			}
		})
	})
}

func BenchmarkDecision(b *testing.B) {
	m := NewMeter()
	b.ReportAllocs()
	for b.Loop() {
		m.Decision()
	}
}

func BenchmarkWants(b *testing.B) {
	now := &clock{at: start}
	b.Run("blocked", func(b *testing.B) {
		q := queue(4096, now.Now, 0, nil)
		o := Observation{Class: BlockedSecurity}
		b.ReportAllocs()
		for b.Loop() {
			q.Wants(o)
		}
	})
	b.Run("allowed share off", func(b *testing.B) {
		q := queue(4096, now.Now, 0, nil)
		o := Observation{Class: Allowed, Forwarded: true}
		b.ReportAllocs()
		for b.Loop() {
			q.Wants(o)
		}
	})
}

func BenchmarkOffer(b *testing.B) {
	now := &clock{at: start}
	m := NewMeter()
	route := m.Bind("rev-7", []string{"search-v1"}).Route("search-v1")
	e := sample("search-v1", start, 1)
	b.Run("accepted", func(b *testing.B) {
		q := queue(4096, now.Now, 0, nil)
		var scratch Event
		b.ReportAllocs()
		for b.Loop() {
			if !q.Offer(route, &e) {
				b.Fatalf("an offer was refused: %+v", q.counts())
			}
			q.pop(&scratch)
		}
	})
	b.Run("refused full", func(b *testing.B) {
		q := queue(64, now.Now, 0, nil)
		flood(q, route, "search-v1", start, 64)
		flood(q, nil, "other", start, 64)
		b.ReportAllocs()
		for b.Loop() {
			q.Offer(route, &e)
		}
	})
	b.Run("refused parallel", func(b *testing.B) {
		q := queue(64, now.Now, 0, nil)
		flood(q, route, "search-v1", start, 64)
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				q.Offer(route, &e)
			}
		})
	})
}
