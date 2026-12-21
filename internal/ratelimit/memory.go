package ratelimit

import (
	"container/heap"
	"context"
	"hash/maphash"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultCapacity = 1 << 16
	memoryShards    = 16
)

type entry struct {
	key   string
	count int
	reset time.Time
	index int
}

type expiry []*entry

func (e expiry) Len() int           { return len(e) }
func (e expiry) Less(i, j int) bool { return e[i].reset.Before(e[j].reset) }
func (e expiry) Swap(i, j int) {
	e[i], e[j] = e[j], e[i]
	e[i].index, e[j].index = i, j
}

func (e *expiry) Push(item any) {
	added := item.(*entry)
	added.index = len(*e)
	*e = append(*e, added)
}

func (e *expiry) Pop() any {
	old := *e
	last := old[len(old)-1]
	old[len(old)-1] = nil
	*e = old[:len(old)-1]
	return last
}

type memoryShard struct {
	mu      sync.Mutex
	entries map[string]*entry
	order   expiry
}

type Memory struct {
	seed    maphash.Seed
	each    int
	shards  [memoryShards]memoryShard
	evicted atomic.Uint64
}

func NewMemory(capacity int) *Memory {
	if capacity < memoryShards {
		capacity = memoryShards
	}
	m := &Memory{seed: maphash.MakeSeed(), each: capacity / memoryShards}
	for i := range m.shards {
		m.shards[i].entries = map[string]*entry{}
	}
	return m
}

func (m *Memory) Capacity() int {
	return m.each * memoryShards
}

func (m *Memory) Len() int {
	total := 0
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		total += len(s.entries)
		s.mu.Unlock()
	}
	return total
}

func (m *Memory) Evicted() uint64 {
	return m.evicted.Load()
}

func (s *memoryShard) drop(item *entry) {
	heap.Remove(&s.order, item.index)
	delete(s.entries, item.key)
}

func (m *Memory) Take(_ context.Context, key string, rule Rule, now time.Time) (Result, error) {
	s := &m.shards[maphash.String(m.seed, key)%memoryShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.order) > 0 && !s.order[0].reset.After(now) {
		s.drop(s.order[0])
	}
	item := s.entries[key]
	if item != nil && item.reset.Sub(now) > rule.Window {
		s.drop(item)
		item = nil
	}
	if item == nil {
		if len(s.entries) >= m.each {
			s.drop(s.order[0])
			m.evicted.Add(1)
		}
		item = &entry{key: key, reset: now.Add(rule.Window)}
		s.entries[key] = item
		heap.Push(&s.order, item)
	}
	wait := item.reset.Sub(now)
	if item.count >= rule.Limit {
		return Result{Count: item.count, RetryAfter: wait}, nil
	}
	item.count++
	return Result{Allowed: true, Count: item.count, RetryAfter: wait}, nil
}
