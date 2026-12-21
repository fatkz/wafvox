package feed

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"wafcore/internal/waf"
)

type memoryKey struct {
	space Space
	feed  string
}

type memoryEntry struct {
	marker string
	since  int64
}

type memoryFeed struct {
	version   int64
	published time.Time
	entries   map[netip.Addr]memoryEntry
	gone      map[netip.Addr]int64
	fetches   map[string]waf.FeedFetch
}

type MemoryStore struct {
	mu    sync.Mutex
	feeds map[memoryKey]*memoryFeed
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{feeds: map[memoryKey]*memoryFeed{}}
}

func (s *MemoryStore) open(space Space, feedID string, now time.Time) *memoryFeed {
	key := memoryKey{space: space, feed: feedID}
	item := s.feeds[key]
	if item == nil {
		item = &memoryFeed{published: now, entries: map[netip.Addr]memoryEntry{}, gone: map[netip.Addr]int64{}, fetches: map[string]waf.FeedFetch{}}
		s.feeds[key] = item
	}
	return item
}

func (s *MemoryStore) Create(_ context.Context, space Space, feedID string, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item := s.open(space, feedID, now)
	if item.version == 0 {
		item.version = 1
	}
	return item.version, nil
}

func (s *MemoryStore) Put(_ context.Context, space Space, feedID string, ip netip.Addr, marker string, now time.Time, limit int) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item := s.feeds[memoryKey{space: space, feed: feedID}]
	if item != nil {
		if _, ok := item.entries[ip]; ok {
			return item.version, nil
		}
		if len(item.entries) >= limit {
			return 0, ErrFull
		}
	} else if limit < 1 {
		return 0, ErrFull
	}
	item = s.open(space, feedID, now)
	item.version++
	item.published = now
	item.entries[ip] = memoryEntry{marker: marker, since: item.version}
	delete(item.gone, ip)
	return item.version, nil
}

func (s *MemoryStore) Drop(_ context.Context, space Space, feedID string, ip netip.Addr, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item := s.feeds[memoryKey{space: space, feed: feedID}]
	if item == nil {
		return 0, nil
	}
	if _, ok := item.entries[ip]; !ok {
		return item.version, nil
	}
	delete(item.entries, ip)
	item.version++
	item.published = now
	item.gone[ip] = item.version
	if len(item.gone) > Tombstones {
		oldest, floor := netip.Addr{}, item.version
		for addr, version := range item.gone {
			if version < floor {
				oldest, floor = addr, version
			}
		}
		delete(item.gone, oldest)
	}
	return item.version, nil
}

func (s *MemoryStore) Snapshot(_ context.Context, space Space, feedID string) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item := s.feeds[memoryKey{space: space, feed: feedID}]
	if item == nil {
		return Snapshot{}, nil
	}
	out := Snapshot{Version: item.version, PublishedAt: item.published, Entries: make([]waf.FeedEntry, 0, len(item.entries))}
	for ip, entry := range item.entries {
		out.Entries = append(out.Entries, waf.FeedEntry{IP: ip, Marker: entry.marker, Since: entry.since})
	}
	return out, nil
}

func (s *MemoryStore) Gone(_ context.Context, space Space, feedID string, ip netip.Addr) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item := s.feeds[memoryKey{space: space, feed: feedID}]
	if item == nil {
		return 0, nil
	}
	return item.gone[ip], nil
}

func (s *MemoryStore) Fetched(_ context.Context, space Space, feedID string, fetch waf.FeedFetch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	item := s.feeds[memoryKey{space: space, feed: feedID}]
	if item == nil {
		return nil
	}
	if last, ok := item.fetches[fetch.Device]; ok && last.At.After(fetch.At) {
		return nil
	}
	item.fetches[fetch.Device] = fetch
	return nil
}

func (s *MemoryStore) Fetches(_ context.Context, space Space, feedID string) ([]waf.FeedFetch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item := s.feeds[memoryKey{space: space, feed: feedID}]
	if item == nil {
		return nil, nil
	}
	out := make([]waf.FeedFetch, 0, len(item.fetches))
	for _, fetch := range item.fetches {
		out = append(out, fetch)
	}
	slices.SortFunc(out, func(a, b waf.FeedFetch) int { return cmp.Compare(a.Device, b.Device) })
	return out, nil
}
