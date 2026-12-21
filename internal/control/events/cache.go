package events

import (
	"sync"
	"time"
)

type cacheKey struct {
	org         string
	environment string
	window      string
}

type cacheEntry struct {
	value   summaryView
	expires time.Time
}

type Cache struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	entries map[cacheKey]cacheEntry
}

func NewCache(ttl time.Duration, maxEntries int) *Cache {
	if maxEntries < 1 {
		maxEntries = 1
	}
	return &Cache{ttl: ttl, max: maxEntries, entries: map[cacheKey]cacheEntry{}}
}

func (c *Cache) get(key cacheKey, now time.Time) (summaryView, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return summaryView{}, false
	}
	if !now.Before(entry.expires) || now.Before(entry.expires.Add(-c.ttl)) {
		delete(c.entries, key)
		return summaryView{}, false
	}
	return entry.value, true
}

func (c *Cache) put(key cacheKey, value summaryView, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[key]; !ok && len(c.entries) >= c.max {
		for k, entry := range c.entries {
			if !now.Before(entry.expires) {
				delete(c.entries, k)
			}
		}
		for len(c.entries) >= c.max {
			var oldest cacheKey
			var at time.Time
			first := true
			for k, entry := range c.entries {
				if first || entry.expires.Before(at) {
					oldest, at, first = k, entry.expires, false
				}
			}
			delete(c.entries, oldest)
		}
	}
	c.entries[key] = cacheEntry{value: value, expires: now.Add(c.ttl)}
}
