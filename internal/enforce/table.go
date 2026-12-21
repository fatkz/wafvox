package enforce

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type tableKey struct{ host, method, route, subject string }

type Table struct {
	items    []Restriction
	sessions map[tableKey][]int
	ips      map[tableKey][]int
}

func NewTable(items []Restriction) *Table {
	t := &Table{items: make([]Restriction, 0, len(items)), sessions: map[tableKey][]int{}, ips: map[tableKey][]int{}}
	for _, item := range items {
		if item.State != StateActive || item.Subject == "" {
			continue
		}
		var index map[tableKey][]int
		switch item.Kind {
		case KindSession:
			index = t.sessions
		case KindIP:
			index = t.ips
		default:
			continue
		}
		key := tableKey{strings.ToLower(item.Host), item.Method, item.Route, item.Subject}
		index[key] = append(index[key], len(t.items))
		t.items = append(t.items, item)
	}
	return t
}

func (t *Table) find(index map[tableKey][]int, key tableKey, at time.Time) int {
	for _, i := range index[key] {
		if item := &t.items[i]; !at.Before(item.StartsAt) && at.Before(item.ExpiresAt) {
			return i
		}
	}
	return -1
}

func (t *Table) Match(host, method, route, session, ip string, at time.Time) (Restriction, bool) {
	if t == nil || len(t.items) == 0 {
		return Restriction{}, false
	}
	if session != "" && len(t.sessions) > 0 {
		if i := t.find(t.sessions, tableKey{host, method, route, session}, at); i >= 0 {
			return t.items[i], true
		}
	}
	if ip != "" && len(t.ips) > 0 {
		if i := t.find(t.ips, tableKey{host, method, route, ip}, at); i >= 0 {
			return t.items[i], true
		}
	}
	return Restriction{}, false
}

type Cache struct {
	mu     sync.Mutex
	table  atomic.Pointer[Table]
	spread spread
}

func NewCache() *Cache {
	c := &Cache{spread: newSpread()}
	c.table.Store(NewTable(nil))
	return c
}

func (c *Cache) Load() *Table {
	return c.table.Load()
}

func (c *Cache) Replace(items []Restriction) {
	c.mu.Lock()
	next := NewTable(items)
	c.spread.apply(c.table.Load(), next, true)
	c.table.Store(next)
	c.mu.Unlock()
}

func (c *Cache) rebuild(id string, add *Restriction) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var old []Restriction
	if table := c.table.Load(); table != nil {
		old = table.items
	}
	next := make([]Restriction, 0, len(old)+1)
	for _, item := range old {
		if item.ID != id {
			next = append(next, item)
		}
	}
	if add != nil {
		next = append(next, *add)
	}
	table := NewTable(next)
	c.spread.apply(c.table.Load(), table, false)
	c.table.Store(table)
}

func (c *Cache) Add(item Restriction) {
	c.rebuild(item.ID, &item)
}

func (c *Cache) Remove(id string) {
	c.rebuild(id, nil)
}

func (c *Cache) refresh(ctx context.Context, engine *Engine, tenant, environment string, now func() time.Time) {
	items, err := engine.Active(ctx, tenant, environment)
	if err != nil {
		return
	}
	if now != nil {
		at := now()
		live := items[:0]
		for _, item := range items {
			if at.Before(item.ExpiresAt) {
				live = append(live, item)
			}
		}
		items = live
	}
	c.Replace(items)
}

func (c *Cache) Run(ctx context.Context, engine *Engine, tenant, environment string, every time.Duration, now func() time.Time) {
	if every <= 0 {
		every = time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	c.follow(engine)
	changes, _ := engine.Changes(ctx, tenant, environment)
	for {
		c.refresh(ctx, engine, tenant, environment, now)
		c.resolve(ctx, engine, tenant, environment)
		select {
		case <-ctx.Done():
			return
		case _, ok := <-changes:
			if ok {
				continue
			}
			changes = nil
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			changes, _ = engine.Changes(ctx, tenant, environment)
		case <-ticker.C:
			if changes == nil {
				changes, _ = engine.Changes(ctx, tenant, environment)
			}
		}
	}
}
