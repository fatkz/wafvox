package enforce

import (
	"context"
	"io"
	"sync"
	"time"

	"wafcore/internal/telemetry"
)

const (
	PropagationRestrictionMetric = "waf_enforcement_restriction_propagation_seconds"
	PropagationRevocationMetric  = "waf_enforcement_revocation_propagation_seconds"

	propagationPending = 256
	propagationSlack   = 64
	claimSweep         = time.Minute
)

const (
	claimMade = iota
	claimLifted
)

var PropagationBounds = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1, 1.5, 2, 2.5, 5, 10, 30, 60}

type claims struct {
	mu    sync.Mutex
	sets  [2]map[string]int64
	sweep int64
}

func (c *claims) hold(kind int, now, until time.Time, ids ...string) bool {
	at, end := now.UnixMilli(), until.UnixMilli()
	c.mu.Lock()
	defer c.mu.Unlock()
	if at >= c.sweep {
		for _, set := range c.sets {
			for id, expires := range set {
				if expires <= at {
					delete(set, id)
				}
			}
		}
		c.sweep = at + claimSweep.Milliseconds()
	}
	set := c.sets[kind]
	if set == nil {
		set = map[string]int64{}
		c.sets[kind] = set
	}
	fresh := false
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, held := set[id]; !held {
			set[id] = end
			fresh = true
		}
	}
	return fresh
}

func (c *claims) keep(kind int, created []Restriction, ids ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range ids {
		if id == "" {
			continue
		}
		kept := false
		for i := range created {
			if created[i].ID == id {
				kept = true
				break
			}
		}
		if !kept {
			delete(c.sets[kind], id)
		}
	}
}

func (c *claims) finish(kind int, id string, fresh, keep bool, until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case keep && c.sets[kind] != nil:
		c.sets[kind][id] = until.UnixMilli()
	case fresh:
		delete(c.sets[kind], id)
	}
}

func (c *claims) has(kind int, id string) bool {
	c.mu.Lock()
	_, held := c.sets[kind][id]
	c.mu.Unlock()
	return held
}

type sighting struct {
	expires int64
	round   uint64
	lifted  bool
}

type lift struct {
	id string
	at time.Time
}

type spread struct {
	source      *Engine
	primed      bool
	round       uint64
	seen        map[string]sighting
	pending     []lift
	restriction *telemetry.Histogram
	revocation  *telemetry.Histogram
}

func newSpread() spread {
	return spread{restriction: telemetry.NewHistogram(PropagationBounds), revocation: telemetry.NewHistogram(PropagationBounds)}
}

func (s *spread) adopt(table *Table) {
	s.pending = nil
	if table == nil {
		s.seen = map[string]sighting{}
		return
	}
	s.seen = make(map[string]sighting, len(table.items))
	for i := range table.items {
		s.seen[table.items[i].ID] = sighting{expires: table.items[i].ExpiresAt.UnixMilli()}
	}
}

func sameItems(old, next *Table) bool {
	if old == nil || len(old.items) != len(next.items) {
		return false
	}
	for i := range old.items {
		if old.items[i].ID != next.items[i].ID {
			return false
		}
	}
	return true
}

func (s *spread) apply(old, next *Table, full bool) {
	if full && !s.primed {
		s.primed = true
		if s.source != nil {
			s.adopt(next)
		}
		return
	}
	if s.source == nil || !s.primed || sameItems(old, next) {
		return
	}
	now := s.source.now().UTC()
	at := now.UnixMilli()
	s.round++
	for i := range next.items {
		item := &next.items[i]
		known, applied := s.seen[item.ID]
		if !applied {
			known.expires = item.ExpiresAt.UnixMilli()
			if !s.source.own.has(claimMade, item.ID) {
				s.restriction.Observe(now.Sub(item.StartsAt))
			}
		}
		known.round = s.round
		s.seen[item.ID] = known
	}
	if old != nil {
		for i := range old.items {
			id := old.items[i].ID
			known, applied := s.seen[id]
			if !applied || known.round == s.round || known.lifted || at >= known.expires {
				continue
			}
			known.lifted = true
			s.seen[id] = known
			if !s.source.own.has(claimLifted, id) && len(s.pending) < propagationPending {
				s.pending = append(s.pending, lift{id: id, at: now})
			}
		}
	}
	if len(s.seen) > 2*len(next.items)+propagationSlack {
		for id, known := range s.seen {
			if known.expires <= at {
				delete(s.seen, id)
			}
		}
	}
}

func (c *Cache) follow(engine *Engine) {
	c.mu.Lock()
	c.spread.source = engine
	if c.spread.primed {
		c.spread.adopt(c.table.Load())
	}
	c.mu.Unlock()
}

func (c *Cache) resolve(ctx context.Context, engine *Engine, tenant, environment string) {
	c.mu.Lock()
	waiting := c.spread.pending
	c.spread.pending = nil
	c.mu.Unlock()
	if len(waiting) == 0 {
		return
	}
	ids := make([]string, len(waiting))
	for i := range waiting {
		ids[i] = waiting[i].id
	}
	items, err := engine.store.Find(ctx, tenant, environment, ids)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.spread.pending = append(waiting, c.spread.pending...)
		if len(c.spread.pending) > propagationPending {
			c.spread.pending = c.spread.pending[:propagationPending]
		}
		return
	}
	for _, wait := range waiting {
		var revoked *time.Time
		for i := range items {
			if items[i].ID == wait.id && items[i].State == StateRevoked {
				revoked = items[i].RevokedAt
				break
			}
		}
		if revoked != nil {
			c.spread.revocation.Observe(wait.at.Sub(*revoked))
			continue
		}
		if known, applied := c.spread.seen[wait.id]; applied {
			known.lifted = false
			c.spread.seen[wait.id] = known
		}
	}
}

func (c *Cache) WriteMetrics(w io.Writer) {
	if c.spread.restriction == nil || c.spread.revocation == nil {
		return
	}
	c.spread.restriction.Snapshot().WritePrometheus(w, PropagationRestrictionMetric, "")
	c.spread.revocation.Snapshot().WritePrometheus(w, PropagationRevocationMetric, "")
}

func (m *MemoryStore) Find(_ context.Context, tenant, environment string, ids []string) ([]Restriction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.spaces[spaceKey{tenant, environment}]
	if sp == nil {
		return nil, nil
	}
	out := make([]Restriction, 0, len(ids))
	for _, id := range ids {
		if item := sp.records[id]; item != nil {
			out = append(out, *item)
		}
	}
	return out, nil
}

func (s *RedisStore) Find(ctx context.Context, tenant, environment string, ids []string) ([]Restriction, error) {
	return s.load(ctx, tenant, environment, ids)
}
