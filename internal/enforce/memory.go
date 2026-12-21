package enforce

import (
	"context"
	"sort"
	"sync"
	"time"
)

const sweepFloor = 1024

type spaceKey struct{ tenant, environment string }

type counterKey struct{ kind, host, method, route, family, severity, subject string }

type slotKey struct{ kind, host, method, route, subject string }

type counter struct {
	scores   []int64
	head     int
	sessions map[string]int64
}

func above(scores []int64, cut int64) int {
	if len(scores) == 0 || scores[0] > cut {
		return 0
	}
	return sort.Search(len(scores), func(i int) bool { return scores[i] > cut })
}

func (c *counter) add(at int64) {
	live := c.scores[c.head:]
	if n := len(live); n == 0 || live[n-1] <= at {
		c.scores = append(c.scores, at)
		return
	}
	i := c.head + above(live, at)
	c.scores = append(c.scores, 0)
	copy(c.scores[i+1:], c.scores[i:])
	c.scores[i] = at
}

func (c *counter) touch(session string, at int64) {
	if c.sessions == nil {
		c.sessions = map[string]int64{}
	}
	if last, ok := c.sessions[session]; !ok || at > last {
		c.sessions[session] = at
	}
}

func (c *counter) trim(cut int64) {
	c.head += above(c.scores[c.head:], cut)
	if c.head >= 64 && c.head*2 >= len(c.scores) {
		c.compact(cut)
	}
}

func (c *counter) compact(cut int64) {
	c.scores = append(c.scores[:0], c.scores[c.head:]...)
	c.head = 0
	for session, last := range c.sessions {
		if last <= cut {
			delete(c.sessions, session)
		}
	}
}

func (c *counter) after(cut int64) int {
	if c == nil {
		return 0
	}
	live := c.scores[c.head:]
	return len(live) - above(live, cut)
}

func (c *counter) spread(cut int64) int {
	n := 0
	for _, last := range c.sessions {
		if last > cut {
			n++
		}
	}
	return n
}

type incident struct {
	id     string
	opened int64
	last   int64
	events int
	review bool
}

type space struct {
	events    map[string]int64
	requests  map[string]int64
	counters  map[counterKey]*counter
	incidents map[counterKey]*incident
	slots     map[slotKey]string
	floors    map[slotKey]int64
	records   map[string]*Restriction
	jobs      []Job
	subs      map[chan struct{}]struct{}
	retention int64
	ops       int
	due       int
}

type MemoryStore struct {
	mu     sync.Mutex
	spaces map[spaceKey]*space
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{spaces: map[spaceKey]*space{}}
}

func (m *MemoryStore) space(tenant, environment string) *space {
	key := spaceKey{tenant, environment}
	sp := m.spaces[key]
	if sp == nil {
		sp = &space{
			events: map[string]int64{}, requests: map[string]int64{}, counters: map[counterKey]*counter{},
			incidents: map[counterKey]*incident{}, slots: map[slotKey]string{}, floors: map[slotKey]int64{},
			records: map[string]*Restriction{}, subs: map[chan struct{}]struct{}{},
		}
		m.spaces[key] = sp
	}
	return sp
}

func (sp *space) counter(key counterKey) *counter {
	c := sp.counters[key]
	if c == nil {
		c = &counter{}
		sp.counters[key] = c
	}
	return c
}

func (sp *space) current(key slotKey, now int64) *Restriction {
	item := sp.records[sp.slots[key]]
	if item == nil || item.State != StateActive || now >= item.ExpiresAt.UnixMilli() {
		return nil
	}
	return item
}

func (sp *space) floored(key slotKey, cut int64) int64 {
	if floor, ok := sp.floors[key]; ok && floor > cut {
		return floor
	}
	return cut
}

func (sp *space) notify() {
	for ch := range sp.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (sp *space) sweep(now int64) {
	day := DedupeWindow.Milliseconds()
	for id, seen := range sp.events {
		if now-seen >= day {
			delete(sp.events, id)
		}
	}
	for id, seen := range sp.requests {
		if now-seen >= day {
			delete(sp.requests, id)
		}
	}
	for key, c := range sp.counters {
		cut := now - sp.retention
		c.head += above(c.scores[c.head:], cut)
		c.compact(cut)
		if len(c.scores) == 0 {
			delete(sp.counters, key)
		}
	}
	keep := HistoryRetention.Milliseconds()
	for key, inc := range sp.incidents {
		if now-inc.last >= keep {
			delete(sp.incidents, key)
		}
	}
	for key, floor := range sp.floors {
		if now-floor >= keep {
			delete(sp.floors, key)
		}
	}
	for id, item := range sp.records {
		if now-item.ExpiresAt.UnixMilli() >= keep {
			delete(sp.records, id)
		}
	}
	for key, id := range sp.slots {
		if sp.records[id] == nil {
			delete(sp.slots, key)
		}
	}
	kept := sp.jobs[:0]
	for _, job := range sp.jobs {
		if now-job.CreatedAt.UnixMilli() < keep {
			kept = append(kept, job)
		}
	}
	clear(sp.jobs[len(kept):])
	sp.jobs = kept
}

func (m *MemoryStore) Observe(_ context.Context, in Observation) (Outcome, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	event := in.Event
	sp := m.space(event.Tenant, event.Environment)
	now, at := in.Now.UnixMilli(), event.At.UnixMilli()
	day := DedupeWindow.Milliseconds()
	if seen, ok := sp.events[event.EventID]; ok && now-seen < day {
		return Outcome{Excluded: ExcludedDuplicateEvent}, nil
	}
	if seen, ok := sp.requests[event.RequestID]; ok && now-seen < day {
		return Outcome{Excluded: ExcludedDuplicateDecision}, nil
	}
	sp.events[event.EventID] = now
	sp.requests[event.RequestID] = now
	sp.retention = max(sp.retention, in.Limits.retention().Milliseconds())
	if sp.ops++; sp.ops >= sp.due {
		sp.sweep(now)
		sp.due = sp.ops + max(sweepFloor, len(sp.events)+len(sp.requests))
	}
	limits := in.Limits
	trim := now - limits.retention().Milliseconds()
	blockCut, alertCut := now-limits.BlockWindow.Milliseconds(), now-limits.AlertWindow.Milliseconds()
	scopeKey := counterKey{host: event.Host, method: event.Method, route: event.Route, family: event.Family, severity: event.Severity}
	sessionSlot := slotKey{KindSession, event.Host, event.Method, event.Route, event.Session}
	ipSlot := slotKey{KindIP, event.Host, event.Method, event.Route, event.IP}
	var sessions, addresses *counter
	sessionHits, ipHits, ipCut := 0, 0, blockCut
	if event.Session != "" {
		key := scopeKey
		key.kind, key.subject = KindSession, event.Session
		sessions = sp.counter(key)
		sessions.trim(trim)
		sessions.add(at)
		sessionHits = sessions.after(sp.floored(sessionSlot, blockCut))
	}
	if event.IPVerified {
		key := scopeKey
		key.kind, key.subject = KindIP, event.IP
		addresses = sp.counter(key)
		addresses.trim(trim)
		addresses.add(at)
		if event.Session != "" {
			addresses.touch(event.Session, at)
		}
		ipCut = sp.floored(ipSlot, blockCut)
		ipHits = addresses.after(ipCut)
	}
	out := Outcome{SessionCount: sessions.after(blockCut), IPCount: addresses.after(blockCut)}
	alerts := max(sessions.after(alertCut), addresses.after(alertCut))
	sessionHit := sessions != nil && sessionHits >= limits.BlockCount
	ipHit := addresses != nil && ipHits >= limits.BlockCount

	incidentKey := scopeKey
	incidentKey.kind, incidentKey.subject = KindSession, event.Session
	if event.IPVerified {
		incidentKey.kind, incidentKey.subject = KindIP, event.IP
	}
	inc := sp.incidents[incidentKey]
	opened := false
	switch {
	case inc != nil && now-inc.last < IncidentHold.Milliseconds():
		inc.events++
		inc.last = max(inc.last, now)
	case alerts >= limits.AlertCount || sessionHit || ipHit:
		inc = &incident{id: in.IncidentID, opened: now, last: now, events: max(alerts, 1)}
		sp.incidents[incidentKey] = inc
		opened = true
	default:
		inc = nil
	}
	create := func(key slotKey, id string) *Restriction {
		item := &Restriction{
			ID: id, Kind: key.kind, Subject: key.subject, Tenant: event.Tenant, Environment: event.Environment,
			Host: event.Host, Method: event.Method, Route: event.Route, Family: event.Family, Severity: event.Severity,
			IncidentID: inc.id, StartsAt: in.Now, ExpiresAt: in.Now.Add(limits.Duration), State: StateActive,
		}
		sp.records[id] = item
		sp.slots[key] = id
		out.Created = append(out.Created, *item)
		return item
	}
	var sessionItem, ipItem *Restriction
	if sessions != nil {
		sessionItem = sp.current(sessionSlot, now)
		if sessionItem == nil && sessionHit {
			sessionItem = create(sessionSlot, in.SessionRestrictionID)
		}
	}
	if addresses != nil {
		ipItem = sp.current(ipSlot, now)
		if ipHit && in.Guarded && ipItem == nil {
			ipItem = create(ipSlot, in.IPRestrictionID)
			for i, target := range in.Targets[:min(len(in.Targets), len(in.JobIDs))] {
				job := Job{ID: in.JobIDs[i], RestrictionID: ipItem.ID, Target: target, Kind: JobAdd, CreatedAt: in.Now}
				sp.jobs = append(sp.jobs, job)
				out.Jobs = append(out.Jobs, job)
			}
		}
		if ipHit && !in.Guarded && sessionItem == nil && !inc.review && addresses.spread(ipCut) >= 2 {
			inc.review = true
			out.Review = true
		}
	}
	if inc != nil {
		out.Alert = &Incident{ID: inc.id, Opened: opened, OpenedAt: time.UnixMilli(inc.opened).UTC(), Events: inc.events, Review: inc.review}
	}
	if sessionItem != nil {
		out.Active = append(out.Active, *sessionItem)
	}
	if ipItem != nil {
		out.Active = append(out.Active, *ipItem)
	}
	if len(out.Created) > 0 {
		sp.notify()
	}
	return out, nil
}

func (m *MemoryStore) Counts(_ context.Context, scope Scope, session, ip string, since time.Time) (int, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.spaces[spaceKey{scope.Tenant, scope.Environment}]
	if sp == nil {
		return 0, 0, nil
	}
	cut := since.UnixMilli()
	key := counterKey{host: scope.Host, method: scope.Method, route: scope.Route, family: scope.Family, severity: scope.Severity}
	ipCount, sessionCount := 0, 0
	if ip != "" {
		key.kind, key.subject = KindIP, ip
		ipCount = sp.counters[key].after(cut)
	}
	if session != "" {
		key.kind, key.subject = KindSession, session
		sessionCount = sp.counters[key].after(cut)
	}
	return ipCount, sessionCount, nil
}

func (m *MemoryStore) Active(_ context.Context, tenant, environment string, now time.Time) ([]Restriction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.spaces[spaceKey{tenant, environment}]
	if sp == nil {
		return nil, nil
	}
	var out []Restriction
	for _, item := range sp.records {
		if item.State == StateActive && now.Before(item.ExpiresAt) {
			out = append(out, *item)
		}
	}
	newest(out)
	return out, nil
}

func (m *MemoryStore) Restrictions(_ context.Context, tenant, environment string, now time.Time, limit int) ([]Restriction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.spaces[spaceKey{tenant, environment}]
	if sp == nil {
		return nil, nil
	}
	cut := now.Add(-HistoryRetention)
	var out []Restriction
	for _, item := range sp.records {
		if item.ExpiresAt.After(cut) {
			out = append(out, *item)
		}
	}
	newest(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) Revoke(_ context.Context, tenant, environment, id, reason, actor string, now time.Time) (Restriction, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.spaces[spaceKey{tenant, environment}]
	if sp == nil {
		return Restriction{}, false, nil
	}
	item := sp.records[id]
	if item == nil {
		return Restriction{}, false, nil
	}
	if item.State != StateActive || !now.Before(item.ExpiresAt) {
		return *item, false, nil
	}
	at := now
	item.State, item.RevokedAt, item.RevokedBy, item.Reason = StateRevoked, &at, actor, reason
	key := slotKey{item.Kind, item.Host, item.Method, item.Route, item.Subject}
	if sp.slots[key] == id {
		delete(sp.slots, key)
	}
	if floor, ok := sp.floors[key]; !ok || now.UnixMilli() > floor {
		sp.floors[key] = now.UnixMilli()
	}
	sp.notify()
	return *item, true, nil
}

func (m *MemoryStore) Impose(_ context.Context, item Restriction, now time.Time) (Restriction, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.space(item.Tenant, item.Environment)
	if known := sp.records[item.ID]; known != nil {
		return *known, false, nil
	}
	if !item.ExpiresAt.After(now) {
		return Restriction{}, false, nil
	}
	key := slotKey{item.Kind, item.Host, item.Method, item.Route, item.Subject}
	if held := sp.current(key, now.UnixMilli()); held != nil {
		return *held, false, nil
	}
	record := item
	sp.records[item.ID] = &record
	sp.slots[key] = item.ID
	sp.notify()
	return item, true, nil
}

func (m *MemoryStore) Jobs(_ context.Context, tenant, environment string, now time.Time, limit int) ([]Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.spaces[spaceKey{tenant, environment}]
	if sp == nil {
		return nil, nil
	}
	cut := now.Add(-HistoryRetention)
	var out []Job
	for _, job := range sp.jobs {
		if job.CreatedAt.After(cut) {
			out = append(out, job)
		}
	}
	newestJobs(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) Changes(ctx context.Context, tenant, environment string) (<-chan struct{}, error) {
	ch := make(chan struct{}, 1)
	m.mu.Lock()
	sp := m.space(tenant, environment)
	sp.subs[ch] = struct{}{}
	m.mu.Unlock()
	go func() {
		<-ctx.Done()
		m.mu.Lock()
		delete(sp.subs, ch)
		close(ch)
		m.mu.Unlock()
	}()
	return ch, nil
}
