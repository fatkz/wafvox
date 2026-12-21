package decisionapi

import (
	"context"
	"sync"
	"time"
)

type timed struct {
	fingerprint string
	payload     []byte
	receipt     string
	action      string
	expires     time.Time
}

type MemoryStore struct {
	mu       sync.Mutex
	now      func() time.Time
	limit    int
	requests map[string]timed
	records  map[string]timed
	events   map[string]timed
	applied  map[string]timed
	ops      map[string]timed
	actions  map[string]Action
	revoking map[string]bool
	queue    map[Scope][]queued
}

func NewMemoryStore(now func() time.Time) *MemoryStore {
	if now == nil {
		now = time.Now
	}
	return &MemoryStore{
		now: now, limit: QueueLimit,
		requests: map[string]timed{}, records: map[string]timed{}, events: map[string]timed{}, applied: map[string]timed{},
		ops: map[string]timed{}, actions: map[string]Action{}, revoking: map[string]bool{}, queue: map[Scope][]queued{},
	}
}

func (m *MemoryStore) SetQueueLimit(limit int) {
	m.mu.Lock()
	m.limit = limit
	m.mu.Unlock()
}

type queued struct {
	at    time.Time
	entry []byte
}

func key(scope Scope, id string) string {
	return scope.Tenant + "\x00" + scope.Environment + "\x00" + id
}

func live(table map[string]timed, k string, now time.Time) (timed, bool) {
	item, ok := table[k]
	if !ok {
		return timed{}, false
	}
	if !item.expires.After(now) {
		delete(table, k)
		return timed{}, false
	}
	return item, true
}

func (m *MemoryStore) Reserve(_ context.Context, scope Scope, requestID, fingerprint string, payload, record []byte, decisionID string) (Reservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	k := key(scope, requestID)
	if item, ok := live(m.requests, k, now); ok {
		return Reservation{Fingerprint: item.fingerprint, Payload: item.payload}, nil
	}
	m.requests[k] = timed{fingerprint: fingerprint, payload: payload, expires: now.Add(ReplayTTL)}
	m.records[key(scope, decisionID)] = timed{payload: record, expires: now.Add(RecordTTL)}
	return Reservation{Won: true, Fingerprint: fingerprint, Payload: payload}, nil
}

func (m *MemoryStore) Replay(_ context.Context, scope Scope, requestID string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := live(m.requests, key(scope, requestID), m.now())
	return item.payload, ok, nil
}

func (m *MemoryStore) PutRecord(_ context.Context, scope Scope, decisionID string, record []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[key(scope, decisionID)] = timed{payload: record, expires: m.now().Add(RecordTTL)}
	return nil
}

func (m *MemoryStore) Record(_ context.Context, scope Scope, decisionID string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := live(m.records, key(scope, decisionID), m.now())
	return item.payload, ok, nil
}

func (m *MemoryStore) Enqueue(_ context.Context, scope Scope, entry OutcomeEntry) (string, Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	eventKey, decisionKey := key(scope, entry.EventID), key(scope, entry.DecisionID)
	if item, ok := live(m.events, eventKey, now); ok {
		if item.fingerprint == entry.Fingerprint {
			return item.receipt, Duplicate, nil
		}
		return "", Conflict, nil
	}
	if item, ok := live(m.applied, decisionKey, now); ok {
		if item.fingerprint == entry.Content {
			return item.receipt, Duplicate, nil
		}
		return "", Conflict, nil
	}
	kept := m.queue[scope]
	stale := 0
	for stale < len(kept) && !kept[stale].at.Add(QueueTTL).After(now) {
		stale++
	}
	if stale > 0 {
		kept = append([]queued(nil), kept[stale:]...)
		m.queue[scope] = kept
	}
	if len(kept) >= m.limit {
		return "", Full, nil
	}
	m.queue[scope] = append(kept, queued{at: now, entry: entry.Entry})
	m.events[eventKey] = timed{fingerprint: entry.Fingerprint, receipt: entry.Receipt, expires: now.Add(EventTTL)}
	m.applied[decisionKey] = timed{fingerprint: entry.Content, receipt: entry.Receipt, expires: now.Add(EventTTL)}
	return entry.Receipt, Accepted, nil
}

func (m *MemoryStore) Outcomes(_ context.Context, scope Scope, limit int) ([][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := m.queue[scope]
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	out := make([][]byte, 0, len(all))
	for _, item := range all {
		out = append(out, item.entry)
	}
	return out, nil
}

func (m *MemoryStore) PutAction(_ context.Context, scope Scope, action Action) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key(scope, action.ActionID)
	if _, exists := m.actions[k]; exists {
		return false, nil
	}
	m.actions[k] = action
	return true, nil
}

func expire(action Action, now time.Time) (Action, bool) {
	if Active(action.State) && !action.ExpiresAt.After(now) {
		action.State, action.VerificationLevel = StateExpired, "none"
		return action, true
	}
	return action, false
}

func (m *MemoryStore) Action(_ context.Context, scope Scope, id string, now time.Time) (Action, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key(scope, id)
	action, ok := m.actions[k]
	if !ok {
		return Action{}, false, nil
	}
	if next, changed := expire(action, now); changed {
		action = next
		m.actions[k] = action
	}
	return action, true, nil
}

func (m *MemoryStore) Revoke(_ context.Context, scope Scope, req RevokeRequest) (string, Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	opKey, actionKey := key(scope, req.OperationID), key(scope, req.ActionID)
	if item, ok := live(m.ops, opKey, req.Now); ok {
		if item.action == req.ActionID && item.fingerprint == req.Fingerprint {
			return item.receipt, Duplicate, nil
		}
		return "", Conflict, nil
	}
	action, ok := m.actions[actionKey]
	if !ok {
		return "", Missing, nil
	}
	if next, changed := expire(action, req.Now); changed {
		action = next
		m.actions[actionKey] = action
	}
	if !Active(action.State) {
		return "", Conflict, nil
	}
	action.State = StateRevoking
	m.actions[actionKey] = action
	m.revoking[actionKey] = true
	m.ops[opKey] = timed{fingerprint: req.Fingerprint, receipt: req.Receipt, action: req.ActionID, expires: req.Now.Add(OperationTTL)}
	return req.Receipt, Accepted, nil
}

func (m *MemoryStore) Settle(_ context.Context, scope Scope, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := key(scope, "")
	done := 0
	for k := range m.revoking {
		if len(k) < len(prefix) || k[:len(prefix)] != prefix {
			continue
		}
		action := m.actions[k]
		if action.Provider == "local" && action.State == StateRevoking {
			checked := now.UTC()
			action.State, action.CheckedAt, action.VerificationLevel = StateRevoked, &checked, "removal_checked"
			m.actions[k] = action
			delete(m.revoking, k)
			done++
		}
	}
	return done, nil
}

func (m *MemoryStore) Ping(context.Context) error {
	return nil
}
