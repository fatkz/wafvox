package tasks

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"wafcore/internal/waf"
)

type record struct {
	id, parent, connector, provider, lane, mode, ip, route, reason, digest string
	version                                                                int
	scope                                                                  waf.Scope
	requested, expires                                                     time.Time
	expMS, born                                                            int64
	state, level, err, ref, pending, cause, fcode, job                     string
	checked, updated, due, finished, jseq                                  int64
	owned, foreign, overdue, held, maybe, redo                             bool
	attempts, conflicts, class, epoch                                      int
	revokeReason, revokedBy                                                string
	steps                                                                  []byte
	owner                                                                  string
	orphan                                                                 bool
}

type membership struct {
	connector, ip, ref, op string
	removing, proven       bool
	holders                map[string]bool
}

type laneLease struct {
	token              int64
	until              int64
	action, kind, call string
}

type operation struct {
	target, reason, receipt string
	children                []string
	at                      int64
}

type alertRecord struct {
	Alert
	closed int64
}

type realm struct {
	space    Space
	actions  map[string]*record
	parents  map[string][]string
	byAddr   map[string][]string
	order    []string
	ledger   map[string]*membership
	claims   map[string]bool
	queued   map[string]map[string]*record
	lanes    map[string]int64
	leases   map[string]*laneLease
	timers   map[string]bool
	watch    map[string]bool
	done     map[string]bool
	late     map[string]bool
	paused   map[string]int
	holds    map[string]int64
	versions map[string]int
	alerts   []*alertRecord
	open     map[string]*alertRecord
	ops      map[string]*operation
	gone     map[string]int64
	orphans  map[string]bool
	halt     [3]string
	counts   [3]int
	seq      int64
	fence    int64
}

type MemoryStore struct {
	mu     sync.Mutex
	realms map[Space]*realm
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{realms: map[Space]*realm{}}
}

func (m *MemoryStore) realm(space Space) *realm {
	if found := m.realms[space]; found != nil {
		return found
	}
	r := &realm{
		space: space, actions: map[string]*record{}, parents: map[string][]string{}, byAddr: map[string][]string{}, ledger: map[string]*membership{}, claims: map[string]bool{},
		queued: map[string]map[string]*record{}, lanes: map[string]int64{}, leases: map[string]*laneLease{}, timers: map[string]bool{},
		watch: map[string]bool{}, done: map[string]bool{}, late: map[string]bool{}, paused: map[string]int{}, holds: map[string]int64{},
		versions: map[string]int{}, open: map[string]*alertRecord{}, ops: map[string]*operation{}, gone: map[string]int64{}, orphans: map[string]bool{},
	}
	m.realms[space] = r
	return r
}

func slot(kind string) int {
	switch kind {
	case JobAdd:
		return 0
	case JobRemove:
		return 1
	}
	return 2
}

func (a *record) detail(space Space) Detail {
	d := Detail{
		Action: Action{
			ActionID: a.id, Provider: a.provider, ParentID: a.parent, ConnectorID: a.connector, ConnectorVersion: a.version, ScopeDigest: a.digest,
			VerificationLevel: a.level, ReasonCode: a.reason, RouteID: a.route, State: a.state, ExpiresAt: a.expires, ErrorCode: a.err, RemoteRef: wireRef(a.ref),
		},
		Tenant: space.Tenant, Environment: space.Environment, IP: a.ip, Scope: a.scope, Account: a.lane, Mode: a.mode, Owned: a.owned, Foreign: a.foreign,
		Overdue: a.overdue, Attempts: a.attempts, RequestedAt: a.requested, UpdatedAt: instant(a.updated), RevokeReason: a.revokeReason, RevokedBy: a.revokedBy,
		Owner: a.owner, Ownerless: a.orphan,
	}
	if a.checked > 0 {
		at := instant(a.checked)
		d.CheckedAt = &at
	}
	if a.job != "" {
		d.NextAttempt = instant(a.due)
	}
	if len(a.steps) > 0 {
		json.Unmarshal(a.steps, &d.Steps)
	}
	return d
}

func (r *realm) enqueue(a *record, kind string, due int64) {
	r.dequeue(a)
	r.seq++
	a.job, a.class, a.jseq, a.due = kind, jobClass(kind, a.mode), r.seq, due
	r.counts[slot(kind)]++
	if r.queued[a.lane] == nil {
		r.queued[a.lane] = map[string]*record{}
	}
	r.queued[a.lane][a.id] = a
	if _, ok := r.lanes[a.lane]; !ok {
		r.lanes[a.lane] = 0
	}
	if kind == JobRemove || kind == JobUncheck {
		r.watch[a.id] = true
	}
}

func (r *realm) dequeue(a *record) {
	if a.job == "" {
		return
	}
	r.counts[slot(a.job)]--
	delete(r.queued[a.lane], a.id)
	delete(r.watch, a.id)
	a.job, a.due, a.redo = "", 0, false
}

func (r *realm) raise(kind, severity, subject, action, connector, code string, now int64) {
	key := kind + "|" + subject
	if r.open[key] != nil {
		return
	}
	r.seq++
	item := &alertRecord{Alert: Alert{ID: alertID(r.seq), Kind: kind, Severity: severity, ActionID: action, ConnectorID: connector, Code: code, At: instant(now), Open: true}}
	r.alerts = append(r.alerts, item)
	r.open[key] = item
}

func (r *realm) settle(kind, subject string, now int64) {
	key := kind + "|" + subject
	if item := r.open[key]; item != nil {
		item.Open, item.closed = false, now
		delete(r.open, key)
	}
}

func (r *realm) flag(a *record, now int64) {
	if a.overdue {
		return
	}
	a.overdue, a.err, a.updated = true, AlertRemovalOverdue, now
	r.late[a.id] = true
	r.raise(AlertRemovalOverdue, SeverityCritical, a.id, a.id, a.connector, AlertRemovalOverdue, now)
}

func (r *realm) finish(a *record, now int64) {
	state := StateExpired
	switch a.cause {
	case causeRevoked:
		state = StateRevoked
	case causeFailed:
		state = StateFailed
	}
	code := a.fcode
	if state == StateFailed && code == "" {
		code = codeAddFailed
	}
	if a.overdue {
		r.settle(AlertRemovalOverdue, a.id, now)
		delete(r.late, a.id)
	}
	a.state, a.err, a.overdue, a.owned, a.finished, a.updated = state, code, false, false, now, now
	r.disown(a, now)
	delete(r.timers, a.id)
	delete(r.watch, a.id)
	r.done[a.id] = true
}

func (r *realm) conclude(a *record, now int64) {
	if a.held {
		a.held = false
		entry := r.ledger[a.connector+"|"+a.ip]
		if entry != nil {
			delete(entry.holders, a.id)
			if len(entry.holders) == 0 && !entry.removing {
				r.enqueue(a, JobRemove, now)
				return
			}
		}
		r.finish(a, now)
		return
	}
	if a.maybe {
		r.enqueue(a, JobRemove, now)
		return
	}
	r.finish(a, now)
}

func (r *realm) retire(a *record, cause string, now int64) bool {
	if a.finished != 0 {
		return false
	}
	if a.cause == "" {
		a.cause, a.updated = cause, now
		if cause == causeRevoked && active(a.state) {
			a.state = StateRevoking
		}
	}
	switch a.job {
	case JobRemove, JobUncheck:
		return true
	case JobAdd, JobCheck:
		if held := r.leases[a.lane]; held != nil && held.action == a.id {
			if held.until > now {
				return true
			}
			if held.call == CallAdd {
				a.maybe = true
			}
			delete(r.leases, a.lane)
		}
		r.dequeue(a)
	}
	r.conclude(a, now)
	return true
}

func (r *realm) reset(connector, ip string, now int64, force bool) bool {
	key := connector + "|" + ip
	entry := r.ledger[key]
	if entry == nil || entry.removing || (len(entry.holders) == 0 && !force) {
		return false
	}
	holders := make([]string, 0, len(entry.holders))
	for id := range entry.holders {
		holders = append(holders, id)
	}
	slices.Sort(holders)
	for _, id := range holders {
		h := r.actions[id]
		if h == nil {
			continue
		}
		h.held, h.owned, h.ref, h.pending, h.updated = false, false, "", "", now
		if h.finished == 0 && h.cause == "" && (h.job == "" || h.job == JobCheck) {
			h.state, h.level, h.checked, h.attempts = StatePending, waf.EvidenceNone, 0, 0
			h.epoch++
			r.enqueue(h, JobAdd, now)
		}
	}
	delete(r.ledger, key)
	delete(r.claims, key)
	return true
}

func (r *realm) expired(index map[string]bool, score func(*record) int64, cut int64, limit int) []*record {
	var out []*record
	for id := range index {
		a := r.actions[id]
		if a == nil {
			delete(index, id)
			continue
		}
		if score(a) <= cut {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(x, y *record) int {
		if c := cmp.Compare(score(x), score(y)); c != 0 {
			return c
		}
		return cmp.Compare(x.id, y.id)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func remove(list []string, id string) []string {
	if i := slices.Index(list, id); i >= 0 {
		return slices.Delete(list, i, i+1)
	}
	return list
}

func (r *realm) purge(a *record) {
	delete(r.actions, a.id)
	delete(r.done, a.id)
	delete(r.timers, a.id)
	delete(r.watch, a.id)
	delete(r.late, a.id)
	r.order = remove(r.order, a.id)
	if left := remove(r.parents[a.parent], a.id); len(left) > 0 {
		r.parents[a.parent] = left
	} else {
		delete(r.parents, a.parent)
	}
	key := a.connector + "|" + a.ip
	if left := remove(r.byAddr[key], a.id); len(left) > 0 {
		r.byAddr[key] = left
	} else {
		delete(r.byAddr, key)
	}
}

func (r *realm) details(items []*record) []Detail {
	seen := make(map[string]bool, len(items))
	out := make([]Detail, 0, len(items))
	for _, a := range items {
		if !seen[a.id] {
			seen[a.id] = true
			out = append(out, a.detail(r.space))
		}
	}
	return out
}

func (m *MemoryStore) Plan(_ context.Context, in PlanInput) ([]Detail, []bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan := in.Plan
	r := m.realm(Space{plan.Tenant, plan.Environment})
	now := in.Now.UnixMilli()
	existing := make(map[string]*record, len(plan.Connectors))
	for _, id := range r.parents[plan.ParentID] {
		if a := r.actions[id]; a != nil {
			existing[a.connector] = a
		}
	}
	fresh := 0
	for _, ref := range plan.Connectors {
		if existing[ref.ID] == nil {
			fresh++
		}
	}
	if fresh > 0 && r.counts[0] > in.Limit {
		return nil, nil, ErrQueueFull
	}
	ip := plan.IP.String()
	owner, orphan := r.entrust(plan.Owner)
	out := make([]Detail, 0, len(plan.Connectors))
	created := make([]bool, 0, len(plan.Connectors))
	for i, ref := range plan.Connectors {
		if ref.Version > r.versions[ref.ID] {
			r.versions[ref.ID] = ref.Version
		}
		if at, ok := r.paused[ref.ID]; ok && ref.Version > at {
			delete(r.paused, ref.ID)
			r.settle(AlertAuthFailed, ref.ID, now)
		}
		if a := existing[ref.ID]; a != nil {
			out, created = append(out, a.detail(r.space)), append(created, false)
			continue
		}
		r.seq++
		a := &record{
			id: in.IDs[i], parent: plan.ParentID, connector: ref.ID, provider: ref.Provider, lane: ref.Account, mode: ref.Mode, ip: ip,
			route: plan.RouteID, reason: plan.ReasonCode, digest: plan.ScopeDigest, version: ref.Version, scope: plan.Scope,
			requested: plan.RequestedAt.UTC(), expires: plan.ExpiresAt.UTC(), expMS: plan.ExpiresAt.UnixMilli(), born: r.seq,
			state: StatePending, level: waf.EvidenceNone, updated: now, owner: owner, orphan: orphan,
		}
		r.actions[a.id] = a
		r.adrift(a, now)
		r.parents[a.parent] = append(r.parents[a.parent], a.id)
		r.byAddr[a.connector+"|"+a.ip] = append(r.byAddr[a.connector+"|"+a.ip], a.id)
		r.order = append(r.order, a.id)
		r.timers[a.id] = true
		r.enqueue(a, JobAdd, now)
		out, created = append(out, a.detail(r.space)), append(created, true)
	}
	return out, created, nil
}

func (m *MemoryStore) Tick(_ context.Context, space Space, at time.Time, grace time.Duration, limit int) ([]Detail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	now := at.UnixMilli()
	var changed []*record
	end := func(a *record) int64 { return a.expMS }
	for _, a := range r.expired(r.watch, end, now-grace.Milliseconds(), limit) {
		delete(r.watch, a.id)
		if (a.job == JobRemove || a.job == JobUncheck) && !a.overdue {
			r.flag(a, now)
			changed = append(changed, a)
		}
	}
	for _, a := range r.expired(r.timers, end, now, limit) {
		delete(r.timers, a.id)
		if r.retire(a, causeExpired, now) {
			changed = append(changed, a)
		}
	}
	cut := now - Retention.Milliseconds()
	for _, a := range r.expired(r.done, func(a *record) int64 { return a.finished }, cut, limit) {
		if a.job == "" {
			r.purge(a)
		}
	}
	var stale []*alertRecord
	for _, item := range r.alerts {
		if !item.Open && item.closed <= cut {
			stale = append(stale, item)
		}
	}
	slices.SortFunc(stale, func(x, y *alertRecord) int {
		if c := cmp.Compare(x.closed, y.closed); c != 0 {
			return c
		}
		return cmp.Compare(x.ID, y.ID)
	})
	if limit > 0 && len(stale) > limit {
		stale = stale[:limit]
	}
	r.alerts = slices.DeleteFunc(r.alerts, func(item *alertRecord) bool { return slices.Contains(stale, item) })
	for id, op := range r.ops {
		if op.at <= cut {
			delete(r.ops, id)
		}
	}
	changed = slices.DeleteFunc(changed, func(a *record) bool { return r.actions[a.id] == nil })
	return r.details(changed), nil
}

func (r *realm) takeover(lane string, now int64) bool {
	held := r.leases[lane]
	if held == nil {
		return true
	}
	if held.until > now {
		return false
	}
	if held.call == CallAdd {
		if a := r.actions[held.action]; a != nil {
			a.maybe = true
		}
	}
	delete(r.leases, lane)
	return true
}

func (m *MemoryStore) Lease(_ context.Context, in LeaseInput) (Lease, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(in.Space)
	now := in.Now.UnixMilli()
	names := make([]string, 0, len(r.lanes))
	for lane := range r.lanes {
		names = append(names, lane)
	}
	slices.SortFunc(names, func(x, y string) int {
		if c := cmp.Compare(r.lanes[x], r.lanes[y]); c != 0 {
			return c
		}
		return cmp.Compare(x, y)
	})
	for _, lane := range names {
		if !r.takeover(lane, now) {
			continue
		}
		if len(r.queued[lane]) == 0 {
			delete(r.lanes, lane)
			delete(r.queued, lane)
			continue
		}
		var best *record
		for _, a := range r.queued[lane] {
			if a.due > now || !classAllowed(a.class, r.halt[0]) || r.holds[lane+"|"+a.connector] > now {
				continue
			}
			if _, paused := r.paused[a.connector]; paused {
				continue
			}
			if best == nil || a.class < best.class || (a.class == best.class && a.jseq < best.jseq) {
				best = a
			}
		}
		if best == nil {
			continue
		}
		r.seq++
		r.lanes[lane] = r.seq
		return r.decide(best, in, now), true, nil
	}
	return Lease{}, false, nil
}

func (r *realm) decide(a *record, in LeaseInput, now int64) Lease {
	entry := r.ledger[a.connector+"|"+a.ip]
	claim := r.claims[a.connector+"|"+a.ip]
	kind := a.job
	grant := func(call, ref, op string, claimed bool) Lease {
		r.fence++
		r.leases[a.lane] = &laneLease{token: r.fence, until: now + in.Length.Milliseconds(), action: a.id, kind: kind, call: call}
		return Lease{
			Token: r.fence, Kind: kind, Call: call, Detail: a.detail(r.space), Ref: ref, Operation: op, Claimed: claimed,
			Version: max(a.version, r.versions[a.connector]), Conflicts: a.conflicts, Epoch: a.epoch,
		}
	}
	settled := func() Lease {
		a.updated = now
		return Lease{Kind: kind, Detail: a.detail(r.space)}
	}
	late := a.cause != "" || now >= a.expMS
	switch kind {
	case JobAdd, JobCheck:
		if late {
			if a.cause == "" {
				a.cause = causeExpired
			}
			r.dequeue(a)
			r.conclude(a, now)
			return settled()
		}
		if kind == JobAdd && a.mode == waf.ModeDryRun {
			return grant(CallPreview, "", "", false)
		}
		if entry == nil {
			if kind == JobAdd {
				return grant(CallAdd, "", "", claim)
			}
			return grant(CallStatus, a.ref, a.pending, claim)
		}
		if kind == JobAdd && entry.removing {
			a.due = now + in.Defer.Milliseconds()
			return settled()
		}
		if kind == JobAdd && a.redo {
			return grant(CallAdd, entry.ref, entry.op, true)
		}
		return grant(CallStatus, entry.ref, entry.op, true)
	case JobRemove:
		if entry == nil {
			if !a.maybe {
				r.dequeue(a)
				r.finish(a, now)
				return settled()
			}
			return grant(CallRemove, "", "", claim)
		}
		if len(entry.holders) > 0 {
			r.dequeue(a)
			r.finish(a, now)
			return settled()
		}
		entry.removing = true
		return grant(CallRemove, entry.ref, entry.op, true)
	}
	if entry == nil {
		return grant(CallStatus, a.ref, a.pending, claim)
	}
	return grant(CallStatus, entry.ref, entry.op, true)
}

func (m *MemoryStore) Complete(_ context.Context, in Completion) (Detail, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(in.Space)
	now := in.Now.UnixMilli()
	held := r.leases[in.Lane]
	if held == nil || held.token != in.Token || held.action != in.ActionID {
		return Detail{}, false, nil
	}
	delete(r.leases, in.Lane)
	a := r.actions[in.ActionID]
	if a == nil || a.job != held.kind {
		return Detail{}, false, nil
	}
	key := a.connector + "|" + a.ip
	entry := r.ledger[key]
	a.updated = now
	if in.Maybe {
		a.maybe = true
	}
	if in.Claim {
		r.claims[key] = true
	}
	if in.Conflict {
		a.conflicts++
	} else {
		a.conflicts = 0
	}
	if in.Pause {
		r.paused[a.connector] = max(in.Version, r.paused[a.connector])
		r.raise(AlertAuthFailed, SeverityHigh, a.connector, "", a.connector, in.Code, now)
	}
	if in.Hold > 0 {
		r.holds[a.lane+"|"+a.connector] = now + in.Hold.Milliseconds()
	}
	checked := now
	if !in.CheckedAt.IsZero() {
		checked = in.CheckedAt.UnixMilli()
	}
	due := now + in.Delay.Milliseconds()
	join := func() {
		if entry == nil {
			entry = &membership{connector: a.connector, ip: a.ip, holders: map[string]bool{}}
			r.ledger[key] = entry
		}
		if in.Ref != "" {
			entry.ref = in.Ref
		}
		entry.holders[a.id] = true
		a.held = true
		delete(r.claims, key)
	}
	drop := func() {
		if entry != nil && len(entry.holders) == 0 {
			delete(r.ledger, key)
		}
	}
	late := func() {
		if (a.job == JobRemove || a.job == JobUncheck) && now >= a.expMS {
			r.flag(a, now)
		}
	}
	rise := func() {
		if a.state == StatePending || a.state == StateSubmitted {
			a.state = StateConfirmed
		}
	}
	switch in.Result {
	case ResultPreview:
		a.steps, _ = json.Marshal(in.Steps)
		r.dequeue(a)
	case ResultOurs:
		join()
		entry.op, entry.proven = "", true
		a.owned, a.foreign, a.maybe, a.ref, a.pending, a.err, a.attempts = true, false, false, entry.ref, "", "", 0
		a.level, a.checked = in.Level, checked
		rise()
		r.dequeue(a)
	case ResultForeign:
		if a.held {
			a.held = false
			if entry != nil {
				delete(entry.holders, a.id)
				if !entry.removing {
					drop()
				}
			}
		}
		if a.maybe && !r.claims[key] {
			r.raise(AlertUnproven, SeverityMedium, a.id, a.id, a.connector, AlertUnproven, now)
		}
		delete(r.claims, key)
		a.owned, a.foreign, a.maybe, a.ref, a.pending, a.err, a.attempts = false, true, false, "", "", "", 0
		a.level, a.checked = waf.EvidenceMembership, checked
		rise()
		r.dequeue(a)
	case ResultPending:
		join()
		if in.Operation != "" {
			entry.op = in.Operation
		}
		a.owned = entry.ref != "" || entry.op != ""
		a.foreign, a.maybe, a.ref, a.pending, a.err = false, false, entry.ref, entry.op, ""
		if !a.redo {
			a.attempts = 0
		}
		a.level = in.Level
		if a.state == StatePending {
			a.state = StateSubmitted
		}
		r.enqueue(a, JobCheck, due)
	case ResultPoll:
		if in.Operation != "" {
			a.pending = in.Operation
			if entry != nil {
				entry.op = in.Operation
			}
		}
		a.attempts++
		a.due = due
	case ResultRetry:
		if !a.overdue {
			a.err = in.Code
		}
		if in.Count {
			a.attempts++
		}
		a.due = due
		late()
	case ResultFail:
		a.err, a.fcode = in.Code, in.Code
		if a.cause == "" {
			a.cause = causeFailed
		}
		r.dequeue(a)
	case ResultKeep:
		r.dequeue(a)
	case ResultStale:
		r.reset(a.connector, a.ip, now, true)
		a.due = now
	case ResultAbsent:
		drop()
		delete(r.claims, key)
		a.owned, a.maybe, a.pending = false, false, ""
		a.level, a.checked = waf.EvidenceRemoval, checked
		if in.Level == waf.EvidenceAccepted {
			a.level = waf.EvidenceAccepted
		}
		r.dequeue(a)
		r.finish(a, now)
	case ResultLost:
		drop()
		delete(r.claims, key)
		a.owned, a.maybe, a.pending, a.fcode = false, false, "", AlertOwnershipLost
		r.raise(AlertOwnershipLost, SeverityHigh, a.id, a.id, a.connector, AlertOwnershipLost, now)
		r.dequeue(a)
		r.finish(a, now)
	case ResultAgain:
		a.attempts++
		r.enqueue(a, JobRemove, due)
		late()
	case ResultAwait:
		if in.Operation != "" {
			a.pending = in.Operation
			if entry != nil {
				entry.op = in.Operation
			}
		}
		a.attempts = 0
		r.enqueue(a, JobUncheck, due)
	case ResultRedo:
		a.attempts++
		if a.job == JobCheck {
			r.enqueue(a, JobAdd, due)
			a.redo = true
		} else if a.job == JobUncheck {
			r.enqueue(a, JobRemove, due)
		} else {
			a.due = due
		}
	}
	if a.cause != "" && a.finished == 0 {
		switch a.job {
		case JobAdd, JobCheck:
			r.dequeue(a)
			r.conclude(a, now)
		case "":
			r.conclude(a, now)
		}
	}
	return a.detail(r.space), true, nil
}

func (m *MemoryStore) Hold(_ context.Context, space Space, lane, _ string, at time.Time, length time.Duration) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	now := at.UnixMilli()
	if !r.takeover(lane, now) {
		return 0, false, nil
	}
	r.fence++
	r.leases[lane] = &laneLease{token: r.fence, until: now + length.Milliseconds(), call: CallHold}
	return r.fence, true, nil
}

func (m *MemoryStore) Release(_ context.Context, space Space, lane string, token int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	if held := r.leases[lane]; held != nil && held.token == token {
		delete(r.leases, lane)
	}
	return nil
}

func (r *realm) operation(id string, now int64) *operation {
	op := r.ops[id]
	if op == nil || op.at+Retention.Milliseconds() <= now {
		return nil
	}
	return op
}

func (r *realm) withdraw(a *record, in RevokeInput, now int64) bool {
	if a.finished != 0 {
		return false
	}
	if a.revokeReason == "" {
		a.revokeReason, a.revokedBy = in.Reason, in.Actor
	}
	a.updated = now
	r.retire(a, causeRevoked, now)
	return true
}

func (m *MemoryStore) Revoke(_ context.Context, in RevokeInput) (string, Status, []Detail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(in.Space)
	now := in.Now.UnixMilli()
	target := "a:" + in.TargetID
	if op := r.operation(in.OperationID, now); op != nil {
		if op.target == target && op.reason == in.Reason {
			return op.receipt, Duplicate, nil, nil
		}
		return "", Conflict, nil, nil
	}
	a := r.actions[in.TargetID]
	if a == nil || !visible(a.finished, a.job, now) {
		return "", Missing, nil, nil
	}
	r.ops[in.OperationID] = &operation{target: target, reason: in.Reason, receipt: in.Receipt, at: now}
	if !r.withdraw(a, in, now) {
		return in.Receipt, Accepted, nil, nil
	}
	return in.Receipt, Accepted, []Detail{a.detail(r.space)}, nil
}

func (m *MemoryStore) RevokeParent(_ context.Context, in RevokeInput) ([]string, Status, []Detail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(in.Space)
	now := in.Now.UnixMilli()
	target := "p:" + in.TargetID
	if op := r.operation(in.OperationID, now); op != nil {
		if op.target == target && op.reason == in.Reason {
			return slices.Clone(op.children), Duplicate, nil, nil
		}
		return nil, Conflict, nil, nil
	}
	var children []string
	var changed []Detail
	for _, id := range r.parents[in.TargetID] {
		a := r.actions[id]
		if a == nil || !visible(a.finished, a.job, now) {
			continue
		}
		children = append(children, id)
	}
	if len(children) == 0 {
		return nil, Missing, nil, nil
	}
	r.ops[in.OperationID] = &operation{target: target, reason: in.Reason, receipt: in.Receipt, children: slices.Clone(children), at: now}
	for _, id := range children {
		if a := r.actions[id]; r.withdraw(a, in, now) {
			changed = append(changed, a.detail(r.space))
		}
	}
	return children, Accepted, changed, nil
}

func (m *MemoryStore) Halt(_ context.Context, space Space, level, reason, actor string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.realm(space).halt = [3]string{level, reason, actor}
	return nil
}

func (m *MemoryStore) Resume(_ context.Context, space Space) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.realm(space).halt = [3]string{}
	return nil
}

func (m *MemoryStore) Halted(_ context.Context, space Space) (string, string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	halt := m.realm(space).halt
	return halt[0], halt[1], halt[2], nil
}

func (m *MemoryStore) Paused(_ context.Context, space Space, connectorID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, paused := m.realm(space).paused[connectorID]
	return paused, nil
}

func (m *MemoryStore) ResumeConnector(_ context.Context, space Space, connectorID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	delete(r.paused, connectorID)
	r.settle(AlertAuthFailed, connectorID, at.UnixMilli())
	return nil
}

func (m *MemoryStore) Action(_ context.Context, space Space, actionID string, at time.Time) (Detail, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	a := r.actions[actionID]
	if a == nil || !visible(a.finished, a.job, at.UnixMilli()) {
		return Detail{}, false, nil
	}
	return a.detail(space), true, nil
}

func (m *MemoryStore) Children(_ context.Context, space Space, parentID string, at time.Time) ([]Detail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	now := at.UnixMilli()
	var out []Detail
	for _, id := range r.parents[parentID] {
		if a := r.actions[id]; a != nil && visible(a.finished, a.job, now) {
			out = append(out, a.detail(space))
		}
	}
	return out, nil
}

func (m *MemoryStore) List(_ context.Context, space Space, at time.Time, limit int) ([]Detail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	now := at.UnixMilli()
	var out []Detail
	for i := len(r.order) - 1; i >= 0 && (limit < 1 || len(out) < limit); i-- {
		if a := r.actions[r.order[i]]; a != nil && visible(a.finished, a.job, now) {
			out = append(out, a.detail(space))
		}
	}
	return out, nil
}

func (m *MemoryStore) Stats(_ context.Context, space Space, at time.Time) (Stats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	now := at.UnixMilli()
	stats := Stats{Depth: map[string]int{}, Adds: r.counts[0], Removals: r.counts[1], Verifications: r.counts[2], OverdueRemovals: len(r.late), Halt: r.halt[0], Ownerless: len(r.orphans)}
	oldest := int64(-1)
	for lane, jobs := range r.queued {
		if len(jobs) > 0 {
			stats.Depth[lane] = len(jobs)
		}
		for _, a := range jobs {
			if oldest < 0 || a.due < oldest {
				oldest = a.due
			}
		}
	}
	if oldest >= 0 && oldest < now {
		stats.OldestAge = time.Duration(now-oldest) * time.Millisecond
	}
	for id := range r.paused {
		stats.PausedConnectors = append(stats.PausedConnectors, id)
	}
	slices.Sort(stats.PausedConnectors)
	return stats, nil
}

func (m *MemoryStore) Alerts(_ context.Context, space Space, limit int) ([]Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	var out []Alert
	for i := len(r.alerts) - 1; i >= 0 && (limit < 1 || len(out) < limit); i-- {
		out = append(out, r.alerts[i].Alert)
	}
	return out, nil
}

func (m *MemoryStore) Raise(_ context.Context, space Space, alert Alert, subject string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.realm(space).raise(alert.Kind, alert.Severity, subject, alert.ActionID, alert.ConnectorID, alert.Code, at.UnixMilli())
	return nil
}

func (m *MemoryStore) Settle(_ context.Context, space Space, kind, subject string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.realm(space).settle(kind, subject, at.UnixMilli())
	return nil
}

func (r *realm) leased(a *record, now int64) bool {
	held := r.leases[a.lane]
	return held != nil && held.action == a.id && held.until > now
}

func (r *realm) inflight(key string, now int64) bool {
	if r.claims[key] {
		return true
	}
	entry := r.ledger[key]
	if entry == nil || entry.removing || len(entry.holders) == 0 {
		return false
	}
	if entry.op != "" || !entry.proven {
		return true
	}
	for id := range entry.holders {
		h := r.actions[id]
		if h != nil && h.finished == 0 && (h.job != "" || h.state == StateSubmitted || r.leased(h, now)) {
			return true
		}
	}
	return false
}

func (m *MemoryStore) Ledger(_ context.Context, space Space, connectorID string, at time.Time) ([]Membership, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(space)
	now := at.UnixMilli()
	var out []Membership
	for key, entry := range r.ledger {
		if entry.connector != connectorID {
			continue
		}
		item := Membership{IP: entry.ip, Ref: entry.ref, Operation: entry.op, Removing: entry.removing, Verified: entry.proven, InFlight: r.inflight(key, now)}
		for id := range entry.holders {
			item.Holders = append(item.Holders, id)
		}
		slices.Sort(item.Holders)
		out = append(out, item)
	}
	slices.SortFunc(out, func(x, y Membership) int { return cmp.Compare(x.IP, y.IP) })
	return out, nil
}

func (m *MemoryStore) Repair(_ context.Context, in Repair) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(in.Space)
	now := in.Now.UnixMilli()
	key := in.ConnectorID + "|" + in.IP
	if in.Kind == RepairReadd {
		if r.inflight(key, now) {
			return RepairedInFlight, nil
		}
		if r.reset(in.ConnectorID, in.IP, now, false) {
			return RepairedReadded, nil
		}
		return RepairedNone, nil
	}
	if in.Kind != RepairAdopt || r.ledger[key] != nil {
		return RepairedNone, nil
	}
	var waiting []*record
	var last *record
	busy, unclear := false, false
	for _, id := range r.byAddr[key] {
		a := r.actions[id]
		if a == nil || a.mode != waf.ModeLive {
			continue
		}
		switch {
		case a.job == JobRemove || a.job == JobUncheck:
			busy = true
		case a.finished == 0:
			if a.cause == "" && a.job == JobAdd {
				waiting = append(waiting, a)
			} else {
				unclear = true
			}
		default:
			last = a
		}
	}
	if busy {
		return RepairedNone, nil
	}
	flying := r.claims[key]
	for _, a := range waiting {
		flying = flying || a.maybe || r.leased(a, now)
	}
	if flying {
		return RepairedInFlight, nil
	}
	entry := &membership{connector: in.ConnectorID, ip: in.IP, ref: in.Ref, proven: true, holders: map[string]bool{}}
	if len(waiting) > 0 {
		for _, a := range waiting {
			entry.holders[a.id] = true
			a.held, a.owned, a.ref, a.updated = true, true, in.Ref, now
		}
		r.ledger[key] = entry
		return RepairedAdopted, nil
	}
	if unclear || last == nil {
		return RepairedUnknown, nil
	}
	r.ledger[key] = entry
	delete(r.done, last.id)
	r.enqueue(last, JobRemove, now)
	return RepairedRemoved, nil
}
