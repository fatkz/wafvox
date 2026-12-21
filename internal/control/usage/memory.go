package usage

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"wafcore/internal/usagewire"
)

type AuditRecord struct {
	Org        string
	ActorKind  string
	ActorID    string
	Action     string
	TargetType string
	TargetID   string
	Summary    map[string]any
	Reason     string
}

type recordKey struct {
	agent string
	epoch string
	seq   uint64
}

type streamKey struct {
	agent string
	epoch string
}

type minuteKey struct {
	site   string
	minute int64
}

type routeKey struct {
	site   string
	minute int64
	route  string
}

type memoryRecord struct {
	digest [32]byte
	site   string
	minute time.Time
}

type memoryStream struct {
	agent       string
	site        string
	epoch       string
	maxSeq      uint64
	records     uint64
	firstSeen   time.Time
	lastSeen    time.Time
	firstMinute time.Time
	lastMinute  time.Time
	headMinute  time.Time
	gaps        []span
	closed      int64
}

func (s *memoryStream) contiguous() uint64 {
	if len(s.gaps) == 0 {
		return s.maxSeq
	}
	return s.gaps[0].From - 1
}

func (s *memoryStream) missing() uint64 {
	var total uint64
	for _, gap := range s.gaps {
		total += gap.To - gap.From + 1
	}
	return total
}

func (s *memoryStream) newer(other *memoryStream) bool {
	if !s.lastSeen.Equal(other.lastSeen) {
		return s.lastSeen.After(other.lastSeen)
	}
	if !s.firstSeen.Equal(other.firstSeen) {
		return s.firstSeen.After(other.firstSeen)
	}
	if s.epoch != other.epoch {
		return s.epoch > other.epoch
	}
	return s.agent < other.agent
}

type memoryEvent struct {
	site    string
	origin  string
	action  string
	reason  string
	rule    string
	route   string
	address string
	at      time.Time
}

type memoryAgent struct {
	site      string
	active    bool
	heartbeat time.Time
}

type memoryChange struct {
	change EpochChange
	order  int64
}

type tenant struct {
	records   map[recordKey]*memoryRecord
	streams   map[streamKey]*memoryStream
	minutes   map[minuteKey]*Totals
	routes    map[routeKey]usagewire.Counts
	days      map[minuteKey]*Totals
	changes   []memoryChange
	conflicts map[recordKey]*Conflict
	sites     map[string]string
	agents    map[string]*memoryAgent
	events    []memoryEvent
	retention *Retention
}

type Memory struct {
	mu      sync.Mutex
	order   int64
	tenants map[string]*tenant
	audit   []AuditRecord
}

func NewMemory() *Memory {
	return &Memory{tenants: map[string]*tenant{}}
}

func (m *Memory) tenant(org string) *tenant {
	found := m.tenants[org]
	if found == nil {
		found = &tenant{
			records: map[recordKey]*memoryRecord{}, streams: map[streamKey]*memoryStream{}, minutes: map[minuteKey]*Totals{},
			routes: map[routeKey]usagewire.Counts{}, days: map[minuteKey]*Totals{}, conflicts: map[recordKey]*Conflict{},
			sites: map[string]string{}, agents: map[string]*memoryAgent{},
		}
		m.tenants[org] = found
	}
	return found
}

func (m *Memory) AddSite(org, site, environment string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tenant(org).sites[site] = environment
}

func (m *Memory) SetAgent(org, agent, site string, active bool, heartbeat time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tenant(org).agents[agent] = &memoryAgent{site: site, active: active, heartbeat: heartbeat}
}

func (m *Memory) AddEvent(org, site, origin, action string, at time.Time) {
	m.AddReason(org, site, origin, action, strings.ToUpper(origin)+"_REFUSED", at)
}

func (m *Memory) AddReason(org, site, origin, action, reason string, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenant(org)
	t.events = append(t.events, memoryEvent{site: site, origin: origin, action: action, reason: reason, at: at})
}

func (m *Memory) RemoveSite(org, site string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return
	}
	for key, record := range t.records {
		if record.site == site {
			delete(t.records, key)
		}
	}
	for key, stream := range t.streams {
		if stream.site == site {
			delete(t.streams, key)
		}
	}
	for key := range t.minutes {
		if key.site == site {
			delete(t.minutes, key)
		}
	}
	for key := range t.routes {
		if key.site == site {
			delete(t.routes, key)
		}
	}
	for key := range t.days {
		if key.site == site {
			delete(t.days, key)
		}
	}
	for key, conflict := range t.conflicts {
		if conflict.SiteID == site {
			delete(t.conflicts, key)
		}
	}
	for key, agent := range t.agents {
		if agent.site == site {
			delete(t.agents, key)
		}
	}
	changes := t.changes[:0]
	for _, item := range t.changes {
		if item.change.SiteID != site {
			changes = append(changes, item)
		}
	}
	t.changes = changes
	events := t.events[:0]
	for _, event := range t.events {
		if event.site != site {
			events = append(events, event)
		}
	}
	t.events = events
	delete(t.sites, site)
}

func (m *Memory) RemoveOrganisation(org string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.tenants, org)
}

func (m *Memory) AuditTrail(org string) []AuditRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []AuditRecord{}
	for _, record := range m.audit {
		if record.Org == org {
			out = append(out, record)
		}
	}
	return out
}

func (m *Memory) Rows(org string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tenants[org]; t != nil {
		return int64(len(t.records))
	}
	return 0
}

func (m *Memory) EventRows(org string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tenants[org]; t != nil {
		return len(t.events)
	}
	return 0
}

func (m *Memory) Holds(org string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return 0
	}
	total := len(t.records) + len(t.streams) + len(t.minutes) + len(t.routes) + len(t.days) + len(t.changes) + len(t.conflicts) + len(t.sites) + len(t.agents) + len(t.events)
	for _, stream := range t.streams {
		total += len(stream.gaps)
	}
	if t.retention != nil {
		total++
	}
	return total
}

func (m *Memory) record(org string, entry AuditEntry) {
	if entry.Action == "" {
		return
	}
	record := AuditRecord{Org: org, Action: entry.Action, TargetType: entry.TargetType, TargetID: entry.TargetID, Reason: entry.Reason, Summary: map[string]any{}}
	for key, value := range entry.Summary {
		record.Summary[key] = value
	}
	if entry.Actor != nil {
		record.ActorKind, record.ActorID = entry.Actor.Kind, entry.Actor.UserID
		if entry.Actor.Kind == "api_key" {
			record.ActorID = entry.Actor.KeyID
		}
	}
	m.audit = append(m.audit, record)
}

func (t *tenant) latest(agent, except string) *memoryStream {
	var best *memoryStream
	for _, stream := range t.streams {
		if stream.agent != agent || stream.epoch == except {
			continue
		}
		if best == nil || stream.newer(best) {
			best = stream
		}
	}
	return best
}

type pending struct {
	minute usagewire.Minute
	digest [32]byte
}

func (m *Memory) Ingest(_ context.Context, org string, in Intake) (IngestResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenant(org)
	out := IngestResult{Gaps: []usagewire.Gap{}}
	fresh := []pending{}
	conflicts := []pending{}
	highest := map[string]uint64{}
	epochs := []string{}
	for _, raw := range ordered(in.Minutes) {
		minute := canonical(raw)
		_, sum, err := encode(minute)
		if err != nil {
			return out, err
		}
		if _, seen := highest[minute.Epoch]; !seen {
			epochs = append(epochs, minute.Epoch)
			if stream := t.streams[streamKey{in.AgentID, minute.Epoch}]; stream != nil {
				highest[minute.Epoch] = stream.maxSeq
			} else {
				highest[minute.Epoch] = 0
			}
		}
		if known := t.records[recordKey{in.AgentID, minute.Epoch, minute.Seq}]; known != nil {
			if known.digest == sum {
				out.Duplicates++
			} else {
				conflicts = append(conflicts, pending{minute: minute, digest: sum})
			}
			continue
		}
		if minute.Seq > highest[minute.Epoch]+MaxSeqJump {
			return IngestResult{Gaps: []usagewire.Gap{}}, ErrSequence
		}
		if minute.Seq > highest[minute.Epoch] {
			highest[minute.Epoch] = minute.Seq
		}
		fresh = append(fresh, pending{minute: minute, digest: sum})
	}
	if len(conflicts) > 0 {
		refused := IngestResult{Gaps: []usagewire.Gap{}}
		for _, item := range conflicts {
			key := recordKey{in.AgentID, item.minute.Epoch, item.minute.Seq}
			found := t.conflicts[key]
			if found == nil {
				found = &Conflict{AgentID: in.AgentID, SiteID: in.SiteID, Epoch: item.minute.Epoch, Seq: item.minute.Seq, Minute: item.minute.Minute, FirstAt: in.Now}
				t.conflicts[key] = found
			}
			found.LastAt = in.Now
			found.Attempts++
			refused.Conflicts = append(refused.Conflicts, RecordKey{Epoch: item.minute.Epoch, Seq: item.minute.Seq})
		}
		return refused, nil
	}
	if in.MaxRows > 0 && int64(len(t.records)+len(fresh)) > in.MaxRows {
		return IngestResult{Gaps: []usagewire.Gap{}}, ErrFull
	}
	if _, known := t.sites[in.SiteID]; !known {
		t.sites[in.SiteID] = in.EnvironmentID
	}
	if _, known := t.agents[in.AgentID]; !known && len(fresh) > 0 {
		t.agents[in.AgentID] = &memoryAgent{site: in.SiteID, active: true}
	}
	for _, item := range fresh {
		minute := item.minute
		key := streamKey{in.AgentID, minute.Epoch}
		stream := t.streams[key]
		if stream == nil {
			if previous := t.latest(in.AgentID, minute.Epoch); previous != nil {
				m.order++
				t.changes = append(t.changes, memoryChange{order: m.order, change: EpochChange{
					AgentID: in.AgentID, SiteID: in.SiteID, PreviousEpoch: previous.epoch, Epoch: minute.Epoch,
					PreviousContiguous: previous.contiguous(), PreviousMaxSeq: previous.maxSeq, PreviousMissing: previous.missing(),
					PreviousLastMinute: previous.lastMinute, FirstMinute: minute.Minute, DetectedAt: in.Now,
				}})
				out.EpochChanges++
			}
			stream = &memoryStream{agent: in.AgentID, site: in.SiteID, epoch: minute.Epoch, firstSeen: in.Now, lastSeen: in.Now, firstMinute: minute.Minute, lastMinute: minute.Minute}
			t.streams[key] = stream
		}
		t.records[recordKey{in.AgentID, minute.Epoch, minute.Seq}] = &memoryRecord{digest: item.digest, site: in.SiteID, minute: minute.Minute}
		slot := minuteKey{in.SiteID, minute.Minute.Unix()}
		if t.minutes[slot] == nil {
			t.minutes[slot] = &Totals{}
		}
		t.minutes[slot].Merge(TotalsOf(minute))
		for _, route := range minute.Routes {
			at := routeKey{in.SiteID, minute.Minute.Unix(), route.RouteID}
			t.routes[at] = t.routes[at].Add(route.Counts)
		}
		switch {
		case minute.Seq > stream.maxSeq:
			if minute.Seq > stream.maxSeq+1 {
				gap := span{From: stream.maxSeq + 1, To: minute.Seq - 1, OpenedAt: in.Now, Before: minute.Minute}
				if stream.maxSeq > 0 {
					gap.After = stream.headMinute
				}
				stream.gaps = append(stream.gaps, gap)
			}
			stream.maxSeq, stream.headMinute = minute.Seq, minute.Minute
		default:
			for index, gap := range stream.gaps {
				if minute.Seq < gap.From || minute.Seq > gap.To {
					continue
				}
				pieces := fill(gap, minute.Seq, minute.Minute)
				if len(pieces) == 0 {
					stream.closed++
				}
				rest := append([]span{}, stream.gaps[index+1:]...)
				stream.gaps = append(append(stream.gaps[:index], pieces...), rest...)
				break
			}
		}
		stream.records++
		stream.lastSeen = in.Now
		if minute.Minute.Before(stream.firstMinute) {
			stream.firstMinute = minute.Minute
		}
		if minute.Minute.After(stream.lastMinute) {
			stream.lastMinute = minute.Minute
		}
		out.Accepted++
	}
	limit := in.MaxGaps
	if limit < 1 {
		limit = MaxReplyGaps
	}
	sort.Strings(epochs)
	for _, epoch := range epochs {
		stream := t.streams[streamKey{in.AgentID, epoch}]
		if stream == nil {
			continue
		}
		for _, gap := range stream.gaps {
			if len(out.Gaps) == limit {
				return out, nil
			}
			out.Gaps = append(out.Gaps, usagewire.Gap{Epoch: epoch, From: gap.From, To: gap.To})
		}
	}
	return out, nil
}

func (t *tenant) visible(site string, query Query) bool {
	if query.Site != "" && site != query.Site {
		return false
	}
	return query.Environment == "" || t.sites[site] == query.Environment
}

func (m *Memory) Totals(_ context.Context, org string, query Query) ([]Bucket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return []Bucket{}, nil
	}
	set := newBucketSet(query)
	from, to := query.From.Unix(), query.To.Unix()
	for key, totals := range t.minutes {
		if key.minute >= from && key.minute < to && t.visible(key.site, query) {
			set.add(key.site, time.Unix(key.minute, 0), totals.clone())
		}
	}
	if query.Days {
		for key, totals := range t.days {
			if key.minute >= from && key.minute < to && t.visible(key.site, query) {
				set.add(key.site, time.Unix(key.minute, 0), totals.clone())
			}
		}
	}
	return set.list(), nil
}

func (m *Memory) Routes(_ context.Context, org string, query Query, limit int) ([]RouteTotal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return []RouteTotal{}, nil
	}
	type pair struct{ site, route string }
	sums := map[pair]usagewire.Counts{}
	from, to := query.From.Unix(), query.To.Unix()
	for key, counts := range t.routes {
		if key.minute >= from && key.minute < to && t.visible(key.site, query) {
			at := pair{key.site, key.route}
			sums[at] = sums[at].Add(counts)
		}
	}
	out := make([]RouteTotal, 0, len(sums))
	for at, counts := range sums {
		out = append(out, RouteTotal{SiteID: at.site, RouteID: at.route, Counts: counts})
	}
	sortRoutes(out)
	if limit = scopeLimit(limit, MaxRoutes+1); len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) Reasons(_ context.Context, org string, query Query, limit int) ([]ReasonTotal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return []ReasonTotal{}, nil
	}
	counts := map[string]uint64{}
	for _, event := range t.events {
		if event.action == "allow" || event.at.Before(query.From) || !event.at.Before(query.To) || !t.visible(event.site, query) {
			continue
		}
		counts[event.reason]++
	}
	out := make([]ReasonTotal, 0, len(counts))
	for reason, count := range counts {
		out = append(out, ReasonTotal{ReasonCode: reason, Count: count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ReasonCode < out[j].ReasonCode
	})
	if limit = scopeLimit(limit, MaxReasons); len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) StoredRows(_ context.Context, org string) (int64, error) {
	return m.Rows(org), nil
}

func (t *tenant) inScope(site, agent string, scope Scope) bool {
	if scope.Site != "" && site != scope.Site {
		return false
	}
	if scope.Agent != "" && agent != scope.Agent {
		return false
	}
	return scope.Environment == "" || t.sites[site] == scope.Environment
}

func (m *Memory) Streams(_ context.Context, org string, scope Scope) ([]Stream, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return []Stream{}, nil
	}
	picked := []*memoryStream{}
	for _, stream := range t.streams {
		if t.inScope(stream.site, stream.agent, scope) {
			picked = append(picked, stream)
		}
	}
	sort.Slice(picked, func(i, j int) bool { return picked[i].newer(picked[j]) })
	if limit := scopeLimit(scope.Limit, MaxStreams+1); len(picked) > limit {
		picked = picked[:limit]
	}
	out := make([]Stream, 0, len(picked))
	for _, stream := range picked {
		out = append(out, Stream{
			AgentID: stream.agent, SiteID: stream.site, EnvironmentID: t.sites[stream.site], Epoch: stream.epoch, Contiguous: stream.contiguous(), MaxSeq: stream.maxSeq,
			Missing: stream.missing(), OpenGaps: len(stream.gaps), Records: stream.records, FirstSeen: stream.firstSeen, LastSeen: stream.lastSeen,
			FirstMinute: stream.firstMinute, LastMinute: stream.lastMinute,
		})
	}
	return out, nil
}

func (m *Memory) Gaps(_ context.Context, org string, scope Scope) ([]GapRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return []GapRecord{}, nil
	}
	out := []GapRecord{}
	for _, stream := range t.streams {
		if !t.inScope(stream.site, stream.agent, scope) {
			continue
		}
		for _, gap := range stream.gaps {
			record := GapRecord{AgentID: stream.agent, SiteID: stream.site, Epoch: stream.epoch, From: gap.From, To: gap.To, OpenedAt: gap.OpenedAt, After: gap.After, Before: gap.Before}
			if overlaps(record.Lower(), record.Upper(), scope.From, scope.To) {
				out = append(out, record)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AgentID != out[j].AgentID {
			return out[i].AgentID < out[j].AgentID
		}
		if out[i].Epoch != out[j].Epoch {
			return out[i].Epoch < out[j].Epoch
		}
		return out[i].From < out[j].From
	})
	if limit := scopeLimit(scope.Limit, MaxGapRows+1); len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) EpochChanges(_ context.Context, org string, scope Scope) ([]EpochChange, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return []EpochChange{}, nil
	}
	picked := []memoryChange{}
	for _, item := range t.changes {
		if t.inScope(item.change.SiteID, item.change.AgentID, scope) && overlaps(item.change.Lower(), item.change.Upper(), scope.From, scope.To) {
			picked = append(picked, item)
		}
	}
	sort.Slice(picked, func(i, j int) bool {
		if !picked[i].change.DetectedAt.Equal(picked[j].change.DetectedAt) {
			return picked[i].change.DetectedAt.After(picked[j].change.DetectedAt)
		}
		return picked[i].order > picked[j].order
	})
	if limit := scopeLimit(scope.Limit, MaxEpochChanges+1); len(picked) > limit {
		picked = picked[:limit]
	}
	out := make([]EpochChange, 0, len(picked))
	for _, item := range picked {
		out = append(out, item.change)
	}
	return out, nil
}

func (m *Memory) Conflicts(_ context.Context, org string, scope Scope) ([]Conflict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return []Conflict{}, nil
	}
	out := []Conflict{}
	for _, conflict := range t.conflicts {
		if !t.inScope(conflict.SiteID, conflict.AgentID, scope) {
			continue
		}
		if !scope.Since.IsZero() && conflict.LastAt.Before(scope.Since) {
			continue
		}
		if !scope.From.IsZero() && conflict.Minute.Before(scope.From) || !scope.To.IsZero() && !conflict.Minute.Before(scope.To) {
			continue
		}
		out = append(out, *conflict)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastAt.Equal(out[j].LastAt) {
			return out[i].LastAt.After(out[j].LastAt)
		}
		if out[i].AgentID != out[j].AgentID {
			return out[i].AgentID < out[j].AgentID
		}
		if out[i].Epoch != out[j].Epoch {
			return out[i].Epoch < out[j].Epoch
		}
		return out[i].Seq < out[j].Seq
	})
	if limit := scopeLimit(scope.Limit, MaxConflicts+1); len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) Agents(_ context.Context, org string) ([]AgentState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return []AgentState{}, nil
	}
	out := make([]AgentState, 0, len(t.agents))
	for id, agent := range t.agents {
		state := AgentState{AgentID: id, SiteID: agent.site, Active: agent.active, LastHeartbeat: agent.heartbeat}
		for _, stream := range t.streams {
			if stream.agent != id {
				continue
			}
			if stream.lastSeen.After(state.LastUsage) {
				state.LastUsage = stream.lastSeen
			}
			if stream.lastMinute.After(state.LastMinute) {
				state.LastMinute = stream.lastMinute
			}
		}
		out = append(out, state)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AgentID < out[j].AgentID })
	if len(out) > MaxAgents {
		out = out[:MaxAgents]
	}
	return out, nil
}

func (m *Memory) Events(_ context.Context, org, site string, from, to time.Time) (EventCounts, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out EventCounts
	t := m.tenants[org]
	if t == nil {
		return out, nil
	}
	for _, event := range t.events {
		if event.site != site || event.action == "allow" || event.at.Before(from) || !event.at.Before(to) {
			continue
		}
		switch event.origin {
		case "validation":
			out.Validation++
		case "security":
			out.Security++
		case "active_restriction":
			out.Restriction++
		default:
			out.Policy++
		}
	}
	return out, nil
}

func (m *Memory) Site(_ context.Context, org, site string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	if t == nil {
		return "", false, nil
	}
	environment, found := t.sites[site]
	return environment, found, nil
}

func (m *Memory) Retention(_ context.Context, org string) (Retention, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tenants[org]; t != nil && t.retention != nil {
		return *t.retention, nil
	}
	return DefaultRetention(), nil
}

func (m *Memory) UpdateRetention(_ context.Context, org string, change func(current Retention) (Retention, AuditEntry, error)) (Retention, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenant(org)
	current := DefaultRetention()
	if t.retention != nil {
		current = *t.retention
	}
	next, entry, err := change(current)
	if err != nil {
		return current, err
	}
	next.Revision = current.Revision + 1
	t.retention = &next
	m.record(org, entry)
	return next, nil
}

func (m *Memory) Cleanup(_ context.Context, now time.Time) (CleanupResult, error) {
	var out CleanupResult
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tenants {
		out.Organisations++
		keep := DefaultRetention()
		if t.retention != nil {
			keep = *t.retention
		}
		eventCut := keep.EventCutoff(now)
		events := t.events[:0]
		for _, event := range t.events {
			if event.at.Before(eventCut) {
				out.Events++
				continue
			}
			events = append(events, event)
		}
		t.events = events
		cut := keep.MinuteCutoff(now)
		written := map[minuteKey]bool{}
		for key, totals := range t.minutes {
			if key.minute >= cut.Unix() {
				continue
			}
			day := minuteKey{key.site, time.Unix(key.minute, 0).UTC().Truncate(Day).Unix()}
			if t.days[day] == nil {
				t.days[day] = &Totals{}
			}
			t.days[day].Merge(*totals)
			written[day] = true
			delete(t.minutes, key)
			out.Minutes++
		}
		out.Days += int64(len(written))
		for key := range t.routes {
			if key.minute < cut.Unix() {
				delete(t.routes, key)
			}
		}
		for key, record := range t.records {
			if record.minute.Before(cut) {
				delete(t.records, key)
				out.Records++
			}
		}
		summaryCut := keep.SummaryCutoff(now).Unix()
		for key := range t.days {
			if key.minute < summaryCut {
				delete(t.days, key)
				out.ExpiredDays++
			}
		}
		for key, stream := range t.streams {
			out.Gaps += stream.closed
			stream.closed = 0
			gaps := stream.gaps[:0]
			for _, gap := range stream.gaps {
				if gap.Before.Before(cut) {
					out.Gaps++
					continue
				}
				gaps = append(gaps, gap)
			}
			stream.gaps = gaps
			if stream.lastMinute.Before(cut) && t.latest(stream.agent, "") != stream {
				delete(t.streams, key)
				out.Streams++
				for at := range t.conflicts {
					if at.agent == key.agent && at.epoch == key.epoch {
						delete(t.conflicts, at)
					}
				}
			}
		}
		changes := t.changes[:0]
		for _, item := range t.changes {
			if !item.change.DetectedAt.Before(cut) {
				changes = append(changes, item)
			}
		}
		t.changes = changes
		for key, conflict := range t.conflicts {
			if conflict.LastAt.Before(cut) {
				delete(t.conflicts, key)
			}
		}
	}
	return out, nil
}
