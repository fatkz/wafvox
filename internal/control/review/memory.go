package review

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"wafcore/internal/aisample"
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

type memoryReview struct {
	review Review
	seq    int64
	lease  time.Time
}

type memoryReservation struct {
	org     string
	month   string
	amount  int64
	expires time.Time
	expired bool
}

type memoryRecommendation struct {
	rec  Recommendation
	seq  int64
	busy bool
}

type Memory struct {
	mu           sync.Mutex
	seq          int64
	incarnations int64
	turn         int64
	turns        map[string]int64
	settings     map[string]Settings
	connections  map[string]map[string]Connection
	health       map[string]Health
	reviews      map[string]map[string]*memoryReview
	budgets      map[string]*Budget
	reservations map[string]*memoryReservation
	recs         map[string]map[string]*memoryRecommendation
	audit        []AuditRecord
}

func NewMemory() *Memory {
	return &Memory{
		settings:     map[string]Settings{},
		connections:  map[string]map[string]Connection{},
		turns:        map[string]int64{},
		health:       map[string]Health{},
		reviews:      map[string]map[string]*memoryReview{},
		budgets:      map[string]*Budget{},
		reservations: map[string]*memoryReservation{},
		recs:         map[string]map[string]*memoryRecommendation{},
	}
}

func cloneSample(in aisample.Sample) aisample.Sample {
	out := in
	out.Outline.Params = append([]aisample.Shape(nil), in.Outline.Params...)
	out.Outline.Files = append([]aisample.FileShape(nil), in.Outline.Files...)
	return out
}

func cloneScores(in map[string]float64) map[string]float64 {
	if in == nil {
		return nil
	}
	out := make(map[string]float64, len(in))
	for name, score := range in {
		out[name] = score
	}
	return out
}

func cloneReview(in Review) Review {
	out := in
	out.Sample = cloneSample(in.Sample)
	out.Scores = cloneScores(in.Scores)
	return out
}

func cloneRecommendation(in Recommendation) Recommendation {
	out := in
	out.Examples = append([]Example(nil), in.Examples...)
	if in.Proposal != nil {
		proposal := *in.Proposal
		out.Proposal = &proposal
	}
	if in.Feedback != nil {
		feedback := *in.Feedback
		out.Feedback = &feedback
	}
	return out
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

func (m *Memory) Settings(_ context.Context, org string) (Settings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if found, ok := m.settings[org]; ok {
		return found, nil
	}
	return DefaultSettings(), nil
}

func (m *Memory) UpdateSettings(_ context.Context, org string, change func(current Settings) (Settings, AuditEntry, error)) (Settings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.settings[org]
	if !ok {
		current = DefaultSettings()
	}
	next, entry, err := change(current)
	if err != nil {
		return current, err
	}
	next.Revision = current.Revision + 1
	m.settings[org] = next
	m.record(org, entry)
	return next, nil
}

func cloneConnection(in Connection) Connection {
	out := in
	out.SealedKey = append([]byte(nil), in.SealedKey...)
	if len(in.SealedKey) == 0 {
		out.SealedKey = nil
	}
	return out
}

func (m *Memory) Connection(_ context.Context, org, kind string) (Connection, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	found, ok := m.connections[org][kind]
	return cloneConnection(found), ok, nil
}

func (m *Memory) Connections(_ context.Context, org string) ([]Connection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Connection, 0, len(m.connections[org]))
	for _, found := range m.connections[org] {
		out = append(out, cloneConnection(found))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out, nil
}

func (m *Memory) SaveConnection(_ context.Context, org, kind string, change func(current Connection, found bool) (Connection, AuditEntry, error)) (Connection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, found := m.connections[org][kind]
	next, entry, err := change(cloneConnection(current), found)
	if err != nil {
		return Connection{}, err
	}
	next.Kind, next.Revision, next.Incarnation = kind, current.Revision+1, current.Incarnation
	if !found {
		m.incarnations++
		next.Incarnation = m.incarnations
	}
	if m.connections[org] == nil {
		m.connections[org] = map[string]Connection{}
	}
	m.connections[org][kind] = cloneConnection(next)
	m.record(org, entry)
	return cloneConnection(next), nil
}

func (m *Memory) DeleteConnection(_ context.Context, org, kind string, entry AuditEntry) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, found := m.connections[org][kind]; !found {
		return false, nil
	}
	delete(m.connections[org], kind)
	m.record(org, entry)
	return true, nil
}

func (m *Memory) Health(_ context.Context, org string) (Health, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health[org], nil
}

func (m *Memory) SetHealth(_ context.Context, org string, health Health) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.health[org] = health
	return nil
}

func (m *Memory) Enqueue(_ context.Context, org string, batch []Queued, limits IntakeLimits, now time.Time) (IntakeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.reviews[org]
	if rows == nil {
		rows = map[string]*memoryReview{}
		m.reviews[org] = rows
	}
	depth, minute := 0, 0
	for _, row := range rows {
		if row.review.State == StateQueued || row.review.State == StateReviewing {
			depth++
		}
		if row.review.ReceivedAt.After(now.Add(-time.Minute)) {
			minute++
		}
	}
	var out IntakeResult
	for _, item := range batch {
		if _, known := rows[item.Sample.ID]; known {
			out.Duplicates++
			continue
		}
		if minute >= limits.PerMinute {
			out.DroppedMinute++
			continue
		}
		if depth >= limits.Queue {
			out.DroppedQueue++
			continue
		}
		m.seq++
		rows[item.Sample.ID] = &memoryReview{seq: m.seq, review: Review{Org: org, ID: item.Sample.ID, SiteID: item.SiteID, AgentID: item.AgentID, Sample: cloneSample(item.Sample), ReceivedAt: now, State: StateQueued}}
		depth++
		minute++
		out.Accepted++
	}
	return out, nil
}

func (m *Memory) Claim(_ context.Context, now time.Time, lease time.Duration, skip []string) (*Review, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	older := func(row, than *memoryReview) bool {
		return row.review.ReceivedAt.Before(than.review.ReceivedAt) || row.review.ReceivedAt.Equal(than.review.ReceivedAt) && row.seq < than.seq
	}
	var best *memoryReview
	fewest, earliest := 0, int64(0)
	for org, rows := range m.reviews {
		if m.health[org].PausedUntil.After(now) || slices.Contains(skip, org) {
			continue
		}
		var head *memoryReview
		held := 0
		for _, row := range rows {
			if row.review.State == StateReviewing && row.lease.After(now) {
				held++
				continue
			}
			ready := row.review.State == StateQueued || row.review.State == StateReviewing
			if !ready || row.review.ReceivedAt.After(now) {
				continue
			}
			if head == nil || older(row, head) {
				head = row
			}
		}
		if head == nil {
			continue
		}
		turn := m.turns[org]
		if best == nil || held < fewest || held == fewest && (turn < earliest || turn == earliest && older(head, best)) {
			best, fewest, earliest = head, held, turn
		}
	}
	if best == nil {
		return nil, nil
	}
	m.turn++
	m.turns[best.review.Org] = m.turn
	best.review.State = StateReviewing
	best.review.Attempts++
	best.lease = now.Add(lease)
	out := cloneReview(best.review)
	return &out, nil
}

func (m *Memory) Requeue(_ context.Context, org, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	row := m.reviews[org][id]
	if row == nil {
		return ErrNotFound
	}
	if row.review.State != StateReviewing {
		return ErrConflict
	}
	row.review.State = StateQueued
	row.lease = time.Time{}
	return nil
}

func (m *Memory) Postpone(_ context.Context, org, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	row := m.reviews[org][id]
	if row == nil {
		return ErrNotFound
	}
	if row.review.State != StateReviewing {
		return ErrConflict
	}
	row.review.State = StateQueued
	row.review.Attempts = max(row.review.Attempts-1, 0)
	row.lease = time.Time{}
	return nil
}

func (m *Memory) Finish(_ context.Context, org, id string, outcome Outcome) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	row := m.reviews[org][id]
	if row == nil {
		return ErrNotFound
	}
	if row.review.State != StateReviewing && row.review.State != StateQueued {
		return ErrConflict
	}
	row.review.State = outcome.State
	row.review.Scores = cloneScores(outcome.Scores)
	row.review.Provider, row.review.Model = outcome.Provider, outcome.Model
	row.review.InputTokens, row.review.CachedInputTokens, row.review.OutputTokens = outcome.InputTokens, outcome.CachedInputTokens, outcome.OutputTokens
	row.review.CostNanoUSD, row.review.LatencyMS = outcome.CostNanoUSD, outcome.LatencyMS
	row.review.ErrorClass, row.review.FinishedAt = outcome.ErrorClass, outcome.FinishedAt
	row.lease = time.Time{}
	return nil
}

func (m *Memory) sorted(org string) []*memoryReview {
	rows := make([]*memoryReview, 0, len(m.reviews[org]))
	for _, row := range m.reviews[org] {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].seq > rows[j].seq })
	return rows
}

func (m *Memory) Reviews(_ context.Context, org string, filter ReviewFilter) ([]Review, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Review{}
	passed := filter.After == ""
	if !passed && m.reviews[org][filter.After] == nil {
		return out, nil
	}
	for _, row := range m.sorted(org) {
		if !passed {
			passed = row.review.ID == filter.After
			continue
		}
		if filter.State != "" && row.review.State != filter.State {
			continue
		}
		if filter.Limit > 0 && len(out) >= filter.Limit {
			break
		}
		out = append(out, cloneReview(row.review))
	}
	return out, nil
}

func (m *Memory) Group(_ context.Context, org string, key GroupKey, since time.Time, limit int) ([]Review, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Review{}
	for _, row := range m.reviews[org] {
		review := row.review
		if review.State != StateReviewed || !review.FinishedAt.After(since) {
			continue
		}
		if review.SiteID != key.SiteID || review.Sample.RouteID != key.RouteID || review.Sample.Field.Location != key.Location || review.Sample.Field.Name != key.Field {
			continue
		}
		if review.Sample.Trigger != key.Trigger || review.Provider != key.Provider || review.Model != key.Model {
			continue
		}
		out = append(out, cloneReview(review))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].FinishedAt.Equal(out[j].FinishedAt) {
			return out[i].FinishedAt.After(out[j].FinishedAt)
		}
		return out[i].ID > out[j].ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) Counts(_ context.Context, org string) (map[string]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int{}
	for _, row := range m.reviews[org] {
		out[row.review.State]++
	}
	return out, nil
}

func (m *Memory) budget(org, month string) *Budget {
	key := org + "/" + month
	found := m.budgets[key]
	if found == nil {
		found = &Budget{Month: month}
		m.budgets[key] = found
	}
	return found
}

func (m *Memory) sweep(now time.Time) {
	for _, held := range m.reservations {
		if !held.expired && !held.expires.After(now) {
			held.expired = true
			m.budget(held.org, held.month).UnreconciledNanoUSD += held.amount
		}
	}
}

func (m *Memory) reserved(org, month string) int64 {
	var total int64
	for _, held := range m.reservations {
		if held.org == org && held.month == month && !held.expired {
			total += held.amount
		}
	}
	return total
}

func (m *Memory) Reserve(_ context.Context, org, month string, amount, limit int64, now time.Time, ttl time.Duration) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if amount <= 0 {
		return "", ErrConflict
	}
	m.sweep(now)
	state := m.budget(org, month)
	if state.SpentNanoUSD+state.UnreconciledNanoUSD+m.reserved(org, month)+amount > limit {
		return "", ErrBudgetExceeded
	}
	m.seq++
	id := "res_" + strconv.FormatInt(m.seq, 10)
	m.reservations[id] = &memoryReservation{org: org, month: month, amount: amount, expires: now.Add(ttl)}
	return id, nil
}

func (m *Memory) take(org, reservation string) (*memoryReservation, error) {
	held := m.reservations[reservation]
	if held == nil || held.org != org {
		return nil, ErrNotFound
	}
	delete(m.reservations, reservation)
	if held.expired {
		m.budget(org, held.month).UnreconciledNanoUSD -= held.amount
	}
	return held, nil
}

func (m *Memory) Settle(_ context.Context, org, reservation string, spent, unreconciled int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	held, err := m.take(org, reservation)
	if err != nil {
		return err
	}
	state := m.budget(org, held.month)
	state.SpentNanoUSD += spent
	state.UnreconciledNanoUSD += unreconciled
	return nil
}

func (m *Memory) Release(_ context.Context, org, reservation string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.take(org, reservation)
	return err
}

func (m *Memory) Budget(_ context.Context, org, month string, now time.Time) (Budget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep(now)
	out := *m.budget(org, month)
	out.ReservedNanoUSD = m.reserved(org, month)
	return out, nil
}

func (m *Memory) RecommendationCutoff(_ context.Context, org string, key RecommendationKey) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var latest time.Time
	for _, row := range m.recs[org] {
		if row.rec.Key == key && row.rec.State != RecommendationOpen && row.rec.DecidedAt.After(latest) {
			latest = row.rec.DecidedAt
		}
	}
	return latest, nil
}

func (m *Memory) UpsertOpenRecommendation(_ context.Context, org string, rec Recommendation) (Recommendation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.recs[org]
	if rows == nil {
		rows = map[string]*memoryRecommendation{}
		m.recs[org] = rows
	}
	for _, row := range rows {
		if row.rec.Key != rec.Key || row.rec.State != RecommendationOpen {
			continue
		}
		if rec.UpdatedAt.Before(row.rec.UpdatedAt) {
			return cloneRecommendation(row.rec), nil
		}
		fresh := cloneRecommendation(rec)
		fresh.ID, fresh.Org, fresh.State, fresh.CreatedAt, fresh.Feedback = row.rec.ID, org, RecommendationOpen, row.rec.CreatedAt, row.rec.Feedback
		row.rec = fresh
		return cloneRecommendation(row.rec), nil
	}
	m.seq++
	fresh := cloneRecommendation(rec)
	fresh.Org, fresh.State = org, RecommendationOpen
	rows[fresh.ID] = &memoryRecommendation{rec: fresh, seq: m.seq}
	return cloneRecommendation(fresh), nil
}

func (m *Memory) Recommendations(_ context.Context, org string, filter RecommendationFilter) ([]Recommendation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := make([]*memoryRecommendation, 0, len(m.recs[org]))
	for _, row := range m.recs[org] {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].seq > rows[j].seq })
	out := []Recommendation{}
	passed := filter.After == ""
	if !passed && m.recs[org][filter.After] == nil {
		return out, nil
	}
	for _, row := range rows {
		if !passed {
			passed = row.rec.ID == filter.After
			continue
		}
		if filter.State != "" && row.rec.State != filter.State {
			continue
		}
		if filter.Limit > 0 && len(out) >= filter.Limit {
			break
		}
		out = append(out, cloneRecommendation(row.rec))
	}
	return out, nil
}

func (m *Memory) Recommendation(_ context.Context, org, id string) (Recommendation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row := m.recs[org][id]
	if row == nil {
		return Recommendation{}, ErrNotFound
	}
	return cloneRecommendation(row.rec), nil
}

func (m *Memory) DecideRecommendation(_ context.Context, org, id string, decision Decision, entry AuditEntry, apply func(rec Recommendation) (int64, error)) (Recommendation, error) {
	m.mu.Lock()
	row := m.recs[org][id]
	if row == nil {
		m.mu.Unlock()
		return Recommendation{}, ErrNotFound
	}
	if row.busy {
		m.mu.Unlock()
		return Recommendation{}, ErrBusy
	}
	if row.rec.State != RecommendationOpen {
		m.mu.Unlock()
		return Recommendation{}, ErrConflict
	}
	row.busy = true
	snapshot := cloneRecommendation(row.rec)
	m.mu.Unlock()
	var revision int64
	var err error
	if apply != nil {
		revision, err = apply(snapshot)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	row.busy = false
	if err != nil {
		return Recommendation{}, err
	}
	row.rec.State, row.rec.DecidedBy, row.rec.DecidedAt, row.rec.DecisionNote = decision.State, decision.By, decision.At, decision.Note
	row.rec.DraftRevision, row.rec.UpdatedAt = revision, decision.At
	if entry.Summary == nil {
		entry.Summary = map[string]any{}
	}
	if apply != nil {
		entry.Summary["draft_revision"] = revision
	}
	m.record(org, entry)
	return cloneRecommendation(row.rec), nil
}

func (m *Memory) RecommendationFeedback(_ context.Context, org, id string, feedback Feedback, entry AuditEntry) (Recommendation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row := m.recs[org][id]
	if row == nil {
		return Recommendation{}, ErrNotFound
	}
	kept := feedback
	row.rec.Feedback = &kept
	m.record(org, entry)
	return cloneRecommendation(row.rec), nil
}

func (m *Memory) Audit(_ context.Context, org string, entry AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.record(org, entry)
	return nil
}

var _ Store = (*Memory)(nil)
