package alerts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"wafcore/internal/ids"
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

type Mail struct {
	Recipient string
	Kind      string
	Subject   string
	Body      string
}

type memoryMember struct {
	email  string
	role   string
	active bool
}

type memoryDelivery struct {
	delivery Delivery
	body     []byte
	lease    time.Time
	seq      int64
}

type memoryOrg struct {
	name       string
	active     bool
	dormant    bool
	stated     bool
	seeded     bool
	lastSlot   int64
	rules      []*Rule
	alerts     []*Alert
	endpoints  []*Endpoint
	deliveries []*memoryDelivery
	members    []memoryMember
}

type Memory struct {
	mu      sync.Mutex
	seq     int64
	orgs    map[string]*memoryOrg
	audit   []AuditRecord
	mailbox map[string][]Mail
}

func NewMemory() *Memory {
	return &Memory{orgs: map[string]*memoryOrg{}, mailbox: map[string][]Mail{}}
}

func (m *Memory) slot(org string) *memoryOrg {
	found := m.orgs[org]
	if found == nil {
		found = &memoryOrg{}
		m.orgs[org] = found
	}
	return found
}

func (m *Memory) SetOrganisation(org string, active bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.slot(org).active = active
}

func (m *Memory) SetName(org, name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.slot(org).name = name
}

func (m *Memory) SetMember(org, email, role string, active bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.slot(org)
	for index := range held.members {
		if held.members[index].email == email {
			held.members[index].role, held.members[index].active = role, active
			return
		}
	}
	held.members = append(held.members, memoryMember{email: email, role: role, active: active})
}

func (m *Memory) Mailbox(recipient string) []Mail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Mail(nil), m.mailbox[recipient]...)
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

func (m *Memory) Holds(org string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.orgs[org]
	if held == nil {
		return 0
	}
	total := len(held.rules) + len(held.alerts) + len(held.endpoints) + len(held.deliveries)
	if held.stated {
		total++
	}
	return total
}

func (m *Memory) record(org string, entry AuditEntry) {
	if entry.Actor == nil || entry.Action == "" {
		return
	}
	record := AuditRecord{Org: org, ActorKind: entry.Actor.Kind, ActorID: actorID(entry.Actor), Action: entry.Action, TargetType: entry.TargetType, TargetID: entry.TargetID, Reason: entry.Reason, Summary: map[string]any{}}
	for key, value := range entry.Summary {
		record.Summary[key] = value
	}
	m.audit = append(m.audit, record)
}

func (m *Memory) live(org string) *memoryOrg {
	held := m.orgs[org]
	if held == nil || !held.active {
		return nil
	}
	return held
}

func (m *Memory) seed(org string, held *memoryOrg, now time.Time) {
	held.stated = true
	if held.seeded {
		return
	}
	held.seeded = true
	for _, rule := range DefaultRules(now) {
		stored := cloneRule(rule)
		stored.Org = org
		held.rules = append(held.rules, &stored)
	}
}

func (m *Memory) SetDormant(org string, dormant bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.slot(org).dormant = dormant
}

func (held *memoryOrg) firing() bool {
	for _, alert := range held.alerts {
		if alert.State == StateFiring {
			return true
		}
	}
	return false
}

func (m *Memory) Organisations(_ context.Context, every bool) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []string{}
	for org, held := range m.orgs {
		if held.active && (every || !held.dormant || held.firing()) {
			out = append(out, org)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (m *Memory) Rules(_ context.Context, org string, now time.Time) ([]Rule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Rule{}
	held := m.orgs[org]
	if held == nil {
		return out, nil
	}
	if held.active {
		m.seed(org, held, now)
	}
	for _, rule := range held.rules {
		out = append(out, cloneRule(*rule))
	}
	return out, nil
}

func (m *Memory) CreateRule(_ context.Context, org string, rule Rule, limit int, entry AuditEntry) (Rule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.live(org)
	if held == nil {
		return Rule{}, ErrNotFound
	}
	m.seed(org, held, rule.CreatedAt)
	if len(held.rules) >= limit {
		return Rule{}, ErrLimit
	}
	stored := cloneRule(rule)
	stored.Org, stored.Revision = org, 1
	held.rules = append(held.rules, &stored)
	m.record(org, entry)
	return cloneRule(stored), nil
}

func (m *Memory) UpdateRule(_ context.Context, org, id string, change func(current Rule) (Rule, AuditEntry, error)) (Rule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.orgs[org]
	if held == nil {
		return Rule{}, ErrNotFound
	}
	for index, rule := range held.rules {
		if rule.ID != id {
			continue
		}
		next, entry, err := change(cloneRule(*rule))
		if err != nil {
			return Rule{}, err
		}
		stored := cloneRule(next)
		stored.ID, stored.Org, stored.Kind, stored.Default, stored.CreatedAt, stored.Revision = rule.ID, org, rule.Kind, rule.Default, rule.CreatedAt, rule.Revision+1
		held.rules[index] = &stored
		m.record(org, entry)
		return cloneRule(stored), nil
	}
	return Rule{}, ErrNotFound
}

func (held *memoryOrg) dropAlerts(gone func(alert *Alert) bool) int {
	removed := map[string]bool{}
	kept := held.alerts[:0:0]
	for _, alert := range held.alerts {
		if gone(alert) {
			removed[alert.ID] = true
			continue
		}
		kept = append(kept, alert)
	}
	held.alerts = kept
	held.dropDeliveries(func(item *memoryDelivery) bool { return item.delivery.AlertID != "" && removed[item.delivery.AlertID] })
	return len(removed)
}

func (held *memoryOrg) dropDeliveries(gone func(item *memoryDelivery) bool) int {
	kept := held.deliveries[:0:0]
	removed := 0
	for _, item := range held.deliveries {
		if gone(item) {
			removed++
			continue
		}
		kept = append(kept, item)
	}
	held.deliveries = kept
	return removed
}

func (m *Memory) DeleteRule(_ context.Context, org, id string, entry AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.orgs[org]
	if held == nil {
		return ErrNotFound
	}
	for index, rule := range held.rules {
		if rule.ID != id {
			continue
		}
		held.rules = append(held.rules[:index:index], held.rules[index+1:]...)
		held.dropAlerts(func(alert *Alert) bool { return alert.RuleID == id })
		m.record(org, entry)
		return nil
	}
	return ErrNotFound
}

func (held *memoryOrg) alert(id string) *Alert {
	for _, alert := range held.alerts {
		if alert.ID == id {
			return alert
		}
	}
	return nil
}

func (held *memoryOrg) rule(id string) *Rule {
	for _, rule := range held.rules {
		if rule.ID == id {
			return rule
		}
	}
	return nil
}

func (held *memoryOrg) holds(digest []byte, except string) bool {
	for _, endpoint := range held.endpoints {
		if endpoint.ID != except && bytes.Equal(endpoint.URLDigest, digest) {
			return true
		}
	}
	return false
}

type dumpedEndpoint struct {
	Endpoint  Endpoint
	Sealed    string
	SealedURL string
	URLDigest string
}

type dumpedDelivery struct {
	Delivery Delivery
	Body     string
}

func (m *Memory) Dump(org string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.orgs[org]
	if held == nil {
		return "{}"
	}
	out := struct {
		Rules      []Rule
		Alerts     []Alert
		Endpoints  []dumpedEndpoint
		Deliveries []dumpedDelivery
		Audit      []AuditRecord
		Mail       []Mail
	}{}
	for _, rule := range held.rules {
		out.Rules = append(out.Rules, *rule)
	}
	for _, alert := range held.alerts {
		out.Alerts = append(out.Alerts, *alert)
	}
	for _, endpoint := range held.endpoints {
		out.Endpoints = append(out.Endpoints, dumpedEndpoint{Endpoint: *endpoint, Sealed: string(endpoint.Sealed), SealedURL: string(endpoint.SealedURL), URLDigest: string(endpoint.URLDigest)})
	}
	for _, item := range held.deliveries {
		out.Deliveries = append(out.Deliveries, dumpedDelivery{Delivery: item.delivery, Body: string(item.body)})
	}
	for _, record := range m.audit {
		if record.Org == org {
			out.Audit = append(out.Audit, record)
		}
	}
	for _, member := range held.members {
		out.Mail = append(out.Mail, m.mailbox[member.email]...)
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func (held *memoryOrg) endpoint(id string) *Endpoint {
	for _, endpoint := range held.endpoints {
		if endpoint.ID == id {
			return endpoint
		}
	}
	return nil
}

func (m *Memory) push(held *memoryOrg, delivery Delivery, body []byte) *memoryDelivery {
	m.seq++
	item := &memoryDelivery{delivery: delivery, body: append([]byte(nil), body...), seq: m.seq}
	held.deliveries = append(held.deliveries, item)
	return item
}

func (m *Memory) fanOut(org string, held *memoryOrg, round Round, notices []Notice, out *Outcome) {
	at := round.At
	for _, notice := range notices {
		base := Delivery{Org: org, AlertID: notice.AlertID, RuleID: notice.RuleID, Event: notice.Event, Sequence: notice.Sequence, CreatedAt: at, NextAttemptAt: at, ExpiresAt: at.Add(round.FanOut.Deadline)}
		for _, endpoint := range held.endpoints {
			if !endpoint.Enabled || !contains(notice.Channels, endpoint.Kind) {
				continue
			}
			pending := 0
			for _, item := range held.deliveries {
				if item.delivery.EndpointID == endpoint.ID && (item.delivery.State == DeliveryQueued || item.delivery.State == DeliverySending) {
					pending++
				}
			}
			row := base
			row.ID, row.Channel, row.EndpointID, row.State = ids.NewAt("dlv_", at), endpoint.Kind, endpoint.ID, DeliveryQueued
			if pending >= round.FanOut.QueuePerEndpoint {
				row.State, row.ErrorClass, row.FinishedAt = DeliveryDropped, ErrorQueueFull, at
				m.push(held, row, nil)
				out.Dropped++
				continue
			}
			m.push(held, row, notice.Body)
			out.Queued++
		}
		if !contains(notice.Channels, ChannelEmail) {
			continue
		}
		recent := 0
		for _, item := range held.deliveries {
			if item.delivery.Channel == ChannelEmail && item.delivery.State == DeliveryDelivered && item.delivery.CreatedAt.After(at.Add(-time.Hour)) {
				recent++
			}
		}
		recipients := []string{}
		for _, member := range held.members {
			if member.active && contains(round.FanOut.MailRoles, member.role) {
				recipients = append(recipients, member.email)
			}
		}
		sort.Strings(recipients)
		if len(recipients) > round.FanOut.MailRecipients {
			recipients = recipients[:round.FanOut.MailRecipients]
		}
		row := base
		row.ID, row.Channel, row.FinishedAt = ids.NewAt("dlv_", at), ChannelEmail, at
		switch {
		case recent >= round.FanOut.MailPerHour:
			row.State, row.ErrorClass = DeliveryDropped, ErrorMailRate
			out.MailDropped++
		case len(recipients) == 0:
			row.State, row.ErrorClass = DeliveryDropped, ErrorNoRecipients
			out.MailDropped++
		default:
			row.State, row.Attempts, row.Recipients = DeliveryDelivered, 1, len(recipients)
			for _, recipient := range recipients {
				m.mailbox[recipient] = append(m.mailbox[recipient], Mail{Recipient: recipient, Kind: "alert", Subject: notice.MailSubject, Body: notice.MailBody})
			}
			out.Mailed++
		}
		m.push(held, row, nil)
	}
}

func (m *Memory) Evaluate(_ context.Context, round Round, decide func(snapshot Snapshot) (Changes, error)) (Outcome, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.live(round.Org)
	if held == nil {
		return Outcome{}, nil
	}
	if held.stated && round.Slot <= held.lastSlot {
		return Outcome{}, nil
	}
	seeded, stated, rules := held.seeded, held.stated, held.rules
	m.seed(round.Org, held, round.At)
	undo := func() { held.seeded, held.stated, held.rules = seeded, stated, rules }
	snapshot := Snapshot{}
	for _, rule := range held.rules {
		snapshot.Rules = append(snapshot.Rules, cloneRule(*rule))
	}
	for _, alert := range held.alerts {
		if alert.State == StateFiring {
			snapshot.Open = append(snapshot.Open, cloneAlert(*alert))
		}
	}
	changes, err := decide(snapshot)
	if err != nil {
		undo()
		return Outcome{}, err
	}
	firing := map[string]bool{}
	for _, alert := range held.alerts {
		if alert.State == StateFiring {
			firing[alert.RuleID+"\x00"+alert.Key] = true
		}
	}
	for _, updated := range changes.Updated {
		current := held.alert(updated.ID)
		if current == nil {
			undo()
			return Outcome{}, ErrNotFound
		}
		if current.State == StateFiring && updated.State != StateFiring {
			delete(firing, current.RuleID+"\x00"+current.Key)
		}
	}
	for _, opened := range changes.Opened {
		key := opened.RuleID + "\x00" + opened.Key
		if held.rule(opened.RuleID) == nil || held.alert(opened.ID) != nil {
			undo()
			return Outcome{}, ErrNotFound
		}
		if opened.State == StateFiring && firing[key] {
			undo()
			return Outcome{}, ErrConflict
		}
		firing[key] = true
	}
	for _, updated := range changes.Updated {
		current := held.alert(updated.ID)
		stored := cloneAlert(updated)
		stored.Org, stored.RuleID, stored.Key, stored.OpenedAt = round.Org, current.RuleID, current.Key, current.OpenedAt
		stored.MutedUntil, stored.MuteReason, stored.MutedBy = current.MutedUntil, current.MuteReason, current.MutedBy
		*current = stored
	}
	for _, opened := range changes.Opened {
		stored := cloneAlert(opened)
		stored.Org = round.Org
		held.alerts = append(held.alerts, &stored)
	}
	out := Outcome{Applied: true}
	m.fanOut(round.Org, held, round, changes.Notices, &out)
	held.lastSlot = round.Slot
	return out, nil
}

func (m *Memory) Alerts(_ context.Context, org string, filter AlertFilter) ([]Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Alert{}
	held := m.orgs[org]
	if held == nil {
		return out, nil
	}
	start := len(held.alerts) - 1
	if filter.After != "" {
		start = -1
		for index, alert := range held.alerts {
			if alert.ID == filter.After {
				start = index - 1
			}
		}
	}
	for index := start; index >= 0 && len(out) < max(filter.Limit, 1); index-- {
		alert := held.alerts[index]
		switch {
		case filter.State != "" && alert.State != filter.State,
			filter.Muted > 0 && !alert.Muted(filter.At), filter.Muted < 0 && alert.Muted(filter.At),
			filter.Kind != "" && alert.Kind != filter.Kind, filter.Severity != "" && alert.Severity != filter.Severity,
			filter.SiteID != "" && alert.SiteID != filter.SiteID, filter.RuleID != "" && alert.RuleID != filter.RuleID:
			continue
		}
		out = append(out, cloneAlert(*alert))
	}
	return out, nil
}

func (m *Memory) Alert(_ context.Context, org, id string) (Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if held := m.orgs[org]; held != nil {
		if alert := held.alert(id); alert != nil {
			return cloneAlert(*alert), nil
		}
	}
	return Alert{}, ErrNotFound
}

func (m *Memory) SetMute(_ context.Context, org, id string, mute Mute, entry AuditEntry) (Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.orgs[org]
	if held == nil || held.alert(id) == nil {
		return Alert{}, ErrNotFound
	}
	alert := held.alert(id)
	if alert.State != StateFiring {
		return Alert{}, ErrConflict
	}
	alert.MutedUntil, alert.MuteReason, alert.MutedBy = mute.Until, mute.Reason, mute.By
	if mute.Until.IsZero() {
		alert.MuteReason, alert.MutedBy = "", ""
	}
	m.record(org, entry)
	return cloneAlert(*alert), nil
}

func (m *Memory) Endpoints(_ context.Context, org string) ([]Endpoint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Endpoint{}
	if held := m.orgs[org]; held != nil {
		for _, endpoint := range held.endpoints {
			out = append(out, cloneEndpoint(*endpoint))
		}
	}
	return out, nil
}

func (m *Memory) Endpoint(_ context.Context, org, id string) (Endpoint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if held := m.orgs[org]; held != nil {
		if endpoint := held.endpoint(id); endpoint != nil {
			return cloneEndpoint(*endpoint), nil
		}
	}
	return Endpoint{}, ErrNotFound
}

func (m *Memory) CreateEndpoint(_ context.Context, org string, endpoint Endpoint, limit int, entry AuditEntry) (Endpoint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.live(org)
	if held == nil {
		return Endpoint{}, ErrNotFound
	}
	if len(held.endpoints) >= limit {
		return Endpoint{}, ErrLimit
	}
	if len(endpoint.URLDigest) != sha256.Size || len(endpoint.SealedURL) == 0 || endpoint.Target == "" || !contains(endpointKinds, endpoint.Kind) {
		return Endpoint{}, ErrConflict
	}
	if held.holds(endpoint.URLDigest, "") {
		return Endpoint{}, ErrDuplicate
	}
	stored := cloneEndpoint(endpoint)
	stored.Org = org
	held.endpoints = append(held.endpoints, &stored)
	m.record(org, entry)
	return cloneEndpoint(stored), nil
}

func (m *Memory) UpdateEndpoint(_ context.Context, org, id string, now time.Time, change func(current Endpoint) (Endpoint, AuditEntry, error)) (Endpoint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.orgs[org]
	if held == nil || held.endpoint(id) == nil {
		return Endpoint{}, ErrNotFound
	}
	current := held.endpoint(id)
	next, entry, err := change(cloneEndpoint(*current))
	if err != nil {
		return Endpoint{}, err
	}
	if len(next.URLDigest) != sha256.Size || len(next.SealedURL) == 0 || next.Target == "" {
		return Endpoint{}, ErrConflict
	}
	if held.holds(next.URLDigest, id) {
		return Endpoint{}, ErrDuplicate
	}
	next = cloneEndpoint(next)
	current.Target, current.SealedURL, current.URLDigest = next.Target, next.SealedURL, next.URLDigest
	current.Enabled, current.Sealed, current.SecretVersion = next.Enabled, next.Sealed, next.SecretVersion
	current.UpdatedAt, current.UpdatedBy = next.UpdatedAt, next.UpdatedBy
	if !current.Enabled {
		for _, item := range held.deliveries {
			if item.delivery.EndpointID == id && item.delivery.State == DeliveryQueued {
				item.delivery.State, item.delivery.ErrorClass, item.delivery.FinishedAt, item.body = DeliveryFailed, ErrorEndpointOff, now, nil
			}
		}
	}
	m.record(org, entry)
	return cloneEndpoint(*current), nil
}

func (m *Memory) DeleteEndpoint(_ context.Context, org, id string, entry AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.orgs[org]
	if held == nil {
		return ErrNotFound
	}
	for index, endpoint := range held.endpoints {
		if endpoint.ID != id {
			continue
		}
		held.endpoints = append(held.endpoints[:index:index], held.endpoints[index+1:]...)
		held.dropDeliveries(func(item *memoryDelivery) bool { return item.delivery.EndpointID == id })
		m.record(org, entry)
		return nil
	}
	return ErrNotFound
}

func (m *Memory) StartTest(_ context.Context, org, endpoint string, start TestStart, entry AuditEntry) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.live(org)
	if held == nil || held.endpoint(endpoint) == nil {
		return Job{}, ErrNotFound
	}
	target := held.endpoint(endpoint)
	recent := 0
	for _, item := range held.deliveries {
		if item.delivery.Event == EventTest && item.delivery.CreatedAt.After(start.Delivery.CreatedAt.Add(-time.Minute)) {
			recent++
		}
	}
	if recent >= start.PerMinute {
		return Job{}, ErrRate
	}
	row := start.Delivery
	row.Org, row.EndpointID, row.Channel, row.Event, row.AlertID, row.RuleID = org, endpoint, target.Kind, EventTest, "", ""
	row.State, row.Attempts = DeliverySending, 1
	item := m.push(held, row, start.Body)
	item.lease = row.CreatedAt.Add(start.Lease)
	m.record(org, entry)
	return Job{Delivery: row, OrgName: held.name, Target: target.Target, SealedURL: append([]byte(nil), target.SealedURL...), Sealed: append([]byte(nil), target.Sealed...), Body: append([]byte(nil), start.Body...)}, nil
}

func (m *Memory) ClaimDelivery(_ context.Context, now time.Time, lease time.Duration, limits ClaimLimits) (*Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	type candidate struct {
		org    string
		held   *memoryOrg
		item   *memoryDelivery
		flying int
	}
	var best *candidate
	perOrg, perOrgTarget, perTarget := map[string]int{}, map[string]int{}, map[string]int{}
	for org, held := range m.orgs {
		for _, item := range held.deliveries {
			row := &item.delivery
			switch {
			case row.State == DeliveryQueued && !row.ExpiresAt.After(now):
				row.State, row.ErrorClass, row.FinishedAt, item.body = DeliveryExpired, ErrorDeadline, now, nil
			case row.State == DeliverySending && !item.lease.After(now) && (row.Attempts >= limits.MaxAttempts || !row.ExpiresAt.After(now) || row.Event == EventTest):
				row.State, row.ErrorClass, row.FinishedAt, item.body = DeliveryFailed, ErrorLeaseLost, now, nil
			case row.State == DeliverySending && item.lease.After(now) && !item.lease.After(now.Add(LeaseHorizon)):
				target := ""
				if endpoint := held.endpoint(row.EndpointID); endpoint != nil {
					target = endpoint.Target
				}
				perOrg[org]++
				perOrgTarget[org+"\x00"+target]++
				perTarget[target]++
			}
		}
	}
	for org, held := range m.orgs {
		flying := perOrg[org]
		if !held.active || flying >= limits.PerOrg {
			continue
		}
		for _, item := range held.deliveries {
			row := &item.delivery
			due := row.State == DeliveryQueued && !row.NextAttemptAt.After(now) || row.State == DeliverySending && !item.lease.After(now)
			endpoint := held.endpoint(row.EndpointID)
			if row.Channel == ChannelEmail || !due || endpoint == nil ||
				perOrgTarget[org+"\x00"+endpoint.Target] >= limits.PerOrgTarget || perTarget[endpoint.Target] >= limits.PerTarget {
				continue
			}
			better := best == nil || flying < best.flying ||
				flying == best.flying && (row.NextAttemptAt.Before(best.item.delivery.NextAttemptAt) || row.NextAttemptAt.Equal(best.item.delivery.NextAttemptAt) && item.seq < best.item.seq)
			if better {
				best = &candidate{org: org, held: held, item: item, flying: flying}
			}
		}
	}
	if best == nil {
		return nil, nil
	}
	row := &best.item.delivery
	row.State, row.Attempts = DeliverySending, row.Attempts+1
	best.item.lease = now.Add(lease)
	target := best.held.endpoint(row.EndpointID)
	return &Job{Delivery: *row, OrgName: best.held.name, Target: target.Target, SealedURL: append([]byte(nil), target.SealedURL...), Sealed: append([]byte(nil), target.Sealed...), Body: append([]byte(nil), best.item.body...)}, nil
}

func (m *Memory) FinishDelivery(_ context.Context, org, id string, result Attempt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.orgs[org]
	if held == nil {
		return ErrNotFound
	}
	for _, item := range held.deliveries {
		row := &item.delivery
		if row.ID != id {
			continue
		}
		if row.State != DeliverySending {
			return ErrConflict
		}
		target := held.endpoint(row.EndpointID)
		if result.State == DeliveryQueued && target != nil && !target.Enabled && row.Event != EventTest {
			result.State, result.ErrorClass = DeliveryFailed, ErrorEndpointOff
		}
		row.State, row.StatusClass, row.ErrorClass, row.DurationMS = result.State, result.StatusClass, result.ErrorClass, result.DurationMS
		item.lease = time.Time{}
		if result.State == DeliveryQueued {
			row.NextAttemptAt = result.NextAttemptAt
		} else {
			row.FinishedAt, item.body = result.At, nil
		}
		if result.Sweep && row.EndpointID != "" {
			for _, sibling := range held.deliveries {
				if sibling.delivery.EndpointID == row.EndpointID && sibling.delivery.State == DeliveryQueued {
					sibling.delivery.State, sibling.delivery.ErrorClass, sibling.delivery.FinishedAt, sibling.body = DeliveryFailed, result.ErrorClass, result.At, nil
				}
			}
		}
		if target != nil {
			target.LastStatusClass, target.LastDeliveryAt = result.StatusClass, result.At
			target.ConsecutiveFailures++
			if result.State == DeliveryDelivered {
				target.ConsecutiveFailures = 0
			}
		}
		return nil
	}
	return ErrNotFound
}

func (m *Memory) Deliveries(_ context.Context, org string, filter DeliveryFilter) ([]Delivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Delivery{}
	held := m.orgs[org]
	if held == nil {
		return out, nil
	}
	start := len(held.deliveries) - 1
	if filter.After != "" {
		start = -1
		for index, item := range held.deliveries {
			if item.delivery.ID == filter.After {
				start = index - 1
			}
		}
	}
	for index := start; index >= 0 && len(out) < max(filter.Limit, 1); index-- {
		row := held.deliveries[index].delivery
		switch {
		case filter.AlertID != "" && row.AlertID != filter.AlertID, filter.EndpointID != "" && row.EndpointID != filter.EndpointID,
			filter.Channel != "" && row.Channel != filter.Channel, filter.State != "" && row.State != filter.State:
			continue
		}
		out = append(out, row)
	}
	return out, nil
}

func (held *memoryOrg) clear() bool {
	had := held.stated || len(held.rules)+len(held.alerts)+len(held.endpoints)+len(held.deliveries) > 0
	held.stated, held.seeded, held.lastSlot = false, false, 0
	held.rules, held.alerts, held.endpoints, held.deliveries = nil, nil, nil, nil
	return had
}

func (m *Memory) Purge(_ context.Context, org string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if held := m.orgs[org]; held != nil {
		held.clear()
	}
	return nil
}

func (m *Memory) PurgeDeleted(context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var removed int64
	for _, held := range m.orgs {
		if !held.active && held.clear() {
			removed++
		}
	}
	return removed, nil
}

func (m *Memory) Cleanup(_ context.Context, now time.Time, keep time.Duration) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := now.Add(-keep)
	var removed int64
	for _, held := range m.orgs {
		before := len(held.deliveries)
		removed += int64(held.dropAlerts(func(alert *Alert) bool { return alert.State == StateResolved && alert.ResolvedAt.Before(cutoff) }))
		held.dropDeliveries(func(item *memoryDelivery) bool {
			row := item.delivery
			return row.State != DeliveryQueued && row.State != DeliverySending && row.FinishedAt.Before(cutoff)
		})
		removed += int64(before - len(held.deliveries))
	}
	return removed, nil
}
