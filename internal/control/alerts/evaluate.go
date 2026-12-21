package alerts

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/ids"
)

type tally struct {
	opened     int64
	merged     int64
	resolved   int64
	suppressed int64
	notices    int64
}

var titles = map[string]string{
	KindAgentSilent:      "An agent has stopped reporting",
	KindAgentCertificate: "An agent certificate is close to its end",
	KindTrafficSurge:     "Traffic is far above its usual level",
	KindRefusalSeries:    "A series of critical refusals was recorded",
	KindUsageGap:         "Usage reports are missing",
	KindUsageConflict:    "Usage reports contradict each other",
	KindUsageStorage:     "Stored usage reached its limit",
	KindUsageEpoch:       "An agent restarted its usage counters",
	KindEventsDropped:    "An agent dropped events",
	KindSpendCap:         "Spending is close to its cap",
	KindTaskBacklog:      "Firewall tasks are piling up",
	KindRestrictionStuck: "A restriction could not be removed",
	KindRefusalDisputed:  "A refusal was confirmed as wrong",
	KindTaskOwnerless:    "A firewall task has no agent to execute it",
	KindResponseWithheld: "A response was withheld by response inspection",
}

func stamp(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func stampOptional(at time.Time) *string {
	if at.IsZero() {
		return nil
	}
	text := stamp(at)
	return &text
}

func textOptional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func pick(preferred, fallback time.Time) time.Time {
	if preferred.IsZero() {
		return fallback
	}
	return preferred
}

func number(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}

func payload(alert Alert, event string, sequence int) []byte {
	body, err := json.Marshal(Payload{Version: PayloadVersion, Event: event, Sequence: sequence, Alert: PayloadAlert{
		ID: alert.ID, RuleID: alert.RuleID, Kind: alert.Kind, Severity: alert.Severity, State: alert.State, Key: alert.Key,
		SiteID: textOptional(alert.SiteID), AgentID: textOptional(alert.AgentID), Numbers: cloneNumbers(alert.Numbers), Codes: cloneCodes(alert.Codes),
		Occurrences: alert.Occurrences, OpenedAt: stamp(alert.OpenedAt), LastSeenAt: stamp(alert.LastSeen), ResolvedAt: stampOptional(alert.ResolvedAt),
	}})
	if err != nil {
		return []byte("{}")
	}
	return body
}

func (s *Service) message(alert Alert, event string) (string, string) {
	subject := s.product + ": alert " + event + ": " + alert.Kind + " (" + alert.Severity + ")"
	var body strings.Builder
	body.WriteString(titles[alert.Kind] + ".\n\n")
	body.WriteString("Kind: " + alert.Kind + "\nSeverity: " + alert.Severity + "\nState: " + alert.State + "\n")
	if alert.SiteID != "" {
		body.WriteString("Site: " + alert.SiteID + "\n")
	}
	if alert.AgentID != "" {
		body.WriteString("Agent: " + alert.AgentID + "\n")
	}
	for _, name := range sortedKeys(alert.Numbers) {
		body.WriteString(name + ": " + number(alert.Numbers[name]) + "\n")
	}
	for _, name := range sortedKeys(alert.Codes) {
		body.WriteString(name + ": " + alert.Codes[name] + "\n")
	}
	body.WriteString("Evaluations: " + strconv.FormatInt(alert.Occurrences, 10) + "\nOpened: " + stamp(alert.OpenedAt) + "\nLast seen: " + stamp(alert.LastSeen) + "\n")
	if !alert.ResolvedAt.IsZero() {
		body.WriteString("Resolved: " + stamp(alert.ResolvedAt) + "\n")
	}
	body.WriteString("Alert: " + alert.ID + "\n")
	if s.publicURL != "" {
		body.WriteString("\nAlert list: " + s.publicURL + "/app/alerts\n")
	}
	return subject, body.String()
}

func (s *Service) notice(alert Alert, rule Rule, event string) Notice {
	subject, body := s.message(alert, event)
	return Notice{AlertID: alert.ID, RuleID: alert.RuleID, Event: event, Sequence: alert.Notices, Channels: append([]string(nil), rule.Channels...),
		Body: payload(alert, event, alert.Notices), MailSubject: subject, MailBody: body}
}

func (s *Service) plan(org string, at time.Time, snapshot Snapshot, findings []Finding, failed map[string]bool) (Changes, tally) {
	changes, count := Changes{}, tally{}
	open := map[string]map[string]Alert{}
	for _, alert := range snapshot.Open {
		if open[alert.RuleID] == nil {
			open[alert.RuleID] = map[string]Alert{}
		}
		open[alert.RuleID][alert.Key] = alert
	}
	total := len(snapshot.Open)
	for _, rule := range snapshot.Rules {
		mine := open[rule.ID]
		if !rule.Enabled {
			for _, key := range sortedKeys(mine) {
				alert := mine[key]
				alert.State, alert.Resolution, alert.ResolvedAt = StateResolved, ResolutionRuleDisabled, at
				changes.Updated = append(changes.Updated, alert)
				count.resolved++
				total--
			}
			continue
		}
		spec, known := specOf(rule.Kind)
		if !known {
			continue
		}
		cooldown := time.Duration(rule.CooldownSeconds) * time.Second
		seen := map[string]bool{}
		for _, finding := range findings {
			if finding.Kind != rule.Kind || seen[finding.Key] || !matches(rule, spec, finding) {
				continue
			}
			seen[finding.Key] = true
			alert, firing := mine[finding.Key]
			if !firing {
				if total >= s.limits.OpenAlerts {
					count.suppressed++
					continue
				}
				total++
				alert = Alert{
					ID: ids.NewAt("alt_", at), Org: org, RuleID: rule.ID, Kind: rule.Kind, Severity: rule.Severity, Key: finding.Key, SiteID: finding.SiteID, AgentID: finding.AgentID,
					State: StateFiring, Numbers: cloneNumbers(finding.Numbers), Codes: cloneCodes(finding.Codes), Occurrences: 1, Notices: 1,
					FirstSeen: pick(finding.FirstSeen, at), LastSeen: pick(finding.LastSeen, at), OpenedAt: at, NotifiedAt: at,
				}
				changes.Opened = append(changes.Opened, alert)
				changes.Notices = append(changes.Notices, s.notice(alert, rule, EventFiring))
				count.opened++
				count.notices++
				continue
			}
			alert.Occurrences++
			alert.Misses, alert.Severity, alert.SiteID, alert.AgentID = 0, rule.Severity, finding.SiteID, finding.AgentID
			alert.Numbers, alert.Codes, alert.LastSeen = cloneNumbers(finding.Numbers), cloneCodes(finding.Codes), pick(finding.LastSeen, at)
			if !finding.FirstSeen.IsZero() && finding.FirstSeen.Before(alert.FirstSeen) {
				alert.FirstSeen = finding.FirstSeen
			}
			count.merged++
			if !alert.Muted(at) && at.Sub(alert.NotifiedAt) >= cooldown {
				alert.Notices++
				alert.NotifiedAt = at
				changes.Notices = append(changes.Notices, s.notice(alert, rule, EventFiring))
				count.notices++
			}
			changes.Updated = append(changes.Updated, alert)
		}
		if failed[rule.Kind] {
			continue
		}
		for _, key := range sortedKeys(mine) {
			if seen[key] {
				continue
			}
			alert := mine[key]
			alert.Misses++
			if alert.Misses >= rule.ResolveAfter {
				alert.State, alert.Resolution, alert.ResolvedAt = StateResolved, ResolutionRecovered, at
				count.resolved++
				total--
				if !alert.Muted(at) {
					alert.Notices++
					alert.NotifiedAt = at
					changes.Notices = append(changes.Notices, s.notice(alert, rule, EventResolved))
					count.notices++
				}
			}
			changes.Updated = append(changes.Updated, alert)
		}
	}
	return changes, count
}

func (s *Service) gather(ctx context.Context, org string, at time.Time) ([]Finding, map[string]bool) {
	failed := map[string]bool{}
	merged := map[string]Finding{}
	for _, feed := range s.feeds {
		found, err := feed.Source.Findings(ctx, org, at)
		if err != nil {
			s.sourceErrors.Add(1)
			if s.loud("source:"+feed.Name, at) {
				s.logger.Warn("alert source failed, its kinds are not evaluated; further failures of this source are counted and not logged for an hour", "source", feed.Name)
			}
			for _, kind := range feed.Kinds {
				failed[kind] = true
			}
			continue
		}
		if len(found) > s.limits.FindingsPerFeed {
			s.rejected.Add(int64(len(found) - s.limits.FindingsPerFeed))
			found = found[:s.limits.FindingsPerFeed]
		}
		for _, item := range found {
			checked, ok := checkFinding(item, feed.Kinds)
			if !ok {
				s.rejected.Add(1)
				continue
			}
			merged[checked.Kind+"\x00"+checked.Key] = checked
		}
	}
	out := make([]Finding, 0, len(merged))
	for _, name := range sortedKeys(merged) {
		out = append(out, merged[name])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, failed
}

func (s *Service) fanOut() FanOut {
	return FanOut{
		QueuePerEndpoint: s.limits.QueuePerEndpoint, MailPerHour: s.limits.MailPerHour, MailRecipients: s.limits.MailRecipients,
		MailRoles: []string{core.RoleOwner, core.RoleAdmin, core.RoleAnalyst}, Deadline: s.limits.Deadline,
	}
}

func (s *Service) EvaluateOrg(ctx context.Context, org string) (Outcome, error) {
	if !core.UUID.MatchString(org) {
		return Outcome{}, ErrNotFound
	}
	at := s.clock.Now()
	slot := at.Unix() / int64(s.interval/time.Second)
	s.mu.Lock()
	done, seen := s.slots[org]
	s.mu.Unlock()
	if seen && slot <= done {
		return Outcome{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.limits.EvaluateTimeout)
	defer cancel()
	findings, failed := s.gather(ctx, org, at)
	var count tally
	outcome, err := s.store.Evaluate(ctx, Round{Org: org, Slot: slot, At: at, FanOut: s.fanOut()}, func(snapshot Snapshot) (Changes, error) {
		changes, counted := s.plan(org, at, snapshot, findings, failed)
		count = counted
		return changes, nil
	})
	if err != nil {
		return Outcome{}, err
	}
	s.mu.Lock()
	if slot > s.slots[org] || !seen {
		s.slots[org] = slot
	}
	s.mu.Unlock()
	if !outcome.Applied {
		s.slotsLost.Add(1)
		return outcome, nil
	}
	s.evaluations.Add(1)
	s.opened.Add(count.opened)
	s.merged.Add(count.merged)
	s.resolved.Add(count.resolved)
	s.suppressed.Add(count.suppressed)
	s.notices.Add(count.notices)
	s.queued.Add(int64(outcome.Queued))
	s.dropped.Add(int64(outcome.Dropped))
	s.mailed.Add(int64(outcome.Mailed))
	s.mailDropped.Add(int64(outcome.MailDropped))
	if outcome.Dropped+outcome.MailDropped > 0 || count.suppressed > 0 {
		s.logger.Warn("alert notices were dropped at a bound", "org", org, "deliveries", outcome.Dropped, "messages", outcome.MailDropped, "alerts", count.suppressed)
	}
	return outcome, nil
}

func (s *Service) loud(key string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, spoken := s.spoken[key]; spoken && now.Sub(last) < quietSpan && !now.Before(last) {
		return false
	}
	if len(s.spoken) >= quietKeys {
		for known, last := range s.spoken {
			if now.Sub(last) >= quietSpan {
				delete(s.spoken, known)
			}
		}
		if len(s.spoken) >= quietKeys {
			return false
		}
	}
	s.spoken[key] = now
	return true
}

func (s *Service) EvaluateDue(ctx context.Context) (int, error) {
	if !s.running.CompareAndSwap(false, true) {
		s.roundsBusy.Add(1)
		return 0, nil
	}
	defer s.running.Store(false)
	at := s.clock.Now()
	slot := at.Unix() / int64(s.interval/time.Second)
	s.mu.Lock()
	if s.roundKnown && slot <= s.roundSlot {
		s.mu.Unlock()
		return 0, nil
	}
	every := !s.everFull || at.Sub(s.lastFull) >= s.limits.FullRound || at.Before(s.lastFull)
	cursor := s.cursor
	s.mu.Unlock()
	orgs, err := s.store.Organisations(ctx, every)
	if err != nil {
		return 0, err
	}
	began := time.Now()
	start := sort.SearchStrings(orgs, cursor)
	if start < len(orgs) && orgs[start] == cursor {
		start++
	}
	if start >= len(orgs) {
		start = 0
	}
	order := append(append(make([]string, 0, len(orgs)), orgs[start:]...), orgs[:start]...)
	workers := min(s.limits.EvaluateWorkers, len(order))
	feed := make(chan string)
	var applied atomic.Int64
	var failure sync.Mutex
	var first error
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for org := range feed {
				outcome, err := s.EvaluateOrg(ctx, org)
				if err != nil {
					failure.Lock()
					if first == nil {
						first = err
					}
					failure.Unlock()
					if s.loud("evaluation", s.clock.Now()) {
						s.logger.Warn("alert evaluation of an organisation failed; further failures are not logged for an hour", "org", org)
					}
					continue
				}
				if outcome.Applied {
					applied.Add(1)
				}
			}
		}()
	}
	dispatched := 0
	for _, org := range order {
		if ctx.Err() != nil {
			break
		}
		select {
		case feed <- org:
			dispatched++
		case <-ctx.Done():
		}
	}
	close(feed)
	group.Wait()
	elapsed := time.Since(began)
	cut := dispatched < len(order)
	s.mu.Lock()
	switch {
	case cut && dispatched > 0:
		s.cursor = order[dispatched-1]
	case !cut && len(order) > 0:
		s.cursor = order[workers-1]
	}
	if !cut {
		s.roundKnown, s.roundSlot = true, slot
		if every {
			s.everFull, s.lastFull = true, at
		}
	}
	s.mu.Unlock()
	s.rounds.Add(1)
	s.lastRoundMS.Store(elapsed.Milliseconds())
	s.lastRoundOrgs.Store(int64(dispatched))
	if cut {
		s.roundsCut.Add(1)
	}
	if elapsed > s.interval {
		s.roundsOver.Add(1)
		s.logger.Warn("alert evaluation round took longer than its interval", "organisations", dispatched, "duration_ms", elapsed.Milliseconds(), "interval_ms", s.interval.Milliseconds(), "workers", workers, "full", every)
	}
	return int(applied.Load()), first
}
