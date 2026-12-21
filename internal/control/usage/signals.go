package usage

import (
	"context"
	"net/http"
	"sort"
	"time"

	"wafcore/internal/control/core"
)

const maxRuleWindow = 24 * time.Hour

func (r Rules) normal() Rules {
	defaults := DefaultRules()
	bounded := func(value, fallback, most time.Duration) time.Duration {
		if value <= 0 {
			return fallback
		}
		if value > most {
			return most
		}
		return value
	}
	out := r
	out.Lag = bounded(r.Lag, defaults.Lag, time.Hour)
	out.SurgeWindow = bounded(r.SurgeWindow, defaults.SurgeWindow, maxRuleWindow).Truncate(time.Minute)
	out.SurgeBaseline = bounded(r.SurgeBaseline, defaults.SurgeBaseline, maxRuleWindow).Truncate(time.Minute)
	out.RefusalWindow = bounded(r.RefusalWindow, defaults.RefusalWindow, maxRuleWindow).Truncate(time.Minute)
	out.DroppedWindow = bounded(r.DroppedWindow, defaults.DroppedWindow, maxRuleWindow).Truncate(time.Minute)
	out.SilentAfter = bounded(r.SilentAfter, defaults.SilentAfter, 30*Day)
	out.SilentLookback = bounded(r.SilentLookback, defaults.SilentLookback, 30*Day)
	out.GapAfter = bounded(r.GapAfter, defaults.GapAfter, 30*Day)
	out.ConflictWindow = bounded(r.ConflictWindow, defaults.ConflictWindow, 30*Day)
	for _, window := range []*time.Duration{&out.SurgeWindow, &out.SurgeBaseline, &out.RefusalWindow, &out.DroppedWindow} {
		if *window < time.Minute {
			*window = time.Minute
		}
	}
	if r.SurgeFactorPercent <= 100 {
		out.SurgeFactorPercent = defaults.SurgeFactorPercent
	}
	if r.SurgeMinRequests == 0 {
		out.SurgeMinRequests = defaults.SurgeMinRequests
	}
	if r.RefusalThreshold == 0 {
		out.RefusalThreshold = defaults.RefusalThreshold
	}
	if r.DroppedThreshold == 0 {
		out.DroppedThreshold = defaults.DroppedThreshold
	}
	if r.StoragePercent < 1 || r.StoragePercent > 100 {
		out.StoragePercent = defaults.StoragePercent
	}
	out.EpochWindow = bounded(r.EpochWindow, defaults.EpochWindow, 30*Day)
	return out
}

type series struct {
	total uint64
	first time.Time
	last  time.Time
}

func (s *series) add(at time.Time, count uint64) {
	if count == 0 {
		return
	}
	s.total += count
	if s.first.IsZero() || at.Before(s.first) {
		s.first = at
	}
	if at.After(s.last) {
		s.last = at
	}
}

type siteSignals struct {
	window   uint64
	baseline uint64
	refusals series
	dropped  series
}

func whole(d time.Duration) int64 {
	return int64(d / time.Minute)
}

func (s *Service) Signals(ctx context.Context, org string, at time.Time, rules Rules) ([]Finding, error) {
	if !core.UUID.MatchString(org) {
		return nil, reject(http.StatusNotFound, "ORGANIZATION_UNKNOWN")
	}
	rules = rules.normal()
	at = at.UTC()
	end := at.Truncate(time.Minute).Add(-rules.Lag.Truncate(time.Minute))
	longest := max(rules.SurgeWindow+rules.SurgeBaseline, rules.RefusalWindow, rules.DroppedWindow)
	rows, err := s.store.Totals(ctx, org, Query{From: end.Add(-longest), To: end, Step: StepMinute, BySite: true})
	if err != nil {
		return nil, err
	}
	surgeFrom, baselineFrom := end.Add(-rules.SurgeWindow), end.Add(-rules.SurgeWindow-rules.SurgeBaseline)
	refusalFrom, droppedFrom := end.Add(-rules.RefusalWindow), end.Add(-rules.DroppedWindow)
	sites := map[string]*siteSignals{}
	for _, row := range rows {
		site := sites[row.SiteID]
		if site == nil {
			site = &siteSignals{}
			sites[row.SiteID] = site
		}
		switch {
		case !row.Start.Before(surgeFrom):
			site.window += row.Totals.Requests()
		case !row.Start.Before(baselineFrom):
			site.baseline += row.Totals.Requests()
		}
		if !row.Start.Before(refusalFrom) {
			site.refusals.add(row.Start, row.Totals.BlockedSecurity)
		}
		if !row.Start.Before(droppedFrom) {
			site.dropped.add(row.Start, row.Totals.DroppedEvents)
		}
	}
	found := []Finding{}
	windowMinutes, baselineMinutes := whole(rules.SurgeWindow), whole(rules.SurgeBaseline)
	for id, site := range sites {
		ratio := int64(0)
		surge := site.window >= rules.SurgeMinRequests
		if site.baseline > 0 {
			scaled := float64(site.window) * float64(baselineMinutes) * 100 / (float64(site.baseline) * float64(windowMinutes))
			ratio = int64(scaled)
			surge = surge && scaled >= float64(rules.SurgeFactorPercent)
		}
		if surge {
			found = append(found, Finding{
				Key: KindSurge + ":" + id, Kind: KindSurge, Severity: SeverityWarning, SiteID: id, FirstSeen: surgeFrom, LastSeen: end,
				Numbers: map[string]int64{
					"window_requests": int64(site.window), "baseline_requests": int64(site.baseline), "window_minutes": windowMinutes, "baseline_minutes": baselineMinutes,
					"ratio_percent": ratio, "factor_percent": int64(rules.SurgeFactorPercent),
				},
			})
		}
		if site.refusals.total >= rules.RefusalThreshold {
			found = append(found, Finding{
				Key: KindRefusals + ":" + id, Kind: KindRefusals, Severity: SeverityCritical, SiteID: id, FirstSeen: site.refusals.first, LastSeen: site.refusals.last,
				Numbers: map[string]int64{"blocked_security": int64(site.refusals.total), "threshold": int64(rules.RefusalThreshold), "window_minutes": whole(rules.RefusalWindow)},
			})
		}
		if site.dropped.total >= rules.DroppedThreshold {
			found = append(found, Finding{
				Key: KindDropped + ":" + id, Kind: KindDropped, Severity: SeverityWarning, SiteID: id, FirstSeen: site.dropped.first, LastSeen: site.dropped.last,
				Numbers: map[string]int64{"dropped_events": int64(site.dropped.total), "threshold": int64(rules.DroppedThreshold), "window_minutes": whole(rules.DroppedWindow)},
			})
		}
	}

	agents, err := s.store.Agents(ctx, org)
	if err != nil {
		return nil, err
	}
	for _, agent := range agents {
		if !agent.Active || agent.LastMinute.IsZero() || agent.LastMinute.Before(at.Add(-rules.SilentLookback)) {
			continue
		}
		last := agent.LastUsage
		if agent.LastHeartbeat.After(last) {
			last = agent.LastHeartbeat
		}
		if last.IsZero() || at.Sub(last) < rules.SilentAfter {
			continue
		}
		found = append(found, Finding{
			Key: KindSilent + ":" + agent.AgentID, Kind: KindSilent, Severity: SeverityCritical, SiteID: agent.SiteID, AgentID: agent.AgentID, FirstSeen: last.UTC(), LastSeen: at,
			Numbers: map[string]int64{"silent_minutes": whole(at.Sub(last)), "bound_minutes": whole(rules.SilentAfter)},
		})
	}

	streams, err := s.store.Streams(ctx, org, Scope{Limit: MaxStreams + 1})
	if err != nil {
		return nil, err
	}
	latest := newest(streams)
	gaps, err := s.store.Gaps(ctx, org, Scope{Limit: MaxGapRows})
	if err != nil {
		return nil, err
	}
	open := map[streamKey]*Finding{}
	for _, gap := range gaps {
		if gap.OpenedAt.After(at.Add(-rules.GapAfter)) {
			continue
		}
		key := streamKey{gap.AgentID, gap.Epoch}
		item := open[key]
		if item == nil {
			item = &Finding{
				Key: KindGap + ":" + gap.AgentID + ":" + gap.Epoch, Kind: KindGap, Severity: SeverityWarning, SiteID: gap.SiteID, AgentID: gap.AgentID, FirstSeen: gap.OpenedAt.UTC(), LastSeen: at,
				Numbers: map[string]int64{"gaps": 0, "missing": 0, "repairable": 0, "bound_minutes": whole(rules.GapAfter)},
			}
			open[key] = item
		}
		if gap.OpenedAt.Before(item.FirstSeen) {
			item.FirstSeen = gap.OpenedAt.UTC()
		}
		item.Numbers["gaps"]++
		item.Numbers["missing"] += int64(gap.Missing())
		if repairable(gap, latest, at) {
			item.Numbers["repairable"] = 1
		}
	}
	for _, item := range open {
		found = append(found, *item)
	}

	conflicts, err := s.store.Conflicts(ctx, org, Scope{Since: at.Add(-rules.ConflictWindow), Limit: MaxConflicts})
	if err != nil {
		return nil, err
	}
	refused := map[streamKey]*Finding{}
	for _, conflict := range conflicts {
		key := streamKey{conflict.AgentID, conflict.Epoch}
		item := refused[key]
		if item == nil {
			item = &Finding{
				Key: KindConflict + ":" + conflict.AgentID + ":" + conflict.Epoch, Kind: KindConflict, Severity: SeverityCritical, SiteID: conflict.SiteID, AgentID: conflict.AgentID,
				FirstSeen: conflict.FirstAt.UTC(), LastSeen: conflict.LastAt.UTC(), Numbers: map[string]int64{"records": 0, "attempts": 0},
			}
			refused[key] = item
		}
		if conflict.FirstAt.Before(item.FirstSeen) {
			item.FirstSeen = conflict.FirstAt.UTC()
		}
		if conflict.LastAt.After(item.LastSeen) {
			item.LastSeen = conflict.LastAt.UTC()
		}
		item.Numbers["records"]++
		item.Numbers["attempts"] += int64(conflict.Attempts)
	}
	for _, item := range refused {
		found = append(found, *item)
	}

	changes, err := s.store.EpochChanges(ctx, org, Scope{Limit: MaxEpochChanges})
	if err != nil {
		return nil, err
	}
	lost := map[string]*Finding{}
	for _, change := range changes {
		if change.DetectedAt.Before(at.Add(-rules.EpochWindow)) {
			continue
		}
		item := lost[change.AgentID]
		if item == nil {
			item = &Finding{
				Key: KindEpoch + ":" + change.AgentID, Kind: KindEpoch, Severity: SeverityWarning, SiteID: change.SiteID, AgentID: change.AgentID,
				FirstSeen: change.DetectedAt.UTC(), LastSeen: change.DetectedAt.UTC(), Numbers: map[string]int64{"changes": 0, "previous_missing": 0, "window_minutes": whole(rules.EpochWindow)},
			}
			lost[change.AgentID] = item
		}
		if change.DetectedAt.Before(item.FirstSeen) {
			item.FirstSeen = change.DetectedAt.UTC()
		}
		if change.DetectedAt.After(item.LastSeen) {
			item.LastSeen = change.DetectedAt.UTC()
		}
		item.Numbers["changes"]++
		item.Numbers["previous_missing"] += int64(change.PreviousMissing)
	}
	for _, item := range lost {
		found = append(found, *item)
	}

	stored, err := s.store.StoredRows(ctx, org)
	if err != nil {
		return nil, err
	}
	limit := s.limits.StoredRows
	if percent := stored * 100 / limit; percent >= int64(rules.StoragePercent) {
		severity := SeverityWarning
		if stored >= limit {
			severity = SeverityCritical
		}
		found = append(found, Finding{
			Key: KindStorage + ":" + org, Kind: KindStorage, Severity: severity, FirstSeen: at, LastSeen: at,
			Numbers: map[string]int64{"rows": stored, "limit": limit, "percent": percent, "bound_percent": int64(rules.StoragePercent)},
		})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Key < found[j].Key })
	return found, nil
}
