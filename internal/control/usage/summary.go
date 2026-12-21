package usage

import (
	"context"
	"sort"
	"time"

	"wafcore/internal/control/core"
)

func latencyView(l Latency, cells bool) LatencyView {
	count := l.Count()
	view := LatencyView{Count: count}
	if count == 0 {
		return view
	}
	view.MeanMS = l.SumNS / float64(count) / 1e6
	view.P50MS, view.P95MS, view.P99MS = l.Quantile(0.5)*1000, l.Quantile(0.95)*1000, l.Quantile(0.99)*1000
	if cells {
		view.Cells = append([]uint64(nil), l.Cells...)
	}
	return view
}

func totalsView(t Totals, cells bool) TotalsView {
	return TotalsView{
		Requests: t.Requests(), Blocked: t.Blocked(), Counts: t.Counts, OriginAttempts: t.OriginAttempts(), Decisions: t.Decisions,
		DroppedEvents: t.DroppedEvents, DroppedSamples: t.DroppedSamples, Records: t.Records,
		Engine: latencyView(t.Engine, cells), Total: latencyView(t.Total, cells), Upstream: latencyView(t.Upstream, cells),
	}
}

func aligned(at time.Time, step time.Duration) bool {
	return at.UTC().Truncate(step).Equal(at)
}

func window(query SummaryQuery, now time.Time) (time.Time, time.Time, string, error) {
	if query.Period != "" {
		if !query.From.IsZero() || !query.To.IsZero() || query.Granularity != "" {
			return time.Time{}, time.Time{}, "", invalid("PERIOD_INVALID")
		}
		now = now.UTC()
		switch query.Period {
		case "hour":
			to := now.Truncate(time.Minute).Add(time.Minute)
			return to.Add(-time.Hour), to, StepMinute, nil
		case "day":
			to := now.Truncate(time.Hour).Add(time.Hour)
			return to.Add(-Day), to, StepHour, nil
		case "month":
			return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC), now.Truncate(Day).Add(Day), StepDay, nil
		}
		return time.Time{}, time.Time{}, "", invalid("PERIOD_INVALID")
	}
	most := time.Duration(0)
	switch query.Granularity {
	case StepMinute:
		most = MaxMinuteRange
	case StepHour:
		most = MaxHourRange
	case StepDay:
		most = MaxDayRange
	default:
		return time.Time{}, time.Time{}, "", invalid("GRANULARITY_INVALID")
	}
	from, to := query.From.UTC(), query.To.UTC()
	size := stepSize(query.Granularity)
	if query.From.IsZero() || query.To.IsZero() || !from.Before(to) || !aligned(from, size) || !aligned(to, size) {
		return time.Time{}, time.Time{}, "", invalid("RANGE_INVALID")
	}
	if to.Sub(from) > most {
		return time.Time{}, time.Time{}, "", invalid("RANGE_TOO_LARGE")
	}
	return from, to, query.Granularity, nil
}

func minuteRange(from, to time.Time, most time.Duration) (time.Time, time.Time, error) {
	if from.IsZero() || to.IsZero() || !from.Before(to) || !aligned(from, time.Minute) || !aligned(to, time.Minute) {
		return from, to, invalid("RANGE_INVALID")
	}
	if to.Sub(from) > most {
		return from, to, invalid("RANGE_TOO_LARGE")
	}
	return from.UTC(), to.UTC(), nil
}

func identifier(value, code string) error {
	if value != "" && !core.UUID.MatchString(value) {
		return invalid(code)
	}
	return nil
}

func (s *Service) Summary(ctx context.Context, actor *core.Actor, query SummaryQuery) (SummaryView, error) {
	view := SummaryView{Buckets: []BucketView{}, Sites: []SiteView{}}
	org, err := scope(actor, core.EventRead)
	if err != nil {
		return view, err
	}
	now := s.now()
	from, to, step, err := window(query, now)
	if err != nil {
		return view, err
	}
	if err := identifier(query.Site, "SITE_INVALID"); err != nil {
		return view, err
	}
	environment, err := environmentOf(actor, query.Environment)
	if err != nil {
		return view, err
	}
	plain := Query{Site: query.Site, Environment: environment, From: from, To: to, Days: step == StepDay}
	stepped := plain
	stepped.Step = step
	buckets, err := s.store.Totals(ctx, org, stepped)
	if err != nil {
		return view, err
	}
	var all Totals
	for _, bucket := range buckets {
		all.Merge(bucket.Totals)
		view.Buckets = append(view.Buckets, BucketView{Start: stamp(bucket.Start), TotalsView: totalsView(bucket.Totals, false)})
	}
	if query.Site == "" {
		perSite := plain
		perSite.BySite = true
		sites, err := s.store.Totals(ctx, org, perSite)
		if err != nil {
			return view, err
		}
		sort.Slice(sites, func(i, j int) bool { return sites[i].SiteID < sites[j].SiteID })
		if len(sites) > MaxSites {
			sites = sites[:MaxSites]
		}
		for _, item := range sites {
			view.Sites = append(view.Sites, SiteView{SiteID: item.SiteID, TotalsView: totalsView(item.Totals, false)})
		}
	}
	gaps, err := s.store.Gaps(ctx, org, Scope{Site: query.Site, Environment: environment, From: from, To: to, Limit: MaxGapRows})
	if err != nil {
		return view, err
	}
	keep, err := s.store.Retention(ctx, org)
	if err != nil {
		return view, err
	}
	view.From, view.To, view.Granularity, view.SiteID = stamp(from), stamp(to), step, textOptional(query.Site)
	view.Totals = totalsView(all, true)
	view.MinuteDataFrom = stamp(keep.MinuteCutoff(now))
	view.OpenGaps = len(gaps)
	view.Settled = !to.After(now.Add(-s.settle))
	view.Complete = view.Settled && view.OpenGaps == 0
	return view, nil
}

func (s *Service) Routes(ctx context.Context, actor *core.Actor, query RoutesQuery) (RoutesView, error) {
	view := RoutesView{Items: []RouteView{}}
	org, err := scope(actor, core.EventRead)
	if err != nil {
		return view, err
	}
	from, to, err := minuteRange(query.From, query.To, MaxRouteRange)
	if err != nil {
		return view, err
	}
	if query.Limit < 0 || query.Limit > MaxRoutes {
		return view, invalid("LIMIT_INVALID")
	}
	limit := query.Limit
	if limit == 0 {
		limit = DefaultRoutes
	}
	if err := identifier(query.Site, "SITE_INVALID"); err != nil {
		return view, err
	}
	environment, err := environmentOf(actor, query.Environment)
	if err != nil {
		return view, err
	}
	routes, err := s.store.Routes(ctx, org, Query{Site: query.Site, Environment: environment, From: from, To: to}, limit+1)
	if err != nil {
		return view, err
	}
	if len(routes) > limit {
		routes, view.Truncated = routes[:limit], true
	}
	for _, item := range routes {
		view.Items = append(view.Items, RouteView{
			SiteID: item.SiteID, RouteID: item.RouteID, Requests: item.Counts.Requests(), Blocked: item.Counts.Blocked(), Counts: item.Counts, OriginAttempts: item.Counts.OriginAttempts(),
		})
	}
	view.From, view.To, view.SiteID = stamp(from), stamp(to), textOptional(query.Site)
	return view, nil
}

func newest(streams []Stream) map[string]string {
	out := map[string]string{}
	for _, stream := range streams {
		if _, seen := out[stream.AgentID]; !seen {
			out[stream.AgentID] = stream.Epoch
		}
	}
	return out
}

func repairable(gap GapRecord, latest map[string]string, now time.Time) bool {
	return latest[gap.AgentID] == gap.Epoch && !gap.Upper().Before(now.Add(-GapHorizon))
}

func (s *Service) Gaps(ctx context.Context, actor *core.Actor, query GapsQuery) (GapsView, error) {
	view := GapsView{Streams: []StreamView{}, EpochChanges: []EpochChangeView{}, Conflicts: []ConflictView{}}
	org, err := scope(actor, core.EventRead)
	if err != nil {
		return view, err
	}
	if err := identifier(query.Site, "SITE_INVALID"); err != nil {
		return view, err
	}
	if err := identifier(query.Agent, "AGENT_INVALID"); err != nil {
		return view, err
	}
	environment, err := environmentOf(actor, query.Environment)
	if err != nil {
		return view, err
	}
	within := Scope{Site: query.Site, Environment: environment, Agent: query.Agent}
	now := s.now()
	limited := within
	limited.Limit = MaxStreams + 1
	streams, err := s.store.Streams(ctx, org, limited)
	if err != nil {
		return view, err
	}
	latest := newest(streams)
	if len(streams) > MaxStreams {
		streams, view.Truncated = streams[:MaxStreams], true
	}
	limited.Limit = MaxGapRows + 1
	gaps, err := s.store.Gaps(ctx, org, limited)
	if err != nil {
		return view, err
	}
	if len(gaps) > MaxGapRows {
		gaps, view.Truncated = gaps[:MaxGapRows], true
	}
	listed := map[streamKey][]GapView{}
	for _, gap := range gaps {
		key := streamKey{gap.AgentID, gap.Epoch}
		if len(listed[key]) == MaxStreamGaps {
			continue
		}
		listed[key] = append(listed[key], GapView{
			From: gap.From, To: gap.To, Missing: gap.Missing(), OpenedAt: stamp(gap.OpenedAt), AfterMinute: stampOptional(gap.After), BeforeMinute: stamp(gap.Before),
			Repairable: repairable(gap, latest, now),
		})
	}
	for _, stream := range streams {
		item := StreamView{
			AgentID: stream.AgentID, SiteID: stream.SiteID, Epoch: stream.Epoch, Contiguous: stream.Contiguous, Highest: stream.MaxSeq, Missing: stream.Missing,
			OpenGaps: stream.OpenGaps, Records: stream.Records, FirstSeen: stamp(stream.FirstSeen), LastSeen: stamp(stream.LastSeen),
			FirstMinute: stamp(stream.FirstMinute), LastMinute: stamp(stream.LastMinute), Gaps: listed[streamKey{stream.AgentID, stream.Epoch}],
		}
		if item.Gaps == nil {
			item.Gaps = []GapView{}
		}
		item.GapsTruncated = len(item.Gaps) < stream.OpenGaps
		view.Streams = append(view.Streams, item)
	}
	limited.Limit = MaxEpochChanges + 1
	changes, err := s.store.EpochChanges(ctx, org, limited)
	if err != nil {
		return view, err
	}
	if len(changes) > MaxEpochChanges {
		changes, view.Truncated = changes[:MaxEpochChanges], true
	}
	for _, change := range changes {
		view.EpochChanges = append(view.EpochChanges, EpochChangeView{
			AgentID: change.AgentID, SiteID: change.SiteID, PreviousEpoch: change.PreviousEpoch, Epoch: change.Epoch,
			PreviousContiguous: change.PreviousContiguous, PreviousHighest: change.PreviousMaxSeq, PreviousMissing: change.PreviousMissing,
			PreviousLastMinute: stamp(change.PreviousLastMinute), FirstMinute: stamp(change.FirstMinute), DetectedAt: stamp(change.DetectedAt), PossibleLoss: true,
		})
	}
	limited.Limit = MaxConflicts + 1
	conflicts, err := s.store.Conflicts(ctx, org, limited)
	if err != nil {
		return view, err
	}
	if len(conflicts) > MaxConflicts {
		conflicts, view.Truncated = conflicts[:MaxConflicts], true
	}
	for _, conflict := range conflicts {
		view.Conflicts = append(view.Conflicts, ConflictView{
			AgentID: conflict.AgentID, SiteID: conflict.SiteID, Epoch: conflict.Epoch, Seq: conflict.Seq, Minute: stamp(conflict.Minute),
			FirstAt: stamp(conflict.FirstAt), LastAt: stamp(conflict.LastAt), Attempts: conflict.Attempts,
		})
	}
	return view, nil
}
