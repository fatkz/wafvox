package usage

import (
	"context"
	"time"

	"wafcore/internal/control/core"
)

type trafficWindow struct {
	org   string
	query Query
	now   time.Time
}

func ceilTo(at time.Time, step time.Duration) time.Time {
	floor := at.UTC().Truncate(step)
	if floor.Equal(at) {
		return floor
	}
	return floor.Add(step)
}

func (s *Service) traffic(ctx context.Context, actor *core.Actor, query TrafficQuery, stepped bool) (trafficWindow, error) {
	org, err := scope(actor, core.EventRead)
	if err != nil {
		return trafficWindow{}, err
	}
	if query.From.IsZero() || query.To.IsZero() || !query.From.Before(query.To) {
		return trafficWindow{}, invalid("RANGE_INVALID")
	}
	span := query.To.Sub(query.From)
	step, most := query.Step, MaxTrafficRange
	switch step {
	case "":
	case StepMinute:
		most = MaxMinuteRange
	case StepHour:
		most = MaxHourRange
	case StepDay:
	default:
		return trafficWindow{}, invalid("STEP_INVALID")
	}
	if span > most {
		return trafficWindow{}, invalid("RANGE_TOO_LARGE")
	}
	if err := identifier(query.Site, "SITE_INVALID"); err != nil {
		return trafficWindow{}, err
	}
	environment, err := environmentOf(actor, query.Environment)
	if err != nil {
		return trafficWindow{}, err
	}
	now := s.now()
	if !stepped {
		step = StepMinute
	} else if step == "" {
		switch {
		case span <= trafficMinuteSpan:
			step = StepMinute
		case span <= trafficHourSpan:
			step = StepHour
		default:
			step = StepDay
		}
		if step != StepDay {
			keep, err := s.store.Retention(ctx, org)
			if err != nil {
				return trafficWindow{}, err
			}
			if query.From.Before(keep.MinuteCutoff(now)) {
				step = StepDay
			}
		}
	}
	size := stepSize(step)
	return trafficWindow{org: org, now: now, query: Query{
		Site: query.Site, Environment: environment, From: query.From.UTC().Truncate(size), To: ceilTo(query.To, size), Step: step, Days: step == StepDay,
	}}, nil
}

func percentiles(l Latency) Percentiles {
	if l.Count() == 0 {
		return Percentiles{}
	}
	return Percentiles{P50: l.Quantile(0.5) * 1000, P95: l.Quantile(0.95) * 1000, P99: l.Quantile(0.99) * 1000}
}

func (s *Service) TrafficSummary(ctx context.Context, actor *core.Actor, query TrafficQuery) (TrafficSummaryView, error) {
	window, err := s.traffic(ctx, actor, query, true)
	if err != nil {
		return TrafficSummaryView{}, err
	}
	plain := window.query
	plain.Step = ""
	buckets, err := s.store.Totals(ctx, window.org, plain)
	if err != nil {
		return TrafficSummaryView{}, err
	}
	var totals Totals
	for _, bucket := range buckets {
		totals.Merge(bucket.Totals)
	}
	gaps, err := s.store.Gaps(ctx, window.org, Scope{Site: plain.Site, Environment: plain.Environment, From: plain.From, To: plain.To, Limit: MaxGapRows})
	if err != nil {
		return TrafficSummaryView{}, err
	}
	view := TrafficSummaryView{
		From: stamp(plain.From), To: stamp(plain.To), Source: TrafficSource, SamplingRate: 1, Requests: totals.Requests(), Allowed: totals.Allowed, Blocked: totals.Blocked(),
		WouldBlock: totals.Observed, ValidationRejected: totals.BlockedValidation, SecurityRejected: totals.BlockedSecurity, PolicyRejected: totals.BlockedPolicy,
		RestrictionRejected: totals.BlockedRestriction, Unavailable: totals.Unavailable, OriginErrors: totals.OriginFailed,
		LatencyMS: percentiles(totals.Total), LatencySamples: totals.Total.Count(), OpenGaps: len(gaps), GeneratedAt: stamp(window.now),
	}
	end := plain.To
	if end.After(window.now) {
		end = window.now
	}
	if elapsed := end.Sub(plain.From).Seconds(); elapsed > 0 {
		view.RequestsPerSecond = float64(view.Requests) / elapsed
	}
	view.Complete = !plain.To.After(window.now.Add(-s.settle)) && view.OpenGaps == 0
	return view, nil
}

func (s *Service) TrafficSeries(ctx context.Context, actor *core.Actor, query TrafficQuery) (TrafficSeriesView, error) {
	window, err := s.traffic(ctx, actor, query, true)
	if err != nil {
		return TrafficSeriesView{}, err
	}
	buckets, err := s.store.Totals(ctx, window.org, window.query)
	if err != nil {
		return TrafficSeriesView{}, err
	}
	found := map[int64]Totals{}
	for _, bucket := range buckets {
		found[bucket.Start.Unix()] = bucket.Totals
	}
	size := stepSize(window.query.Step)
	view := TrafficSeriesView{
		StepSeconds: int(size / time.Second), Unit: "requests", Source: TrafficSource, SamplingRate: 1,
		From: stamp(window.query.From), To: stamp(window.query.To), Points: []TrafficPointView{},
	}
	for at := window.query.From; at.Before(window.query.To); at = at.Add(size) {
		totals := found[at.Unix()]
		view.Points = append(view.Points, TrafficPointView{At: stamp(at), Allowed: totals.Allowed, Blocked: totals.Blocked(), WouldBlock: totals.Observed, Unavailable: totals.Unavailable, RestrictionRejected: totals.BlockedRestriction})
	}
	return view, nil
}

func (s *Service) TrafficReasons(ctx context.Context, actor *core.Actor, query TrafficQuery) ([]ReasonTotal, error) {
	query.Step = ""
	window, err := s.traffic(ctx, actor, query, false)
	if err != nil {
		return nil, err
	}
	if query.Limit < 0 || query.Limit > MaxReasons {
		return nil, invalid("LIMIT_INVALID")
	}
	limit := query.Limit
	if limit == 0 {
		limit = DefaultReasons
	}
	found, err := s.store.Reasons(ctx, window.org, window.query, limit)
	if err != nil {
		return nil, err
	}
	if found == nil {
		found = []ReasonTotal{}
	}
	return found, nil
}

func (s *Service) TrafficLatency(ctx context.Context, actor *core.Actor, query TrafficQuery) ([]LatencyStageView, error) {
	window, err := s.traffic(ctx, actor, query, true)
	if err != nil {
		return nil, err
	}
	buckets, err := s.store.Totals(ctx, window.org, window.query)
	if err != nil {
		return nil, err
	}
	step := int(stepSize(window.query.Step) / time.Second)
	stages := []struct {
		name string
		pick func(Totals) Latency
	}{
		{StageInspection, func(t Totals) Latency { return t.Engine }},
		{StageOrigin, func(t Totals) Latency { return t.Upstream }},
		{StageTotal, func(t Totals) Latency { return t.Total }},
	}
	out := make([]LatencyStageView, 0, len(stages))
	for _, stage := range stages {
		view := LatencyStageView{Stage: stage.name, Unit: "ms", StepSeconds: step, Points: []LatencyPointView{}}
		var all Latency
		for _, bucket := range buckets {
			latency := stage.pick(bucket.Totals)
			if latency.Count() == 0 {
				continue
			}
			all.Merge(latency.Cells, latency.SumNS)
			at := percentiles(latency)
			view.Points = append(view.Points, LatencyPointView{At: stamp(bucket.Start), P50: at.P50, P95: at.P95, P99: at.P99, Samples: latency.Count()})
		}
		merged := percentiles(all)
		view.P50, view.P95, view.P99, view.Samples = merged.P50, merged.P95, merged.P99, all.Count()
		out = append(out, view)
	}
	return out, nil
}
