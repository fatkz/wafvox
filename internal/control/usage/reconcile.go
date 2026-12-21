package usage

import (
	"context"
	"net/http"

	"wafcore/internal/control/core"
)

func check(class, source string, ledger, reference uint64) Check {
	return Check{Class: class, Source: source, Ledger: ledger, Reference: reference, Difference: int64(reference) - int64(ledger), Accounted: true}
}

func (s *Service) Reconcile(ctx context.Context, actor *core.Actor, in ReconcileInput) (Verdict, error) {
	verdict := Verdict{Checks: []Check{}, Differences: []Check{}, Causes: []Cause{}}
	org, err := scope(actor, core.EventRead)
	if err != nil {
		return verdict, err
	}
	if in.Site == "" || !core.UUID.MatchString(in.Site) {
		return verdict, invalid("SITE_INVALID")
	}
	from, to, err := minuteRange(in.From, in.To, MaxReconcile)
	if err != nil {
		return verdict, err
	}
	if in.Origin != nil && in.Origin.Requests > MaxSumNS {
		return verdict, invalid("ORIGIN_INVALID")
	}
	now := s.now()
	keep, err := s.store.Retention(ctx, org)
	if err != nil {
		return verdict, err
	}
	if from.Before(keep.MinuteCutoff(now)) {
		return verdict, invalid("RANGE_EXPIRED")
	}
	environment, known, err := s.store.Site(ctx, org, in.Site)
	if err != nil {
		return verdict, err
	}
	if !known || actor.Environment != "" && actor.Environment != environment {
		return verdict, reject(http.StatusNotFound, "SITE_UNKNOWN")
	}
	buckets, err := s.store.Totals(ctx, org, Query{Site: in.Site, From: from, To: to})
	if err != nil {
		return verdict, err
	}
	var ledger Totals
	for _, bucket := range buckets {
		ledger.Merge(bucket.Totals)
	}
	events, err := s.store.Events(ctx, org, in.Site, from, to)
	if err != nil {
		return verdict, err
	}
	within := Scope{Site: in.Site, From: from, To: to}
	within.Limit = MaxGapRows
	gaps, err := s.store.Gaps(ctx, org, within)
	if err != nil {
		return verdict, err
	}
	within.Limit = MaxEpochChanges
	changes, err := s.store.EpochChanges(ctx, org, within)
	if err != nil {
		return verdict, err
	}
	within.Limit = MaxConflicts
	conflicts, err := s.store.Conflicts(ctx, org, within)
	if err != nil {
		return verdict, err
	}

	verdict.SiteID, verdict.From, verdict.To, verdict.EvaluatedAt = in.Site, stamp(from), stamp(to), stamp(now)
	verdict.Ledger = totalsView(ledger, false)
	verdict.Events = EventsView{
		BlockedValidation: events.Validation, BlockedSecurity: events.Security, BlockedPolicy: events.Policy, BlockedRestriction: events.Restriction, Blocked: events.Blocked(),
	}
	verdict.Origin = in.Origin
	verdict.Checks = append(verdict.Checks,
		check(ClassValidation, SourceEvents, ledger.BlockedValidation, events.Validation),
		check(ClassSecurity, SourceEvents, ledger.BlockedSecurity, events.Security),
		check(ClassPolicy, SourceEvents, ledger.BlockedPolicy, events.Policy),
		check(ClassRestriction, SourceEvents, ledger.BlockedRestriction, events.Restriction),
	)
	if in.Origin != nil {
		verdict.Checks = append(verdict.Checks, check(ClassOriginRequests, SourceOrigin, ledger.OriginAttempts(), in.Origin.Requests))
	}

	var eventShortfall, eventSurplus uint64
	for _, item := range verdict.Checks {
		if item.Source != SourceEvents {
			continue
		}
		if item.Difference < 0 {
			eventShortfall += uint64(-item.Difference)
		} else {
			eventSurplus += uint64(item.Difference)
		}
	}
	eventsExpired := from.Before(keep.EventCutoff(now))
	shortfallAccounted := eventsExpired || eventShortfall <= ledger.DroppedEvents
	surplusAccounted := eventSurplus <= ledger.Decisions
	var originShortfall uint64
	for index := range verdict.Checks {
		item := &verdict.Checks[index]
		switch {
		case item.Difference == 0:
		case item.Source == SourceEvents && item.Difference < 0:
			item.Accounted = shortfallAccounted
		case item.Source == SourceEvents:
			item.Accounted = surplusAccounted
		case item.Difference < 0:
			originShortfall = uint64(-item.Difference)
			item.Accounted = originShortfall <= ledger.OriginFailed
		default:
			item.Accounted = false
		}
		if item.Difference != 0 {
			verdict.Differences = append(verdict.Differences, *item)
		}
	}

	blocking := false
	cause := func(code string, count uint64, blocks bool) {
		verdict.Causes = append(verdict.Causes, Cause{Code: code, Count: count, Blocking: blocks})
		blocking = blocking || blocks
	}
	if to.After(now.Add(-s.settle)) {
		cause(CauseRangeOpen, 0, true)
	}
	if len(gaps) > 0 {
		var missing uint64
		for _, gap := range gaps {
			missing += gap.Missing()
		}
		cause(CauseOpenGap, missing, true)
	}
	if len(changes) > 0 {
		cause(CauseEpochChange, uint64(len(changes)), in.Origin == nil)
	}
	if len(conflicts) > 0 && len(verdict.Differences) > 0 {
		cause(CauseUsageConflict, uint64(len(conflicts)), false)
	}
	if eventShortfall > 0 && eventsExpired {
		cause(CauseEventsExpired, 0, false)
	}
	if eventShortfall > 0 && ledger.DroppedEvents > 0 {
		cause(CauseEventsDropped, ledger.DroppedEvents, false)
	}
	if eventSurplus > 0 && ledger.Decisions > 0 {
		cause(CauseDecisionAPI, ledger.Decisions, false)
	}
	if originShortfall > 0 && ledger.OriginFailed > 0 {
		cause(CauseOriginFailed, ledger.OriginFailed, false)
	}
	accounted := true
	for _, item := range verdict.Differences {
		accounted = accounted && item.Accounted
	}
	switch {
	case blocking:
		verdict.Verdict = VerdictIncomplete
	case len(verdict.Differences) == 0:
		verdict.Verdict = VerdictMatch
	case accounted:
		verdict.Verdict = VerdictExplained
	default:
		verdict.Verdict = VerdictMismatch
	}
	return verdict, nil
}
