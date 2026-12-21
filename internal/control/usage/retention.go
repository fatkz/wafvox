package usage

import (
	"context"

	"wafcore/internal/control/core"
)

func retentionView(r Retention) RetentionView {
	return RetentionView{
		EventDays: r.EventDays, MinuteDays: r.MinuteDays, SummaryDays: r.SummaryDays,
		Bounds: RetentionBounds{
			EventDays: Bound{MinEventDays, MaxEventDays}, MinuteDays: Bound{MinMinuteDays, MaxMinuteDays}, SummaryDays: Bound{MinSummaryDays, MaxSummaryDays},
		},
		Revision: r.Revision, UpdatedBy: textOptional(r.UpdatedBy), UpdatedAt: stampOptional(r.UpdatedAt),
	}
}

func (s *Service) Retention(ctx context.Context, actor *core.Actor) (RetentionView, error) {
	org, err := scope(actor, core.EventRead)
	if err != nil {
		return RetentionView{}, err
	}
	found, err := s.store.Retention(ctx, org)
	if err != nil {
		return RetentionView{}, err
	}
	return retentionView(found), nil
}

func (s *Service) UpdateRetention(ctx context.Context, actor *core.Actor, in RetentionInput) (RetentionView, error) {
	org, err := scope(actor, core.OrgUpdate)
	if err != nil {
		return RetentionView{}, err
	}
	if in.EventDays == nil && in.MinuteDays == nil && in.SummaryDays == nil {
		return RetentionView{}, invalid("RETENTION_INVALID")
	}
	now := s.now()
	stored, err := s.store.UpdateRetention(ctx, org, func(current Retention) (Retention, AuditEntry, error) {
		next := current
		if in.EventDays != nil {
			next.EventDays = *in.EventDays
		}
		if in.MinuteDays != nil {
			next.MinuteDays = *in.MinuteDays
		}
		if in.SummaryDays != nil {
			next.SummaryDays = *in.SummaryDays
		}
		if !next.Valid() {
			return current, AuditEntry{}, invalid("RETENTION_INVALID")
		}
		next.UpdatedBy, next.UpdatedAt = actorID(actor), now.UTC()
		entry := AuditEntry{Actor: actor, Action: "usage.retention_update", TargetType: "organization", TargetID: org, Summary: map[string]any{
			"event_days": next.EventDays, "minute_days": next.MinuteDays, "summary_days": next.SummaryDays,
			"previous_event_days": current.EventDays, "previous_minute_days": current.MinuteDays, "previous_summary_days": current.SummaryDays,
		}}
		return next, entry, nil
	})
	if err != nil {
		return RetentionView{}, err
	}
	return retentionView(stored), nil
}

func (s *Service) Cleanup(ctx context.Context) (CleanupResult, error) {
	result, err := s.store.Cleanup(ctx, s.now())
	if err != nil {
		s.logger.Warn("usage cleanup failed")
		return result, err
	}
	s.logger.Debug("usage cleanup", "organisations", result.Organisations, "events", result.Events, "minutes", result.Minutes, "records", result.Records,
		"days", result.Days, "expired_days", result.ExpiredDays, "gaps", result.Gaps, "streams", result.Streams)
	return result, nil
}
