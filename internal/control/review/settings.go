package review

import (
	"context"
	"sort"
	"time"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

func (s *Service) validLimits(limits Limits) bool {
	return limits.TimeoutSeconds >= 1 && limits.TimeoutSeconds <= maxTimeoutSeconds &&
		limits.CallsPerMinute >= 1 && limits.CallsPerMinute <= s.maxCalls &&
		limits.IntakePerMinute >= 1 && limits.IntakePerMinute <= aisample.MaxPerMinute &&
		limits.Queue >= 1 && limits.Queue <= maxQueue
}

func (s *Service) effective(limits Limits) Limits {
	limits.CallsPerMinute = min(limits.CallsPerMinute, s.maxCalls)
	return limits
}

func installed(settings Settings, available map[string]bool) bool {
	if settings.Provider == ProviderCompatible {
		return available[ProviderCompatible]
	}
	return available[ProviderCeleris]
}

func (s *Service) externalGate(settings Settings, b *backend) string {
	switch {
	case !settings.ExternalCalls:
		return "EXTERNAL_CALLS_DISABLED"
	case !b.usable():
		return b.gap()
	case !settings.PrivacyConfirmed:
		return "PRIVACY_CONFIRMATION_REQUIRED"
	case settings.MonthlyCapNanoUSD <= 0:
		return "MONTHLY_CAP_REQUIRED"
	}
	return ""
}

func halted(health Health, b *backend) bool {
	return b != nil && health.Halted && health.KeyID == b.keyID
}

func (s *Service) merge(current Settings, in SettingsInput, actor *core.Actor, now time.Time, available map[string]bool) (Settings, []string, error) {
	next := current
	changed := []string{}
	if in.Provider != nil && *in.Provider != current.Provider {
		next.Provider = *in.Provider
		changed = append(changed, "provider")
	}
	if in.ExternalCalls != nil && *in.ExternalCalls != current.ExternalCalls {
		next.ExternalCalls = *in.ExternalCalls
		changed = append(changed, "external_calls")
	}
	if in.DraftAssist != nil && *in.DraftAssist != current.DraftAssist {
		next.DraftAssist = *in.DraftAssist
		changed = append(changed, "draft_assist")
	}
	if in.TrafficReview != nil && *in.TrafficReview != current.TrafficReview {
		next.TrafficReview = *in.TrafficReview
		changed = append(changed, "traffic_review")
	}
	if in.MonthlyCap != nil {
		limit, ok := ParseUSD(*in.MonthlyCap)
		if !ok {
			return current, nil, invalid("MONTHLY_CAP_INVALID")
		}
		if limit != current.MonthlyCapNanoUSD {
			next.MonthlyCapNanoUSD = limit
			changed = append(changed, "monthly_cap")
		}
	}
	if in.Sampling != nil && *in.Sampling != current.Sampling {
		next.Sampling = *in.Sampling
		changed = append(changed, "sampling")
	}
	if in.Limits != nil && *in.Limits != current.Limits {
		next.Limits = *in.Limits
		changed = append(changed, "limits")
	}
	if in.PrivacyConfirmed != nil && *in.PrivacyConfirmed != current.PrivacyConfirmed {
		next.PrivacyConfirmed = *in.PrivacyConfirmed
		next.PrivacyConfirmedBy, next.PrivacyConfirmedAt = "", time.Time{}
		if next.PrivacyConfirmed {
			next.PrivacyConfirmedBy, next.PrivacyConfirmedAt = actor.UserID, now
		}
		changed = append(changed, "privacy_confirmed")
	}
	if next.Provider != ProviderLocal && !external(next.Provider) {
		return current, nil, invalid("PROVIDER_INVALID")
	}
	if next.Sampling.Validate() != nil {
		return current, nil, invalid("SAMPLING_INVALID")
	}
	if in.Limits != nil && !s.validLimits(next.Limits) {
		return current, nil, invalid("LIMITS_INVALID")
	}
	acknowledged := in.Acknowledgement != nil && *in.Acknowledgement == ExternalAcknowledgement
	if external(next.Provider) && next.Provider != current.Provider {
		switch {
		case !available[next.Provider]:
			return current, nil, invalid(absent(next.Provider).missing)
		case !next.ExternalCalls:
			return current, nil, invalid("EXTERNAL_CALLS_REQUIRED")
		case !acknowledged:
			return current, nil, invalid("ACKNOWLEDGEMENT_REQUIRED")
		case in.PrivacyConfirmed == nil || !*in.PrivacyConfirmed:
			return current, nil, invalid("PRIVACY_CONFIRMATION_REQUIRED")
		case next.MonthlyCapNanoUSD <= 0:
			return current, nil, invalid("MONTHLY_CAP_REQUIRED")
		}
		next.PrivacyConfirmedBy, next.PrivacyConfirmedAt = actor.UserID, now
		if !contains(changed, "privacy_confirmed") {
			changed = append(changed, "privacy_confirmed")
		}
	}
	if next.ExternalCalls && !current.ExternalCalls && !acknowledged {
		return current, nil, invalid("ACKNOWLEDGEMENT_REQUIRED")
	}
	next.UpdatedBy, next.UpdatedAt = actor.UserID, now
	sort.Strings(changed)
	return next, changed, nil
}

func settingsSummary(settings Settings, changed []string) map[string]any {
	return map[string]any{
		"changed":           changed,
		"provider":          settings.Provider,
		"external_calls":    settings.ExternalCalls,
		"privacy_confirmed": settings.PrivacyConfirmed,
		"draft_assist":      settings.DraftAssist,
		"traffic_review":    settings.TrafficReview,
		"monthly_cap":       formatUSD(settings.MonthlyCapNanoUSD),
		"sampling":          settings.Sampling,
		"limits":            settings.Limits,
	}
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func (s *Service) settingsView(settings Settings, available map[string]bool) SettingsView {
	return SettingsView{
		Provider:                settings.Provider,
		ExternalCalls:           settings.ExternalCalls,
		PrivacyConfirmed:        settings.PrivacyConfirmed,
		PrivacyConfirmedBy:      textOptional(settings.PrivacyConfirmedBy),
		PrivacyConfirmedAt:      stampOptional(settings.PrivacyConfirmedAt),
		PrivacyBasis:            "self_declared",
		DraftAssist:             settings.DraftAssist,
		TrafficReview:           settings.TrafficReview,
		MonthlyCap:              formatUSD(settings.MonthlyCapNanoUSD),
		Sampling:                settings.Sampling,
		Limits:                  s.effective(settings.Limits),
		KeyInstalled:            installed(settings, available),
		RequiredAcknowledgement: ExternalAcknowledgement,
		Revision:                settings.Revision,
		UpdatedBy:               textOptional(settings.UpdatedBy),
		UpdatedAt:               stampOptional(settings.UpdatedAt),
	}
}

func (s *Service) Settings(ctx context.Context, actor *core.Actor) (SettingsView, error) {
	org, err := scope(actor, canRead)
	if err != nil {
		return SettingsView{}, err
	}
	settings, err := s.store.Settings(ctx, org)
	if err != nil {
		return SettingsView{}, err
	}
	available, err := s.available(ctx, org)
	if err != nil {
		return SettingsView{}, err
	}
	return s.settingsView(settings, available), nil
}

func (s *Service) UpdateSettings(ctx context.Context, actor *core.Actor, in SettingsInput) (SettingsView, error) {
	org, err := scope(actor, canManage)
	if err != nil {
		return SettingsView{}, err
	}
	available, err := s.available(ctx, org)
	if err != nil {
		return SettingsView{}, err
	}
	now := s.clock.Now()
	saved, err := s.store.UpdateSettings(ctx, org, func(current Settings) (Settings, AuditEntry, error) {
		next, changed, err := s.merge(current, in, actor, now, available)
		if err != nil {
			return current, AuditEntry{}, err
		}
		return next, AuditEntry{Actor: actor, Action: "ai.settings_update", TargetType: "organization", TargetID: org, Summary: settingsSummary(next, changed)}, nil
	})
	if err != nil {
		return SettingsView{}, err
	}
	health, err := s.store.Health(ctx, org)
	if err != nil {
		return SettingsView{}, err
	}
	if health.Halted {
		health.State, health.Halted, health.KeyID = "", false, ""
		if err := s.store.SetHealth(ctx, org, health); err != nil {
			return SettingsView{}, err
		}
		b, err := s.resolve(ctx, org, saved.Provider)
		if err != nil {
			return SettingsView{}, err
		}
		if b.usable() && b.resume != nil {
			b.resume()
		}
	}
	s.logger.Info("ai settings changed", "org", org, "provider", saved.Provider, "external_calls", saved.ExternalCalls, "traffic_review", saved.TrafficReview, "draft_assist", saved.DraftAssist)
	return s.settingsView(saved, available), nil
}

func (s *Service) connection(settings Settings, health Health, now time.Time, b *backend) string {
	switch {
	case !settings.DraftAssist && !settings.TrafficReview:
		return ConnectionDisabled
	case settings.Provider == ProviderLocal:
		return ConnectionLocal
	case s.externalGate(settings, b) != "":
		return ConnectionDisabled
	case halted(health, b) && (health.State == ConnectionUnauthorized || health.State == ConnectionPaymentRequired):
		return health.State
	case health.PausedUntil.After(now) && (health.State == ConnectionRateLimited || health.State == ConnectionUnavailable):
		return health.State
	case b.open():
		return ConnectionUnavailable
	}
	return ConnectionReady
}

func (s *Service) Status(ctx context.Context, actor *core.Actor) (StatusView, error) {
	org, err := scope(actor, canRead)
	if err != nil {
		return StatusView{}, err
	}
	now := s.clock.Now()
	settings, err := s.store.Settings(ctx, org)
	if err != nil {
		return StatusView{}, err
	}
	health, err := s.store.Health(ctx, org)
	if err != nil {
		return StatusView{}, err
	}
	available, err := s.available(ctx, org)
	if err != nil {
		return StatusView{}, err
	}
	b, err := s.resolve(ctx, org, settings.Provider)
	if err != nil {
		return StatusView{}, err
	}
	budget, err := s.store.Budget(ctx, org, monthKey(now), now)
	if err != nil {
		return StatusView{}, err
	}
	counts, err := s.store.Counts(ctx, org)
	if err != nil {
		return StatusView{}, err
	}
	reviews := map[string]int{}
	for _, state := range reviewStates {
		reviews[state] = counts[state]
	}
	out := StatusView{
		Provider:       settings.Provider,
		KeyInstalled:   installed(settings, available),
		Connection:     s.connection(settings, health, now, b),
		Month:          budget.Month,
		Spent:          formatUSD(budget.SpentNanoUSD),
		Unreconciled:   formatUSD(budget.UnreconciledNanoUSD),
		Reserved:       formatUSD(budget.ReservedNanoUSD),
		Cap:            formatUSD(settings.MonthlyCapNanoUSD),
		QueueDepth:     counts[StateQueued] + counts[StateReviewing],
		Reviews:        reviews,
		LastErrorClass: textOptional(health.LastErrorClass),
		LastErrorAt:    stampOptional(health.LastErrorAt),
	}
	if health.PausedUntil.After(now) {
		out.PausedUntil = stampOptional(health.PausedUntil)
	}
	return out, nil
}
