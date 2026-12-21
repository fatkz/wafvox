package review

import (
	"context"
	"strings"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/control/core"
)

const draftTimeout = 30 * time.Second

type AssistResult struct {
	Used     bool           `json:"used"`
	Provider string         `json:"provider"`
	Model    string         `json:"model"`
	Reason   string         `json:"reason"`
	Cost     string         `json:"cost"`
	Draft    ai.PolicyDraft `json:"-"`
}

func canDraft(actor *core.Actor) bool {
	return permitted(actor, core.PolicyRead)
}

func (s *Service) DraftAssist(ctx context.Context, actor *core.Actor, req ai.DraftRequest) (AssistResult, error) {
	out := AssistResult{Provider: ProviderLocal, Cost: formatUSD(0)}
	org, err := scope(actor, canDraft)
	if err != nil {
		return out, err
	}
	settings, err := s.store.Settings(ctx, org)
	if err != nil {
		return out, err
	}
	if !settings.DraftAssist {
		out.Reason = "DRAFT_ASSIST_DISABLED"
		return out, nil
	}
	if !external(settings.Provider) {
		out.Reason = "LOCAL_PROVIDER"
		return out, nil
	}
	out.Provider = settings.Provider
	b, err := s.resolve(ctx, org, settings.Provider)
	if err != nil {
		return out, err
	}
	if out.Reason = s.externalGate(settings, b); out.Reason != "" {
		return out, nil
	}
	health, err := s.store.Health(ctx, org)
	if err != nil {
		return out, err
	}
	if halted(health, b) || health.PausedUntil.After(s.clock.Now()) {
		out.Reason = "PROVIDER_" + strings.ToUpper(health.State)
		return out, nil
	}
	out.Reason = "REQUEST_NOT_SUPPORTED"
	if ai.ValidateDraftRequest(req) != nil {
		return out, nil
	}
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{"description"}, MaxRunes: ai.MaxDescriptionRunes})
	if err != nil {
		return out, err
	}
	masked, err := masker.Mask("description", req.Description)
	if err != nil {
		return out, nil
	}
	req.Description = masked.Text()
	estimate, err := b.external.EstimateDraft(req)
	if err != nil || estimate <= 0 {
		return out, nil
	}
	var result ai.DraftResult
	spent := s.spend(ctx, org, settings, b, estimate, effort{retry: ai.RetryPolicy{MaxAttempts: 1}, limit: draftTimeout}, func(ctx context.Context) (ai.Usage, error) {
		got, err := b.external.Drafter().Draft(ctx, req)
		if err != nil {
			return got.Usage, err
		}
		if err := got.Draft.Validate(); err != nil {
			return got.Usage, &ai.ProviderError{Kind: ai.ErrInvalidResponse, Detail: "draft failed validation"}
		}
		result = got
		return got.Usage, nil
	})
	out.Model, out.Cost = result.Usage.Model, formatUSD(spent.cost)
	switch spent.kind {
	case verdictOK:
		out.Used, out.Reason, out.Draft = true, "", result.Draft
	case verdictBudget:
		out.Reason = "BUDGET_EXCEEDED"
	default:
		out.Reason = "PROVIDER_" + strings.ToUpper(spent.class)
	}
	s.logger.Info("ai draft assist", "org", org, "used", out.Used, "reason", out.Reason, "model", out.Model, "cost", out.Cost)
	entry := AuditEntry{Actor: actor, Action: "ai.draft_assist", TargetType: "organization", TargetID: org,
		Summary: map[string]any{"provider": out.Provider, "model": out.Model, "used": out.Used, "reason": out.Reason, "cost": out.Cost, "method": req.Method, "path": req.Path}}
	return out, s.store.Audit(ctx, org, entry)
}
