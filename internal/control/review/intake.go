package review

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

const clockSkew = 5 * time.Minute

var errCutExcerpt = errors.New("masked excerpt does not fit and would be judged in part only")

const wholeExcerptRunes = 2 * aisample.MaxExcerptRunes

func mask(field, text string) (ai.Masked, error) {
	return maskWithin(field, text, aisample.MaxExcerptRunes)
}

func maskWithin(field, text string, room int) (ai.Masked, error) {
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{field}, MaxRunes: room})
	if err != nil {
		return ai.Masked{}, err
	}
	return masker.Mask(field, text)
}

func maskSample(sample aisample.Sample, whole bool) (ai.Masked, error) {
	if !whole {
		return mask(sample.Field.Name, sample.Excerpt)
	}
	masked, err := maskWithin(sample.Field.Name, sample.Excerpt, wholeExcerptRunes)
	if err == nil && masked.Truncated() {
		return masked, errCutExcerpt
	}
	return masked, err
}

func shown(field, text string) string {
	masked, err := mask(field, text)
	if err != nil {
		return "[withheld]"
	}
	return masked.Text()
}

func (s *Service) intakeGate(settings Settings, b *backend) string {
	if !settings.TrafficReview {
		return "TRAFFIC_REVIEW_DISABLED"
	}
	if external(settings.Provider) {
		if code := s.externalGate(settings, b); code != "" {
			return code
		}
	}
	if !settings.Sampling.Active() {
		return "SAMPLING_DISABLED"
	}
	return ""
}

func (s *Service) check(sample aisample.Sample, sampling aisample.Sampling, now time.Time) (aisample.Sample, string) {
	offered := sample.Trigger == aisample.TriggerRandom && sampling.RandomPerMillion > 0 || sample.Trigger == aisample.TriggerUncertain && sampling.UncertainPerMillion > 0
	return s.screen(sample, offered, false, now)
}

func (s *Service) screen(sample aisample.Sample, offered, whole bool, now time.Time) (aisample.Sample, string) {
	if sample.Validate() != nil {
		return sample, "SAMPLE_INVALID"
	}
	if ai.SensitiveFieldName(sample.Field.Name) {
		return sample, "SAMPLE_SENSITIVE_FIELD"
	}
	if encoded, err := json.Marshal(sample); err != nil || len(encoded) > aisample.MaxEncoded {
		return sample, "SAMPLE_TOO_LARGE"
	}
	if sample.At.After(now.Add(clockSkew)) {
		return sample, "SAMPLE_TIME_INVALID"
	}
	if now.Sub(sample.At) > s.expiry {
		return sample, "SAMPLE_EXPIRED"
	}
	if !offered {
		return sample, "SAMPLE_TRIGGER_DISABLED"
	}
	masked, err := maskSample(sample, whole)
	if err != nil {
		return sample, "SAMPLE_INVALID"
	}
	kept := cloneSample(sample)
	kept.At = sample.At.UTC()
	kept.Excerpt = masked.Text()
	kept.Redactions = max(sample.Redactions, masked.Redactions())
	kept.Truncated = sample.Truncated || masked.Truncated()
	return kept, ""
}

func (s *Service) Intake(ctx context.Context, agent *core.AgentIdentity, samples []aisample.Sample) (IntakeReply, error) {
	reply := IntakeReply{Rejected: []Rejection{}}
	if agent == nil || !core.UUID.MatchString(agent.OrgID) {
		return reply, reject(http.StatusForbidden, "AGENT_UNKNOWN")
	}
	if len(samples) > aisample.MaxBatch {
		return reply, invalid("BATCH_TOO_LARGE")
	}
	org := agent.OrgID
	settings, err := s.store.Settings(ctx, org)
	if err != nil {
		return reply, err
	}
	var b *backend
	if settings.TrafficReview {
		if b, err = s.resolve(ctx, org, settings.Provider); err != nil {
			return reply, err
		}
	}
	if code := s.intakeGate(settings, b); code != "" {
		reply.Refused = code
		if len(samples) > 0 {
			s.logger.Debug("ai intake refused", "org", org, "agent", agent.AgentID, "code", code, "samples", len(samples))
		}
		return reply, nil
	}
	reply.Sampling = settings.Sampling
	now := s.clock.Now()
	batch := make([]Queued, 0, len(samples))
	for index, sample := range samples {
		kept, code := s.check(sample, settings.Sampling, now)
		if code != "" {
			rejection := Rejection{Index: index, Code: code}
			if sampleShape.MatchString(sample.ID) {
				rejection.ID = sample.ID
			}
			reply.Rejected = append(reply.Rejected, rejection)
			continue
		}
		batch = append(batch, Queued{SiteID: agent.SiteID, AgentID: agent.AgentID, Sample: kept})
	}
	if len(batch) == 0 {
		return reply, nil
	}
	result, err := s.store.Enqueue(ctx, org, batch, IntakeLimits{Queue: settings.Limits.Queue, PerMinute: settings.Limits.IntakePerMinute}, now)
	if err != nil {
		return reply, err
	}
	reply.Accepted, reply.Duplicates = result.Accepted, result.Duplicates
	reply.DroppedQueueFull, reply.DroppedRateLimited = result.DroppedQueue, result.DroppedMinute
	reply.Dropped = result.DroppedQueue + result.DroppedMinute
	s.logger.Debug("ai intake", "org", org, "agent", agent.AgentID, "accepted", reply.Accepted, "duplicates", reply.Duplicates, "dropped", reply.Dropped, "rejected", len(reply.Rejected))
	return reply, nil
}
