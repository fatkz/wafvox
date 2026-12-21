package usage

import (
	"context"
	"errors"
	"net/http"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

func (s *Service) Intake(ctx context.Context, agent *core.AgentIdentity, batch usagewire.Batch) (usagewire.Reply, error) {
	reply := usagewire.Reply{Gaps: []usagewire.Gap{}}
	if agent == nil || !core.UUID.MatchString(agent.OrgID) || !core.UUID.MatchString(agent.AgentID) || !core.UUID.MatchString(agent.SiteID) || !core.UUID.MatchString(agent.EnvironmentID) {
		return reply, reject(http.StatusForbidden, "AGENT_UNKNOWN")
	}
	org := agent.OrgID
	now := s.now()
	if code := s.doors.enter(org, now, s.limits); code != "" {
		s.logger.Debug("usage intake refused", "org", org, "agent", agent.AgentID, "code", code)
		return reply, reject(http.StatusTooManyRequests, code)
	}
	defer s.doors.leave(org)
	if batch.Validate() != nil {
		return reply, invalid("USAGE_INVALID")
	}
	for _, minute := range batch.Minutes {
		if !withinLimits(minute) {
			return reply, invalid("USAGE_INVALID")
		}
	}
	for _, minute := range batch.Minutes {
		if minute.Fresh(now) {
			continue
		}
		if minute.Minute.After(now.Add(usagewire.MaxFuture)) {
			return reply, reject(http.StatusTooManyRequests, "USAGE_FUTURE")
		}
		return reply, invalid("USAGE_STALE")
	}
	result, err := s.store.Ingest(ctx, org, Intake{
		AgentID: agent.AgentID, SiteID: agent.SiteID, EnvironmentID: agent.EnvironmentID, Minutes: batch.Minutes, Now: now,
		MaxRows: s.limits.StoredRows, MaxGaps: MaxReplyGaps,
	})
	switch {
	case errors.Is(err, ErrFull):
		s.logger.Warn("usage intake refused, stored rows reached their limit", "org", org, "agent", agent.AgentID)
		return reply, reject(http.StatusTooManyRequests, "USAGE_STORAGE_FULL")
	case errors.Is(err, ErrSequence):
		return reply, invalid("USAGE_SEQUENCE_INVALID")
	case err != nil:
		return reply, err
	}
	if len(result.Conflicts) > 0 {
		s.logger.Warn("usage record conflicts with a stored one", "org", org, "agent", agent.AgentID, "epoch", result.Conflicts[0].Epoch, "seq", result.Conflicts[0].Seq, "records", len(result.Conflicts))
		return reply, reject(http.StatusConflict, "USAGE_CONFLICT")
	}
	if result.EpochChanges > 0 {
		s.logger.Warn("usage epoch changed, minutes of the previous spool may be lost", "org", org, "agent", agent.AgentID)
	}
	reply.Accepted, reply.Duplicates = result.Accepted, result.Duplicates
	if result.Gaps != nil {
		reply.Gaps = result.Gaps
	}
	s.logger.Debug("usage intake", "org", org, "agent", agent.AgentID, "accepted", reply.Accepted, "duplicates", reply.Duplicates, "gaps", len(reply.Gaps))
	if reply.Accepted > 0 && s.onMinutes != nil {
		s.onMinutes(org, agent.EnvironmentID, agent.SiteID, agent.AgentID, batch.Minutes, now)
	}
	return reply, nil
}
