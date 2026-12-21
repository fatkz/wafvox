package alerts

import (
	"context"
	"errors"
	"net/http"
	"time"

	"wafcore/internal/ids"
)

func (s *Service) backoff(attempts int) time.Duration {
	wait := s.limits.BackoffBase
	for step := 1; step < attempts && wait < s.limits.BackoffMax; step++ {
		wait *= 2
	}
	return min(wait, s.limits.BackoffMax)
}

func (s *Service) attempt(ctx context.Context, job Job) Attempt {
	now := s.clock.Now()
	out := Attempt{State: DeliveryFailed, At: now}
	shown, err := s.sealer.open(purposeSecret, job.Delivery.Org, job.Delivery.EndpointID, job.Sealed)
	address := ""
	if err == nil {
		address, err = s.sealer.openAddress(job.Delivery.Org, job.Delivery.EndpointID, job.SealedURL)
	}
	var checked Target
	if err == nil {
		var refused error
		if checked, refused = s.guard.Inspect(address); refused == nil && checked.Address() != job.Target {
			err = errors.New("sealed address does not belong to the stored target")
		}
	}
	if err != nil {
		out.ErrorClass, out.Sweep = ErrorSecret, true
		s.failed.Add(1)
		s.unreadable.Add(1)
		if s.loud("endpoint:"+job.Delivery.EndpointID, now) {
			s.logger.Error("sealed values of an alert endpoint could not be opened; its queued deliveries are ended and it is not reported again for an hour", "org", job.Delivery.Org, "endpoint", job.Delivery.EndpointID)
		}
		return out
	}
	body, signed := job.Body, job.Delivery.Channel == ChannelWebhook
	if !signed {
		if !provided(job.Delivery.Channel, checked) {
			out.ErrorClass = ErrorTargetRefused
			s.failed.Add(1)
			s.refused.Add(1)
			s.logger.Debug("chat endpoint no longer points at its provider", "org", job.Delivery.Org, "endpoint", job.Delivery.EndpointID)
			return out
		}
		if body, err = s.render(job.Delivery.Channel, job.OrgName, job.Body); err != nil {
			out.ErrorClass = ErrorMessage
			s.failed.Add(1)
			return out
		}
	}
	result := s.sender.send(ctx, address, shown, job.Delivery.ID, "alert."+job.Delivery.Event, body, now, signed)
	out.StatusClass, out.ErrorClass, out.DurationMS = result.statusClass, result.errorClass, result.duration.Milliseconds()
	if result.refusal != "" {
		out.DurationMS = 0
		s.refused.Add(1)
		s.logger.Debug("alert endpoint was refused by the target check", "org", job.Delivery.Org, "endpoint", job.Delivery.EndpointID, "class", result.refusal)
	} else {
		s.attempts.Add(1)
	}
	switch {
	case result.delivered:
		out.State = DeliveryDelivered
		s.delivered.Add(1)
		return out
	case job.Delivery.Event == EventTest || !result.retry || job.Delivery.Attempts >= s.limits.Attempts:
		s.failed.Add(1)
		return out
	}
	next := now.Add(s.backoff(job.Delivery.Attempts))
	if !next.Before(job.Delivery.ExpiresAt) {
		out.State, out.ErrorClass = DeliveryExpired, ErrorDeadline
		s.failed.Add(1)
		return out
	}
	out.State, out.NextAttemptAt = DeliveryQueued, next
	s.retried.Add(1)
	return out
}

func (s *Service) claim(ctx context.Context) (*Job, error) {
	return s.store.ClaimDelivery(ctx, s.clock.Now(), s.limits.Lease, ClaimLimits{PerOrg: s.limits.PerOrg, PerOrgTarget: s.limits.PerOrgTarget, PerTarget: s.limits.PerTarget, MaxAttempts: s.limits.Attempts})
}

func (s *Service) settle(ctx context.Context, job Job, result Attempt) error {
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.limits.EvaluateTimeout)
	defer cancel()
	err := s.store.FinishDelivery(bounded, job.Delivery.Org, job.Delivery.ID, result)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) {
		return nil
	}
	return err
}

func (s *Service) handle(ctx context.Context, job *Job) error {
	return s.settle(ctx, *job, s.attempt(ctx, *job))
}

func (s *Service) DeliverNext(ctx context.Context) (bool, error) {
	job, err := s.claim(ctx)
	if err != nil || job == nil {
		return false, err
	}
	return true, s.handle(ctx, job)
}

func (s *Service) Pump(ctx context.Context) int {
	started := 0
	for {
		select {
		case s.inFlight <- struct{}{}:
		default:
			return started
		}
		job, err := s.claim(ctx)
		if err != nil || job == nil {
			<-s.inFlight
			if err != nil && s.loud("claim", s.clock.Now()) {
				s.logger.Warn("alert deliveries could not be claimed; further failures are not logged for an hour")
			}
			return started
		}
		started++
		s.workers.Add(1)
		go func(job *Job) {
			defer s.workers.Done()
			defer func() { <-s.inFlight }()
			for job != nil && ctx.Err() == nil {
				if err := s.handle(ctx, job); err != nil {
					s.logger.Warn("outcome of an alert delivery could not be stored", "org", job.Delivery.Org)
				}
				next, err := s.claim(ctx)
				if err != nil {
					return
				}
				job = next
			}
		}(job)
	}
}

func (s *Service) Wait() {
	s.workers.Wait()
}

func (s *Service) Step(ctx context.Context) {
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		if _, err := s.EvaluateDue(ctx); err != nil && s.loud("round", s.clock.Now()) {
			s.logger.Warn("alert evaluation round did not complete for every organisation")
		}
		s.Pump(ctx)
	}()
	s.Pump(ctx)
	now := s.clock.Now()
	s.mu.Lock()
	due := !s.everRan || now.Sub(s.swept) >= maintenance
	if due {
		s.everRan, s.swept = true, now
	}
	s.mu.Unlock()
	if !due {
		return
	}
	if _, err := s.store.PurgeDeleted(ctx); err != nil {
		s.logger.Warn("alert data of deleted organisations could not be removed")
	}
	if _, err := s.store.Cleanup(ctx, now, s.limits.Retention); err != nil {
		s.logger.Warn("old alert data could not be removed")
	}
}

func (s *Service) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		s.Step(ctx)
		if err := s.clock.Sleep(ctx, s.poll); err != nil {
			break
		}
	}
	s.Wait()
	return nil
}

func (s *Service) TestEndpoint(ctx context.Context, actor *Actor, id string) (TestResult, error) {
	org, err := scope(actor, canManage)
	if err != nil {
		return TestResult{}, err
	}
	if !endpointShape.MatchString(id) {
		return TestResult{}, reject(http.StatusNotFound, "WEBHOOK_UNKNOWN")
	}
	now := s.clock.Now()
	sample := Alert{
		ID: ids.NewAt("alt_", now), RuleID: ids.NewAt("rul_", now), Kind: KindAgentSilent, Severity: SeverityInfo, State: StateFiring, Key: "sample:" + id,
		Numbers: map[string]float64{"silent_minutes": 12}, Codes: map[string]string{"sample": "true"}, Occurrences: 1, OpenedAt: now, LastSeen: now,
	}
	start := TestStart{
		Delivery:  Delivery{ID: ids.NewAt("dlv_", now), Channel: ChannelWebhook, Event: EventTest, CreatedAt: now, NextAttemptAt: now, ExpiresAt: now.Add(s.limits.Lease)},
		Body:      payload(sample, EventTest, 0),
		PerMinute: s.limits.TestsPerMinute, Lease: s.limits.Lease,
	}
	job, err := s.store.StartTest(ctx, org, id, start, AuditEntry{Actor: actor, Action: "alert.webhook_test", TargetType: "alert_webhook", TargetID: id})
	switch {
	case errors.Is(err, ErrNotFound):
		return TestResult{}, reject(http.StatusNotFound, "WEBHOOK_UNKNOWN")
	case errors.Is(err, ErrRate):
		return TestResult{}, reject(http.StatusTooManyRequests, "TEST_RATE_LIMITED")
	case err != nil:
		return TestResult{}, err
	}
	result := s.attempt(ctx, job)
	if err := s.settle(ctx, job, result); err != nil {
		return TestResult{}, err
	}
	return TestResult{DeliveryID: job.Delivery.ID, State: result.State, StatusClass: result.StatusClass, ErrorClass: result.ErrorClass, DurationMS: result.DurationMS}, nil
}
