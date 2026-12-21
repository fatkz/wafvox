package sampler

import (
	"context"
	"errors"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
)

func class(err error) string {
	var limited ai.ErrRateLimited
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &limited):
		return "rate_limited"
	case errors.Is(err, ai.ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, ai.ErrUnavailable):
		return "unavailable"
	case errors.Is(err, ai.ErrBadRequest):
		return "rejected"
	}
	return "failed"
}

func (s *Sampler) pause(failures int, err error) time.Duration {
	wait := s.interval
	for i := 1; i < failures && wait < longestPause; i++ {
		wait *= 2
	}
	if wait > longestPause {
		wait = longestPause
	}
	if floor := ai.RetryAfterOf(err); floor > wait {
		wait = floor
	}
	return wait
}

func rest(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *Sampler) deliver(ctx context.Context, batch []aisample.Sample, epoch uint64) error {
	if s.state.Load() == nil || s.epoch.Load() != epoch {
		s.discarded.Add(uint64(len(batch)))
		return nil
	}
	next, err := s.send(ctx, batch)
	if err != nil {
		s.sendFailed.Add(uint64(len(batch)))
		return err
	}
	s.sent.Add(uint64(len(batch)))
	s.Configure(next)
	return nil
}

func (s *Sampler) Run(ctx context.Context) {
	if !s.running.CompareAndSwap(false, true) {
		return
	}
	defer s.running.Store(false)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	var batch []aisample.Sample
	var epoch uint64
	failures := 0
	flush := func() bool {
		sending := batch
		batch = nil
		err := s.deliver(ctx, sending, epoch)
		if ctx.Err() != nil {
			return false
		}
		if err == nil {
			failures = 0
			return true
		}
		failures++
		wait := s.pause(failures, err)
		s.logf("sampler: send failed, class=%s samples=%d retry_in=%s", class(err), len(sending), wait)
		return rest(ctx, wait)
	}
	for {
		due := false
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-ticker.C:
			due = true
		}
		for ctx.Err() == nil {
			p := s.pop()
			if p == nil {
				break
			}
			sample, ok := s.build(p)
			if !ok {
				s.unusable.Add(1)
				continue
			}
			if len(batch) == 0 {
				batch = make([]aisample.Sample, 0, aisample.MaxBatch)
				epoch = s.epoch.Load()
			}
			batch = append(batch, sample)
			if len(batch) == aisample.MaxBatch && !flush() {
				return
			}
		}
		if ctx.Err() != nil {
			return
		}
		if due && len(batch) > 0 && !flush() {
			return
		}
	}
}
