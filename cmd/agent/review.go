package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/engine"
	"wafcore/internal/gateway"
	"wafcore/internal/sampler"
)

const noReviewField = "!"

type review struct {
	sampler *sampler.Sampler
	send    func(context.Context, []aisample.Sample) (aisample.Sampling, error)
	poll    time.Duration
	out     io.Writer
}

type swapTarget struct {
	*gateway.Gateway
	after func(*engine.Snapshot)
}

func (s swapTarget) Swap(next *engine.Snapshot) *engine.Snapshot {
	old := s.Gateway.Swap(next)
	if s.after != nil {
		s.after(next)
	}
	return old
}

func maskingTo(snap *engine.Snapshot, runes int) (*ai.Masker, error) {
	fields := []string{noReviewField}
	if snap != nil {
		if offered := snap.ReviewFields(); len(offered) > 0 {
			fields = offered
		}
	}
	return ai.NewMasker(ai.MaskConfig{AllowedFields: fields, MaxRunes: runes})
}

func masking(snap *engine.Snapshot) (*ai.Masker, error) {
	return maskingTo(snap, aisample.MaxExcerptRunes)
}

func inlineMasking(snap *engine.Snapshot) (*ai.Masker, error) {
	return maskingTo(snap, sampler.InlineMaskRunes)
}

func linkFailure(err error) error {
	if err == nil {
		return nil
	}
	var refused *agentlink.Rejected
	if errors.As(err, &refused) {
		switch {
		case refused.Status == http.StatusUnauthorized || refused.Status == http.StatusForbidden:
			return fmt.Errorf("%w (status %d)", ai.ErrUnauthorized, refused.Status)
		case refused.Status == http.StatusTooManyRequests:
			return ai.ErrRateLimited{RetryAfter: 30 * time.Second}
		case refused.Status >= 400 && refused.Status < 500:
			return fmt.Errorf("%w (status %d)", ai.ErrBadRequest, refused.Status)
		}
	}
	return ai.ErrUnavailable
}

func reviewing(out io.Writer, link agentlink.Link, snap *engine.Snapshot, now func() time.Time) (*review, error) {
	poll, err := time.ParseDuration(env("AGENT_REVIEW_POLL", "30s"))
	if err != nil || poll < time.Second || poll > 10*time.Minute {
		return nil, errors.New("AGENT_REVIEW_POLL is invalid")
	}
	masker, err := masking(snap)
	if err != nil {
		return nil, err
	}
	r := &review{poll: poll, out: out}
	r.send = func(ctx context.Context, batch []aisample.Sample) (aisample.Sampling, error) {
		id, err := agentlink.Load(stateDir())
		if err != nil {
			return aisample.Sampling{}, ai.ErrUnavailable
		}
		limited, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		settings, err := link.SendSamples(limited, id, batch)
		return settings, linkFailure(err)
	}
	wide, err := inlineMasking(snap)
	if err != nil {
		return nil, err
	}
	r.sampler, err = sampler.New(sampler.Config{Masker: masker, Inline: wide, Send: r.send, Now: now, Log: out})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (r *review) policy(snap *engine.Snapshot) {
	masker, err := masking(snap)
	if err != nil {
		return
	}
	wide, err := inlineMasking(snap)
	if err != nil {
		return
	}
	r.sampler.SetMasker(masker)
	r.sampler.SetInlineMasker(wide)
}

func (r *review) run(ctx context.Context) {
	go r.sampler.Run(ctx)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		timer.Reset(r.poll)
		settings, err := r.send(ctx, nil)
		if err != nil {
			continue
		}
		was := r.sampler.Active()
		r.sampler.Configure(settings)
		if now := r.sampler.Active(); now != was {
			state := "off"
			if now {
				state = "on"
			}
			fmt.Fprintf(r.out, "sampling for review switched %s by the control plane\n", state)
		}
	}
}

func (r *review) status(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"active": r.sampler.Active(), "stats": r.sampler.Stats()})
}

func (r *review) metrics(w io.Writer) {
	stats := r.sampler.Stats()
	active := 0
	if r.sampler.Active() {
		active = 1
	}
	fmt.Fprintf(w, "waf_review_sampling_active %d\n", active)
	for _, item := range []struct {
		label string
		count uint64
	}{
		{"offered", stats.Offered}, {"accepted", stats.Accepted}, {"dropped_queue", stats.DroppedQueue}, {"dropped_rate", stats.DroppedRate},
		{"unusable", stats.Unusable}, {"sent", stats.Sent}, {"send_failed", stats.SendFailed}, {"discarded", stats.Discarded},
	} {
		fmt.Fprintf(w, "waf_review_samples_total{result=%q} %d\n", item.label, item.count)
	}
}
