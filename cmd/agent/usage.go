package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"wafcore/internal/agentlink"
	traffic "wafcore/internal/usage"
	"wafcore/internal/usagewire"
)

var errIdentityChanged = errors.New("agent identity changed while a batch was prepared")

func usageFailure(err error) error {
	var refused *agentlink.Rejected
	if !errors.As(err, &refused) {
		return err
	}
	switch refused.Status {
	case http.StatusBadRequest, http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return traffic.ErrRejected
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return traffic.Busy{RetryAfter: refused.RetryAfter}
	}
	return err
}

func metering(out io.Writer, link agentlink.Link, now func() time.Time, droppedSamples func() uint64) (*traffic.Collector, error) {
	spool, err := strconv.ParseInt(env("AGENT_USAGE_SPOOL_BYTES", strconv.Itoa(traffic.DefaultSpoolBytes)), 10, 64)
	if err != nil || spool < traffic.MinSpoolBytes || spool > traffic.MaxSpoolBytes {
		return nil, errors.New("AGENT_USAGE_SPOOL_BYTES is invalid")
	}
	retry, err := time.ParseDuration(env("AGENT_USAGE_RETRY", "5s"))
	if err != nil || retry < 100*time.Millisecond || retry > 5*time.Minute {
		return nil, errors.New("AGENT_USAGE_RETRY is invalid")
	}
	queue, err := strconv.Atoi(env("AGENT_EVENT_QUEUE", strconv.Itoa(traffic.DefaultEventQueue)))
	if err != nil || queue < 1 || queue > traffic.MaxEventQueue {
		return nil, errors.New("AGENT_EVENT_QUEUE is invalid")
	}
	age, err := time.ParseDuration(env("AGENT_EVENT_MAX_AGE", traffic.DefaultEventAge.String()))
	if err != nil || age < time.Second || age > 168*time.Hour {
		return nil, errors.New("AGENT_EVENT_MAX_AGE is invalid")
	}
	share, err := strconv.Atoi(env("AGENT_EVENT_ALLOWED_PER_MILLION", "0"))
	if err != nil || share < 0 || share > 1_000_000 {
		return nil, errors.New("AGENT_EVENT_ALLOWED_PER_MILLION is invalid")
	}
	identity := func() string {
		id, err := agentlink.Load(stateDir())
		if err != nil {
			return ""
		}
		return id.AgentID
	}
	return traffic.New(traffic.Config{
		Dir: filepath.Join(stateDir(), "usage"), Now: now, Log: out, Identity: identity, DroppedSamples: droppedSamples,
		SpoolBytes: spool, Interval: retry, EventQueue: queue, EventAge: age, AllowedPerMillion: share,
		Send: func(ctx context.Context, batch usagewire.Batch) (usagewire.Reply, error) {
			id, err := agentlink.Load(stateDir())
			if err != nil {
				return usagewire.Reply{}, err
			}
			if want := traffic.IdentityFrom(ctx); want != "" && want != id.AgentID {
				return usagewire.Reply{}, errIdentityChanged
			}
			limited, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			reply, err := link.SendUsage(limited, id, batch)
			return reply, usageFailure(err)
		},
		SendEvents: func(ctx context.Context, batch []traffic.Event) error {
			id, err := agentlink.Load(stateDir())
			if err != nil {
				return err
			}
			if want := traffic.IdentityFrom(ctx); want != "" && want != id.AgentID {
				return errIdentityChanged
			}
			limited, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			return usageFailure(link.SendEvents(limited, id, batch))
		},
	})
}

func usageStatus(c *traffic.Collector) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(c.Stats())
	}
}
