package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/gateway"
)

const (
	unseenChunkBytes = 48 << 10
	maxUnseenChunks  = 20
)

type unseenSettings struct {
	every     time.Duration
	queue     int
	templates int
}

func unseenLimits(getenv func(string) string) (unseenSettings, bool, error) {
	out := unseenSettings{every: time.Minute, queue: gateway.DefaultUnseenQueue, templates: gateway.DefaultUnseenTemplates}
	switch raw := getenv("AGENT_UNSEEN_INTERVAL"); raw {
	case "off":
		return out, false, nil
	case "":
	default:
		every, err := time.ParseDuration(raw)
		if err != nil || every < 5*time.Second || every > time.Hour {
			return out, false, errors.New("AGENT_UNSEEN_INTERVAL must be off or a duration from 5s to 1h")
		}
		out.every = every
	}
	if raw := getenv("AGENT_UNSEEN_QUEUE"); raw != "" {
		queue, err := strconv.Atoi(raw)
		if err != nil || queue < 1 || queue > 65536 {
			return out, false, errors.New("AGENT_UNSEEN_QUEUE must be a whole number from 1 to 65536")
		}
		out.queue = queue
	}
	if raw := getenv("AGENT_UNSEEN_BATCH"); raw != "" {
		templates, err := strconv.Atoi(raw)
		if err != nil || templates < 1 || templates > gateway.DefaultUnseenTemplates {
			return out, false, fmt.Errorf("AGENT_UNSEEN_BATCH must be a whole number from 1 to %d", gateway.DefaultUnseenTemplates)
		}
		out.templates = templates
	}
	return out, true, nil
}

type unseenShipper struct {
	collector *gateway.Unseen
	every     time.Duration
	send      func(context.Context, gateway.UnseenBatch) error
	out       io.Writer
}

func unseenShipping(out io.Writer, link agentlink.Link, settings unseenSettings) *unseenShipper {
	return &unseenShipper{
		collector: gateway.NewUnseen(settings.queue, settings.templates),
		every:     settings.every,
		out:       out,
		send: func(ctx context.Context, batch gateway.UnseenBatch) error {
			id, err := agentlink.Load(stateDir())
			if err != nil {
				return err
			}
			limited, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			return link.ReportUnseen(limited, id, batch)
		},
	}
}

func unseenFor(out io.Writer, link agentlink.Link, linked bool, getenv func(string) string) (*unseenShipper, *gateway.Unseen, error) {
	settings, enabled, err := unseenLimits(getenv)
	if err != nil || !linked || !enabled {
		return nil, nil, err
	}
	shipper := unseenShipping(out, link, settings)
	return shipper, shipper.collector, nil
}

func unseenChunks(batch gateway.UnseenBatch) []gateway.UnseenBatch {
	out := []gateway.UnseenBatch{}
	current := gateway.UnseenBatch{Shapes: []gateway.UnseenShape{}}
	size := 0
	for _, shape := range batch.Shapes {
		encoded, err := json.Marshal(shape)
		if err != nil {
			continue
		}
		if len(current.Shapes) > 0 && size+len(encoded)+1 > unseenChunkBytes {
			out = append(out, current)
			current, size = gateway.UnseenBatch{Shapes: []gateway.UnseenShape{}}, 0
		}
		current.Shapes = append(current.Shapes, shape)
		size += len(encoded) + 1
	}
	out = append(out, current)
	if len(out) > maxUnseenChunks {
		for _, chunk := range out[maxUnseenChunks:] {
			for _, shape := range chunk.Shapes {
				batch.Overflow += shape.Hits
			}
		}
		out = out[:maxUnseenChunks]
	}
	out[0].Dropped, out[0].Overflow, out[0].Skipped = batch.Dropped, batch.Overflow, batch.Skipped
	return out
}

func (s *unseenShipper) flush(ctx context.Context) {
	batch := s.collector.Take()
	if len(batch.Shapes) == 0 && batch.Dropped == 0 && batch.Overflow == 0 && batch.Skipped == 0 {
		return
	}
	for index, chunk := range unseenChunks(batch) {
		if err := s.send(ctx, chunk); err != nil {
			fmt.Fprintf(s.out, "unseen route shapes could not be delivered: round %d failed, the rest of this interval is dropped\n", index+1)
			return
		}
	}
}

func (s *unseenShipper) run(ctx context.Context) {
	go s.collector.Run(ctx)
	ticker := time.NewTicker(s.every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.flush(ctx)
		}
	}
}
