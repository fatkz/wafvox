package main

import (
	"context"
	"sync"
	"time"

	"wafcore/internal/agentcmd"
	"wafcore/internal/agentcmd/probe"
	"wafcore/internal/agentlink"
	"wafcore/internal/gateway"
)

const slowCommandLimit = 55 * time.Second

type protecting struct {
	prober  *gateway.Prober
	forward func() bool
}

func forwardingOf(counts map[string]uint64) bool {
	others := uint64(0)
	for entry, count := range counts {
		if entry != probe.EntryAdapter {
			others += count
		}
	}
	return counts[probe.EntryAdapter] == 0 || others > 0
}

func (p protecting) Begin() (agentcmd.ProtectionState, bool) {
	version, ready := p.prober.Policy()
	if !ready {
		return agentcmd.ProtectionState{}, false
	}
	state := agentcmd.ProtectionState{PolicyVersion: version, Forwarding: p.forward == nil || p.forward()}
	if p.prober.ModelDecision() {
		state.ModelDecision = "asked"
	}
	return state, true
}

func (p protecting) Item(ctx context.Context, item agentcmd.ProtectionItem, forwarding bool) agentcmd.ProtectionOutcome {
	got := p.prober.Probe(ctx, gateway.ProbeItem{N: item.N, Method: item.Method, Path: item.Path, Query: item.Query, ContentType: item.ContentType, Body: item.Body, Forward: item.Forward}, forwarding)
	out := agentcmd.ProtectionOutcome{
		N: got.N, Status: got.Status, Action: got.Action, Origin: got.Origin, Reason: got.Reason, Route: got.Route, Mode: got.Mode, WouldAction: got.WouldAction,
		Forwarded: got.Forwarded, OriginStatus: got.OriginStatus, MS: got.MS, Error: got.Error,
	}
	if model := got.Model; model != nil {
		out.Model = &agentcmd.ProtectionModel{State: model.State, Score: model.Score, Field: model.Field, WouldBlock: model.WouldBlock, Blocked: model.Blocked}
	}
	return out
}

type background struct {
	mu      sync.Mutex
	done    []agentlink.CommandResult
	running map[string]bool
	wake    chan struct{}
}

func newBackground() *background {
	return &background{wake: make(chan struct{}, 1), running: map[string]bool{}}
}

func slowCommand(kind string) bool {
	return kind == agentcmd.KindProtection
}

func hookable(kind string) bool {
	return kind != agentcmd.KindProtection
}

func (b *background) start(ctx context.Context, run func(context.Context, agentlink.Command) agentlink.CommandResult, command agentlink.Command) {
	b.mu.Lock()
	if b.running[command.ID] {
		b.mu.Unlock()
		return
	}
	b.running[command.ID] = true
	b.mu.Unlock()
	go func() {
		limited, cancel := context.WithTimeout(ctx, slowCommandLimit)
		result := run(limited, command)
		cancel()
		b.mu.Lock()
		delete(b.running, command.ID)
		b.done = append(b.done, result)
		b.mu.Unlock()
		select {
		case b.wake <- struct{}{}:
		default:
		}
	}()
}

func (b *background) take() []agentlink.CommandResult {
	select {
	case <-b.wake:
	default:
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.done
	b.done = nil
	return out
}
