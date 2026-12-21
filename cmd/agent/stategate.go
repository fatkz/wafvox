package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/enforce"
)

const maxStateWait = 24 * time.Hour

var errStateUnread = errors.New("state store has not been read")

var errStateDegraded = errors.New("state store has not been read, rejections are not counted")

type stateGate struct {
	configured bool
	wait       time.Duration
	now        func() time.Time
	out        io.Writer
	load       func(context.Context) error
	started    time.Time
	opened     chan struct{}
	once       sync.Once
	mu         sync.Mutex
	announced  bool
	loaded     atomic.Bool
	up         atomic.Bool
	degraded   atomic.Bool
	waited     atomic.Int64
	failures   atomic.Uint64
}

func parseStateWait(text string) (time.Duration, error) {
	text = strings.TrimSpace(text)
	if text == "" || text == "0" {
		return 0, nil
	}
	wait, err := time.ParseDuration(text)
	if err != nil || wait < 0 || wait > maxStateWait || wait > 0 && wait < time.Second {
		return 0, errors.New("AGENT_STATE_WAIT is invalid, use 0 to wait without limit or a duration between 1s and 24h")
	}
	return wait, nil
}

func newStateGate(configured bool, wait time.Duration, now func() time.Time, out io.Writer) *stateGate {
	g := &stateGate{configured: configured, wait: wait, now: now, out: out, started: now(), opened: make(chan struct{})}
	if !configured {
		g.loaded.Store(true)
		g.up.Store(true)
		g.open()
	}
	return g
}

func (g *stateGate) open() {
	g.once.Do(func() { close(g.opened) })
}

func (g *stateGate) step(ctx context.Context) {
	if !g.configured || g.load == nil {
		return
	}
	err := g.load(ctx)
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if err == nil {
		first := !g.loaded.Swap(true)
		recovered := !g.up.Swap(true)
		switch {
		case first && g.degraded.Swap(false):
			g.waited.Store(int64(now.Sub(g.started)))
			fmt.Fprintf(g.out, "state store read after %s, active restrictions and session revocations loaded, leaving degraded mode\n", now.Sub(g.started).Round(time.Second))
		case first:
			g.waited.Store(int64(now.Sub(g.started)))
			if g.announced {
				fmt.Fprintf(g.out, "state store read after %s, active restrictions and session revocations loaded, the agent can become ready\n", now.Sub(g.started).Round(time.Second))
			}
		case recovered:
			fmt.Fprintln(g.out, "state store reachable again")
		}
		g.open()
		return
	}
	g.failures.Add(1)
	if g.loaded.Load() {
		if g.up.Swap(false) {
			fmt.Fprintln(g.out, "state store unreachable, serving continues with the restrictions and session revocations held in memory")
		}
		return
	}
	g.up.Store(false)
	if !g.announced {
		g.announced = true
		limit := "without limit (AGENT_STATE_WAIT is 0)"
		if g.wait > 0 {
			limit = fmt.Sprintf("for at most %s (AGENT_STATE_WAIT)", g.wait)
		}
		fmt.Fprintf(g.out, "state store is configured but unreachable, the agent stays not ready until active restrictions and session revocations have been read, waiting %s\n", limit)
	}
	if g.wait > 0 && now.Sub(g.started) >= g.wait && !g.degraded.Swap(true) {
		fmt.Fprintf(g.out, "state store still unreachable after %s (AGENT_STATE_WAIT), the agent becomes ready in degraded mode: restrictions and session revocations are not loaded and no restriction is created until the state store has been read\n", g.wait)
		g.open()
	}
}

func (g *stateGate) Run(ctx context.Context, retry, probe time.Duration) {
	if !g.configured {
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		limited, cancel := context.WithTimeout(ctx, 2*time.Second)
		g.step(limited)
		cancel()
		if g.loaded.Load() {
			timer.Reset(probe)
		} else {
			timer.Reset(retry)
		}
	}
}

func (g *stateGate) Ready() error {
	select {
	case <-g.opened:
		return nil
	default:
		return errStateUnread
	}
}

func (g *stateGate) Opened() <-chan struct{} {
	return g.opened
}

func (g *stateGate) Counting() bool {
	return g.loaded.Load()
}

func (g *stateGate) Health() string {
	if g.loaded.Load() && g.up.Load() {
		return "ok"
	}
	return "degraded"
}

func (g *stateGate) waiting() time.Duration {
	if g.loaded.Load() {
		return time.Duration(g.waited.Load())
	}
	return g.now().Sub(g.started)
}

func flag(on bool) int {
	if on {
		return 1
	}
	return 0
}

func (g *stateGate) WriteMetrics(w io.Writer) {
	fmt.Fprintf(w, "waf_state_store_configured %d\nwaf_state_store_loaded %d\nwaf_state_store_up %d\nwaf_state_store_degraded %d\nwaf_state_store_wait_seconds %d\nwaf_state_store_load_failures_total %d\n",
		flag(g.configured), flag(g.loaded.Load()), flag(g.up.Load()), flag(g.degraded.Load()), int64(g.waiting()/time.Second), g.failures.Load())
}

func (g *stateGate) status(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{
		"configured": g.configured, "ready": g.Ready() == nil, "loaded": g.loaded.Load(), "reachable": g.up.Load(), "degraded": g.degraded.Load(),
		"counting": g.Counting(), "health": g.Health(), "wait_seconds": int64(g.waiting() / time.Second), "wait_limit_seconds": int64(g.wait / time.Second), "load_failures": g.failures.Load(),
	})
}

type gatedCounters struct {
	enforce.Store
	gate *stateGate
}

func (s gatedCounters) Observe(ctx context.Context, in enforce.Observation) (enforce.Outcome, error) {
	if !s.gate.Counting() {
		return enforce.Outcome{}, errStateDegraded
	}
	return s.Store.Observe(ctx, in)
}
