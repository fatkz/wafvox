package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"
)

const (
	MaxSubject     = 128
	DefaultTimeout = 150 * time.Millisecond
	DefaultHold    = 2 * time.Second
)

type Rule struct {
	Limit  int
	Window time.Duration
}

type Result struct {
	Allowed    bool
	Count      int
	RetryAfter time.Duration
	Degraded   bool
}

type Counter interface {
	Take(ctx context.Context, key string, rule Rule, now time.Time) (Result, error)
}

type Limiter interface {
	Take(ctx context.Context, key string, rule Rule, now time.Time) Result
}

const hexDigits = "0123456789ABCDEF"

func escape(value, special string) string {
	if !strings.ContainsAny(value, special) {
		return value
	}
	var b strings.Builder
	b.Grow(len(value) + 8)
	for i := range len(value) {
		c := value[i]
		if strings.IndexByte(special, c) < 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&15])
	}
	return b.String()
}

func Prefix(tenant, environment, site, route string) string {
	return "rl:{" + escape(tenant, "%/{}") + "/" + escape(environment, "%/{}") + "}:" + escape(site, "%|") + "|" + escape(route, "%|") + "|"
}

func Key(prefix, kind, subject string) string {
	if len(subject) > MaxSubject {
		sum := sha256.Sum256([]byte(subject))
		subject = hex.EncodeToString(sum[:])
	}
	return prefix + kind + "|" + escape(subject, "%|")
}

func Seconds(wait time.Duration) int {
	seconds := int((wait + time.Second - 1) / time.Second)
	return min(max(seconds, 1), 86400)
}

type Config struct {
	Shared  Counter
	Local   *Memory
	Timeout time.Duration
	Hold    time.Duration
	Clock   func() time.Time
}

type Guarded struct {
	shared   Counter
	local    *Memory
	timeout  time.Duration
	hold     time.Duration
	clock    func() time.Time
	resume   atomic.Int64
	viaStore atomic.Uint64
	viaLocal atomic.Uint64
	failures atomic.Uint64
	refused  atomic.Uint64
}

func New(cfg Config) *Guarded {
	g := &Guarded{shared: cfg.Shared, local: cfg.Local, timeout: cfg.Timeout, hold: cfg.Hold, clock: cfg.Clock}
	if g.local == nil {
		g.local = NewMemory(DefaultCapacity)
	}
	if g.timeout <= 0 {
		g.timeout = DefaultTimeout
	}
	if g.hold <= 0 {
		g.hold = DefaultHold
	}
	if g.clock == nil {
		g.clock = time.Now
	}
	return g
}

func (g *Guarded) Take(ctx context.Context, key string, rule Rule, now time.Time) Result {
	result, degraded := g.take(ctx, key, rule, now)
	result.Degraded = degraded
	if !result.Allowed {
		g.refused.Add(1)
	}
	return result
}

func (g *Guarded) take(ctx context.Context, key string, rule Rule, now time.Time) (Result, bool) {
	if g.shared == nil {
		g.viaLocal.Add(1)
		result, _ := g.local.Take(ctx, key, rule, now)
		return result, false
	}
	if g.clock().UnixNano() >= g.resume.Load() {
		limited, cancel := context.WithTimeout(ctx, g.timeout)
		result, err := g.shared.Take(limited, key, rule, now)
		cancel()
		if err == nil {
			g.viaStore.Add(1)
			return result, false
		}
		g.failures.Add(1)
		g.resume.Store(g.clock().Add(g.hold).UnixNano())
	}
	g.viaLocal.Add(1)
	result, _ := g.local.Take(ctx, key, rule, now)
	return result, true
}

type Stats struct {
	Shared   uint64
	Local    uint64
	Failures uint64
	Refused  uint64
	Keys     int
	Evicted  uint64
	Degraded bool
}

func (g *Guarded) Stats() Stats {
	return Stats{
		Shared: g.viaStore.Load(), Local: g.viaLocal.Load(), Failures: g.failures.Load(), Refused: g.refused.Load(),
		Keys: g.local.Len(), Evicted: g.local.Evicted(), Degraded: g.shared != nil && g.clock().UnixNano() < g.resume.Load(),
	}
}

func (g *Guarded) WriteMetrics(w io.Writer) {
	stats := g.Stats()
	degraded := 0
	if stats.Degraded {
		degraded = 1
	}
	fmt.Fprintf(w, "waf_rate_limit_checks_total{counter=\"shared\"} %d\n", stats.Shared)
	fmt.Fprintf(w, "waf_rate_limit_checks_total{counter=\"local\"} %d\n", stats.Local)
	fmt.Fprintf(w, "waf_rate_limit_refusals_total %d\n", stats.Refused)
	fmt.Fprintf(w, "waf_rate_limit_store_failures_total %d\n", stats.Failures)
	fmt.Fprintf(w, "waf_rate_limit_degraded %d\n", degraded)
	fmt.Fprintf(w, "waf_rate_limit_local_keys %d\n", stats.Keys)
	fmt.Fprintf(w, "waf_rate_limit_local_evictions_total %d\n", stats.Evicted)
}
