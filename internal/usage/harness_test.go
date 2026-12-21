package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

var start = time.Date(2026, 12, 18, 9, 30, 20, 0, time.UTC)

const ms = time.Millisecond

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.at = c.at.Add(d)
	c.mu.Unlock()
}

type journal struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (j *journal) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.text.Write(p)
}

func (j *journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.text.String()
}

type sink struct {
	mu      sync.Mutex
	callers []string
	batches []usagewire.Batch
	stored  map[string]usagewire.Minute
	ranks   map[string]int
	calls   int
	gate    chan struct{}
	reply   func(call int, batch usagewire.Batch) (usagewire.Reply, error)
}

func (k *sink) send(ctx context.Context, batch usagewire.Batch) (usagewire.Reply, error) {
	k.mu.Lock()
	k.calls++
	call := k.calls
	copied := usagewire.Batch{Minutes: append([]usagewire.Minute(nil), batch.Minutes...)}
	k.batches = append(k.batches, copied)
	k.callers = append(k.callers, IdentityFrom(ctx))
	gate, reply := k.gate, k.reply
	k.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return usagewire.Reply{}, ctx.Err()
		}
	}
	if reply != nil {
		return reply(call, copied)
	}
	return k.store(copied), nil
}

func (k *sink) store(batch usagewire.Batch) usagewire.Reply {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stored == nil {
		k.stored, k.ranks = map[string]usagewire.Minute{}, map[string]int{}
	}
	var out usagewire.Reply
	for _, minute := range batch.Minutes {
		key := fmt.Sprintf("%s/%d", minute.Epoch, minute.Seq)
		if _, twice := k.stored[key]; twice {
			out.Duplicates++
			continue
		}
		if _, known := k.ranks[minute.Epoch]; !known {
			k.ranks[minute.Epoch] = len(k.ranks)
		}
		k.stored[key] = minute
		out.Accepted++
	}
	return out
}

func (k *sink) answer(reply func(call int, batch usagewire.Batch) (usagewire.Reply, error)) {
	k.mu.Lock()
	k.reply = reply
	k.mu.Unlock()
}

func (k *sink) senders() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.callers...)
}

func (k *sink) sent() []usagewire.Batch {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]usagewire.Batch(nil), k.batches...)
}

func (k *sink) kept() []usagewire.Minute {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]usagewire.Minute, 0, len(k.stored))
	for _, minute := range k.stored {
		out = append(out, minute)
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := k.ranks[out[i].Epoch], k.ranks[out[j].Epoch]; a != b {
			return a < b
		}
		return out[i].Seq < out[j].Seq
	})
	return out
}

func (k *sink) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls
}

type eventSink struct {
	mu      sync.Mutex
	callers []string
	batches [][]Event
	calls   int
	gate    chan struct{}
	reply   func(call int, batch []Event) error
}

func (k *eventSink) send(ctx context.Context, batch []Event) error {
	k.mu.Lock()
	k.calls++
	call := k.calls
	copied := append([]Event(nil), batch...)
	k.callers = append(k.callers, IdentityFrom(ctx))
	gate, reply := k.gate, k.reply
	k.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if reply != nil {
		if err := reply(call, copied); err != nil {
			return err
		}
	}
	k.mu.Lock()
	k.batches = append(k.batches, copied)
	k.mu.Unlock()
	return nil
}

func (k *eventSink) delivered() []Event {
	k.mu.Lock()
	defer k.mu.Unlock()
	var all []Event
	for _, batch := range k.batches {
		all = append(all, batch...)
	}
	return all
}

func (k *eventSink) sizes() []int {
	k.mu.Lock()
	defer k.mu.Unlock()
	sizes := make([]int, 0, len(k.batches))
	for _, batch := range k.batches {
		sizes = append(sizes, len(batch))
	}
	return sizes
}

func (k *eventSink) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls
}

type rig struct {
	*Collector
	usage  *sink
	events *eventSink
	clock  *clock
	log    *journal
	dir    string
}

func skipSync(*os.File) error {
	return nil
}

func build(t testing.TB, tune func(*Config)) *rig {
	t.Helper()
	r := &rig{usage: &sink{}, events: &eventSink{}, clock: &clock{at: start}, log: &journal{}, dir: filepath.Join(t.TempDir(), "usage")}
	r.open(t, tune)
	return r
}

func (r *rig) open(t testing.TB, tune func(*Config)) {
	t.Helper()
	cfg := Config{
		Dir: r.dir, Send: r.usage.send, SendEvents: r.events.send, Now: r.clock.Now, Log: r.log,
		Random:   func() uint32 { return math.MaxUint32 },
		Interval: 2 * ms, MaxPause: 20 * ms, EventInterval: 2 * ms,
	}
	if tune != nil {
		tune(&cfg)
	}
	c, err := New(cfg)
	if err != nil || c == nil {
		t.Fatalf("the collector could not be created: %v", err)
	}
	c.tick, c.idle = ms, 5*ms
	c.spool.sync = skipSync
	c.Meter.Bind("rev-7", []string{"search-v1", "orders-v1", "login-v1"})
	r.Collector = c
	t.Cleanup(func() { c.Close() })
}

func (r *rig) run(t testing.TB) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("Run did not return after its context ended")
		}
	}
	t.Cleanup(stop)
	return stop
}

func until(limit time.Duration, check func() bool) bool {
	deadline := time.Now().Add(limit)
	for {
		if check() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(ms)
	}
}

func (r *rig) settle(t testing.TB, what string, check func(Stats) bool) Stats {
	t.Helper()
	if !until(3*time.Second, func() bool { return check(r.Stats()) }) {
		t.Fatalf("%s: counters did not reach the expected state: %+v", what, r.Stats())
	}
	return r.Stats()
}

func (r *rig) traffic(route string, n int) {
	handle := r.Meter.Table().Route(route)
	for range n {
		r.Meter.Observe(Observation{Route: handle, Class: Allowed, Forwarded: true, Engine: 40 * time.Microsecond, Total: 3 * ms, Upstream: 2 * ms})
	}
}

func (r *rig) minutes(t testing.TB, n int) {
	t.Helper()
	for i := range n {
		r.traffic("search-v1", i+1)
		r.clock.Advance(time.Minute)
		r.roll(false)
	}
}

func encode(t testing.TB, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return string(data)
}

func assemble(parts ...string) string {
	return strings.Join(parts, "")
}

func stamp(m usagewire.Minute) usagewire.Minute {
	m.Epoch, m.Seq = "ep_"+strings.Repeat("0", 26), 1
	return m
}

func seqs(minutes []usagewire.Minute) []uint64 {
	out := make([]uint64, 0, len(minutes))
	for _, minute := range minutes {
		out = append(out, minute.Seq)
	}
	return out
}

func consecutive(list []uint64, first uint64) bool {
	for i, seq := range list {
		if seq != first+uint64(i) {
			return false
		}
	}
	return true
}

func requests(minutes []usagewire.Minute) uint64 {
	var total uint64
	for _, minute := range minutes {
		total += minute.Totals.Requests()
	}
	return total
}

func sample(route string, at time.Time, n int) Event {
	id := strings.ToUpper(strings.Repeat("0", 20) + pad(n))
	return Event{
		RequestID: "req_" + id, DecisionID: "dec_" + id, RouteID: route, PolicyVersion: "rev-7", Mode: "enforce",
		Action: "block", WouldAction: "block", Origin: "security", Severity: "HIGH", ReasonCode: "SQLI_DETECTED",
		RuleID: "crs-942100", Field: "query.q", HTTPStatus: 403, ClientAddress: "203.0.113.77", At: at,
	}
}

func pad(n int) string {
	const digits = "0123456789"
	out := []byte("000000")
	for i := len(out) - 1; i >= 0 && n > 0; i-- {
		out[i] = digits[n%10]
		n /= 10
	}
	return string(out)
}
