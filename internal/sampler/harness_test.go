package sampler

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
)

var start = time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)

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
	batches [][]aisample.Sample
	calls   int
	gate    chan struct{}
	reply   func(call int) (aisample.Sampling, error)
}

func (k *sink) send(ctx context.Context, batch []aisample.Sample) (aisample.Sampling, error) {
	k.mu.Lock()
	k.calls++
	call := k.calls
	k.batches = append(k.batches, append([]aisample.Sample(nil), batch...))
	gate, reply := k.gate, k.reply
	k.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return aisample.Sampling{}, ctx.Err()
		}
	}
	return reply(call)
}

func (k *sink) samples() []aisample.Sample {
	k.mu.Lock()
	defer k.mu.Unlock()
	var all []aisample.Sample
	for _, batch := range k.batches {
		all = append(all, batch...)
	}
	return all
}

func (k *sink) sizes() []int {
	k.mu.Lock()
	defer k.mu.Unlock()
	sizes := make([]int, 0, len(k.batches))
	for _, batch := range k.batches {
		sizes = append(sizes, len(batch))
	}
	return sizes
}

func (k *sink) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls
}

type rig struct {
	*Sampler
	sink  *sink
	clock *clock
	log   *journal
}

func settings(random, uncertain int) aisample.Sampling {
	return aisample.Sampling{Enabled: true, RandomPerMillion: random, UncertainPerMillion: uncertain, PerMinute: aisample.MaxPerMinute, Queue: 256}
}

func masker(t testing.TB, fields ...string) *ai.Masker {
	t.Helper()
	if len(fields) == 0 {
		fields = []string{"q", "note", "title", "comment", "id", "bio", "text", "pin"}
	}
	m, err := ai.NewMasker(ai.MaskConfig{AllowedFields: fields, MaxRunes: aisample.MaxExcerptRunes})
	if err != nil {
		t.Fatalf("masker: %v", err)
	}
	return m
}

func build(t testing.TB, initial aisample.Sampling, tune func(*Config)) *rig {
	t.Helper()
	r := &rig{sink: &sink{}, clock: &clock{at: start}, log: &journal{}}
	r.sink.reply = func(int) (aisample.Sampling, error) { return initial, nil }
	cfg := Config{
		Masker:   masker(t),
		Send:     r.sink.send,
		Now:      r.clock.Now,
		Random:   func() uint32 { return 0 },
		Interval: 5 * time.Millisecond,
		Log:      r.log,
	}
	if tune != nil {
		tune(&cfg)
	}
	s, err := New(cfg)
	if err != nil || s == nil {
		t.Fatalf("sampler could not be created: %v", err)
	}
	r.Sampler = s
	s.Configure(initial)
	return r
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
		case <-time.After(3 * time.Second):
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
		time.Sleep(time.Millisecond)
	}
}

func (r *rig) await(t testing.TB, n int) []aisample.Sample {
	t.Helper()
	if !until(3*time.Second, func() bool { return len(r.sink.samples()) >= n }) {
		t.Fatalf("expected %d sent samples, got %d (stats %+v)", n, len(r.sink.samples()), r.Stats())
	}
	all := r.sink.samples()
	for _, sample := range all {
		if err := sample.Validate(); err != nil {
			t.Fatalf("sample %s does not satisfy the wire contract: %v", sample.ID, err)
		}
		if size := len(encode(t, sample)); size > aisample.MaxEncoded {
			t.Fatalf("sample %s encodes to %d bytes, limit is %d", sample.ID, size, aisample.MaxEncoded)
		}
	}
	return all
}

func (r *rig) settle(t testing.TB, check func(Stats) bool) Stats {
	t.Helper()
	if !until(3*time.Second, func() bool { return check(r.Stats()) }) {
		t.Fatalf("counters did not reach the expected state: %+v", r.Stats())
	}
	return r.Stats()
}

func encode(t testing.TB, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return string(data)
}

func search(value string) Candidate {
	return Candidate{
		RouteID: "search-v1", PolicyVersion: "rev-7", Method: "GET", Route: "/search",
		Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "POLICY_OK",
		Params: []Param{
			{Name: "q", Location: "query", Type: "string", Review: true, Purpose: "Free text product search", Value: value},
			{Name: "page", Location: "query", Type: "integer", Value: "2"},
		},
	}
}

func observed(field, value string) Candidate {
	c := search(value)
	c.WouldAction, c.Origin, c.Reason, c.Field = "block", "validation", "PARAM_PATTERN", field
	return c
}

func marker(n int) string {
	return "zq" + strings.Repeat("v", n+2) + "vault"
}

func spread(n int) func() uint32 {
	i := 0
	return func() uint32 {
		value := uint32(((uint64(i%n) << 32) + (1 << 31)) / uint64(n))
		i++
		return value
	}
}
