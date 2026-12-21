package telemetry

import (
	"bytes"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHistogramCountsAndQuantiles(t *testing.T) {
	h := NewHistogram(LatencyBounds)
	for i := 0; i < 900; i++ {
		h.Observe(80 * time.Microsecond)
	}
	for i := 0; i < 90; i++ {
		h.Observe(450 * time.Microsecond)
	}
	for i := 0; i < 10; i++ {
		h.Observe(1800 * time.Microsecond)
	}
	s := h.Snapshot()
	if s.Count != 1000 {
		t.Fatalf("count %d", s.Count)
	}
	if got := s.Quantile(0.5); got < 0.000075 || got > 0.0001 {
		t.Errorf("p50 %v", got)
	}
	if got := s.Quantile(0.95); got < 0.0004 || got > 0.0005 {
		t.Errorf("p95 %v", got)
	}
	if got := s.Quantile(0.999); got < 0.0015 || got > 0.002 {
		t.Errorf("p99.9 %v", got)
	}
	want := 900*0.00008 + 90*0.00045 + 10*0.0018
	if math.Abs(s.Sum-want) > 1e-9 {
		t.Errorf("sum %v, want %v", s.Sum, want)
	}
}

func TestHistogramHandlesBoundariesAndOverflow(t *testing.T) {
	h := NewHistogram([]float64{0.001, 0.002})
	h.Observe(time.Millisecond)
	h.Observe(time.Millisecond + 1)
	h.Observe(5 * time.Second)
	h.Observe(-time.Second)
	s := h.Snapshot()
	if s.Counts[0] != 2 || s.Counts[1] != 1 || s.Counts[2] != 1 {
		t.Fatalf("unexpected bucket distribution: %v", s.Counts)
	}
	if got := s.Quantile(1); got != 0.002 {
		t.Errorf("want the upper bound for an overflowing value, got %v", got)
	}
	if (Snapshot{Bounds: []float64{1}, Counts: []uint64{0, 0}}).Quantile(0.99) != 0 {
		t.Error("an empty histogram must return zero")
	}
}

func TestSnapshotsMergeAndSubtract(t *testing.T) {
	a := NewHistogram(LatencyBounds)
	b := NewHistogram(LatencyBounds)
	for i := 0; i < 100; i++ {
		a.Observe(100 * time.Microsecond)
		b.Observe(3 * time.Millisecond)
	}
	merged, err := a.Snapshot().Merge(b.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if merged.Count != 200 || merged.Quantile(0.99) < 0.0025 {
		t.Fatalf("unexpected merged histogram: %d %v", merged.Count, merged.Quantile(0.99))
	}
	if _, err := a.Snapshot().Merge(NewHistogram([]float64{1}).Snapshot()); err == nil {
		t.Fatal("different bounds were merged")
	}
	before := a.Snapshot()
	for i := 0; i < 50; i++ {
		a.Observe(time.Millisecond)
	}
	delta := a.Snapshot().Sub(before)
	if delta.Count != 50 || delta.Quantile(0.5) < 0.00075 || delta.Quantile(0.5) > 0.001 {
		t.Fatalf("unexpected delta histogram: %d %v", delta.Count, delta.Quantile(0.5))
	}
}

func TestHistogramIsSafeForConcurrentUse(t *testing.T) {
	h := NewHistogram(LatencyBounds)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5000; i++ {
				h.Observe(time.Duration(i) * time.Microsecond)
			}
		}()
	}
	wg.Wait()
	if got := h.Snapshot().Count; got != 40000 {
		t.Fatalf("count %d", got)
	}
}

func TestPrometheusExpositionIsCumulative(t *testing.T) {
	h := NewHistogram([]float64{0.001, 0.002})
	h.Observe(500 * time.Microsecond)
	h.Observe(1500 * time.Microsecond)
	h.Observe(time.Second)
	var out bytes.Buffer
	h.Snapshot().WritePrometheus(&out, "waf_engine_duration_seconds", "")
	h.Snapshot().WritePrometheus(&out, "waf_request_duration_seconds", `action="allow"`)
	text := out.String()
	for _, line := range []string{
		`waf_engine_duration_seconds_bucket{le="0.001"} 1`,
		`waf_engine_duration_seconds_bucket{le="0.002"} 2`,
		`waf_engine_duration_seconds_bucket{le="+Inf"} 3`,
		`waf_engine_duration_seconds_count 3`,
		`waf_request_duration_seconds_bucket{action="allow",le="+Inf"} 3`,
		`waf_request_duration_seconds_count{action="allow"} 3`,
	} {
		if !strings.Contains(text, line+"\n") {
			t.Errorf("output is missing %q:\n%s", line, text)
		}
	}
}

func TestPrometheusTextRoundTrips(t *testing.T) {
	h := NewHistogram(LatencyBounds)
	for i := 1; i <= 2000; i++ {
		h.Observe(time.Duration(i) * time.Microsecond)
	}
	var out bytes.Buffer
	out.WriteString("waf_requests_total{action=\"allow\"} 7\n")
	h.Snapshot().WritePrometheus(&out, "waf_engine_duration_seconds", "")
	h.Snapshot().WritePrometheus(&out, "waf_other_seconds", "")
	parsed, err := ParsePrometheus(out.String(), "waf_engine_duration_seconds")
	if err != nil {
		t.Fatal(err)
	}
	original := h.Snapshot()
	if parsed.Count != original.Count || len(parsed.Counts) != len(original.Counts) || math.Abs(parsed.Sum-original.Sum) > 1e-9 {
		t.Fatalf("parsed histogram differs: %d %d", parsed.Count, original.Count)
	}
	for _, q := range []float64{0.5, 0.95, 0.99} {
		if parsed.Quantile(q) != original.Quantile(q) {
			t.Errorf("q%v differs", q)
		}
	}
	if _, err := ParsePrometheus(out.String(), "waf_missing_seconds"); err == nil {
		t.Fatal("a missing histogram was read")
	}
}
