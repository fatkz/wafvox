package telemetry

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var LatencyBounds = []float64{
	0.000025, 0.00005, 0.000075, 0.0001, 0.00015, 0.0002, 0.00025, 0.0003, 0.0004, 0.0005, 0.0006, 0.00075,
	0.001, 0.00125, 0.0015, 0.002, 0.0025, 0.003, 0.004, 0.005, 0.0075, 0.01, 0.015, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
}

type Histogram struct {
	bounds []int64
	counts []atomic.Uint64
	sum    atomic.Int64
}

type Snapshot struct {
	Bounds []float64
	Counts []uint64
	Sum    float64
	Count  uint64
}

func NewHistogram(bounds []float64) *Histogram {
	h := &Histogram{bounds: make([]int64, len(bounds)), counts: make([]atomic.Uint64, len(bounds)+1)}
	for i, bound := range bounds {
		h.bounds[i] = int64(bound * float64(time.Second))
	}
	return h
}

func (h *Histogram) Observe(d time.Duration) {
	value := int64(d)
	if value < 0 {
		value = 0
	}
	index := sort.Search(len(h.bounds), func(i int) bool { return value <= h.bounds[i] })
	h.counts[index].Add(1)
	h.sum.Add(value)
}

func (h *Histogram) Snapshot() Snapshot {
	out := Snapshot{Bounds: make([]float64, len(h.bounds)), Counts: make([]uint64, len(h.counts))}
	for i, bound := range h.bounds {
		out.Bounds[i] = float64(bound) / float64(time.Second)
	}
	for i := range h.counts {
		out.Counts[i] = h.counts[i].Load()
		out.Count += out.Counts[i]
	}
	out.Sum = float64(h.sum.Load()) / float64(time.Second)
	return out
}

func (s Snapshot) Merge(other Snapshot) (Snapshot, error) {
	if len(s.Bounds) != len(other.Bounds) {
		return Snapshot{}, fmt.Errorf("histogram bounds differ")
	}
	out := Snapshot{Bounds: s.Bounds, Counts: make([]uint64, len(s.Counts)), Sum: s.Sum + other.Sum, Count: s.Count + other.Count}
	for i := range s.Bounds {
		if s.Bounds[i] != other.Bounds[i] {
			return Snapshot{}, fmt.Errorf("histogram bounds differ")
		}
	}
	for i := range s.Counts {
		out.Counts[i] = s.Counts[i] + other.Counts[i]
	}
	return out, nil
}

func (s Snapshot) Sub(earlier Snapshot) Snapshot {
	out := Snapshot{Bounds: s.Bounds, Counts: make([]uint64, len(s.Counts)), Sum: s.Sum - earlier.Sum}
	for i := range s.Counts {
		if i < len(earlier.Counts) && earlier.Counts[i] <= s.Counts[i] {
			out.Counts[i] = s.Counts[i] - earlier.Counts[i]
		} else {
			out.Counts[i] = s.Counts[i]
		}
		out.Count += out.Counts[i]
	}
	return out
}

func (s Snapshot) Quantile(q float64) float64 {
	if s.Count == 0 {
		return 0
	}
	rank := q * float64(s.Count)
	var seen float64
	for i, count := range s.Counts {
		if count == 0 {
			continue
		}
		if seen+float64(count) >= rank {
			if i >= len(s.Bounds) {
				return s.Bounds[len(s.Bounds)-1]
			}
			lower := 0.0
			if i > 0 {
				lower = s.Bounds[i-1]
			}
			return lower + (s.Bounds[i]-lower)*((rank-seen)/float64(count))
		}
		seen += float64(count)
	}
	return s.Bounds[len(s.Bounds)-1]
}

func (s Snapshot) WritePrometheus(w io.Writer, name, labels string) {
	prefix := ""
	if labels != "" {
		prefix = labels + ","
	}
	var cumulative uint64
	for i, bound := range s.Bounds {
		cumulative += s.Counts[i]
		fmt.Fprintf(w, "%s_bucket{%sle=\"%s\"} %d\n", name, prefix, strconv.FormatFloat(bound, 'g', -1, 64), cumulative)
	}
	fmt.Fprintf(w, "%s_bucket{%sle=\"+Inf\"} %d\n", name, prefix, s.Count)
	if labels == "" {
		fmt.Fprintf(w, "%s_sum %s\n%s_count %d\n", name, strconv.FormatFloat(s.Sum, 'g', -1, 64), name, s.Count)
		return
	}
	fmt.Fprintf(w, "%s_sum{%s} %s\n%s_count{%s} %d\n", name, labels, strconv.FormatFloat(s.Sum, 'g', -1, 64), name, labels, s.Count)
}

func ParsePrometheus(text, name string) (Snapshot, error) {
	out := Snapshot{}
	var cumulative []uint64
	prefix := name + "_bucket{"
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(line, prefix):
			labels, value, ok := strings.Cut(line[len(prefix):], "} ")
			if !ok {
				return Snapshot{}, fmt.Errorf("histogram line could not be parsed")
			}
			_, bound, ok := strings.Cut(labels, `le="`)
			if !ok {
				return Snapshot{}, fmt.Errorf("histogram bound is missing")
			}
			bound = strings.TrimSuffix(bound, `"`)
			count, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return Snapshot{}, err
			}
			if bound != "+Inf" {
				parsed, err := strconv.ParseFloat(bound, 64)
				if err != nil {
					return Snapshot{}, err
				}
				out.Bounds = append(out.Bounds, parsed)
			}
			cumulative = append(cumulative, count)
		case strings.HasPrefix(line, name+"_sum "):
			sum, err := strconv.ParseFloat(strings.TrimPrefix(line, name+"_sum "), 64)
			if err != nil {
				return Snapshot{}, err
			}
			out.Sum = sum
		}
	}
	if len(cumulative) == 0 || len(cumulative) != len(out.Bounds)+1 {
		return Snapshot{}, fmt.Errorf("histogram not found: %s", name)
	}
	out.Counts = make([]uint64, len(cumulative))
	var previous uint64
	for i, value := range cumulative {
		if value < previous {
			return Snapshot{}, fmt.Errorf("histogram is not cumulative")
		}
		out.Counts[i] = value - previous
		previous = value
	}
	out.Count = previous
	return out, nil
}
