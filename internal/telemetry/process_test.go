package telemetry

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func processLines(t *testing.T) map[string]float64 {
	t.Helper()
	var out strings.Builder
	WriteProcess(&out)
	text := out.String()
	if text != "" && !strings.HasSuffix(text, "\n") {
		t.Fatalf("output does not end with a line break: %q", text)
	}
	values := map[string]float64{}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		name, raw, ok := strings.Cut(line, " ")
		if !ok || strings.ContainsAny(name, "{}# ") {
			t.Fatalf("line is not a plain sample: %q", line)
		}
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			t.Fatalf("value of %s is not a number: %q", name, raw)
		}
		if _, twice := values[name]; twice {
			t.Fatalf("%s is written twice", name)
		}
		values[name] = value
	}
	return values
}

func burn(d time.Duration) uint64 {
	var sum uint64
	for end := time.Now().Add(d); time.Now().Before(end); {
		for i := range 100000 {
			sum += uint64(i) * 2654435761
		}
	}
	return sum
}

func TestWriteProcessReportsProcessorTime(t *testing.T) {
	before := processLines(t)
	first, ok := before["process_cpu_seconds_total"]
	if !ok || first < 0 {
		t.Fatalf("processor time is missing: %v", before)
	}
	burn(120 * time.Millisecond)
	after := processLines(t)
	if grown := after["process_cpu_seconds_total"] - first; grown < 0.05 || grown > 30 {
		t.Fatalf("processor time grew by %v s after 120 ms of work", grown)
	}
	direct, ok := ProcessCPUSeconds()
	if !ok || direct < after["process_cpu_seconds_total"] {
		t.Fatalf("direct reading %v, written %v", direct, after["process_cpu_seconds_total"])
	}
}

func TestWriteProcessReportsResidentMemoryOnlyWhereItIsKnown(t *testing.T) {
	values := processLines(t)
	resident, ok := values["process_resident_memory_bytes"]
	if runtime.GOOS == "linux" {
		if !ok || resident < 1<<20 || resident > 1<<40 {
			t.Fatalf("resident memory on Linux: %v (present %v)", resident, ok)
		}
	} else if ok {
		t.Fatalf("resident memory was guessed on %s: %v", runtime.GOOS, resident)
	}
	for name := range values {
		if name != "process_cpu_seconds_total" && name != "process_resident_memory_bytes" {
			t.Fatalf("unexpected sample %s", name)
		}
	}
}

func TestWriteProcessDoesNotAllocateMuch(t *testing.T) {
	var out strings.Builder
	out.Grow(4096)
	allocations := testing.AllocsPerRun(50, func() {
		out.Reset()
		out.Grow(256)
		WriteProcess(&out)
	})
	if allocations > 8 {
		t.Fatalf("%v allocations per call", allocations)
	}
}
