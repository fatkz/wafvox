package stage16

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"wafcore/internal/telemetry"
	"wafcore/tools/perf/measure"
)

type fakeAgent struct {
	engine, overhead, upstream, request *telemetry.Histogram
	allowed, validation, security       int
	version                             string
	review                              int
	process                             string
}

func newFakeAgent() *fakeAgent {
	return &fakeAgent{
		engine: telemetry.NewHistogram(telemetry.LatencyBounds), overhead: telemetry.NewHistogram(telemetry.LatencyBounds),
		upstream: telemetry.NewHistogram(telemetry.LatencyBounds), request: telemetry.NewHistogram(telemetry.LatencyBounds), version: "rev-1",
	}
}

func (a *fakeAgent) serve(count int, overhead, upstream time.Duration) {
	for range count {
		a.engine.Observe(overhead * 9 / 10)
		a.overhead.Observe(overhead)
		a.upstream.Observe(upstream)
		a.request.Observe(overhead + upstream)
	}
	a.allowed += count
}

func (a *fakeAgent) refuse(count int, security bool) {
	for range count {
		a.engine.Observe(100 * time.Microsecond)
		a.overhead.Observe(120 * time.Microsecond)
		a.request.Observe(120 * time.Microsecond)
	}
	if security {
		a.security += count
	} else {
		a.validation += count
	}
}

func (a *fakeAgent) metrics() string {
	var out strings.Builder
	fmt.Fprintf(&out, "waf_requests_total{action=\"allow\",origin=\"policy\"} %d\n", a.allowed)
	fmt.Fprintf(&out, "waf_requests_total{action=\"block\",origin=\"validation\"} %d\n", a.validation)
	fmt.Fprintf(&out, "waf_requests_total{action=\"block\",origin=\"security\"} %d\n", a.security)
	fmt.Fprintf(&out, "waf_requests_total{action=\"block\",origin=\"policy\"} 0\nwaf_requests_total{action=\"allow\",origin=\"observed\"} 0\nwaf_requests_total{action=\"block\",origin=\"active_restriction\"} 0\n")
	fmt.Fprintf(&out, "waf_upstream_failures_total 0\nwaf_policy_info{version=%q} 1\n", a.version)
	fmt.Fprintf(&out, "waf_review_sampling_active %d\nwaf_review_samples_total{result=\"sent\"} 0\n", a.review)
	out.WriteString(a.process)
	a.engine.Snapshot().WritePrometheus(&out, "waf_engine_duration_seconds", "")
	a.request.Snapshot().WritePrometheus(&out, "waf_request_duration_seconds", "")
	a.overhead.Snapshot().WritePrometheus(&out, "waf_overhead_duration_seconds", "")
	a.upstream.Snapshot().WritePrometheus(&out, "waf_upstream_duration_seconds", "")
	return out.String()
}

func scrape(t *testing.T, a *fakeAgent) measure.Scrape {
	t.Helper()
	out, err := measure.Parse(a.metrics())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func delta(t *testing.T, name string, before, after measure.Scrape) measure.AgentDelta {
	t.Helper()
	out, err := measure.Since(name, before, after)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func near(got, want, tolerance float64) bool {
	return math.Abs(got-want) <= tolerance
}

func TestScrapeReadsTheAgentMetrics(t *testing.T) {
	agent := newFakeAgent()
	agent.serve(40, 300*time.Microsecond, 2*time.Millisecond)
	agent.refuse(7, false)
	agent.refuse(3, true)
	agent.review = 1
	agent.process = "process_cpu_seconds_total 12.5\nprocess_resident_memory_bytes 52428800\n"
	got := scrape(t, agent)
	if got.PolicyVersion != "rev-1" || got.ReviewActive == nil || !*got.ReviewActive {
		t.Fatalf("policy version %q, review sampling %v", got.PolicyVersion, got.ReviewActive)
	}
	if got.Requests[`action="allow",origin="policy"`] != 40 || got.Requests[`action="block",origin="validation"`] != 7 || got.Requests[`action="block",origin="security"`] != 3 {
		t.Fatalf("request counters: %v", got.Requests)
	}
	if got.CPUSeconds == nil || *got.CPUSeconds != 12.5 || got.ResidentBytes == nil || *got.ResidentBytes != 52428800 {
		t.Fatalf("process figures: %v %v", got.CPUSeconds, got.ResidentBytes)
	}
	for _, name := range []string{"engine", "overhead", "upstream", "request"} {
		if _, ok := got.Histograms[name]; !ok {
			t.Fatalf("histogram %s is missing", name)
		}
	}
	if got.Histograms["overhead"].Count != 50 || got.Histograms["upstream"].Count != 40 {
		t.Fatalf("histogram counts: overhead %d, upstream %d", got.Histograms["overhead"].Count, got.Histograms["upstream"].Count)
	}
	plain := newFakeAgent()
	bare := scrape(t, plain)
	if bare.CPUSeconds != nil || bare.ResidentBytes != nil {
		t.Fatal("process figures were invented for an agent that does not export them")
	}
	if _, err := measure.Parse("waf_requests_total{action=\"allow\",origin=\"policy\"} 1\n"); err == nil {
		t.Fatal("a scrape without the duration histograms was accepted")
	}
}

func TestOverheadComesFromTheDeltaOfTheStep(t *testing.T) {
	agent := newFakeAgent()
	agent.serve(5000, 8*time.Millisecond, 2*time.Millisecond)
	before := scrape(t, agent)
	agent.serve(1000, 300*time.Microsecond, 2*time.Millisecond)
	agent.refuse(100, true)
	after := scrape(t, agent)
	d := delta(t, "agent", before, after)
	if d.RequestsTotal != 1100 || d.Blocked != 100 || d.PolicyVersion != "rev-1" {
		t.Fatalf("request delta %v, blocked %v", d.RequestsTotal, d.Blocked)
	}
	got, err := measure.Overhead([]measure.AgentDelta{d})
	if err != nil {
		t.Fatal(err)
	}
	if got["overhead"].Count != 1100 || got["upstream"].Count != 1000 {
		t.Fatalf("delta counts: %+v", got)
	}
	if got["overhead"].P99MS > 0.4 || got["overhead"].P99MS < 0.2 {
		t.Fatalf("overhead p99 %.3f ms still carries the samples from before the step", got["overhead"].P99MS)
	}
	if !near(got["overhead"].MeanMS, (1000*0.3+100*0.12)/1100, 0.001) {
		t.Fatalf("overhead mean %.4f ms", got["overhead"].MeanMS)
	}
}

func TestMergedQuantilesAreNotAnAverageOfAgentQuantiles(t *testing.T) {
	fast, slow := newFakeAgent(), newFakeAgent()
	zeroFast, zeroSlow := scrape(t, fast), scrape(t, slow)
	fast.serve(9900, 100*time.Microsecond, time.Millisecond)
	slow.serve(100, 5*time.Millisecond, time.Millisecond)
	first, second := delta(t, "agent", zeroFast, scrape(t, fast)), delta(t, "agent2", zeroSlow, scrape(t, slow))
	one, _ := measure.Overhead([]measure.AgentDelta{first})
	two, _ := measure.Overhead([]measure.AgentDelta{second})
	merged, err := measure.Overhead([]measure.AgentDelta{first, second})
	if err != nil {
		t.Fatal(err)
	}
	average := (one["overhead"].P99MS + two["overhead"].P99MS) / 2
	if average < 2 {
		t.Fatalf("test data is wrong: per agent p99 %.3f and %.3f", one["overhead"].P99MS, two["overhead"].P99MS)
	}
	if merged["overhead"].Count != 10000 || merged["overhead"].P99MS > 0.11 {
		t.Fatalf("merged p99 %.3f ms over %d samples, the average of the agents would be %.3f ms", merged["overhead"].P99MS, merged["overhead"].Count, average)
	}
	if merged["overhead"].P50MS > 0.11 || !near(merged["overhead"].MeanMS, (9900*0.1+100*5)/10000, 0.001) {
		t.Fatalf("merged summary: %+v", merged["overhead"])
	}
	even, heavy := newFakeAgent(), newFakeAgent()
	zeroEven, zeroHeavy := scrape(t, even), scrape(t, heavy)
	even.serve(5000, 100*time.Microsecond, time.Millisecond)
	heavy.serve(5000, 5*time.Millisecond, time.Millisecond)
	half, err := measure.Overhead([]measure.AgentDelta{delta(t, "agent", zeroEven, scrape(t, even)), delta(t, "agent2", zeroHeavy, scrape(t, heavy))})
	if err != nil {
		t.Fatal(err)
	}
	if half["overhead"].P99MS < 4 || half["overhead"].P99MS > 5 || half["overhead"].P50MS > 0.11 {
		t.Fatalf("half slow, half fast: %+v", half["overhead"])
	}
}

func TestOverheadIsNotADifferenceOfPercentiles(t *testing.T) {
	agent := newFakeAgent()
	zero := scrape(t, agent)
	for range 980 {
		agent.overhead.Observe(200 * time.Microsecond)
		agent.upstream.Observe(time.Millisecond)
		agent.request.Observe(1200 * time.Microsecond)
		agent.engine.Observe(150 * time.Microsecond)
	}
	for range 20 {
		agent.overhead.Observe(200 * time.Microsecond)
		agent.upstream.Observe(200 * time.Millisecond)
		agent.request.Observe(200200 * time.Microsecond)
		agent.engine.Observe(150 * time.Microsecond)
	}
	agent.allowed = 1000
	got, err := measure.Overhead([]measure.AgentDelta{delta(t, "agent", zero, scrape(t, agent))})
	if err != nil {
		t.Fatal(err)
	}
	if got["overhead"].P99MS > 0.25 {
		t.Fatalf("overhead p99 %.3f ms does not come from the overhead histogram", got["overhead"].P99MS)
	}
	if got["request"].P99MS-got["upstream"].P99MS > 0.25 && got["overhead"].P99MS == got["request"].P99MS-got["upstream"].P99MS {
		t.Fatal("overhead was computed by subtracting percentiles")
	}
	if got["request"].P99MS < 50 {
		t.Fatalf("request p99 %.3f ms lost the slow origin answers", got["request"].P99MS)
	}
}

func TestAgentRestartAndForeignBucketsAreRefused(t *testing.T) {
	agent := newFakeAgent()
	agent.serve(100, 300*time.Microsecond, time.Millisecond)
	before := scrape(t, agent)
	restarted := newFakeAgent()
	restarted.serve(10, 300*time.Microsecond, time.Millisecond)
	if _, err := measure.Since("agent", before, scrape(t, restarted)); err == nil {
		t.Fatal("a counter that went backwards was accepted as a delta")
	}
	republished := newFakeAgent()
	republished.version = "rev-2"
	republished.serve(200, 300*time.Microsecond, time.Millisecond)
	if _, err := measure.Since("agent", before, scrape(t, republished)); err == nil {
		t.Fatal("a policy change during the step was accepted")
	}
	other := telemetry.NewHistogram([]float64{0.001, 0.01})
	other.Observe(time.Millisecond)
	var text strings.Builder
	for _, name := range measure.HistogramNames {
		other.Snapshot().WritePrometheus(&text, name, "")
	}
	foreign, err := measure.Parse(text.String())
	if err != nil {
		t.Fatal(err)
	}
	zero := scrape(t, newFakeAgent())
	mine := delta(t, "agent", zero, scrape(t, agent))
	theirs := delta(t, "agent2", foreign, foreign)
	if _, err := measure.Overhead([]measure.AgentDelta{mine, theirs}); err == nil {
		t.Fatal("histograms with different buckets were merged")
	}
	if _, err := measure.Overhead(nil); err == nil {
		t.Fatal("an empty agent list produced a measurement")
	}
}

func TestProcessFiguresBecomeADelta(t *testing.T) {
	agent := newFakeAgent()
	agent.process = "process_cpu_seconds_total 10\nprocess_resident_memory_bytes 1000\n"
	before := scrape(t, agent)
	agent.serve(100, 300*time.Microsecond, time.Millisecond)
	agent.process = "process_cpu_seconds_total 10.75\nprocess_resident_memory_bytes 3000\n"
	d := delta(t, "agent", before, scrape(t, agent))
	if d.CPUSeconds == nil || !near(*d.CPUSeconds, 0.75, 1e-9) || d.ResidentBytes == nil || *d.ResidentBytes != 3000 {
		t.Fatalf("process delta: %v %v", d.CPUSeconds, d.ResidentBytes)
	}
	agent.process = ""
	if d := delta(t, "agent", before, scrape(t, agent)); d.CPUSeconds != nil {
		t.Fatal("processor time was reported although the second scrape had none")
	}
}
