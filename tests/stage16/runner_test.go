package stage16

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/cmd/loadgen/gen"
	"wafcore/tools/perf/profile"
	"wafcore/tools/perf/result"
	"wafcore/tools/perf/runner"
)

func private(string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("172.31.251.11")}, nil
}

func TestRunnerRefusesEverythingOutsideTheDemoNetwork(t *testing.T) {
	guard := runner.Guard{Names: runner.DemoNames, Resolve: private}
	for _, ok := range []string{"https://nginx:8443", "https://apache:8443", "https://agent:9444", "https://agent2:9444", "https://adapter:8443", "https://shop:8443", "https://shop:9443"} {
		if err := guard.Check(ok); err != nil {
			t.Errorf("%s was refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"https://example.com", "https://nginx.example.com:8443", "https://172.31.251.11:8443", "https://10.0.0.5", "https://[::1]:8443", "https://localhost:8443",
		"https://nginx:8443@example.com", "https://user@nginx:8443", "http://nginx:8443", "https://NGINX.:8443", "https://nginx-cdn.attacker.test", "nginx:8443", "https://", "",
		"https://labagent:8443", "https://control:8443", "https://nginx:8443/search?next=https://example.com",
	} {
		if err := guard.Check(bad); err == nil {
			t.Errorf("%q was accepted as a target", bad)
		}
	}
	public := runner.Guard{Names: runner.DemoNames, Resolve: func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("172.31.251.11"), netip.MustParseAddr("93.184.216.34")}, nil
	}}
	if err := public.Check("https://nginx:8443"); err == nil || !strings.Contains(err.Error(), "93.184.216.34") {
		t.Errorf("a demo name that resolves to a public address was accepted: %v", err)
	}
	failing := runner.Guard{Names: runner.DemoNames, Resolve: func(string) ([]netip.Addr, error) { return nil, errors.New("no such host") }}
	if err := failing.Check("https://nginx:8443"); err == nil {
		t.Error("a name that does not resolve was accepted")
	}
	empty := runner.Guard{Names: runner.DemoNames, Resolve: func(string) ([]netip.Addr, error) { return nil, nil }}
	if err := empty.Check("https://nginx:8443"); err == nil {
		t.Error("a name without an address was accepted")
	}
}

func TestHighVolumeNeedsProofThatExternalCallsAreOff(t *testing.T) {
	short := valid()
	heavy := valid()
	heavy.ID, heavy.Tier, heavy.Rates, heavy.DurationSeconds = "capacity-8450", profile.TierLong, []int{8450}, 1800
	quiet := runner.ExternalState{ReviewSampling: map[string]*bool{"agent": new(false), "agent2": new(false)}, LiveWrites: map[string]*bool{"worker": new(false)}}
	if err := runner.AllowStart(heavy, quiet, true); err != nil {
		t.Fatalf("a high volume profile with every external call proven off was refused: %v", err)
	}
	if err := runner.AllowStart(heavy, quiet, false); err == nil || !strings.Contains(err.Error(), "allow-high-volume") {
		t.Errorf("a high volume profile started without the explicit switch: %v", err)
	}
	for name, state := range map[string]runner.ExternalState{
		"review sampling on":    {ReviewSampling: map[string]*bool{"agent": new(false), "agent2": new(true)}, LiveWrites: map[string]*bool{"worker": new(false)}},
		"review state unknown":  {ReviewSampling: map[string]*bool{"agent": new(false), "agent2": nil}, LiveWrites: map[string]*bool{"worker": new(false)}},
		"no agent was asked":    {LiveWrites: map[string]*bool{"worker": new(false)}},
		"live writes on":        {ReviewSampling: map[string]*bool{"agent": new(false)}, LiveWrites: map[string]*bool{"worker": new(true)}},
		"worker state unknown":  {ReviewSampling: map[string]*bool{"agent": new(false)}, LiveWrites: map[string]*bool{"worker": nil}},
		"no worker was asked":   {ReviewSampling: map[string]*bool{"agent": new(false)}},
		"nothing is known":      {},
		"second worker writing": {ReviewSampling: map[string]*bool{"agent": new(false)}, LiveWrites: map[string]*bool{"worker": new(false), "labworker": new(true)}},
	} {
		if err := runner.AllowStart(heavy, state, true); err == nil {
			t.Errorf("%s: the high volume profile was allowed to start", name)
		}
		if err := runner.AllowStart(short, state, false); err != nil {
			t.Errorf("%s: the short profile was refused: %v", name, err)
		}
	}
	if got := quiet.Describe(); got.ReviewSampling != "off" || got.LiveWrites != "off" {
		t.Errorf("description of a quiet stack: %+v", got)
	}
	loud := runner.ExternalState{ReviewSampling: map[string]*bool{"agent": new(true)}, LiveWrites: map[string]*bool{}}
	if got := loud.Describe(); got.ReviewSampling != "on" || got.LiveWrites != "unknown" {
		t.Errorf("description of a sampling stack: %+v", got)
	}
}

func TestHostEnvironmentIsRecorded(t *testing.T) {
	env := runner.Host()
	if env.Cores < 1 || env.GOMAXPROCS < 1 || env.CPUModel == "" || env.Platform == "" || env.GoVersion == "" || env.SourceVersion == "" {
		t.Fatalf("host environment is incomplete: %+v", env)
	}
}

type fakeStack struct {
	origin, entry *httptest.Server
	admins        []*httptest.Server
	agents        []*fakeAgent
	mu            sync.Mutex
	hits          atomic.Int64
	turn          atomic.Int64
	leak          bool
	live          int
}

func newFakeStack(t *testing.T, process bool) *fakeStack {
	t.Helper()
	s := &fakeStack{agents: []*fakeAgent{newFakeAgent(), newFakeAgent()}}
	s.origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__test/counter" {
			fmt.Fprintf(w, `{"total":%d,"routes":{}}`, s.hits.Load())
			return
		}
		s.hits.Add(1)
		io.WriteString(w, `{"query":"x","page":1,"items":[]}`)
	}))
	s.entry = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent := s.agents[s.turn.Add(1)%2]
		refuse := strings.Contains(r.URL.RawQuery, "page=0") || r.URL.Query().Get("q") == "" || strings.Contains(r.URL.RawQuery, "page=abc") || len(r.URL.Query()["page"]) > 1 || strings.Contains(r.URL.RawQuery, "page=101") || len(r.URL.Query()) > 2 || len(r.URL.Query().Get("q")) > 100 || r.URL.Query().Has("debug")
		if refuse && !s.leak {
			s.mu.Lock()
			agent.refuse(1, false)
			s.mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp, err := http.Get(s.origin.URL + "/search?" + r.URL.RawQuery)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		s.mu.Lock()
		if refuse {
			agent.refuse(1, false)
		} else {
			agent.serve(1, 300*time.Microsecond, time.Millisecond)
		}
		s.mu.Unlock()
		if refuse {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	for _, agent := range s.agents {
		s.admins = append(s.admins, httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if process {
				agent.process = fmt.Sprintf("process_cpu_seconds_total %g\nprocess_resident_memory_bytes 41943040\n", float64(agent.allowed+agent.validation)*0.0002)
			}
			io.WriteString(w, agent.metrics())
		})))
	}
	t.Cleanup(func() {
		s.origin.Close()
		s.entry.Close()
		for _, admin := range s.admins {
			admin.Close()
		}
	})
	return s
}

func (s *fakeStack) stack() runner.Stack {
	urls := []string{}
	for _, admin := range s.admins {
		urls = append(urls, admin.URL)
	}
	return runner.Stack{Target: gen.Target{Name: "nginx", BaseURL: s.entry.URL, Client: s.entry.Client()}, Admin: http.DefaultClient, AdminURLs: urls, Hooks: http.DefaultClient, HooksURL: s.origin.URL}
}

func quick(mix map[string]float64) profile.Profile {
	p := valid()
	p.Workload.Mix = mix
	p.DurationSeconds, p.WarmupSeconds, p.Sessions = 0.5, 0.2, 0
	return p
}

func TestStepRecordsLoadOriginAgentsAndEnvironment(t *testing.T) {
	fake := newFakeStack(t, true)
	p := quick(map[string]float64{"normal": 0.8, "validation": 0.2})
	step, err := runner.RunStep(context.Background(), fake.stack(), p, 200, 2, runner.Host())
	if err != nil {
		t.Fatal(err)
	}
	if step.Repetition != 2 || step.Load.Planned != 100 || step.Load.Completed != 100 || step.Load.Dropped != 0 || step.Load.UnexpectedStatus != 0 {
		t.Fatalf("load part of the step: %+v", step.Load)
	}
	if step.Load.ExpectedRefusals == 0 || step.Load.Kinds[gen.KindValidation].Expected != step.Load.ExpectedRefusals {
		t.Fatalf("refusals of the step: %+v", step.Load.Kinds)
	}
	sent := step.Load.Kinds[gen.KindNormal].Started + step.Load.WarmupNormalStarted
	if step.Origin == nil || step.Origin.Delta != sent || step.Origin.NormalSent != sent || step.Origin.RefusalsReachingOrigin != 0 || step.Origin.After-step.Origin.Before != step.Origin.Delta {
		t.Fatalf("origin accounting: %+v, normal requests sent %d", step.Origin, sent)
	}
	if step.Agents == nil || step.Agents.Count != 2 || len(step.Agents.Deltas) != 2 || step.Agents.RequestsTotal != 140 || step.Agents.TelemetryGap != 0 {
		t.Fatalf("agent accounting: %+v", step.Agents)
	}
	if step.Agents.Merged["overhead"].Count != 140 || step.Agents.Merged["overhead"].P99MS <= 0 || step.Agents.Merged["upstream"].Count != uint64(sent) {
		t.Fatalf("merged agent histograms: %+v", step.Agents.Merged)
	}
	if step.Resources.AgentCPUSeconds.State != result.StateMeasured || !near(step.Resources.AgentCPUSeconds.Value, 140*0.0002, 1e-6) {
		t.Fatalf("agent processor time: %+v", step.Resources.AgentCPUSeconds)
	}
	if step.Resources.AgentCPUPer1000.State != result.StateMeasured || !near(step.Resources.AgentCPUPer1000.Value, 0.2, 1e-6) {
		t.Fatalf("agent processor cost: %+v", step.Resources.AgentCPUPer1000)
	}
	if step.Resources.AgentMemory.State != result.StateMeasured || step.Resources.AgentMemory.Value != 2*41943040 {
		t.Fatalf("agent memory: %+v", step.Resources.AgentMemory)
	}
	env := step.Environment
	if env.Timestamp == "" || env.RuleVersion != "rev-1" || env.AgentCount != 2 || env.Clients != p.MaxInFlight || env.WarmupSeconds != 0.2 || env.TLS == "" || env.Network == "" || env.Data == "" || env.Cores < 1 {
		t.Fatalf("environment of the step: %+v", env)
	}
	if _, err := time.Parse(time.RFC3339, env.Timestamp); err != nil {
		t.Fatalf("timestamp %q: %v", env.Timestamp, err)
	}
	if !strings.Contains(env.Data, "search") || !strings.Contains(env.Data, "unique") {
		t.Fatalf("data summary %q", env.Data)
	}
}

func TestStepWithoutProcessFiguresSaysNotRun(t *testing.T) {
	fake := newFakeStack(t, false)
	step, err := runner.RunStep(context.Background(), fake.stack(), quick(map[string]float64{"normal": 1}), 100, 1, runner.Host())
	if err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]result.Measure{"processor time": step.Resources.AgentCPUSeconds, "processor cost": step.Resources.AgentCPUPer1000, "memory": step.Resources.AgentMemory} {
		if m.State != result.NotRun || m.Reason == "" || m.Value != 0 {
			t.Errorf("%s was reported without a source: %+v", name, m)
		}
	}
	if step.Agents == nil || step.Agents.Merged["overhead"].Count == 0 {
		t.Fatalf("the histograms must still be read: %+v", step.Agents)
	}
}

func TestStepShowsRefusalsThatReachedTheOrigin(t *testing.T) {
	fake := newFakeStack(t, false)
	fake.leak = true
	step, err := runner.RunStep(context.Background(), fake.stack(), quick(map[string]float64{"validation": 1}), 100, 1, runner.Host())
	if err != nil {
		t.Fatal(err)
	}
	if step.Load.UnexpectedStatus != 0 || step.Origin == nil || step.Origin.NormalSent != 0 || step.Origin.RefusalsReachingOrigin != step.Origin.Delta || step.Origin.Delta != 70 {
		t.Fatalf("refusals that reached the origin stayed hidden: load %+v, origin %+v", step.Load.StatusCounts, step.Origin)
	}
}

func TestStepWithoutAgentsKeepsTheGapVisible(t *testing.T) {
	fake := newFakeStack(t, false)
	stack := fake.stack()
	fake.admins[1].Close()
	step, err := runner.RunStep(context.Background(), stack, quick(map[string]float64{"normal": 1}), 100, 1, runner.Host())
	if err != nil {
		t.Fatal(err)
	}
	if step.Agents != nil || step.AgentsNote == "" || step.Load.Completed != 50 {
		t.Fatalf("a missing agent scrape was filled in: %+v, note %q", step.Agents, step.AgentsNote)
	}
	direct := runner.Stack{Target: stack.Target, Hooks: http.DefaultClient, HooksURL: fake.origin.URL}
	plain, err := runner.RunStep(context.Background(), direct, quick(map[string]float64{"normal": 1}), 100, 1, runner.Host())
	if err != nil {
		t.Fatal(err)
	}
	if plain.Agents != nil || plain.AgentsNote == "" || plain.Origin == nil || plain.Environment.AgentCount != 0 {
		t.Fatalf("a path without agents: %+v", plain)
	}
}

func TestProbeReadsTheExternalCallState(t *testing.T) {
	fake := newFakeStack(t, false)
	fake.agents[1].review = 1
	live := 1
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "waf_worker_queue_depth 0\nwaf_worker_live_writes %d\n", live)
	}))
	defer worker.Close()
	state, err := runner.Probe(context.Background(), fake.stack(), []string{worker.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(state.ReviewSampling) != 2 || len(state.LiveWrites) != 1 {
		t.Fatalf("probe result: %+v", state)
	}
	if got := state.Describe(); got.ReviewSampling != "on" || got.LiveWrites != "on" {
		t.Fatalf("external calls of the stack: %+v", got)
	}
	fake.agents[1].review, live = 0, 0
	state, err = runner.Probe(context.Background(), fake.stack(), []string{worker.URL})
	if err != nil {
		t.Fatal(err)
	}
	if got := state.Describe(); got.ReviewSampling != "off" || got.LiveWrites != "off" {
		t.Fatalf("external calls of the quiet stack: %+v", got)
	}
	worker.Close()
	state, _ = runner.Probe(context.Background(), fake.stack(), []string{worker.URL})
	if got := state.Describe(); got.LiveWrites != "unknown" {
		t.Fatalf("an unreachable worker must leave the state unknown: %+v", got)
	}
}
