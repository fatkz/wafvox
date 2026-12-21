package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/agentcmd"
	"wafcore/internal/agentcmd/probe"
	"wafcore/internal/agentlink"
	"wafcore/internal/gateway"
	"wafcore/internal/modelwire"
)

func protectionGateway(t *testing.T) (*gateway.Gateway, *gateway.Prober, *atomic.Int64) {
	t.Helper()
	hits := &atomic.Int64{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		io.WriteString(w, `{"query":"book","page":1,"items":[]}`)
	}))
	t.Cleanup(origin.Close)
	target, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	options := gateway.Options{Target: target, Transport: origin.Client().Transport, RecordCapacity: 64}
	gw, err := gateway.New(options)
	if err != nil {
		t.Fatal(err)
	}
	prober, err := gateway.NewProber(gw, options)
	if err != nil {
		t.Fatal(err)
	}
	return gw, prober, hits
}

func TestProtectionRunnerDecidesThroughTheGatewayOfTheAgent(t *testing.T) {
	gw, prober, hits := protectionGateway(t)
	forwarding := true
	runner := protecting{prober: prober, forward: func() bool { return forwarding }}
	if state, ready := runner.Begin(); ready || state.PolicyVersion != "" {
		t.Fatalf("an agent without a policy is ready: %+v", state)
	}
	snap := reviewSnapshot(t, true)
	gw.Swap(snap)
	state, ready := runner.Begin()
	if !ready || state.PolicyVersion != snap.Version() || !state.Forwarding || state.ModelDecision != "" {
		t.Fatalf("state %+v ready %v", state, ready)
	}
	allowed := runner.Item(context.Background(), agentcmd.ProtectionItem{N: 3, Method: "GET", Path: "/search", Query: "q=kettle&page=2", Forward: true}, true)
	if allowed.N != 3 || allowed.Status != 200 || allowed.Action != "allow" || allowed.WouldAction != "allow" || allowed.Origin != "policy" || allowed.Reason != "POLICY_OK" || allowed.Route != "search-v1" || allowed.Mode != "enforce" ||
		!allowed.Forwarded || allowed.OriginStatus != 200 || allowed.MS <= 0 || allowed.Error != "" || hits.Load() != 1 {
		t.Fatalf("an allowed item: %+v, origin hits %d", allowed, hits.Load())
	}
	refused := runner.Item(context.Background(), agentcmd.ProtectionItem{N: 4, Method: "GET", Path: "/search", Query: "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", Forward: true}, true)
	if refused.N != 4 || refused.Status != 403 || refused.Action != "block" || refused.Origin != "security" || refused.Route != "search-v1" || refused.Forwarded || refused.OriginStatus != 0 || refused.Error != "" || hits.Load() != 1 {
		t.Fatalf("a refused item: %+v, origin hits %d", refused, hits.Load())
	}
	unknown := runner.Item(context.Background(), agentcmd.ProtectionItem{N: 5, Method: "POST", Path: "/nowhere", ContentType: "text/plain", Body: "x"}, true)
	if unknown.Status != 403 || unknown.Action != "block" || unknown.Route != "" || unknown.Reason == "" || hits.Load() != 1 {
		t.Fatalf("an unknown route: %+v", unknown)
	}
	held := runner.Item(context.Background(), agentcmd.ProtectionItem{N: 6, Method: "GET", Path: "/search", Query: "q=kettle", Forward: true}, false)
	if held.Action != "allow" || held.Status != 0 || held.Forwarded || held.Error != gateway.ProbeNotForwarded || hits.Load() != 1 {
		t.Fatalf("an item on an agent that cannot forward: %+v, origin hits %d", held, hits.Load())
	}
	forwarding = false
	if state, _ := runner.Begin(); state.Forwarding {
		t.Fatalf("the state must say that this agent does not forward: %+v", state)
	}
}

func TestOnlyAnAdapterOnlyAgentDoesNotForward(t *testing.T) {
	cases := []struct {
		counts map[string]uint64
		want   bool
	}{
		{nil, true},
		{map[string]uint64{}, true},
		{map[string]uint64{probe.EntryInline: 4}, true},
		{map[string]uint64{probe.EntryProxy: 4}, true},
		{map[string]uint64{probe.EntryNginx: 1, probe.EntryAdapter: 900}, true},
		{map[string]uint64{probe.EntryApache: 2}, true},
		{map[string]uint64{probe.EntryAdapter: 1}, false},
		{map[string]uint64{probe.EntryAdapter: 7, probe.EntryInline: 0}, false},
	}
	for index, item := range cases {
		if got := forwardingOf(item.counts); got != item.want {
			t.Errorf("case %d %v: forwarding %v, want %v", index, item.counts, got, item.want)
		}
	}
}

func TestProbeCommandsRunInTheBackgroundAndTheirResultIsHandedOver(t *testing.T) {
	for kind, want := range map[string]bool{agentcmd.KindProtection: true, agentcmd.KindConnection: false, "restriction.apply": false, "connector.test": false, "": false} {
		if slowCommand(kind) != want {
			t.Errorf("kind %q: background %v, want %v", kind, !want, want)
		}
	}
	if hookable(agentcmd.KindProtection) || !hookable("restriction.apply") || !hookable(agentcmd.KindConnection) {
		t.Fatal("the test hook of the admin listener must run every command except a probe")
	}
	later := newBackground()
	release, entered := make(chan struct{}), make(chan time.Duration, 2)
	run := func(ctx context.Context, command agentlink.Command) agentlink.CommandResult {
		deadline, _ := ctx.Deadline()
		entered <- time.Until(deadline)
		select {
		case <-release:
		case <-ctx.Done():
			return agentlink.CommandResult{ID: command.ID, Code: "CANCELLED"}
		}
		return agentlink.CommandResult{ID: command.ID, OK: true, Result: map[string]string{"run": "r1"}}
	}
	begin := time.Now()
	later.start(context.Background(), run, agentlink.Command{ID: "cmd_1", Kind: agentcmd.KindProtection})
	if waited := time.Since(begin); waited > time.Second {
		t.Fatalf("starting a background command took %s", waited)
	}
	select {
	case left := <-entered:
		if left < 45*time.Second || left > slowCommandLimit {
			t.Fatalf("a background command has %s, it needs room for a whole run", left)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the background command never started")
	}
	if got := later.take(); len(got) != 0 {
		t.Fatalf("a result before the command finished: %+v", got)
	}
	later.start(context.Background(), run, agentlink.Command{ID: "cmd_1", Kind: agentcmd.KindProtection})
	select {
	case <-entered:
		t.Fatal("a command that was delivered twice was started twice")
	case <-time.After(100 * time.Millisecond):
	}
	select {
	case <-later.wake:
		t.Fatal("the command loop was woken without a result")
	default:
	}
	close(release)
	select {
	case <-later.wake:
	case <-time.After(3 * time.Second):
		t.Fatal("the command loop was not woken when the result was ready")
	}
	got := later.take()
	if len(got) != 1 || got[0].ID != "cmd_1" || !got[0].OK {
		t.Fatalf("handed over: %+v", got)
	}
	if again := later.take(); len(again) != 0 {
		t.Fatalf("a result was handed over twice: %+v", again)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := newBackground()
	stopped.start(ctx, run, agentlink.Command{ID: "cmd_2", Kind: agentcmd.KindProtection})
	<-entered
	cancel()
	select {
	case <-stopped.wake:
	case <-time.After(3 * time.Second):
		t.Fatal("a stopped agent left a background command running")
	}
}

type scriptedSync struct {
	mu      sync.Mutex
	batches [][]agentlink.Command
	seen    [][]agentlink.CommandResult
	calls   chan int
}

func (s *scriptedSync) sync(ctx context.Context, _ *agentlink.Identity, results []agentlink.CommandResult) ([]agentlink.Command, error) {
	s.mu.Lock()
	s.seen = append(s.seen, append([]agentlink.CommandResult(nil), results...))
	call := len(s.seen)
	var batch []agentlink.Command
	if len(s.batches) > 0 {
		batch, s.batches = s.batches[0], s.batches[1:]
	}
	s.mu.Unlock()
	s.calls <- call
	if batch != nil {
		return batch, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s *scriptedSync) delivered() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for call, results := range s.seen {
		for _, result := range results {
			if _, known := out[result.ID+" "+result.Code]; !known {
				out[result.ID+" "+result.Code] = call + 1
			}
		}
	}
	return out
}

func TestCommandLoopDoesNotWaitForARunningProbe(t *testing.T) {
	script := &scriptedSync{calls: make(chan int, 64), batches: [][]agentlink.Command{{
		{ID: "cmd_probe", Kind: agentcmd.KindProtection},
		{ID: "cmd_quick", Kind: "restriction.get"},
		{ID: "cmd_second", Kind: agentcmd.KindProtection},
	}}}
	release := make(chan struct{})
	var running atomic.Int64
	run := func(ctx context.Context, command agentlink.Command) agentlink.CommandResult {
		if command.Kind != agentcmd.KindProtection {
			return agentlink.CommandResult{ID: command.ID, OK: true}
		}
		if !running.CompareAndSwap(0, 1) {
			return agentlink.CommandResult{ID: command.ID, Code: "PROBE_BUSY"}
		}
		defer running.Store(0)
		select {
		case <-release:
		case <-ctx.Done():
			return agentlink.CommandResult{ID: command.ID, Code: "CANCELLED"}
		}
		return agentlink.CommandResult{ID: command.ID, OK: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		commandLoop(ctx, make(chan struct{}), run, func() (*agentlink.Identity, error) { return &agentlink.Identity{AgentID: "agent-1"}, nil }, script.sync)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("the command loop did not stop")
		}
	}()
	await := func(what string, check func(map[string]int) bool) map[string]int {
		t.Helper()
		deadline := time.After(4 * time.Second)
		for {
			if got := script.delivered(); check(got) {
				return got
			}
			select {
			case <-script.calls:
			case <-deadline:
				t.Fatalf("%s: results handed over so far %v", what, script.delivered())
			}
		}
	}
	got := await("the quick command must be answered while the probe runs", func(seen map[string]int) bool { return seen["cmd_quick "] > 0 })
	if _, early := got["cmd_probe "]; early {
		t.Fatalf("the probe was answered before it finished: %v", got)
	}
	got = await("a second probe must be refused at once", func(seen map[string]int) bool {
		return seen["cmd_second PROBE_BUSY"] > 0 || seen["cmd_probe PROBE_BUSY"] > 0
	})
	begin := time.Now()
	close(release)
	got = await("the finished probe must be handed over without waiting for the long poll to end", func(seen map[string]int) bool {
		return seen["cmd_probe "] > 0 || seen["cmd_second "] > 0
	})
	if waited := time.Since(begin); waited > 2*time.Second {
		t.Fatalf("the probe result took %s to be handed over: %v", waited, got)
	}
}

func TestProtectionRunnerCarriesWhatTheModelSaid(t *testing.T) {
	snap := reviewSnapshot(t, true)
	reviews := &review{sampler: modelSampler(t)}
	reviews.policy(snap)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		io.WriteString(w, `{"items":[]}`)
	}))
	t.Cleanup(origin.Close)
	target, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	options := gateway.Options{Target: target, Transport: origin.Client().Transport, RecordCapacity: 16, Judge: &gateway.Judge{
		Mode: gateway.ModelEnforce, Scope: gateway.ModelScopeAllowed, Threshold: 0.8, MaxFields: 4, Concurrency: 2, Timeout: time.Second, Samples: reviews.sampler,
		Ask: func(_ context.Context, in modelwire.Request) (modelwire.Reply, error) {
			out := modelwire.Reply{Verdicts: []modelwire.Verdict{}}
			for _, sample := range in.Samples {
				out.Verdicts = append(out.Verdicts, modelwire.Verdict{ID: sample.ID, State: modelwire.StateScored, Score: 0.93})
			}
			return out, nil
		},
	}}
	gw, err := gateway.New(options)
	if err != nil {
		t.Fatal(err)
	}
	gw.Swap(snap)
	prober, err := gateway.NewProber(gw, options)
	if err != nil {
		t.Fatal(err)
	}
	runner := protecting{prober: prober}
	if state, ready := runner.Begin(); !ready || state.ModelDecision != "asked" {
		t.Fatalf("an agent with a model judge: %+v", state)
	}
	flagged := runner.Item(context.Background(), agentcmd.ProtectionItem{N: 1, Method: "GET", Path: "/remarks", Query: "remark=wire+the+budget+abroad"}, true)
	if flagged.Action != "block" || flagged.Reason != gateway.ReasonModelContradiction || flagged.Model == nil ||
		*flagged.Model != (agentcmd.ProtectionModel{State: gateway.ModelScored, Score: 0.93, Field: "query.remark", WouldBlock: true, Blocked: true}) {
		t.Fatalf("a flagged item: %+v %+v", flagged, flagged.Model)
	}
	stray := runner.Item(context.Background(), agentcmd.ProtectionItem{N: 2, Method: "GET", Path: "/nowhere"}, true)
	if stray.Model == nil || *stray.Model != (agentcmd.ProtectionModel{State: gateway.ProbeModelNotAsked}) {
		t.Fatalf("an item without a field to ask about: %+v", stray.Model)
	}
}
