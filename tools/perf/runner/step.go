package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"wafcore/cmd/loadgen/gen"
	"wafcore/internal/buildinfo"
	"wafcore/internal/session"
	"wafcore/tools/perf/measure"
	"wafcore/tools/perf/profile"
	"wafcore/tools/perf/result"
)

const (
	settleTries = 20
	settleWait  = 100 * time.Millisecond
	abortRatio  = 0.5
)

func SystemResolver(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (g Guard) Form(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", fmt.Errorf("target %q is not an https address of the isolated demo network", rawURL)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", fmt.Errorf("target %q carries more than a service name and a port", rawURL)
	}
	name := parsed.Hostname()
	if !slices.Contains(g.Names, name) {
		return "", fmt.Errorf("target host %q is not a service of the isolated demo network (%s)", name, strings.Join(g.Names, ", "))
	}
	if port := parsed.Port(); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
			return "", fmt.Errorf("target %q has an invalid port", rawURL)
		}
	}
	return name, nil
}

func (g Guard) Check(rawURL string) error {
	name, err := g.Form(rawURL)
	if err != nil {
		return err
	}
	resolve := g.Resolve
	if resolve == nil {
		resolve = SystemResolver
	}
	addresses, err := resolve(name)
	if err != nil {
		return fmt.Errorf("target host %q does not resolve: %v", name, err)
	}
	if len(addresses) == 0 {
		return fmt.Errorf("target host %q has no address", name)
	}
	for _, address := range addresses {
		if !address.Unmap().IsPrivate() {
			return fmt.Errorf("target host %q resolves to %s, which is not a private address of an isolated network", name, address)
		}
	}
	return nil
}

func describe(states map[string]*bool) string {
	if len(states) == 0 {
		return "unknown"
	}
	out := "off"
	for _, state := range states {
		switch {
		case state == nil:
			if out == "off" {
				out = "unknown"
			}
		case *state:
			return "on"
		}
	}
	return out
}

func (s ExternalState) Describe() result.External {
	return result.External{ReviewSampling: describe(s.ReviewSampling), LiveWrites: describe(s.LiveWrites)}
}

func AllowStart(p profile.Profile, state ExternalState, allowHighVolume bool) error {
	if !p.HighVolume() {
		return nil
	}
	if !allowHighVolume {
		return fmt.Errorf("profile %s is a high volume profile and starts only with -allow-high-volume", p.ID)
	}
	external := state.Describe()
	if external.ReviewSampling != "off" {
		return fmt.Errorf("profile %s is a high volume profile and the external model call is %s on the agents (waf_review_sampling_active); it starts only when every agent reports it off", p.ID, external.ReviewSampling)
	}
	if external.LiveWrites != "off" {
		return fmt.Errorf("profile %s is a high volume profile and external firewall writes are %s on the workers (waf_worker_live_writes); it starts only when every worker reports them off", p.ID, external.LiveWrites)
	}
	return nil
}

func fetch(ctx context.Context, client *http.Client, target string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %d", target, resp.StatusCode)
	}
	return string(body), nil
}

func Probe(ctx context.Context, stack Stack, workerURLs []string) (ExternalState, error) {
	state := ExternalState{ReviewSampling: map[string]*bool{}, LiveWrites: map[string]*bool{}}
	for _, base := range stack.AdminURLs {
		state.ReviewSampling[base] = nil
		text, err := fetch(ctx, stack.Admin, base+"/metrics")
		if err != nil {
			continue
		}
		if value, ok := measure.Gauge(text, "waf_review_sampling_active"); ok {
			state.ReviewSampling[base] = new(value != 0)
		}
	}
	for _, base := range workerURLs {
		state.LiveWrites[base] = nil
		text, err := fetch(ctx, stack.Admin, base+"/metrics")
		if err != nil {
			continue
		}
		if value, ok := measure.Gauge(text, "waf_worker_live_writes"); ok {
			state.LiveWrites[base] = new(value != 0)
		}
	}
	return state, nil
}

func cpuModel() string {
	fallback := runtime.GOARCH + " processor (the kernel publishes no model name on " + runtime.GOOS + ")"
	file, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return fallback
	}
	defer file.Close()
	parts := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if _, seen := parts[key]; !seen && value != "" {
			parts[key] = value
		}
	}
	for _, key := range []string{"model name", "Hardware", "Model", "cpu model"} {
		if parts[key] != "" {
			return parts[key]
		}
	}
	if parts["CPU implementer"] != "" {
		return fmt.Sprintf("%s implementer %s part %s variant %s", runtime.GOARCH, parts["CPU implementer"], parts["CPU part"], parts["CPU variant"])
	}
	return fallback
}

func memoryBytes() uint64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "MemTotal:"); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				kib, _ := strconv.ParseUint(fields[0], 10, 64)
				return kib * 1024
			}
		}
	}
	return 0
}

func Host() result.Environment {
	version := buildinfo.Version
	if revision := strings.TrimSpace(os.Getenv("PERF_SOURCE_REVISION")); revision != "" {
		version += "+" + revision
	}
	return result.Environment{
		SourceVersion: version, Platform: runtime.GOOS + "/" + runtime.GOARCH, GoVersion: runtime.Version(), CPUModel: cpuModel(),
		Cores: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0), MemoryBytes: memoryBytes(),
	}
}

func originCount(ctx context.Context, stack Stack) (int64, error) {
	text, err := fetch(ctx, stack.Hooks, stack.HooksURL+"/__test/counter")
	if err != nil {
		return 0, err
	}
	var counter struct {
		Total *int64 `json:"total"`
	}
	if err := json.Unmarshal([]byte(text), &counter); err != nil || counter.Total == nil {
		return 0, errors.New("origin counter could not be read")
	}
	return *counter.Total, nil
}

func scrapeAll(ctx context.Context, stack Stack) ([]measure.Scrape, error) {
	out := make([]measure.Scrape, 0, len(stack.AdminURLs))
	for _, base := range stack.AdminURLs {
		text, err := fetch(ctx, stack.Admin, base+"/metrics")
		if err != nil {
			return nil, fmt.Errorf("agent %s could not be scraped: %v", base, err)
		}
		scrape, err := measure.Parse(text)
		if err != nil {
			return nil, fmt.Errorf("agent %s: %v", base, err)
		}
		out = append(out, scrape)
	}
	return out, nil
}

func deltas(stack Stack, before, after []measure.Scrape) ([]measure.AgentDelta, float64, error) {
	out := make([]measure.AgentDelta, 0, len(after))
	total := 0.0
	for i := range after {
		delta, err := measure.Since(stack.AdminURLs[i], before[i], after[i])
		if err != nil {
			return nil, 0, err
		}
		total += delta.RequestsTotal
		out = append(out, delta)
	}
	return out, total, nil
}

func dataSummary(p profile.Profile, load gen.Result) string {
	kinds := make([]string, 0, len(p.Workload.Mix))
	for kind, share := range p.Workload.Mix {
		kinds = append(kinds, fmt.Sprintf("%s %.2f", kind, share))
	}
	sort.Strings(kinds)
	methods := make([]string, 0, len(load.Methods))
	for method, n := range load.Methods {
		methods = append(methods, fmt.Sprintf("%s %d", method, n))
	}
	sort.Strings(methods)
	return fmt.Sprintf("class %s, mix %s, seed %d, %d unique requests of %d started, request bytes %d to %d (mean %.0f), methods %s, %d sessions opened, %.2f requests per iteration, %.1f requests per connection",
		p.Workload.Class, strings.Join(kinds, " "), p.Workload.Seed, load.UniqueRequests, load.Started, load.RequestBytes.Min, load.RequestBytes.Max, load.RequestBytes.Mean,
		strings.Join(methods, " "), load.SessionsOpened, load.RequestsPerIteration, load.RequestsPerConnection)
}

func notRun(reason string) result.Measure {
	return result.Measure{State: result.NotRun, Reason: reason}
}

func RunStep(ctx context.Context, stack Stack, p profile.Profile, rate, repetition int, env result.Environment) (result.Step, error) {
	source, err := p.Workload.Source()
	if err != nil {
		return result.Step{}, err
	}
	step := result.Step{Repetition: repetition, StartedAt: time.Now().UTC().Format(time.RFC3339), Environment: env}
	var before []measure.Scrape
	agentsNote := ""
	if len(stack.AdminURLs) == 0 {
		agentsNote = "this path does not pass the gateway of the agents, no agent metrics belong to it"
	} else if before, err = scrapeAll(ctx, stack); err != nil {
		agentsNote = err.Error()
	}
	originBefore, originErr := int64(0), errors.New("no origin hook address")
	if stack.HooksURL != "" {
		originBefore, originErr = originCount(ctx, stack)
	}
	seconds := func(value float64) time.Duration { return time.Duration(value * float64(time.Second)) }
	plan := gen.Plan{
		Rate: rate, Warmup: seconds(p.WarmupSeconds), Duration: seconds(p.DurationSeconds), MaxInFlight: p.MaxInFlight,
		Deadline: time.Duration(p.DeadlineMS) * time.Millisecond, Sessions: p.Sessions, SessionCookie: session.CookieName,
		AbortRatio: abortRatio, AbortAfter: max(100, rate),
	}
	step.Load = gen.Run(ctx, stack.Target, plan, source)
	load := step.Load
	sent := float64(load.Started + load.WarmupStarted - load.Errors - load.Unfinished)
	var agentDeltas []measure.AgentDelta
	if agentsNote == "" {
		for try := 0; ; try++ {
			after, err := scrapeAll(ctx, stack)
			if err != nil {
				agentsNote = err.Error()
				break
			}
			var total float64
			if agentDeltas, total, err = deltas(stack, before, after); err != nil {
				agentsNote, agentDeltas = err.Error(), nil
				break
			}
			if total >= sent || try >= settleTries {
				break
			}
			time.Sleep(settleWait)
		}
	}
	if originErr == nil {
		if after, err := originCount(ctx, stack); err == nil {
			normal := load.Kinds[gen.KindNormal].Started + load.WarmupNormalStarted
			step.Origin = &result.Origin{Before: originBefore, After: after, Delta: after - originBefore, NormalSent: normal, RefusalsReachingOrigin: max(0, after-originBefore-normal)}
		}
	}
	step.Resources = result.Resources{AgentCPUSeconds: notRun(agentsNote), AgentCPUPer1000: notRun(agentsNote), AgentMemory: notRun(agentsNote)}
	versions := []string{}
	if agentsNote == "" {
		merged, err := measure.Overhead(agentDeltas)
		if err != nil {
			agentsNote = err.Error()
		} else {
			agents := &result.Agents{Count: len(agentDeltas), Deltas: agentDeltas, Merged: merged}
			cpu, memory := 0.0, 0.0
			noCPU, noMemory := "", ""
			for _, delta := range agentDeltas {
				agents.RequestsTotal += delta.RequestsTotal
				agents.Blocked += delta.Blocked
				if !slices.Contains(versions, delta.PolicyVersion) {
					versions = append(versions, delta.PolicyVersion)
				}
				if delta.CPUSeconds == nil {
					noCPU = "agent " + delta.Agent + " does not export process_cpu_seconds_total"
				} else {
					cpu += *delta.CPUSeconds
				}
				if delta.ResidentBytes == nil {
					noMemory = "agent " + delta.Agent + " does not export process_resident_memory_bytes"
				} else {
					memory += *delta.ResidentBytes
				}
			}
			agents.TelemetryGap = agents.RequestsTotal - sent
			step.Agents = agents
			step.Resources.AgentCPUSeconds, step.Resources.AgentCPUPer1000, step.Resources.AgentMemory = notRun(noCPU), notRun(noCPU), notRun(noMemory)
			if noCPU == "" {
				step.Resources.AgentCPUSeconds = result.Measure{State: result.StateMeasured, Value: cpu}
				step.Resources.AgentCPUPer1000 = notRun("the agents counted no request in the step")
				if agents.RequestsTotal > 0 {
					step.Resources.AgentCPUPer1000 = result.Measure{State: result.StateMeasured, Value: cpu / agents.RequestsTotal * 1000}
				}
			}
			if noMemory == "" {
				step.Resources.AgentMemory = result.Measure{State: result.StateMeasured, Value: memory}
			}
		}
	}
	step.AgentsNote = agentsNote
	sort.Strings(versions)
	e := &step.Environment
	e.Timestamp = step.StartedAt
	e.TLS, e.Clients, e.Sessions, e.WarmupSeconds = load.TLS, p.MaxInFlight, p.Sessions, p.WarmupSeconds
	e.RuleVersion, e.AgentCount = strings.Join(versions, ","), len(agentDeltas)
	e.Data = dataSummary(p, load)
	if e.Network == "" {
		e.Network = "generator to " + stack.Target.BaseURL + " (" + stack.Target.Name + ")"
	}
	step.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	return step, nil
}
