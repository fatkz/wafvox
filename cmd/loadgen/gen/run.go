package gen

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/telemetry"
)

const (
	stateIdle uint32 = iota
	stateStarted
	stateDone
	stateFailed
	stateTimedOut
	stateUnfinished

	defaultLagLimit = 5 * time.Millisecond
	defaultDrain    = 15 * time.Second
	lateShare       = 0.01
	busyShare       = 0.8
)

type slot struct {
	state    atomic.Uint32
	dropped  bool
	kind     string
	method   string
	status   int
	matched  bool
	session  bool
	lag      int64
	latency  int64
	service  int64
	finished int64
	size     int64
	received int64
	digest   uint64
}

type counters struct {
	bad, warmFlying, warmStarted, warmNormal, wire, connections, sessions atomic.Int64
	expired                                                               atomic.Bool
	tls                                                                   atomic.Pointer[string]
}

func Summarize(samples []int64) Latency {
	if len(samples) == 0 {
		return Latency{}
	}
	sorted := append([]int64(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	ms := func(v int64) float64 { return float64(v) / float64(time.Millisecond) }
	at := func(q float64) float64 {
		index := int(q*float64(len(sorted))+0.999999) - 1
		index = min(max(index, 0), len(sorted)-1)
		return ms(sorted[index])
	}
	var sum float64
	for _, v := range sorted {
		sum += ms(v)
	}
	return Latency{MinMS: ms(sorted[0]), MeanMS: sum / float64(len(sorted)), P50MS: at(0.50), P90MS: at(0.90), P95MS: at(0.95), P99MS: at(0.99), MaxMS: ms(sorted[len(sorted)-1])}
}

const spinWindow = 10 * time.Millisecond

func waitUntil(ctx context.Context, moment time.Time) bool {
	for {
		remaining := time.Until(moment)
		if remaining <= 0 {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if remaining > spinWindow {
			time.Sleep(remaining - spinWindow)
		} else {
			runtime.Gosched()
		}
	}
}

func mix(i int) uint64 {
	z := uint64(i) + 0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func describeTLS(state *tls.ConnectionState) string {
	if state == nil {
		return "none"
	}
	out := tls.VersionName(state.Version) + ", " + tls.CipherSuiteName(state.CipherSuite)
	if state.NegotiatedProtocol != "" {
		out += ", " + state.NegotiatedProtocol
	}
	return out
}

func timedOut(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func refusal(status int) bool {
	return status == http.StatusBadRequest || status == http.StatusForbidden || status == http.StatusRequestEntityTooLarge || status == http.StatusTooManyRequests
}

func cookieValue(header http.Header, name string) string {
	for _, line := range header["Set-Cookie"] {
		pair, _, _ := strings.Cut(line, ";")
		if key, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && key == name && value != "" {
			return value
		}
	}
	return ""
}

func Run(ctx context.Context, target Target, plan Plan, source Source) Result {
	if plan.LagLimit <= 0 {
		plan.LagLimit = defaultLagLimit
	}
	if plan.Drain <= 0 {
		plan.Drain = defaultDrain
	}
	result := Result{
		Name: target.Name, URL: target.BaseURL, IntendedRPS: float64(plan.Rate), WarmupSeconds: plan.Warmup.Seconds(), DurationSeconds: plan.Duration.Seconds(),
		MaxInFlight: plan.MaxInFlight, DeadlineMS: float64(plan.Deadline) / float64(time.Millisecond), LagLimitMS: float64(plan.LagLimit) / float64(time.Millisecond),
		StatusCounts: map[string]int64{}, Kinds: map[string]KindResult{}, Methods: map[string]int64{}, SaturationReasons: []string{}, TLS: "none",
	}
	if plan.Rate <= 0 || plan.MaxInFlight <= 0 || plan.Duration <= 0 || source == nil || target.Client == nil {
		result.Aborted, result.AbortReason = true, "the plan has no rate, duration, concurrency, source or client"
		return result
	}
	interval := time.Second / time.Duration(plan.Rate)
	warmup := int(plan.Warmup / interval)
	measured := int(plan.Duration / interval)
	result.Planned = int64(measured)
	slots := make([]slot, measured)
	var shared counters
	var visitors []atomic.Pointer[string]
	if plan.Sessions > 0 && plan.SessionCookie != "" {
		visitors = make([]atomic.Pointer[string], plan.Sessions)
	}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if !info.Reused {
				shared.connections.Add(1)
			}
		},
		WroteHeaders: func() { shared.wire.Add(1) },
	}
	runCtx, cancel := context.WithCancel(httptrace.WithClientTrace(ctx, trace))
	defer cancel()
	free := make(chan struct{}, plan.MaxInFlight)
	var wg sync.WaitGroup
	cpuBefore, cpuKnown := telemetry.ProcessCPUSeconds()
	wallBefore := time.Now()
	start := wallBefore.Add(20 * time.Millisecond)
	windowEnd := start.Add(time.Duration(warmup+measured) * interval)
	dispatched := 0
	for i := range warmup + measured {
		scheduled := start.Add(time.Duration(i) * interval)
		if !waitUntil(runCtx, scheduled) {
			break
		}
		counted := i >= warmup
		if i == warmup {
			result.InFlightAtStart = shared.warmFlying.Load()
		}
		var own *slot
		if counted {
			own = &slots[i-warmup]
			dispatched++
			if plan.AbortRatio > 0 && dispatched > plan.AbortAfter && dispatched%10 == 0 && float64(shared.bad.Load()) > plan.AbortRatio*float64(dispatched) {
				result.Aborted = true
				result.AbortReason = fmt.Sprintf("unexpected answers, errors and dropped iterations above %.0f percent after %d iterations", plan.AbortRatio*100, dispatched-1)
				break
			}
		}
		select {
		case free <- struct{}{}:
		default:
			if counted {
				own.dropped = true
				shared.bad.Add(1)
			}
			continue
		}
		began := time.Now()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-free }()
			fire(runCtx, target, plan, source, i, scheduled, began, start, own, visitors, &shared)
		}()
	}
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(time.Until(windowEnd) + plan.Drain):
		shared.expired.Store(true)
		cancel()
		<-finished
	}
	wall := time.Since(wallBefore)
	if cpuAfter, ok := telemetry.ProcessCPUSeconds(); ok && cpuKnown {
		result.GeneratorCPUMeasured = true
		result.GeneratorCPUSeconds = cpuAfter - cpuBefore
		result.GeneratorCPUUtilisation = result.GeneratorCPUSeconds / (wall.Seconds() * float64(runtime.GOMAXPROCS(0)))
	}
	collect(&result, slots, &shared, plan, int64(windowEnd.Sub(start)))
	return result
}

func fire(ctx context.Context, target Target, plan Plan, source Source, i int, scheduled, began, origin time.Time, own *slot, visitors []atomic.Pointer[string], shared *counters) {
	item := source.Item(i)
	if own == nil {
		shared.warmStarted.Add(1)
		shared.warmFlying.Add(1)
		defer shared.warmFlying.Add(-1)
		if item.Kind == KindNormal {
			shared.warmNormal.Add(1)
		}
	} else {
		own.lag = int64(began.Sub(scheduled))
		own.kind, own.method = item.Kind, item.Method
		own.size = int64(len(item.Method) + 1 + len(item.Path) + len(item.Body))
		digest := fnv.New64a()
		io.WriteString(digest, item.Method)
		io.WriteString(digest, item.Path)
		digest.Write(item.Body)
		own.digest = digest.Sum64()
		own.state.Store(stateStarted)
	}
	fail := func(err error) {
		if own == nil {
			return
		}
		shared.bad.Add(1)
		own.finished = int64(time.Since(origin))
		switch {
		case shared.expired.Load():
			own.state.Store(stateUnfinished)
		case timedOut(err):
			own.state.Store(stateTimedOut)
		default:
			own.state.Store(stateFailed)
		}
	}
	var body io.Reader
	if len(item.Body) > 0 {
		body = bytes.NewReader(item.Body)
	}
	req, err := http.NewRequestWithContext(ctx, item.Method, target.BaseURL+item.Path, body)
	if err != nil {
		fail(err)
		return
	}
	if target.Host != "" {
		req.Host = target.Host
	}
	req.Header.Set("User-Agent", "wafvox-loadgen")
	req.Header.Set("Accept", "application/json")
	if item.ContentType != "" {
		req.Header.Set("Content-Type", item.ContentType)
	}
	var visitor *atomic.Pointer[string]
	carried := false
	if len(visitors) > 0 && item.Kind == KindNormal {
		visitor = &visitors[mix(i)%uint64(len(visitors))]
		if token := visitor.Load(); token != nil {
			req.Header.Set("Cookie", plan.SessionCookie+"="+*token)
			carried = true
			visitor = nil
		} else {
			req.Header.Set("Accept", "text/html,application/json;q=0.9")
			req.Header.Set("Sec-Fetch-Mode", "navigate")
		}
	}
	resp, err := target.Client.Do(req)
	if err != nil {
		fail(err)
		return
	}
	received, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	done := time.Now()
	if shared.tls.Load() == nil {
		shared.tls.CompareAndSwap(nil, new(describeTLS(resp.TLS)))
	}
	if visitor != nil {
		if value := cookieValue(resp.Header, plan.SessionCookie); value != "" && visitor.CompareAndSwap(nil, &value) {
			shared.sessions.Add(1)
		}
	}
	if own == nil {
		return
	}
	own.status, own.received, own.session = resp.StatusCode, received, carried
	for _, want := range item.Expect {
		if want == resp.StatusCode {
			own.matched = true
		}
	}
	if !own.matched {
		shared.bad.Add(1)
	}
	own.latency, own.service, own.finished = int64(done.Sub(scheduled)), int64(done.Sub(began)), int64(done.Sub(origin))
	own.state.Store(stateDone)
}

func collect(result *Result, slots []slot, shared *counters, plan Plan, windowEnd int64) {
	latencies := make([]int64, 0, len(slots))
	services := make([]int64, 0, len(slots))
	lags := make([]int64, 0, len(slots))
	histogram := telemetry.NewHistogram(telemetry.LatencyBounds)
	unique := make(map[uint64]struct{}, len(slots))
	result.RequestBytes.Min = -1
	var finishedInWindow int64
	for i := range slots {
		own := &slots[i]
		state := own.state.Load()
		if own.dropped {
			result.Dropped++
			continue
		}
		if state == stateIdle {
			continue
		}
		result.Started++
		kind := result.Kinds[own.kind]
		kind.Started++
		result.Methods[own.method]++
		unique[own.digest] = struct{}{}
		result.BytesSent += own.size
		result.RequestBytes.Max = max(result.RequestBytes.Max, own.size)
		if result.RequestBytes.Min < 0 || own.size < result.RequestBytes.Min {
			result.RequestBytes.Min = own.size
		}
		lags = append(lags, own.lag)
		if own.lag > int64(plan.LagLimit) {
			result.LateStarts++
		}
		switch state {
		case stateStarted, stateUnfinished:
			result.Unfinished++
		case stateFailed, stateTimedOut:
			result.Errors++
			if state == stateTimedOut {
				result.Timeouts++
			}
			if own.finished <= windowEnd {
				finishedInWindow++
			}
		case stateDone:
			result.Completed++
			kind.Completed++
			result.BytesReceived += own.received
			result.StatusCounts[strconv.Itoa(own.status)]++
			if own.session {
				result.RequestsWithSession++
			}
			if own.finished <= windowEnd {
				finishedInWindow++
				result.CompletedInWindow++
			}
			if plan.Deadline > 0 && own.latency > int64(plan.Deadline) {
				result.DeadlineMissed++
			}
			switch {
			case own.matched:
				kind.Expected++
				if own.kind != KindNormal && refusal(own.status) {
					result.ExpectedRefusals++
				}
			default:
				kind.Unexpected++
				result.UnexpectedStatus++
				if own.kind != KindNormal && own.kind != "" && own.status < 400 {
					result.WrongAllow++
				}
				if (own.kind == KindNormal || own.kind == "") && refusal(own.status) {
					result.WrongRefusal++
				}
			}
			latencies = append(latencies, own.latency)
			services = append(services, own.service)
			histogram.Observe(time.Duration(own.latency))
		}
		result.Kinds[own.kind] = kind
	}
	if result.RequestBytes.Min < 0 {
		result.RequestBytes.Min = 0
	}
	if result.Started > 0 {
		result.RequestBytes.Mean = float64(result.BytesSent) / float64(result.Started)
	}
	result.InFlightAtEnd = result.Started - finishedInWindow
	result.UniqueRequests = int64(len(unique))
	result.WarmupStarted, result.WarmupNormalStarted = shared.warmStarted.Load(), shared.warmNormal.Load()
	result.HTTPRequests, result.ConnectionsOpened, result.SessionsOpened = shared.wire.Load(), shared.connections.Load(), shared.sessions.Load()
	if sent := result.Started + result.WarmupStarted; sent > 0 {
		result.RequestsPerIteration = float64(result.HTTPRequests) / float64(sent)
	}
	if result.ConnectionsOpened > 0 {
		result.RequestsPerConnection = float64(result.HTTPRequests) / float64(result.ConnectionsOpened)
	}
	if plan.Duration > 0 {
		result.StartedRPS = float64(result.Started) / plan.Duration.Seconds()
		result.CompletedRPS = float64(result.CompletedInWindow) / plan.Duration.Seconds()
	}
	if described := shared.tls.Load(); described != nil {
		result.TLS = *described
	}
	lag := Summarize(lags)
	result.MaxStartLagMS, result.P99StartLagMS = lag.MaxMS, lag.P99MS
	if result.Started > 0 && float64(result.LateStarts) > lateShare*float64(result.Started) {
		result.Saturated = true
		result.SaturationReasons = append(result.SaturationReasons, fmt.Sprintf("start lag above %.3f ms for %d of %d iterations (p99 %.3f ms, maximum %.3f ms)", result.LagLimitMS, result.LateStarts, result.Started, lag.P99MS, lag.MaxMS))
	}
	if result.GeneratorCPUMeasured && result.GeneratorCPUUtilisation > busyShare {
		result.Saturated = true
		result.SaturationReasons = append(result.SaturationReasons, fmt.Sprintf("generator used %.0f percent of its processors", result.GeneratorCPUUtilisation*100))
	}
	result.Latency, result.Service = Summarize(latencies), Summarize(services)
	result.LatencyHistogram = FromSnapshot(histogram.Snapshot())
}
