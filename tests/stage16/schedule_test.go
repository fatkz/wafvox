package stage16

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/cmd/loadgen/gen"
)

func searchSource(t *testing.T, mix map[string]float64) gen.Source {
	t.Helper()
	source, err := gen.Workload{Class: "search", Mix: mix, Seed: 20261218}.Source()
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func fixed(status int) gen.Source {
	return gen.SourceFunc(func(i int) gen.Item {
		return gen.Item{Kind: gen.KindNormal, Class: "search", Method: http.MethodGet, Path: "/search?q=item" + string(rune('a'+i%26)), Expect: []int{status}}
	})
}

type arrivals struct {
	mu    sync.Mutex
	times []time.Time
	paths []string
}

func (a *arrivals) note(r *http.Request) {
	a.mu.Lock()
	a.times = append(a.times, time.Now())
	a.paths = append(a.paths, r.URL.RequestURI())
	a.mu.Unlock()
}

func (a *arrivals) within(window time.Duration) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.times) == 0 {
		return 0
	}
	count := 0
	for _, moment := range a.times {
		if moment.Sub(a.times[0]) < window {
			count++
		}
	}
	return count
}

func target(server *httptest.Server) gen.Target {
	return gen.Target{Name: "test", BaseURL: server.URL, Client: server.Client()}
}

func TestFixedArrivalScheduleHoldsTheIntendedRate(t *testing.T) {
	seen := &arrivals{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen.note(r) }))
	defer server.Close()
	result := gen.Run(context.Background(), target(server), gen.Plan{Rate: 200, Warmup: 250 * time.Millisecond, Duration: time.Second, MaxInFlight: 64, Deadline: time.Second, LagLimit: 100 * time.Millisecond}, searchSource(t, nil))
	if result.IntendedRPS != 200 || result.Planned != 200 || result.Started != 200 || result.Completed != 200 || result.Dropped != 0 {
		t.Fatalf("schedule was not held: %+v", result)
	}
	if result.StartedRPS != 200 || result.CompletedRPS < 195 || result.CompletedRPS > 200 {
		t.Fatalf("started %v and completed %v requests per second, intended 200", result.StartedRPS, result.CompletedRPS)
	}
	if result.WarmupStarted != 50 || len(seen.times) != 250 {
		t.Fatalf("warm-up iterations %d, requests at the server %d", result.WarmupStarted, len(seen.times))
	}
	if result.Errors != 0 || result.UnexpectedStatus != 0 || result.DeadlineMissed != 0 || result.Saturated || result.Aborted {
		t.Fatalf("clean run reported a problem: %+v", result)
	}
	if result.RequestsPerIteration != 1 || result.HTTPRequests != 250 {
		t.Fatalf("requests per iteration %v, wire requests %d", result.RequestsPerIteration, result.HTTPRequests)
	}
	if result.ConnectionsOpened < 1 || result.RequestsPerConnection < 2 {
		t.Fatalf("keep-alive reuse was not measured: %d connections, %v requests per connection", result.ConnectionsOpened, result.RequestsPerConnection)
	}
	if result.Latency.P50MS <= 0 || result.Latency.P99MS < result.Latency.P50MS || result.Service.P50MS <= 0 {
		t.Fatalf("latency summary is empty: %+v %+v", result.Latency, result.Service)
	}
	var counted uint64
	for _, count := range result.LatencyHistogram.Counts {
		counted += count
	}
	if counted != 200 || len(result.LatencyHistogram.Bounds)+1 != len(result.LatencyHistogram.Counts) {
		t.Fatalf("latency histogram holds %d samples", counted)
	}
	if !result.GeneratorCPUMeasured || result.GeneratorCPUSeconds <= 0 {
		t.Fatalf("generator processor time was not recorded: %+v", result)
	}
}

func TestSlowResponsesDoNotSlowTheArrivalSchedule(t *testing.T) {
	seen := &arrivals{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.note(r)
		time.Sleep(200 * time.Millisecond)
	}))
	defer server.Close()
	result := gen.Run(context.Background(), target(server), gen.Plan{Rate: 100, Duration: time.Second, MaxInFlight: 1000, Deadline: 100 * time.Millisecond, Drain: 2 * time.Second}, fixed(200))
	if arrived := seen.within(time.Second); arrived < 95 {
		t.Fatalf("only %d requests reached a slow server in the first second, the schedule followed the responses", arrived)
	}
	if result.Planned != 100 || result.Started != 100 || result.Dropped != 0 || result.Completed != 100 {
		t.Fatalf("iterations were lost: %+v", result)
	}
	if result.Latency.P50MS < 190 {
		t.Fatalf("latency does not include the delay: %+v", result.Latency)
	}
	if result.DeadlineMissed != 100 {
		t.Fatalf("deadline misses %d, expected every request", result.DeadlineMissed)
	}
	if result.InFlightAtEnd < 10 || result.CompletedInWindow >= result.Completed || result.CompletedInWindow+result.InFlightAtEnd != result.Started {
		t.Fatalf("requests in flight at the end of the window were not accounted: in flight %d, completed in window %d of %d", result.InFlightAtEnd, result.CompletedInWindow, result.Completed)
	}
	if result.CompletedRPS >= 95 {
		t.Fatalf("completed rate %v counts answers that arrived after the window", result.CompletedRPS)
	}
}

func TestStalledServerShowsDroppedAndLateIterations(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(700 * time.Millisecond):
		}
	}))
	defer server.Close()
	defer close(release)
	result := gen.Run(context.Background(), target(server), gen.Plan{Rate: 100, Duration: time.Second, MaxInFlight: 8, Deadline: 200 * time.Millisecond, Drain: 2 * time.Second}, fixed(200))
	if result.IntendedRPS != 100 || result.Planned != 100 {
		t.Fatalf("the plan shrank with the stalled server: %+v", result)
	}
	if result.Dropped < 80 || result.Started+result.Dropped != result.Planned {
		t.Fatalf("dropped %d, started %d of %d planned", result.Dropped, result.Started, result.Planned)
	}
	if result.StartedRPS > 20 || result.CompletedRPS > 20 {
		t.Fatalf("a stalled server looks healthy: started %v, completed %v per second", result.StartedRPS, result.CompletedRPS)
	}
	if result.DeadlineMissed != result.Completed || result.Completed == 0 {
		t.Fatalf("late answers were not counted as deadline misses: %d of %d", result.DeadlineMissed, result.Completed)
	}
	if result.Completed+result.Dropped+result.Errors+result.Unfinished != result.Planned {
		t.Fatalf("iterations do not add up: %+v", result)
	}
}

func TestServerPauseIsChargedToEveryScheduledRequest(t *testing.T) {
	var gate sync.RWMutex
	var once sync.Once
	var served atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if served.Add(1) == 30 {
			once.Do(func() {
				gate.Lock()
				go func() {
					time.Sleep(300 * time.Millisecond)
					gate.Unlock()
				}()
			})
		}
		gate.RLock()
		gate.RUnlock()
	}))
	defer server.Close()
	result := gen.Run(context.Background(), target(server), gen.Plan{Rate: 100, Duration: time.Second, MaxInFlight: 1000, Deadline: 100 * time.Millisecond, Drain: 2 * time.Second}, fixed(200))
	if result.Completed != 100 || result.Dropped != 0 {
		t.Fatalf("iterations were lost: %+v", result)
	}
	if result.DeadlineMissed < 12 || result.DeadlineMissed > 30 {
		t.Fatalf("a 300 ms pause at 100 requests per second must delay about twenty requests beyond 100 ms, got %d", result.DeadlineMissed)
	}
	if result.Latency.P90MS < 60 {
		t.Fatalf("the pause is hidden in the latency distribution: %+v", result.Latency)
	}
}

func TestExpectedRefusalsAreNotErrors(t *testing.T) {
	statuses := []int{400, 403, 413, 429}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/refuse/"):
			code, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/refuse/"))
			w.WriteHeader(code)
		case r.URL.Path == "/leak":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/strict":
			w.WriteHeader(http.StatusForbidden)
		case r.URL.Path == "/broken":
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer server.Close()
	names := []string{"400", "403", "413", "429"}
	refusals := gen.SourceFunc(func(i int) gen.Item {
		kind := gen.KindValidation
		if i%4 == 1 {
			kind = gen.KindSecurity
		}
		return gen.Item{Kind: kind, Class: "search", Method: http.MethodGet, Path: "/refuse/" + names[i%4], Expect: []int{statuses[i%4]}}
	})
	plan := gen.Plan{Rate: 200, Duration: 400 * time.Millisecond, MaxInFlight: 64, Deadline: time.Second}
	clean := gen.Run(context.Background(), target(server), plan, refusals)
	if clean.Completed != 80 || clean.ExpectedRefusals != 80 || clean.UnexpectedStatus != 0 || clean.Errors != 0 || clean.WrongAllow != 0 || clean.WrongRefusal != 0 {
		t.Fatalf("expected refusals were treated as errors: %+v", clean)
	}
	if clean.StatusCounts["400"] != 20 || clean.StatusCounts["403"] != 20 || clean.StatusCounts["413"] != 20 || clean.StatusCounts["429"] != 20 {
		t.Fatalf("status counts: %v", clean.StatusCounts)
	}
	if clean.Kinds[gen.KindValidation].Expected != 60 || clean.Kinds[gen.KindSecurity].Expected != 20 || clean.Kinds[gen.KindSecurity].Started != 20 {
		t.Fatalf("per kind accounting: %+v", clean.Kinds)
	}
	wrong := gen.SourceFunc(func(i int) gen.Item {
		switch i % 4 {
		case 0:
			return gen.Item{Kind: gen.KindSecurity, Method: http.MethodGet, Path: "/leak", Expect: []int{403}}
		case 1:
			return gen.Item{Kind: gen.KindNormal, Method: http.MethodGet, Path: "/strict", Expect: []int{200}}
		case 2:
			return gen.Item{Kind: gen.KindNormal, Method: http.MethodGet, Path: "/broken", Expect: []int{200}}
		}
		return gen.Item{Kind: gen.KindNormal, Method: http.MethodGet, Path: "/leak", Expect: []int{200}}
	})
	mixed := gen.Run(context.Background(), target(server), plan, wrong)
	if mixed.WrongAllow != 20 || mixed.WrongRefusal != 20 || mixed.UnexpectedStatus != 60 || mixed.ExpectedRefusals != 0 {
		t.Fatalf("wrong decisions were not separated: allow %d, refusal %d, unexpected %d", mixed.WrongAllow, mixed.WrongRefusal, mixed.UnexpectedStatus)
	}
	if mixed.Kinds[gen.KindNormal].Unexpected != 40 || mixed.Kinds[gen.KindSecurity].Unexpected != 20 {
		t.Fatalf("per kind accounting: %+v", mixed.Kinds)
	}
}

func TestWindowEdgesAreAccounted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
	}))
	defer server.Close()
	result := gen.Run(context.Background(), target(server), gen.Plan{Rate: 100, Warmup: 300 * time.Millisecond, Duration: 600 * time.Millisecond, MaxInFlight: 1000, Deadline: time.Second, Drain: time.Second}, fixed(200))
	if result.InFlightAtStart < 10 || result.InFlightAtStart > 20 {
		t.Fatalf("warm-up requests in flight when the window opened: %d, expected about fifteen", result.InFlightAtStart)
	}
	if result.InFlightAtEnd < 10 || result.InFlightAtEnd > 20 {
		t.Fatalf("measured requests in flight when the window closed: %d, expected about fifteen", result.InFlightAtEnd)
	}
	if result.Completed != 60 || result.Unfinished != 0 {
		t.Fatalf("the drain did not collect the late answers: %+v", result)
	}
}

func TestUnfinishedRequestsAreReportedAfterTheDrain(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)
	started := time.Now()
	result := gen.Run(context.Background(), target(server), gen.Plan{Rate: 50, Duration: 200 * time.Millisecond, MaxInFlight: 100, Deadline: 50 * time.Millisecond, Drain: 150 * time.Millisecond}, fixed(200))
	if time.Since(started) > 3*time.Second {
		t.Fatalf("the drain did not end the step: %v", time.Since(started))
	}
	if result.Unfinished != 10 || result.Completed != 0 || result.Dropped != 0 {
		t.Fatalf("unfinished requests were not reported: %+v", result)
	}
}

func TestSessionsAndVarietyAreMeasured(t *testing.T) {
	var issued, carried, health atomic.Int64
	var mu sync.Mutex
	queries := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/search" {
			health.Add(1)
		}
		mu.Lock()
		queries[r.URL.RawQuery] = true
		mu.Unlock()
		if cookie, err := r.Cookie("__Host-wafsid"); err == nil && strings.HasPrefix(cookie.Value, "visitor-") {
			carried.Add(1)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") && r.Header.Get("Sec-Fetch-Mode") == "navigate" {
			w.Header().Set("Set-Cookie", "__Host-wafsid=visitor-"+time.Now().Format("150405.000000000")+"; Path=/; Secure; HttpOnly; SameSite=Lax")
			issued.Add(1)
		}
	}))
	defer server.Close()
	result := gen.Run(context.Background(), target(server), gen.Plan{Rate: 400, Duration: time.Second, MaxInFlight: 64, Deadline: time.Second, Sessions: 40, SessionCookie: "__Host-wafsid"}, searchSource(t, nil))
	if result.SessionsOpened < 30 || result.SessionsOpened > 40 || result.SessionsOpened > issued.Load() {
		t.Fatalf("sessions opened %d, issued by the server %d, pool of 40", result.SessionsOpened, issued.Load())
	}
	if result.RequestsWithSession < 300 || result.RequestsWithSession != carried.Load() {
		t.Fatalf("requests with a session %d, seen by the server %d", result.RequestsWithSession, carried.Load())
	}
	if result.UniqueRequests < 390 || len(queries) < 390 {
		t.Fatalf("request variety too low: %d unique of 400, %d at the server", result.UniqueRequests, len(queries))
	}
	if health.Load() != 0 {
		t.Fatalf("%d requests outside the data path were sent", health.Load())
	}
	if result.Methods["GET"] != 400 || result.RequestBytes.Max > 1024 || result.RequestBytes.Min <= 0 {
		t.Fatalf("data summary: methods %v, sizes %+v", result.Methods, result.RequestBytes)
	}
}

func TestSecurityRequestsNeverCarryASession(t *testing.T) {
	var bad atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := r.Cookie("__Host-wafsid")
		refusal := strings.Contains(r.URL.RawQuery, "page=0")
		if refusal && err == nil {
			bad.Add(1)
		}
		if refusal {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.Header().Set("Set-Cookie", "__Host-wafsid=visitor-1; Path=/")
		}
	}))
	defer server.Close()
	source := gen.SourceFunc(func(i int) gen.Item {
		if i%2 == 0 {
			return gen.Item{Kind: gen.KindValidation, Method: http.MethodGet, Path: "/search?q=pen&page=0", Expect: []int{400}}
		}
		return gen.Item{Kind: gen.KindNormal, Method: http.MethodGet, Path: "/search?q=pen", Expect: []int{200}}
	})
	result := gen.Run(context.Background(), target(server), gen.Plan{Rate: 200, Duration: 500 * time.Millisecond, MaxInFlight: 64, Deadline: time.Second, Sessions: 4, SessionCookie: "__Host-wafsid"}, source)
	if bad.Load() != 0 || result.UnexpectedStatus != 0 || result.ExpectedRefusals != 50 {
		t.Fatalf("%d refusal requests carried a visitor session: %+v", bad.Load(), result)
	}
}

func TestGeneratorSaturationIsReported(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	late := gen.Run(context.Background(), target(server), gen.Plan{Rate: 200, Duration: 300 * time.Millisecond, MaxInFlight: 64, Deadline: time.Second, LagLimit: time.Nanosecond}, fixed(200))
	if !late.Saturated || late.LateStarts == 0 || len(late.SaturationReasons) == 0 || late.MaxStartLagMS <= 0 {
		t.Fatalf("start lag above the limit was not reported as saturation: %+v", late)
	}
	calm := gen.Run(context.Background(), target(server), gen.Plan{Rate: 200, Duration: 300 * time.Millisecond, MaxInFlight: 64, Deadline: time.Second, LagLimit: 250 * time.Millisecond}, fixed(200))
	if calm.Saturated || calm.LateStarts != 0 {
		t.Fatalf("a calm run was reported saturated: %v", calm.SaturationReasons)
	}
}

func TestRunawayStepIsAborted(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	result := gen.Run(context.Background(), target(server), gen.Plan{Rate: 200, Duration: 2 * time.Second, MaxInFlight: 64, Deadline: time.Second, AbortRatio: 0.5, AbortAfter: 40}, fixed(200))
	if !result.Aborted || result.AbortReason == "" || result.Started >= 200 || hits.Load() >= 200 {
		t.Fatalf("a step with only unexpected answers kept running: started %d, aborted %v", result.Started, result.Aborted)
	}
	if result.Planned != 400 {
		t.Fatalf("the plan must keep the intended size: %d", result.Planned)
	}
}

func TestConnectionErrorsAreCounted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	client := server.Client()
	base := server.URL
	server.Close()
	result := gen.Run(context.Background(), gen.Target{Name: "closed", BaseURL: base, Client: client}, gen.Plan{Rate: 100, Duration: 200 * time.Millisecond, MaxInFlight: 16, Deadline: time.Second}, fixed(200))
	if result.Errors != 20 || result.Completed != 0 || result.CompletedRPS != 0 {
		t.Fatalf("connection errors: %+v", result)
	}
}

func TestSummaryPercentilesAreExact(t *testing.T) {
	samples := make([]int64, 0, 1000)
	for i := 1000; i >= 1; i-- {
		samples = append(samples, int64(i)*int64(time.Millisecond))
	}
	l := gen.Summarize(samples)
	if l.MinMS != 1 || l.MaxMS != 1000 || l.P50MS != 500 || l.P95MS != 950 || l.P99MS != 990 || l.MeanMS != 500.5 {
		t.Fatalf("unexpected percentiles: %+v", l)
	}
}
