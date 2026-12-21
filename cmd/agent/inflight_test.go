package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func gaugeText(f *inflight) string {
	var out bytes.Buffer
	f.WriteMetrics(&out)
	return out.String()
}

func TestInflightGaugeCountsRequestsInsideTheHandler(t *testing.T) {
	gauge := &inflight{}
	entered, release := make(chan struct{}), make(chan struct{})
	handler := gauge.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	if text := gaugeText(gauge); text != "waf_inflight_requests 0\n" {
		t.Fatalf("idle gauge: %q", text)
	}
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		}()
	}
	for range 5 {
		<-entered
	}
	if text := gaugeText(gauge); text != "waf_inflight_requests 5\n" {
		t.Fatalf("gauge with five open requests: %q", text)
	}
	release <- struct{}{}
	release <- struct{}{}
	close(release)
	wg.Wait()
	if text := gaugeText(gauge); text != "waf_inflight_requests 0\n" {
		t.Fatalf("gauge after all requests ended: %q", text)
	}
}

func TestInflightGaugeReturnsToZeroOnEveryExitPath(t *testing.T) {
	gauge := &inflight{}
	seen := make(chan int64, 8)
	paths := map[string]http.Handler{
		"normal": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			seen <- gauge.current.Load()
			io.WriteString(w, "ok")
		}),
		"aborted download": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			seen <- gauge.current.Load()
			w.Header().Set("Content-Length", "1000")
			io.WriteString(w, "partial")
			panic(http.ErrAbortHandler)
		}),
		"other panic": http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			seen <- gauge.current.Load()
			panic("boom")
		}),
	}
	for name, inner := range paths {
		handler := gauge.wrap(inner)
		func() {
			defer func() { recover() }()
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		}()
		if inside := <-seen; inside != 1 {
			t.Fatalf("%s: gauge inside the handler was %d", name, inside)
		}
		if after := gauge.current.Load(); after != 0 {
			t.Fatalf("%s: gauge after the handler returned was %d", name, after)
		}
	}
	server := httptest.NewServer(gauge.wrap(paths["aborted download"]))
	defer server.Close()
	resp, err := server.Client().Get(server.URL)
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("the aborted download reached the client as a complete response")
	}
	<-seen
	server.Close()
	if after := gauge.current.Load(); after != 0 {
		t.Fatalf("gauge after an aborted download over a real connection was %d", after)
	}
}

func TestInflightGaugeAddsNoAllocation(t *testing.T) {
	gauge := &inflight{}
	calls := 0
	handler := gauge.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	if allocs := testing.AllocsPerRun(1000, func() { handler.ServeHTTP(nil, nil) }); allocs != 0 {
		t.Fatalf("the wrapper allocates %.1f objects per request", allocs)
	}
	if calls == 0 || gauge.current.Load() != 0 {
		t.Fatalf("calls %d, gauge %d", calls, gauge.current.Load())
	}
	if !strings.HasPrefix(gaugeText(gauge), "waf_inflight_requests ") {
		t.Fatalf("metric name: %q", gaugeText(gauge))
	}
}

var sink int

func noop(http.ResponseWriter, *http.Request) { sink++ }

func BenchmarkInflightBare(b *testing.B) {
	var handler http.Handler = http.HandlerFunc(noop)
	b.ReportAllocs()
	for b.Loop() {
		handler.ServeHTTP(nil, nil)
	}
}

func BenchmarkInflightWrapped(b *testing.B) {
	handler := (&inflight{}).wrap(http.HandlerFunc(noop))
	b.ReportAllocs()
	for b.Loop() {
		handler.ServeHTTP(nil, nil)
	}
}

func idle(http.ResponseWriter, *http.Request) {}

var payload = bytes.Repeat([]byte{0x5a}, 4096)

func busy(http.ResponseWriter, *http.Request) {
	sum := sha256.Sum256(payload)
	if sum[0] == payload[0] && sum[1] == payload[1] && sum[2] == payload[2] {
		panic("unexpected digest")
	}
}

func BenchmarkInflightBusyBareParallel(b *testing.B) {
	var handler http.Handler = http.HandlerFunc(busy)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			handler.ServeHTTP(nil, nil)
		}
	})
}

func BenchmarkInflightBusyWrappedParallel(b *testing.B) {
	handler := (&inflight{}).wrap(http.HandlerFunc(busy))
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			handler.ServeHTTP(nil, nil)
		}
	})
}

func BenchmarkInflightBareParallel(b *testing.B) {
	var handler http.Handler = http.HandlerFunc(idle)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			handler.ServeHTTP(nil, nil)
		}
	})
}

func BenchmarkInflightWrappedParallel(b *testing.B) {
	handler := (&inflight{}).wrap(http.HandlerFunc(idle))
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			handler.ServeHTTP(nil, nil)
		}
	})
}

func TestAdmissionRefusesAboveTheLimitAndAdmitsAgainWhenARequestEnds(t *testing.T) {
	gauge := &inflight{limit: 2}
	entered, release := make(chan struct{}), make(chan struct{})
	handler := gauge.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/search?q=pen", nil))
		}()
	}
	<-entered
	<-entered
	var once sync.Once
	open := func() { once.Do(func() { close(release) }) }
	defer open()
	over := httptest.NewRecorder()
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		handler.ServeHTTP(over, httptest.NewRequest("GET", "/search?q=pen", nil))
	}()
	select {
	case <-answered:
	case <-entered:
		t.Fatal("a request above the limit reached the handler")
	}
	if over.Code != http.StatusServiceUnavailable || over.Header().Get("Retry-After") != "1" {
		t.Fatalf("request above the limit: %d, Retry-After %q", over.Code, over.Header().Get("Retry-After"))
	}
	id := over.Header().Get("X-Request-Id")
	if !strings.HasPrefix(id, "req_") || !strings.Contains(over.Body.String(), `"error":"unavailable"`) || !strings.Contains(over.Body.String(), id) {
		t.Fatalf("refusal does not carry a request id and the unavailable answer: %q %q", id, over.Body.String())
	}
	if text := gaugeText(gauge); !strings.Contains(text, "waf_inflight_requests 2\n") || !strings.Contains(text, "waf_inflight_limit 2\n") || !strings.Contains(text, "waf_overload_refused_total 1\n") {
		t.Fatalf("metrics while full: %q", text)
	}
	release <- struct{}{}
	for deadline := time.Now().Add(5 * time.Second); gauge.current.Load() != 1; {
		if time.Now().After(deadline) {
			t.Fatalf("the finished request still counts: %d open", gauge.current.Load())
		}
		time.Sleep(time.Millisecond)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/search?q=pen", nil))
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("a request below the limit was not admitted after another one ended")
	}
	open()
	wg.Wait()
	if text := gaugeText(gauge); !strings.Contains(text, "waf_inflight_requests 0\n") || !strings.Contains(text, "waf_overload_refused_total 1\n") {
		t.Fatalf("metrics after the requests ended: %q", text)
	}
}

func TestAdmissionLimitSetting(t *testing.T) {
	cases := []struct {
		value string
		want  int64
		ok    bool
	}{{"", 1024, true}, {"0", 0, true}, {"64", 64, true}, {"1000000", 1000000, true}, {"-1", 0, false}, {"1000001", 0, false}, {"many", 0, false}, {"1.5", 0, false}}
	for _, tc := range cases {
		got, err := admissionLimit(func(string) string { return tc.value })
		if (err == nil) != tc.ok || got != tc.want {
			t.Fatalf("AGENT_MAX_INFLIGHT=%q: %d %v", tc.value, got, err)
		}
	}
}
