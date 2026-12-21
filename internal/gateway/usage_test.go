package gateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/usage"
	"wafcore/internal/usagewire"
)

type usageWorld struct {
	*Gateway
	origin    *origin
	collector *usage.Collector
	mu        sync.Mutex
	minutes   []usagewire.Minute
	events    []usage.Event
}

func usageGateway(t *testing.T, handler http.HandlerFunc) *usageWorld {
	t.Helper()
	w := &usageWorld{origin: newOrigin(t, handler)}
	var err error
	w.collector, err = usage.New(usage.Config{
		Dir: t.TempDir() + "/usage", Log: io.Discard,
		Send: func(_ context.Context, batch usagewire.Batch) (usagewire.Reply, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.minutes = append(w.minutes, batch.Minutes...)
			return usagewire.Reply{Accepted: len(batch.Minutes)}, nil
		},
		SendEvents: func(_ context.Context, batch []usage.Event) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.events = append(w.events, batch...)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.collector.Close() })
	target, err := url.Parse(w.origin.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	w.Gateway, err = New(Options{Target: target, Transport: w.origin.server.Client().Transport, RecordCapacity: 64, Usage: w.collector.Meter, Events: w.collector.Events})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *usageWorld) flush(t *testing.T) (usagewire.Counts, map[string]usagewire.Counts, []usagewire.Minute, []usage.Event) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	w.collector.Flush(ctx)
	w.mu.Lock()
	defer w.mu.Unlock()
	var total usagewire.Counts
	routes := map[string]usagewire.Counts{}
	for _, minute := range w.minutes {
		if err := minute.Validate(); err != nil {
			t.Fatalf("a sealed minute does not satisfy the wire contract: %v %+v", err, minute)
		}
		total = total.Add(minute.Totals)
		for _, route := range minute.Routes {
			routes[route.RouteID] = routes[route.RouteID].Add(route.Counts)
		}
	}
	return total, routes, append([]usagewire.Minute(nil), w.minutes...), append([]usage.Event(nil), w.events...)
}

func TestEveryCompletedRequestIsCountedExactlyOnce(t *testing.T) {
	w := usageGateway(t, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch {
		case strings.Contains(r.URL.RawQuery, "leak"):
			io.WriteString(rw, `{"query":"book","page":1,"items":[],"internal_cost":7}`)
		case r.URL.Path == "/feedback":
			rw.WriteHeader(http.StatusNoContent)
		default:
			io.WriteString(rw, `{"query":"book","page":1,"items":[]}`)
		}
	})
	if code := send(w.Gateway, "GET", "/search?q=early", nil).Code; code != http.StatusServiceUnavailable {
		t.Fatalf("a gateway without a policy must answer 503, got %d", code)
	}
	w.Swap(snapshot(t))
	feedback := func(body string) int {
		return send(w.Gateway, "POST", "/feedback", func(r *http.Request) {
			r.Header.Set("Content-Type", "application/json")
			r.Body = io.NopCloser(strings.NewReader(body))
			r.ContentLength = int64(len(body))
		}).Code
	}
	steps := []struct {
		what string
		got  int
		want int
	}{
		{"allowed search", send(w.Gateway, "GET", "/search?q=pen", nil).Code, 200},
		{"allowed search", send(w.Gateway, "GET", "/search?q=ink&page=2", nil).Code, 200},
		{"validation refusal", send(w.Gateway, "GET", "/search?q=pen&page=0", nil).Code, 400},
		{"security refusal", send(w.Gateway, "GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil).Code, 403},
		{"unknown route", send(w.Gateway, "GET", "/nowhere", nil).Code, 403},
		{"observed feedback", feedback(`{"rating":9}`), 204},
		{"plain feedback", feedback(`{"rating":4}`), 204},
		{"withheld response", send(w.Gateway, "GET", "/search?q=leak", nil).Code, 502},
		{"foreign host", send(w.Gateway, "GET", "/search?q=pen", func(r *http.Request) { r.Host = "other.example.net" }).Code, 421},
	}
	for _, step := range steps {
		if step.got != step.want {
			t.Fatalf("%s: status %d, want %d", step.what, step.got, step.want)
		}
	}
	hits := w.origin.hits.Load()
	total, routes, minutes, events := w.flush(t)
	want := usagewire.Counts{Allowed: 4, Observed: 1, BlockedValidation: 1, BlockedSecurity: 1, BlockedPolicy: 1, Unavailable: 1, Forwarded: 5, ResponseHeld: 1}
	if total != want {
		t.Fatalf("totals = %+v, want %+v", total, want)
	}
	if total.Requests() != 9 || int64(total.OriginAttempts()) != hits {
		t.Fatalf("nine requests completed and the origin saw %d; the ledger says %d requests and %d origin attempts", hits, total.Requests(), total.OriginAttempts())
	}
	if routes["search-v1"] != (usagewire.Counts{Allowed: 3, BlockedValidation: 1, BlockedSecurity: 1, Forwarded: 3, ResponseHeld: 1}) {
		t.Fatalf("search route: %+v", routes["search-v1"])
	}
	if routes["feedback-v1"] != (usagewire.Counts{Allowed: 1, Observed: 1, Forwarded: 2}) || routes["unmatched"].BlockedPolicy != 1 || routes[usagewire.OtherRoute].Unavailable != 1 {
		t.Fatalf("per-route counts: %+v", routes)
	}
	var whole, upstream uint64
	for _, minute := range minutes {
		whole += minute.Total.Count()
		upstream += minute.Upstream.Count()
	}
	if whole != 9 || upstream != 5 {
		t.Fatalf("latency histograms cover %d requests and %d origin attempts, want 9 and 5", whole, upstream)
	}
	kinds := map[string]int{}
	for _, event := range events {
		kinds[event.Action+" "+event.WouldAction+" "+event.Origin]++
		if event.ClientAddress != "192.0.2.25" || event.RequestID == "" || event.At.IsZero() {
			t.Fatalf("event lacks its request facts: %+v", event)
		}
	}
	if len(events) != 5 || kinds["block block validation"] != 1 || kinds["block block security"] != 1 || kinds["block block policy"] != 1 || kinds["allow block validation"] != 1 {
		t.Fatalf("events must cover refusals, observed findings and withheld responses only: %v", kinds)
	}
}

func TestOriginFailureAndClientAbortAreCountedOnce(t *testing.T) {
	release := make(chan struct{})
	w := usageGateway(t, func(rw http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "q=slow") {
			rw.Header().Set("Content-Type", "application/octet-stream")
			rw.WriteHeader(http.StatusOK)
			rw.(http.Flusher).Flush()
			<-release
			return
		}
		rw.Header().Set("Content-Type", "application/json; charset=utf-8")
		io.WriteString(rw, `{"query":"book","page":1,"items":[]}`)
	})
	w.Swap(snapshot(t))
	front := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		r.Host = "shop.example.com"
		w.Gateway.Behind().ServeHTTP(rw, r)
	}))
	defer front.Close()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, "GET", front.URL+"/search?q=slow", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := front.Client().Do(req)
	if err == nil {
		cancel()
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	} else {
		cancel()
	}
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for w.origin.hits.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	w.origin.server.CloseClientConnections()
	w.origin.server.Close()
	if code := send(w.Gateway, "GET", "/search?q=pen", nil).Code; code != http.StatusBadGateway {
		t.Fatalf("an unreachable origin must answer 502, got %d", code)
	}
	total, _, _, _ := w.flush(t)
	if total.Requests() != 2 || total.Forwarded != 2 || total.OriginFailed != 1 {
		t.Fatalf("an aborted download and a failed origin attempt must each be counted once: %+v", total)
	}
}
