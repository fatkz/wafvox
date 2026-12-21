package probe

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const probeSite = "6f1c1b5e-1111-4222-8333-944455556666"

func probeKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

func probeToken(t *testing.T, private ed25519.PrivateKey, kind, body, nonce string, expires time.Time) string {
	t.Helper()
	token, err := Issue(private, Claims{Test: "test-1", Kind: kind, Site: probeSite, Digest: Digest([]byte(body)), Expires: expires.Unix(), Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestProbeTokenIsBoundToSiteKeyAndTime(t *testing.T) {
	public, private := probeKeys(t)
	other, _ := probeKeys(t)
	now := time.Now()
	token := probeToken(t, private, KindAllow, "{}", "n1", now.Add(time.Minute))
	claims, err := Verify(public, token, probeSite, now)
	if err != nil || claims.Kind != KindAllow || claims.Test != "test-1" {
		t.Fatalf("a valid token was refused: %+v %v", claims, err)
	}
	cases := map[string]func() error{
		"another site": func() error { _, err := Verify(public, token, "another", now); return err },
		"another key":  func() error { _, err := Verify(other, token, probeSite, now); return err },
		"expired":      func() error { _, err := Verify(public, token, probeSite, now.Add(2*time.Minute)); return err },
		"altered": func() error {
			payload, signature, _ := strings.Cut(token, ".")
			_, err := Verify(public, payload+"x."+signature, probeSite, now)
			return err
		},
		"garbage": func() error { _, err := Verify(public, "not-a-token", probeSite, now); return err },
	}
	for name, check := range cases {
		if check() == nil {
			t.Errorf("%s: token was accepted", name)
		}
	}
	if _, err := Issue(private, Claims{Test: "t", Kind: "other", Site: probeSite, Digest: Digest(nil), Nonce: "n"}); err == nil {
		t.Error("a token with an unknown kind was issued")
	}
}

type probeOrigin struct {
	hits atomic.Int64
}

func (o *probeOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/__test/counter" {
		json.NewEncoder(w).Encode(map[string]any{"total": o.hits.Load(), "routes": map[string]int64{"POST /orders": o.hits.Load()}})
		return
	}
	io.Copy(io.Discard, r.Body)
	o.hits.Add(1)
	w.WriteHeader(http.StatusCreated)
}

type probeGateway struct {
	origin  http.Handler
	mu      sync.Mutex
	records map[string]Decision
}

func (g *probeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := "req_" + strings.Repeat("A", 26)
	w.Header().Set("X-Request-Id", id)
	g.mu.Lock()
	g.records[id] = Decision{Applied: "allow", Action: "allow", WouldAction: "allow", ReasonCode: "POLICY_OK", RouteID: "order-v1", Mode: "enforce", Forwarded: true}
	g.mu.Unlock()
	g.origin.ServeHTTP(w, r)
}

func (g *probeGateway) lookup(id string) (Decision, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	found, ok := g.records[id]
	return found, ok
}

func TestProbeRoundTripThroughEntryProvesDecisionAndOriginCounter(t *testing.T) {
	public, private := probeKeys(t)
	origin := &probeOrigin{}
	originServer := httptest.NewTLSServer(origin)
	defer originServer.Close()
	gw := &probeGateway{origin: origin, records: map[string]Decision{}}
	var mu sync.Mutex
	arrivals := []Arrival{}
	traffic := &Traffic{}
	receiver := &Receiver{Key: public, Site: func() string { return probeSite }, Lookup: gw.lookup, Traffic: traffic, Report: func(a Arrival) {
		mu.Lock()
		arrivals = append(arrivals, a)
		mu.Unlock()
	}}
	entry := httptest.NewTLSServer(receiver.Wrap(func(*http.Request) string { return EntryNginx }, gw))
	defer entry.Close()
	roots := x509.NewCertPool()
	roots.AddCert(entry.Certificate())
	target, _ := url.Parse(originServer.URL)
	sender := &Sender{Hostname: func() string { return "example.com" }, Address: entry.Listener.Addr().String(), Roots: roots, Origin: target, OriginTransport: originServer.Client().Transport}
	expires := time.Now().Add(time.Minute)
	allowBody, refuseBody := `{"sku":"p-7","quantity":1}`, `{"connection_probe":"refuse"}`
	order := Order{TestID: "test-1", Port: 443, Path: "/orders", ContentType: "application/json", CounterURL: originServer.URL + "/__test/counter",
		Allow: Shot{Token: probeToken(t, private, KindAllow, allowBody, "a1", expires), Body: allowBody}, Refuse: Shot{Token: probeToken(t, private, KindRefuse, refuseBody, "r1", expires), Body: refuseBody}}
	report, code := sender.Run(context.Background(), order)
	if code != "" {
		t.Fatalf("probe failed: %s", code)
	}
	if report.Counter != "read" || report.Dialed != "override" || report.Entry != "example.com:443" {
		t.Fatalf("report header: %+v", report)
	}
	if report.Allow.Status != http.StatusCreated || *report.Allow.CounterAfter-*report.Allow.CounterBefore != 1 {
		t.Fatalf("allowed request evidence: %+v", report.Allow)
	}
	if report.Refuse.Status != http.StatusForbidden || report.Refuse.Code != ReasonRefused || *report.Refuse.CounterAfter-*report.Refuse.CounterBefore != 0 {
		t.Fatalf("refused request evidence: %+v", report.Refuse)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(arrivals) != 2 {
		t.Fatalf("expected two arrivals, got %+v", arrivals)
	}
	for _, a := range arrivals {
		if !a.BodyIntact || a.Entry != EntryNginx {
			t.Errorf("arrival evidence: %+v", a)
		}
	}
	if arrivals[0].Applied != "allow" || !arrivals[0].Forwarded || arrivals[1].Applied != "block" || arrivals[1].ReasonCode != ReasonRefused {
		t.Fatalf("decisions: %+v", arrivals)
	}
	if traffic.Snapshot()[EntryNginx] != 2 {
		t.Fatalf("entry traffic: %+v", traffic.Snapshot())
	}
	again, _ := sender.Run(context.Background(), order)
	if again.Allow.Status != http.StatusCreated || len(arrivals) != 2 {
		t.Fatalf("a replayed token was admitted a second time: %+v %d", again.Allow, len(arrivals))
	}
}

func TestProbeTokenOnAnotherBodyIsNotAdmitted(t *testing.T) {
	public, private := probeKeys(t)
	reported := []Arrival{}
	receiver := &Receiver{Key: public, Site: func() string { return probeSite }, Report: func(a Arrival) { reported = append(reported, a) }}
	handler := receiver.Wrap(func(*http.Request) string { return EntryInline }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(Header) != "" {
			t.Error("the probe header reached the protected application")
		}
		w.WriteHeader(http.StatusOK)
	}))
	token := probeToken(t, private, KindAllow, "expected", "b1", time.Now().Add(time.Minute))
	req := httptest.NewRequest(http.MethodPost, "/orders", strings.NewReader("changed"))
	req.Header.Set(Header, token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if len(reported) != 1 || reported[0].BodyIntact {
		t.Fatalf("a changed body must be reported as altered: %+v", reported)
	}
	get := httptest.NewRequest(http.MethodGet, "/orders", nil)
	get.Header.Set(Header, probeToken(t, private, KindRefuse, "", "b2", time.Now().Add(time.Minute)))
	handler.ServeHTTP(httptest.NewRecorder(), get)
	if len(reported) != 1 {
		t.Fatal("a probe token on a GET request was admitted")
	}
}

func TestProbeSenderNeverLeavesTheConfiguredEntry(t *testing.T) {
	origin, _ := url.Parse("https://shop:8443")
	sender := &Sender{Hostname: func() string { return "shop.example.com" }, Origin: origin, OriginTransport: http.DefaultTransport}
	base := Order{TestID: "t", Port: 443, Path: "/orders", ContentType: "application/json", Allow: Shot{Token: "a", Body: "{}"}, Refuse: Shot{Token: "r", Body: "{}"}}
	for name, change := range map[string]func(*Order){
		"absolute path":      func(o *Order) { o.Path = "https://evil.example/x" },
		"scheme-less host":   func(o *Order) { o.Path = "//evil.example/x" },
		"privileged port":    func(o *Order) { o.Port = 22 },
		"header injection":   func(o *Order) { o.ContentType = "text/plain\r\nX-Evil: 1" },
		"oversized body":     func(o *Order) { o.Allow.Body = strings.Repeat("a", MaxBody+1) },
		"foreign counter":    func(o *Order) { o.CounterURL = "https://evil.example/count" },
		"plain counter":      func(o *Order) { o.CounterURL = "http://shop:9443/__test/counter" },
		"credential counter": func(o *Order) { o.CounterURL = "https://user@shop:9443/__test/counter" },
	} {
		order := base
		change(&order)
		if _, code := sender.Run(context.Background(), order); code == "" {
			t.Errorf("%s: the order was executed", name)
		}
	}
	none := &Sender{Hostname: func() string { return "" }}
	if _, code := none.Run(context.Background(), base); code != codeEntryUnknown {
		t.Fatalf("without a site hostname the probe must not run: %q", code)
	}
}

func TestProbeProxyEntryNames(t *testing.T) {
	for peer, want := range map[string]string{"nginx": EntryNginx, "nginx-front": EntryNginx, "apache": EntryApache, "httpd": EntryApache, "haproxy": EntryProxy, "": EntryProxy} {
		if got := ProxyEntry(peer); got != want {
			t.Errorf("%q: got %q, want %q", peer, got, want)
		}
	}
}

func TestProbeEntryAddressPicksTheDialTargetPerEntry(t *testing.T) {
	single, none, ok := ParseEntryAddress("nginx:8443")
	if !ok || single != "nginx:8443" || none != nil {
		t.Fatalf("single address: %q %v %v", single, none, ok)
	}
	_, entries, ok := ParseEntryAddress("shop.example.com:443=nginx:8443, Shop.Example.com:8443=labagent:8443")
	if !ok || entries["shop.example.com:443"] != "nginx:8443" || entries["shop.example.com:8443"] != "labagent:8443" {
		t.Fatalf("entry list: %v %v", entries, ok)
	}
	for _, bad := range []string{"nginx", "a:1=b", "a:1=b:2,a:1=c:3", "http://x:1", "a:1=b:99999"} {
		if _, _, ok := ParseEntryAddress(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
	sender := &Sender{Entries: entries}
	if sender.dial("shop.example.com:8443") != "labagent:8443" || sender.dial("other.example.com:443") != "" {
		t.Fatal("an unlisted entry must be dialled by its public name")
	}
}
