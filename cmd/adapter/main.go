package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"wafcore/internal/adapter"
	"wafcore/internal/buildinfo"
	"wafcore/internal/httpx"
	"wafcore/internal/tlsx"
)

const component = "adapter"

const usage = "usage: adapter version|serve|healthcheck"

const readyWindow = 10 * time.Second

type settings struct {
	listen       string
	secrets      string
	health       string
	metrics      string
	decisionURLs []string
	decisionName string
	origin       *url.URL
	originName   string
	routes       []adapter.RouteRule
}

type requestKey struct{}

type stamp struct {
	next http.RoundTripper
	last *atomic.Int64
}

type readiness struct {
	client  *http.Client
	urls    []string
	last    atomic.Int64
	latched atomic.Bool
}

var strippedHeaders = []string{"Forwarded", "X-Real-Ip", "X-Request-Id", "X-Decision-Id", "X-Client-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "X-Forwarded-Port", "X-Forwarded-Server", "X-Original-Url", "X-Rewrite-Url", "X-Original-Host"}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func load() (settings, error) {
	s := settings{
		listen:       env("ADAPTER_LISTEN", ":8443"),
		secrets:      env("SECRETS_DIR", "/run/secrets/waf"),
		health:       env("HEALTH_LISTEN", "127.0.0.1:8081"),
		metrics:      env("ADAPTER_METRICS_LISTEN", "127.0.0.1:9100"),
		decisionName: env("ADAPTER_DECISION_SERVER_NAME", "agent"),
	}
	for part := range strings.SplitSeq(os.Getenv("ADAPTER_DECISION_URLS"), ",") {
		if part = strings.TrimSpace(part); part != "" {
			s.decisionURLs = append(s.decisionURLs, part)
		}
	}
	if len(s.decisionURLs) == 0 {
		return s, errors.New("decision addresses are not defined (ADAPTER_DECISION_URLS)")
	}
	raw := os.Getenv("ADAPTER_ORIGIN_URL")
	if raw == "" {
		return s, errors.New("origin address is not defined (ADAPTER_ORIGIN_URL)")
	}
	target, err := url.Parse(raw)
	if err != nil || target.Scheme != "http" && target.Scheme != "https" || target.Host == "" {
		return s, errors.New("origin address is invalid (ADAPTER_ORIGIN_URL)")
	}
	s.origin = target
	s.originName = env("ADAPTER_ORIGIN_SERVER_NAME", target.Hostname())
	dec := json.NewDecoder(strings.NewReader(env("ADAPTER_ROUTES", "[]")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s.routes); err != nil {
		return s, errors.New("route definition could not be parsed (ADAPTER_ROUTES)")
	}
	if _, err := dec.Token(); err != io.EOF {
		return s, errors.New("route definition could not be parsed (ADAPTER_ROUTES)")
	}
	return s, nil
}

func (s stamp) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := s.next.RoundTrip(req)
	if err == nil {
		s.last.Store(time.Now().UnixNano())
	}
	return resp, err
}

func (r *readiness) probe(ctx context.Context) bool {
	for _, base := range r.urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
		if err != nil {
			continue
		}
		resp, err := r.client.Do(req)
		if err != nil {
			continue
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return true
	}
	return false
}

func (r *readiness) check(ctx context.Context) error {
	if r.latched.Load() {
		return nil
	}
	if last := r.last.Load(); last != 0 && time.Since(time.Unix(0, last)) <= readyWindow {
		return nil
	}
	if r.probe(ctx) {
		r.latched.Store(true)
		return nil
	}
	return errors.New("decision service is not responding")
}

func newProxy(target *url.URL, transport http.RoundTripper) http.Handler {
	origin := *target
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&origin)
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = pr.In.Host
			for _, name := range strippedHeaders {
				pr.Out.Header.Del(name)
			}
			for name := range pr.Out.Header {
				if strings.HasPrefix(name, "X-Waf-") {
					pr.Out.Header.Del(name)
				}
			}
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			if id, _ := pr.In.Context().Value(requestKey{}).(string); id != "" {
				pr.Out.Header.Set("X-Request-Id", id)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("X-Request-Id")
			location := resp.Header.Get("Location")
			if location == "" || location[0] == '/' && !strings.HasPrefix(location, "//") {
				return nil
			}
			parsed, err := url.Parse(location)
			if err != nil || !strings.EqualFold(parsed.Host, origin.Host) {
				return nil
			}
			parsed.Scheme, parsed.Host = "https", resp.Request.Host
			resp.Header.Set("Location", parsed.String())
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			id, _ := r.Context().Value(requestKey{}).(string)
			httpx.ClientProblem(w, http.StatusBadGateway, "bad_gateway", "", "", id)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := w.Header().Get("X-Request-Id")
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestKey{}, id)))
	})
}

func metricsHandler(read func() adapter.Metrics) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		m := read()
		var buf bytes.Buffer
		for _, row := range []struct {
			name  string
			value uint64
		}{
			{"requests", m.Requests},
			{"allowed", m.Allowed},
			{"blocked", m.Blocked},
			{"rate_limited", m.RateLimited},
			{"local_blocks", m.LocalBlocks},
			{"decision_failures", m.DecisionFailures},
			{"fail_closed", m.FailClosed},
			{"degraded", m.Degraded},
			{"outcome_sent", m.OutcomeSent},
			{"outcome_dropped", m.OutcomeDropped},
			{"outcome_rejected", m.OutcomeRejected},
			{"response_held", m.ResponseHeld},
			{"response_unchecked", m.ResponseUnchecked},
		} {
			fmt.Fprintf(&buf, "# TYPE waf_adapter_%s_total counter\nwaf_adapter_%s_total %d\n", row.name, row.name, row.value)
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Write(buf.Bytes())
	})
}

func transport(perHost int) *http.Transport {
	return &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   perHost,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
	}
}

func server(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
}

func serve(ctx context.Context, out io.Writer) error {
	cfg, err := load()
	if err != nil {
		return err
	}
	originTransport := transport(512)
	decisionTransport := transport(256)
	ready := &readiness{urls: cfg.decisionURLs}
	ready.client = &http.Client{Transport: stamp{next: decisionTransport, last: &ready.last}}
	core, err := adapter.New(adapter.Config{
		DecisionURLs: cfg.decisionURLs,
		Client:       ready.client,
		Next:         newProxy(cfg.origin, originTransport),
		Routes:       cfg.routes,
	})
	if err != nil {
		return err
	}
	closeCore := func() {
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		core.Close(stop)
	}
	if originTransport.TLSClientConfig, err = tlsx.Client(filepath.Join(cfg.secrets, "origin"), cfg.originName, true); err != nil {
		closeCore()
		return err
	}
	if decisionTransport.TLSClientConfig, err = tlsx.Client(filepath.Join(cfg.secrets, "decision"), cfg.decisionName, true); err != nil {
		closeCore()
		return err
	}
	dataTLS, err := tlsx.Server(filepath.Join(cfg.secrets, "server"))
	if err != nil {
		closeCore()
		return err
	}
	startup, cancel := context.WithTimeout(ctx, 2*time.Second)
	ready.latched.Store(ready.probe(startup))
	cancel()
	data := server(cfg.listen, core)
	data.TLSConfig = dataTLS
	health := httpx.HealthServer(cfg.health, ready.check)
	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsHandler(core.Metrics))
	metrics := &http.Server{Addr: cfg.metrics, Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	failed := make(chan error, 3)
	go func() { failed <- health.ListenAndServe() }()
	go func() { failed <- metrics.ListenAndServe() }()
	go func() { failed <- data.ListenAndServeTLS("", "") }()
	fmt.Fprintln(out, buildinfo.Banner(component), "listening", data.Addr, "origin", cfg.origin.Host)
	select {
	case err = <-failed:
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	health.Shutdown(stop)
	metrics.Shutdown(stop)
	if down := data.Shutdown(stop); err == nil {
		err = down
	}
	core.Close(stop)
	originTransport.CloseIdleConnections()
	decisionTransport.CloseIdleConnections()
	return err
}

func run(args []string, out io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(out, usage)
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintln(out, buildinfo.Banner(component))
		return 0
	case "serve":
		err = serve(ctx, out)
	case "healthcheck":
		err = httpx.Probe(env("HEALTH_LISTEN", "127.0.0.1:8081"), "/readyz")
	default:
		fmt.Fprintln(out, usage)
		return 2
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(out, "error:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
