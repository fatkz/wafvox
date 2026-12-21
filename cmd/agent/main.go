package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"wafcore/internal/agentcmd"
	"wafcore/internal/agentlink"

	"wafcore/internal/buildinfo"
	"wafcore/internal/decisionapi"
	"wafcore/internal/engine"
	"wafcore/internal/gateway"
	"wafcore/internal/httpx"
	"wafcore/internal/policy"
	"wafcore/internal/sandbox"
	"wafcore/internal/telemetry"
	"wafcore/internal/tlsx"
	traffic "wafcore/internal/usage"
)

const component = "agent"

const usage = "usage: agent version|serve|check|enroll|healthcheck"

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func secrets() string {
	return env("SECRETS_DIR", "/run/secrets/waf")
}

func managed() bool {
	return os.Getenv("AGENT_BOOTSTRAP") == "off"
}

func verifyKey() (ed25519.PublicKey, error) {
	keyData, err := os.ReadFile(filepath.Join(secrets(), "policy", "signing.pub"))
	if err != nil {
		return nil, errors.New("policy verification key could not be read")
	}
	return policy.DecodePublicKey(keyData)
}

func loadPolicy() (*policy.Bundle, error) {
	scope := policy.Scope{Tenant: os.Getenv("AGENT_TENANT"), Environment: os.Getenv("AGENT_ENVIRONMENT"), Site: os.Getenv("AGENT_SITE")}
	if scope.Tenant == "" || scope.Environment == "" || scope.Site == "" {
		return nil, errors.New("agent scope is not defined (AGENT_TENANT, AGENT_ENVIRONMENT, AGENT_SITE)")
	}
	key, err := verifyKey()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(env("AGENT_BOOTSTRAP_BUNDLE", filepath.Join(secrets(), "policy", "starter.bundle.json")))
	if err != nil {
		return nil, errors.New("policy bundle could not be read")
	}
	return policy.Open(data, key, scope)
}

func parseQuotas(text string) (map[string]float64, error) {
	quotas := map[string]float64{}
	for _, item := range strings.Split(text, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		name, value, ok := strings.Cut(item, "=")
		rate, err := strconv.ParseFloat(value, 64)
		if !ok || name == "" || err != nil || rate <= 0 {
			return nil, fmt.Errorf("AGENT_API_QUOTAS is invalid: %q", item)
		}
		quotas[name] = rate
	}
	return quotas, nil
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

func check(out io.Writer) error {
	if managed() {
		if _, err := verifyKey(); err != nil {
			return err
		}
		fmt.Fprintln(out, "bootstrap bundle is disabled, policy will be fetched from the control plane")
		return nil
	}
	prepare, err := decisionFields(os.Getenv)
	if err != nil {
		return err
	}
	bundle, err := loadPolicy()
	if err != nil {
		return err
	}
	snapshot, err := compilePrepared(bundle, prepare)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	routes := snapshot.RouteIDs()
	sort.Strings(routes)
	fmt.Fprintf(out, "policy verified, version %s, routes %s\n", snapshot.Version(), strings.Join(routes, ", "))
	return nil
}

func serve(parent context.Context, out io.Writer) error {
	ctx, halt := context.WithCancel(parent)
	defer halt()
	key, err := verifyKey()
	if err != nil {
		return err
	}
	prepare, err := decisionFields(os.Getenv)
	if err != nil {
		return err
	}
	labels := decisionapi.Scope{Tenant: os.Getenv("AGENT_TENANT"), Environment: os.Getenv("AGENT_ENVIRONMENT")}
	if labels.Tenant == "" || labels.Environment == "" {
		return errors.New("agent scope is not defined: AGENT_TENANT and AGENT_ENVIRONMENT are required")
	}
	clock := &shiftedClock{}
	stores, err := openBacking()
	if err != nil {
		return err
	}
	defer stores.close()
	shield, err := protect(ctx, out, labels, stores, clock)
	if err != nil {
		return err
	}
	origin := policy.Origin{URL: os.Getenv("AGENT_ORIGIN_URL"), ServerName: os.Getenv("AGENT_ORIGIN_SERVER_NAME")}
	var snapshot *engine.Snapshot
	if !managed() {
		bundle, err := loadPolicy()
		if err != nil {
			return err
		}
		if snapshot, err = compilePrepared(bundle, prepare); err != nil {
			return err
		}
		if origin.URL == "" {
			origin = bundle.Site.Origin
		}
	}
	forward, err := originFor(os.Getenv, origin, secrets())
	if err != nil {
		return err
	}
	target, transport := forward.target, forward.transport
	if forward.trust != trustInstallation {
		fmt.Fprintf(out, "origin connection: %s, trust %s\n", target.Scheme, forward.trust)
	}
	files, err := uploads(out, labels, stores, clock)
	if err != nil {
		return err
	}
	link, linked, err := controlLink()
	if err != nil {
		return err
	}
	options := gateway.Options{Target: target, Transport: transport, Sessions: shield.sessions, Enforcer: shield.guard, Now: clock.Now, Uploads: files, Withheld: withheld(out)}
	if options.Streams, err = gateway.StreamLimits(os.Getenv); err != nil {
		return err
	}
	if options.ScanMemo, err = scanMemoSetting(os.Getenv); err != nil {
		return err
	}
	limits := rateLimits(stores)
	options.Limiter = limits
	unseen, unseenCollector, err := unseenFor(out, link, linked, os.Getenv)
	if err != nil {
		return err
	}
	options.Unseen = unseenCollector
	var reviews *review
	if linked {
		reviews, err = reviewing(out, link, snapshot, clock.Now)
		if err != nil {
			return err
		}
		options.Sampler = reviews.sampler
	}
	var inline gateway.Inliner
	if reviews != nil {
		inline = reviews.sampler
	}
	judging, err := modelFor(out, link, linked, inline, os.Getenv)
	if err != nil {
		return err
	}
	defer judging.close()
	if judging != nil {
		options.Judge = judging.judge
	}
	var meter *traffic.Collector
	if linked {
		meter, err = metering(out, link, clock.Now, func() uint64 {
			stats := reviews.sampler.Stats()
			return stats.DroppedQueue + stats.DroppedRate
		})
		if err != nil {
			return err
		}
		options.Usage, options.Events = meter.Meter, meter.Events
	}
	metered := make(chan struct{})
	metering, settled := false, false
	defer func() {
		if meter == nil || settled {
			return
		}
		halt()
		if metering {
			<-metered
		}
		meter.Close()
	}()
	gw, err := gateway.New(options)
	if err != nil {
		return err
	}
	if judging != nil {
		judging.flush = gw.FlushModelLog
	}
	go gw.Run(ctx)
	if unseen != nil {
		go unseen.run(ctx)
	}
	conn, err := connecting(out, link, linked, key, gw, target, transport)
	if err != nil {
		return err
	}
	if snapshot != nil {
		gw.Swap(snapshot)
	}
	shield.external.snapshot = gw.Snapshot
	host := &policyHost{gw: gw, key: key, bootstrap: snapshot, out: out, prepare: prepare}
	if reviews != nil {
		host.swapped = reviews.policy
		go reviews.run(ctx)
	}
	if meter != nil {
		metering = true
		go func() {
			defer close(metered)
			meter.Run(ctx)
		}()
	} else {
		close(metered)
	}
	if id, err := agentlink.Load(stateDir()); err == nil {
		host.bind(id)
	}
	dataTLS, err := tlsx.Server(filepath.Join(secrets(), "gateway"))
	if err != nil {
		return err
	}
	adminTLS, err := tlsx.MutualServer(filepath.Join(secrets(), "gateway"), []string{"tester", "control"})
	if err != nil {
		return err
	}
	admitted, err := admissionLimit(os.Getenv)
	if err != nil {
		return err
	}
	flights := &inflight{limit: admitted}
	data := server(env("AGENT_LISTEN", ":8443"), flights.wrap(conn.direct(gw)))
	data.TLSConfig = dataTLS
	proxies := strings.Split(env("AGENT_TRUSTED_PROXIES", ""), ",")
	proxyTLS, err := proxyListenerTLS(secrets(), os.Getenv, proxies)
	if err != nil {
		return err
	}
	behind := server(env("AGENT_PROXY_LISTEN", ":8444"), flights.wrap(conn.behind(gw.Behind())))
	behind.TLSConfig = proxyTLS
	admin := server(env("AGENT_ADMIN_LISTEN", ":9444"), gw.Admin())
	admin.TLSConfig = adminTLS
	apiTLS, err := tlsx.OptionalMutualServer(filepath.Join(secrets(), "gateway"))
	if err != nil {
		return err
	}
	quotas, err := parseQuotas(env("AGENT_API_QUOTAS", ""))
	if err != nil {
		return err
	}
	rate, err := strconv.ParseFloat(env("AGENT_API_RATE", "5000"), 64)
	if err != nil || rate <= 0 {
		return errors.New("AGENT_API_RATE is invalid")
	}
	var decided func()
	if meter != nil {
		decided = meter.Meter.Decision
	}
	decided = conn.adapter(decided)
	var sampled decisionapi.Sampler
	if reviews != nil {
		sampled = reviews.sampler
	}
	service, err := decisionapi.New(decisionapi.Config{
		Sampler:  sampled,
		Decided:  decided,
		Scope:    labels,
		Snapshot: gw.Snapshot,
		Store:    stores.decisions,
		Enforcer: shield.guard,
		External: shield.external,
		Now:      clock.Now,
		Deciders: strings.Split(env("AGENT_API_DECIDERS", ""), ","),
		Managers: strings.Split(env("AGENT_API_MANAGERS", ""), ","),
		Rate:     rate,
		Quotas:   quotas,
	})
	if err != nil {
		return err
	}
	go service.Run(ctx, 250*time.Millisecond)
	shield.run(ctx)
	every, err := time.ParseDuration(env("AGENT_LINK_INTERVAL", "15s"))
	if err != nil || every < 500*time.Millisecond || every > 10*time.Minute {
		return errors.New("AGENT_LINK_INTERVAL is invalid")
	}
	reload := make(chan struct{}, 1)
	repoll := make(chan struct{}, 1)
	ready := func() error {
		if err := shield.gate.Ready(); err != nil {
			return err
		}
		return gw.Ready()
	}
	var joins *joiner
	if linked {
		joins = newJoiner(link, out)
		go report(ctx, out, link, linkState{
			policy: host,
			reload: reload,
			join:   joins,
			rebind: meter.Rebind,
			version: func() string {
				if current := gw.Snapshot(); current != nil {
					return current.Version()
				}
				return ""
			},
			health: func() string {
				if ready() != nil {
					return "failing"
				}
				return shield.gate.Health()
			},
		}, every)
	}
	executor, err := agentcmd.New(agentcmd.Deps{
		Tenant: labels.Tenant, Environment: labels.Environment, Registry: stores.registry, Tasks: shield.tasks, Engine: shield.engine, Cache: shield.cache,
		Snapshot: gw.Snapshot, Protected: shield.guard.Protected, Now: clock.Now, Log: out,
	})
	if err != nil {
		return err
	}
	executor.Connect(conn.sender.Run)
	prober, err := gateway.NewProber(gw, options)
	if err != nil {
		return err
	}
	executor.Protect(protecting{prober: prober, forward: func() bool { return forwardingOf(conn.traffic.Snapshot()) }}, agentcmd.ProtectionLimits{})
	if linked {
		go conn.run(ctx)
		go commands(ctx, link, executor, repoll)
	}
	internal := service.Admin()
	gatewayAdmin := gw.Admin()
	adminMux := http.NewServeMux()
	adminMux.Handle("/internal/v1/actions", internal)
	adminMux.Handle("/internal/v1/outcomes", internal)
	adminMux.Handle("/internal/v1/api/", internal)
	adminMux.Handle("/internal/v1/enforcement/", shield.guard.Admin())
	adminMux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		gatewayAdmin.ServeHTTP(w, r)
		service.WriteMetrics(w)
		shield.guard.WriteMetrics(w)
		if reviews != nil {
			reviews.metrics(w)
		}
		if meter != nil {
			meter.WriteMetrics(w)
		}
		flights.WriteMetrics(w)
		limits.WriteMetrics(w)
		shield.gate.WriteMetrics(w)
		if joins != nil {
			joins.WriteMetrics(w)
		}
		telemetry.WriteProcess(w)
	})
	if meter != nil {
		adminMux.HandleFunc("GET /internal/v1/usage", usageStatus(meter))
	}
	if reviews != nil {
		adminMux.HandleFunc("GET /internal/v1/review", reviews.status)
	}
	if judging != nil {
		adminMux.HandleFunc("GET /internal/v1/model-decision", modelStatus(gw))
	}
	adminMux.HandleFunc("GET /internal/v1/policy", host.status)
	adminMux.HandleFunc("GET /internal/v1/state", shield.gate.status)
	adminMux.Handle("/internal/v1/waf/", shield.external.admin())
	if linked && os.Getenv("AGENT_TEST_HOOKS") == "1" {
		adminMux.HandleFunc("POST /__test/enroll", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Code string `json:"code"`
			}
			if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in) != nil || in.Code == "" {
				http.Error(w, "code is required", http.StatusBadRequest)
				return
			}
			limited, cancel := context.WithTimeout(r.Context(), 20*time.Second)
			defer cancel()
			id, err := link.Enroll(limited, in.Code, env("AGENT_NAME", "agent"), buildinfo.Version)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			if err := id.Save(stateDir()); err != nil {
				http.Error(w, "identity could not be saved", http.StatusInternalServerError)
				return
			}
			select {
			case reload <- struct{}{}:
			default:
			}
			select {
			case repoll <- struct{}{}:
			default:
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"agent_id": id.AgentID, "site_id": id.SiteID})
		})
	}
	if os.Getenv("AGENT_TEST_HOOKS") == "1" {
		if meter != nil {
			adminMux.HandleFunc("POST /__test/usage/cut", func(w http.ResponseWriter, _ *http.Request) {
				meter.Cut()
				w.WriteHeader(http.StatusNoContent)
			})
		}
		adminMux.HandleFunc("POST /__test/clock", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				OffsetSeconds int64 `json:"offset_seconds"`
			}
			if json.NewDecoder(io.LimitReader(r.Body, 256)).Decode(&in) != nil || in.OffsetSeconds < 0 || in.OffsetSeconds > 7*24*3600 {
				http.Error(w, "offset is invalid", http.StatusBadRequest)
				return
			}
			clock.offset.Store(int64(time.Duration(in.OffsetSeconds) * time.Second))
			w.WriteHeader(http.StatusNoContent)
		})
		adminMux.HandleFunc("POST /__test/enforcement/reset", func(w http.ResponseWriter, r *http.Request) {
			if err := stores.reset(r.Context(), labels); err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			clock.offset.Store(0)
			if err := shield.guard.Refresh(r.Context()); err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		adminMux.HandleFunc("POST /__test/waf/command", func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Kind    string          `json:"kind"`
				Payload json.RawMessage `json:"payload"`
			}
			if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in) != nil || in.Kind == "" {
				http.Error(w, "command is invalid", http.StatusBadRequest)
				return
			}
			if !hookable(in.Kind) {
				http.Error(w, "this command is accepted over the agent link only", http.StatusForbidden)
				return
			}
			limited, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(executor.Run(limited, agentlink.Command{ID: "cmd_test", Kind: in.Kind, Payload: in.Payload}))
		})
		adminMux.HandleFunc("POST /__test/waf/reset", func(w http.ResponseWriter, r *http.Request) {
			if err := stores.wipe(r.Context(), labels, "wq:{", "wf:{", "wc:{"); err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			shield.external.forget()
			w.WriteHeader(http.StatusNoContent)
		})
		adminMux.HandleFunc("POST /__test/restart", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			time.AfterFunc(200*time.Millisecond, func() { os.Exit(0) })
		})
	}
	adminMux.Handle("/", gatewayAdmin)
	admin.Handler = adminMux
	api := server(env("AGENT_API_LISTEN", ":8445"), service)
	api.TLSConfig = apiTLS
	health := httpx.HealthServer(env("HEALTH_LISTEN", "127.0.0.1:8081"), func(context.Context) error { return ready() })
	failed := make(chan error, 5)
	go func() { failed <- health.ListenAndServe() }()
	go func() {
		select {
		case <-shield.gate.Opened():
		case <-ctx.Done():
			return
		}
		go func() { failed <- behind.ListenAndServeTLS("", "") }()
		failed <- data.ListenAndServeTLS("", "")
	}()
	go func() { failed <- admin.ListenAndServeTLS("", "") }()
	go func() { failed <- api.ListenAndServeTLS("", "") }()
	label := "pending"
	if current := gw.Snapshot(); current != nil {
		label = current.Version()
	}
	fmt.Fprintln(out, buildinfo.Banner(component), "listening", data.Addr, behind.Addr, "policy", label)
	var broken error
	select {
	case broken = <-failed:
		halt()
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	health.Shutdown(stop)
	err = data.Shutdown(stop)
	if broken != nil {
		err = broken
	}
	behind.Shutdown(stop)
	admin.Shutdown(stop)
	api.Shutdown(stop)
	if meter != nil {
		<-metered
		meter.Flush(stop)
		meter.Close()
		settled = true
	}
	transport.CloseIdleConnections()
	if current := gw.Snapshot(); current != nil {
		current.Close()
	}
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
	case "check":
		err = check(out)
	case "enroll":
		err = enroll(ctx, out)
	case "healthcheck":
		err = httpx.Probe(env("HEALTH_LISTEN", "127.0.0.1:8081"), env("AGENT_HEALTH_PATH", "/readyz"))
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
	if len(os.Args) == 2 && os.Args[1] == imageWorker {
		os.Exit(sandbox.Child(os.Stdin, os.Stdout))
	}
	os.Exit(run(os.Args[1:], os.Stdout))
}
