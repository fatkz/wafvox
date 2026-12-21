package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

	"wafcore/internal/agentcmd"
	"wafcore/internal/buildinfo"
	"wafcore/internal/httpx"
	"wafcore/internal/tlsx"
	"wafcore/internal/waf"
	"wafcore/internal/waf/custom"
	"wafcore/internal/waf/egress"
	"wafcore/internal/waf/feed"
	"wafcore/internal/waf/providers/akamai"
	"wafcore/internal/waf/providers/awswaf"
	"wafcore/internal/waf/providers/azurefd"
	"wafcore/internal/waf/providers/cloudflare"
	"wafcore/internal/waf/providers/crowdsec"
	"wafcore/internal/waf/providers/customfeed"
	"wafcore/internal/waf/providers/edgeone"
	"wafcore/internal/waf/providers/fastly"
	"wafcore/internal/waf/providers/fortigate"
	"wafcore/internal/waf/providers/gcarmor"
	"wafcore/internal/waf/providers/haproxy"
	"wafcore/internal/waf/providers/nginxplus"
	"wafcore/internal/waf/providers/ociwaf"
	"wafcore/internal/waf/providers/panos"
	"wafcore/internal/waf/registry"
	"wafcore/internal/waf/tasks"
	"wafcore/internal/waf/vault"
)

const component = "worker"

const usage = "usage: worker version|serve|providers|healthcheck"

var linked = []waf.Factory{
	akamai.New, awswaf.New, azurefd.New, cloudflare.New, crowdsec.New, custom.New, customfeed.New, edgeone.New, fastly.New,
	fortigate.New, gcarmor.New, haproxy.New, nginxplus.New, ociwaf.New, panos.New,
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func secrets() string {
	return env("SECRETS_DIR", "/run/secrets/waf")
}

func list(value string) []string {
	out := []string{}
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

type guarded struct {
	waf.Connector
}

func (g guarded) Add(context.Context, waf.Member) (waf.Status, error) {
	return waf.Status{}, waf.Fail(waf.Unsupported, "LIVE_WRITES_DISABLED")
}

type scoped struct {
	waf.Connector
	scope waf.Scope
	every time.Duration
	now   func() time.Time

	mu      sync.Mutex
	checked time.Time
	proven  bool
}

func (s *scoped) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	s.mu.Lock()
	fresh := s.proven && s.now().Sub(s.checked) < s.every
	s.mu.Unlock()
	if !fresh {
		report, err := s.Connector.Test(ctx, s.scope)
		switch {
		case err != nil:
			return waf.Status{}, err
		case !report.Reachable:
			return waf.Status{}, waf.Fail(waf.Temporary, "PROVIDER_UNREACHABLE")
		case !report.Authorized:
			return waf.Status{}, waf.Fail(waf.Auth, "AUTH_FAILED")
		case len(report.Missing) > 0:
			return waf.Status{}, waf.Fail(waf.Auth, "PERMISSION_MISSING")
		case !report.ScopeOK:
			s.mu.Lock()
			s.proven = false
			s.mu.Unlock()
			return waf.Status{}, waf.Fail(waf.Unsupported, "SCOPE_NOT_PROVEN")
		}
		s.mu.Lock()
		s.proven, s.checked = true, s.now()
		s.mu.Unlock()
	}
	return s.Connector.Add(ctx, member)
}

type runtime struct {
	tenant      string
	environment string
	registry    registry.Store
	publisher   *feed.Publisher
	deps        waf.Deps
	endpoints   map[string]string
	feedURL     string
	recheck     time.Duration
	live        bool
	out         io.Writer

	mu     sync.Mutex
	opened map[string]waf.Connector
}

func (r *runtime) endpoint(cfg waf.Config) string {
	if found := r.endpoints[cfg.ID]; found != "" {
		return found
	}
	switch cfg.Provider {
	case custom.ProviderREST, custom.ProviderWebhook:
		return ""
	case fortigate.Provider, panos.Provider, customfeed.Provider:
		if found := r.endpoints[cfg.Provider]; found != "" {
			return found
		}
		return r.feedURL
	}
	return r.endpoints[cfg.Provider]
}

func (r *runtime) wrap(connector waf.Connector) waf.Connector {
	if !r.live {
		return guarded{connector}
	}
	if connector.Capabilities().RouteScope {
		return &scoped{Connector: connector, every: r.recheck, now: time.Now}
	}
	return connector
}

func (r *runtime) open(ctx context.Context, cfg waf.Config) (waf.Connector, error) {
	deps := r.deps
	deps.Endpoint = r.endpoint(cfg)
	connector, err := waf.Open(cfg, deps)
	if err != nil {
		return nil, err
	}
	var feedID string
	switch cfg.Provider {
	case fortigate.Provider:
		feedID, _, err = fortigate.Access(cfg)
	case panos.Provider:
		feedID, _, err = panos.Access(cfg)
	case customfeed.Provider:
		feedID, _, err = customfeed.Access(cfg)
	}
	if err != nil {
		return nil, err
	}
	if feedID != "" {
		if _, err := r.publisher.Create(ctx, feedID); err != nil {
			return nil, err
		}
	}
	return connector, nil
}

func (r *runtime) resolve(ctx context.Context, tenant, environment, connectorID string, version int) (waf.Connector, error) {
	if tenant != r.tenant || environment != r.environment {
		return nil, errors.New("connector was requested for a different scope")
	}
	key := fmt.Sprintf("%s@%d", connectorID, version)
	r.mu.Lock()
	cached := r.opened[key]
	r.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	entry, found, err := r.registry.Get(ctx, tenant, environment, connectorID)
	if err != nil {
		return nil, err
	}
	if !found || entry.Config.Version != version {
		return nil, waf.Fail(waf.Unsupported, "CONNECTOR_VERSION_UNAVAILABLE")
	}
	connector, err := r.open(ctx, entry.Config)
	if err != nil {
		return nil, err
	}
	connector = r.wrap(connector)
	if gate, ok := connector.(*scoped); ok {
		gate.scope = entry.Config.Scope
	}
	r.mu.Lock()
	r.opened[key] = connector
	r.mu.Unlock()
	return connector, nil
}

func (r *runtime) feedRef(feedID string) (string, bool) {
	entries, err := r.registry.List(context.Background(), r.tenant, r.environment)
	if err != nil {
		return "", false
	}
	for _, entry := range entries {
		var id, ref string
		var err error
		switch entry.Config.Provider {
		case fortigate.Provider:
			id, ref, err = fortigate.Access(entry.Config)
		case panos.Provider:
			id, ref, err = panos.Access(entry.Config)
		case customfeed.Provider:
			id, ref, err = customfeed.Access(entry.Config)
		default:
			continue
		}
		if err == nil && id == feedID {
			return ref, true
		}
	}
	return "", false
}

func (r *runtime) preview(ctx context.Context, in agentcmd.PreviewRequest) []agentcmd.Target {
	now := r.deps.Now()
	addr, _ := netip.ParseAddr(in.Address)
	targets := []agentcmd.Target{}
	for _, wanted := range in.Connectors {
		target := agentcmd.Target{ConnectorID: wanted.ID, Version: wanted.Version, Issues: []string{}, Steps: []waf.Step{}, Rollback: []waf.Step{}}
		entry, found, err := r.registry.Get(ctx, r.tenant, r.environment, wanted.ID)
		if err != nil || !found {
			target.Issues = append(target.Issues, "CONNECTOR_UNKNOWN")
			targets = append(targets, target)
			continue
		}
		target.Provider, target.Mode = entry.Config.Provider, entry.Config.Mode
		if entry.Config.Version != wanted.Version {
			target.Issues = append(target.Issues, "CONNECTOR_VERSION_MISMATCH")
			targets = append(targets, target)
			continue
		}
		if !entry.Covers(in.Scope.Host, in.Scope.Method, in.Scope.Path) {
			target.Issues = append(target.Issues, "SCOPE_MISMATCH")
		}
		if entry.Excepted(addr) {
			target.Issues = append(target.Issues, "ADDRESS_EXCEPTED")
		}
		connector, err := r.open(ctx, entry.Config)
		if err != nil {
			target.Issues = append(target.Issues, waf.CodeOf(err))
			targets = append(targets, target)
			continue
		}
		capabilities := connector.Capabilities()
		if addr.Is4() && !capabilities.IPv4 || addr.Is6() && !capabilities.IPv6 {
			target.Issues = append(target.Issues, "ADDRESS_FAMILY_NOT_SUPPORTED")
		}
		if !capabilities.Block && !capabilities.NotifyOnly && !capabilities.PublishList {
			target.Issues = append(target.Issues, "BLOCK_NOT_SUPPORTED")
		}
		if entry.Config.Mode == waf.ModeLive && !r.live {
			target.Issues = append(target.Issues, "LIVE_WRITES_DISABLED")
		}
		member := waf.Member{
			ActionID: "act_preview_000000", OperationID: "act_preview_000000-add", IP: addr, Scope: in.Scope, ReasonCode: in.ReasonCode,
			RequestedAt: now, ExpiresAt: now.Add(time.Duration(in.TTLSeconds) * time.Second), RemoteRef: "preview", Claimed: true,
		}
		if steps, err := connector.Preview(waf.OpAdd, member); err == nil {
			target.Steps = steps
		} else {
			target.Issues = append(target.Issues, waf.CodeOf(err))
		}
		member.OperationID = "act_preview_000000-remove"
		if steps, err := connector.Preview(waf.OpRemove, member); err == nil {
			target.Rollback = steps
		}
		for index := range target.Steps {
			target.Steps[index].Headers = waf.Mask(target.Steps[index].Headers)
		}
		for index := range target.Rollback {
			target.Rollback[index].Headers = waf.Mask(target.Rollback[index].Headers)
		}
		target.Applicable = len(target.Issues) == 0
		targets = append(targets, target)
	}
	return targets
}

func (r *runtime) handle(ctx context.Context, kind string, payload json.RawMessage) (any, string) {
	limited, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	switch kind {
	case agentcmd.KindDescribe, agentcmd.KindTest:
		var in struct {
			Config waf.Config `json:"config"`
		}
		if json.Unmarshal(payload, &in) != nil || in.Config.Validate() != nil {
			return nil, "CONNECTOR_INVALID"
		}
		connector, err := r.open(limited, in.Config)
		if err != nil {
			code := waf.CodeOf(err)
			if code == "TRANSPORT_FAILED" {
				code = "CONNECTOR_INVALID"
			}
			return nil, code
		}
		if kind == agentcmd.KindDescribe {
			return agentcmd.Description{Account: connector.Account(), Capabilities: connector.Capabilities(), Endpoint: r.origin(in.Config)}, ""
		}
		report, err := connector.Test(limited, in.Config.Scope)
		if err != nil && !report.Reachable && report.CheckedAt.IsZero() {
			return nil, waf.CodeOf(err)
		}
		if report.Granted == nil {
			report.Granted = []string{}
		}
		if report.Missing == nil {
			report.Missing = []string{}
		}
		if report.ScopeIssues == nil {
			report.ScopeIssues = []waf.Limit{}
		}
		if report.CheckedAt.IsZero() {
			report.CheckedAt = r.deps.Now().UTC()
		}
		report.Capabilities = connector.Capabilities()
		return map[string]any{"report": report}, ""
	case agentcmd.KindPreview:
		var in agentcmd.PreviewRequest
		if json.Unmarshal(payload, &in) != nil {
			return nil, "PAYLOAD_INVALID"
		}
		if _, err := netip.ParseAddr(in.Address); err != nil {
			return nil, "ADDRESS_INVALID"
		}
		return map[string]any{"targets": r.preview(limited, in)}, ""
	case agentcmd.KindDiscover:
		return r.discover(limited, payload)
	}
	return nil, "KIND_UNKNOWN"
}

func serve(ctx context.Context, out io.Writer) error {
	tenant, environment := os.Getenv("WORKER_TENANT"), os.Getenv("WORKER_ENVIRONMENT")
	if tenant == "" || environment == "" {
		return errors.New("worker scope is not defined: WORKER_TENANT and WORKER_ENVIRONMENT are required")
	}
	addr := os.Getenv("WORKER_REDIS_ADDR")
	if addr == "" {
		return errors.New("WORKER_REDIS_ADDR is required")
	}
	password, err := os.ReadFile(filepath.Join(secrets(), "state", "redis_password"))
	if err != nil {
		return errors.New("state store password could not be read")
	}
	client := redis.NewClient(&redis.Options{Addr: addr, Password: strings.TrimRight(string(password), "\r\n"), DialTimeout: 2 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Second, PoolSize: 16, MaxRetries: 1})
	defer client.Close()
	keys, err := vault.Open(env("WORKER_VAULT_DIR", filepath.Join(secrets(), "vault")))
	if err != nil {
		return err
	}
	private := []netip.Prefix{}
	for _, item := range list(os.Getenv("WORKER_ALLOW_PRIVATE")) {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return fmt.Errorf("WORKER_ALLOW_PRIVATE is invalid: %q", item)
		}
		private = append(private, prefix)
	}
	policy := egress.Policy{Allow: list(os.Getenv("WORKER_EGRESS_ALLOW")), AllowPrivate: private, Timeout: 10 * time.Second}
	if extra := os.Getenv("WORKER_EXTRA_CA_FILE"); extra != "" {
		data, err := os.ReadFile(extra)
		if err != nil {
			return errors.New("extra root certificate could not be read")
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(data) {
			return errors.New("extra root certificate is invalid")
		}
		policy.Roots = roots
	}
	outbound, err := egress.Client(policy)
	if err != nil {
		return err
	}
	endpoints := map[string]string{}
	if raw := os.Getenv("WORKER_ENDPOINTS"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &endpoints); err != nil {
			return errors.New("WORKER_ENDPOINTS is invalid")
		}
	}
	if file := os.Getenv("WORKER_ENDPOINTS_FILE"); file != "" {
		data, err := os.ReadFile(file)
		if err != nil || json.Unmarshal(data, &endpoints) != nil {
			return errors.New("WORKER_ENDPOINTS_FILE could not be read")
		}
	}
	store := registry.NewRedisStore(client)
	publisher := feed.New(feed.NewRedisStore(client), tenant, environment, time.Now)
	recheck, err := time.ParseDuration(env("WORKER_SCOPE_RECHECK", "60s"))
	if err != nil || recheck < time.Second || recheck > time.Hour {
		return errors.New("WORKER_SCOPE_RECHECK must be between 1s and 1h")
	}
	rt := &runtime{
		tenant: tenant, environment: environment, registry: store, publisher: publisher, endpoints: endpoints, feedURL: os.Getenv("WORKER_FEED_URL"), recheck: recheck,
		live: os.Getenv("WORKER_LIVE_WRITES") == "1", out: out, opened: map[string]waf.Connector{},
		deps: waf.Deps{HTTP: outbound, Secrets: keys, Now: time.Now, Owner: env("WORKER_OWNER", "wafvox:"+tenant+"/"+environment), Feeds: publisher},
	}
	name, _ := os.Hostname()
	service, err := tasks.New(tasks.Config{
		Store: tasks.NewRedisStore(client), Resolve: rt.resolve, Now: time.Now, WorkerID: env("WORKER_ID", name), Log: out,
		Jitter: func(limit time.Duration) time.Duration {
			if limit <= 0 {
				return 0
			}
			return time.Duration(rand.Int64N(int64(limit)/4 + 1))
		},
	})
	if err != nil {
		return err
	}
	go service.Run(ctx, tenant, environment, 250*time.Millisecond)
	go func() {
		for ctx.Err() == nil {
			if _, err := store.Serve(ctx, tenant, environment, 2*time.Second, rt.handle); err != nil && ctx.Err() == nil {
				time.Sleep(500 * time.Millisecond)
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			entries, err := store.List(ctx, tenant, environment)
			if err == nil {
				for _, entry := range entries {
					if entry.Config.Mode != waf.ModeLive || !rt.live {
						continue
					}
					limited, cancel := context.WithTimeout(ctx, 30*time.Second)
					drift, err := service.Reconcile(limited, tenant, environment, entry.Config.ID, entry.Config.Version)
					cancel()
					if err == nil && drift.Readded+drift.Adopted+drift.Removed+drift.Unknown > 0 {
						fmt.Fprintf(out, "provider state reconciled, connector %s, re-added %d, adopted %d, removed %d, unknown %d\n", entry.Config.ID, drift.Readded, drift.Adopted, drift.Removed, drift.Unknown)
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	feedTLS, err := tlsx.Server(filepath.Join(secrets(), "server"))
	if err != nil {
		return err
	}
	feeds := &http.Server{
		Addr: env("WORKER_FEED_LISTEN", ":8447"), TLSConfig: feedTLS, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		Handler: publisher.Handler(feed.Any(feed.Basic(feed.Vault(keys, rt.feedRef)), feed.Bearer(feed.Vault(keys, rt.feedRef)))),
	}
	adminTLS, err := tlsx.MutualServer(filepath.Join(secrets(), "server"), []string{"tester", "control"})
	if err != nil {
		return err
	}
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		stats, err := service.Stats(r.Context(), tenant, environment)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		total := 0
		for _, depth := range stats.Depth {
			total += depth
		}
		fmt.Fprintf(w, "waf_worker_queue_depth %d\n", total)
		fmt.Fprintf(w, "waf_worker_pending_adds %d\n", stats.Adds)
		fmt.Fprintf(w, "waf_worker_pending_removals %d\n", stats.Removals)
		fmt.Fprintf(w, "waf_worker_pending_verifications %d\n", stats.Verifications)
		fmt.Fprintf(w, "waf_worker_oldest_job_age_seconds %d\n", int(stats.OldestAge/time.Second))
		fmt.Fprintf(w, "waf_worker_overdue_removals %d\n", stats.OverdueRemovals)
		fmt.Fprintf(w, "waf_worker_paused_connectors %d\n", len(stats.PausedConnectors))
		fmt.Fprintf(w, "waf_worker_ownerless_tasks %d\n", stats.Ownerless)
		halted := 0
		if stats.Halt != "" {
			halted = 1
		}
		fmt.Fprintf(w, "waf_worker_halted %d\n", halted)
		live := 0
		if rt.live {
			live = 1
		}
		fmt.Fprintf(w, "waf_worker_live_writes %d\n", live)
	})
	if os.Getenv("WORKER_TEST_HOOKS") == "1" {
		adminMux.HandleFunc("POST /__test/restart", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			time.AfterFunc(100*time.Millisecond, func() { os.Exit(0) })
		})
	}
	admin := &http.Server{Addr: env("WORKER_ADMIN_LISTEN", ":9447"), TLSConfig: adminTLS, Handler: adminMux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	health := httpx.HealthServer(env("HEALTH_LISTEN", "127.0.0.1:8081"), func(check context.Context) error { return client.Ping(check).Err() })
	failed := make(chan error, 3)
	go func() { failed <- health.ListenAndServe() }()
	go func() { failed <- feeds.ListenAndServeTLS("", "") }()
	go func() { failed <- admin.ListenAndServeTLS("", "") }()
	mode := "off"
	if rt.live {
		mode = "on"
	}
	fmt.Fprintln(out, buildinfo.Banner(component), "running, live writes", mode+",", "providers", len(linked)+1)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	health.Shutdown(stop)
	feeds.Shutdown(stop)
	admin.Shutdown(stop)
	return nil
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
	case "providers":
		for _, name := range waf.Providers() {
			fmt.Fprintln(out, name)
		}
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
