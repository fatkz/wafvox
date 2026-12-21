package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"wafcore/internal/authn"
	"wafcore/internal/buildinfo"
	"wafcore/internal/control/account"
	"wafcore/internal/control/apidoc"
	"wafcore/internal/control/core"
	"wafcore/internal/control/demo"
	"wafcore/internal/control/entryconf"
	"wafcore/internal/control/events"
	"wafcore/internal/control/fleet"
	"wafcore/internal/control/mail"
	"wafcore/internal/control/manage"
	"wafcore/internal/control/org"
	"wafcore/internal/control/policies"
	"wafcore/internal/control/sitetest"
	"wafcore/internal/enroll"
	"wafcore/internal/localpki"
	"wafcore/internal/policy"
	"wafcore/internal/store"
	"wafcore/internal/tlsx"
)

func openPool(ctx context.Context, cfg store.Config) (*pgxpool.Pool, error) {
	parsed, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, err
	}
	parsed.ConnConfig.Host, parsed.ConnConfig.Port, parsed.ConnConfig.Database = cfg.Host, 5432, cfg.Database
	parsed.ConnConfig.User, parsed.ConnConfig.Password = cfg.User, cfg.Password
	parsed.ConnConfig.TLSConfig, parsed.ConnConfig.Fallbacks = nil, nil
	parsed.ConnConfig.ConnectTimeout = 5 * time.Second
	parsed.ConnConfig.RuntimeParams["application_name"] = "waf-control"
	parsed.MaxConns = 16
	parsed.MinConns = 1
	parsed.MaxConnIdleTime = 5 * time.Minute
	parsed.MaxConnLifetime = time.Hour
	return pgxpool.NewWithConfig(ctx, parsed)
}

func newApp(ctx context.Context) (*core.App, func(), error) {
	dir := env("SECRETS_DIR", "/run/secrets/waf")
	appCfg, err := database(store.AppRole, "app_password")
	if err != nil {
		return nil, nil, err
	}
	pool, err := openPool(ctx, appCfg)
	if err != nil {
		return nil, nil, errors.New("database pool could not be opened")
	}
	material, err := os.ReadFile(filepath.Join(dir, "mfa.key"))
	if err != nil || len(strings.TrimSpace(string(material))) < 32 {
		pool.Close()
		return nil, nil, errors.New("multi-factor sign-in key could not be read")
	}
	key := sha256.Sum256([]byte(strings.TrimSpace(string(material))))
	scale, err := strconv.Atoi(env("CONTROL_ATTEMPT_SCALE", "1"))
	if err != nil || scale < 1 || scale > 1000 {
		pool.Close()
		return nil, nil, errors.New("CONTROL_ATTEMPT_SCALE must be between 1 and 1000")
	}
	proxies := []netip.Prefix{}
	for _, item := range list(env("CONTROL_TRUSTED_PROXIES", "")) {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			pool.Close()
			return nil, nil, fmt.Errorf("CONTROL_TRUSTED_PROXIES is invalid: %q", item)
		}
		proxies = append(proxies, prefix.Masked())
	}
	signup, err := signupOpen(os.Getenv)
	if err != nil {
		pool.Close()
		return nil, nil, err
	}
	core.TrustProxies(proxies)
	public, link := addresses(os.Getenv)
	app, err := core.New(pool, core.Config{PublicURL: public, LinkURL: link, Origins: list(env("CONTROL_ALLOWED_ORIGINS", "")), Product: buildinfo.ProductName(), Demo: os.Getenv("CONTROL_DEMO") == "1", Signup: signup, MFAKey: key[:], AttemptScale: scale}, nil)
	if err != nil {
		pool.Close()
		return nil, nil, err
	}
	return app, pool.Close, nil
}

func signupOpen(getenv func(string) string) (bool, error) {
	switch getenv("CONTROL_SIGNUP") {
	case "", "closed":
		return false, nil
	case "open":
		return true, nil
	}
	return false, errors.New("CONTROL_SIGNUP must be closed or open")
}

func addresses(getenv func(string) string) (string, string) {
	public := getenv("CONTROL_PUBLIC_URL")
	if link := getenv("CONTROL_LINK_URL"); link != "" {
		return public, link
	}
	return public, public
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		header.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func listener(addr string, handler http.Handler, cfg *tls.Config) *http.Server {
	return &http.Server{Addr: addr, Handler: handler, TLSConfig: cfg, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10}
}

func list(text string) []string {
	out := []string{}
	for _, item := range strings.Split(text, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func serve(ctx context.Context, out io.Writer) error {
	dir := env("SECRETS_DIR", "/run/secrets/waf")
	publicTLS, err := tlsx.Server(dir)
	if err != nil {
		return err
	}
	app, closeApp, err := newApp(ctx)
	if err != nil {
		return err
	}
	defer closeApp()
	caCert, err := os.ReadFile(filepath.Join(dir, "agent_ca.crt"))
	if err != nil {
		return errors.New("agent identity certificate could not be read")
	}
	caKey, err := os.ReadFile(filepath.Join(dir, "agent_ca.key"))
	if err != nil {
		return errors.New("agent identity key could not be read")
	}
	authority, err := localpki.LoadAuthority(caCert, caKey)
	if err != nil {
		return err
	}
	issuer, err := enroll.NewIssuer(authority, 30*24*time.Hour)
	if err != nil {
		return err
	}
	demoHosts := list(env("CONTROL_DEMO_HOSTS", ""))
	mux, agentMux := http.NewServeMux(), http.NewServeMux()
	ready := func(ctx context.Context) error { return app.Pool.Ping(ctx) }
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		core.JSON(w, http.StatusOK, map[string]string{"status": "ok", "product": buildinfo.ProductName(), "version": buildinfo.Version})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		check, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := ready(check); err != nil {
			core.JSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
			return
		}
		core.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	account.Register(mux, app, func(ctx context.Context, token string) (bool, error) {
		used := false
		err := app.System(ctx, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT waf.setup_code_use($1, $2)", app.Now(), authn.HashToken(token)).Scan(&used)
		})
		return used, err
	})
	org.Register(mux, app)
	mailer, err := mail.New(app, mail.Deps{Logger: slog.New(slog.NewTextHandler(out, nil))})
	if err != nil {
		return err
	}
	mailer.Register(mux)
	go mailer.Run(ctx)
	apiDocument, err := apidoc.Embedded()
	if err != nil {
		return err
	}
	apiDocument.Register(mux)
	retention, err := fleet.ParseRetention(os.Getenv("CONTROL_AGENT_RETENTION"))
	if err != nil {
		return errors.New("CONTROL_AGENT_RETENTION is invalid: " + err.Error())
	}
	fleet.Register(mux, agentMux, app, fleet.Deps{Issuer: issuer, Resolver: lookupTXT, Fetch: fetcher(guard), DemoHosts: demoHosts, Retention: retention})
	olapSink, err := loadOLAP("/var/lib/waf-control", out)
	if err != nil {
		return err
	}
	events.RegisterWithHook(mux, agentMux, app, olapEventHook(olapSink))
	signingKey, err := os.ReadFile(filepath.Join(dir, "policy_signing.key"))
	if err != nil {
		return errors.New("policy signing key could not be read")
	}
	signer, err := policy.DecodePrivateKey(signingKey)
	if err != nil {
		return err
	}
	canary, err := strconv.Atoi(env("CONTROL_CANARY_AGENTS", "1"))
	if err != nil || canary < 1 || canary > 1000 {
		return errors.New("CONTROL_CANARY_AGENTS is invalid")
	}
	aiCfg, err := loadAIConfig(os.Getenv, os.ReadFile)
	if err != nil {
		return err
	}
	reviews, err := newReview(app, aiCfg, out)
	if err != nil {
		return err
	}
	policies.Register(mux, agentMux, app, policies.Deps{Signer: signer, Canary: canary, Assist: reviews})
	fleet.RegisterConnection(mux, agentMux, app, fleet.ConnectionDeps{Signer: signer})
	manage.Register(mux, agentMux, app, manage.Deps{})
	entryconf.Register(mux, app)
	reviews.Register(mux, agentMux, app)
	sitetest.Register(mux, app, sitetest.Deps{Provider: reviews.ProviderState})
	go reviews.Run(ctx, aiCfg.workers)
	usageLimits, err := loadUsageLimits(os.Getenv)
	if err != nil {
		return err
	}
	usageSettle, err := loadUsageSettle(os.Getenv)
	if err != nil {
		return err
	}
	usageService, err := newUsage(app, usageLimits, usageSettle, out, olapMinuteHook(olapSink))
	if err != nil {
		return err
	}
	usageService.Register(mux, agentMux, app)
	alertCfg, err := loadAlertConfig(os.Getenv)
	if err != nil {
		return err
	}
	notify, err := newAlerts(app, alertCfg, usageService, dir, out)
	if err != nil {
		return err
	}
	notify.Register(mux, app)
	go notify.Run(ctx)
	go olapRun(ctx, olapSink)

	agentTLS, err := tlsx.Server(dir)
	if err != nil {
		return err
	}
	clients := x509.NewCertPool()
	clients.AddCert(authority.Cert)
	agentTLS.MinVersion = tls.VersionTLS13
	agentTLS.ClientAuth = tls.VerifyClientCertIfGiven
	agentTLS.ClientCAs = clients
	if app.Config.Demo && len(demoHosts) > 0 {
		rootPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
		if err != nil {
			return errors.New("local root certificate could not be read")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(rootPEM) {
			return errors.New("local root certificate is invalid")
		}
		local, err := localpki.LoadAuthorityCertificate(rootPEM)
		if err != nil {
			return err
		}
		clients.AddCert(local)
		cfg := demo.Config{Hostname: demoHosts[0], OriginURL: env("CONTROL_DEMO_ORIGIN_URL", "https://shop:8443"), OriginServerName: env("CONTROL_DEMO_ORIGIN_SERVER_NAME", "shop"), Agents: list(env("CONTROL_DEMO_AGENTS", "")), LocalRoot: local, Issuer: issuer}
		demo.Register(agentMux, app, cfg)
		go demo.Run(ctx, app, cfg, 5*time.Second)
		if os.Getenv("CONTROL_TEST_HOOKS") == "1" {
			hooksTLS, err := tlsx.MutualServer(dir, []string{"tester"})
			if err != nil {
				return err
			}
			hooksMux := http.NewServeMux()
			demo.Hooks(hooksMux, app, cfg)
			hooks := listener(env("CONTROL_HOOKS_LISTEN", ":9443"), hooksMux, hooksTLS)
			go hooks.ListenAndServeTLS("", "")
			defer hooks.Close()
		}
	}
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				limited, cancel := context.WithTimeout(ctx, 30*time.Second)
				app.System(limited, func(tx pgx.Tx) error {
					_, err := tx.Exec(limited, "SELECT waf.pending_cleanup($1, '48 hours')", app.Now())
					return err
				})
				app.System(limited, func(tx pgx.Tx) error {
					_, err := tx.Exec(limited, "SELECT waf.ai_cleanup($1, $2::interval)", app.Now(), aiRetention)
					return err
				})
				if _, err := policies.CleanupUnseen(limited, app); err != nil {
					fmt.Fprintln(out, "unseen request shape cleanup failed")
				}
				cancel()
				cleanUsage(ctx, usageService)
			}
		}
	}()

	public := listener(env("CONTROL_LISTEN", ":8443"), secure(mux), publicTLS)
	agents := listener(env("CONTROL_AGENT_LISTEN", ":8444"), agentMux, agentTLS)
	health := newHealth(ready)
	failed := make(chan error, 3)
	go func() { failed <- health.ListenAndServe() }()
	go func() { failed <- public.ListenAndServeTLS("", "") }()
	go func() { failed <- agents.ListenAndServeTLS("", "") }()
	fmt.Fprintln(out, buildinfo.Banner(component), "listening", public.Addr, agents.Addr)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	health.Shutdown(stop)
	agents.Shutdown(stop)
	return public.Shutdown(stop)
}

func setupLink(ctx context.Context, out io.Writer) error {
	app, closeApp, err := newApp(ctx)
	if err != nil {
		return err
	}
	defer closeApp()
	token, digest, err := authn.Token("set_")
	if err != nil {
		return err
	}
	created := false
	err = app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.setup_code_put($1, $2, '30 minutes')", app.Now(), digest).Scan(&created)
	})
	if err != nil {
		return errors.New("setup code could not be created")
	}
	if !created {
		fmt.Fprintln(out, "the first administrator is already set up, no setup link was generated")
		return nil
	}
	printSetupLink(out, app, token)
	return nil
}

func printSetupLink(out io.Writer, app *core.App, token string) {
	fmt.Fprintf(out, "first administrator setup link (valid for 30 minutes, single use), open it in the panel:\n%s\n", app.Link("/setup", token))
}

func staff(ctx context.Context, out io.Writer, email, role string) error {
	if role != "operator" && role != "support" {
		return errors.New("role must be operator or support")
	}
	app, closeApp, err := newApp(ctx)
	if err != nil {
		return err
	}
	defer closeApp()
	var user *string
	err = app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.staff_assign($1, $2)::text", email, role).Scan(&user)
	})
	if err != nil {
		return errors.New("platform staff member could not be assigned")
	}
	if user == nil {
		return errors.New("no active account with this e-mail")
	}
	fmt.Fprintf(out, "platform staff member assigned, role %s\n", role)
	return nil
}
