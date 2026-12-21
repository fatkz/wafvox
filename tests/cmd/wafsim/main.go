package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"wafcore/tests/cmd/wafsim/sim"
)

const usage = "usage: wafsim [serve] [flags] | wafsim healthcheck"

type settings struct {
	listen       string
	cert         string
	key          string
	baseURL      string
	host         string
	environment  string
	vaultDir     string
	endpoints    string
	vaultUID     int
	vaultGID     int
	haproxy      string
	haproxyHost  string
	feedURL      string
	caFile       string
	healthServer string
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func number(key string, fallback int) (int, error) {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback, nil
	}
	value := 0
	for _, r := range raw {
		if r < '0' || r > '9' || value > 1<<24 {
			return 0, fmt.Errorf("%s must be a number", key)
		}
		value = value*10 + int(r-'0')
	}
	return value, nil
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

func parse(args []string, out io.Writer) (settings, error) {
	uid, err := number("SIM_VAULT_UID", 65532)
	if err != nil {
		return settings{}, err
	}
	gid, err := number("SIM_VAULT_GID", 65532)
	if err != nil {
		return settings{}, err
	}
	var cfg settings
	flags := flag.NewFlagSet("wafsim", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&cfg.listen, "listen", env("SIM_LISTEN", ":8443"), "TLS listen address")
	flags.StringVar(&cfg.cert, "tls-cert", os.Getenv("SIM_TLS_CERT"), "server certificate")
	flags.StringVar(&cfg.key, "tls-key", os.Getenv("SIM_TLS_KEY"), "server key")
	flags.StringVar(&cfg.baseURL, "base-url", env("SIM_BASE_URL", "https://wafsim:8443"), "base URL the worker uses to reach the simulator")
	flags.StringVar(&cfg.host, "host", env("SIM_HOST", "lab.example.com"), "default scope host name")
	flags.StringVar(&cfg.environment, "environment", env("SIM_ENVIRONMENT", "test"), "environment name in custom templates")
	flags.StringVar(&cfg.vaultDir, "vault-dir", os.Getenv("SIM_VAULT_DIR"), "directory the vault files are written to")
	flags.StringVar(&cfg.endpoints, "endpoints-file", os.Getenv("SIM_ENDPOINTS_FILE"), "worker endpoints file")
	flags.IntVar(&cfg.vaultUID, "vault-uid", uid, "owner of the vault files")
	flags.IntVar(&cfg.vaultGID, "vault-gid", gid, "group of the vault files")
	flags.StringVar(&cfg.haproxy, "haproxy-listen", env("SIM_HAPROXY_LISTEN", ":9991,:9992"), "HAProxy socket listen addresses")
	flags.StringVar(&cfg.haproxyHost, "haproxy-host", env("SIM_HAPROXY_HOST", "wafsim"), "name the worker uses to reach the HAProxy nodes")
	flags.StringVar(&cfg.feedURL, "feed-url", env("SIM_FEED_URL", "https://worker:8447"), "URL of the list feed published by the worker")
	flags.StringVar(&cfg.caFile, "ca-file", os.Getenv("SIM_CA_FILE"), "root certificates trusted by the device simulators")
	if err := flags.Parse(args); err != nil {
		return settings{}, err
	}
	if flags.NArg() != 0 {
		return settings{}, errors.New(usage)
	}
	if cfg.cert == "" || cfg.key == "" {
		return settings{}, errors.New("SIM_TLS_CERT and SIM_TLS_KEY are required")
	}
	return cfg, nil
}

func roots(files ...string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, file := range files {
		if file == "" {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, errors.New("could not read the root certificate")
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, errors.New("root certificate is invalid")
		}
	}
	return pool, nil
}

func serve(ctx context.Context, cfg settings, out io.Writer) error {
	pair, err := tls.LoadX509KeyPair(cfg.cert, cfg.key)
	if err != nil {
		return errors.New("could not load the server certificate")
	}
	trusted, err := roots(cfg.caFile)
	if err != nil {
		return err
	}
	devices := &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	made, err := sim.New(sim.Options{
		BaseURL: cfg.baseURL, Host: cfg.host, Environment: cfg.environment, FeedURL: cfg.feedURL,
		HAProxyListen: list(cfg.haproxy), HAProxyHost: cfg.haproxyHost, DeviceClient: devices,
	})
	if err != nil {
		return err
	}
	defer made.Close()
	if cfg.vaultDir != "" {
		if err := made.WriteVault(cfg.vaultDir, cfg.vaultUID, cfg.vaultGID); err != nil {
			return fmt.Errorf("could not write the vault: %w", err)
		}
	}
	if err := made.Listen(); err != nil {
		return fmt.Errorf("could not open the HAProxy listeners: %w", err)
	}
	if cfg.endpoints != "" {
		if err := made.WriteEndpoints(cfg.endpoints); err != nil {
			return fmt.Errorf("could not write the endpoints file: %w", err)
		}
	}
	server := &http.Server{
		Addr: cfg.listen, Handler: made.Handler(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: made.ClientCAs(), MinVersion: tls.VersionTLS12},
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
		ErrorLog: nil,
	}
	listener, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}
	failed := make(chan error, 1)
	go func() { failed <- server.ServeTLS(listener, "", "") }()
	fmt.Fprintln(out, "wafsim is running, listening on", cfg.listen+",", "provider count", len(made.Providers()))
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return server.Shutdown(stop)
}

func probe() error {
	listen, cert := env("SIM_LISTEN", ":8443"), os.Getenv("SIM_TLS_CERT")
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	data, err := os.ReadFile(cert)
	if err != nil {
		return errors.New("could not read the server certificate")
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return errors.New("server certificate is invalid")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errors.New("server certificate is invalid")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(data)
	if extra := os.Getenv("SIM_CA_FILE"); extra != "" {
		if more, err := os.ReadFile(extra); err == nil {
			pool.AppendCertsFromPEM(more)
		}
	}
	name := leaf.Subject.CommonName
	if len(leaf.DNSNames) > 0 {
		name = leaf.DNSNames[0]
	}
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true},
	}
	resp, err := client.Get("https://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("health check failed")
	}
	return nil
}

func run(args []string, out io.Writer) int {
	if len(args) > 0 && args[0] == "healthcheck" {
		if len(args) != 1 {
			fmt.Fprintln(out, usage)
			return 2
		}
		if err := probe(); err != nil {
			fmt.Fprintln(out, "error:", err)
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	cfg, err := parse(args, out)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(out, "error:", err)
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := serve(ctx, cfg, out); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(out, "error:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
