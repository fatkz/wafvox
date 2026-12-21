package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"wafcore/tests/cmd/hooksim/sim"
)

const (
	usage              = "usage: hooksim [serve] | hooksim healthcheck"
	defaultListen      = ":8443"
	maxSecretFileBytes = 4096
)

type settings struct {
	listen     string
	cert       string
	keyPEM     string
	secretFile string
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func load() (settings, error) {
	cfg := settings{
		listen:     env("HOOKSIM_LISTEN", defaultListen),
		cert:       os.Getenv("HOOKSIM_CERT_FILE"),
		keyPEM:     os.Getenv("HOOKSIM_KEY_PEM_FILE"),
		secretFile: os.Getenv("HOOKSIM_SECRET_FILE"),
	}
	if cfg.cert == "" || cfg.keyPEM == "" {
		return settings{}, errors.New("HOOKSIM_CERT_FILE and HOOKSIM_KEY_PEM_FILE are required")
	}
	if _, _, err := net.SplitHostPort(cfg.listen); err != nil {
		return settings{}, errors.New("HOOKSIM_LISTEN must be a host:port address")
	}
	return cfg, nil
}

func signing(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("could not read the signing value file")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSecretFileBytes+1))
	if err != nil {
		return "", errors.New("could not read the signing value file")
	}
	if len(data) > maxSecretFileBytes {
		return "", errors.New("signing value file is too large")
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", errors.New("signing value file is empty")
	}
	return value, nil
}

func serve(ctx context.Context, cfg settings, out io.Writer) error {
	pair, err := tls.LoadX509KeyPair(cfg.cert, cfg.keyPEM)
	if err != nil {
		return errors.New("could not load the server certificate")
	}
	value, err := signing(cfg.secretFile)
	if err != nil {
		return err
	}
	made, err := sim.New(sim.Options{Secret: value})
	if err != nil {
		return errors.New("signing value file is not usable")
	}
	server := &http.Server{
		Handler:           made.Handler(),
		ConnContext:       made.ConnContext,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	listener, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return errors.New("could not open the listen address")
	}
	failed := make(chan error, 1)
	go func() { failed <- server.ServeTLS(listener, "", "") }()
	fmt.Fprintln(out, "hooksim is running, listening on", cfg.listen)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(stop); err != nil {
		return server.Close()
	}
	return nil
}

func probe() error {
	listen, cert := env("HOOKSIM_LISTEN", defaultListen), os.Getenv("HOOKSIM_CERT_FILE")
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return errors.New("HOOKSIM_LISTEN must be a host:port address")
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
	pool.AddCert(leaf)
	name := leaf.Subject.CommonName
	if len(leaf.DNSNames) > 0 {
		name = leaf.DNSNames[0]
	}
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true},
	}
	resp, err := client.Get("https://" + net.JoinHostPort(host, port) + sim.PathHealth)
	if err != nil {
		return errors.New("health endpoint could not be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("health check failed")
	}
	return nil
}

func run(args []string, out io.Writer) int {
	if len(args) == 1 && args[0] == "healthcheck" {
		if err := probe(); err != nil {
			fmt.Fprintln(out, "error:", err)
			return 1
		}
		return 0
	}
	if len(args) > 1 || (len(args) == 1 && args[0] != "serve") {
		fmt.Fprintln(out, usage)
		return 2
	}
	cfg, err := load()
	if err != nil {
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
