package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type buffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}

func free(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not find a free port: %v", err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

func identity(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate the key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wafsim"}, DNSNames: []string{"wafsim"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("could not create the certificate: %v", err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("could not write the key: %v", err)
	}
	certFile, keyFile := filepath.Join(dir, "server-certificate"), filepath.Join(dir, "server-key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("could not write the certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret}), 0o600); err != nil {
		t.Fatalf("could not write the key: %v", err)
	}
	return certFile, keyFile
}

func TestServeWritesVaultAndEndpointsThenAnswersHealthcheck(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := identity(t, dir)
	listen := free(t)
	vaultDir, endpoints := filepath.Join(dir, "vault"), filepath.Join(dir, "endpoints.json")
	t.Cleanup(func() { os.Chmod(vaultDir, 0o700) })
	t.Setenv("SIM_LISTEN", listen)
	t.Setenv("SIM_TLS_CERT", certFile)
	t.Setenv("SIM_TLS_KEY", keyFile)
	t.Setenv("SIM_BASE_URL", "https://"+listen)
	t.Setenv("SIM_VAULT_DIR", vaultDir)
	t.Setenv("SIM_ENDPOINTS_FILE", endpoints)
	t.Setenv("SIM_HAPROXY_LISTEN", free(t)+","+free(t))
	t.Setenv("SIM_HAPROXY_HOST", "127.0.0.1")
	t.Setenv("SIM_FEED_URL", "https://127.0.0.1:1")
	t.Setenv("SIM_CA_FILE", certFile)
	out := &buffer{}
	cfg, err := parse(nil, out)
	if err != nil {
		t.Fatalf("could not read the settings: %v", err)
	}
	if cfg.host != "lab.example.com" || cfg.vaultUID != 65532 || cfg.vaultGID != 65532 || cfg.environment != "test" {
		t.Fatalf("unexpected default settings: %+v", cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, out) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = probe()
		if err == nil || time.Now().After(deadline) {
			break
		}
		select {
		case failed := <-done:
			t.Fatalf("simulator stopped before starting: %v", failed)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err != nil {
		t.Fatalf("health check failed: %v", err)
	}
	if code := run([]string{"healthcheck"}, out); code != 0 {
		t.Fatalf("healthcheck command returned %d: %s", code, out.String())
	}
	raw, err := os.ReadFile(endpoints)
	var listed map[string]string
	if err != nil || json.Unmarshal(raw, &listed) != nil || len(listed) != 18 {
		t.Fatalf("unexpected endpoints file: %v %s", err, raw)
	}
	if listed["cloudflare"] != "https://"+listen+"/cloudflare" || !strings.HasPrefix(listed["haproxy"], "tcp:127.0.0.1:") || listed["panos"] != "https://127.0.0.1:1" {
		t.Fatalf("unexpected endpoints: %v", listed)
	}
	info, err := os.Stat(vaultDir)
	if err != nil || info.Mode().Perm() != 0o500 {
		t.Fatalf("unexpected vault directory: %v", err)
	}
	if secret, err := os.Stat(filepath.Join(vaultDir, "sim-cloudflare")); err != nil || secret.Mode().Perm() != 0o400 {
		t.Fatalf("unexpected vault file: %v", err)
	}
	if !strings.Contains(out.String(), "wafsim is running") {
		t.Fatalf("startup line was not written: %s", out.String())
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("simulator did not shut down cleanly: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("simulator did not shut down")
	}
	t.Setenv("SIM_LISTEN", free(t))
	if code := run([]string{"healthcheck"}, out); code != 1 {
		t.Fatalf("healthcheck returned %d for a stopped simulator", code)
	}
}

func TestMissingCertificateIsRefused(t *testing.T) {
	t.Setenv("SIM_TLS_CERT", "")
	t.Setenv("SIM_TLS_KEY", "")
	out := &buffer{}
	if code := run(nil, out); code != 2 || !strings.Contains(out.String(), "SIM_TLS_CERT") {
		t.Fatalf("start without a certificate must be refused: %d %s", code, out.String())
	}
	if code := run([]string{"healthcheck", "extra"}, out); code != 2 {
		t.Fatalf("extra argument must be refused: %d", code)
	}
}
