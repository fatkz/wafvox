package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/localpki"
	"wafcore/tests/cmd/hooksim/sim"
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

func place(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("could not write %s: %v", filepath.Base(path), err)
	}
	return path
}

func identity(t *testing.T, dir string) (string, string, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	authority, err := localpki.NewAuthority("hooksim test root", now)
	if err != nil {
		t.Fatalf("test authority could not be created: %v", err)
	}
	leaf, err := authority.Issue(localpki.LeafSpec{CommonName: "hooksim", DNSNames: []string{"hooksim"}, Server: true}, now)
	if err != nil {
		t.Fatalf("test certificate could not be issued: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(authority.CertPEM)
	return place(t, filepath.Join(dir, "server-certificate"), leaf.CertPEM), place(t, filepath.Join(dir, "server-identity"), leaf.KeyPEM), pool
}

func TestServeReceivesSignedDeliveriesAndAnswersTheHealthcheck(t *testing.T) {
	dir := t.TempDir()
	certFile, identityFile, pool := identity(t, dir)
	value := "whsec" + "_" + strings.Repeat("m", 30)
	listen := free(t)
	t.Setenv("HOOKSIM_LISTEN", listen)
	t.Setenv("HOOKSIM_CERT_FILE", certFile)
	t.Setenv("HOOKSIM_KEY_PEM_FILE", identityFile)
	t.Setenv("HOOKSIM_SECRET_FILE", place(t, filepath.Join(dir, "signing-value"), []byte(value+"\n")))
	out := &buffer{}
	cfg, err := load()
	if err != nil {
		t.Fatalf("could not read the settings: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, out) }()
	deadline := time.Now().Add(10 * time.Second)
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
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "hooksim", MinVersion: tls.VersionTLS12}}}
	body := []byte(`{"version":1,"event":"test","sequence":0}`)
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	request, err := http.NewRequest(http.MethodPost, "https://"+listen+sim.PathHook, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(sim.HeaderTimestamp, stamp)
	request.Header.Set(sim.HeaderSignature, sim.Signature(value, stamp, body))
	request.Header.Set(sim.HeaderIdempotency, "dlv_served")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("served simulator could not be reached: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("a delivery signed with the value from the file should be accepted, got %d", response.StatusCode)
	}
	knob, err := client.Post("https://"+listen+sim.PathControl+"drop", "application/json", strings.NewReader(`{"count":1}`))
	if err != nil {
		t.Fatalf("drop knob could not be reached: %v", err)
	}
	knob.Body.Close()
	again, err := http.NewRequest(http.MethodPost, "https://"+listen+sim.PathHook, io.NopCloser(bytes.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	again.ContentLength = int64(len(body))
	if dropped, err := client.Do(again); err == nil {
		dropped.Body.Close()
		t.Fatalf("the served simulator should close the connection without answering, got %d", dropped.StatusCode)
	}
	state, err := client.Get("https://" + listen + sim.PathControl + "state")
	if err != nil {
		t.Fatalf("state could not be read: %v", err)
	}
	raw, err := io.ReadAll(state.Body)
	state.Body.Close()
	var seen sim.State
	if err != nil || json.Unmarshal(raw, &seen) != nil {
		t.Fatalf("state should be JSON, error %v body %s", err, raw)
	}
	if seen.Accepted != 1 || seen.Dropped != 1 || !seen.SecretSet {
		t.Fatalf("state should count one accepted and one dropped delivery, got %+v", seen)
	}
	if bytes.Contains(raw, []byte(value)) || strings.Contains(out.String(), value) {
		t.Fatal("the signing value must appear neither in the state nor in the output")
	}
	if !strings.Contains(out.String(), "hooksim is running") {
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
	t.Setenv("HOOKSIM_LISTEN", free(t))
	if code := run([]string{"healthcheck"}, out); code != 1 {
		t.Fatalf("healthcheck returned %d for a stopped simulator", code)
	}
}

func TestStartIsRefusedWithoutItsEnvironment(t *testing.T) {
	dir := t.TempDir()
	certFile, identityFile, _ := identity(t, dir)
	marker := "whsec" + "_" + strings.Repeat("e", 30)
	signing := place(t, filepath.Join(dir, "signing-value"), []byte(marker))
	set := func(cert, identityPath, signingPath, listen string) {
		t.Setenv("HOOKSIM_CERT_FILE", cert)
		t.Setenv("HOOKSIM_KEY_PEM_FILE", identityPath)
		t.Setenv("HOOKSIM_SECRET_FILE", signingPath)
		t.Setenv("HOOKSIM_LISTEN", listen)
	}
	refusals := []struct {
		name     string
		prepare  func()
		code     int
		expected string
	}{
		{"missing certificate", func() { set("", identityFile, signing, "") }, 2, "HOOKSIM_CERT_FILE"},
		{"missing certificate key", func() { set(certFile, "", signing, "") }, 2, "HOOKSIM_KEY_PEM_FILE"},
		{"listen address without a port", func() { set(certFile, identityFile, signing, "localhost") }, 2, "HOOKSIM_LISTEN"},
		{"certificate that cannot be loaded", func() { set(signing, identityFile, signing, free(t)) }, 1, "server certificate"},
		{"signing file that does not exist", func() { set(certFile, identityFile, filepath.Join(dir, "absent"), free(t)) }, 1, "signing value file"},
		{"empty signing file", func() { set(certFile, identityFile, place(t, filepath.Join(dir, "blank"), []byte(" \n")), free(t)) }, 1, "signing value file is empty"},
		{"oversized signing file", func() {
			set(certFile, identityFile, place(t, filepath.Join(dir, "huge"), bytes.Repeat([]byte("k"), maxSecretFileBytes+1)), free(t))
		}, 1, "too large"},
		{"signing value with a space inside", func() {
			set(certFile, identityFile, place(t, filepath.Join(dir, "split"), []byte(marker+" tail")), free(t))
		}, 1, "not usable"},
	}
	for _, tc := range refusals {
		tc.prepare()
		out := &buffer{}
		finished := make(chan int, 1)
		go func() { finished <- run(nil, out) }()
		var code int
		select {
		case code = <-finished:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: start should be refused, but the simulator kept running: %s", tc.name, out.String())
		}
		if code != tc.code || !strings.Contains(out.String(), tc.expected) {
			t.Fatalf("%s: start should be refused with code %d naming %q, got %d %s", tc.name, tc.code, tc.expected, code, out.String())
		}
		if strings.Contains(out.String(), marker) {
			t.Fatalf("%s: the refusal must not repeat the signing value: %s", tc.name, out.String())
		}
	}
	out := &buffer{}
	if code := run([]string{"healthcheck", "extra"}, out); code != 2 || !strings.Contains(out.String(), "usage") {
		t.Fatalf("extra argument must be refused: %d %s", code, out.String())
	}
	if code := run([]string{"replay"}, out); code != 2 {
		t.Fatalf("unknown command must be refused: %d", code)
	}
}
