package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/celeris"
	"wafcore/internal/localpki"
	"wafcore/tests/cmd/aisim/sim"
)

const providerHost = "inference.celeris.ai"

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
	authority, err := localpki.NewAuthority("aisim test root", now)
	if err != nil {
		t.Fatalf("test authority could not be created: %v", err)
	}
	leaf, err := authority.Issue(localpki.LeafSpec{CommonName: "aisim", DNSNames: []string{"aisim", providerHost}, Server: true}, now)
	if err != nil {
		t.Fatalf("test certificate could not be issued: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(authority.CertPEM)
	return place(t, filepath.Join(dir, "server-certificate"), leaf.CertPEM), place(t, filepath.Join(dir, "server-identity"), leaf.KeyPEM), pool
}

func transportTo(t *testing.T, listen string, pool *x509.CertPool) *http.Transport {
	t.Helper()
	transport := celeris.NewTransport(celeris.TransportConfig{})
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != providerHost+":443" {
			return nil, errors.New("unexpected destination " + address)
		}
		return dialer.DialContext(ctx, network, listen)
	}
	transport.TLSClientConfig.RootCAs = pool
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}

func classifyRequest(t *testing.T, value string) ai.ClassifyRequest {
	t.Helper()
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{"q"}, MaxRunes: 300})
	if err != nil {
		t.Fatalf("masker could not be built: %v", err)
	}
	masked, err := masker.Mask("q", value)
	if err != nil {
		t.Fatalf("masking failed: %v", err)
	}
	return ai.ClassifyRequest{
		Endpoint:  ai.EndpointContext{PolicyID: "product-search", Method: "GET", Path: "/search", Purpose: "Catalog search by product name"},
		Field:     ai.FieldContext{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Description: "Product name being searched for"},
		Value:     masked,
		Questions: ai.DefaultQuestions(),
	}
}

func TestServeAnswersTheRealClientsAndTheHealthcheck(t *testing.T) {
	dir := t.TempDir()
	certFile, identityFile, pool := identity(t, dir)
	value := "ck-" + strings.Repeat("m", 24)
	listen := free(t)
	t.Setenv("AISIM_LISTEN", listen)
	t.Setenv("AISIM_CERT_FILE", certFile)
	t.Setenv("AISIM_KEY_PEM_FILE", identityFile)
	t.Setenv("AISIM_KEY_FILE", place(t, filepath.Join(dir, "provider-credential"), []byte(value+"\n")))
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
	ledger, err := ai.OpenLedger(filepath.Join(dir, "spend.json"), ai.BudgetConfig{MonthlyCapNanoUSD: 50_000_000}, nil)
	if err != nil {
		t.Fatalf("ledger could not be opened: %v", err)
	}
	transport := transportTo(t, listen, pool)
	client, err := celeris.New(celeris.Config{
		APIKey: ai.NewSecret(value), Ledger: ledger, Transport: transport, AllowDraft: true, AllowDecision: true,
		Decision: celeris.ModelConfig{CallTimeout: 10 * time.Second, Retry: ai.RetryPolicy{MaxAttempts: 1}},
		Draft:    celeris.ModelConfig{CallTimeout: 10 * time.Second, Retry: ai.RetryPolicy{MaxAttempts: 1}},
	})
	if err != nil {
		t.Fatalf("client could not be built: %v", err)
	}
	classified, err := client.Classifier().Classify(context.Background(), classifyRequest(t, "shoes "+sim.MarkerHostile))
	if err != nil || classified.Scores[ai.QuestionContradictsUse] != sim.ScoreHostile || classified.Usage.RequestID != sim.RequestIDPrefix+"1" {
		t.Fatalf("the decision client should read the marker score from the served simulator, error %v result %+v", err, classified)
	}
	drafted, err := client.Drafter().Draft(context.Background(), ai.DraftRequest{Method: "GET", Path: "/search", Description: "`q` is a required search text, 1-80 characters."})
	if err != nil || len(drafted.Draft.Parameters) != 1 || drafted.Draft.Parameters[0].Name != "q" {
		t.Fatalf("the draft client should read a derived draft from the served simulator, error %v result %+v", err, drafted)
	}
	plain := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	knob, err := plain.Post("https://"+providerHost+sim.PathControl+"drop", "application/json", strings.NewReader(`{"count":1}`))
	if err != nil {
		t.Fatalf("drop knob could not be reached: %v", err)
	}
	knob.Body.Close()
	if knob.StatusCode != http.StatusOK {
		t.Fatalf("drop knob should be accepted, got %d", knob.StatusCode)
	}
	if _, err := client.Classifier().Classify(context.Background(), classifyRequest(t, "bag")); !errors.Is(err, ai.ErrUnavailable) {
		t.Fatalf("the served simulator should close the connection without answering, got %v", err)
	}
	resp, err := plain.Get("https://" + providerHost + sim.PathControl + "state")
	if err != nil {
		t.Fatalf("state could not be read: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	var state sim.State
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatalf("state should be JSON, error %v body %s", err, raw)
	}
	if state.Calls[sim.EndpointDecision] != 2 || state.Calls[sim.EndpointDraft] != 1 || state.Dropped != 1 || state.Authorized != 3 || state.KeyLeaks != 0 {
		t.Fatalf("state should count the three calls, got %+v", state)
	}
	if bytes.Contains(raw, []byte(value)) || strings.Contains(out.String(), value) {
		t.Fatalf("the key must appear neither in the state nor in the output")
	}
	if !strings.Contains(out.String(), "aisim is running") {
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
	t.Setenv("AISIM_LISTEN", free(t))
	if code := run([]string{"healthcheck"}, out); code != 1 {
		t.Fatalf("healthcheck returned %d for a stopped simulator", code)
	}
}

func TestStartIsRefusedWithoutItsEnvironment(t *testing.T) {
	dir := t.TempDir()
	certFile, identityFile, _ := identity(t, dir)
	credential := place(t, filepath.Join(dir, "provider-credential"), []byte("ck-"+strings.Repeat("e", 24)))
	set := func(cert, identityPath, credentialPath, listen string) {
		t.Setenv("AISIM_CERT_FILE", cert)
		t.Setenv("AISIM_KEY_PEM_FILE", identityPath)
		t.Setenv("AISIM_KEY_FILE", credentialPath)
		t.Setenv("AISIM_LISTEN", listen)
	}
	refusals := []struct {
		name     string
		prepare  func()
		code     int
		expected string
	}{
		{"missing certificate", func() { set("", identityFile, credential, "") }, 2, "AISIM_CERT_FILE"},
		{"missing certificate key", func() { set(certFile, "", credential, "") }, 2, "AISIM_KEY_PEM_FILE"},
		{"missing key file setting", func() { set(certFile, identityFile, "", "") }, 2, "AISIM_KEY_FILE"},
		{"listen address without a port", func() { set(certFile, identityFile, credential, "localhost") }, 2, "AISIM_LISTEN"},
		{"certificate that cannot be loaded", func() { set(credential, identityFile, credential, free(t)) }, 1, "server certificate"},
		{"key file that does not exist", func() { set(certFile, identityFile, filepath.Join(dir, "absent"), free(t)) }, 1, "API key file"},
		{"empty key file", func() { set(certFile, identityFile, place(t, filepath.Join(dir, "blank"), []byte(" \n")), free(t)) }, 1, "API key file is empty"},
		{"oversized key file", func() {
			set(certFile, identityFile, place(t, filepath.Join(dir, "huge"), bytes.Repeat([]byte("k"), maxKeyFileBytes+1)), free(t))
		}, 1, "too large"},
		{"key with a space inside", func() {
			set(certFile, identityFile, place(t, filepath.Join(dir, "split"), []byte("ck-part one")), free(t))
		}, 1, "API key"},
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
		if strings.Contains(out.String(), "ck-") {
			t.Fatalf("%s: the refusal must not repeat key material: %s", tc.name, out.String())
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
