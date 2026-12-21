package agentlink

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/localpki"
	"wafcore/internal/modelwire"
)

type fake struct {
	mu       sync.Mutex
	server   *httptest.Server
	agents   *localpki.Authority
	bodies   []string
	peers    []string
	paths    []string
	agentID  string
	override string
	status   int
	foreign  bool
	conns    int
}

func (f *fake) sign(t *testing.T, csrPEM, agentID string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatal("request is not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("invalid certificate request: %v", err)
	}
	number, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	template := &x509.Certificate{SerialNumber: number, Subject: pkix.Name{CommonName: agentID}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	public := csr.PublicKey
	if f.foreign {
		other, _ := localpki.NewAuthority("other", time.Now())
		public = &other.Key.PublicKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, f.agents.Cert, public, f.agents.Key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func start(t *testing.T) (*fake, Link) {
	t.Helper()
	now := time.Now()
	root, err := localpki.NewAuthority("root", now)
	if err != nil {
		t.Fatal(err)
	}
	agents, err := localpki.NewAuthority("agents", now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.Issue(localpki.LeafSpec{CommonName: "control", DNSNames: []string{"control"}, Server: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{agents: agents, agentID: "0f0e0d0c-0b0a-4908-8706-050403020100"}
	pool := x509.NewCertPool()
	pool.AddCert(agents.Cert)
	mux := http.NewServeMux()
	handle := func(path string, ok int, build func(in map[string]string) any) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			data, _ := io.ReadAll(r.Body)
			in := map[string]string{}
			json.Unmarshal(data, &in)
			peer := ""
			if len(r.TLS.VerifiedChains) > 0 {
				peer = r.TLS.VerifiedChains[0][0].Subject.CommonName
			}
			f.mu.Lock()
			f.bodies, f.peers, f.paths = append(f.bodies, string(data)), append(f.peers, peer), append(f.paths, r.URL.Path)
			status := f.status
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if status != 0 {
				w.WriteHeader(status)
				io.WriteString(w, `{"error":"forbidden","code":"ENROLLMENT_REJECTED","request_id":"req_x"}`)
				return
			}
			w.WriteHeader(ok)
			json.NewEncoder(w).Encode(build(in))
		})
	}
	answer := func(in map[string]string) any {
		id := f.agentID
		if f.override != "" {
			id = f.override
		}
		return map[string]any{"agent_id": id, "organization_id": "org-1", "site_id": "site-1", "environment_id": "env-1", "hostname": "shop.example.com", "certificate": f.sign(t, in["csr"], id), "chain": string(agents.CertPEM), "not_after": time.Now().Add(30 * 24 * time.Hour)}
	}
	handle("/agent/v1/enroll", http.StatusCreated, answer)
	handle("/agent/v1/join", http.StatusCreated, answer)
	handle("/agent/v1/renew", http.StatusCreated, answer)
	handle("/agent/v1/heartbeat", http.StatusOK, func(map[string]string) any {
		return map[string]any{"certificate_not_after": "2027-01-17T00:00:00Z", "renew_after": "2027-01-07T00:00:00Z"}
	})
	handle("/agent/v1/ai/samples", http.StatusOK, func(map[string]string) any {
		return map[string]any{"accepted": 1, "sampling": map[string]any{"enabled": true, "random_per_million": 1000, "uncertain_per_million": 250000, "per_minute": 120, "queue": 64}}
	})
	handle(modelwire.Path, http.StatusOK, func(map[string]string) any {
		return map[string]any{"provider": "celeris", "model": "celeris-1.1-decision", "verdicts": []any{}}
	})
	f.server = httptest.NewUnstartedServer(mux)
	f.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			f.mu.Lock()
			f.conns++
			f.mu.Unlock()
		}
	}
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven, MinVersion: tls.VersionTLS13}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(root.Cert)
	return f, Link{Base: f.server.URL, ServerName: "control", Roots: roots, Timeout: 5 * time.Second}
}

func TestEnrollKeepsPrivateKeyLocalAndRoundTripsThroughDisk(t *testing.T) {
	f, link := start(t)
	id, err := link.Enroll(context.Background(), "ABCDE-FGHJK-MNPQR-STVWX", "edge-1", "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if id.AgentID != f.agentID || id.OrganizationID != "org-1" || id.SiteID != "site-1" || id.EnvironmentID != "env-1" || id.Hostname != "shop.example.com" || id.NotAfter.Before(time.Now().Add(29*24*time.Hour)) {
		t.Fatalf("unexpected identity: %+v", id)
	}
	sent := f.bodies[0]
	if strings.Contains(sent, "PRIVATE KEY") || !strings.Contains(sent, "CERTIFICATE REQUEST") || !strings.Contains(sent, "ABCDE-FGHJK-MNPQR-STVWX") || !strings.Contains(sent, `"name":"edge-1"`) || !strings.Contains(sent, `"version":"1.2.3"`) || f.peers[0] != "" {
		t.Fatalf("unexpected enrollment request: %s (peer %q)", sent, f.peers[0])
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := id.Save(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tls.key", "tls.crt", "agent.json"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("unexpected mode for %s: %v %v", name, info, err)
		}
	}
	meta, _ := os.ReadFile(filepath.Join(dir, "agent.json"))
	if strings.Contains(string(meta), "PRIVATE") || strings.Contains(string(meta), "BEGIN") {
		t.Fatalf("identity record carries a key: %s", meta)
	}
	loaded, err := Load(dir)
	if err != nil || loaded.AgentID != id.AgentID || loaded.SiteID != id.SiteID || !loaded.NotAfter.Equal(id.NotAfter) || string(loaded.KeyPEM) != string(id.KeyPEM) {
		t.Fatalf("identity read from disk: %+v %v", loaded, err)
	}
	os.WriteFile(filepath.Join(dir, "agent.json"), []byte(`{"agent_id":"other"}`), 0o600)
	if _, err := Load(dir); err == nil {
		t.Fatal("record that does not match the certificate was accepted")
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("an identity was read from an empty directory")
	}
}

func TestEnrollRejectsRefusalAndMismatchedCertificates(t *testing.T) {
	f, link := start(t)
	f.status = http.StatusForbidden
	_, err := link.Enroll(context.Background(), "ALREADY-USED", "edge-1", "1.0.0")
	var rejected *Rejected
	if !errors.As(err, &rejected) || rejected.Status != 403 || rejected.Code != "ENROLLMENT_REJECTED" {
		t.Fatalf("unexpected rejection error: %v", err)
	}
	f.status, f.foreign = 0, true
	if _, err := link.Enroll(context.Background(), "CODE", "edge-1", "1.0.0"); err == nil {
		t.Fatal("certificate issued for another key was accepted")
	}
}

func TestRenewAuthenticatesWithCurrentCertificateAndKeepsAgent(t *testing.T) {
	f, link := start(t)
	id, err := link.Enroll(context.Background(), "CODE", "edge-1", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	next, err := link.Renew(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if next.AgentID != id.AgentID || string(next.KeyPEM) == string(id.KeyPEM) || string(next.CertPEM) == string(id.CertPEM) || f.peers[1] != id.AgentID || strings.Contains(f.bodies[1], "PRIVATE KEY") {
		t.Fatalf("unexpected renewal: peer %q", f.peers[1])
	}
	f.override = "11111111-2222-4333-8444-555555555555"
	if _, err := link.Renew(context.Background(), next); err == nil {
		t.Fatal("certificate issued for another agent was accepted")
	}
	beat, err := link.Heartbeat(context.Background(), next, "1.0.1", "rev-7", "ok")
	if err != nil || beat.RenewAfter.IsZero() || !beat.CertificateNotAfter.After(beat.RenewAfter) {
		t.Fatalf("heartbeat: %+v %v", beat, err)
	}
	last := f.bodies[len(f.bodies)-1]
	if !strings.Contains(last, `"version":"1.0.1"`) || !strings.Contains(last, `"policy_version":"rev-7"`) || !strings.Contains(last, `"health":"ok"`) || f.peers[len(f.peers)-1] != next.AgentID {
		t.Fatalf("heartbeat request: %s", last)
	}
}

func TestLinkRefusesUntrustedOrMisnamedServer(t *testing.T) {
	_, link := start(t)
	wrongName := link
	wrongName.ServerName = "other"
	if _, err := wrongName.Enroll(context.Background(), "CODE", "edge-1", "1.0.0"); err == nil {
		t.Fatal("server with a mismatched name was accepted")
	}
	other, _ := localpki.NewAuthority("foreign", time.Now())
	untrusted := link
	untrusted.Roots = x509.NewCertPool()
	untrusted.Roots.AddCert(other.Cert)
	if _, err := untrusted.Enroll(context.Background(), "CODE", "edge-1", "1.0.0"); err == nil {
		t.Fatal("untrusted server was accepted")
	}
	missing := link
	missing.Roots = nil
	if _, err := missing.Enroll(context.Background(), "CODE", "edge-1", "1.0.0"); err == nil {
		t.Fatal("connection was established without a root certificate")
	}
}
