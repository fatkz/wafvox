package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wafcore/internal/policy"
)

type testAuthority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newAuthority(t testing.TB, name string) *testAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testAuthority{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (a *testAuthority) leaf(t testing.TB, name string, client bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if client {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		template.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})
}

func (a *testAuthority) server(t testing.TB, name string, clients *testAuthority) *httptest.Server {
	t.Helper()
	certPEM, keyPEM := a.leaf(t, name, false)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presented := "none"
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			presented = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		io.WriteString(w, "application answered, client certificate "+presented)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	if clients != nil {
		pool := x509.NewCertPool()
		pool.AddCert(clients.cert)
		server.TLS.ClientCAs, server.TLS.ClientAuth = pool, tls.VerifyClientCertIfGiven
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func installationSecrets(t testing.TB, root *testAuthority) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "origin"), 0o700); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := root.leaf(t, "agent", true)
	for name, data := range map[string][]byte{"ca.crt": root.pem, "tls.crt": certPEM, "tls.key": keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, "origin", name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func settings(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func portOf(t testing.TB, server *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func fetch(t testing.TB, link *originLink) (string, error) {
	t.Helper()
	client := &http.Client{Transport: link.transport, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	answer, err := client.Get(link.target.String())
	if err != nil {
		return "", err
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	return string(body), err
}

func TestOriginSettingsRefuseAmbiguousAndUnsafeCombinations(t *testing.T) {
	root := newAuthority(t, "installation root")
	dir := installationSecrets(t, root)
	file := filepath.Join(t.TempDir(), "own-ca.crt")
	if err := os.WriteFile(file, newAuthority(t, "own root").pem, 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty.crt")
	if err := os.WriteFile(empty, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		url    string
		server string
		env    map[string]string
		want   string
	}{
		{"http without the explicit choice", "http://10.0.4.7:8080", "", nil, "AGENT_ORIGIN_TRUST=plain"},
		{"http with the installation root", "http://10.0.4.7:8080", "", map[string]string{"AGENT_ORIGIN_TRUST": "installation"}, "AGENT_ORIGIN_TRUST=plain"},
		{"http with system roots", "http://10.0.4.7:8080", "", map[string]string{"AGENT_ORIGIN_TRUST": "system"}, "AGENT_ORIGIN_TRUST=plain"},
		{"https with plain", "https://app.internal:8443", "", map[string]string{"AGENT_ORIGIN_TRUST": "plain"}, "http://"},
		{"plain with a server name", "http://10.0.4.7:8080", "app.internal", map[string]string{"AGENT_ORIGIN_TRUST": "plain"}, "AGENT_ORIGIN_SERVER_NAME"},
		{"plain with a certificate authority file", "http://10.0.4.7:8080", "", map[string]string{"AGENT_ORIGIN_TRUST": "plain", "AGENT_ORIGIN_CA_FILE": file}, "AGENT_ORIGIN_CA_FILE"},
		{"own authority without a file", "https://app.internal:8443", "", map[string]string{"AGENT_ORIGIN_TRUST": "ca"}, "AGENT_ORIGIN_CA_FILE"},
		{"own authority with a relative file", "https://app.internal:8443", "", map[string]string{"AGENT_ORIGIN_TRUST": "ca", "AGENT_ORIGIN_CA_FILE": "own-ca.crt"}, "absolute"},
		{"own authority with an unreadable file", "https://app.internal:8443", "", map[string]string{"AGENT_ORIGIN_TRUST": "ca", "AGENT_ORIGIN_CA_FILE": filepath.Join(t.TempDir(), "missing.crt")}, "AGENT_ORIGIN_CA_FILE"},
		{"own authority with a file without certificates", "https://app.internal:8443", "", map[string]string{"AGENT_ORIGIN_TRUST": "ca", "AGENT_ORIGIN_CA_FILE": empty}, "AGENT_ORIGIN_CA_FILE"},
		{"file with the installation root", "https://app.internal:8443", "", map[string]string{"AGENT_ORIGIN_CA_FILE": file}, "AGENT_ORIGIN_TRUST=ca"},
		{"file with system roots", "https://app.internal:8443", "", map[string]string{"AGENT_ORIGIN_TRUST": "system", "AGENT_ORIGIN_CA_FILE": file}, "AGENT_ORIGIN_TRUST=ca"},
		{"unknown choice", "https://app.internal:8443", "", map[string]string{"AGENT_ORIGIN_TRUST": "none"}, "AGENT_ORIGIN_TRUST"},
		{"skip verification", "https://app.internal:8443", "", map[string]string{"AGENT_ORIGIN_TRUST": "insecure"}, "AGENT_ORIGIN_TRUST"},
		{"other scheme", "ftp://app.internal", "", nil, "AGENT_ORIGIN_URL"},
		{"credentials in the address", "https://user:pw@app.internal", "", nil, "AGENT_ORIGIN_URL"},
		{"path in the address", "https://app.internal/api", "", nil, "AGENT_ORIGIN_URL"},
		{"query in the address", "https://app.internal?x=1", "", nil, "AGENT_ORIGIN_URL"},
		{"no host", "https://", "", nil, "AGENT_ORIGIN_URL"},
		{"empty", "", "", nil, "AGENT_ORIGIN_URL"},
	}
	for _, tc := range cases {
		link, err := originFor(settings(tc.env), policy.Origin{URL: tc.url, ServerName: tc.server}, dir)
		if err == nil || link != nil {
			t.Fatalf("%s: the agent would start with %s and %v", tc.name, tc.url, tc.env)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: the start-up error does not name %s: %v", tc.name, tc.want, err)
		}
	}
}

func TestOriginDefaultIsTheInstallationRootWithTheAgentCertificate(t *testing.T) {
	root := newAuthority(t, "installation root")
	dir := installationSecrets(t, root)
	server := root.server(t, "app.internal", root)
	for _, env := range []map[string]string{nil, {"AGENT_ORIGIN_TRUST": "installation"}} {
		link, err := originFor(settings(env), policy.Origin{URL: "https://127.0.0.1:" + portOf(t, server), ServerName: "app.internal"}, dir)
		if err != nil {
			t.Fatal(err)
		}
		body, err := fetch(t, link)
		if err != nil || body != "application answered, client certificate agent" {
			t.Fatalf("default origin connection with %v: %q %v", env, body, err)
		}
	}
	foreign := newAuthority(t, "another root").server(t, "app.internal", nil)
	link, err := originFor(settings(nil), policy.Origin{URL: "https://127.0.0.1:" + portOf(t, foreign), ServerName: "app.internal"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := fetch(t, link); err == nil {
		t.Fatalf("the default accepted an application certificate of another authority: %q", body)
	}
}

func TestOriginWithTheOperatorsOwnAuthority(t *testing.T) {
	installation := newAuthority(t, "installation root")
	dir := installationSecrets(t, installation)
	own := newAuthority(t, "own root")
	file := filepath.Join(t.TempDir(), "own-ca.crt")
	if err := os.WriteFile(file, own.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	server := own.server(t, "app.internal", installation)
	env := map[string]string{"AGENT_ORIGIN_TRUST": "ca", "AGENT_ORIGIN_CA_FILE": file}
	link, err := originFor(settings(env), policy.Origin{URL: "https://127.0.0.1:" + portOf(t, server), ServerName: "app.internal"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	body, err := fetch(t, link)
	if err != nil || body != "application answered, client certificate none" {
		t.Fatalf("origin with the operator's authority: %q %v", body, err)
	}
	wrongName, err := originFor(settings(env), policy.Origin{URL: "https://127.0.0.1:" + portOf(t, server), ServerName: "other.internal"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := fetch(t, wrongName); err == nil {
		t.Fatalf("a certificate for another name was accepted: %q", body)
	}
	trusted := installation.server(t, "app.internal", nil)
	link, err = originFor(settings(env), policy.Origin{URL: "https://127.0.0.1:" + portOf(t, trusted), ServerName: "app.internal"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := fetch(t, link); err == nil {
		t.Fatalf("with an own authority the installation root must no longer be accepted: %q", body)
	}
}

func TestOriginOverPlainHTTPOnlyOnPrivateAddresses(t *testing.T) {
	dir := installationSecrets(t, newAuthority(t, "installation root"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "plain application answered")
	}))
	t.Cleanup(server.Close)
	env := map[string]string{"AGENT_ORIGIN_TRUST": "plain"}
	link, err := originFor(settings(env), policy.Origin{URL: server.URL}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if link.target.Scheme != "http" {
		t.Fatalf("target scheme %q", link.target.Scheme)
	}
	body, err := fetch(t, link)
	if err != nil || body != "plain application answered" {
		t.Fatalf("plain origin on a loopback address: %q %v", body, err)
	}
	for _, public := range []string{"http://203.0.113.10:8080", "http://[2001:db8::10]:8080", "http://169.254.169.254"} {
		link, err := originFor(settings(env), policy.Origin{URL: public}, dir)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		_, err = fetch(t, link)
		if err == nil || !strings.Contains(err.Error(), "private address") {
			t.Fatalf("plain http to %s was not refused before connecting: %v", public, err)
		}
		if time.Since(started) > 2*time.Second {
			t.Fatalf("the refusal of %s waited for the network", public)
		}
	}
}

func TestOriginWithSystemRootsRefusesAnUnknownAuthority(t *testing.T) {
	installation := newAuthority(t, "installation root")
	dir := installationSecrets(t, installation)
	server := installation.server(t, "app.internal", installation)
	link, err := originFor(settings(map[string]string{"AGENT_ORIGIN_TRUST": "system"}), policy.Origin{URL: "https://127.0.0.1:" + portOf(t, server), ServerName: "app.internal"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := fetch(t, link); err == nil {
		t.Fatalf("system roots accepted the installation root: %q", body)
	}
}

func TestOriginWithSystemRootsAcceptsAPubliclyTrustedCertificate(t *testing.T) {
	if os.Getenv("AGENT_ORIGIN_HELPER_URL") != "" {
		link, err := originFor(settings(map[string]string{"AGENT_ORIGIN_TRUST": "system"}), policy.Origin{URL: os.Getenv("AGENT_ORIGIN_HELPER_URL"), ServerName: "app.internal"}, os.Getenv("AGENT_ORIGIN_HELPER_DIR"))
		if err != nil {
			t.Fatal(err)
		}
		body, err := fetch(t, link)
		if err != nil || body != "application answered, client certificate none" {
			t.Fatalf("origin with system roots: %q %v", body, err)
		}
		return
	}
	installation := newAuthority(t, "installation root")
	public := newAuthority(t, "stand-in for a public root")
	server := public.server(t, "app.internal", installation)
	bundle := filepath.Join(t.TempDir(), "roots.crt")
	if err := os.WriteFile(bundle, public.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(os.Args[0], "-test.run=^TestOriginWithSystemRootsAcceptsAPubliclyTrustedCertificate$", "-test.v")
	helper.Env = append(os.Environ(), "SSL_CERT_FILE="+bundle, "SSL_CERT_DIR="+t.TempDir(), "AGENT_ORIGIN_HELPER_URL=https://127.0.0.1:"+portOf(t, server), "AGENT_ORIGIN_HELPER_DIR="+installationSecrets(t, installation))
	out, err := helper.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("the agent with system roots did not reach an application whose certificate chains to a root of the system store: %v\n%s", err, out)
	}
}
