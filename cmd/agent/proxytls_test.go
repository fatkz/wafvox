package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"wafcore/internal/localpki"
)

func writeListenerDir(t *testing.T, dir string, leaf *localpki.Leaf, clients *localpki.Authority) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"tls.crt": leaf.CertPEM, "tls.key": leaf.KeyPEM, "ca.crt": clients.CertPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func handshake(t *testing.T, server *tls.Config, client *tls.Config) error {
	t.Helper()
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	done := make(chan error, 1)
	go func() {
		conn := tls.Server(far, server)
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		done <- conn.Handshake()
	}()
	conn := tls.Client(near, client)
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	err := conn.Handshake()
	if err == nil {
		err = <-done
	}
	return err
}

func TestEntryServerListenerPresentsTheCertificateOfItsOwnAuthority(t *testing.T) {
	now := time.Now()
	root, err := localpki.NewAuthority("root", now)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := localpki.NewAuthority("entry", now)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := root.Issue(localpki.LeafSpec{CommonName: "gateway", DNSNames: []string{"agent", "agent2"}, Server: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := entry.Issue(localpki.LeafSpec{CommonName: "agent-entry", DNSNames: []string{"agent", "agent2"}, Server: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	apache, err := root.Issue(localpki.LeafSpec{CommonName: "apache", Client: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	secretsDir := t.TempDir()
	writeListenerDir(t, filepath.Join(secretsDir, "gateway"), gateway, root)
	writeListenerDir(t, filepath.Join(secretsDir, "entry"), listener, root)
	identity, err := tls.X509KeyPair(apache.CertPEM, apache.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	trusting := func(authority *localpki.Authority) *tls.Config {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(authority.CertPEM)
		return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "agent", Certificates: []tls.Certificate{identity}}
	}
	configured := func(value string) *tls.Config {
		t.Helper()
		cfg, err := proxyListenerTLS(secretsDir, func(key string) string {
			if key == "AGENT_PROXY_CERT_DIR" {
				return value
			}
			return ""
		}, []string{"nginx", "apache"})
		if err != nil {
			t.Fatalf("listener with %q was refused: %v", value, err)
		}
		return cfg
	}
	if err := handshake(t, configured("entry"), trusting(entry)); err != nil {
		t.Fatalf("an entry server that trusts only the entry authority could not reach the listener: %v", err)
	}
	if err := handshake(t, configured("entry"), trusting(root)); err == nil {
		t.Fatal("the entry listener presented a certificate of the installation root")
	}
	if err := handshake(t, configured(""), trusting(root)); err != nil {
		t.Fatalf("the default listener no longer presents the gateway certificate: %v", err)
	}
	if err := handshake(t, configured(""), trusting(entry)); err == nil {
		t.Fatal("the default listener changed its certificate")
	}
	for _, wrong := range []string{"../control", "origin", "/run/secrets/waf/entry", "Entry"} {
		if _, err := proxyListenerTLS(secretsDir, func(string) string { return wrong }, []string{"nginx"}); err == nil {
			t.Fatalf("AGENT_PROXY_CERT_DIR=%q was accepted", wrong)
		}
	}
}
