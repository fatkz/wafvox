package tlsx

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"wafcore/internal/localpki"
)

func material(t *testing.T, ca *localpki.Authority, spec localpki.LeafSpec) string {
	t.Helper()
	leaf, err := ca.Issue(spec, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, data := range map[string][]byte{"tls.crt": leaf.CertPEM, "tls.key": leaf.KeyPEM, "ca.crt": ca.CertPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func attempt(t *testing.T, url string, cfg *tls.Config) (int, error) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
	resp, err := client.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

func TestMutualServerAcceptsOnlyListedIdentities(t *testing.T) {
	now := time.Now()
	ca, err := localpki.NewAuthority("Root", now)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := localpki.NewAuthority("Foreign", now)
	if err != nil {
		t.Fatal(err)
	}
	serverDir := material(t, ca, localpki.LeafSpec{CommonName: "shop", DNSNames: []string{"shop"}, Server: true})
	cfg, err := MutualServer(serverDir, []string{"agent"})
	if err != nil {
		t.Fatal(err)
	}
	reached := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()

	allowed, err := Client(material(t, ca, localpki.LeafSpec{CommonName: "agent", Client: true}), "shop", true)
	if err != nil {
		t.Fatal(err)
	}
	if status, err := attempt(t, srv.URL, allowed); err != nil || status != http.StatusNoContent {
		t.Fatalf("authorized identity was rejected: %d %v", status, err)
	}

	unlisted, _ := Client(material(t, ca, localpki.LeafSpec{CommonName: "other", Client: true}), "shop", true)
	anonymous, _ := Client(serverDir, "shop", false)
	stranger, _ := Client(material(t, foreign, localpki.LeafSpec{CommonName: "agent", Client: true}), "shop", true)
	stranger.RootCAs = allowed.RootCAs
	serverOnly, _ := Client(material(t, ca, localpki.LeafSpec{CommonName: "agent", Server: true}), "shop", true)
	for name, client := range map[string]*tls.Config{"unlisted": unlisted, "anonymous": anonymous, "foreign root": stranger, "server certificate": serverOnly} {
		if status, err := attempt(t, srv.URL, client); err == nil {
			t.Errorf("%s client was accepted: %d", name, status)
		}
	}
	if reached != 1 {
		t.Fatalf("%d requests reached the handler", reached)
	}
}

func TestClientRejectsServerWithWrongName(t *testing.T) {
	ca, err := localpki.NewAuthority("Root", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	serverDir := material(t, ca, localpki.LeafSpec{CommonName: "shop", DNSNames: []string{"shop"}, Server: true})
	cfg, err := Server(serverDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()
	wrong, _ := Client(serverDir, "other-name", false)
	if _, err := attempt(t, srv.URL, wrong); err == nil {
		t.Fatal("wrong server name was accepted")
	}
	right, _ := Client(serverDir, "shop", false)
	if _, err := attempt(t, srv.URL, right); err != nil {
		t.Fatalf("correct name was rejected: %v", err)
	}
}

func TestMissingMaterialFailsClosed(t *testing.T) {
	if _, err := Server(t.TempDir()); err == nil {
		t.Fatal("server config was built without a certificate")
	}
	if _, err := MutualServer(t.TempDir(), []string{"agent"}); err == nil {
		t.Fatal("mutual config was built without a certificate")
	}
	if _, err := Client(t.TempDir(), "shop", false); err == nil {
		t.Fatal("client config was built without a root")
	}
}

func TestOptionalMutualServerReportsVerifiedPeerName(t *testing.T) {
	now := time.Now()
	ca, err := localpki.NewAuthority("Root", now)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := localpki.NewAuthority("Foreign", now)
	if err != nil {
		t.Fatal(err)
	}
	serverDir := material(t, ca, localpki.LeafSpec{CommonName: "agent", DNSNames: []string{"agent"}, Server: true})
	cfg, err := OptionalMutualServer(serverDir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		names = append(names, PeerName(r.TLS))
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()
	anonymous, _ := Client(serverDir, "agent", false)
	known, _ := Client(material(t, ca, localpki.LeafSpec{CommonName: "adapter", Client: true}), "agent", true)
	for _, client := range []*tls.Config{anonymous, known} {
		if status, err := attempt(t, srv.URL, client); err != nil || status != http.StatusNoContent {
			t.Fatalf("connection was rejected: %d %v", status, err)
		}
	}
	stranger, _ := Client(material(t, foreign, localpki.LeafSpec{CommonName: "adapter", Client: true}), "agent", true)
	stranger.RootCAs = known.RootCAs
	attempt(t, srv.URL, stranger)
	if len(names) < 2 || names[0] != "" || names[1] != "adapter" {
		t.Fatalf("unexpected verified names: %q", names)
	}
	for _, name := range names[2:] {
		if name != "" {
			t.Fatalf("certificate from a foreign root gained an identity: %q", name)
		}
	}
	if PeerName(nil) != "" {
		t.Fatal("a name was returned without connection state")
	}
}
