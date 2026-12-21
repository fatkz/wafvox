package localpki

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func authority(t *testing.T, now time.Time) *Authority {
	t.Helper()
	ca, err := NewAuthority("Test Root", now)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestIssuedServerCertificateVerifiesAgainstAuthority(t *testing.T) {
	now := time.Now()
	ca := authority(t, now)
	leaf, err := ca.Issue(LeafSpec{CommonName: "shop", DNSNames: []string{"shop"}, IPs: []net.IP{net.ParseIP("127.0.0.1")}, Server: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "shop", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("server certificate did not verify: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "other", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("wrong name was accepted")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("server certificate was accepted as a client identity")
	}
}

func TestAuthorityCannotIssueIntermediate(t *testing.T) {
	ca := authority(t, time.Now())
	if !ca.Cert.IsCA || !ca.Cert.MaxPathLenZero || ca.Cert.MaxPathLen != 0 {
		t.Fatal("root certificate carries no path length limit")
	}
}

func TestSatisfiesDetectsChangeAndExpiry(t *testing.T) {
	now := time.Now()
	ca := authority(t, now)
	spec := LeafSpec{CommonName: "agent", Client: true}
	leaf, err := ca.Issue(spec, now)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Satisfies(leaf, spec, now) {
		t.Fatal("valid certificate was marked for reissue")
	}
	if ca.Satisfies(leaf, LeafSpec{CommonName: "agent", Client: true, DNSNames: []string{"agent"}}, now) {
		t.Fatal("name change was not detected")
	}
	if ca.Satisfies(leaf, LeafSpec{CommonName: "agent", Server: true}, now) {
		t.Fatal("usage change was not detected")
	}
	if ca.Satisfies(leaf, spec, now.Add(leafLifetime-renewBefore+time.Hour)) {
		t.Fatal("certificate close to expiry was not renewed")
	}
	other := authority(t, now)
	if other.Satisfies(leaf, spec, now) {
		t.Fatal("certificate from another root was accepted")
	}
	if ca.Satisfies(&Leaf{CertPEM: leaf.CertPEM, KeyPEM: []byte("broken")}, spec, now) {
		t.Fatal("malformed key was accepted")
	}
}

func TestLoadAuthorityRejectsMismatchedKey(t *testing.T) {
	now := time.Now()
	a := authority(t, now)
	b := authority(t, now)
	if _, err := LoadAuthority(a.CertPEM, b.KeyPEM); err == nil {
		t.Fatal("mismatched key was accepted")
	}
	if _, err := LoadAuthority(a.CertPEM, a.KeyPEM); err != nil {
		t.Fatal(err)
	}
}

func TestIssueRequiresUsage(t *testing.T) {
	ca := authority(t, time.Now())
	if _, err := ca.Issue(LeafSpec{CommonName: "x"}, time.Now()); err == nil {
		t.Fatal("certificate was issued without a usage")
	}
}
