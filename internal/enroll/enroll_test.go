package enroll_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"wafcore/internal/enroll"
	"wafcore/internal/localpki"
)

const agentID = "0b9f6c1e-52a4-4f0c-9d0e-2f6f1a3c7b11"

var start = time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)

func authority(t *testing.T) *localpki.Authority {
	t.Helper()
	ca, err := localpki.NewAuthority("Test Agent Authority", start)
	if err != nil {
		t.Fatalf("could not create authority: %v", err)
	}
	return ca
}

func issuer(t *testing.T, ca *localpki.Authority, ttl time.Duration) *enroll.Issuer {
	t.Helper()
	made, err := enroll.NewIssuer(ca, ttl)
	if err != nil {
		t.Fatalf("could not create issuer: %v", err)
	}
	return made
}

func request(t *testing.T, key crypto.Signer, template *x509.CertificateRequest) []byte {
	t.Helper()
	if template == nil {
		template = &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("could not create certificate request: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func leaf(t *testing.T, issued *enroll.Issued) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode(issued.CertPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatalf("certificate is not in PEM format: %q", issued.CertPEM)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("could not parse certificate: %v", err)
	}
	return cert
}

func TestIssuedCertificateVerifiesAsClientOnly(t *testing.T) {
	ca := authority(t)
	key := p256(t)
	issued, err := issuer(t, ca, 0).Issue(request(t, key, nil), agentID, start)
	if err != nil {
		t.Fatalf("could not issue certificate: %v", err)
	}
	cert := leaf(t, issued)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: start, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("was not verified for client usage: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: start, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("was verified for server usage")
	}
	chain := x509.NewCertPool()
	if !chain.AppendCertsFromPEM(issued.ChainPEM) {
		t.Fatal("chain could not be read as PEM")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: chain, CurrentTime: start, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("was not verified with the returned chain: %v", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("certificate does not carry the public key from the request")
	}
	if cert.Subject.CommonName != agentID || len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:waf:agent:"+agentID {
		t.Fatalf("identity fields: CN=%q URI=%v", cert.Subject.CommonName, cert.URIs)
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("usage fields: %v %v", cert.KeyUsage, cert.ExtKeyUsage)
	}
	if !cert.BasicConstraintsValid || cert.IsCA {
		t.Fatalf("basic constraints: valid=%v authority=%v", cert.BasicConstraintsValid, cert.IsCA)
	}
	if !issued.NotBefore.Equal(start.Add(-time.Minute)) || !issued.NotAfter.Equal(start.Add(30*24*time.Hour)) {
		t.Fatalf("validity range: %s – %s", issued.NotBefore, issued.NotAfter)
	}
	if !cert.NotBefore.Equal(issued.NotBefore) || !cert.NotAfter.Equal(issued.NotAfter) {
		t.Fatalf("reported range differs from the certificate: %s – %s", cert.NotBefore, cert.NotAfter)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(issued.Serial) {
		t.Fatalf("serial number format: %q", issued.Serial)
	}
	number, ok := new(big.Int).SetString(issued.Serial, 16)
	if !ok || number.Sign() <= 0 || number.Cmp(cert.SerialNumber) != 0 {
		t.Fatalf("serial number does not match the certificate: %q %s", issued.Serial, cert.SerialNumber.Text(16))
	}
	sum := sha256.Sum256(cert.Raw)
	if issued.Fingerprint != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint: %q", issued.Fingerprint)
	}
}

func TestRequestedIdentityAndExtensionsAreIgnored(t *testing.T) {
	ca := authority(t)
	constraints := pkix.Extension{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}
	usage := pkix.Extension{Id: []int{2, 5, 29, 37}, Value: []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}}
	other, err := url.Parse("urn:waf:agent:11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "admin.panel.example", Organization: []string{"Another Organization"}},
		DNSNames:        []string{"panel.example.com", "*.example.com"},
		IPAddresses:     []net.IP{net.ParseIP("10.0.0.1")},
		EmailAddresses:  []string{"root@example.com"},
		URIs:            []*url.URL{other},
		ExtraExtensions: []pkix.Extension{constraints, usage},
	}
	issued, err := issuer(t, ca, time.Hour).Issue(request(t, p256(t), template), agentID, start)
	if err != nil {
		t.Fatalf("could not issue certificate: %v", err)
	}
	cert := leaf(t, issued)
	if cert.Subject.CommonName != agentID || len(cert.Subject.Organization) != 0 {
		t.Fatalf("subject from the request was used: %s", cert.Subject)
	}
	if len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 {
		t.Fatalf("alternative names from the request were used: %v %v %v", cert.DNSNames, cert.IPAddresses, cert.EmailAddresses)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:waf:agent:"+agentID {
		t.Fatalf("URI from the request was used: %v", cert.URIs)
	}
	if cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Fatal("authority flag from the request was used")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("extended usage from the request was used: %v", cert.ExtKeyUsage)
	}
}

func TestAcceptedKeyTypes(t *testing.T) {
	ca := authority(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	strong, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"P-256": p256(t), "P-384": p384, "Ed25519": edwards, "RSA-3072": strong} {
		t.Run(name, func(t *testing.T) {
			issued, err := issuer(t, ca, time.Hour).Issue(request(t, key, nil), agentID, start)
			if err != nil {
				t.Fatalf("valid key was rejected: %v", err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(ca.Cert)
			if _, err := leaf(t, issued).Verify(x509.VerifyOptions{Roots: roots, CurrentTime: start, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
				t.Fatalf("certificate was not verified: %v", err)
			}
		})
	}
}

func TestInvalidRequestsAreRejected(t *testing.T) {
	ca := authority(t)
	good := request(t, p256(t), nil)
	block, _ := pem.Decode(good)
	tampered := append([]byte(nil), block.Bytes...)
	tampered[len(tampered)-5] ^= 0x01
	weak, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"empty":                     nil,
		"not PEM":                   []byte("certificate request"),
		"DER only":                  block.Bytes,
		"broken signature":          pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tampered}),
		"wrong PEM type":            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}),
		"old PEM type":              pem.EncodeToMemory(&pem.Block{Type: "NEW CERTIFICATE REQUEST", Bytes: block.Bytes}),
		"PEM header":                pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: block.Bytes}),
		"extra text at the end":     append(append([]byte(nil), good...), []byte("extra")...),
		"second request at the end": append(append([]byte(nil), good...), good...),
		"extra text at the start":   append([]byte("extra\n"), good...),
		"truncated body":            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: block.Bytes[:len(block.Bytes)/2]}),
		"weak RSA":                  request(t, weak, nil),
		"unsupported P-224":         request(t, p224, nil),
		"unsupported P-521":         request(t, p521, nil),
		"size exceeding the limit":  []byte("-----BEGIN CERTIFICATE REQUEST-----\n" + strings.Repeat("A", enroll.MaxCSRSize) + "\n-----END CERTIFICATE REQUEST-----\n"),
		"only spaces":               []byte(" \n\t "),
		"base64 without header":     []byte(strings.Repeat("QUJD", 40)),
	}
	made := issuer(t, ca, time.Hour)
	for name, csr := range cases {
		t.Run(name, func(t *testing.T) {
			issued, err := made.Issue(csr, agentID, start)
			if err == nil || issued != nil {
				t.Fatal("invalid request was accepted")
			}
			if !errors.Is(err, enroll.ErrCSR) {
				t.Fatalf("error was not marked as a request error: %v", err)
			}
		})
	}
	if _, err := made.Issue(append(append([]byte("\n  "), good...), []byte("\n\n")...), agentID, start); err != nil {
		t.Fatalf("was rejected because of surrounding whitespace: %v", err)
	}
}

func TestAgentIdentifierMustBeCanonical(t *testing.T) {
	made := issuer(t, authority(t), time.Hour)
	csr := request(t, p256(t), nil)
	for _, id := range []string{"", "agent", strings.ToUpper(agentID), agentID + "\n", agentID + ",CN=root", "../" + agentID} {
		if issued, err := made.Issue(csr, id, start); err == nil || issued != nil {
			t.Fatalf("invalid agent ID was accepted: %q", id)
		} else if errors.Is(err, enroll.ErrCSR) {
			t.Fatalf("identity error was marked as a request error: %q", id)
		}
	}
}

func TestSerialsAreUniqueAndPositive(t *testing.T) {
	made := issuer(t, authority(t), time.Hour)
	csr := request(t, p256(t), nil)
	seen := map[string]bool{}
	for range 200 {
		issued, err := made.Issue(csr, agentID, start)
		if err != nil {
			t.Fatalf("could not issue certificate: %v", err)
		}
		if seen[issued.Serial] {
			t.Fatalf("serial number was repeated: %s", issued.Serial)
		}
		seen[issued.Serial] = true
		if len(issued.Serial) != 32 || leaf(t, issued).SerialNumber.Sign() <= 0 {
			t.Fatalf("invalid serial number: %q", issued.Serial)
		}
	}
}

func TestLifetimeDefaultsAndClampsToAuthority(t *testing.T) {
	ca := authority(t)
	csr := request(t, p256(t), nil)
	short, err := issuer(t, ca, 6*time.Hour).Issue(csr, agentID, start)
	if err != nil {
		t.Fatal(err)
	}
	if !short.NotAfter.Equal(start.Add(6*time.Hour)) || !short.NotBefore.Equal(start.Add(-time.Minute)) {
		t.Fatalf("requested lifetime was not applied: %s – %s", short.NotBefore, short.NotAfter)
	}
	usual, err := issuer(t, ca, 0).Issue(csr, agentID, start)
	if err != nil {
		t.Fatal(err)
	}
	if !usual.NotAfter.Equal(start.Add(30 * 24 * time.Hour)) {
		t.Fatalf("default lifetime is not 30 days: %s", usual.NotAfter)
	}
	long, err := issuer(t, ca, 100*365*24*time.Hour).Issue(csr, agentID, start)
	if err != nil {
		t.Fatal(err)
	}
	if !long.NotAfter.Equal(ca.Cert.NotAfter) || !leaf(t, long).NotAfter.Equal(ca.Cert.NotAfter) {
		t.Fatalf("lifetime was not clamped to the authority's expiry: %s, authority %s", long.NotAfter, ca.Cert.NotAfter)
	}
	late := ca.Cert.NotAfter.Add(-10 * time.Minute)
	near, err := issuer(t, ca, 0).Issue(csr, agentID, late)
	if err != nil {
		t.Fatal(err)
	}
	if !near.NotAfter.Equal(ca.Cert.NotAfter) {
		t.Fatalf("certificate issued near expiry outlived the authority: %s", near.NotAfter)
	}
	if _, err := issuer(t, ca, 0).Issue(csr, agentID, ca.Cert.NotAfter.Add(time.Second)); err == nil {
		t.Fatal("certificate was issued with an expired authority")
	}
	if _, err := issuer(t, ca, 0).Issue(csr, agentID, ca.Cert.NotBefore.Add(-time.Hour)); err == nil {
		t.Fatal("certificate was issued with a not-yet-valid authority")
	}
}

func TestIssuerNeedsUsableAuthority(t *testing.T) {
	if _, err := enroll.NewIssuer(nil, time.Hour); err == nil {
		t.Fatal("issuer was created without an authority")
	}
	ca := authority(t)
	if _, err := enroll.NewIssuer(ca, -time.Second); err == nil {
		t.Fatal("negative lifetime was accepted")
	}
	other := authority(t)
	if _, err := enroll.NewIssuer(&localpki.Authority{Cert: ca.Cert, Key: other.Key}, time.Hour); err == nil {
		t.Fatal("mismatching key was accepted")
	}
	end, err := ca.Issue(localpki.LeafSpec{CommonName: "leaf", Client: true}, start)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(end.CertPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enroll.NewIssuer(&localpki.Authority{Cert: cert, Key: ca.Key}, time.Hour); err == nil {
		t.Fatal("non-authority certificate was accepted")
	}
}
