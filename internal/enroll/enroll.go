package enroll

import (
	"bytes"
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
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"time"

	"wafcore/internal/localpki"
)

const (
	DefaultTTL = 30 * 24 * time.Hour
	MaxCSRSize = 16 << 10
	minRSABits = 3072
	maxRSABits = 8192
	backdate   = time.Minute
	pemType    = "CERTIFICATE REQUEST"
)

var ErrCSR = errors.New("invalid certificate request")

var agentPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var pemPrefix = []byte("-----BEGIN " + pemType + "-----")

type Issuer struct {
	ca  *localpki.Authority
	ttl time.Duration
}

type Issued struct {
	CertPEM     []byte
	ChainPEM    []byte
	Serial      string
	Fingerprint string
	NotBefore   time.Time
	NotAfter    time.Time
}

func NewIssuer(ca *localpki.Authority, ttl time.Duration) (*Issuer, error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, errors.New("certificate authority is required")
	}
	if !ca.Cert.IsCA || !ca.Cert.BasicConstraintsValid {
		return nil, errors.New("certificate authority is not allowed to sign")
	}
	if ca.Cert.KeyUsage != 0 && ca.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("certificate authority is not allowed to sign")
	}
	if !ca.Key.PublicKey.Equal(ca.Cert.PublicKey) {
		return nil, errors.New("certificate authority key does not match")
	}
	if ttl < 0 {
		return nil, errors.New("certificate lifetime cannot be negative")
	}
	if ttl == 0 {
		ttl = DefaultTTL
	}
	return &Issuer{ca: ca, ttl: ttl}, nil
}

func invalid(detail string) error {
	return fmt.Errorf("%w: %s", ErrCSR, detail)
}

func parse(csrPEM []byte) (*x509.CertificateRequest, error) {
	data := bytes.TrimSpace(csrPEM)
	if len(data) == 0 || len(data) > MaxCSRSize {
		return nil, invalid("size out of bounds")
	}
	if !bytes.HasPrefix(data, pemPrefix) {
		return nil, invalid("unexpected PEM type")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != pemType || len(block.Headers) != 0 {
		return nil, invalid("unexpected PEM type")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid("extra data after the PEM block")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, invalid("request could not be parsed")
	}
	if !signatureAllowed(request.SignatureAlgorithm) {
		return nil, invalid("unsupported signature algorithm")
	}
	if err := keyAllowed(request.PublicKey); err != nil {
		return nil, err
	}
	if err := request.CheckSignature(); err != nil {
		return nil, invalid("signature could not be verified")
	}
	return request, nil
}

func signatureAllowed(algorithm x509.SignatureAlgorithm) bool {
	switch algorithm {
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.PureEd25519,
		x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return true
	}
	return false
}

func keyAllowed(public any) error {
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() && key.Curve != elliptic.P384() {
			return invalid("unsupported curve")
		}
		return nil
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return invalid("invalid key size")
		}
		return nil
	case *rsa.PublicKey:
		if bits := key.N.BitLen(); bits < minRSABits || bits > maxRSABits {
			return invalid("RSA key must be at least 3072 bits")
		}
		return nil
	}
	return invalid("unsupported key type")
}

func serial() (*big.Int, string, error) {
	raw := make([]byte, 16)
	for range 8 {
		if _, err := rand.Read(raw); err != nil {
			return nil, "", err
		}
		number := new(big.Int).SetBytes(raw)
		if number.Sign() > 0 {
			return number, hex.EncodeToString(raw), nil
		}
	}
	return nil, "", errors.New("serial number could not be generated")
}

func (i *Issuer) Issue(csrPEM []byte, agentID string, now time.Time) (*Issued, error) {
	if !agentPattern.MatchString(agentID) {
		return nil, errors.New("invalid agent ID")
	}
	request, err := parse(csrPEM)
	if err != nil {
		return nil, err
	}
	now = now.UTC()
	notBefore := now.Add(-backdate).Truncate(time.Second)
	notAfter := now.Add(i.ttl).Truncate(time.Second)
	if notAfter.After(i.ca.Cert.NotAfter) {
		notAfter = i.ca.Cert.NotAfter
	}
	if now.Before(i.ca.Cert.NotBefore) || !notAfter.After(now) {
		return nil, errors.New("certificate authority is not valid at this time")
	}
	number, text, err := serial()
	if err != nil {
		return nil, err
	}
	identity, err := url.Parse("urn:waf:agent:" + agentID)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          number,
		Subject:               pkix.Name{CommonName: agentID},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{identity},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, i.ca.Cert, request.PublicKey, i.ca.Key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return &Issued{
		CertPEM:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		ChainPEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.ca.Cert.Raw}),
		Serial:      text,
		Fingerprint: hex.EncodeToString(sum[:]),
		NotBefore:   cert.NotBefore.UTC(),
		NotAfter:    cert.NotAfter.UTC(),
	}, nil
}
