package tlsx

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"
)

func pool(dir string) (*x509.CertPool, error) {
	data, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, errors.New("root certificate could not be read")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("invalid root certificate")
	}
	return roots, nil
}

func pair(dir string) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return tls.Certificate{}, errors.New("certificate pair could not be read")
	}
	return cert, nil
}

func Server(dir string) (*tls.Config, error) {
	cert, err := pair(dir)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

func MutualServer(dir string, allowed []string) (*tls.Config, error) {
	cfg, err := Server(dir)
	if err != nil {
		return nil, err
	}
	roots, err := pool(dir)
	if err != nil {
		return nil, err
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.ClientCAs = roots
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.VerifyPeerCertificate = func(_ [][]byte, chains [][]*x509.Certificate) error {
		if len(chains) == 0 || len(chains[0]) == 0 {
			return errors.New("client certificate is missing")
		}
		if !slices.Contains(allowed, chains[0][0].Subject.CommonName) {
			return errors.New("client identity is not authorized")
		}
		return nil
	}
	return cfg, nil
}

func OptionalMutualServer(dir string) (*tls.Config, error) {
	cfg, err := Server(dir)
	if err != nil {
		return nil, err
	}
	roots, err := pool(dir)
	if err != nil {
		return nil, err
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.ClientCAs = roots
	cfg.ClientAuth = tls.VerifyClientCertIfGiven
	return cfg, nil
}

func PeerName(state *tls.ConnectionState) string {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return ""
	}
	return state.VerifiedChains[0][0].Subject.CommonName
}

func Client(dir, serverName string, withIdentity bool) (*tls.Config, error) {
	roots, err := pool(dir)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: serverName}
	if withIdentity {
		cert, err := pair(dir)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}
