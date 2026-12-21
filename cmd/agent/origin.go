package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"wafcore/internal/policy"
	"wafcore/internal/tlsx"
)

const (
	trustInstallation = "installation"
	trustSystem       = "system"
	trustAuthority    = "ca"
	trustPlain        = "plain"
)

var errPlainPublic = errors.New("plain http is forwarded only to a private address; the origin resolved to a public one")

type originLink struct {
	target    *url.URL
	trust     string
	transport *http.Transport
}

func privateOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errPlainPublic
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return errPlainPublic
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsPrivate() || addr.IsLoopback() {
		return nil
	}
	return errPlainPublic
}

func originFor(getenv func(string) string, origin policy.Origin, secretsDir string) (*originLink, error) {
	trust := getenv("AGENT_ORIGIN_TRUST")
	if trust == "" {
		trust = trustInstallation
	}
	switch trust {
	case trustInstallation, trustSystem, trustAuthority, trustPlain:
	default:
		return nil, errors.New("AGENT_ORIGIN_TRUST must be installation, system, ca or plain; there is no setting that skips the verification of the application certificate")
	}
	target, err := url.Parse(origin.URL)
	if err != nil || (target.Scheme != "https" && target.Scheme != "http") || target.Host == "" || target.Hostname() == "" || target.User != nil ||
		target.Opaque != "" || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
		return nil, errors.New("origin address is invalid, AGENT_ORIGIN_URL must be an https base address, or an http base address together with AGENT_ORIGIN_TRUST=plain")
	}
	file := getenv("AGENT_ORIGIN_CA_FILE")
	if target.Scheme == "http" && trust != trustPlain {
		return nil, errors.New("AGENT_ORIGIN_URL is an http address; forwarding without TLS has to be chosen with AGENT_ORIGIN_TRUST=plain")
	}
	if target.Scheme == "https" && trust == trustPlain {
		return nil, errors.New("AGENT_ORIGIN_TRUST=plain needs an http:// address in AGENT_ORIGIN_URL; for an https application choose installation, system or ca")
	}
	if file != "" && trust != trustAuthority {
		return nil, errors.New("AGENT_ORIGIN_CA_FILE is set, which needs AGENT_ORIGIN_TRUST=ca")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   512,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
	}
	serverName := origin.ServerName
	if serverName == "" {
		serverName = target.Hostname()
	}
	switch trust {
	case trustPlain:
		if origin.ServerName != "" {
			return nil, errors.New("AGENT_ORIGIN_SERVER_NAME has no meaning with AGENT_ORIGIN_TRUST=plain, remove it")
		}
		dialer.Control = privateOnly
	case trustInstallation:
		config, err := tlsx.Client(filepath.Join(secretsDir, "origin"), serverName, true)
		if err != nil {
			return nil, err
		}
		transport.TLSClientConfig = config
	case trustSystem:
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			return nil, errors.New("AGENT_ORIGIN_TRUST=system: the root certificates of the system could not be read")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: serverName}
	case trustAuthority:
		if file == "" {
			return nil, errors.New("AGENT_ORIGIN_TRUST=ca needs AGENT_ORIGIN_CA_FILE, the PEM file of the authority that issued the application certificate")
		}
		if !filepath.IsAbs(file) {
			return nil, errors.New("AGENT_ORIGIN_CA_FILE must be an absolute path")
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, errors.New("AGENT_ORIGIN_CA_FILE could not be read")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("AGENT_ORIGIN_CA_FILE holds no PEM certificate")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: serverName}
	}
	transport.DialContext = dialer.DialContext
	return &originLink{target: target, trust: trust, transport: transport}, nil
}
