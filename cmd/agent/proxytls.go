package main

import (
	"crypto/tls"
	"errors"
	"path/filepath"

	"wafcore/internal/tlsx"
)

func proxyListenerTLS(secretsDir string, getenv func(string) string, proxies []string) (*tls.Config, error) {
	dir := getenv("AGENT_PROXY_CERT_DIR")
	switch dir {
	case "":
		dir = "gateway"
	case "gateway", "entry":
	default:
		return nil, errors.New("AGENT_PROXY_CERT_DIR must be gateway or entry")
	}
	return tlsx.MutualServer(filepath.Join(secretsDir, dir), proxies)
}
