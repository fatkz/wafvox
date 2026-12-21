package review

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/control/alerts"
)

const (
	maxAddressLength   = 512
	outboundDial       = 5 * time.Second
	outboundHandshake  = 10 * time.Second
	outboundHeaderWait = 90 * time.Second
	outboundIdle       = 90 * time.Second
	addressCheckWait   = 5 * time.Second
)

type Outbound struct {
	guard *alerts.Guard
	roots *x509.CertPool
	dial  func(ctx context.Context, network, address string) (net.Conn, error)
}

func NewOutbound(allow []string, resolver alerts.Resolver, roots *x509.CertPool) (*Outbound, error) {
	guard, err := alerts.NewGuard(allow, resolver)
	if err != nil {
		return nil, err
	}
	return &Outbound{guard: guard, roots: roots}, nil
}

func refusedTarget(class string) error {
	return &ai.ProviderError{Kind: ai.ErrTargetRefused, Detail: class}
}

func (o *Outbound) Normalize(ctx context.Context, raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if len(text) > maxAddressLength || strings.ContainsAny(text, "?#") {
		return "", alertsRefusal("syntax")
	}
	checking, cancel := context.WithTimeout(ctx, addressCheckWait)
	defer cancel()
	target, err := o.guard.Check(checking, text)
	if err != nil {
		return "", err
	}
	address := *target.URL
	address.Path, address.RawPath = strings.TrimRight(address.Path, "/"), ""
	return address.String(), nil
}

func alertsRefusal(class string) error {
	return &alerts.Refusal{Class: class}
}

func (o *Outbound) dialContext(ctx context.Context, _, address string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(address); err != nil {
		return nil, refusedTarget("syntax")
	}
	target, err := o.guard.Check(ctx, "https://"+address+"/")
	if err != nil {
		class := alerts.RefusalClass(err)
		if class == "" {
			class = "unresolved"
		}
		return nil, refusedTarget(class)
	}
	pinned := netip.AddrPortFrom(target.Addr, target.Port).String()
	if o.dial != nil {
		return o.dial(ctx, "tcp", pinned)
	}
	dialer := &net.Dialer{Timeout: outboundDial, KeepAlive: 30 * time.Second, Control: func(_, connecting string, _ syscall.RawConn) error {
		if connecting != pinned {
			return errors.New("connection left the checked address")
		}
		return nil
	}}
	return dialer.DialContext(ctx, "tcp", pinned)
}

func (o *Outbound) Transport() *http.Transport {
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            o.dialContext,
		ForceAttemptHTTP2:      true,
		TLSClientConfig:        &tls.Config{RootCAs: o.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    outboundHandshake,
		ResponseHeaderTimeout:  outboundHeaderWait,
		ExpectContinueTimeout:  time.Second,
		IdleConnTimeout:        outboundIdle,
		MaxIdleConns:           16,
		MaxIdleConnsPerHost:    8,
		MaxConnsPerHost:        16,
		MaxResponseHeaderBytes: 64 << 10,
	}
}
