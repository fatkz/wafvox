package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"wafcore/internal/waf"
)

const (
	defaultTimeout = 10 * time.Second
	maxTimeout     = 30 * time.Second
	headerLimit    = 64 << 10
	dialAttempts   = 4
	idleTimeout    = 5 * time.Second
)

var (
	hostShape = regexp.MustCompile(`\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\z`)
	portShape = regexp.MustCompile(`\A[1-9][0-9]{0,4}\z`)

	special = prefixes(
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2002::/16", "fec0::/10",
	)
	metadata = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("169.254.170.2"),
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("fd00:ec2::254"),
		netip.MustParseAddr("fd00:ec2::23"),
	}
)

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Policy struct {
	Allow        []string
	AllowPrivate []netip.Prefix
	Timeout      time.Duration
	Roots        *x509.CertPool
	ClientCert   *tls.Certificate
	Resolver     Resolver
}

type guard struct {
	allow    map[string]struct{}
	private  []netip.Prefix
	timeout  time.Duration
	roots    *x509.CertPool
	resolver Resolver
	inner    *http.Transport
	dial     func(ctx context.Context, network, address string) (net.Conn, error)
}

func prefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}

func refuse(code string) error {
	return waf.Fail(waf.Rejected, code)
}

func Client(policy Policy) (*http.Client, error) {
	g, err := newGuard(policy)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: g.roots}
	if policy.ClientCert != nil {
		config.Certificates = []tls.Certificate{*policy.ClientCert}
	}
	return g.client(config), nil
}

func WithClientCertificate(client *http.Client, source func(ctx context.Context) (*tls.Certificate, error)) (*http.Client, error) {
	base := guardOf(client)
	if base == nil {
		return nil, errors.New("a client certificate can only be added to an egress-protected client")
	}
	if source == nil {
		return nil, errors.New("client certificate source is required")
	}
	g := &guard{allow: base.allow, private: base.private, timeout: base.timeout, roots: base.roots, resolver: base.resolver}
	config := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: g.roots}
	config.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		certificate, err := source(info.Context())
		if err != nil {
			return nil, err
		}
		if certificate == nil {
			return nil, waf.Fail(waf.Auth, "CLIENT_CERTIFICATE_MISSING")
		}
		return certificate, nil
	}
	return g.client(config), nil
}

func Covers(client *http.Client, raw string) (covered, guarded bool) {
	g := guardOf(client)
	if g == nil {
		return false, false
	}
	target, err := Check(raw)
	if err != nil {
		return false, true
	}
	_, err = g.check(target)
	return err == nil, true
}

func Check(raw string) (*url.URL, error) {
	if !strings.HasPrefix(raw, "https://") {
		return nil, refuse("EGRESS_SCHEME_FORBIDDEN")
	}
	for i := range len(raw) {
		if c := raw[i]; c <= 0x20 || c == 0x7f || c == '\\' || c == '#' {
			return nil, refuse("EGRESS_URL_FORBIDDEN")
		}
	}
	target, err := url.Parse(raw)
	if err != nil {
		return nil, refuse("EGRESS_URL_FORBIDDEN")
	}
	if _, _, err := inspect(target); err != nil {
		return nil, err
	}
	return target, nil
}

func guardOf(client *http.Client) *guard {
	if client == nil {
		return nil
	}
	g, _ := client.Transport.(*guard)
	return g
}

func newGuard(policy Policy) (*guard, error) {
	g := &guard{allow: map[string]struct{}{}, timeout: policy.Timeout, roots: policy.Roots, resolver: policy.Resolver}
	if g.timeout == 0 {
		g.timeout = defaultTimeout
	}
	if g.timeout < 0 || g.timeout > maxTimeout {
		return nil, errors.New("egress timeout must be between 0 and 30 seconds")
	}
	if g.resolver == nil {
		g.resolver = net.DefaultResolver
	}
	for _, entry := range policy.Allow {
		key, err := allowEntry(entry)
		if err != nil {
			return nil, errors.New("egress allowlist contains an invalid target; only domain or domain:port may be written")
		}
		g.allow[key] = struct{}{}
	}
	for _, prefix := range policy.AllowPrivate {
		if !prefix.IsValid() || prefix.Bits() == 0 || prefix.Addr().Zone() != "" {
			return nil, errors.New("allowed private network definition is invalid")
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, errors.New("allowed private network definition is invalid")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		g.private = append(g.private, prefix.Masked())
	}
	return g, nil
}

func allowEntry(entry string) (string, error) {
	host, port := entry, "443"
	if literal, err := netip.ParseAddr(entry); err == nil {
		host = literal.String()
		if host != entry {
			return "", errors.New("address is not in canonical form")
		}
	} else if strings.HasPrefix(entry, "[") && strings.HasSuffix(entry, "]") {
		host = entry[1 : len(entry)-1]
	} else if strings.Contains(entry, ":") {
		var err error
		if host, port, err = net.SplitHostPort(entry); err != nil {
			return "", err
		}
	}
	if _, err := hostname(host); err != nil {
		return "", err
	}
	if !validPort(port) {
		return "", errors.New("port is invalid")
	}
	return net.JoinHostPort(host, port), nil
}

func validPort(port string) bool {
	if !portShape.MatchString(port) {
		return false
	}
	number, err := strconv.Atoi(port)
	return err == nil && number <= 65535
}

func numeric(label string) bool {
	if label == "" {
		return false
	}
	if len(label) >= 2 && label[0] == '0' && (label[1] == 'x' || label[1] == 'X') {
		return true
	}
	for i := range len(label) {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

func hostname(host string) (netip.Addr, error) {
	if host == "" || len(host) > 253 {
		return netip.Addr{}, refuse("EGRESS_HOST_AMBIGUOUS")
	}
	if literal, err := netip.ParseAddr(host); err == nil {
		if literal.Zone() != "" || literal.String() != host {
			return netip.Addr{}, refuse("EGRESS_HOST_AMBIGUOUS")
		}
		return literal, nil
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	if numeric(labels[len(labels)-1]) || !hostShape.MatchString(host) {
		return netip.Addr{}, refuse("EGRESS_HOST_AMBIGUOUS")
	}
	return netip.Addr{}, nil
}

func unsafe(value string) bool {
	for i := range len(value) {
		if c := value[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return true
		}
	}
	return false
}

func inspect(target *url.URL) (host, port string, err error) {
	if target == nil {
		return "", "", refuse("EGRESS_URL_FORBIDDEN")
	}
	if target.Scheme != "https" {
		return "", "", refuse("EGRESS_SCHEME_FORBIDDEN")
	}
	if target.User != nil || target.Opaque != "" || target.Fragment != "" || target.RawFragment != "" {
		return "", "", refuse("EGRESS_URL_FORBIDDEN")
	}
	if unsafe(target.Path) || unsafe(target.RawPath) || unsafe(target.RawQuery) || strings.ContainsAny(target.RawQuery, " #") {
		return "", "", refuse("EGRESS_URL_FORBIDDEN")
	}
	authority := target.Host
	if unsafe(authority) || strings.ContainsAny(authority, " @/?#%") {
		return "", "", refuse("EGRESS_HOST_AMBIGUOUS")
	}
	host, port = authority, "443"
	switch {
	case strings.HasPrefix(authority, "["):
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return "", "", refuse("EGRESS_HOST_AMBIGUOUS")
		}
		host = authority[1:end]
		rest := authority[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", "", refuse("EGRESS_HOST_AMBIGUOUS")
			}
			port = rest[1:]
		}
		if literal, err := netip.ParseAddr(host); err != nil || !literal.Is6() {
			return "", "", refuse("EGRESS_HOST_AMBIGUOUS")
		}
	case strings.Count(authority, ":") == 1:
		host, port, _ = strings.Cut(authority, ":")
		fallthrough
	default:
		if strings.Contains(host, ":") {
			return "", "", refuse("EGRESS_HOST_AMBIGUOUS")
		}
	}
	if !validPort(port) {
		return "", "", refuse("EGRESS_HOST_AMBIGUOUS")
	}
	if _, err := hostname(host); err != nil {
		return "", "", err
	}
	return host, port, nil
}

func (g *guard) check(target *url.URL) (string, error) {
	host, port, err := inspect(target)
	if err != nil {
		return "", err
	}
	key := net.JoinHostPort(host, port)
	if _, ok := g.allow[key]; !ok {
		return "", refuse("EGRESS_HOST_NOT_ALLOWED")
	}
	return key, nil
}

func (g *guard) client(config *tls.Config) *http.Client {
	handshake := g.timeout
	if handshake > 5*time.Second {
		handshake = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: handshake, KeepAlive: 30 * time.Second, Control: g.control}
	g.dial = dialer.DialContext
	g.inner = &http.Transport{
		Proxy:                  nil,
		DialContext:            g.connect,
		TLSClientConfig:        config,
		TLSHandshakeTimeout:    handshake,
		ResponseHeaderTimeout:  g.timeout,
		ExpectContinueTimeout:  time.Second,
		IdleConnTimeout:        idleTimeout,
		MaxIdleConns:           16,
		MaxIdleConnsPerHost:    2,
		MaxConnsPerHost:        8,
		MaxResponseHeaderBytes: headerLimit,
		DisableCompression:     true,
	}
	return &http.Client{
		Transport: g,
		Timeout:   g.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	err := g.admit(req)
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	return g.inner.RoundTrip(req)
}

func (g *guard) admit(req *http.Request) error {
	if _, err := g.check(req.URL); err != nil {
		return err
	}
	if req.Host != "" && req.Host != req.URL.Host {
		return refuse("EGRESS_HOST_HEADER_FORBIDDEN")
	}
	return nil
}

func (g *guard) CloseIdleConnections() {
	g.inner.CloseIdleConnections()
}

func (g *guard) permitted(address netip.Addr) bool {
	if !address.IsValid() || address.Zone() != "" {
		return false
	}
	address = address.Unmap()
	for _, known := range metadata {
		if address == known {
			for _, prefix := range g.private {
				if prefix.IsSingleIP() && prefix.Addr() == address {
					return true
				}
			}
			return false
		}
	}
	restricted := address.IsUnspecified() || address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || address.IsInterfaceLocalMulticast() || address.IsMulticast()
	for _, prefix := range special {
		restricted = restricted || prefix.Contains(address)
	}
	if !restricted {
		return true
	}
	for _, prefix := range g.private {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (g *guard) control(network, address string, conn syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil || !g.permitted(target.Addr()) {
		return refuse("EGRESS_ADDRESS_FORBIDDEN")
	}
	return nil
}

func (g *guard) connect(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, refuse("EGRESS_HOST_AMBIGUOUS")
	}
	if _, ok := g.allow[net.JoinHostPort(host, port)]; !ok {
		return nil, refuse("EGRESS_HOST_NOT_ALLOWED")
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return nil, refuse("EGRESS_HOST_AMBIGUOUS")
	}
	var answers []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		answers = []netip.Addr{literal}
	} else {
		answers, err = g.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(answers) == 0 {
			return nil, waf.Fail(waf.Temporary, "EGRESS_DNS_FAILED")
		}
	}
	checked := make([]netip.Addr, 0, len(answers))
	for _, answer := range answers {
		if !g.permitted(answer) {
			return nil, refuse("EGRESS_ADDRESS_FORBIDDEN")
		}
		checked = append(checked, answer.Unmap())
	}
	if len(checked) > dialAttempts {
		checked = checked[:dialAttempts]
	}
	for _, candidate := range checked {
		conn, err := g.dial(ctx, "tcp", netip.AddrPortFrom(candidate, uint16(number)).String())
		if err == nil {
			return conn, nil
		}
		var refusal *waf.Error
		if errors.As(err, &refusal) {
			return nil, refusal
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, waf.Fail(waf.Temporary, "EGRESS_CONNECT_FAILED")
}
