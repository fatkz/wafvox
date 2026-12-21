package alerts

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type Refusal struct {
	Class string
}

func (r *Refusal) Error() string {
	return "target was refused: " + r.Class
}

func refuse(class string) error {
	return &Refusal{Class: class}
}

func RefusalClass(err error) string {
	var refusal *Refusal
	if errors.As(err, &refusal) {
		return refusal.Class
	}
	return ""
}

type Target struct {
	URL     *url.URL
	Host    string
	Port    uint16
	Addr    netip.Addr
	Allowed bool
}

type Guard struct {
	allow    map[string]bool
	resolver Resolver
}

var (
	hostShape   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	digitsShape = regexp.MustCompile(`^[0-9]+$`)

	metadataAddresses = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("169.254.170.2"), netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("192.0.0.192"), netip.MustParseAddr("fd00:ec2::254"),
	}
	sharedRange    = netip.MustParsePrefix("100.64.0.0/10")
	reservedRanges = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2001:db8::/32"),
	}
	compatibleRange = netip.MustParsePrefix("::/96")
	translatedRange = netip.MustParsePrefix("64:ff9b::/96")
	localTranslated = netip.MustParsePrefix("64:ff9b:1::/48")
	relayRange      = netip.MustParsePrefix("2002::/16")
	siteLocalRange  = netip.MustParsePrefix("fec0::/10")
	deniedSuffixes  = []string{".localhost", ".local", ".internal", ".home.arpa", ".lan", ".intranet"}
)

func Classify(addr netip.Addr) string {
	if !addr.IsValid() {
		return "invalid"
	}
	if addr.Zone() != "" {
		return "zone"
	}
	addr = addr.Unmap()
	for _, known := range metadataAddresses {
		if addr == known {
			return "metadata"
		}
	}
	switch {
	case addr.IsUnspecified():
		return "unspecified"
	case addr.IsLoopback():
		return "loopback"
	}
	if addr.Is6() {
		raw := addr.As16()
		switch {
		case compatibleRange.Contains(addr):
			if class := Classify(netip.AddrFrom4([4]byte(raw[12:]))); class != "" {
				return class
			}
			return "reserved"
		case translatedRange.Contains(addr):
			return Classify(netip.AddrFrom4([4]byte(raw[12:])))
		case localTranslated.Contains(addr):
			return "private"
		case relayRange.Contains(addr):
			if class := Classify(netip.AddrFrom4([4]byte(raw[2:6]))); class != "" {
				return class
			}
			return "reserved"
		case siteLocalRange.Contains(addr):
			return "private"
		}
	}
	switch {
	case addr.IsMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsLinkLocalMulticast():
		return "multicast"
	case addr.IsLinkLocalUnicast():
		return "link_local"
	case addr.IsPrivate():
		return "private"
	case sharedRange.Contains(addr):
		return "shared"
	}
	for _, block := range reservedRanges {
		if block.Contains(addr) {
			return "reserved"
		}
	}
	return ""
}

func NewGuard(allow []string, resolver Resolver) (*Guard, error) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	guard := &Guard{allow: map[string]bool{}, resolver: resolver}
	for _, entry := range allow {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		host, port, err := net.SplitHostPort(entry)
		number, portErr := strconv.Atoi(port)
		_, literal := netip.ParseAddr(host)
		if err != nil || portErr != nil || number < 1 || number > 65535 || host == "" || literal != nil && !hostShape.MatchString(host) {
			return nil, errors.New("allow-list entries must have the form host:port")
		}
		guard.allow[net.JoinHostPort(host, strconv.Itoa(number))] = true
	}
	return guard, nil
}

func (g *Guard) inspect(raw string) (Target, bool, error) {
	if raw == "" || len(raw) > MaxURLLength {
		return Target{}, false, refuse("syntax")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return Target{}, false, refuse("syntax")
	}
	if strings.ToLower(parsed.Scheme) != "https" {
		return Target{}, false, refuse("scheme")
	}
	if parsed.User != nil {
		return Target{}, false, refuse("userinfo")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if parsed.Opaque != "" || parsed.Fragment != "" || strings.Contains(raw, "#") || host == "" {
		return Target{}, false, refuse("syntax")
	}
	port := 443
	if text := parsed.Port(); text != "" {
		number, err := strconv.Atoi(text)
		if err != nil {
			return Target{}, false, refuse("syntax")
		}
		port = number
	}
	if port != 443 && (port < 1024 || port > 65535) {
		return Target{}, false, refuse("port")
	}
	parsed.Scheme, parsed.Host = "https", host
	if strings.Contains(host, ":") {
		parsed.Host = "[" + host + "]"
	}
	if port != 443 {
		parsed.Host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	target := Target{URL: parsed, Host: host, Port: uint16(port), Allowed: g.allow[net.JoinHostPort(host, strconv.Itoa(port))]}
	if addr, err := netip.ParseAddr(host); err == nil {
		target.Addr = addr.Unmap()
		if class := Classify(addr); class != "" && !target.Allowed {
			return Target{}, false, refuse(class)
		}
		return target, true, nil
	}
	labels := strings.Split(host, ".")
	if len(host) > 253 || !hostShape.MatchString(host) || digitsShape.MatchString(labels[len(labels)-1]) {
		return Target{}, false, refuse("syntax")
	}
	if target.Allowed {
		return target, false, nil
	}
	if len(labels) == 1 || host == "localhost" {
		return Target{}, false, refuse("name")
	}
	for _, suffix := range deniedSuffixes {
		if strings.HasSuffix(host, suffix) {
			return Target{}, false, refuse("name")
		}
	}
	return target, false, nil
}

func (g *Guard) Parse(raw string) (*url.URL, error) {
	target, _, err := g.inspect(raw)
	if err != nil {
		return nil, err
	}
	return target.URL, nil
}

func (g *Guard) Inspect(raw string) (Target, error) {
	target, _, err := g.inspect(raw)
	return target, err
}

func (t Target) Address() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(int(t.Port)))
}

func (g *Guard) Check(ctx context.Context, raw string) (Target, error) {
	target, literal, err := g.inspect(raw)
	if err != nil || literal {
		return target, err
	}
	found, err := g.resolver.LookupNetIP(ctx, "ip", target.Host)
	if err != nil || len(found) == 0 {
		return Target{}, refuse("unresolved")
	}
	for _, addr := range found {
		if class := Classify(addr); class != "" && !target.Allowed {
			return Target{}, refuse(class)
		}
	}
	target.Addr = found[0].Unmap()
	if !target.Addr.IsValid() || target.Addr.Zone() != "" {
		return Target{}, refuse("unresolved")
	}
	return target, nil
}
