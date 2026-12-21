package entryconf

import (
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	KindNginx  = "nginx"
	KindApache = "apache"

	MaxAgents         = 16
	MaxTrustedProxies = 32
	MaxPathLength     = 255
	MaxHostLength     = 253
	MinBodyLimit      = 1 << 10
	MaxBodyLimit      = 1 << 30
	MaxConnectTimeout = 60
	MaxReadTimeout    = 3600
)

var Kinds = []string{KindNginx, KindApache}

type AgentAddress struct {
	AgentID string `json:"agent_id"`
	Address string `json:"address"`
}

type Settings struct {
	ListenAddress            string         `json:"listen_address"`
	ListenPort               int            `json:"listen_port"`
	Agents                   []AgentAddress `json:"agents"`
	AgentServerName          string         `json:"agent_server_name"`
	CertificateFile          string         `json:"certificate_file"`
	CertificateKeyFile       string         `json:"certificate_key_file"`
	AgentCAFile              string         `json:"agent_ca_file"`
	ClientCertificateFile    string         `json:"client_certificate_file"`
	ClientCertificateKeyFile string         `json:"client_certificate_key_file"`
	BodyLimitBytes           int64          `json:"body_limit_bytes"`
	ConnectTimeoutSeconds    int            `json:"connect_timeout_seconds"`
	ReadTimeoutSeconds       int            `json:"read_timeout_seconds"`
	TrustedProxies           []string       `json:"trusted_proxies"`
	StreamPaths              []StreamPath   `json:"stream_paths"`
	StreamTimeoutSeconds     int            `json:"stream_timeout_seconds"`
}

type FieldError struct {
	Field string
}

func (e *FieldError) Error() string {
	return "entry setting is not valid: " + e.Field
}

func invalid(field string) error {
	return &FieldError{Field: field}
}

var identifier = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ValidKind(kind string) bool {
	return kind == KindNginx || kind == KindApache
}

func digits(text string) bool {
	if text == "" {
		return false
	}
	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

func HostName(value string) (string, bool) {
	if len(value) == 0 || len(value) > MaxHostLength {
		return "", false
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	last := labels[len(labels)-1]
	if digits(last) || strings.HasPrefix(last, "0x") {
		return "", false
	}
	return value, true
}

func usable(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && !addr.IsUnspecified() && !addr.IsMulticast()
}

func port(text string) (int, bool) {
	if !digits(text) || len(text) > 5 || text[0] == '0' {
		return 0, false
	}
	value, err := strconv.Atoi(text)
	if err != nil || value < 1 || value > 65535 {
		return 0, false
	}
	return value, true
}

func agentAddress(value string) (string, bool) {
	if len(value) == 0 || len(value) > MaxHostLength+8 {
		return "", false
	}
	host, rawPort, err := net.SplitHostPort(value)
	if err != nil {
		return "", false
	}
	number, ok := port(rawPort)
	if !ok {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !usable(addr) {
			return "", false
		}
		return netip.AddrPortFrom(addr.Unmap(), uint16(number)).String(), true
	}
	if strings.ContainsAny(value, "[]") {
		return "", false
	}
	name, ok := HostName(host)
	if !ok {
		return "", false
	}
	return name + ":" + strconv.Itoa(number), true
}

func filePath(value string) (string, bool) {
	if len(value) < 2 || len(value) > MaxPathLength || value[0] != '/' || value[len(value)-1] == '/' {
		return "", false
	}
	for i := range len(value) {
		c := value[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' && c != '/' {
			return "", false
		}
	}
	for _, part := range strings.Split(value[1:], "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
	}
	return value, true
}

func trustedProxy(value string) (string, bool) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		addr := prefix.Addr()
		if addr.Zone() != "" || addr.Is4In6() || prefix.Bits() < 1 {
			return "", false
		}
		return prefix.Masked().String(), true
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || !usable(addr) || addr.Is4In6() {
		return "", false
	}
	return netip.PrefixFrom(addr, addr.BitLen()).String(), true
}

func Normalize(kind string, in Settings) (Settings, error) {
	if !ValidKind(kind) {
		return Settings{}, invalid("kind")
	}
	out := Settings{ListenPort: in.ListenPort, BodyLimitBytes: in.BodyLimitBytes, ConnectTimeoutSeconds: in.ConnectTimeoutSeconds, ReadTimeoutSeconds: in.ReadTimeoutSeconds}
	if in.ListenAddress != "" {
		addr, err := netip.ParseAddr(in.ListenAddress)
		if err != nil || addr.Zone() != "" || addr.IsMulticast() || addr.Is4In6() {
			return Settings{}, invalid("listen_address")
		}
		out.ListenAddress = addr.String()
	}
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		return Settings{}, invalid("listen_port")
	}
	if len(in.Agents) < 1 || len(in.Agents) > MaxAgents {
		return Settings{}, invalid("agents")
	}
	out.Agents = make([]AgentAddress, 0, len(in.Agents))
	for _, item := range in.Agents {
		address, ok := agentAddress(item.Address)
		if !ok || !identifier.MatchString(item.AgentID) {
			return Settings{}, invalid("agents")
		}
		if slices.ContainsFunc(out.Agents, func(seen AgentAddress) bool { return seen.AgentID == item.AgentID || seen.Address == address }) {
			return Settings{}, invalid("agents")
		}
		out.Agents = append(out.Agents, AgentAddress{AgentID: item.AgentID, Address: address})
	}
	paths := []struct {
		field string
		from  string
		into  *string
	}{
		{"certificate_file", in.CertificateFile, &out.CertificateFile},
		{"certificate_key_file", in.CertificateKeyFile, &out.CertificateKeyFile},
		{"agent_ca_file", in.AgentCAFile, &out.AgentCAFile},
		{"client_certificate_file", in.ClientCertificateFile, &out.ClientCertificateFile},
	}
	if kind == KindNginx {
		name, ok := HostName(in.AgentServerName)
		if !ok {
			return Settings{}, invalid("agent_server_name")
		}
		out.AgentServerName = name
		paths = append(paths, struct {
			field string
			from  string
			into  *string
		}{"client_certificate_key_file", in.ClientCertificateKeyFile, &out.ClientCertificateKeyFile})
	} else {
		if in.AgentServerName != "" {
			return Settings{}, invalid("agent_server_name")
		}
		if in.ClientCertificateKeyFile != "" {
			return Settings{}, invalid("client_certificate_key_file")
		}
	}
	for _, item := range paths {
		path, ok := filePath(item.from)
		if !ok {
			return Settings{}, invalid(item.field)
		}
		*item.into = path
	}
	if in.BodyLimitBytes < MinBodyLimit || in.BodyLimitBytes > MaxBodyLimit {
		return Settings{}, invalid("body_limit_bytes")
	}
	if in.ConnectTimeoutSeconds < 1 || in.ConnectTimeoutSeconds > MaxConnectTimeout {
		return Settings{}, invalid("connect_timeout_seconds")
	}
	if in.ReadTimeoutSeconds < 1 || in.ReadTimeoutSeconds > MaxReadTimeout {
		return Settings{}, invalid("read_timeout_seconds")
	}
	if len(in.TrustedProxies) > MaxTrustedProxies {
		return Settings{}, invalid("trusted_proxies")
	}
	out.TrustedProxies = make([]string, 0, len(in.TrustedProxies))
	for _, item := range in.TrustedProxies {
		prefix, ok := trustedProxy(item)
		if !ok || slices.Contains(out.TrustedProxies, prefix) {
			return Settings{}, invalid("trusted_proxies")
		}
		out.TrustedProxies = append(out.TrustedProxies, prefix)
	}
	streams, ok := normalizeStreams(in.StreamPaths)
	if !ok {
		return Settings{}, invalid("stream_paths")
	}
	out.StreamPaths = streams
	out.StreamTimeoutSeconds = in.StreamTimeoutSeconds
	if in.StreamTimeoutSeconds == 0 {
		out.StreamTimeoutSeconds = DefaultStreamTimeout
	}
	if out.StreamTimeoutSeconds < MinStreamTimeout || out.StreamTimeoutSeconds > MaxStreamTimeout {
		return Settings{}, invalid("stream_timeout_seconds")
	}
	return out, nil
}

func Defaults(kind string, agents []string) Settings {
	out := Settings{
		ListenPort:            443,
		Agents:                make([]AgentAddress, 0, len(agents)),
		CertificateFile:       "/etc/waf/entry/tls.crt",
		CertificateKeyFile:    "/etc/waf/entry/tls.key",
		AgentCAFile:           "/etc/waf/entry/agents-ca.crt",
		BodyLimitBytes:        1 << 20,
		ConnectTimeoutSeconds: 1,
		ReadTimeoutSeconds:    30,
		TrustedProxies:        []string{},
		StreamPaths:           []StreamPath{},
		StreamTimeoutSeconds:  DefaultStreamTimeout,
	}
	for _, id := range agents {
		if len(out.Agents) < MaxAgents {
			out.Agents = append(out.Agents, AgentAddress{AgentID: id})
		}
	}
	if kind == KindNginx {
		out.AgentServerName = "agent"
		out.ClientCertificateFile = "/etc/waf/entry/client.crt"
		out.ClientCertificateKeyFile = "/etc/waf/entry/client.key"
	} else {
		out.ClientCertificateFile = "/etc/waf/entry/client.pem"
	}
	return out
}
