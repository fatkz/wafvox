package probe

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	EntryInline  = "inline"
	EntryNginx   = "nginx"
	EntryApache  = "apache"
	EntryAdapter = "adapter"
	EntryProxy   = "proxy"

	MaxPath       = 512
	MaxCounterURL = 2048
)

var Entries = []string{EntryInline, EntryNginx, EntryApache, EntryAdapter, EntryProxy}

type Shot struct {
	Token string `json:"token"`
	Body  string `json:"body"`
}

type Order struct {
	TestID      string `json:"test_id"`
	Port        int    `json:"port"`
	Path        string `json:"path"`
	ContentType string `json:"content_type"`
	Allow       Shot   `json:"allow"`
	Refuse      Shot   `json:"refuse"`
	CounterURL  string `json:"counter_url"`
}

type Seen struct {
	Error         string   `json:"error"`
	Status        int      `json:"status"`
	Code          string   `json:"code"`
	RequestID     string   `json:"request_id"`
	Markers       []string `json:"markers"`
	CounterBefore *int64   `json:"counter_before"`
	CounterAfter  *int64   `json:"counter_after"`
}

type Report struct {
	Entry   string `json:"entry"`
	Dialed  string `json:"dialed"`
	Counter string `json:"counter"`
	Allow   Seen   `json:"allow"`
	Refuse  Seen   `json:"refuse"`
}

type Arrival struct {
	Token         string   `json:"token"`
	Entry         string   `json:"entry"`
	BodyIntact    bool     `json:"body_intact"`
	Applied       string   `json:"applied"`
	Action        string   `json:"action"`
	WouldAction   string   `json:"would_action"`
	ReasonCode    string   `json:"reason_code"`
	RuleID        string   `json:"rule_id"`
	RouteID       string   `json:"route_id"`
	Mode          string   `json:"mode"`
	PolicyVersion string   `json:"policy_version"`
	Status        int      `json:"status"`
	Forwarded     bool     `json:"forwarded"`
	RequestID     string   `json:"request_id"`
	Markers       []string `json:"markers"`
}

type Decision struct {
	Applied       string
	Action        string
	WouldAction   string
	ReasonCode    string
	RuleID        string
	RouteID       string
	Mode          string
	PolicyVersion string
	Forwarded     bool
}

func hostPort(value string) bool {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || strings.ContainsAny(host, "/@?#= ") {
		return false
	}
	number, err := strconv.Atoi(port)
	return err == nil && number >= 1 && number <= 65535
}

func ParseEntryAddress(text string) (string, map[string]string, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", nil, true
	}
	if !strings.Contains(text, "=") {
		return text, nil, hostPort(text)
	}
	entries := map[string]string{}
	for _, item := range strings.Split(text, ",") {
		entry, address, found := strings.Cut(strings.TrimSpace(item), "=")
		entry = strings.ToLower(strings.TrimSpace(entry))
		address = strings.TrimSpace(address)
		if !found || !hostPort(entry) || !hostPort(address) {
			return "", nil, false
		}
		if _, seen := entries[entry]; seen {
			return "", nil, false
		}
		entries[entry] = address
	}
	return "", entries, true
}

func ValidPort(port int) bool {
	return port == 443 || port >= 1024 && port <= 65535
}

func ValidPath(path string) bool {
	if path == "" || len(path) > MaxPath || path[0] != '/' || strings.HasPrefix(path, "//") {
		return false
	}
	for _, c := range path {
		if c <= ' ' || c == 0x7f || c == '\\' || c == '#' {
			return false
		}
	}
	parsed, err := url.ParseRequestURI(path)
	return err == nil && parsed.Host == "" && parsed.Scheme == ""
}

func ValidContentType(value string) bool {
	if value == "" || len(value) > 100 {
		return false
	}
	for _, c := range value {
		if c <= ' ' && c != ' ' || c == 0x7f || c > 0x7e {
			return false
		}
	}
	return strings.Contains(value, "/")
}

func CounterTarget(raw, originHost string) (*url.URL, bool) {
	if raw == "" || len(raw) > MaxCounterURL || originHost == "" {
		return nil, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" || parsed.Hostname() == "" {
		return nil, false
	}
	if !strings.EqualFold(parsed.Hostname(), originHost) {
		return nil, false
	}
	return parsed, true
}

func routePath(path string) string {
	plain, _, _ := strings.Cut(path, "?")
	return plain
}
