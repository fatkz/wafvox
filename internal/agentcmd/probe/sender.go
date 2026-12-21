package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	codeEntryUnknown     = "ENTRY_UNKNOWN"
	codeEntryUnresolved  = "ENTRY_UNRESOLVED"
	codeEntryTLS         = "ENTRY_TLS_FAILED"
	codeEntryTimeout     = "ENTRY_TIMEOUT"
	codeEntryUnreachable = "ENTRY_UNREACHABLE"
	codeCounterRefused   = "COUNTER_ADDRESS_REFUSED"
	codeCounterFailed    = "COUNTER_UNREADABLE"
	codeOrderInvalid     = "PAYLOAD_INVALID"

	counterRead     = "read"
	dialedResolved  = "resolved"
	dialedOverride  = "override"
	maxReply        = 8 << 10
	maxCounterReply = 64 << 10
)

var responseMarkers = []string{"Via", "Age", "X-Cache", "X-Cache-Status", "Cf-Cache-Status", "Cf-Ray", "X-Served-By", "X-Amz-Cf-Id", "X-Azure-Ref"}

var requestMarkers = []string{"Via", "Cdn-Loop", "Cf-Ray", "X-Amz-Cf-Id", "Fastly-Client-Ip", "True-Client-Ip", "X-Azure-Fdid"}

type Sender struct {
	Hostname        func() string
	Address         string
	Entries         map[string]string
	Roots           *x509.CertPool
	Origin          *url.URL
	OriginTransport http.RoundTripper
	Timeout         time.Duration
	CounterTimeout  time.Duration
}

func markers(header http.Header, names []string) []string {
	found := []string{}
	for _, name := range names {
		if header.Get(name) != "" {
			found = append(found, name)
		}
	}
	return found
}

func classify(err error) string {
	var dns *net.DNSError
	var verification *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	var timeout net.Error
	switch {
	case errors.As(err, &dns):
		return codeEntryUnresolved
	case errors.As(err, &verification), errors.As(err, &unknown), errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &record):
		return codeEntryTLS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return codeEntryTimeout
	}
	return codeEntryUnreachable
}

func (s *Sender) dial(entry string) string {
	if address, found := s.Entries[entry]; found {
		return address
	}
	return s.Address
}

func (s *Sender) client(hostname, override string) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.Roots, ServerName: hostname},
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			if override != "" {
				address = override
			}
			return dialer.DialContext(ctx, "tcp", address)
		},
		TLSHandshakeTimeout: 3 * time.Second,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (s *Sender) shoot(ctx context.Context, client *http.Client, target, contentType string, shot Shot) Seen {
	seen := Seen{Markers: []string{}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(shot.Body))
	if err != nil {
		seen.Error = codeOrderInvalid
		return seen
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set(Header, shot.Token)
	req.Header.Set("User-Agent", "connection-probe/1")
	resp, err := client.Do(req)
	if err != nil {
		seen.Error = classify(err)
		return seen
	}
	defer resp.Body.Close()
	seen.Status = resp.StatusCode
	seen.Markers = markers(resp.Header, responseMarkers)
	if id := resp.Header.Get("X-Request-Id"); len(id) <= 64 {
		seen.RequestID = id
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	var problem struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(data, &problem) == nil && len(problem.Code) <= 100 {
		seen.Code = problem.Code
	}
	return seen
}

func (s *Sender) count(ctx context.Context, target *url.URL, path string) (int64, bool) {
	timeout := s.CounterTimeout
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	client := &http.Client{Transport: s.OriginTransport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCounterReply+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(data) > maxCounterReply {
		return 0, false
	}
	text := strings.TrimSpace(string(data))
	if value, err := strconv.ParseInt(text, 10, 64); err == nil {
		return value, value >= 0
	}
	var doc struct {
		Total  *int64           `json:"total"`
		Routes map[string]int64 `json:"routes"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return 0, false
	}
	if doc.Routes != nil {
		return doc.Routes[http.MethodPost+" "+routePath(path)], true
	}
	if doc.Total != nil && *doc.Total >= 0 {
		return *doc.Total, true
	}
	return 0, false
}

func (s *Sender) Run(ctx context.Context, order Order) (Report, string) {
	out := Report{Dialed: dialedResolved, Allow: Seen{Markers: []string{}}, Refuse: Seen{Markers: []string{}}}
	if order.TestID == "" || !ValidPort(order.Port) || !ValidPath(order.Path) || !ValidContentType(order.ContentType) ||
		order.Allow.Token == "" || order.Refuse.Token == "" || len(order.Allow.Token) > MaxToken || len(order.Refuse.Token) > MaxToken ||
		order.Allow.Body == "" || order.Refuse.Body == "" || len(order.Allow.Body) > MaxBody || len(order.Refuse.Body) > MaxBody {
		return out, codeOrderInvalid
	}
	hostname := ""
	if s.Hostname != nil {
		hostname = strings.ToLower(strings.TrimSpace(s.Hostname()))
	}
	if hostname == "" || strings.ContainsAny(hostname, "/:@?#[] ") {
		return out, codeEntryUnknown
	}
	var counter *url.URL
	if order.CounterURL != "" {
		originHost := ""
		if s.Origin != nil {
			originHost = s.Origin.Hostname()
		}
		target, allowed := CounterTarget(order.CounterURL, originHost)
		if !allowed || s.OriginTransport == nil {
			return out, codeCounterRefused
		}
		counter = target
	}
	authority := hostname
	if order.Port != 443 {
		authority = net.JoinHostPort(hostname, strconv.Itoa(order.Port))
	}
	out.Entry = net.JoinHostPort(hostname, strconv.Itoa(order.Port))
	override := s.dial(out.Entry)
	if override != "" {
		out.Dialed = dialedOverride
	}
	target := "https://" + authority + order.Path
	client := s.client(hostname, override)
	defer client.CloseIdleConnections()
	read := func() *int64 {
		if counter == nil || out.Counter == codeCounterFailed {
			return nil
		}
		value, ok := s.count(ctx, counter, order.Path)
		if !ok {
			out.Counter = codeCounterFailed
			return nil
		}
		out.Counter = counterRead
		return &value
	}
	before := read()
	out.Allow = s.shoot(ctx, client, target, order.ContentType, order.Allow)
	middle := read()
	out.Allow.CounterBefore, out.Allow.CounterAfter = before, middle
	out.Refuse = s.shoot(ctx, client, target, order.ContentType, order.Refuse)
	after := read()
	out.Refuse.CounterBefore, out.Refuse.CounterAfter = middle, after
	if out.Counter == codeCounterFailed {
		out.Allow.CounterBefore, out.Allow.CounterAfter, out.Refuse.CounterBefore, out.Refuse.CounterAfter = nil, nil, nil, nil
	}
	return out, ""
}
