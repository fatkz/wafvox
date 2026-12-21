package custom

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"sync/atomic"
	"time"

	"wafcore/internal/waf"
)

const (
	responseLimit = 1 << 20
	responseDepth = 32
)

var (
	remoteShape    = regexp.MustCompile(`\A[A-Za-z0-9_-]{1,80}\z`)
	actionShape    = regexp.MustCompile(`\A[A-Za-z0-9_-]{1,80}\z`)
	operationShape = regexp.MustCompile(`\A[A-Za-z0-9_.:-]{1,100}\z`)
)

type single struct {
	data []byte
}

func (s *single) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.data)
	s.data = s.data[n:]
	return n, nil
}

type reply struct {
	status   int
	retry    string
	body     []byte
	oversize bool
}

type wire struct {
	client  *http.Client
	timeout time.Duration
}

func (w wire) send(ctx context.Context, method, target string, headers map[string]string, payload []byte, sign func(ctx context.Context, req *http.Request) error) (reply, error) {
	ctx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	var wrote atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { wrote.Store(true) }})
	var body io.Reader
	if method != http.MethodGet {
		body = &single{data: payload}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return reply{}, waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	req.ContentLength = int64(len(payload))
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	if sign != nil {
		if err := sign(ctx, req); err != nil {
			return reply{}, plain(err, waf.Auth, "CREDENTIAL_UNAVAILABLE")
		}
	}
	lost := waf.Fail(waf.Unknown, "RESPONSE_LOST")
	if method == http.MethodGet {
		lost = waf.Fail(waf.Temporary, "READ_INTERRUPTED")
	}
	res, err := w.client.Do(req)
	if err != nil {
		var failure *waf.Error
		if errors.As(err, &failure) {
			return reply{}, waf.Fail(failure.Kind, failure.Code)
		}
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) {
			return reply{}, waf.Fail(waf.Rejected, "TLS_VERIFICATION_FAILED")
		}
		var alert *net.OpError
		if errors.As(err, &alert) && alert.Op == "remote error" {
			return reply{}, waf.Fail(waf.Auth, "TLS_REJECTED")
		}
		if wrote.Load() {
			return reply{}, lost
		}
		return reply{}, waf.Fail(waf.Temporary, "CONNECT_FAILED")
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, responseLimit+1))
	if err != nil {
		return reply{}, lost
	}
	out := reply{status: res.StatusCode, retry: res.Header.Get("Retry-After"), body: data}
	if len(data) > responseLimit {
		out.body, out.oversize = nil, true
	}
	return out, nil
}

func plain(err error, kind waf.Kind, code string) error {
	var failure *waf.Error
	if errors.As(err, &failure) {
		return waf.Fail(failure.Kind, failure.Code)
	}
	return waf.Fail(kind, code)
}

func (r reply) document() (any, error) {
	if r.oversize {
		return nil, waf.Fail(waf.Unknown, "RESPONSE_TOO_LARGE")
	}
	if len(bytes.TrimSpace(r.body)) == 0 {
		return nil, waf.Fail(waf.Unknown, "RESPONSE_BODY_MISSING")
	}
	value, _, err := decodeStrict(r.body, responseDepth)
	if err != nil {
		return nil, waf.Fail(waf.Unknown, "RESPONSE_NOT_JSON")
	}
	return value, nil
}

func accepts(codes []int, status int) bool {
	for _, code := range codes {
		if code == status {
			return true
		}
	}
	return false
}

func headerSafe(value []byte) bool {
	if len(value) == 0 || len(value) > 8192 {
		return false
	}
	for _, c := range value {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
