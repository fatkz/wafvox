package fastly

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"wafcore/internal/waf"
)

const (
	callTimeout = 10 * time.Second
	maxBody     = 1 << 20
)

type reply struct {
	status int
	header http.Header
	body   []byte
}

func (c *connector) exchange(ctx context.Context, method, target string, headers map[string]string, body []byte) (reply, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return reply{}, waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := c.deps.HTTP.Do(request)
	if err != nil {
		return reply{}, transportFailure(method, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		return reply{}, transportFailure(method, err)
	}
	if len(data) > maxBody {
		return reply{}, waf.Fail(waf.Rejected, "RESPONSE_TOO_LARGE")
	}
	return reply{status: response.StatusCode, header: response.Header, body: data}, nil
}

func transportFailure(method string, err error) error {
	var operation *net.OpError
	if errors.As(err, &operation) && operation.Op == "dial" {
		return waf.Fail(waf.Temporary, "CONNECT_FAILED")
	}
	var lookup *net.DNSError
	if errors.As(err, &lookup) {
		return waf.Fail(waf.Temporary, "CONNECT_FAILED")
	}
	if method == http.MethodGet {
		return waf.Fail(waf.Temporary, "TRANSPORT_FAILED")
	}
	return waf.Fail(waf.Unknown, "RESPONSE_LOST")
}

func (c *connector) failure(response reply) error {
	now := c.deps.Now()
	switch response.status {
	case http.StatusUnauthorized:
		return waf.Fail(waf.Auth, "AUTH_REJECTED")
	case http.StatusForbidden:
		return waf.Fail(waf.Auth, "PERMISSION_DENIED")
	case http.StatusNotFound:
		return waf.Fail(waf.Rejected, "RESOURCE_NOT_FOUND")
	case http.StatusTooManyRequests:
		if after := response.header.Get("Retry-After"); after != "" {
			return waf.Slow(waf.ParseRetryAfter(after, now))
		}
		if reset, err := strconv.ParseInt(response.header.Get("Fastly-RateLimit-Reset"), 10, 64); err == nil && reset > 0 {
			return waf.Slow(time.Unix(reset, 0).Sub(now))
		}
		return waf.Slow(0)
	}
	if failure := waf.FromHTTP(response.status, response.header.Get("Retry-After"), now); failure != nil {
		return failure
	}
	return waf.Fail(waf.Temporary, "UNEXPECTED_STATUS")
}

func decode(data []byte, into any, kind waf.Kind) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(into); err != nil {
		return waf.Fail(kind, "RESPONSE_MALFORMED")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return waf.Fail(kind, "RESPONSE_MALFORMED")
	}
	return nil
}
