package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"wafcore/internal/waf"
)

type newItem struct {
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

type itemRef struct {
	ID string `json:"id"`
}

type removal struct {
	Items []itemRef `json:"items"`
}

type envelope struct {
	Success *bool           `json:"success"`
	Result  json.RawMessage `json:"result"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
	Info struct {
		Cursors struct {
			After string `json:"after"`
		} `json:"cursors"`
	} `json:"result_info"`
}

type opState struct {
	running bool
	failed  bool
	quota   bool
}

func decode(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("extra data")
	}
	return nil
}

func quotaText(text string) bool {
	text = strings.ToLower(text)
	for _, word := range []string{"quota", "exceed", "maximum", "limit"} {
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}

func transport(err error, write bool) error {
	var dial *net.OpError
	if errors.As(err, &dial) && dial.Op == "dial" {
		return waf.Fail(waf.Temporary, "CONNECT_FAILED")
	}
	var lookup *net.DNSError
	if errors.As(err, &lookup) {
		return waf.Fail(waf.Temporary, "CONNECT_FAILED")
	}
	if write {
		return waf.Fail(waf.Unknown, "RESPONSE_LOST")
	}
	return waf.Fail(waf.Temporary, "TRANSPORT_FAILED")
}

func (c *connector) token(ctx context.Context) (string, error) {
	raw, err := c.deps.Secrets.Resolve(ctx, c.tokenRef)
	if err != nil {
		return "", waf.Fail(waf.Auth, "SECRET_UNAVAILABLE")
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < 8 || len(token) > 512 {
		return "", waf.Fail(waf.Auth, "SECRET_INVALID")
	}
	for i := range len(token) {
		if token[i] < '!' || token[i] > '~' {
			return "", waf.Fail(waf.Auth, "SECRET_INVALID")
		}
	}
	return token, nil
}

func (c *connector) call(ctx context.Context, method, path string, query url.Values, payload any, write bool, out any) (string, error) {
	token, err := c.token(ctx)
	if err != nil {
		return "", err
	}
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return "", waf.Fail(waf.Rejected, "REQUEST_INVALID")
		}
		body = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return "", waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.deps.HTTP.Do(req)
	if err != nil {
		return "", transport(err, write)
	}
	defer res.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, bodyLimit+1))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return "", c.refused(res.StatusCode, res.Header.Get("Retry-After"), raw, write)
	}
	lost := waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	if write {
		lost = waf.Fail(waf.Unknown, "RESPONSE_LOST")
	}
	switch {
	case readErr != nil && write:
		return "", lost
	case readErr != nil:
		return "", waf.Fail(waf.Temporary, "RESPONSE_TRUNCATED")
	case len(raw) > bodyLimit && write:
		return "", lost
	case len(raw) > bodyLimit:
		return "", waf.Fail(waf.Rejected, "RESPONSE_TOO_LARGE")
	}
	var reply envelope
	if decode(raw, &reply) != nil || reply.Success == nil {
		return "", lost
	}
	if !*reply.Success {
		return "", waf.Fail(waf.Rejected, "REQUEST_REJECTED")
	}
	if out != nil && len(reply.Result) > 0 && string(reply.Result) != "null" {
		if decode(reply.Result, out) != nil {
			return "", lost
		}
	}
	return reply.Info.Cursors.After, nil
}

func (c *connector) refused(status int, retry string, raw []byte, write bool) error {
	if status == http.StatusTooManyRequests && write && strings.TrimSpace(retry) == "" {
		return waf.Fail(waf.Conflict, "BULK_OPERATION_PENDING")
	}
	if status == http.StatusNotFound {
		return waf.Fail(waf.Rejected, "NOT_FOUND")
	}
	if write && (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) {
		var reply envelope
		if decode(raw, &reply) == nil {
			for _, one := range reply.Errors {
				if quotaText(one.Message) {
					return waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
				}
			}
		}
	}
	if failure := waf.FromHTTP(status, retry, c.deps.Now()); failure != nil {
		return failure
	}
	return waf.Fail(waf.Rejected, "UNEXPECTED_STATUS")
}

func (c *connector) operation(ctx context.Context, op string) (opState, error) {
	var out struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	if _, err := c.call(ctx, http.MethodGet, c.operationPath(op), nil, nil, false, &out); err != nil {
		if waf.CodeOf(err) == "NOT_FOUND" {
			return opState{}, nil
		}
		return opState{}, err
	}
	switch out.Status {
	case "pending", "running":
		return opState{running: true}, nil
	case "completed":
		return opState{}, nil
	case "failed":
		return opState{failed: true, quota: quotaText(out.Error)}, nil
	}
	return opState{}, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
}
