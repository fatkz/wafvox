package awswaf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"

	"wafcore/internal/waf"
)

var keyShape = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)

func decode(raw []byte, out any, strict bool) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if strict {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("extra data")
	}
	return nil
}

func visible(text string, low, high int) bool {
	if len(text) < low || len(text) > high {
		return false
	}
	for i := range len(text) {
		if text[i] < '!' || text[i] > '~' {
			return false
		}
	}
	return true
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

func (c *connector) credential(ctx context.Context) (credential, error) {
	raw, err := c.deps.Secrets.Resolve(ctx, c.roleRef)
	if err != nil {
		return credential{}, waf.Fail(waf.Auth, "SECRET_UNAVAILABLE")
	}
	var stored struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		SessionToken    string `json:"session_token"`
	}
	invalid := waf.Fail(waf.Auth, "SECRET_INVALID")
	if decode(raw, &stored, true) != nil {
		return credential{}, invalid
	}
	if !keyShape.MatchString(stored.AccessKeyID) || !visible(stored.SecretAccessKey, 16, 256) {
		return credential{}, invalid
	}
	if stored.SessionToken != "" && !visible(stored.SessionToken, 1, 4096) {
		return credential{}, invalid
	}
	return credential{AccessKeyID: stored.AccessKeyID, SecretAccessKey: stored.SecretAccessKey, SessionToken: stored.SessionToken}, nil
}

func (c *connector) call(ctx context.Context, operation string, in, out any, write bool) error {
	cred, err := c.credential(ctx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(in)
	if err != nil {
		return waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Amz-Target", target+operation)
	sign(req, body, cred, c.region, service, c.deps.Now())
	res, err := c.deps.HTTP.Do(req)
	if err != nil {
		return transport(err, write)
	}
	defer res.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, bodyLimit+1))
	if res.StatusCode != http.StatusOK {
		return c.refused(res.StatusCode, res.Header, raw)
	}
	switch {
	case write && (readErr != nil || len(raw) > bodyLimit || decode(raw, out, false) != nil):
		return waf.Fail(waf.Unknown, "RESPONSE_LOST")
	case readErr != nil:
		return waf.Fail(waf.Temporary, "RESPONSE_TRUNCATED")
	case len(raw) > bodyLimit:
		return waf.Fail(waf.Rejected, "RESPONSE_TOO_LARGE")
	case !write && decode(raw, out, false) != nil:
		return waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	return nil
}

func errorType(header string, raw []byte) string {
	kind := header
	if kind == "" {
		var body struct {
			Type string `json:"__type"`
		}
		if json.Unmarshal(raw, &body) == nil {
			kind = body.Type
		}
	}
	kind, _, _ = strings.Cut(kind, ":")
	if i := strings.LastIndexByte(kind, '#'); i >= 0 {
		kind = kind[i+1:]
	}
	return kind
}

func (c *connector) refused(status int, header http.Header, raw []byte) error {
	retry := header.Get("Retry-After")
	switch errorType(header.Get("X-Amzn-Errortype"), raw) {
	case "WAFOptimisticLockException":
		return waf.Fail(waf.Conflict, "VERSION_CONFLICT")
	case "WAFLimitsExceededException":
		return waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
	case "ThrottlingException", "ThrottledException", "Throttling", "TooManyRequestsException", "RequestLimitExceeded", "RequestThrottledException":
		return waf.Slow(waf.ParseRetryAfter(retry, c.deps.Now()))
	case "WAFInternalErrorException", "WAFUnavailableEntityException", "InternalFailure", "InternalServerError", "ServiceUnavailable", "ServiceUnavailableException", "RequestTimeoutException", "RequestTimeout":
		return waf.Fail(waf.Temporary, "PROVIDER_UNAVAILABLE")
	case "AccessDeniedException", "AccessDenied", "NotAuthorized", "OptInRequired", "WAFSubscriptionNotFoundException":
		return waf.Fail(waf.Auth, "ACCESS_DENIED")
	case "UnrecognizedClientException", "ExpiredTokenException", "ExpiredToken", "InvalidSignatureException", "IncompleteSignature", "IncompleteSignatureException", "MissingAuthenticationToken", "MissingAuthenticationTokenException", "InvalidClientTokenId", "SignatureDoesNotMatch", "RequestExpired":
		return waf.Fail(waf.Auth, "AUTH_REJECTED")
	case "WAFNonexistentItemException":
		return waf.Fail(waf.Rejected, "NOT_FOUND")
	}
	if failure := waf.FromHTTP(status, retry, c.deps.Now()); failure != nil {
		return failure
	}
	return waf.Fail(waf.Rejected, "UNEXPECTED_STATUS")
}
