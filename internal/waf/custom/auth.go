package custom

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/egress"
)

const (
	masked       = "[REDACTED]"
	tokenLimit   = 4096
	tokenSkew    = 30 * time.Second
	minimumKey   = 16
	tokenTimeout = 10 * time.Second
)

type authenticator interface {
	sign(ctx context.Context, req *http.Request, payload []byte) error
	preview(now time.Time) map[string]string
	prelude() []waf.Step
	rejected()
}

type bearerAuth struct {
	secrets waf.Secrets
	ref     string
}

func (a *bearerAuth) sign(ctx context.Context, req *http.Request, payload []byte) error {
	token, err := credential(ctx, a.secrets, a.ref)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	return nil
}

func (a *bearerAuth) preview(time.Time) map[string]string {
	return map[string]string{"Authorization": "Bearer " + masked}
}

func (a *bearerAuth) prelude() []waf.Step { return nil }

func (a *bearerAuth) rejected() {}

type keyAuth struct {
	secrets waf.Secrets
	ref     string
	header  string
}

func (a *keyAuth) sign(ctx context.Context, req *http.Request, payload []byte) error {
	key, err := credential(ctx, a.secrets, a.ref)
	if err != nil {
		return err
	}
	req.Header.Set(a.header, string(key))
	return nil
}

func (a *keyAuth) preview(time.Time) map[string]string {
	return map[string]string{a.header: masked}
}

func (a *keyAuth) prelude() []waf.Step { return nil }

func (a *keyAuth) rejected() {}

type mutualAuth struct{}

func (mutualAuth) sign(context.Context, *http.Request, []byte) error { return nil }

func (mutualAuth) preview(time.Time) map[string]string { return map[string]string{} }

func (mutualAuth) prelude() []waf.Step { return nil }

func (mutualAuth) rejected() {}

func mutualClient(base *http.Client, secrets waf.Secrets, certRef, keyRef string) (*http.Client, error) {
	client, err := egress.WithClientCertificate(base, func(ctx context.Context) (*tls.Certificate, error) {
		certificate, err := secrets.Resolve(ctx, certRef)
		if err != nil {
			return nil, plain(err, waf.Auth, "CREDENTIAL_UNAVAILABLE")
		}
		key, err := secrets.Resolve(ctx, keyRef)
		if err != nil {
			return nil, plain(err, waf.Auth, "CREDENTIAL_UNAVAILABLE")
		}
		pair, err := tls.X509KeyPair(certificate, key)
		if err != nil {
			return nil, waf.Fail(waf.Auth, "CLIENT_CERTIFICATE_INVALID")
		}
		return &pair, nil
	})
	if err != nil {
		return nil, errors.New("mtls identity requires an egress-protected client")
	}
	return client, nil
}

type hmacAuth struct {
	secrets   waf.Secrets
	now       func() time.Time
	ref       string
	signature string
	timestamp string
	keyID     string
	keyHeader string
}

func (a *hmacAuth) sign(ctx context.Context, req *http.Request, payload []byte) error {
	key, err := a.secrets.Resolve(ctx, a.ref)
	if err != nil {
		return plain(err, waf.Auth, "CREDENTIAL_UNAVAILABLE")
	}
	if len(key) < minimumKey {
		return waf.Fail(waf.Auth, "SECRET_TOO_SHORT")
	}
	stamp := strconv.FormatInt(a.now().Unix(), 10)
	digest := sha256.Sum256(payload)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(req.Method + "\n" + req.URL.EscapedPath() + "\n" + stamp + "\n" + hex.EncodeToString(digest[:])))
	req.Header.Set(a.timestamp, stamp)
	req.Header.Set(a.signature, "v1="+hex.EncodeToString(mac.Sum(nil)))
	if a.keyHeader != "" {
		req.Header.Set(a.keyHeader, a.keyID)
	}
	return nil
}

func (a *hmacAuth) preview(now time.Time) map[string]string {
	out := map[string]string{a.timestamp: strconv.FormatInt(now.Unix(), 10), a.signature: "v1=" + masked}
	if a.keyHeader != "" {
		out[a.keyHeader] = a.keyID
	}
	return out
}

func (a *hmacAuth) prelude() []waf.Step { return nil }

func (a *hmacAuth) rejected() {}

type oauthAuth struct {
	secrets  waf.Secrets
	now      func() time.Time
	client   *http.Client
	tokenURL string
	clientID string
	ref      string
	scope    string

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (a *oauthAuth) sign(ctx context.Context, req *http.Request, payload []byte) error {
	token, err := a.access(ctx)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return nil
}

func (a *oauthAuth) preview(time.Time) map[string]string {
	return map[string]string{"Authorization": "Bearer " + masked}
}

func (a *oauthAuth) form() url.Values {
	form := url.Values{"grant_type": {"client_credentials"}}
	if a.scope != "" {
		form.Set("scope", a.scope)
	}
	return form
}

func (a *oauthAuth) prelude() []waf.Step {
	body := map[string]any{}
	for key, values := range a.form() {
		body[key] = values[0]
	}
	return []waf.Step{{
		Operation: "token",
		Method:    http.MethodPost,
		URL:       a.tokenURL,
		Headers:   map[string]string{"Authorization": "Basic " + masked, "Content-Type": "application/x-www-form-urlencoded"},
		Body:      body,
		Note:      "Sent only when the cache holds no valid token.",
	}}
}

func (a *oauthAuth) rejected() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.token, a.expires = "", time.Time{}
}

func (a *oauthAuth) access(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && a.now().Add(tokenSkew).Before(a.expires) {
		return a.token, nil
	}
	a.token, a.expires = "", time.Time{}
	secret, err := credential(ctx, a.secrets, a.ref)
	if err != nil {
		return "", err
	}
	basic := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(a.clientID) + ":" + url.QueryEscape(string(secret))))
	headers := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	exchange := wire{client: a.client, timeout: tokenTimeout}
	r, err := exchange.send(ctx, http.MethodPost, a.tokenURL, headers, []byte(a.form().Encode()), func(ctx context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Basic "+basic)
		return nil
	})
	if err != nil {
		if waf.CodeOf(err) == "RESPONSE_LOST" {
			return "", waf.Fail(waf.Temporary, "TOKEN_ENDPOINT_UNAVAILABLE")
		}
		return "", err
	}
	switch {
	case r.status == http.StatusOK:
	case r.status >= 300 && r.status < 400:
		return "", waf.Fail(waf.Rejected, "REDIRECT_REFUSED")
	case r.status == http.StatusBadRequest || r.status == http.StatusUnauthorized || r.status == http.StatusForbidden:
		return "", waf.Fail(waf.Auth, "TOKEN_REJECTED")
	default:
		if failure := waf.FromHTTP(r.status, r.retry, a.now()); failure != nil {
			return "", failure
		}
		return "", waf.Fail(waf.Auth, "TOKEN_RESPONSE_INVALID")
	}
	value, err := r.document()
	if err != nil {
		return "", waf.Fail(waf.Auth, "TOKEN_RESPONSE_INVALID")
	}
	fields, _ := value.(map[string]any)
	token, _ := fields["access_token"].(string)
	kind, _ := fields["token_type"].(string)
	if len(token) > tokenLimit || !headerSafe([]byte(token)) || !strings.EqualFold(kind, "bearer") {
		return "", waf.Fail(waf.Auth, "TOKEN_RESPONSE_INVALID")
	}
	if lifetime, ok := fields["expires_in"].(json.Number); ok && integerShape.MatchString(lifetime.String()) {
		seconds, _ := strconv.Atoi(lifetime.String())
		a.token, a.expires = token, a.now().Add(time.Duration(seconds)*time.Second)
	}
	return token, nil
}

func credential(ctx context.Context, secrets waf.Secrets, ref string) ([]byte, error) {
	value, err := secrets.Resolve(ctx, ref)
	if err != nil {
		return nil, plain(err, waf.Auth, "CREDENTIAL_UNAVAILABLE")
	}
	if !headerSafe(value) {
		return nil, waf.Fail(waf.Auth, "SECRET_MALFORMED")
	}
	return value, nil
}
