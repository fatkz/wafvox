package gcarmor

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"wafcore/internal/waf"
)

const (
	tokenEndpoint  = "https://oauth2.googleapis.com/token"
	tokenScope     = "https://www.googleapis.com/auth/cloud-platform"
	tokenGrant     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	assertionLife  = time.Hour
	refreshMargin  = time.Minute
	longestToken   = time.Hour
	requestWindow  = time.Minute
	requestIDSpace = "6ba7b811-9dad-11d1-80b4-00c04fd430c8"
)

var emailShape = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$`)

type serviceKey struct {
	Type         string `json:"type"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
}

type tokenCache struct {
	mu     sync.Mutex
	value  string
	expiry time.Time
}

type tokenReply struct {
	AccessToken string  `json:"access_token"`
	ExpiresIn   float64 `json:"expires_in"`
	TokenType   string  `json:"token_type"`
}

func signAssertion(raw []byte, now time.Time) (string, error) {
	invalid := waf.Fail(waf.Auth, "IDENTITY_INVALID")
	var key serviceKey
	if json.Unmarshal(raw, &key) != nil || key.Type != "service_account" || !emailShape.MatchString(key.ClientEmail) {
		return "", invalid
	}
	if key.TokenURI != "" && key.TokenURI != tokenEndpoint {
		return "", invalid
	}
	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		return "", invalid
	}
	var signer *rsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return "", invalid
		}
		private, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return "", invalid
		}
		signer = private
	case "RSA PRIVATE KEY":
		private, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return "", invalid
		}
		signer = private
	default:
		return "", invalid
	}
	header := struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid,omitempty"`
	}{"RS256", "JWT", key.PrivateKeyID}
	claims := struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}{key.ClientEmail, tokenScope, tokenEndpoint, now.Unix(), now.Add(assertionLife).Unix()}
	head, err := json.Marshal(header)
	if err != nil {
		return "", invalid
	}
	body, err := json.Marshal(claims)
	if err != nil {
		return "", invalid
	}
	input := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(body)
	sum := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, sum[:])
	if err != nil {
		return "", invalid
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (c *connector) bearer(ctx context.Context, renew bool) (string, bool, error) {
	c.auth.mu.Lock()
	defer c.auth.mu.Unlock()
	now := c.deps.Now()
	if !renew && c.auth.value != "" && now.Before(c.auth.expiry.Add(-refreshMargin)) {
		return c.auth.value, false, nil
	}
	c.auth.value = ""
	raw, err := c.deps.Secrets.Resolve(ctx, c.set.identityRef)
	if err != nil {
		return "", false, waf.Fail(waf.Auth, "SECRET_UNAVAILABLE")
	}
	assertion, err := signAssertion(raw, now)
	if err != nil {
		return "", false, err
	}
	form := url.Values{"grant_type": {tokenGrant}, "assertion": {assertion}}
	response, err := c.exchange(ctx, http.MethodPost, c.tokenURL, map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, []byte(form.Encode()))
	if err != nil {
		if waf.KindOf(err) == waf.Unknown {
			return "", false, waf.Fail(waf.Temporary, "TOKEN_UNAVAILABLE")
		}
		return "", false, err
	}
	switch response.status {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		return "", false, waf.Fail(waf.Auth, "IDENTITY_REJECTED")
	default:
		return "", false, c.failure(response)
	}
	var granted tokenReply
	if err := decode(response.body, &granted, waf.Temporary); err != nil {
		return "", false, err
	}
	life := time.Duration(granted.ExpiresIn) * time.Second
	if granted.AccessToken == "" || !strings.EqualFold(granted.TokenType, "Bearer") || life <= 0 || strings.ContainsAny(granted.AccessToken, " \r\n") {
		return "", false, waf.Fail(waf.Temporary, "RESPONSE_MALFORMED")
	}
	c.auth.value = granted.AccessToken
	c.auth.expiry = now.Add(min(life, longestToken))
	return c.auth.value, true, nil
}

func (c *connector) authorized(ctx context.Context, method, target string, body []byte) (reply, error) {
	token, fresh, err := c.bearer(ctx, false)
	if err != nil {
		return reply{}, err
	}
	for {
		headers := map[string]string{"Authorization": "Bearer " + token, "Accept": "application/json"}
		if body != nil {
			headers["Content-Type"] = "application/json"
		}
		response, err := c.exchange(ctx, method, target, headers, body)
		if err != nil {
			return reply{}, err
		}
		if response.status != http.StatusUnauthorized || fresh {
			return response, nil
		}
		if token, fresh, err = c.bearer(ctx, true); err != nil {
			return reply{}, err
		}
	}
}

func requestID(resource, verb, operationID string, at time.Time) string {
	space, _ := hex.DecodeString(strings.ReplaceAll(requestIDSpace, "-", ""))
	window := strconv.FormatInt(at.Unix()/int64(requestWindow/time.Second), 10)
	hash := sha1.New()
	hash.Write(space)
	hash.Write([]byte("wafvox|" + Provider + "|" + resource + "|" + verb + "|" + operationID + "|" + window))
	sum := hash.Sum(nil)[:16]
	sum[6] = sum[6]&0x0f | 0x50
	sum[8] = sum[8]&0x3f | 0x80
	text := hex.EncodeToString(sum)
	return text[0:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:32]
}
