package azurefd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"wafcore/internal/waf"
)

const (
	tokenScope    = "https://management.azure.com/.default"
	refreshMargin = time.Minute
	longestToken  = 24 * time.Hour
)

type identity struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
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

func parseIdentity(raw []byte) (identity, error) {
	var parsed identity
	if json.Unmarshal(raw, &parsed) != nil || !guidShape.MatchString(parsed.ClientID) || parsed.ClientSecret == "" || len(parsed.ClientSecret) > 512 {
		return identity{}, waf.Fail(waf.Auth, "IDENTITY_INVALID")
	}
	for _, r := range parsed.ClientSecret {
		if r < 0x20 || r == 0x7f {
			return identity{}, waf.Fail(waf.Auth, "IDENTITY_INVALID")
		}
	}
	return parsed, nil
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
	who, err := parseIdentity(raw)
	if err != nil {
		return "", false, err
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {who.ClientID}, "client_secret": {who.ClientSecret}, "scope": {tokenScope}}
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

func (c *connector) authorized(ctx context.Context, method, target string, extra map[string]string, body []byte) (reply, error) {
	token, fresh, err := c.bearer(ctx, false)
	if err != nil {
		return reply{}, err
	}
	for {
		headers := map[string]string{"Authorization": "Bearer " + token, "Accept": "application/json"}
		for name, value := range extra {
			headers[name] = value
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
