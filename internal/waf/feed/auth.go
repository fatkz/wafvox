package feed

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"wafcore/internal/waf"
)

const MaxDevices = 32

var (
	deviceShape = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	secretShape = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{16,128}$`)

	errCredentials = errors.New("device credential list format is invalid")
	errVault       = errors.New("device credential list could not be read from the vault")
)

type Credential struct {
	Device string
	Secret string
}

type Lookup func(ctx context.Context, feedID string) ([]Credential, error)

func ParseCredentials(raw []byte) ([]Credential, error) {
	parts := strings.Split(strings.TrimSpace(string(raw)), ",")
	if len(parts) > MaxDevices {
		return nil, errCredentials
	}
	out := make([]Credential, 0, len(parts))
	for _, part := range parts {
		device, secret, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok || !deviceShape.MatchString(device) || !secretShape.MatchString(secret) {
			return nil, errCredentials
		}
		for _, seen := range out {
			if seen.Device == device || seen.Secret == secret {
				return nil, errCredentials
			}
		}
		out = append(out, Credential{Device: device, Secret: secret})
	}
	return out, nil
}

func Vault(secrets waf.Secrets, refs func(feedID string) (ref string, ok bool)) Lookup {
	return func(ctx context.Context, feedID string) ([]Credential, error) {
		ref, ok := refs(feedID)
		if !ok {
			return nil, nil
		}
		raw, err := secrets.Resolve(ctx, ref)
		if err != nil {
			return nil, errVault
		}
		return ParseCredentials(raw)
	}
}

func pick(credentials []Credential, device, secret string, named bool) int {
	wantSecret := sha256.Sum256([]byte(secret))
	wantDevice := sha256.Sum256([]byte(device))
	index := -1
	for i := range credentials {
		haveSecret := sha256.Sum256([]byte(credentials[i].Secret))
		hit := subtle.ConstantTimeCompare(haveSecret[:], wantSecret[:])
		if named {
			haveDevice := sha256.Sum256([]byte(credentials[i].Device))
			hit &= subtle.ConstantTimeCompare(haveDevice[:], wantDevice[:])
		}
		index = subtle.ConstantTimeSelect(hit, i, index)
	}
	return index
}

func decide(r *http.Request, lookup Lookup, feedID, device, secret string, named bool) (string, bool) {
	credentials, err := lookup(r.Context(), feedID)
	if err != nil {
		Unavailable(r)
		return "", false
	}
	index := pick(credentials, device, secret, named)
	if index < 0 {
		return "", false
	}
	return credentials[index].Device, true
}

func Basic(lookup Lookup) Authorizer {
	return func(r *http.Request, feedID string) (string, bool) {
		Challenge(r, `Basic realm="feeds", charset="UTF-8"`)
		device, secret, ok := r.BasicAuth()
		if !ok {
			return "", false
		}
		return decide(r, lookup, feedID, device, secret, true)
	}
}

func Bearer(lookup Lookup) Authorizer {
	return func(r *http.Request, feedID string) (string, bool) {
		Challenge(r, `Bearer realm="feeds"`)
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
			return "", false
		}
		return decide(r, lookup, feedID, "", token, false)
	}
}

func Any(authorizers ...Authorizer) Authorizer {
	return func(r *http.Request, feedID string) (string, bool) {
		for _, authorize := range authorizers {
			if device, ok := authorize(r, feedID); ok {
				return device, true
			}
		}
		return "", false
	}
}
