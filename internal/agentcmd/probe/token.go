package probe

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	Header        = "X-Waf-Probe"
	CommandKind   = "connection.probe"
	KindAllow     = "allow"
	KindRefuse    = "refuse"
	ReasonRefused = "PROBE_REFUSED"
	RuleRefused   = "connection-probe-v1"
	MaxBody       = 4096
	MaxToken      = 1024

	signatureTag = "waf-connection-probe-v1\n"
)

var ErrToken = errors.New("probe token is not valid")

type Claims struct {
	Test    string `json:"t"`
	Kind    string `json:"k"`
	Site    string `json:"s"`
	Digest  string `json:"d"`
	Expires int64  `json:"e"`
	Nonce   string `json:"n"`
}

func Digest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func Hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func Issue(private ed25519.PrivateKey, claims Claims) (string, error) {
	if len(private) != ed25519.PrivateKeySize || claims.Test == "" || claims.Site == "" || claims.Nonce == "" || len(claims.Digest) != 64 || claims.Kind != KindAllow && claims.Kind != KindRefuse {
		return "", ErrToken
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	signature := ed25519.Sign(private, []byte(signatureTag+payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func Verify(public ed25519.PublicKey, token, site string, now time.Time) (Claims, error) {
	var claims Claims
	if len(public) != ed25519.PublicKeySize || site == "" || len(token) > MaxToken {
		return claims, ErrToken
	}
	payload, encoded, found := strings.Cut(token, ".")
	if !found || payload == "" {
		return claims, ErrToken
	}
	signature, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(public, []byte(signatureTag+payload), signature) {
		return claims, ErrToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		return Claims{}, ErrToken
	}
	if claims.Site != site || claims.Nonce == "" || len(claims.Digest) != 64 || claims.Kind != KindAllow && claims.Kind != KindRefuse || !now.Before(time.Unix(claims.Expires, 0)) {
		return Claims{}, ErrToken
	}
	return claims, nil
}
