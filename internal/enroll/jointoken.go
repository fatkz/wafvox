package enroll

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"time"
)

const (
	JoinPrefix      = "wafj_"
	MinJoinLifetime = time.Hour
	MaxJoinLifetime = 90 * 24 * time.Hour
	MaxJoinUses     = 10000
	JoinActive      = "active"
	JoinExpired     = "expired"
	JoinRevoked     = "revoked"
	JoinExhausted   = "exhausted"
	joinSelectorHex = 16
	joinSecretHex   = 64
	joinLength      = len(JoinPrefix) + joinSelectorHex + 1 + joinSecretHex
)

type JoinToken struct {
	Text     string
	Selector string
	Hash     []byte
}

var joinDecoy = sha256.Sum256([]byte("join token decoy"))

func NewJoinToken() (JoinToken, error) {
	raw := make([]byte, (joinSelectorHex+joinSecretHex)/2)
	if _, err := rand.Read(raw); err != nil {
		return JoinToken{}, err
	}
	text := hex.EncodeToString(raw)
	token := JoinToken{Selector: text[:joinSelectorHex]}
	token.Text = JoinPrefix + token.Selector + "_" + text[joinSelectorHex:]
	sum := sha256.Sum256([]byte(token.Text))
	token.Hash = sum[:]
	return token, nil
}

func lowerHex(text string) bool {
	for i := range len(text) {
		if c := text[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func ParseJoinToken(text string) (string, []byte, bool) {
	text = strings.TrimSpace(text)
	if len(text) != joinLength || !strings.HasPrefix(text, JoinPrefix) {
		return "", nil, false
	}
	split := len(JoinPrefix) + joinSelectorHex
	selector := text[len(JoinPrefix):split]
	if text[split] != '_' || !lowerHex(selector) || !lowerHex(text[split+1:]) {
		return "", nil, false
	}
	sum := sha256.Sum256([]byte(text))
	return selector, sum[:], true
}

func JoinMatches(stored, presented []byte) bool {
	known := len(stored) == sha256.Size
	if !known {
		stored = joinDecoy[:]
	}
	equal := subtle.ConstantTimeCompare(stored, presented) == 1
	return known && equal
}

func JoinLifetime(hours int) (time.Duration, bool) {
	if hours < 1 || hours > int(MaxJoinLifetime/time.Hour) {
		return 0, false
	}
	return time.Duration(hours) * time.Hour, true
}

func JoinStatus(now, expires time.Time, revoked *time.Time, maxUses *int, uses int) string {
	switch {
	case revoked != nil:
		return JoinRevoked
	case !expires.After(now):
		return JoinExpired
	case maxUses != nil && uses >= *maxUses:
		return JoinExhausted
	}
	return JoinActive
}
