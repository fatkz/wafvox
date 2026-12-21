package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"wafcore/internal/policy"
)

var secretShape = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{40,}|\bglpat-[A-Za-z0-9_-]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\b[sr]k_live_[A-Za-z0-9]{16,}|\bsk-ant-[A-Za-z0-9_-]{20,}|\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}|\bAIza[0-9A-Za-z_-]{35}\b|\bnpm_[A-Za-z0-9]{36}\b`)

type leakSpec struct {
	digests map[[sha256.Size]byte]struct{}
	secrets bool
}

func newLeakSpec(r policy.Response) *leakSpec {
	if len(r.CanaryDigests) == 0 && !r.Secrets {
		return nil
	}
	spec := &leakSpec{digests: make(map[[sha256.Size]byte]struct{}, len(r.CanaryDigests)), secrets: r.Secrets}
	for _, digest := range r.CanaryDigests {
		var sum [sha256.Size]byte
		if _, err := hex.Decode(sum[:], []byte(strings.TrimPrefix(digest, "sha256:"))); err == nil {
			spec.digests[sum] = struct{}{}
		}
	}
	return spec
}

func (l *leakSpec) walk(path string, value any) (string, bool) {
	if l == nil {
		return "", false
	}
	switch typed := value.(type) {
	case map[string]any:
		for name, child := range typed {
			next := name
			if path != "" {
				next = path + "." + name
			}
			if l.leaks(name) {
				return next, true
			}
			if field, found := l.walk(next, child); found {
				return field, true
			}
		}
	case []any:
		for _, child := range typed {
			if field, found := l.walk(path+"[]", child); found {
				return field, true
			}
		}
	case string:
		if l.leaks(typed) {
			return path, true
		}
	}
	return "", false
}

func (l *leakSpec) leaks(text string) bool {
	return len(l.digests) > 0 && l.canary(text) || l.secrets && secretShape.MatchString(text)
}

func base32Lower(c byte) (byte, bool) {
	switch {
	case c >= 'a' && c <= 'z' || c >= '2' && c <= '7':
		return c, true
	case c >= 'A' && c <= 'Z':
		return c + 'a' - 'A', true
	}
	return 0, false
}

func (l *leakSpec) canary(text string) bool {
	const prefix = policy.CanaryPrefix
	size := len(prefix) + policy.CanaryTokenLength
	var token [len(policy.CanaryPrefix) + policy.CanaryTokenLength]byte
	for i := 0; i+size <= len(text); i++ {
		if text[i] != 'w' && text[i] != 'W' || !strings.EqualFold(text[i:i+len(prefix)], prefix) {
			continue
		}
		copy(token[:], prefix)
		valid := true
		for k := len(prefix); k < size; k++ {
			c, ok := base32Lower(text[i+k])
			if !ok {
				valid = false
				break
			}
			token[k] = c
		}
		if !valid {
			continue
		}
		if _, found := l.digests[sha256.Sum256(token[:])]; found {
			return true
		}
	}
	return false
}
