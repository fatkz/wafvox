package ai

import (
	_ "embed"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

type MaskConfig struct {
	AllowedFields []string
	MaxRunes      int
}

type Masked struct {
	field      string
	text       string
	redactions int
	truncated  bool
}

func (m Masked) Field() string {
	return m.field
}

func (m Masked) Text() string {
	return m.text
}

func (m Masked) Redactions() int {
	return m.redactions
}

func (m Masked) Truncated() bool {
	return m.truncated
}

func (m Masked) Valid() bool {
	return m.field != ""
}

type Masker struct {
	allowed  map[string]struct{}
	maxRunes int
}

const (
	maskMaxRunesLimit = 8192
	maskInputLimit    = 64 * 1024
	maskTailGuard     = 512
)

//go:embed locale/turkish_terms.json
var localeTermsJSON []byte

type localeTermSet struct {
	SensitiveNameParts  []string `json:"sensitive_name_parts"`
	SensitiveNameTokens []string `json:"sensitive_name_tokens"`
}

var localeTerms = func() localeTermSet {
	var terms localeTermSet
	if err := json.Unmarshal(localeTermsJSON, &terms); err != nil {
		panic(err)
	}
	return terms
}()

var sensitiveNameParts = append([]string{
	"password", "passwd", "secret", "token", "cookie", "session",
	"authorization", "apikey", "accesskey", "privatekey", "credential", "csrf", "xsrf",
}, localeTerms.SensitiveNameParts...)

var sensitiveNameTokens = func() map[string]struct{} {
	tokens := map[string]struct{}{
		"pwd": {}, "sid": {}, "pin": {}, "otp": {}, "cvv": {}, "cvc": {}, "auth": {}, "jwt": {}, "ssn": {}, "iban": {},
	}
	for _, token := range localeTerms.SensitiveNameTokens {
		tokens[token] = struct{}{}
	}
	return tokens
}()

func localeSecretNames() string {
	names := make([]string, 0, len(localeTerms.SensitiveNameParts))
	for _, name := range localeTerms.SensitiveNameParts {
		names = append(names, regexp.QuoteMeta(name))
	}
	return strings.Join(names, "|")
}

var (
	reSeparators = regexp.MustCompile(`[^\pL\pN]+`)
	rePrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`)
	reAuthHeader = regexp.MustCompile(`(?i)\b(?:proxy-)?authorization\s*[:=]\s*(?:(?:bearer|basic|digest|token|negotiate)\s+)?[^\s'",;]+`)
	reAuthScheme = regexp.MustCompile(`(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{12,})`)
	reCookie     = regexp.MustCompile(`(?i)\b(?:set-cookie|cookie)\s*:\s*[^\r\n]*`)
	reSecretPair = regexp.MustCompile(`(?i)(^|[^\pL\pN])(password|passwd|pwd|` + localeSecretNames() + `|client_secret|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|csrf[_-]?token|csrftoken|token|session[_-]?id|phpsessid|jsessionid|sid|auth)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&;,'"]+)`)
	reKeyShapes  = regexp.MustCompile(`\b(?:ck_[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,})`)
	reLongHex    = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	reEmail      = regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+`)
	reDigitRun   = regexp.MustCompile(`[0-9](?:[ -]?[0-9]){8,}`)
	reLongOpaque = regexp.MustCompile(`[A-Za-z0-9+_-]{40,}={0,2}`)
	reIPv4       = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
	reIPv6       = regexp.MustCompile(`[0-9A-Fa-f:]*:[0-9A-Fa-f:]*`)
)

func NewMasker(cfg MaskConfig) (*Masker, error) {
	if cfg.MaxRunes < 1 || cfg.MaxRunes > maskMaxRunesLimit {
		return nil, errors.New("mask length limit must be between 1 and 8192")
	}
	if len(cfg.AllowedFields) == 0 {
		return nil, errors.New("mask allow list is empty")
	}
	allowed := make(map[string]struct{}, len(cfg.AllowedFields))
	for _, field := range cfg.AllowedFields {
		if field == "" {
			return nil, errors.New("mask allow list contains an empty field name")
		}
		allowed[field] = struct{}{}
	}
	return &Masker{allowed: allowed, maxRunes: cfg.MaxRunes}, nil
}

func SensitiveFieldName(name string) bool {
	lower := strings.ToLower(name)
	compact := reSeparators.ReplaceAllString(lower, "")
	for _, part := range sensitiveNameParts {
		if strings.Contains(compact, part) {
			return true
		}
	}
	for _, token := range splitNameTokens(name) {
		if _, ok := sensitiveNameTokens[token]; ok {
			return true
		}
	}
	return false
}

func splitNameTokens(name string) []string {
	var tokens []string
	var current []rune
	flush := func() {
		if len(current) > 0 {
			tokens = append(tokens, strings.ToLower(string(current)))
			current = current[:0]
		}
	}
	var previous rune
	for _, r := range name {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && unicode.IsLower(previous):
			flush()
			current = append(current, r)
		default:
			current = append(current, r)
		}
		previous = r
	}
	flush()
	return tokens
}

func (m *Masker) Mask(field, value string) (Masked, error) {
	if _, ok := m.allowed[field]; !ok {
		return Masked{}, ErrFieldNotAllowed
	}
	if SensitiveFieldName(field) {
		return Masked{}, ErrSensitiveField
	}
	text := strings.ToValidUTF8(value, "\uFFFD")
	preTruncated := false
	if len(text) > maskInputLimit {
		cut := maskInputLimit
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut]
		preTruncated = true
	}
	text, redactions := redactSecrets(text)
	runes := utf8.RuneCountInString(text)
	if preTruncated && runes <= m.maxRunes {
		keep := runes - maskTailGuard
		if keep < 0 {
			keep = 0
		}
		text = truncateRunes(text, keep)
		runes = keep
	}
	truncated := preTruncated
	if runes > m.maxRunes {
		text = truncateRunes(text, m.maxRunes)
		truncated = true
	}
	return Masked{field: field, text: text, redactions: redactions, truncated: truncated}, nil
}

func truncateRunes(text string, limit int) string {
	count := 0
	for index := range text {
		if count == limit {
			return text[:index]
		}
		count++
	}
	return text
}

func redactSecrets(text string) (string, int) {
	count := 0
	replace := func(re *regexp.Regexp, placeholder string) {
		text = re.ReplaceAllStringFunc(text, func(string) string {
			count++
			return placeholder
		})
	}
	replace(rePrivateKey, "[redacted:private-key]")
	replace(reAuthHeader, "[redacted:authorization]")
	text = reAuthScheme.ReplaceAllStringFunc(text, func(match string) string {
		parts := reAuthScheme.FindStringSubmatch(match)
		if !looksOpaque(parts[2], 20) {
			return match
		}
		count++
		return "[redacted:authorization]"
	})
	replace(reCookie, "[redacted:cookie]")
	text = reSecretPair.ReplaceAllStringFunc(text, func(match string) string {
		parts := reSecretPair.FindStringSubmatch(match)
		count++
		return parts[1] + parts[2] + parts[3] + "[redacted:secret]"
	})
	replace(reKeyShapes, "[redacted:key]")
	replace(reLongHex, "[redacted:token]")
	text = reLongOpaque.ReplaceAllStringFunc(text, func(match string) string {
		if !mixedClasses(match) {
			return match
		}
		count++
		return "[redacted:token]"
	})
	text = redactAddresses(text, reIPv4, &count)
	text = redactAddresses(text, reIPv6, &count)
	replace(reEmail, "[redacted:email]")
	replace(reDigitRun, "[redacted:number]")
	return text, count
}

func looksOpaque(token string, longEnough int) bool {
	if len(token) >= longEnough {
		return true
	}
	return strings.ContainsAny(token, "0123456789=")
}

func mixedClasses(token string) bool {
	var upper, lower, digit bool
	for _, r := range token {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		}
	}
	return upper && lower && digit
}

func redactAddresses(text string, re *regexp.Regexp, count *int) string {
	matches := re.FindAllStringIndex(text, -1)
	if len(matches) == 0 {
		return text
	}
	var out strings.Builder
	last := 0
	for _, match := range matches {
		start, end := match[0], match[1]
		candidate := text[start:end]
		if strings.Count(candidate, ":") == 1 || !addressBoundary(text, start, end) {
			continue
		}
		addr, err := netip.ParseAddr(candidate)
		if err != nil {
			continue
		}
		out.WriteString(text[last:start])
		out.WriteString("[ip:" + addressClass(addr) + "]")
		last = end
		*count++
	}
	out.WriteString(text[last:])
	return out.String()
}

func addressBoundary(text string, start, end int) bool {
	if start > 0 {
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		if unicode.IsLetter(before) || unicode.IsDigit(before) || before == '.' {
			return false
		}
	}
	if end < len(text) {
		after, size := utf8.DecodeRuneInString(text[end:])
		if unicode.IsLetter(after) || unicode.IsDigit(after) {
			return false
		}
		if after == '.' && end+size < len(text) {
			next, _ := utf8.DecodeRuneInString(text[end+size:])
			if unicode.IsDigit(next) {
				return false
			}
		}
	}
	return true
}

func addressClass(addr netip.Addr) string {
	addr = addr.Unmap()
	switch {
	case addr.IsLoopback():
		return "loopback"
	case addr.IsUnspecified():
		return "unspecified"
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast():
		return "link-local"
	case addr.IsPrivate():
		return "private"
	case addr.IsMulticast():
		return "multicast"
	default:
		return "public"
	}
}
