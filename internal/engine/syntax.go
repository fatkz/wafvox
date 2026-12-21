package engine

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxPathBytes  = 2048
	maxQueryBytes = 16 << 10
	maxPairs      = 64
	maxNameBytes  = 128
	maxValueBytes = 2048
)

var reportableName = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,100}$`)

func hidden(r rune) bool {
	switch {
	case r >= 0x80 && r <= 0x9f, r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x2028, r == 0x2029, r == 0xfeff, r == utf8.RuneError:
		return true
	}
	return false
}

func cleanPath(raw string) (string, bool) {
	if raw == "" || raw[0] != '/' || len(raw) > maxPathBytes {
		return "", false
	}
	encoded := false
	segment := 0
	for i := 1; i <= len(raw); i++ {
		if i == len(raw) || raw[i] == '/' {
			part := raw[segment+1 : i]
			if part == "." || part == ".." || (part == "" && i != len(raw)) {
				return "", false
			}
			segment = i
			continue
		}
		c := raw[i]
		if c == '%' {
			encoded = true
			continue
		}
		if c <= 0x20 || c >= 0x7f || c == '\\' || c == ';' {
			return "", false
		}
	}
	if !encoded {
		return raw, true
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' {
			out = append(out, raw[i])
			continue
		}
		if i+2 >= len(raw) {
			return "", false
		}
		high, okHigh := unhex(raw[i+1])
		low, okLow := unhex(raw[i+2])
		value := high<<4 | low
		if !okHigh || !okLow || value < 0x80 {
			return "", false
		}
		out = append(out, value)
		i += 2
	}
	if !utf8.Valid(out) {
		return "", false
	}
	text := string(out)
	for _, r := range text {
		if hidden(r) {
			return "", false
		}
	}
	return text, true
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func unescape(s string) (string, bool) {
	if strings.IndexByte(s, '%') < 0 && strings.IndexByte(s, '+') < 0 {
		return s, true
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			out = append(out, ' ')
		case '%':
			if i+2 >= len(s) {
				return "", false
			}
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if !ok1 || !ok2 {
				return "", false
			}
			out = append(out, hi<<4|lo)
			i += 2
		default:
			out = append(out, s[i])
		}
	}
	return string(out), true
}

func parseQuery(raw string) ([]Pair, bool) {
	if len(raw) > maxQueryBytes {
		return nil, false
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c < 0x20 || c == 0x7f || c == ';' || c == '#' {
			return nil, false
		}
	}
	var pairs []Pair
	for raw != "" {
		var segment string
		segment, raw, _ = strings.Cut(raw, "&")
		if segment == "" {
			continue
		}
		rawName, rawValue, _ := strings.Cut(segment, "=")
		name, ok := unescape(rawName)
		if !ok || name == "" || len(name) > maxNameBytes || !utf8.ValidString(name) {
			return nil, false
		}
		for i := 0; i < len(name); i++ {
			if name[i] < 0x20 || name[i] == 0x7f {
				return nil, false
			}
		}
		value, ok := unescape(rawValue)
		if !ok || len(value) > maxValueBytes || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
			return nil, false
		}
		if len(pairs) == maxPairs {
			return nil, false
		}
		pairs = append(pairs, Pair{Name: name, Value: value})
	}
	return pairs, true
}

func fieldName(location, name string) string {
	if reportableName.MatchString(name) {
		return location + "." + name
	}
	return location
}
