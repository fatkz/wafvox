package imagecheck

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const nameBytesCeiling = 255

func typeFromName(name string) (string, string) {
	if name == "" || len(name) > nameBytesCeiling || !utf8.ValidString(name) {
		return "", CodeFileNameInvalid
	}
	for _, r := range name {
		if r == '/' || r == '\\' || r == ':' || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", CodeFileNameInvalid
		}
	}
	first, last := name[0], name[len(name)-1]
	if first == ' ' || first == '.' || last == ' ' || last == '.' {
		return "", CodeFileNameInvalid
	}
	parts := strings.Split(name, ".")
	if len(parts) < 2 {
		return "", CodeFileNameInvalid
	}
	for _, part := range parts[1 : len(parts)-1] {
		if part == "" || strings.ContainsFunc(part, asciiLetter) {
			return "", CodeFileNameInvalid
		}
	}
	switch strings.ToLower(parts[len(parts)-1]) {
	case "jpg", "jpeg":
		return TypeJPEG, ""
	case "png":
		return TypePNG, ""
	}
	return "", CodeFileTypeNotAllowed
}

func asciiLetter(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

func mediaType(declared string) string {
	if cut := strings.IndexByte(declared, ';'); cut >= 0 {
		declared = declared[:cut]
	}
	return strings.ToLower(strings.TrimSpace(declared))
}
