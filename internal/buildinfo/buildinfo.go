package buildinfo

import (
	"fmt"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

var Version = "0.0.0-dev"

const DefaultProductName = "WAF Console"

const maxProductNameRunes = 48

func ProductName() string {
	return NormalizeProductName(os.Getenv("PRODUCT_NAME"))
}

func NormalizeProductName(raw string) string {
	name := strings.TrimSpace(raw)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxProductNameRunes {
		return DefaultProductName
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != ' ' && r != '-' && r != '.' {
			return DefaultProductName
		}
	}
	return name
}

func Banner(component string) string {
	return fmt.Sprintf("%s %s %s", ProductName(), component, Version)
}
