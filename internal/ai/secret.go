package ai

import (
	"fmt"
	"log/slog"
	"strings"
)

const redactedSecret = "[redacted]"

type Secret struct {
	reveal func() string
}

func NewSecret(value string) Secret {
	return Secret{reveal: func() string { return value }}
}

func (s Secret) Reveal() string {
	if s.reveal == nil {
		return ""
	}
	return s.reveal()
}

func (s Secret) Empty() bool {
	return s.Reveal() == ""
}

func (s Secret) String() string {
	return redactedSecret
}

func (s Secret) GoString() string {
	return redactedSecret
}

func (s Secret) Format(state fmt.State, verb rune) {
	_, _ = state.Write([]byte(redactedSecret))
}

func (s Secret) MarshalJSON() ([]byte, error) {
	return []byte(`"` + redactedSecret + `"`), nil
}

func (s Secret) MarshalText() ([]byte, error) {
	return []byte(redactedSecret), nil
}

func (s Secret) LogValue() slog.Value {
	return slog.StringValue(redactedSecret)
}

func (s Secret) Redact(text string) string {
	value := s.Reveal()
	if value == "" {
		return text
	}
	return strings.ReplaceAll(text, value, redactedSecret)
}
