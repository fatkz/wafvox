package ai

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

type turkishInputs struct {
	SecretPair struct {
		Input  string `json:"input"`
		Secret string `json:"secret"`
	} `json:"secret_pair"`
	Unchanged []string `json:"unchanged"`
}

func loadTurkishInputs(t *testing.T) turkishInputs {
	t.Helper()
	raw, err := os.ReadFile("testdata/turkish_inputs.json")
	if err != nil {
		t.Fatalf("turkish inputs could not be read: %v", err)
	}
	var inputs turkishInputs
	if err := json.Unmarshal(raw, &inputs); err != nil {
		t.Fatalf("turkish inputs could not be decoded: %v", err)
	}
	if inputs.SecretPair.Input == "" || inputs.SecretPair.Secret == "" || len(inputs.Unchanged) == 0 {
		t.Fatalf("turkish inputs should not be empty: %+v", inputs)
	}
	return inputs
}

func testMasker(t *testing.T) *Masker {
	t.Helper()
	masker, err := NewMasker(MaskConfig{AllowedFields: []string{"q", "message", "callback_url", "password", "session_id"}, MaxRunes: 120})
	if err != nil {
		t.Fatalf("masker could not be built: %v", err)
	}
	return masker
}

func TestMaskRejectsFieldsOutsideAllowList(t *testing.T) {
	masker := testMasker(t)
	if _, err := masker.Mask("comment", "hello"); !errors.Is(err, ErrFieldNotAllowed) {
		t.Fatalf("a field outside the allow list should be rejected, result: %v", err)
	}
}

func TestMaskRejectsSensitiveFieldNamesEvenIfAllowed(t *testing.T) {
	masker := testMasker(t)
	for _, field := range []string{"password", "session_id"} {
		if _, err := masker.Mask(field, "value"); !errors.Is(err, ErrSensitiveField) {
			t.Fatalf("field %s should be rejected even though it is on the allow list, result: %v", field, err)
		}
	}
	if _, err := NewMasker(MaskConfig{AllowedFields: []string{"q"}, MaxRunes: 0}); err == nil {
		t.Fatalf("a masker without a length limit should not be built")
	}
}

func TestMaskLimitsLengthInRunes(t *testing.T) {
	masker := testMasker(t)
	masked, err := masker.Mask("q", strings.Repeat("é", 500))
	if err != nil {
		t.Fatalf("masking failed: %v", err)
	}
	if utf8.RuneCountInString(masked.Text()) != 120 || !masked.Truncated() {
		t.Fatalf("the text should be cut to 120 characters and flagged as truncated, length %d", utf8.RuneCountInString(masked.Text()))
	}
	if !utf8.ValidString(masked.Text()) {
		t.Fatalf("the truncated text should remain valid UTF-8")
	}
}

func TestMaskStripsSecrets(t *testing.T) {
	masker := testMasker(t)
	turkish := loadTurkishInputs(t)
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"password pair", "user=alice&password=Hunter2!x", "Hunter2!x"},
		{"turkish password", turkish.SecretPair.Input, turkish.SecretPair.Secret},
		{"bearer", "Authorization: Bearer abcDEF123456ghiJKL", "abcDEF123456ghiJKL"},
		{"basic", "curl -H 'Authorization: Basic dXNlcjpwYXNzd29yZA=='", "dXNlcjpwYXNzd29yZA=="},
		{"cookie", "Cookie: sid=9f8e7d6c5b4a; theme=dark", "9f8e7d6c5b4a"},
		{"session", "cannot sign in with sessionid=4a5b6c7d8e9f0a1b", "4a5b6c7d8e9f0a1b"},
		{"celeris key", "my key is ck_live_ABCdef123456XYZ789", "ck_live_ABCdef123456XYZ789"},
		{"aws key", "key " + "AKIA" + "IOSFODNN7EXAMPLE" + " leaked", "AKIA" + "IOSFODNN7EXAMPLE"},
		{"jwt", "token " + "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIzNDU2", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0"},
		{"ipv4", "the request came from 203.0.113.77", "203.0.113.77"},
		{"ipv6", "source 2001:db8:85a3::8a2e:370:7334 was blocked", "2001:db8:85a3::8a2e:370:7334"},
		{"long hex", "hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "9f86d081884c7d659a2feaa0c55ad015"},
	}
	for _, tc := range cases {
		masked, err := masker.Mask("message", tc.input)
		if err != nil {
			t.Fatalf("%s: masking failed: %v", tc.name, err)
		}
		if strings.Contains(masked.Text(), tc.secret) {
			t.Fatalf("%s: the secret value should not remain in the output: %q", tc.name, masked.Text())
		}
		if masked.Redactions() == 0 {
			t.Fatalf("%s: at least one redaction should be counted", tc.name)
		}
	}
}

func TestMaskKeepsIPClassForContext(t *testing.T) {
	masker := testMasker(t)
	cases := map[string]string{
		"http://169.254.169.254/latest/meta-data/": "http://[ip:link-local]/latest/meta-data/",
		"http://127.0.0.1:8080/admin":              "http://[ip:loopback]:8080/admin",
		"http://10.0.0.5/internal":                 "http://[ip:private]/internal",
		"http://8.8.8.8/":                          "http://[ip:public]/",
		"http://[::1]/admin":                       "http://[[ip:loopback]]/admin",
	}
	for input, want := range cases {
		masked, err := masker.Mask("callback_url", input)
		if err != nil {
			t.Fatalf("masking failed: %v", err)
		}
		if masked.Text() != want {
			t.Fatalf("for %q expected %q, produced %q", input, want, masked.Text())
		}
	}
}

func TestMaskKeepsBenignAndPayloadText(t *testing.T) {
	masker := testMasker(t)
	unchanged := []string{
		"C++ book",
		"O'Neill hat",
		"RTX 4090 24GB",
		"iPhone 15 Pro Max 256 GB",
		"version 1.2.3 notes",
		"<script>alert(1)</script>",
		"' OR '1'='1' --",
		"../../../../etc/passwd",
		"; cat /etc/passwd",
		"delivery at 12:30:45",
		"token ring network card",
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
		"https://shop.example.com/hooks/orders?source=store&version=2",
		"basic authentication explained",
	}
	unchanged = append(unchanged, loadTurkishInputs(t).Unchanged...)
	for _, input := range unchanged {
		masked, err := masker.Mask("q", input)
		if err != nil {
			t.Fatalf("masking failed: %v", err)
		}
		if masked.Text() != input || masked.Redactions() != 0 {
			t.Fatalf("%q should stay unchanged, produced %q", input, masked.Text())
		}
	}
}

func TestMaskRepairsInvalidUTF8(t *testing.T) {
	masker := testMasker(t)
	masked, err := masker.Mask("q", "abc\xff\xfedef")
	if err != nil {
		t.Fatalf("masking failed: %v", err)
	}
	if !utf8.ValidString(masked.Text()) {
		t.Fatalf("the output should be valid UTF-8: %q", masked.Text())
	}
}
