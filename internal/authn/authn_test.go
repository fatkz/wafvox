package authn

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestPasswordHashVerifiesOnlyTheSamePassword(t *testing.T) {
	first, err := HashPassword("correct horse battery staple 42")
	if err != nil {
		t.Fatal(err)
	}
	second, _ := HashPassword("correct horse battery staple 42")
	if first == second {
		t.Fatal("same password produced the same hash, salt is not used")
	}
	if !strings.HasPrefix(first, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected hash format: %s", first[:40])
	}
	if !VerifyPassword(first, "correct horse battery staple 42") {
		t.Fatal("correct password was rejected")
	}
	for _, wrong := range []string{"correct horse battery staple 43", "", "CORRECT HORSE BATTERY STAPLE 42"} {
		if VerifyPassword(first, wrong) {
			t.Errorf("wrong password was accepted: %q", wrong)
		}
	}
	for _, broken := range []string{"", "plain text", "$argon2id$v=19$m=19456,t=2,p=1$broken$broken", "$argon2i$v=19$m=19456,t=2,p=1$YWFhYWFhYWFhYWFhYWFhYQ$YWFh", strings.Replace(first, "m=19456", "m=0", 1), strings.Replace(first, "m=19456", "m=99999999", 1)} {
		if VerifyPassword(broken, "correct horse battery staple 42") {
			t.Errorf("corrupt hash was accepted: %q", broken)
		}
	}
	VerifyAbsent("any")
}

func TestPasswordPolicy(t *testing.T) {
	if err := PasswordPolicy("correct horse battery staple"); err != nil {
		t.Fatalf("suitable password was rejected: %v", err)
	}
	for _, bad := range []string{"short", "elevenchars", strings.Repeat("a", 20), strings.Repeat("é", 300), "invalid\xff\xfepassword123"} {
		if PasswordPolicy(bad) == nil {
			t.Errorf("weak password was accepted: %q", bad)
		}
	}
}

func TestTokensAreUniqueAndStoredAsDigest(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		token, digest, err := Token("ses_")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(token, "ses_") || len(token) != 4+43 || seen[token] || len(digest) != 32 || !bytes.Equal(digest, HashToken(token)) || bytes.Contains(digest, []byte(token)) {
			t.Fatalf("unexpected token: %q", token)
		}
		seen[token] = true
	}
	code, err := Code(3, 4)
	if err != nil || len(code) != 14 || strings.Count(code, "-") != 2 || strings.ContainsAny(code, "01OIL") {
		t.Fatalf("unexpected code: %q %v", code, err)
	}
	if NormalizeCode(" ab2c-d3ef ") != "AB2CD3EF" {
		t.Fatalf("code normalization: %q", NormalizeCode(" ab2c-d3ef "))
	}
}

func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	vectors := map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"}
	for at, want := range vectors {
		if got := TOTPCode(secret, TOTPStepAt(time.Unix(at, 0))); got != want {
			t.Errorf("code for %d is %s, expected %s", at, got, want)
		}
	}
}

func TestTOTPVerifyAllowsOneStepSkewAndRejectsReuse(t *testing.T) {
	secret, err := TOTPSecret()
	if err != nil || len(secret) != 20 {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_015, 0)
	step := TOTPStepAt(now)
	for offset := int64(-1); offset <= 1; offset++ {
		if got, ok := TOTPVerify(secret, TOTPCode(secret, step+offset), now, 0); !ok || got != step+offset {
			t.Errorf("skew of %d steps was rejected", offset)
		}
	}
	for _, offset := range []int64{-2, 2, 10} {
		if _, ok := TOTPVerify(secret, TOTPCode(secret, step+offset), now, 0); ok {
			t.Errorf("skew of %d steps was accepted", offset)
		}
	}
	used, _ := TOTPVerify(secret, TOTPCode(secret, step), now, 0)
	if _, ok := TOTPVerify(secret, TOTPCode(secret, step), now, used); ok {
		t.Fatal("used code was accepted again")
	}
	if _, ok := TOTPVerify(secret, TOTPCode(secret, step-1), now, used); ok {
		t.Fatal("code older than the used one was accepted")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := TOTPVerify(secret, bad, now, 0); ok {
			t.Errorf("invalid code was accepted: %q", bad)
		}
	}
	uri := TOTPURI("wafvox", "alice@example.com", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/wafvox:alice@example.com?") || !strings.Contains(uri, "issuer=wafvox") || !strings.Contains(uri, "period=30") || strings.Contains(uri, hex.EncodeToString(secret)) {
		t.Fatalf("unexpected setup address: %s", uri)
	}
}

func TestSealedSecretOpensOnlyWithSameKey(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	sealed, err := Seal(key, []byte("secret seed"))
	if err != nil {
		t.Fatal(err)
	}
	again, _ := Seal(key, []byte("secret seed"))
	if bytes.Equal(sealed, again) || bytes.Contains(sealed, []byte("secret")) {
		t.Fatal("ciphertext repeats or contains plaintext")
	}
	plain, err := Open(key, sealed)
	if err != nil || string(plain) != "secret seed" {
		t.Fatalf("could not open: %q %v", plain, err)
	}
	if _, err := Open(bytes.Repeat([]byte{8}, 32), sealed); err == nil {
		t.Fatal("opened with the wrong key")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := Open(key, sealed); err == nil {
		t.Fatal("tampered data was opened")
	}
	if _, err := Open(key, []byte{1, 2}); err == nil {
		t.Fatal("short data was opened")
	}
}
