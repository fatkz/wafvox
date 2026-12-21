package enroll_test

import (
	"bytes"
	"crypto/sha256"
	"regexp"
	"strings"
	"testing"
	"time"

	"wafcore/internal/enroll"
)

var joinShape = regexp.MustCompile(`^wafj_[0-9a-f]{16}_[0-9a-f]{64}$`)

func joinValue(t *testing.T) enroll.JoinToken {
	t.Helper()
	made, err := enroll.NewJoinToken()
	if err != nil {
		t.Fatal(err)
	}
	if !joinShape.MatchString(made.Text) || len(made.Hash) != sha256.Size || len(made.Selector) != 16 {
		t.Fatalf("unexpected shape, length %d, digest %d, selector %d", len(made.Text), len(made.Hash), len(made.Selector))
	}
	return made
}

func TestJoinTokenShapeAndParsing(t *testing.T) {
	first, second := joinValue(t), joinValue(t)
	if first.Text == second.Text || first.Selector == second.Selector || bytes.Equal(first.Hash, second.Hash) {
		t.Fatal("two generated values are not independent")
	}
	sum := sha256.Sum256([]byte(first.Text))
	if !bytes.Equal(first.Hash, sum[:]) || first.Selector != first.Text[5:21] {
		t.Fatal("stored digest or selector does not belong to the generated value")
	}
	selector, hash, ok := enroll.ParseJoinToken("  " + first.Text + "\n")
	if !ok || selector != first.Selector || !bytes.Equal(hash, first.Hash) {
		t.Fatalf("a generated value was not parsed back: %v %q", ok, selector)
	}
	if strings.Contains(first.Text[21:], first.Selector) {
		t.Fatal("selector is repeated in the secret part")
	}
}

func TestJoinTokenParsingRejectsOtherShapes(t *testing.T) {
	good := joinValue(t)
	broken := map[string]string{
		"empty":              "",
		"enrollment code":    "ABCDE-FGHJK-MNPQR-STVWX",
		"other prefix":       "wafk_" + good.Text[5:],
		"upper case":         strings.ToUpper(good.Text),
		"upper case digits":  good.Text[:22] + strings.ToUpper(good.Text[22:]),
		"too short":          good.Text[:len(good.Text)-1],
		"too long":           good.Text + "0",
		"missing separator":  good.Text[:21] + "0" + good.Text[22:],
		"not hexadecimal":    good.Text[:30] + "z" + good.Text[31:],
		"space inside":       good.Text[:30] + " " + good.Text[31:],
		"selector not hex":   good.Text[:6] + "g" + good.Text[7:],
		"two values":         good.Text + " " + good.Text,
		"prefix only":        enroll.JoinPrefix,
		"line break inside":  good.Text[:40] + "\n" + good.Text[41:],
		"trailing separator": good.Text[:len(good.Text)-1] + "_",
	}
	for name, text := range broken {
		if selector, hash, ok := enroll.ParseJoinToken(text); ok || selector != "" || hash != nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestJoinMatchesOnlyTheStoredDigest(t *testing.T) {
	good, other := joinValue(t), joinValue(t)
	if !enroll.JoinMatches(good.Hash, good.Hash) {
		t.Fatal("the stored digest does not match itself")
	}
	flipped := append([]byte(nil), good.Hash...)
	flipped[len(flipped)-1] ^= 1
	cases := map[string][2][]byte{
		"another value":        {good.Hash, other.Hash},
		"last bit differs":     {good.Hash, flipped},
		"unknown selector":     {nil, good.Hash},
		"nothing presented":    {good.Hash, nil},
		"both missing":         {nil, nil},
		"short stored digest":  {good.Hash[:16], good.Hash[:16]},
		"empty stored digest":  {[]byte{}, []byte{}},
		"prefix of the digest": {good.Hash, good.Hash[:31]},
	}
	for name, pair := range cases {
		if enroll.JoinMatches(pair[0], pair[1]) {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestJoinLifetimeIsBounded(t *testing.T) {
	for hours, want := range map[int]time.Duration{1: time.Hour, 24: 24 * time.Hour, 2160: 90 * 24 * time.Hour} {
		if got, ok := enroll.JoinLifetime(hours); !ok || got != want {
			t.Errorf("%d hours: %v %v", hours, got, ok)
		}
	}
	for _, hours := range []int{0, -1, 2161, 1 << 40} {
		if _, ok := enroll.JoinLifetime(hours); ok {
			t.Errorf("%d hours was accepted", hours)
		}
	}
	if enroll.MinJoinLifetime != time.Hour || enroll.MaxJoinLifetime != 90*24*time.Hour {
		t.Fatalf("documented bounds changed: %v %v", enroll.MinJoinLifetime, enroll.MaxJoinLifetime)
	}
}

func TestJoinStatusPrecedence(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)
	earlier := now.Add(-time.Minute)
	two := 2
	cases := []struct {
		name    string
		expires time.Time
		revoked *time.Time
		limit   *int
		uses    int
		want    string
	}{
		{"fresh", now.Add(time.Hour), nil, nil, 0, enroll.JoinActive},
		{"used without a limit", now.Add(time.Hour), nil, nil, 5000, enroll.JoinActive},
		{"one use left", now.Add(time.Hour), nil, &two, 1, enroll.JoinActive},
		{"limit reached", now.Add(time.Hour), nil, &two, 2, enroll.JoinExhausted},
		{"at the expiry instant", now, nil, nil, 0, enroll.JoinExpired},
		{"expired and used up", earlier, nil, &two, 2, enroll.JoinExpired},
		{"revoked while valid", now.Add(time.Hour), &earlier, nil, 0, enroll.JoinRevoked},
		{"revoked, expired and used up", earlier, &earlier, &two, 2, enroll.JoinRevoked},
	}
	for _, tc := range cases {
		if got := enroll.JoinStatus(now, tc.expires, tc.revoked, tc.limit, tc.uses); got != tc.want {
			t.Errorf("%s: %q, expected %q", tc.name, got, tc.want)
		}
	}
}
