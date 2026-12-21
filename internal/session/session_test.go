package session

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)

func keys(t testing.TB, fill byte) Keys {
	t.Helper()
	k, err := Derive(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestMintedSessionCarries192RandomBitsAndVerifies(t *testing.T) {
	k := keys(t, 1)
	seen := map[string]bool{}
	for range 500 {
		s, token, err := k.Mint(start)
		if err != nil {
			t.Fatal(err)
		}
		if len(s.ID) != 24 || seen[string(s.ID[:])] {
			t.Fatalf("session ID must be 192 bits and unique")
		}
		seen[string(s.ID[:])] = true
		if !regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`).MatchString(token) || len(token) > 128 {
			t.Fatalf("unexpected token format: %q", token)
		}
		back, err := k.Parse(token, start.Add(time.Minute))
		if err != nil || back.ID != s.ID || !back.Issued.Equal(start) {
			t.Fatalf("token could not be verified: %v %+v", err, back)
		}
	}
	zero := 0
	for id := range seen {
		for _, b := range []byte(id) {
			if b == 0 {
				zero++
			}
		}
	}
	if zero > 500*24/20 {
		t.Fatalf("IDs do not look random: %d zero bytes", zero)
	}
}

func TestTokenIsRejectedWhenForgedTamperedOrFromAnotherEnvironment(t *testing.T) {
	k, other := keys(t, 1), keys(t, 2)
	s, token, _ := k.Mint(start)
	if _, err := other.Parse(token, start); !errors.Is(err, ErrForged) {
		t.Fatalf("token minted with another environment's key was accepted: %v", err)
	}
	for position := range len(token) {
		if token[position] == '.' {
			continue
		}
		replacement := byte('A')
		if token[position] == 'A' {
			replacement = 'B'
		}
		tampered := token[:position] + string(replacement) + token[position+1:]
		if _, err := k.Parse(tampered, start); err == nil {
			t.Fatalf("token altered at position %d was accepted", position)
		}
	}
	for _, bad := range []string{"", ".", "abc", token + "A", token[:len(token)-1], strings.Replace(token, ".", "_", 1), strings.Repeat("A", len(token)), "\x00" + token[1:]} {
		if _, err := k.Parse(bad, start); err == nil {
			t.Fatalf("malformed token was accepted: %q", bad)
		}
	}
	raw, _ := base64.RawURLEncoding.DecodeString(token[:strings.IndexByte(token, '.')])
	raw[0] = 2
	forged := base64.RawURLEncoding.EncodeToString(raw) + token[strings.IndexByte(token, '.'):]
	if _, err := k.Parse(forged, start); err == nil {
		t.Fatal("token with an altered version was accepted")
	}
	future := s
	future.Issued, future.Seen = start.Add(time.Hour), start.Add(time.Hour)
	if _, err := k.Parse(k.Encode(future), start); !errors.Is(err, ErrForged) {
		t.Fatalf("token minted in the future was accepted: %v", err)
	}
	backwards := s
	backwards.Seen = s.Issued.Add(-time.Minute)
	if _, err := k.Parse(k.Encode(backwards), start); !errors.Is(err, ErrForged) {
		t.Fatalf("token with inconsistent times was accepted: %v", err)
	}
}

func TestIdleAndAbsoluteLifetimesAreEnforcedAtTheBoundary(t *testing.T) {
	k := keys(t, 1)
	s, token, _ := k.Mint(start)
	if _, err := k.Parse(token, start.Add(Idle-time.Second)); err != nil {
		t.Fatalf("rejected before the idle limit: %v", err)
	}
	if _, err := k.Parse(token, start.Add(Idle)); !errors.Is(err, ErrExpired) {
		t.Fatalf("accepted at the idle limit: %v", err)
	}
	current := s
	now := start
	for now.Before(start.Add(Absolute - 20*time.Minute)) {
		now = now.Add(20 * time.Minute)
		parsed, err := k.Parse(k.Encode(current), now)
		if err != nil {
			t.Fatalf("renewed session was rejected at %s: %v", now.Sub(start), err)
		}
		if !parsed.Stale(now) {
			t.Fatal("no renewal is due after 20 minutes")
		}
		current = parsed.Touch(now)
		if current.ID != s.ID || !current.Issued.Equal(start) {
			t.Fatal("renewal changed the ID or the start time")
		}
	}
	if _, err := k.Parse(k.Encode(current.Touch(start.Add(Absolute-time.Second))), start.Add(Absolute-time.Second)); err != nil {
		t.Fatalf("rejected before the absolute lifetime elapsed: %v", err)
	}
	if _, err := k.Parse(k.Encode(current.Touch(start.Add(Absolute-time.Second))), start.Add(Absolute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("accepted once the absolute lifetime elapsed: %v", err)
	}
	fresh, _, _ := k.Mint(start)
	if fresh.Stale(start.Add(RefreshAfter-time.Second)) || !fresh.Stale(start.Add(RefreshAfter)) {
		t.Fatal("unexpected renewal threshold")
	}
}

func TestAliasIsStablePerEnvironmentAndNeverRevealsTheIdentifier(t *testing.T) {
	k, other := keys(t, 1), keys(t, 2)
	s, token, _ := k.Mint(start)
	ref := k.Ref(s)
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(ref) || ref != k.Ref(s.Touch(start.Add(time.Hour))) {
		t.Fatalf("unexpected alias format or stability: %q", ref)
	}
	if other.Ref(s) == ref {
		t.Fatal("two environments produced the same alias")
	}
	second, _, _ := k.Mint(start)
	if k.Ref(second) == ref {
		t.Fatal("two sessions produced the same alias")
	}
	encoded := base64.RawURLEncoding.EncodeToString(s.ID[:])
	if strings.Contains(ref, encoded) || strings.Contains(token, ref) {
		t.Fatal("alias contains the raw ID or the token contains the alias")
	}
}

func TestCookieAttributesFollowTheHostPrefixRules(t *testing.T) {
	_, token, _ := keys(t, 1).Mint(start)
	cookie := SetCookie(token)
	if cookie != "__Host-wafsid="+token+"; Path=/; Secure; HttpOnly; SameSite=Lax" || strings.Contains(strings.ToLower(cookie), "domain") {
		t.Fatalf("unexpected cookie attributes: %q", cookie)
	}
	if clear := ClearCookie(); !strings.HasPrefix(clear, "__Host-wafsid=;") || !strings.Contains(clear, "Max-Age=0") || !strings.Contains(clear, "Secure") || strings.Contains(strings.ToLower(clear), "domain") {
		t.Fatalf("unexpected clearing cookie: %q", clear)
	}
}

func TestExtractAndStripHandleSharedCookieHeaders(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		token string
		found bool
		left  []string
	}{
		{"only our cookie", []string{"__Host-wafsid=abc.def"}, "abc.def", true, nil},
		{"in the middle", []string{"theme=dark; __Host-wafsid=abc.def; lang=en"}, "abc.def", true, []string{"theme=dark; lang=en"}},
		{"separate line", []string{"theme=dark", "__Host-wafsid=abc.def"}, "abc.def", true, []string{"theme=dark"}},
		{"no cookie", []string{"theme=dark; lang=en"}, "", false, []string{"theme=dark; lang=en"}},
		{"similar name", []string{"x__Host-wafsid=1; __Host-wafsid2=2"}, "", false, []string{"x__Host-wafsid=1; __Host-wafsid2=2"}},
		{"sent twice", []string{"__Host-wafsid=a.b; __Host-wafsid=c.d"}, "", true, nil},
		{"no header", nil, "", false, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			header := http.Header{}
			if c.lines != nil {
				header["Cookie"] = append([]string{}, c.lines...)
			}
			token, found := Extract(header)
			if token != c.token || found != c.found {
				t.Fatalf("extraction: %q %v", token, found)
			}
			Strip(header)
			if got := header["Cookie"]; strings.Join(got, "|") != strings.Join(c.left, "|") {
				t.Fatalf("cookie header sent to the origin: %q", got)
			}
		})
	}
}

func TestNavigationDetection(t *testing.T) {
	cases := []struct {
		method string
		header map[string]string
		want   bool
	}{
		{"GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Accept": "text/html"}, true},
		{"GET", map[string]string{"Sec-Fetch-Mode": "cors", "Accept": "text/html"}, false},
		{"GET", map[string]string{"Accept": "text/html,application/xhtml+xml"}, true},
		{"GET", map[string]string{"Accept": "application/json"}, false},
		{"GET", map[string]string{}, false},
		{"POST", map[string]string{"Sec-Fetch-Mode": "navigate"}, false},
	}
	for _, c := range cases {
		r, _ := http.NewRequest(c.method, "https://shop.example.com/", nil)
		for name, value := range c.header {
			r.Header.Set(name, value)
		}
		if Navigation(r) != c.want {
			t.Errorf("navigation detection for %s %v must be %v", c.method, c.header, c.want)
		}
	}
}

func TestProtectKeepsClientSpecificResponsesOutOfSharedCaches(t *testing.T) {
	cases := map[string]string{
		"":                                     "private",
		"public, max-age=300":                  "private, max-age=300",
		"max-age=60, s-maxage=600":             "private, max-age=60",
		"Public, S-MaxAge=10, must-revalidate": "private, must-revalidate",
		"private, max-age=60":                  "private, max-age=60",
		"no-store":                             "no-store",
		"no-cache":                             "private, no-cache",
	}
	for given, want := range cases {
		header := http.Header{}
		if given != "" {
			header.Set("Cache-Control", given)
		}
		Protect(header)
		if got := header.Get("Cache-Control"); got != want {
			t.Errorf("for %q want %q, got %q", given, want, got)
		}
	}
	if Private(http.Header{"Cache-Control": {"public"}}) || !Private(http.Header{"Cache-Control": {"max-age=1, Private"}}) {
		t.Fatal("unexpected shared cache detection")
	}
}

func TestDeriveRefusesShortKeys(t *testing.T) {
	if _, err := Derive(make([]byte, 31)); err == nil {
		t.Fatal("short key was accepted")
	}
}

func BenchmarkParse(b *testing.B) {
	k := keys(b, 1)
	_, token, _ := k.Mint(start)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := k.Parse(token, start); err != nil {
			b.Fatal(err)
		}
	}
}
