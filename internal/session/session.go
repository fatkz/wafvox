package session

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
)

const (
	CookieName   = "__Host-wafsid"
	Idle         = 30 * time.Minute
	Absolute     = 24 * time.Hour
	RefreshAfter = 5 * time.Minute
	skew         = 30 * time.Second
	version      = 1
	idSize       = 24
	payloadSize  = 1 + idSize + 8 + 8
	macSize      = sha256.Size
)

var (
	ErrMalformed = errors.New("session token could not be read")
	ErrForged    = errors.New("session token could not be verified")
	ErrExpired   = errors.New("session has expired")

	encoding   = base64.RawURLEncoding.Strict()
	payloadLen = encoding.EncodedLen(payloadSize)
	tokenLen   = payloadLen + 1 + encoding.EncodedLen(macSize)
)

type Keys struct {
	sign  [sha256.Size]byte
	alias [sha256.Size]byte
}

type Session struct {
	ID     [idSize]byte
	Issued time.Time
	Seen   time.Time
}

func derive(master []byte, label string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte(label))
	var out [sha256.Size]byte
	mac.Sum(out[:0])
	return out
}

func Derive(master []byte) (Keys, error) {
	if len(master) < 32 {
		return Keys{}, errors.New("session key must be at least 32 bytes")
	}
	return Keys{sign: derive(master, "wafsid-sign-v1"), alias: derive(master, "wafsid-ref-v1")}, nil
}

func (k Keys) tag(payload []byte) [macSize]byte {
	mac := hmac.New(sha256.New, k.sign[:])
	mac.Write(payload)
	var out [macSize]byte
	mac.Sum(out[:0])
	return out
}

func (k Keys) Encode(s Session) string {
	var payload [payloadSize]byte
	payload[0] = version
	copy(payload[1:], s.ID[:])
	binary.BigEndian.PutUint64(payload[1+idSize:], uint64(s.Issued.Unix()))
	binary.BigEndian.PutUint64(payload[1+idSize+8:], uint64(s.Seen.Unix()))
	tag := k.tag(payload[:])
	out := make([]byte, tokenLen)
	encoding.Encode(out, payload[:])
	out[payloadLen] = '.'
	encoding.Encode(out[payloadLen+1:], tag[:])
	return string(out)
}

func (k Keys) Mint(now time.Time) (Session, string, error) {
	s := Session{Issued: now.Truncate(time.Second), Seen: now.Truncate(time.Second)}
	if _, err := rand.Read(s.ID[:]); err != nil {
		return Session{}, "", err
	}
	return s, k.Encode(s), nil
}

func (k Keys) Parse(token string, now time.Time) (Session, error) {
	if len(token) != tokenLen || token[payloadLen] != '.' {
		return Session{}, ErrMalformed
	}
	var payload [payloadSize]byte
	var tag [macSize]byte
	if _, err := encoding.Decode(payload[:], []byte(token[:payloadLen])); err != nil {
		return Session{}, ErrMalformed
	}
	if _, err := encoding.Decode(tag[:], []byte(token[payloadLen+1:])); err != nil {
		return Session{}, ErrMalformed
	}
	want := k.tag(payload[:])
	if subtle.ConstantTimeCompare(tag[:], want[:]) != 1 {
		return Session{}, ErrForged
	}
	if payload[0] != version {
		return Session{}, ErrMalformed
	}
	var s Session
	copy(s.ID[:], payload[1:1+idSize])
	s.Issued = time.Unix(int64(binary.BigEndian.Uint64(payload[1+idSize:])), 0)
	s.Seen = time.Unix(int64(binary.BigEndian.Uint64(payload[1+idSize+8:])), 0)
	if s.Seen.Before(s.Issued) || s.Issued.After(now.Add(skew)) || s.Seen.After(now.Add(skew)) {
		return Session{}, ErrForged
	}
	if !now.Before(s.Issued.Add(Absolute)) || !now.Before(s.Seen.Add(Idle)) {
		return Session{}, ErrExpired
	}
	return s, nil
}

func (k Keys) Ref(s Session) string {
	mac := hmac.New(sha256.New, k.alias[:])
	mac.Write(s.ID[:])
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	return hex.EncodeToString(sum[:])
}

func (s Session) Stale(now time.Time) bool {
	return !now.Before(s.Seen.Add(RefreshAfter))
}

func (s Session) Touch(now time.Time) Session {
	s.Seen = now.Truncate(time.Second)
	return s
}

func (s Session) Deadline() time.Time {
	return s.Issued.Add(Absolute)
}

func SetCookie(token string) string {
	return CookieName + "=" + token + "; Path=/; Secure; HttpOnly; SameSite=Lax"
}

func ClearCookie() string {
	return CookieName + "=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
}

func Extract(header http.Header) (token string, found bool) {
	for _, line := range header["Cookie"] {
		rest := line
		for rest != "" {
			var part string
			part, rest, _ = strings.Cut(rest, ";")
			part = strings.TrimSpace(part)
			if name, value, ok := strings.Cut(part, "="); ok && name == CookieName {
				if found {
					return "", true
				}
				token, found = value, true
			}
		}
	}
	return token, found
}

func Strip(header http.Header) {
	lines := header["Cookie"]
	if len(lines) == 0 {
		return
	}
	kept := lines[:0]
	for _, line := range lines {
		if !strings.Contains(line, CookieName) {
			kept = append(kept, line)
			continue
		}
		parts := strings.Split(line, ";")
		out := parts[:0]
		for _, part := range parts {
			if name, _, _ := strings.Cut(strings.TrimSpace(part), "="); name != CookieName {
				out = append(out, strings.TrimSpace(part))
			}
		}
		if len(out) > 0 {
			kept = append(kept, strings.Join(out, "; "))
		}
	}
	if len(kept) == 0 {
		header.Del("Cookie")
		return
	}
	header["Cookie"] = kept
}

func Navigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	for _, accept := range r.Header["Accept"] {
		if strings.Contains(accept, "text/html") {
			return true
		}
	}
	return false
}

func shared(directives []string) bool {
	for _, directive := range directives {
		name, _, _ := strings.Cut(directive, "=")
		if name == "private" || name == "no-store" {
			return false
		}
	}
	return true
}

func directives(header http.Header) []string {
	var out []string
	for _, line := range header["Cache-Control"] {
		for _, part := range strings.Split(line, ",") {
			if part = strings.ToLower(strings.TrimSpace(part)); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func Private(header http.Header) bool {
	return !shared(directives(header))
}

func Protect(header http.Header) {
	current := directives(header)
	if !shared(current) {
		return
	}
	out := []string{"private"}
	for _, directive := range current {
		name, _, _ := strings.Cut(directive, "=")
		if name == "public" || name == "s-maxage" {
			continue
		}
		out = append(out, directive)
	}
	header.Set("Cache-Control", strings.Join(out, ", "))
}
