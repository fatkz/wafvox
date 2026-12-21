package alerts

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func Sign(secret string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return SignatureScheme + "=" + hex.EncodeToString(mac.Sum(nil))
}

func Verify(secret, timestamp, signature string, body []byte, now time.Time, tolerance time.Duration) bool {
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || secret == "" || !strings.HasPrefix(signature, SignatureScheme+"=") {
		return false
	}
	if !hmac.Equal([]byte(signature), []byte(Sign(secret, seconds, body))) {
		return false
	}
	drift := now.Sub(time.Unix(seconds, 0))
	return drift <= tolerance && drift >= -tolerance
}

func newSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return SecretPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

type sealer struct {
	aead      cipher.AEAD
	digestKey []byte
}

func newSealer(key []byte) (*sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("key for sealing endpoint signing values must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	derived := hmac.New(sha256.New, key)
	derived.Write([]byte("wafcore-alert-endpoint\x00address-digest"))
	return &sealer{aead: aead, digestKey: derived.Sum(nil)}, nil
}

const (
	purposeSecret = "signing-value"
	purposeURL    = "address"
)

func bound(purpose, org, id string) []byte {
	return []byte("wafcore-alert-endpoint\x00" + purpose + "\x00" + org + "\x00" + id)
}

func (s *sealer) seal(purpose, org, id, plain string) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, []byte(plain), bound(purpose, org, id)), nil
}

func (s *sealer) open(purpose, org, id string, sealed []byte) (string, error) {
	size := s.aead.NonceSize()
	if len(sealed) < size {
		return "", errors.New("sealed value is too short")
	}
	plain, err := s.aead.Open(nil, sealed[:size], sealed[size:], bound(purpose, org, id))
	if err != nil {
		return "", errors.New("sealed value could not be opened")
	}
	return string(plain), nil
}

func (s *sealer) sealAddress(org, id, address string) ([]byte, []byte, error) {
	sealed, err := s.seal(purposeURL, org, id, address)
	if err != nil {
		return nil, nil, err
	}
	mac := hmac.New(sha256.New, s.digestKey)
	mac.Write([]byte(org + "\x00" + address))
	return sealed, mac.Sum(nil), nil
}

func (s *sealer) openAddress(org, id string, sealed []byte) (string, error) {
	return s.open(purposeURL, org, id, sealed)
}

type sender struct {
	guard   *Guard
	roots   *x509.CertPool
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	timeout time.Duration
	limit   int64
}

type sent struct {
	delivered   bool
	retry       bool
	statusClass string
	errorClass  string
	refusal     string
	duration    time.Duration
}

func statusClass(code int) string {
	if code < 200 || code > 599 {
		return ""
	}
	return strconv.Itoa(code/100) + "xx"
}

func (s *sender) send(ctx context.Context, address, secret, key, event string, body []byte, now time.Time, signed bool) sent {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	began := time.Now()
	target, err := s.guard.Check(ctx, address)
	if err != nil {
		return sent{retry: true, errorClass: ErrorTargetRefused, refusal: RefusalClass(err), duration: time.Since(began)}
	}
	pinned := netip.AddrPortFrom(target.Addr, target.Port).String()
	dial := s.dial
	if dial == nil {
		dialer := &net.Dialer{Timeout: s.timeout, Control: func(_, connecting string, _ syscall.RawConn) error {
			if connecting != pinned {
				return errors.New("connection left the checked address")
			}
			return nil
		}}
		dial = dialer.DialContext
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, "tcp", pinned) },
		TLSClientConfig:        &tls.Config{RootCAs: s.roots, ServerName: target.Host, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    s.timeout,
		ResponseHeaderTimeout:  s.timeout,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
		MaxConnsPerHost:        1,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: s.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL.String(), io.NopCloser(bytes.NewReader(body)))
	if err != nil {
		return sent{errorClass: ErrorTargetRefused, refusal: "syntax", duration: time.Since(began)}
	}
	request.ContentLength = int64(len(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", UserAgent)
	if signed {
		request.Header.Set(HeaderTimestamp, strconv.FormatInt(now.Unix(), 10))
		request.Header.Set(HeaderSignature, Sign(secret, now.Unix(), body))
		request.Header.Set(HeaderEvent, event)
		request.Header.Set(HeaderIdempotency, key)
	}
	response, err := client.Do(request)
	return s.answer(ctx, began, response, err)
}

func (s *sender) answer(ctx context.Context, began time.Time, response *http.Response, err error) sent {
	if err == nil && ctx.Err() != nil {
		response.Body.Close()
		err = ctx.Err()
	}
	if err != nil {
		var network net.Error
		if ctx.Err() != nil || errors.As(err, &network) && network.Timeout() {
			return sent{retry: true, errorClass: ErrorTimeout, duration: time.Since(began)}
		}
		return sent{retry: true, errorClass: ErrorConnection, duration: time.Since(began)}
	}
	out := sent{statusClass: statusClass(response.StatusCode), duration: time.Since(began)}
	_, _ = io.CopyN(io.Discard, response.Body, s.limit)
	response.Body.Close()
	switch {
	case response.StatusCode >= 200 && response.StatusCode < 300:
		out.delivered = true
	case response.StatusCode >= 300 && response.StatusCode < 400:
		out.errorClass = ErrorRedirectRefused
	case response.StatusCode == http.StatusRequestTimeout || response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500:
		out.errorClass, out.retry = ErrorStatus, true
	default:
		out.errorClass = ErrorStatus
	}
	return out
}
