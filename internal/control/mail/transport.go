package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/control/alerts"
)

const (
	SecuritySTARTTLS = "starttls"
	SecurityTLS      = "tls"
	SecurityNone     = "none"

	CodeAddressRefused      = "address_refused"
	CodeHostUnresolved      = "host_unresolved"
	CodeConnectFailed       = "connect_failed"
	CodeTLSFailed           = "tls_failed"
	CodeSTARTTLSUnsupported = "starttls_unsupported"
	CodeAuthUnsupported     = "auth_unsupported"
	CodeAuthFailed          = "auth_failed"
	CodeSenderRefused       = "sender_refused"
	CodeRecipientRefused    = "recipient_refused"
	CodeRecipientInvalid    = "recipient_invalid"
	CodeDataRefused         = "data_refused"
	CodeTimeout             = "timeout"
)

var hostShape = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Server struct {
	Host        string
	Port        int
	Security    string
	Username    string
	Password    string
	FromAddress string
	FromName    string
}

type Message struct {
	To      string
	Subject string
	Body    string
}

type SendError struct {
	Code string
}

func (e *SendError) Error() string {
	return "mail delivery failed: " + e.Code
}

func failure(code string) error {
	return &SendError{Code: code}
}

func Code(err error) string {
	var failed *SendError
	if errors.As(err, &failed) {
		return failed.Code
	}
	return ""
}

type Transport struct {
	Resolver Resolver
	Dial     func(ctx context.Context, network, address string) (net.Conn, error)
	Roots    *x509.CertPool
	Hello    string
	Timeout  time.Duration
	Now      func() time.Time
}

func ValidHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	return len(host) <= 253 && hostShape.MatchString(host)
}

func refusedClass(class string) bool {
	switch class {
	case "", "private", "shared":
		return false
	}
	return true
}

func internal(class string) bool {
	return class == "private" || class == "shared"
}

func (t *Transport) Addresses(ctx context.Context, host, security string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{literal}
	} else {
		resolver := t.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		found, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(found) == 0 {
			return nil, failure(CodeHostUnresolved)
		}
		addrs = found
	}
	for _, addr := range addrs {
		class := alerts.Classify(addr)
		if refusedClass(class) || security == SecurityNone && !internal(class) {
			return nil, failure(CodeAddressRefused)
		}
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, addr.Unmap())
	}
	return out, nil
}

func (t *Transport) timeout() time.Duration {
	if t.Timeout > 0 {
		return t.Timeout
	}
	return 30 * time.Second
}

func (t *Transport) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

func (t *Transport) dial(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error) {
	dial := t.Dial
	if dial == nil {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		dial = dialer.DialContext
	}
	var last error
	for _, addr := range addrs {
		conn, err := dial(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, classify(last, CodeConnectFailed)
}

func classify(err error, fallback string) error {
	if err == nil {
		return nil
	}
	if Code(err) != "" {
		return err
	}
	var timeout interface{ Timeout() bool }
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return failure(CodeTimeout)
	}
	return failure(fallback)
}

type plainAuth struct {
	username string
	password string
}

func (a plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.username + "\x00" + a.password), nil
}

func (a plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

func (t *Transport) tlsConfig(host string) *tls.Config {
	return &tls.Config{ServerName: host, RootCAs: t.Roots, MinVersion: tls.VersionTLS12}
}

func (t *Transport) Send(ctx context.Context, server Server, msg Message) error {
	if !validMailbox(msg.To) {
		return failure(CodeRecipientInvalid)
	}
	data, err := Build(server, msg, t.now(), messageID())
	if err != nil {
		return failure(CodeRecipientInvalid)
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout())
	defer cancel()
	addrs, err := t.Addresses(ctx, server.Host, server.Security)
	if err != nil {
		return err
	}
	conn, err := t.dial(ctx, addrs, server.Port)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if server.Security == SecurityTLS {
		secured := tls.Client(conn, t.tlsConfig(server.Host))
		if err := secured.HandshakeContext(ctx); err != nil {
			return classify(err, CodeTLSFailed)
		}
		conn = secured
	}
	client, err := smtp.NewClient(conn, server.Host)
	if err != nil {
		return classify(err, CodeConnectFailed)
	}
	defer client.Close()
	if err := client.Hello(t.helloName()); err != nil {
		return classify(err, CodeConnectFailed)
	}
	if server.Security == SecuritySTARTTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return failure(CodeSTARTTLSUnsupported)
		}
		if err := client.StartTLS(t.tlsConfig(server.Host)); err != nil {
			return classify(err, CodeTLSFailed)
		}
	}
	if server.Username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return failure(CodeAuthUnsupported)
		}
		if err := client.Auth(plainAuth{username: server.Username, password: server.Password}); err != nil {
			return classify(err, CodeAuthFailed)
		}
	}
	if err := client.Mail(server.FromAddress); err != nil {
		return classify(err, CodeSenderRefused)
	}
	if err := client.Rcpt(msg.To); err != nil {
		return classify(err, CodeRecipientRefused)
	}
	writer, err := client.Data()
	if err != nil {
		return classify(err, CodeDataRefused)
	}
	if _, err := writer.Write(data); err != nil {
		return classify(err, CodeDataRefused)
	}
	if err := writer.Close(); err != nil {
		return classify(err, CodeDataRefused)
	}
	client.Quit()
	return nil
}

func (t *Transport) helloName() string {
	if t.Hello != "" && ValidHost(t.Hello) {
		return t.Hello
	}
	return "localhost"
}

func messageID() string {
	raw := make([]byte, 16)
	rand.Read(raw)
	return hex.EncodeToString(raw)
}

func validMailbox(address string) bool {
	if address == "" || len(address) > 254 || strings.ContainsFunc(address, func(r rune) bool { return r < 0x21 || r == 0x7f || r == '<' || r == '>' || r == ',' }) {
		return false
	}
	parsed, err := mail.ParseAddress(address)
	return err == nil && parsed.Address == address && parsed.Name == ""
}

func ValidAddress(address string) bool {
	return utf8.ValidString(address) && validMailbox(address)
}

func headerText(value string, limit int) string {
	var b strings.Builder
	space := false
	for _, r := range value {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || unicode.IsSpace(r) {
			if !space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(out) > limit {
		out = string([]rune(out)[:limit])
	}
	return out
}

func domainOf(address string) string {
	_, domain, _ := strings.Cut(address, "@")
	return domain
}

func Build(server Server, msg Message, at time.Time, id string) ([]byte, error) {
	if !validMailbox(msg.To) {
		return nil, errors.New("recipient is not a plain address")
	}
	if !validMailbox(server.FromAddress) {
		return nil, errors.New("sender is not a plain address")
	}
	from := (&mail.Address{Name: headerText(server.FromName, 100), Address: server.FromAddress}).String()
	subject := mime.QEncoding.Encode("utf-8", headerText(msg.Subject, 200))
	var out bytes.Buffer
	header := func(name, value string) {
		out.WriteString(name)
		out.WriteString(": ")
		out.WriteString(value)
		out.WriteString("\r\n")
	}
	header("From", from)
	header("To", msg.To)
	header("Subject", subject)
	header("Date", at.UTC().Format(time.RFC1123Z))
	header("Message-ID", fmt.Sprintf("<%s@%s>", headerText(id, 64), domainOf(server.FromAddress)))
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	header("Auto-Submitted", "auto-generated")
	out.WriteString("\r\n")
	body := quotedprintable.NewWriter(&out)
	text := strings.ToValidUTF8(strings.ReplaceAll(msg.Body, "\r\n", "\n"), "\uFFFD")
	if _, err := body.Write([]byte(text)); err != nil {
		return nil, err
	}
	if err := body.Close(); err != nil {
		return nil, err
	}
	if !bytes.HasSuffix(out.Bytes(), []byte("\r\n")) {
		out.WriteString("\r\n")
	}
	return out.Bytes(), nil
}
