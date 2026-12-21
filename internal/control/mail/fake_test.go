package mail_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/control/coretest"
	"wafcore/internal/control/mail"
)

type fakeNet struct {
	mu      sync.Mutex
	hosts   map[string][]netip.Addr
	targets map[netip.Addr]string
	dials   atomic.Int64
	next    atomic.Int64
}

var network = &fakeNet{hosts: map[string][]netip.Addr{}, targets: map[netip.Addr]string{}}

func (n *fakeNet) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	found, ok := n.hosts[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return append([]netip.Addr(nil), found...), nil
}

func (n *fakeNet) Dial(ctx context.Context, _, address string) (net.Conn, error) {
	n.dials.Add(1)
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	target, ok := n.targets[addr.Unmap()]
	n.mu.Unlock()
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", target)
}

func (n *fakeNet) name(addrs ...string) string {
	host := coretest.Unique("relay") + ".example.test"
	n.alias(host, addrs...)
	return host
}

func (n *fakeNet) alias(host string, addrs ...string) {
	parsed := make([]netip.Addr, 0, len(addrs))
	for _, item := range addrs {
		parsed = append(parsed, netip.MustParseAddr(item))
	}
	n.mu.Lock()
	n.hosts[host] = parsed
	n.mu.Unlock()
}

func (n *fakeNet) private() netip.Addr {
	value := n.next.Add(1)
	return netip.AddrFrom4([4]byte{10, 200, byte(value >> 8), byte(value)})
}

var (
	authorityOnce sync.Once
	authorityCert *x509.Certificate
	authorityKey  *ecdsa.PrivateKey
	authorityPool *x509.CertPool
)

func roots(t testing.TB) *x509.CertPool {
	t.Helper()
	authorityOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail test root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			panic(err)
		}
		authorityCert, _ = x509.ParseCertificate(der)
		authorityKey = key
		authorityPool = x509.NewCertPool()
		authorityPool.AddCert(authorityCert)
	})
	return authorityPool
}

func leaf(t testing.TB, host string) tls.Certificate {
	t.Helper()
	roots(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authorityCert, &key.PublicKey, authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type fakeOptions struct {
	startTLS bool
	implicit bool
	user     string
	pass     string
}

type received struct {
	From  string
	To    []string
	Data  string
	TLS   bool
	Login string
}

type fakeSMTP struct {
	t      testing.TB
	opts   fakeOptions
	host   string
	addr   netip.Addr
	ln     net.Listener
	config *tls.Config
	mu     sync.Mutex
	mails  []received
	logins []string
}

func newFake(t testing.TB, opts fakeOptions) *fakeSMTP {
	t.Helper()
	f := &fakeSMTP{t: t, opts: opts, addr: network.private()}
	f.host = network.name(f.addr.String())
	f.config = &tls.Config{Certificates: []tls.Certificate{leaf(t, f.host)}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if opts.implicit {
		ln = tls.NewListener(ln, f.config)
	}
	f.ln = ln
	f.up()
	t.Cleanup(func() {
		f.down()
		ln.Close()
	})
	go f.serve()
	return f
}

func (f *fakeSMTP) up() {
	network.mu.Lock()
	network.targets[f.addr] = f.ln.Addr().String()
	network.mu.Unlock()
}

func (f *fakeSMTP) down() {
	network.mu.Lock()
	delete(network.targets, f.addr)
	network.mu.Unlock()
}

func (f *fakeSMTP) received() []received {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]received(nil), f.mails...)
}

func (f *fakeSMTP) attempts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.logins...)
}

func (f *fakeSMTP) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeSMTP) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	secure := f.opts.implicit
	text := textproto.NewConn(conn)
	reply := func(format string, args ...any) { text.PrintfLine(format, args...) }
	reply("220 fake.example.test ESMTP")
	current := received{TLS: secure}
	login := ""
	for {
		line, err := text.ReadLine()
		if err != nil {
			return
		}
		verb, rest, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			lines := []string{"fake.example.test"}
			if f.opts.startTLS && !secure {
				lines = append(lines, "STARTTLS")
			}
			if f.opts.user != "" {
				lines = append(lines, "AUTH PLAIN")
			}
			lines = append(lines, "8BITMIME")
			for i, item := range lines {
				sep := "-"
				if i == len(lines)-1 {
					sep = " "
				}
				reply("250%s%s", sep, item)
			}
		case "STARTTLS":
			if !f.opts.startTLS || secure {
				reply("502 not supported")
				continue
			}
			reply("220 ready")
			upgraded := tls.Server(conn, f.config)
			if err := upgraded.Handshake(); err != nil {
				return
			}
			conn, secure = upgraded, true
			current.TLS = true
			text = textproto.NewConn(conn)
		case "AUTH":
			mech, initial, _ := strings.Cut(rest, " ")
			if !strings.EqualFold(mech, "PLAIN") || f.opts.user == "" {
				reply("504 unsupported")
				continue
			}
			decoded, err := base64.StdEncoding.DecodeString(initial)
			if err != nil {
				reply("501 malformed")
				continue
			}
			parts := strings.Split(string(decoded), "\x00")
			f.mu.Lock()
			f.logins = append(f.logins, strings.Join(parts, "|"))
			f.mu.Unlock()
			if len(parts) == 3 && parts[1] == f.opts.user && parts[2] == f.opts.pass {
				login = parts[1]
				reply("235 accepted")
				continue
			}
			reply("535 5.7.8 authentication failed")
		case "MAIL":
			if f.opts.user != "" && login == "" {
				reply("530 authentication required")
				continue
			}
			current.From = angle(rest)
			reply("250 ok")
		case "RCPT":
			current.To = append(current.To, angle(rest))
			reply("250 ok")
		case "DATA":
			reply("354 go ahead")
			data, err := text.ReadDotBytes()
			if err != nil {
				return
			}
			current.Data, current.Login = string(data), login
			f.mu.Lock()
			f.mails = append(f.mails, current)
			f.mu.Unlock()
			current = received{TLS: secure}
			reply("250 queued")
		case "RSET", "NOOP":
			reply("250 ok")
		case "QUIT":
			reply("221 bye")
			return
		default:
			reply("502 unknown")
		}
	}
}

func transport(t testing.TB) *mail.Transport {
	return &mail.Transport{Resolver: network, Dial: network.Dial, Roots: roots(t), Hello: "panel.test.invalid", Timeout: 5 * time.Second}
}

func serverOf(f *fakeSMTP, security string) mail.Server {
	port := 587
	if security == "tls" {
		port = 465
	}
	return mail.Server{Host: f.host, Port: port, Security: security, Username: f.opts.user, Password: f.opts.pass, FromAddress: "alerts@example.com", FromName: "Shop security"}
}

func reader(data string) *bufio.Reader {
	return bufio.NewReader(strings.NewReader(data))
}

func angle(text string) string {
	start, end := strings.IndexByte(text, '<'), strings.IndexByte(text, '>')
	if start < 0 || end < start {
		return ""
	}
	return text[start+1 : end]
}
