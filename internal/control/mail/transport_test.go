package mail_test

import (
	"context"
	"mime"
	netmail "net/mail"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/mail"
)

func parse(t *testing.T, data string) *netmail.Message {
	t.Helper()
	message, err := netmail.ReadMessage(reader(data))
	if err != nil {
		t.Fatalf("delivered message cannot be parsed: %v\n%s", err, data)
	}
	return message
}

func headerBlock(data string) string {
	head, _, _ := strings.Cut(strings.ReplaceAll(data, "\r\n", "\n"), "\n\n")
	return head
}

func TestStartTLSDeliversWithLoginAndFixedHeaders(t *testing.T) {
	f := newFake(t, fakeOptions{startTLS: true, user: "relay-user", pass: "relay secret 1"})
	msg := mail.Message{To: "owner@example.com", Subject: "Password reset", Body: "Hello,\nline two\n.\nend of message\n"}
	if err := transport(t).Send(context.Background(), serverOf(f, "starttls"), msg); err != nil {
		t.Fatalf("delivery over STARTTLS failed: %v", err)
	}
	got := f.received()
	if len(got) != 1 {
		t.Fatalf("the server must receive exactly one message, got %d", len(got))
	}
	m := got[0]
	if !m.TLS || m.Login != "relay-user" || m.From != "alerts@example.com" || len(m.To) != 1 || m.To[0] != "owner@example.com" {
		t.Fatalf("envelope is wrong: tls=%v login=%q from=%q to=%v", m.TLS, m.Login, m.From, m.To)
	}
	parsed := parse(t, m.Data)
	from, err := netmail.ParseAddress(parsed.Header.Get("From"))
	if err != nil || from.Address != "alerts@example.com" || from.Name != "Shop security" {
		t.Fatalf("From header is wrong: %q %v", parsed.Header.Get("From"), err)
	}
	if parsed.Header.Get("To") != "owner@example.com" || parsed.Header.Get("Subject") != "Password reset" {
		t.Fatalf("To or Subject header is wrong: %q %q", parsed.Header.Get("To"), parsed.Header.Get("Subject"))
	}
	if parsed.Header.Get("Date") == "" || parsed.Header.Get("Message-Id") == "" || !strings.HasPrefix(parsed.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("fixed headers are missing: %v", parsed.Header)
	}
	body := strings.ReplaceAll(m.Data, "\r\n", "\n")
	if !strings.Contains(body, "\nline two\n.\nend of message") {
		t.Fatalf("body was not delivered intact:\n%s", m.Data)
	}
}

func TestRefusedLoginIsReportedAndNothingIsSent(t *testing.T) {
	f := newFake(t, fakeOptions{startTLS: true, user: "relay-user", pass: "the right one"})
	server := serverOf(f, "starttls")
	server.Password = "a wrong one"
	err := transport(t).Send(context.Background(), server, mail.Message{To: "owner@example.com", Subject: "x", Body: "x"})
	if mail.Code(err) != "auth_failed" {
		t.Fatalf("a refused login must be reported as auth_failed, got %v", err)
	}
	if len(f.received()) != 0 {
		t.Fatal("nothing may be sent after a refused login")
	}
}

func TestStartTLSIsRequiredWhenChosen(t *testing.T) {
	f := newFake(t, fakeOptions{user: "relay-user", pass: "relay secret 1"})
	err := transport(t).Send(context.Background(), serverOf(f, "starttls"), mail.Message{To: "owner@example.com", Subject: "x", Body: "x"})
	if mail.Code(err) != "starttls_unsupported" {
		t.Fatalf("a server without STARTTLS must be refused, got %v", err)
	}
	if len(f.attempts()) != 0 || len(f.received()) != 0 {
		t.Fatalf("the password must not travel in clear text: logins %v", f.attempts())
	}
}

func TestImplicitTLSDelivers(t *testing.T) {
	f := newFake(t, fakeOptions{implicit: true, user: "relay-user", pass: "relay secret 1"})
	if err := transport(t).Send(context.Background(), serverOf(f, "tls"), mail.Message{To: "owner@example.com", Subject: "Alert", Body: "x"}); err != nil {
		t.Fatalf("delivery over implicit TLS failed: %v", err)
	}
	got := f.received()
	if len(got) != 1 || !got[0].TLS || got[0].Login != "relay-user" {
		t.Fatalf("implicit TLS delivery is wrong: %+v", got)
	}
}

func TestCertificateIsVerifiedAgainstRootsAndHostName(t *testing.T) {
	f := newFake(t, fakeOptions{startTLS: true, user: "relay-user", pass: "relay secret 1"})
	other := network.name(f.addr.String())
	server := serverOf(f, "starttls")
	server.Host = other
	if err := transport(t).Send(context.Background(), server, mail.Message{To: "owner@example.com", Subject: "x", Body: "x"}); mail.Code(err) != "tls_failed" {
		t.Fatalf("a certificate for another name must be refused, got %v", err)
	}
	untrusted := transport(t)
	untrusted.Roots = nil
	if err := untrusted.Send(context.Background(), serverOf(f, "starttls"), mail.Message{To: "owner@example.com", Subject: "x", Body: "x"}); mail.Code(err) != "tls_failed" {
		t.Fatalf("a certificate outside the system roots must be refused, got %v", err)
	}
	if len(f.attempts()) != 0 || len(f.received()) != 0 {
		t.Fatal("no login and no message may follow a failed certificate check")
	}
}

func TestServerDownIsConnectFailure(t *testing.T) {
	host := network.name(network.private().String())
	server := mail.Server{Host: host, Port: 587, Security: "starttls", FromAddress: "alerts@example.com"}
	if err := transport(t).Send(context.Background(), server, mail.Message{To: "owner@example.com", Subject: "x", Body: "x"}); mail.Code(err) != "connect_failed" {
		t.Fatalf("an unreachable server must be reported as connect_failed, got %v", err)
	}
}

func TestHeaderInjectionCannotAddHeadersOrRecipients(t *testing.T) {
	f := newFake(t, fakeOptions{startTLS: true, user: "relay-user", pass: "relay secret 1"})
	server := serverOf(f, "starttls")
	server.FromName = "Ops\r\nBcc: other@example.net\r\n"
	msg := mail.Message{To: "owner@example.com", Subject: "Alert\r\nBcc: victim@example.net\nX-Extra: 1", Body: "Body\r\n\r\nBcc: body@example.net\n"}
	if err := transport(t).Send(context.Background(), server, msg); err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	got := f.received()
	if len(got) != 1 || len(got[0].To) != 1 || got[0].To[0] != "owner@example.com" {
		t.Fatalf("only the stored recipient may be addressed: %+v", got)
	}
	head := headerBlock(got[0].Data)
	for _, line := range strings.Split(head, "\n") {
		name, _, _ := strings.Cut(line, ":")
		if strings.EqualFold(strings.TrimSpace(name), "Bcc") || strings.EqualFold(strings.TrimSpace(name), "X-Extra") {
			t.Fatalf("an injected header reached the message:\n%s", head)
		}
	}
	parsed := parse(t, got[0].Data)
	subject, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject"))
	if err != nil || strings.ContainsAny(subject, "\r\n") || !strings.HasPrefix(subject, "Alert") {
		t.Fatalf("subject is wrong: %q %v", subject, err)
	}
	from, err := netmail.ParseAddress(parsed.Header.Get("From"))
	if err != nil || from.Address != "alerts@example.com" || strings.ContainsAny(from.Name, "\r\n") {
		t.Fatalf("From header is wrong: %q %v", parsed.Header.Get("From"), err)
	}
	if parsed.Header.Get("To") != "owner@example.com" {
		t.Fatalf("To header is wrong: %q", parsed.Header.Get("To"))
	}
	if data, err := mail.Build(server, mail.Message{To: "owner@example.com\r\nBcc: x@example.net", Subject: "x", Body: "x"}, time.Now(), "id"); err == nil {
		t.Fatalf("a recipient with a line break must be refused:\n%s", data)
	}
	if err := transport(t).Send(context.Background(), server, mail.Message{To: "owner@example.com>\r\nRCPT TO:<x@example.net", Subject: "x", Body: "x"}); mail.Code(err) != "recipient_invalid" {
		t.Fatalf("an invalid recipient must not be sent, got %v", err)
	}
	if len(f.received()) != 1 {
		t.Fatal("the invalid recipient produced a message")
	}
}

func TestAddressChecksRefuseInternalTargets(t *testing.T) {
	msg := mail.Message{To: "owner@example.com", Subject: "x", Body: "x"}
	for _, item := range []struct {
		name     string
		host     string
		security string
	}{
		{"loopback name", network.name("127.0.0.1"), "starttls"},
		{"metadata name", network.name("169.254.169.254"), "starttls"},
		{"metadata v6", network.name("fd00:ec2::254"), "tls"},
		{"link-local", network.name("169.254.10.10"), "starttls"},
		{"unspecified", network.name("0.0.0.0"), "starttls"},
		{"multicast", network.name("224.0.0.1"), "starttls"},
		{"mixed", network.name("10.9.9.9", "127.0.0.1"), "starttls"},
		{"loopback literal", "127.0.0.1", "starttls"},
		{"v6 loopback literal", "::1", "tls"},
		{"public without encryption", network.name("93.184.216.34"), "none"},
	} {
		before := network.dials.Load()
		err := transport(t).Send(context.Background(), mail.Server{Host: item.host, Port: 587, Security: item.security, FromAddress: "alerts@example.com"}, msg)
		if mail.Code(err) != "address_refused" {
			t.Fatalf("%s must be refused, got %v", item.name, err)
		}
		if network.dials.Load() != before {
			t.Fatalf("%s was dialled", item.name)
		}
	}
	plain := newFake(t, fakeOptions{user: "relay-user", pass: "relay secret 1"})
	if err := transport(t).Send(context.Background(), serverOf(plain, "none"), msg); err != nil {
		t.Fatalf("a private relay without encryption must be allowed: %v", err)
	}
	if got := plain.received(); len(got) != 1 || got[0].TLS || got[0].Login != "relay-user" {
		t.Fatalf("private relay delivery is wrong: %+v", got)
	}
	public := network.name("93.184.216.34")
	if err := transport(t).Send(context.Background(), mail.Server{Host: public, Port: 587, Security: "starttls", FromAddress: "alerts@example.com"}, msg); mail.Code(err) != "connect_failed" {
		t.Fatalf("a public server with STARTTLS must be tried, got %v", err)
	}
}
