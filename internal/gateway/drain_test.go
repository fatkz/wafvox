package gateway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRefusedBodyIsTakenFromAClientThatAsksToClose(t *testing.T) {
	o := newOrigin(t, nil)
	front := httptest.NewServer(build(t, o))
	t.Cleanup(front.Close)
	body := `{"sku":"ABC-1234","quantity":2,"note":"` + strings.Repeat("a", 5000) + `"}`
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	head := fmt.Sprintf("POST /orders HTTP/1.1\r\nHost: shop.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
	if _, err := io.WriteString(conn, head+body[:1000]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	for start := 1000; start < len(body); start += 1000 {
		end := min(start+1000, len(body))
		if _, err := io.WriteString(conn, body[start:end]); err != nil {
			t.Fatalf("the client could not finish its body, bytes %d to %d: %v", start, end, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("the refusal did not reach the client: %v", err)
	}
	answer, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(answer), "BODY_TOO_LARGE") {
		t.Fatalf("answer %d %q %v", resp.StatusCode, answer, err)
	}
	if o.hits.Load() != 0 {
		t.Fatalf("the refused request reached the origin %d times", o.hits.Load())
	}
}

func TestRefusedBodyOfAnExpectingClientIsNotRequested(t *testing.T) {
	o := newOrigin(t, nil)
	front := httptest.NewServer(build(t, o))
	t.Cleanup(front.Close)
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "POST /orders HTTP/1.1\r\nHost: shop.example.com\r\nContent-Type: application/json\r\nContent-Length: 5041\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer for a client that waits before it sends its body: %v", err)
	}
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d: the client was asked to send a body that is refused anyway", resp.StatusCode)
	}
}
