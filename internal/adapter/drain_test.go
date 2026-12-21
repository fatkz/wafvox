package adapter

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
	f := newAPI(t)
	f.decide = func(w http.ResponseWriter, req wireCheck) {
		writeJSON(w, 200, decisionJSON(req.RequestID, `"mode":"enforce","action":"block","would_action":"block","client_status":403,"rule_id":"x"`))
	}
	up := &origin{}
	front := httptest.NewServer(build(t, up, nil, f.server.URL))
	t.Cleanup(front.Close)
	body := strings.Repeat("a", 60000)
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
	for start := 1000; start < len(body); start += 10000 {
		end := min(start+10000, len(body))
		if _, err := io.WriteString(conn, body[start:end]); err != nil {
			t.Fatalf("the client could not finish its body, bytes %d to %d: %v", start, end, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("the refusal did not reach the client: %v", err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("answer %d %v", resp.StatusCode, err)
	}
	if up.calls.Load() != 0 {
		t.Fatalf("the refused request reached the application %d times", up.calls.Load())
	}
}
