package stage17

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/tests/kit"
)

func wsConnect(t *testing.T, base, host, target string, cfg *tls.Config) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	parsed, err := http.NewRequest(http.MethodGet, base+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", parsed.URL.Host, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", parsed.URL.RequestURI(), host, key)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	return conn, reader, resp
}

func TestWebSocketEchoThroughAgent(t *testing.T) {
	kit.ResetShopCounter(t)
	host := kit.Env(t, "GATEWAY_HOST")
	base := kit.Env(t, "GATEWAY_URL")
	cfg := kit.TLS(t, host, false)
	conn, reader, resp := wsConnect(t, base, host, "/ws/echo?room=test-1", cfg)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("websocket handshake failed: %d %s", resp.StatusCode, body)
	}
	payload := []byte("stage17-echo")
	wsMaskedWrite(t, conn, 0x81, payload)
	opcode, got := wsReadFrame(t, reader)
	if opcode != 0x81 || string(got) != string(payload) {
		t.Fatalf("echo mismatch: opcode %x got %q want %q", opcode, got, payload)
	}
	if kit.ShopCounter(t).Total != 1 {
		t.Fatalf("origin hit count %d, want 1", kit.ShopCounter(t).Total)
	}
}

func TestWebSocketRefusedByPolicy(t *testing.T) {
	kit.ResetShopCounter(t)
	host := kit.Env(t, "GATEWAY_HOST")
	base := kit.Env(t, "GATEWAY_URL")
	cfg := kit.TLS(t, host, false)
	_, _, resp := wsConnect(t, base, host, "/ws/echo?room=UPPER", cfg)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad room parameter accepted: %d", resp.StatusCode)
	}
	if kit.ShopCounter(t).Total != 0 {
		t.Fatalf("refused websocket reached origin")
	}
}

func TestEventStreamThroughAgent(t *testing.T) {
	kit.ResetShopCounter(t)
	host := kit.Env(t, "GATEWAY_HOST")
	base := kit.Env(t, "GATEWAY_URL")
	cfg := kit.TLS(t, host, false)
	req, err := http.NewRequest(http.MethodGet, base+"/events?count=2&gap=50", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Accept", "text/event-stream")
	client := kit.Client(cfg)
	client.Timeout = 30 * time.Second
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("event stream status %d: %s", resp.StatusCode, body)
	}
	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content type %q", ct)
	}
	reader := bufio.NewReader(resp.Body)
	first, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(first, "id: ") {
		t.Fatalf("first line: %q %v", first, err)
	}
	rest, _ := io.ReadAll(reader)
	if !strings.Contains(string(rest), "\"n\":2") {
		t.Fatalf("second event did not arrive: %q", rest)
	}
	if kit.ShopCounter(t).Total != 1 {
		t.Fatalf("origin hit count %d, want 1", kit.ShopCounter(t).Total)
	}
}

func TestEventStreamRefusedByPolicy(t *testing.T) {
	kit.ResetShopCounter(t)
	host := kit.Env(t, "GATEWAY_HOST")
	base := kit.Env(t, "GATEWAY_URL")
	cfg := kit.TLS(t, host, false)
	req, err := http.NewRequest(http.MethodGet, base+"/events?count=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	client := kit.Client(cfg)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad count accepted: %d", resp.StatusCode)
	}
	if kit.ShopCounter(t).Total != 0 {
		t.Fatalf("refused event stream reached origin")
	}
}

func wsMaskedWrite(t *testing.T, conn net.Conn, first byte, payload []byte) {
	t.Helper()
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	head := []byte{first}
	size := len(payload)
	switch {
	case size < 126:
		head = append(head, byte(size)|0x80)
	case size <= 0xffff:
		head = binary.BigEndian.AppendUint16(append(head, 126|0x80), uint16(size))
	default:
		head = binary.BigEndian.AppendUint64(append(head, 127|0x80), uint64(size))
	}
	head = append(head, mask[:]...)
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	head = append(head, masked...)
	if _, err := conn.Write(head); err != nil {
		t.Fatal(err)
	}
}

func wsReadFrame(t *testing.T, reader *bufio.Reader) (byte, []byte) {
	t.Helper()
	head := make([]byte, 2)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("reading frame header: %v", err)
	}
	size := uint64(head[1] & 0x7f)
	switch size {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(reader, ext); err != nil {
			t.Fatal(err)
		}
		size = uint64(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(reader, ext); err != nil {
			t.Fatal(err)
		}
		size = binary.BigEndian.Uint64(ext)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(reader, data); err != nil {
		t.Fatalf("reading frame payload (%d bytes): %v", size, err)
	}
	return head[0], data
}
