package gateway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const streamKey = "dGhlIHNhbXBsZSBub25jZQ=="

type streamWorld struct {
	origin  *origin
	gateway *Gateway
	front   *httptest.Server
}

func streamBuild(t *testing.T, limits StreamOptions, handler http.HandlerFunc) *streamWorld {
	t.Helper()
	o := newOrigin(t, handler)
	target, err := url.Parse(o.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Options{Target: target, Transport: o.server.Client().Transport, RecordCapacity: 64, Streams: limits})
	if err != nil {
		t.Fatal(err)
	}
	g.Swap(snapshot(t))
	front := httptest.NewServer(g)
	t.Cleanup(front.Close)
	t.Cleanup(g.CloseStreams)
	return &streamWorld{origin: o, gateway: g, front: front}
}

func streamEcho(greeting string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, "connection cannot be taken over", http.StatusInternalServerError)
			return
		}
		defer conn.Close()
		io.WriteString(buffered, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: fixed\r\nSet-Cookie: room=7; Path=/\r\n\r\n"+greeting)
		if buffered.Flush() != nil {
			return
		}
		io.Copy(conn, buffered.Reader)
	}
}

type streamPeer struct {
	conn   net.Conn
	reader *bufio.Reader
	reply  *http.Response
	body   string
}

func (w *streamWorld) upgrade(t *testing.T, target string, headers map[string]string) *streamPeer {
	t.Helper()
	conn, err := net.Dial("tcp", w.front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	lines := []string{"GET " + target + " HTTP/1.1", "Host: shop.example.com"}
	sent := map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": streamKey, "Sec-WebSocket-Version": "13"}
	for name, value := range headers {
		sent[name] = value
	}
	for name, value := range sent {
		if value != "" {
			lines = append(lines, name+": "+value)
		}
	}
	if _, err := io.WriteString(conn, strings.Join(lines, "\r\n")+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	reply, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("no answer to the opening request: %v", err)
	}
	peer := &streamPeer{conn: conn, reader: reader, reply: reply}
	if reply.StatusCode != http.StatusSwitchingProtocols {
		data, _ := io.ReadAll(reply.Body)
		peer.body = string(data)
	}
	return peer
}

func (p *streamPeer) expect(t *testing.T, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(p.reader, got); err != nil || string(got) != want {
		t.Fatalf("tunnel delivered %q (%v), want %q", got, err, want)
	}
}

func (p *streamPeer) closed(t *testing.T, within time.Duration) time.Duration {
	t.Helper()
	began := time.Now()
	p.conn.SetReadDeadline(began.Add(within))
	if _, err := p.reader.ReadByte(); err != io.EOF {
		t.Fatalf("tunnel was not closed by the gateway within %s: %v", within, err)
	}
	return time.Since(began)
}

func streamAwait(t *testing.T, g *Gateway, line string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(scrape(g), line+"\n") {
		if time.Now().After(deadline) {
			t.Fatalf("metric %q was not reached:\n%s", line, scrape(g))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRefusedOpeningRequestOpensNoOriginConnection(t *testing.T) {
	w := streamBuild(t, StreamOptions{}, streamEcho(""))
	for target, want := range map[string]int{"/ws/echo?room=UPPER": 400, "/ws/echo?room=%3Cscript%3Ealert(1)%3C%2Fscript%3E": 403, "/ws/echo?debug=1": 400} {
		peer := w.upgrade(t, target, nil)
		if peer.reply.StatusCode != want || peer.reply.Header.Get("Upgrade") != "" {
			t.Fatalf("%s: status %d upgrade %q, want %d: %s", target, peer.reply.StatusCode, peer.reply.Header.Get("Upgrade"), want, peer.body)
		}
		rec := record(t, w.gateway, peer.reply.Header.Get("X-Request-Id"))
		if rec.Action != "block" || rec.Applied != "block" || rec.RouteID != "ws-echo-v1" || rec.HTTPStatus != want {
			t.Fatalf("%s: unexpected record %+v", target, rec)
		}
	}
	if w.origin.hits.Load() != 0 {
		t.Fatalf("a refused opening request reached the origin %d times", w.origin.hits.Load())
	}
	text := scrape(w.gateway)
	for _, line := range []string{`waf_streams_open{kind="websocket"} 0`, `waf_streams_opened_total{kind="websocket"} 0`, `waf_streams_refused_total 0`} {
		if !strings.Contains(text, line+"\n") {
			t.Fatalf("metrics are missing %q", line)
		}
	}
}

func TestAllowedSocketIsTunnelledBothWays(t *testing.T) {
	w := streamBuild(t, StreamOptions{}, streamEcho("welcome"))
	peer := w.upgrade(t, "/ws/echo?room=lobby-1", map[string]string{"X-Forwarded-For": "203.0.113.9", "X-Request-Id": "req_client"})
	reply := peer.reply
	if reply.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(reply.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(reply.Header.Get("Connection"), "upgrade") {
		t.Fatalf("opening request was not switched: %d %v %s", reply.StatusCode, reply.Header, peer.body)
	}
	if reply.Header.Get("Sec-WebSocket-Accept") != "fixed" || reply.Header.Get("Set-Cookie") != "room=7; Path=/" || reply.Header.Get("Content-Length") != "" {
		t.Fatalf("handshake answer of the origin was changed: %v", reply.Header)
	}
	id := reply.Header.Get("X-Request-Id")
	if !requestID.MatchString(id) {
		t.Fatalf("unexpected request id %q", id)
	}
	peer.expect(t, "welcome")
	for _, message := range []string{"first message", strings.Repeat("x", 20_000), "last"} {
		if _, err := io.WriteString(peer.conn, message); err != nil {
			t.Fatal(err)
		}
		peer.expect(t, message)
	}
	rec := record(t, w.gateway, id)
	if rec.Action != "allow" || rec.Applied != "allow" || rec.RouteID != "ws-echo-v1" || rec.HTTPStatus != http.StatusSwitchingProtocols || rec.ReasonCode != "POLICY_OK" {
		t.Fatalf("unexpected record while the stream is open: %+v", rec)
	}
	seen := w.origin.last.Load()
	if w.origin.hits.Load() != 1 || seen.Header.Get("X-Request-Id") != id || !strings.EqualFold(seen.Header.Get("Upgrade"), "websocket") || seen.Header.Get("Sec-WebSocket-Key") != streamKey || seen.Host != "shop.example.com" {
		t.Fatalf("origin saw %d requests, last %v", w.origin.hits.Load(), seen.Header)
	}
	if forwarded := seen.Header.Get("X-Forwarded-For"); forwarded == "" || strings.Contains(forwarded, "203.0.113.9") {
		t.Fatalf("client-chosen address reached the origin: %q", forwarded)
	}
	streamAwait(t, w.gateway, `waf_streams_open{kind="websocket"} 1`)
	peer.conn.Close()
	streamAwait(t, w.gateway, `waf_streams_closed_total{kind="websocket",reason="client"} 1`)
	streamAwait(t, w.gateway, `waf_streams_open{kind="websocket"} 0`)
	text := scrape(w.gateway)
	for _, forbidden := range []string{"ws-echo-v1", "lobby-1", id} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("stream metrics carry %q", forbidden)
		}
	}
	if !strings.Contains(text, `waf_streams_opened_total{kind="websocket"} 1`+"\n") {
		t.Fatalf("opened counter is wrong:\n%s", text)
	}
}

func TestIdleSocketIsClosedByTheGateway(t *testing.T) {
	w := streamBuild(t, StreamOptions{Idle: 200 * time.Millisecond}, streamEcho(""))
	peer := w.upgrade(t, "/ws/echo", nil)
	if peer.reply.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d: %s", peer.reply.StatusCode, peer.body)
	}
	io.WriteString(peer.conn, "ping")
	peer.expect(t, "ping")
	if waited := peer.closed(t, 5*time.Second); waited < 150*time.Millisecond {
		t.Fatalf("tunnel was closed after %s, before the idle time", waited)
	}
	streamAwait(t, w.gateway, `waf_streams_closed_total{kind="websocket",reason="idle"} 1`)
	streamAwait(t, w.gateway, `waf_streams_open{kind="websocket"} 0`)
}

func TestSocketLifetimeIsLimitedEvenWhenBusy(t *testing.T) {
	w := streamBuild(t, StreamOptions{Idle: 10 * time.Second, Lifetime: 400 * time.Millisecond}, streamEcho(""))
	peer := w.upgrade(t, "/ws/echo", nil)
	if peer.reply.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d: %s", peer.reply.StatusCode, peer.body)
	}
	began := time.Now()
	for {
		if _, err := io.WriteString(peer.conn, "busy"); err != nil {
			break
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(peer.reader, got); err != nil {
			break
		}
		if time.Since(began) > 5*time.Second {
			t.Fatal("a busy tunnel outlived its lifetime limit")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if lasted := time.Since(began); lasted < 300*time.Millisecond {
		t.Fatalf("tunnel ended after %s, before the lifetime limit", lasted)
	}
	streamAwait(t, w.gateway, `waf_streams_closed_total{kind="websocket",reason="lifetime"} 1`)
}

func TestStreamCapRefusesTheNextStream(t *testing.T) {
	w := streamBuild(t, StreamOptions{Max: 1}, streamEcho(""))
	first := w.upgrade(t, "/ws/echo", nil)
	if first.reply.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d: %s", first.reply.StatusCode, first.body)
	}
	second := w.upgrade(t, "/ws/echo", nil)
	if second.reply.StatusCode != http.StatusServiceUnavailable || second.reply.Header.Get("Retry-After") == "" {
		t.Fatalf("stream over the cap: %d %v", second.reply.StatusCode, second.reply.Header)
	}
	rec := record(t, w.gateway, second.reply.Header.Get("X-Request-Id"))
	if rec.Action != "allow" || rec.Applied != "unavailable" || rec.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("unexpected record for the refused stream: %+v", rec)
	}
	if w.origin.hits.Load() != 1 {
		t.Fatalf("the stream over the cap reached the origin: %d", w.origin.hits.Load())
	}
	streamAwait(t, w.gateway, `waf_streams_refused_total 1`)
	streamAwait(t, w.gateway, `waf_streams_limit 1`)
	first.conn.Close()
	streamAwait(t, w.gateway, `waf_streams_open{kind="websocket"} 0`)
	deadline := time.Now().Add(5 * time.Second)
	for {
		third := w.upgrade(t, "/ws/echo", nil)
		if third.reply.StatusCode == http.StatusSwitchingProtocols {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slot was not released: %d", third.reply.StatusCode)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUpgradeIsRefusedUnlessTheRouteDeclaresIt(t *testing.T) {
	w := streamBuild(t, StreamOptions{}, streamEcho(""))
	plain := w.upgrade(t, "/search?q=pen", nil)
	if plain.reply.StatusCode != http.StatusForbidden {
		t.Fatalf("upgrade on an ordinary route: %d %s", plain.reply.StatusCode, plain.body)
	}
	rec := record(t, w.gateway, plain.reply.Header.Get("X-Request-Id"))
	if rec.Action != "block" || rec.Origin != "policy" || rec.ReasonCode != ReasonUpgradeUndeclared || rec.RouteID != "search-v1" || rec.RuleID != streamRule {
		t.Fatalf("unexpected record: %+v", rec)
	}
	events := w.upgrade(t, "/events", nil)
	if events.reply.StatusCode != http.StatusForbidden {
		t.Fatalf("upgrade on an event stream route: %d %s", events.reply.StatusCode, events.body)
	}
	for name, headers := range map[string]map[string]string{
		"no upgrade":    {"Upgrade": "", "Connection": "keep-alive"},
		"other version": {"Sec-WebSocket-Version": "8"},
		"short key":     {"Sec-WebSocket-Key": "c2hvcnQ="},
		"other target":  {"Upgrade": "h2c"},
	} {
		peer := w.upgrade(t, "/ws/echo", headers)
		if peer.reply.StatusCode != http.StatusBadRequest || !strings.Contains(peer.body, ReasonUpgradeRequired) {
			t.Fatalf("%s: %d %s", name, peer.reply.StatusCode, peer.body)
		}
		rec := record(t, w.gateway, peer.reply.Header.Get("X-Request-Id"))
		if rec.Action != "block" || rec.Origin != "validation" || rec.ReasonCode != ReasonUpgradeRequired || rec.Field != "header.upgrade" {
			t.Fatalf("%s: unexpected record: %+v", name, rec)
		}
	}
	if w.origin.hits.Load() != 0 {
		t.Fatalf("a refused upgrade reached the origin %d times", w.origin.hits.Load())
	}
}

func TestOriginThatDoesNotSwitchIsRelayedWithoutATunnel(t *testing.T) {
	w := streamBuild(t, StreamOptions{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"sign_in"}`)
	})
	peer := w.upgrade(t, "/ws/echo", nil)
	if peer.reply.StatusCode != http.StatusUnauthorized || peer.body != `{"error":"sign_in"}` {
		t.Fatalf("origin answer was not relayed: %d %q", peer.reply.StatusCode, peer.body)
	}
	rec := record(t, w.gateway, peer.reply.Header.Get("X-Request-Id"))
	if rec.Applied != "allow" || rec.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("unexpected record: %+v", rec)
	}
	streamAwait(t, w.gateway, `waf_streams_opened_total{kind="websocket"} 0`)
	again := w.upgrade(t, "/ws/echo", nil)
	if again.reply.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the slot of a stream that never opened was kept: %d", again.reply.StatusCode)
	}
}

func TestShutdownClosesOpenStreams(t *testing.T) {
	w := streamBuild(t, StreamOptions{}, streamEcho(""))
	peer := w.upgrade(t, "/ws/echo", nil)
	if peer.reply.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d: %s", peer.reply.StatusCode, peer.body)
	}
	streamAwait(t, w.gateway, `waf_streams_open{kind="websocket"} 1`)
	w.gateway.CloseStreams()
	peer.closed(t, 5*time.Second)
	streamAwait(t, w.gateway, `waf_streams_closed_total{kind="websocket",reason="shutdown"} 1`)
	late := w.upgrade(t, "/ws/echo", nil)
	if late.reply.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a stream was opened during shutdown: %d", late.reply.StatusCode)
	}
}

func (w *streamWorld) events(t *testing.T, target string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, w.front.URL+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "shop.example.com"
	req.Header.Set("Accept", "text/event-stream")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestFirstEventArrivesBeforeTheStreamEnds(t *testing.T) {
	release := make(chan struct{})
	w := streamBuild(t, StreamOptions{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		io.WriteString(w, "data: two\n\n")
	})
	resp := w.events(t, "/events?count=2")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream; charset=utf-8" || resp.Header.Get("X-Accel-Buffering") != "no" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected stream answer: %d %v", resp.StatusCode, resp.Header)
	}
	reader := bufio.NewReader(resp.Body)
	first, err := reader.ReadString('\n')
	if err != nil || first != "data: one\n" {
		t.Fatalf("first event did not arrive while the origin was still streaming: %q %v", first, err)
	}
	id := resp.Header.Get("X-Request-Id")
	streamAwait(t, w.gateway, `waf_streams_open{kind="sse"} 1`)
	deadline := time.Now().Add(5 * time.Second)
	for {
		rec := httptest.NewRecorder()
		w.gateway.Admin().ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/decisions/"+id, nil))
		if rec.Code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("decision was not recorded while the stream was open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rec := record(t, w.gateway, id); rec.Action != "allow" || rec.Applied != "allow" || rec.RouteID != "events-v1" || rec.HTTPStatus != http.StatusOK || rec.ResponseAction != "" {
		t.Fatalf("unexpected record: %+v", rec)
	}
	close(release)
	rest, err := io.ReadAll(reader)
	if err != nil || string(rest) != "\ndata: two\n\n" {
		t.Fatalf("rest of the stream: %q %v", rest, err)
	}
	streamAwait(t, w.gateway, `waf_streams_closed_total{kind="sse",reason="origin"} 1`)
	streamAwait(t, w.gateway, `waf_streams_open{kind="sse"} 0`)
	if w.origin.hits.Load() != 1 {
		t.Fatalf("origin hits %d", w.origin.hits.Load())
	}
}

func TestRefusedEventRequestNeverReachesTheOrigin(t *testing.T) {
	w := streamBuild(t, StreamOptions{}, nil)
	for target, want := range map[string]int{"/events?count=0": 400, "/events?count=many": 400, "/events?count=2&topic=news": 400} {
		resp := w.events(t, target)
		if resp.StatusCode != want || resp.Header.Get("X-Accel-Buffering") != "" {
			t.Fatalf("%s: status %d, want %d", target, resp.StatusCode, want)
		}
	}
	if w.origin.hits.Load() != 0 {
		t.Fatalf("a refused event request reached the origin %d times", w.origin.hits.Load())
	}
}

func TestSilentEventStreamIsClosedAndAnOrdinaryAnswerIsNotAStream(t *testing.T) {
	w := streamBuild(t, StreamOptions{Idle: 200 * time.Millisecond}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("count") == "1" {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"events":[]}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: only\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	began := time.Now()
	resp := w.events(t, "/events")
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "data: only\n\n" {
		t.Fatalf("silent stream: %q %v", body, err)
	}
	if lasted := time.Since(began); lasted < 150*time.Millisecond || lasted > 5*time.Second {
		t.Fatalf("silent stream lasted %s", lasted)
	}
	streamAwait(t, w.gateway, `waf_streams_closed_total{kind="sse",reason="idle"} 1`)
	plain := w.events(t, "/events?count=1")
	body, _ = io.ReadAll(plain.Body)
	if plain.StatusCode != http.StatusOK || string(body) != `{"events":[]}` || plain.Header.Get("X-Accel-Buffering") != "" {
		t.Fatalf("ordinary answer on an event route: %d %q %v", plain.StatusCode, body, plain.Header)
	}
	streamAwait(t, w.gateway, `waf_streams_opened_total{kind="sse"} 1`)
}

func TestStreamLimitsComeFromTheEnvironment(t *testing.T) {
	env := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}
	got, err := StreamLimits(env(nil))
	if err != nil || got != (StreamOptions{}) {
		t.Fatalf("defaults: %+v %v", got, err)
	}
	if limits := newStreams(got); limits.max != DefaultStreamMax || limits.idle != DefaultStreamIdle || limits.lifetime != DefaultStreamLifetime {
		t.Fatalf("safe defaults were not applied: %d %s %s", limits.max, limits.idle, limits.lifetime)
	}
	got, err = StreamLimits(env(map[string]string{"AGENT_STREAM_MAX": "12", "AGENT_STREAM_IDLE": "45s", "AGENT_STREAM_LIFETIME": "2h"}))
	if err != nil || got != (StreamOptions{Max: 12, Idle: 45 * time.Second, Lifetime: 2 * time.Hour}) {
		t.Fatalf("configured limits: %+v %v", got, err)
	}
	got, err = StreamLimits(env(map[string]string{"AGENT_STREAM_MAX": "0"}))
	if err != nil || newStreams(got).max != 0 || newStreams(got).acquire() {
		t.Fatalf("zero must refuse every stream: %+v %v", got, err)
	}
	for _, bad := range []map[string]string{
		{"AGENT_STREAM_MAX": "-1"}, {"AGENT_STREAM_MAX": "many"}, {"AGENT_STREAM_MAX": "100001"},
		{"AGENT_STREAM_IDLE": "10"}, {"AGENT_STREAM_IDLE": "500ms"}, {"AGENT_STREAM_IDLE": "2h"},
		{"AGENT_STREAM_LIFETIME": "30s"}, {"AGENT_STREAM_LIFETIME": "25h"},
	} {
		if _, err := StreamLimits(env(bad)); err == nil {
			t.Fatalf("%v was accepted", bad)
		}
	}
	if fmt.Sprint(streamLabels) != "[websocket sse]" {
		t.Fatalf("stream labels changed: %v", streamLabels)
	}
}
