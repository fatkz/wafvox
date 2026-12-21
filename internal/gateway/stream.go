package gateway

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/policy"
)

const (
	ReasonUpgradeUndeclared = "UPGRADE_NOT_DECLARED"
	ReasonUpgradeRequired   = "STREAM_UPGRADE_MISSING"
	streamRule              = "stream-routes-v1"

	DefaultStreamMax      = 256
	DefaultStreamIdle     = 60 * time.Second
	DefaultStreamLifetime = time.Hour
	streamFlush           = 5 * time.Second
)

type StreamOptions struct {
	Max      int
	Idle     time.Duration
	Lifetime time.Duration
}

func StreamLimits(getenv func(string) string) (StreamOptions, error) {
	var out StreamOptions
	if raw := getenv("AGENT_STREAM_MAX"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 0 || limit > 100_000 {
			return out, errors.New("AGENT_STREAM_MAX must be a whole number from 0 to 100000")
		}
		if out.Max = limit; limit == 0 {
			out.Max = -1
		}
	}
	if raw := getenv("AGENT_STREAM_IDLE"); raw != "" {
		idle, err := time.ParseDuration(raw)
		if err != nil || idle < time.Second || idle > time.Hour {
			return out, errors.New("AGENT_STREAM_IDLE must be a duration from 1s to 1h")
		}
		out.Idle = idle
	}
	if raw := getenv("AGENT_STREAM_LIFETIME"); raw != "" {
		lifetime, err := time.ParseDuration(raw)
		if err != nil || lifetime < time.Minute || lifetime > 24*time.Hour {
			return out, errors.New("AGENT_STREAM_LIFETIME must be a duration from 1m to 24h")
		}
		out.Lifetime = lifetime
	}
	return out, nil
}

const (
	streamWebSocket = iota
	streamSSE
	streamKinds
)

var streamLabels = [streamKinds]string{policy.StreamWebSocket, policy.StreamSSE}

const (
	endClient = iota
	endOrigin
	endIdle
	endLifetime
	endShutdown
	streamEnds
)

var endLabels = [streamEnds]string{"client", "origin", "idle", "lifetime", "shutdown"}

type streams struct {
	max      int64
	idle     time.Duration
	lifetime time.Duration
	held     atomic.Int64
	open     [streamKinds]atomic.Int64
	opened   [streamKinds]atomic.Uint64
	closed   [streamKinds][streamEnds]atomic.Uint64
	refused  atomic.Uint64
	halt     chan struct{}
	once     sync.Once
}

func newStreams(opts StreamOptions) *streams {
	s := &streams{max: int64(opts.Max), idle: opts.Idle, lifetime: opts.Lifetime, halt: make(chan struct{})}
	switch {
	case opts.Max == 0:
		s.max = DefaultStreamMax
	case opts.Max < 0:
		s.max = 0
	}
	if s.idle <= 0 {
		s.idle = DefaultStreamIdle
	}
	if s.lifetime <= 0 {
		s.lifetime = DefaultStreamLifetime
	}
	return s
}

func (s *streams) acquire() bool {
	select {
	case <-s.halt:
		s.refused.Add(1)
		return false
	default:
	}
	if s.held.Add(1) > s.max {
		s.held.Add(-1)
		s.refused.Add(1)
		return false
	}
	return true
}

func (s *streams) stop() {
	s.once.Do(func() { close(s.halt) })
}

func (s *streams) write(w io.Writer) {
	for kind, label := range streamLabels {
		fmt.Fprintf(w, "waf_streams_open{kind=%q} %d\n", label, s.open[kind].Load())
	}
	for kind, label := range streamLabels {
		fmt.Fprintf(w, "waf_streams_opened_total{kind=%q} %d\n", label, s.opened[kind].Load())
	}
	for kind, label := range streamLabels {
		for end, reason := range endLabels {
			fmt.Fprintf(w, "waf_streams_closed_total{kind=%q,reason=%q} %d\n", label, reason, s.closed[kind][end].Load())
		}
	}
	fmt.Fprintf(w, "waf_streams_refused_total %d\nwaf_streams_limit %d\n", s.refused.Load(), s.max)
}

func (g *Gateway) CloseStreams() {
	g.streams.stop()
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

func dropHopHeaders(header http.Header) {
	for _, line := range header["Connection"] {
		for _, name := range strings.Split(line, ",") {
			if name = textproto.TrimString(name); name != "" {
				header.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		header.Del(name)
	}
}

func hasToken(header http.Header, name, token string) bool {
	for _, line := range header.Values(name) {
		for _, part := range strings.Split(line, ",") {
			if strings.EqualFold(textproto.TrimString(part), token) {
				return true
			}
		}
	}
	return false
}

func upgrading(header http.Header) bool {
	return len(header.Values("Upgrade")) > 0 || hasToken(header, "Connection", "upgrade")
}

func handshake(r *http.Request) bool {
	if r.Method != http.MethodGet || r.ProtoMajor != 1 || r.ProtoMinor < 1 {
		return false
	}
	offered := r.Header.Values("Upgrade")
	if len(offered) != 1 || !strings.EqualFold(offered[0], "websocket") || !hasToken(r.Header, "Connection", "upgrade") {
		return false
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return false
	}
	key, err := base64.StdEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	return err == nil && len(key) == 16
}

func eventStream(header http.Header) bool {
	media, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	return err == nil && media == "text/event-stream"
}

func refuseStream(d engine.Decision, origin, reason, field string, status int) engine.Decision {
	d.Mode, d.Action, d.WouldAction = engine.ModeEnforce, engine.ActionBlock, engine.ActionBlock
	d.Origin, d.Severity, d.ReasonCode, d.RuleID, d.Field, d.ClientStatus = origin, engine.SeverityLow, reason, streamRule, field, status
	d.Family, d.Upload = "", nil
	return d
}

func (g *Gateway) admit(kind string, r *http.Request, d engine.Decision) (engine.Decision, bool) {
	if d.Action != engine.ActionAllow {
		return d, false
	}
	switch {
	case kind != policy.StreamWebSocket && upgrading(r.Header):
		return refuseStream(d, engine.OriginPolicy, ReasonUpgradeUndeclared, "", http.StatusForbidden), false
	case kind == policy.StreamWebSocket && !handshake(r):
		return refuseStream(d, engine.OriginValidation, ReasonUpgradeRequired, "header.upgrade", http.StatusBadRequest), false
	case kind == "" || g.dry:
		return d, false
	}
	return d, !g.streams.acquire()
}

type stream struct {
	limits  *streams
	kind    int
	last    atomic.Int64
	stopped atomic.Bool
	cancel  context.CancelFunc
	client  net.Conn
	early   []byte
	origin  io.ReadWriteCloser
	writer  http.ResponseWriter
	body    io.ReadCloser
	request *http.Request
}

func (g *Gateway) outbound(in *http.Request, kind string) *http.Request {
	out := in.Clone(in.Context())
	out.RequestURI = ""
	out.Close = false
	if in.ContentLength == 0 {
		out.Body = nil
	}
	if out.Header == nil {
		out.Header = http.Header{}
	}
	dropHopHeaders(out.Header)
	for _, name := range forwardingHeaders {
		out.Header.Del(name)
	}
	if kind == policy.StreamWebSocket {
		out.Body, out.ContentLength = nil, 0
		out.Header.Set("Connection", "Upgrade")
		out.Header.Set("Upgrade", "websocket")
	}
	if _, present := out.Header["User-Agent"]; !present {
		out.Header.Set("User-Agent", "")
	}
	g.proxy.Rewrite(&httputil.ProxyRequest{In: in, Out: out})
	return out
}

func merge(into, from http.Header) {
	for name, values := range from {
		into[name] = append(into[name], values...)
	}
}

func (g *Gateway) open(w *statusWriter, r *http.Request, ex *exchange, kind string) *stream {
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), exchangeKey{}, ex))
	in := r.WithContext(ctx)
	abandon := func(err error) *stream {
		if err != nil {
			g.proxy.ErrorHandler(w, in, err)
		}
		cancel()
		g.streams.held.Add(-1)
		return nil
	}
	resp, err := g.proxy.Transport.RoundTrip(g.outbound(in, kind))
	if err != nil {
		return abandon(err)
	}
	if err := g.proxy.ModifyResponse(resp); err != nil {
		resp.Body.Close()
		return abandon(err)
	}
	offered := resp.Header.Get("Upgrade")
	dropHopHeaders(resp.Header)
	live := &stream{limits: g.streams, cancel: cancel, request: r}
	live.last.Store(time.Now().UnixNano())
	switch {
	case resp.StatusCode == http.StatusSwitchingProtocols:
		backend, writable := resp.Body.(io.ReadWriteCloser)
		if kind != policy.StreamWebSocket || !writable || !strings.EqualFold(offered, "websocket") {
			resp.Body.Close()
			return abandon(errors.New("origin switched to an unexpected protocol"))
		}
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			backend.Close()
			return abandon(err)
		}
		conn.SetDeadline(time.Time{})
		header := w.Header()
		merge(header, resp.Header)
		header.Set("Connection", "Upgrade")
		header.Set("Upgrade", "websocket")
		resp.Header, resp.Body = header, nil
		w.status = http.StatusSwitchingProtocols
		if err := resp.Write(buffered); err == nil {
			err = buffered.Flush()
		}
		if err != nil {
			conn.Close()
			backend.Close()
			return abandon(nil)
		}
		if pending := buffered.Reader.Buffered(); pending > 0 {
			early, _ := buffered.Reader.Peek(pending)
			live.early = append([]byte(nil), early...)
		}
		live.kind, live.client, live.origin = streamWebSocket, conn, backend
	case kind == policy.StreamSSE && resp.StatusCode >= 200 && resp.StatusCode < 300 && eventStream(resp.Header):
		control := http.NewResponseController(w)
		control.SetReadDeadline(time.Time{})
		control.SetWriteDeadline(time.Now().Add(g.streams.idle))
		header := w.Header()
		merge(header, resp.Header)
		header.Del("Content-Length")
		header.Set("X-Accel-Buffering", "no")
		w.WriteHeader(resp.StatusCode)
		if err := control.Flush(); err != nil {
			resp.Body.Close()
			return abandon(nil)
		}
		live.kind, live.writer, live.body = streamSSE, w, resp.Body
	default:
		merge(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
		resp.Body.Close()
		return abandon(nil)
	}
	g.streams.open[live.kind].Add(1)
	g.streams.opened[live.kind].Add(1)
	return live
}

func (s *stream) touch() {
	s.last.Store(time.Now().UnixNano())
}

func (s *stream) watch(ends <-chan int) int {
	idle := time.NewTimer(s.limits.idle)
	defer idle.Stop()
	life := time.NewTimer(s.limits.lifetime)
	defer life.Stop()
	for {
		select {
		case end := <-ends:
			return end
		case <-life.C:
			return endLifetime
		case <-s.limits.halt:
			return endShutdown
		case <-idle.C:
			quiet := time.Since(time.Unix(0, s.last.Load()))
			if quiet >= s.limits.idle {
				return endIdle
			}
			idle.Reset(s.limits.idle - quiet)
		}
	}
}

func (s *stream) pump(to io.Writer, from io.Reader, reading, writing int) int {
	buffer := make([]byte, 16<<10)
	for {
		n, err := from.Read(buffer)
		if n > 0 {
			s.touch()
			if _, err := to.Write(buffer[:n]); err != nil {
				return writing
			}
		}
		if err != nil {
			return reading
		}
	}
}

func (s *stream) tunnel() int {
	ends := make(chan int, 2)
	var pumps sync.WaitGroup
	pumps.Add(2)
	go func() {
		defer pumps.Done()
		if len(s.early) > 0 {
			if _, err := s.origin.Write(s.early); err != nil {
				ends <- endOrigin
				return
			}
		}
		ends <- s.pump(s.origin, s.client, endClient, endOrigin)
	}()
	go func() {
		defer pumps.Done()
		ends <- s.pump(s.client, s.origin, endOrigin, endClient)
	}()
	end := s.watch(ends)
	s.client.Close()
	s.origin.Close()
	pumps.Wait()
	return end
}

func (s *stream) feed(control *http.ResponseController) int {
	buffer := make([]byte, 16<<10)
	for {
		n, err := s.body.Read(buffer)
		if n > 0 && !s.stopped.Load() {
			s.touch()
			control.SetWriteDeadline(time.Now().Add(s.limits.idle))
			if _, err := s.writer.Write(buffer[:n]); err != nil {
				return endClient
			}
			if err := control.Flush(); err != nil {
				return endClient
			}
		}
		if err != nil {
			if s.request.Context().Err() != nil {
				return endClient
			}
			return endOrigin
		}
	}
}

func (s *stream) relay() int {
	control := http.NewResponseController(s.writer)
	ends := make(chan int, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ends <- s.feed(control)
	}()
	end := s.watch(ends)
	s.stopped.Store(true)
	s.cancel()
	<-done
	s.body.Close()
	control.SetWriteDeadline(time.Now().Add(streamFlush))
	return end
}

func (s *stream) run() {
	var end int
	if s.kind == streamWebSocket {
		end = s.tunnel()
	} else {
		end = s.relay()
	}
	s.cancel()
	s.limits.open[s.kind].Add(-1)
	s.limits.closed[s.kind][end].Add(1)
	s.limits.held.Add(-1)
}
