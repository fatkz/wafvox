package customfake

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/custom"
)

type ReceiverOption func(*Receiver)

type Receiver struct {
	prefix   string
	verifier *custom.Verifier

	mu         sync.Mutex
	events     []custom.Event
	rejections []string
	seen       []Seen
	calls      int
	failStatus int
	failRetry  string
	drop       bool
	redirect   string
}

func WithReceiverPrefix(prefix string) ReceiverOption {
	return func(r *Receiver) { r.prefix = strings.TrimRight(prefix, "/") }
}

func NewReceiver(now func() time.Time, key []byte, options ...ReceiverOption) *Receiver {
	r := &Receiver{verifier: custom.NewVerifier(key, now)}
	for _, option := range options {
		option(r)
	}
	return r
}

func (r *Receiver) Handler() http.Handler {
	return http.HandlerFunc(r.serve)
}

func (r *Receiver) FailNext(status int, retryAfter string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failStatus, r.failRetry = status, retryAfter
}

func (r *Receiver) DropNextResponse() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.drop = true
}

func (r *Receiver) RedirectNext(location string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.redirect = location
}

func (r *Receiver) Events() []custom.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]custom.Event(nil), r.events...)
}

func (r *Receiver) Rejections() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.rejections...)
}

func (r *Receiver) Requests() []Seen {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Seen(nil), r.seen...)
}

func (r *Receiver) Calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *Receiver) refuse(w http.ResponseWriter, status int, code string) {
	r.rejections = append(r.rejections, code)
	fail(w, status, code)
}

func (r *Receiver) serve(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(io.LimitReader(req.Body, bodyLimit+1))
	if err != nil || len(body) > bodyLimit {
		fail(w, http.StatusRequestEntityTooLarge, "too_large")
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.seen = append(r.seen, Seen{Method: req.Method, Path: req.URL.EscapedPath(), Header: req.Header.Clone(), Body: body})
	if !strings.HasPrefix(req.URL.EscapedPath(), r.prefix) || req.URL.RawQuery != "" {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	if r.redirect != "" {
		location := r.redirect
		r.redirect = ""
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusTemporaryRedirect)
		return
	}
	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" {
		r.refuse(w, http.StatusBadRequest, "REQUEST_SHAPE")
		return
	}
	if err := r.verifier.Verify(req.Method, req.URL.EscapedPath(), req.Header, body); err != nil {
		code := waf.CodeOf(err)
		status := http.StatusUnauthorized
		if code == "WEBHOOK_REPLAYED" {
			status = http.StatusConflict
		}
		r.refuse(w, status, code)
		return
	}
	event, err := custom.ParseEvent(body)
	if err != nil || event.EventID != req.Header.Get(custom.HeaderEventID) {
		r.refuse(w, http.StatusBadRequest, "EVENT_SHAPE")
		return
	}
	if r.failStatus != 0 {
		status, retry := r.failStatus, r.failRetry
		r.failStatus, r.failRetry = 0, ""
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		fail(w, status, "forced")
		return
	}
	r.events = append(r.events, event)
	if r.drop {
		r.drop = false
		if hijacker, ok := w.(http.Hijacker); ok {
			if conn, _, err := hijacker.Hijack(); err == nil {
				conn.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(http.StatusNoContent)
}
