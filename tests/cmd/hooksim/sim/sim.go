package sim

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type connKey struct{}

type Sim struct {
	mu         sync.Mutex
	now        func() time.Time
	tolerance  time.Duration
	capacity   int
	secret     string
	seq        int64
	records    []*Record
	discarded  int
	seen       map[string]bool
	received   int
	accepted   int
	rejected   int
	duplicates int
	failed     int
	dropped    int
	redirected int
	fail       knobStep
	drop       knobStep
	redirect   knobStep
	delay      knobStep
}

type knobStep struct {
	left     int
	status   int
	millis   int
	location string
}

func usable(secret string) bool {
	if len(secret) < MinSecretBytes || len(secret) > MaxSecretBytes {
		return false
	}
	for _, c := range []byte(secret) {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

func New(opts Options) (*Sim, error) {
	if opts.Secret != "" && !usable(opts.Secret) {
		return nil, errors.New("signing value is not usable")
	}
	if opts.Capacity == 0 {
		opts.Capacity = DefaultCapacity
	}
	if opts.Capacity < 1 || opts.Capacity > MaxCapacity {
		return nil, errors.New("capacity is out of range")
	}
	if opts.Tolerance <= 0 {
		opts.Tolerance = DefaultTolerance
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Sim{now: opts.Now, tolerance: opts.Tolerance, capacity: opts.Capacity, secret: opts.Secret, seen: map[string]bool{}}, nil
}

func Signature(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return SignatureScheme + "=" + hex.EncodeToString(mac.Sum(nil))
}

func (s *Sim) ConnContext(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, conn)
}

func (s *Sim) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq, s.records, s.discarded, s.seen = 0, nil, 0, map[string]bool{}
	s.received, s.accepted, s.rejected, s.duplicates, s.failed, s.dropped, s.redirected = 0, 0, 0, 0, 0, 0, 0
	s.fail, s.drop, s.redirect, s.delay = knobStep{}, knobStep{}, knobStep{}, knobStep{}
}

func (s *Sim) SetSecret(secret string) error {
	if !usable(secret) {
		return ErrInput
	}
	s.mu.Lock()
	s.secret = secret
	s.mu.Unlock()
	return nil
}

func repeats(count int) (int, bool) {
	if count == 0 {
		return 1, true
	}
	return count, count >= 1 && count <= MaxKnobCount
}

func (s *Sim) Fail(status, count int) error {
	times, ok := repeats(count)
	if !ok || status < 400 || status > 599 {
		return ErrInput
	}
	s.mu.Lock()
	s.fail = knobStep{left: times, status: status}
	s.mu.Unlock()
	return nil
}

func (s *Sim) Delay(milliseconds, count int) error {
	times, ok := repeats(count)
	if !ok || milliseconds < 1 || milliseconds > MaxDelayMillis {
		return ErrInput
	}
	s.mu.Lock()
	s.delay = knobStep{left: times, millis: milliseconds}
	s.mu.Unlock()
	return nil
}

func (s *Sim) Drop(count int) error {
	times, ok := repeats(count)
	if !ok {
		return ErrInput
	}
	s.mu.Lock()
	s.drop = knobStep{left: times}
	s.mu.Unlock()
	return nil
}

func (s *Sim) Redirect(location string, status, count int) error {
	times, ok := repeats(count)
	if status == 0 {
		status = http.StatusTemporaryRedirect
	}
	target, err := url.Parse(location)
	valid := err == nil && len(location) <= MaxLocationBytes && (target.Scheme == "https" || target.Scheme == "http") && target.Host != ""
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		valid = false
	}
	if !ok || !valid {
		return ErrInput
	}
	s.mu.Lock()
	s.redirect = knobStep{left: times, status: status, location: location}
	s.mu.Unlock()
	return nil
}

func (s *Sim) State(last int) State {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := State{
		SecretSet: s.secret != "", Received: s.received, Accepted: s.accepted, Rejected: s.rejected, Duplicates: s.duplicates,
		Failed: s.failed, Dropped: s.dropped, Redirected: s.redirected, Recorded: len(s.records), Discarded: s.discarded,
		Pending:    Pending{Fail: s.fail.left, Drop: s.drop.left, Redirect: s.redirect.left, Delay: s.delay.left},
		Deliveries: []Record{},
	}
	if s.delay.left > 0 {
		out.Pending.DelayMS = s.delay.millis
	}
	from := 0
	if last >= 0 && last < len(s.records) {
		from = len(s.records) - last
	}
	for _, record := range s.records[from:] {
		copied := *record
		copied.HeaderNames = append([]string(nil), record.HeaderNames...)
		out.Deliveries = append(out.Deliveries, copied)
	}
	return out
}

func (s *Sim) open(r *http.Request, provider string) *Record {
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	s.received++
	record := &Record{
		Seq: s.seq, ReceivedAt: s.now().UTC().Format(time.RFC3339), Proto: r.Proto, Method: r.Method, Host: r.Host, Path: r.URL.Path, Provider: provider,
		Event: short(r.Header.Get(HeaderEvent)), IdempotencyKey: short(r.Header.Get(HeaderIdempotency)), Timestamp: short(r.Header.Get(HeaderTimestamp)),
		Signed: r.Header.Get(HeaderSignature) != "", ContentType: short(r.Header.Get("Content-Type")), UserAgent: short(r.Header.Get("User-Agent")), HeaderNames: names,
	}
	s.records = append(s.records, record)
	if extra := len(s.records) - s.capacity; extra > 0 {
		s.records = append([]*Record(nil), s.records[extra:]...)
		s.discarded += extra
	}
	return record
}

func short(text string) string {
	if len(text) > 256 {
		return text[:256]
	}
	return text
}

func (s *Sim) close(record *Record, status int, outcome, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record.Status, record.Outcome, record.Reason = status, outcome, reason
	switch outcome {
	case OutcomeAccepted:
		s.accepted++
		record.Verified = true
		if key := record.IdempotencyKey; key != "" {
			if s.seen[key] {
				record.Duplicate = true
				s.duplicates++
			}
			s.seen[key] = true
		}
	case OutcomeRejected:
		s.rejected++
	case OutcomeFailed:
		s.failed++
	case OutcomeDropped:
		s.dropped++
	case OutcomeRedirected:
		s.redirected++
	}
}

func (s *Sim) attach(record *Record, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record.Bytes = len(body)
	if len(body) > MaxRecordedBody {
		record.Body, record.Truncated = string(body[:MaxRecordedBody]), true
		return
	}
	record.Body = string(body)
}

func take(step *knobStep) (knobStep, bool) {
	if step.left < 1 {
		return knobStep{}, false
	}
	taken := *step
	step.left--
	if step.left == 0 {
		*step = knobStep{}
	}
	return taken, true
}

func (s *Sim) next() (delay time.Duration, action string, step knobStep) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := take(&s.delay); ok {
		delay = time.Duration(held.millis) * time.Millisecond
	}
	if _, ok := take(&s.drop); ok {
		return delay, OutcomeDropped, knobStep{}
	}
	if failure, ok := take(&s.fail); ok {
		return delay, OutcomeFailed, failure
	}
	if moved, ok := take(&s.redirect); ok {
		return delay, OutcomeRedirected, moved
	}
	return delay, "", knobStep{}
}

func (s *Sim) verify(r *http.Request, body []byte) string {
	s.mu.Lock()
	secret := s.secret
	s.mu.Unlock()
	stamp, signature := r.Header.Get(HeaderTimestamp), r.Header.Get(HeaderSignature)
	if secret == "" {
		return ReasonNoSecret
	}
	if stamp == "" || signature == "" {
		return ReasonMissing
	}
	seconds, err := strconv.ParseInt(stamp, 10, 64)
	digest, found := strings.CutPrefix(signature, SignatureScheme+"=")
	if err != nil || !found || len(digest) != hex.EncodedLen(sha256.Size) {
		return ReasonMalformed
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return ReasonMalformed
	}
	if !hmac.Equal([]byte(signature), []byte(Signature(secret, stamp, body))) {
		return ReasonMismatch
	}
	drift := s.now().Sub(time.Unix(seconds, 0))
	if drift > s.tolerance || drift < -s.tolerance {
		return ReasonStale
	}
	return ReasonNone
}

func abort(w http.ResponseWriter, r *http.Request) {
	if conn, held := r.Context().Value(connKey{}).(net.Conn); held {
		_ = conn.Close()
		panic(http.ErrAbortHandler)
	}
	if hijacker, able := w.(http.Hijacker); able {
		if conn, _, err := hijacker.Hijack(); err == nil {
			_ = conn.Close()
			return
		}
	}
	panic(http.ErrAbortHandler)
}

func (s *Sim) receive(w http.ResponseWriter, r *http.Request) {
	s.serve(w, r, "")
}

func (s *Sim) chat(provider string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.serve(w, r, provider)
	}
}

func (s *Sim) serve(w http.ResponseWriter, r *http.Request, provider string) {
	record := s.open(r, provider)
	if r.Method != http.MethodPost {
		s.close(record, http.StatusMethodNotAllowed, OutcomeRefused, ReasonNone)
		respond(w, http.StatusMethodNotAllowed, map[string]string{"code": "METHOD_NOT_ALLOWED"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
	if err != nil {
		s.close(record, 0, OutcomeClientGone, ReasonNone)
		return
	}
	if len(body) > MaxBodyBytes {
		s.close(record, http.StatusRequestEntityTooLarge, OutcomeTooLarge, ReasonNone)
		respond(w, http.StatusRequestEntityTooLarge, map[string]string{"code": "BODY_TOO_LARGE"})
		return
	}
	s.attach(record, body)
	delay, action, step := s.next()
	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			s.close(record, 0, OutcomeClientGone, ReasonNone)
			return
		}
	}
	switch action {
	case OutcomeDropped:
		s.close(record, 0, OutcomeDropped, ReasonNone)
		abort(w, r)
		return
	case OutcomeFailed:
		s.close(record, step.status, OutcomeFailed, ReasonNone)
		respond(w, step.status, map[string]string{"code": "SIMULATED_FAILURE"})
		return
	case OutcomeRedirected:
		s.close(record, step.status, OutcomeRedirected, ReasonNone)
		w.Header().Set("Location", step.location)
		respond(w, step.status, map[string]string{"code": "SIMULATED_REDIRECT"})
		return
	}
	if provider != "" {
		s.answerChat(w, record, provider, body)
		return
	}
	if reason := s.verify(r, body); reason != ReasonNone {
		s.close(record, http.StatusUnauthorized, OutcomeRejected, reason)
		respond(w, http.StatusUnauthorized, map[string]string{"code": "SIGNATURE_REJECTED", "reason": reason})
		return
	}
	s.close(record, http.StatusOK, OutcomeAccepted, ReasonNone)
	s.mu.Lock()
	duplicate := record.Duplicate
	s.mu.Unlock()
	respond(w, http.StatusOK, map[string]any{"status": OutcomeAccepted, "duplicate": duplicate})
}
