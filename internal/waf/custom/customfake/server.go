package customfake

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	bodyLimit      = 64 << 10
	signatureSkew  = 5 * time.Minute
	defaultTokenTT = 10 * time.Minute
)

var (
	keyShape = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,100}$`)
	idShape  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)
)

type Option func(*Server)

type Shape struct {
	WrongIDType    bool
	OmitID         bool
	WrongStateType bool
	OmitState      bool
	EmptyBody      bool
	NotJSON        bool
}

type Record struct {
	ID         string
	State      string
	Address    string
	Host       string
	Method     string
	Path       string
	TTL        int
	ExpiresAt  time.Time
	ReasonCode string
	ExternalID string
	Key        string
	polls      int
	next       string
}

type Seen struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

type Server struct {
	now    func() time.Time
	prefix string

	scheme      string
	bearer      string
	keyHeader   string
	keyValue    string
	hmacKey     []byte
	sigHeader   string
	stampHeader string
	clientID    string
	clientKey   string

	mu          sync.Mutex
	records     map[string]*Record
	order       []string
	byKey       map[string]string
	sequence    int
	writes      int
	calls       int
	seen        []Seen
	async       int
	drop        bool
	shape       Shape
	redirect    string
	failStatus  int
	failRetry   string
	revoked     bool
	blind       bool
	hardDelete  bool
	unbanStatus int
	tokens      map[string]time.Time
	tokenTTL    time.Duration
	tokenCalls  int
	tokenSeq    int
	tokenType   string
}

func WithPrefix(prefix string) Option {
	return func(s *Server) { s.prefix = strings.TrimRight(prefix, "/") }
}

func WithBearer(token string) Option {
	return func(s *Server) { s.scheme, s.bearer = "bearer", token }
}

func WithAPIKey(header, value string) Option {
	return func(s *Server) { s.scheme, s.keyHeader, s.keyValue = "api_key_header", header, value }
}

func WithHMAC(key []byte, signatureHeader, timestampHeader string) Option {
	return func(s *Server) {
		s.scheme, s.hmacKey, s.sigHeader, s.stampHeader = "hmac", append([]byte(nil), key...), signatureHeader, timestampHeader
	}
}

func WithOAuth(clientID, clientSecret string) Option {
	return func(s *Server) {
		s.scheme, s.clientID, s.clientKey = "oauth2_client_credentials", clientID, clientSecret
	}
}

func WithMTLS() Option {
	return func(s *Server) { s.scheme = "mtls" }
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{
		now:         now,
		records:     map[string]*Record{},
		byKey:       map[string]string{},
		tokens:      map[string]time.Time{},
		tokenTTL:    defaultTokenTT,
		tokenType:   "Bearer",
		unbanStatus: http.StatusNoContent,
	}
	for _, option := range options {
		option(s)
	}
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) SetAsync(polls int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.async = polls
}

func (s *Server) DropNextResponse() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop = true
}

func (s *Server) SetShape(shape Shape) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shape = shape
}

func (s *Server) RedirectNext(location string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redirect = location
}

func (s *Server) FailNext(status int, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus, s.failRetry = status, retryAfter
}

func (s *Server) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
}

func (s *Server) SetBlind(blind bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blind = blind
}

func (s *Server) SetHardDelete(hard bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hardDelete = hard
}

func (s *Server) SetUnbanStatus(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unbanStatus = status
}

func (s *Server) SetTokenTTL(ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenTTL = ttl
}

func (s *Server) SetTokenType(tokenType string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenType = tokenType
}

func (s *Server) ExpireTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = map[string]time.Time{}
}

func (s *Server) Seed(id, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[id] = &Record{ID: id, State: state}
	s.order = append(s.order, id)
}

func (s *Server) SetState(id, state string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.records[id]
	if record == nil {
		return false
	}
	record.State, record.polls, record.next = state, 0, ""
	return true
}

func (s *Server) Purge(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forget(id)
}

func (s *Server) Restart() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = map[string]*Record{}
	s.byKey = map[string]string{}
	s.order = nil
	s.tokens = map[string]time.Time{}
}

func (s *Server) Records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, 0, len(s.order))
	for _, id := range s.order {
		if record := s.records[id]; record != nil {
			out = append(out, *record)
		}
	}
	return out
}

func (s *Server) Writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

func (s *Server) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *Server) TokenCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenCalls
}

func (s *Server) Requests() []Seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Seen(nil), s.seen...)
}

func (s *Server) forget(id string) {
	delete(s.records, id)
	for i, known := range s.order {
		if known == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, bodyLimit+1))
	if err != nil || len(body) > bodyLimit {
		fail(w, http.StatusRequestEntityTooLarge, "too_large")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.seen = append(s.seen, Seen{Method: r.Method, Path: r.URL.EscapedPath(), Header: r.Header.Clone(), Body: body})
	if r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "query_not_allowed")
		return
	}
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), s.prefix)
	if !ok {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	if s.redirect != "" {
		location := s.redirect
		s.redirect = ""
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusTemporaryRedirect)
		return
	}
	if path == "/oauth/token" {
		s.token(w, r, body)
		return
	}
	if !s.authorized(r, body) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.failStatus != 0 {
		status, retry := s.failStatus, s.failRetry
		s.failStatus, s.failRetry = 0, ""
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		fail(w, status, "forced")
		return
	}
	if s.blind {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	switch {
	case path == "/api/v1/ping":
		if r.Method != http.MethodGet {
			fail(w, http.StatusMethodNotAllowed, "method")
			return
		}
		reply(w, http.StatusOK, map[string]any{"ok": true})
	case path == "/api/v1/restrictions":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			fail(w, http.StatusMethodNotAllowed, "method")
			return
		}
		s.ban(w, r, body)
	case strings.HasPrefix(path, "/api/v1/restrictions/"):
		id, ok := identifier(strings.TrimPrefix(path, "/api/v1/restrictions/"))
		if !ok {
			fail(w, http.StatusBadRequest, "id")
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.status(w, body, id)
		case http.MethodDelete:
			s.unban(w, r, body, id)
		default:
			fail(w, http.StatusMethodNotAllowed, "method")
		}
	case strings.HasPrefix(path, "/api/v1/revocations/"):
		id, ok := identifier(strings.TrimPrefix(path, "/api/v1/revocations/"))
		if !ok || r.Method != http.MethodPost {
			fail(w, http.StatusBadRequest, "id")
			return
		}
		s.unban(w, r, nil, id)
	default:
		fail(w, http.StatusNotFound, "not_found")
	}
}

func identifier(segment string) (string, bool) {
	id, err := url.PathUnescape(segment)
	if err != nil || !idShape.MatchString(id) {
		return "", false
	}
	return id, true
}

func same(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) authorized(r *http.Request, body []byte) bool {
	if s.revoked {
		return false
	}
	switch s.scheme {
	case "":
		return true
	case "bearer":
		return same(r.Header.Get("Authorization"), "Bearer "+s.bearer)
	case "api_key_header":
		return len(r.Header.Values(s.keyHeader)) == 1 && same(r.Header.Get(s.keyHeader), s.keyValue)
	case "hmac":
		stamp := r.Header.Get(s.stampHeader)
		seconds, err := strconv.ParseInt(stamp, 10, 64)
		if err != nil || strconv.FormatInt(seconds, 10) != stamp {
			return false
		}
		drift := s.now().Sub(time.Unix(seconds, 0))
		if drift > signatureSkew || drift < -signatureSkew {
			return false
		}
		digest := sha256.Sum256(body)
		mac := hmac.New(sha256.New, s.hmacKey)
		mac.Write([]byte(r.Method + "\n" + r.URL.EscapedPath() + "\n" + stamp + "\n" + hex.EncodeToString(digest[:])))
		return same(r.Header.Get(s.sigHeader), "v1="+hex.EncodeToString(mac.Sum(nil)))
	case "oauth2_client_credentials":
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			return false
		}
		expiry, known := s.tokens[token]
		return known && s.now().Before(expiry)
	case "mtls":
		return r.TLS != nil && len(r.TLS.VerifiedChains) > 0
	}
	return false
}

func (s *Server) token(w http.ResponseWriter, r *http.Request, body []byte) {
	s.tokenCalls++
	if s.scheme != "oauth2_client_credentials" {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		fail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || form.Get("grant_type") != "client_credentials" {
		fail(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	id, secret, ok := r.BasicAuth()
	if decoded, err := url.QueryUnescape(id); err == nil {
		id = decoded
	}
	if decoded, err := url.QueryUnescape(secret); err == nil {
		secret = decoded
	}
	if !ok || s.revoked || !same(id, s.clientID) || !same(secret, s.clientKey) {
		fail(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	s.tokenSeq++
	seed := sha256.Sum256([]byte(strconv.Itoa(s.tokenSeq) + ":" + s.clientKey))
	token := fmt.Sprintf("tok%d_%s", s.tokenSeq, hex.EncodeToString(seed[:12]))
	s.tokens[token] = s.now().Add(s.tokenTTL)
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, map[string]any{"access_token": token, "token_type": s.tokenType, "expires_in": int(s.tokenTTL / time.Second)})
}

type banRequest struct {
	Address    *string `json:"address"`
	Host       *string `json:"host"`
	Method     *string `json:"method"`
	Path       *string `json:"path"`
	TTL        *int    `json:"ttl_seconds"`
	ExpiresAt  *string `json:"expires_at"`
	ReasonCode *string `json:"reason_code"`
	ExternalID *string `json:"external_id"`
}

func (s *Server) ban(w http.ResponseWriter, r *http.Request, body []byte) {
	key := r.Header.Get("Idempotency-Key")
	if !keyShape.MatchString(key) || r.Header.Get("Content-Type") != "application/json" {
		fail(w, http.StatusBadRequest, "headers")
		return
	}
	var in banRequest
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil || decoder.More() {
		fail(w, http.StatusUnprocessableEntity, "body")
		return
	}
	if in.Address == nil || in.Host == nil || in.Method == nil || in.Path == nil || in.TTL == nil || in.ExpiresAt == nil || in.ExternalID == nil {
		fail(w, http.StatusUnprocessableEntity, "missing")
		return
	}
	address, err := netip.ParseAddr(*in.Address)
	expires, timeErr := time.Parse(time.RFC3339, *in.ExpiresAt)
	if err != nil || timeErr != nil || address.String() != *in.Address || *in.TTL < 1 || *in.TTL > 3600 || !idShape.MatchString(*in.ExternalID) {
		fail(w, http.StatusUnprocessableEntity, "values")
		return
	}
	drift := expires.Sub(s.now().Add(time.Duration(*in.TTL) * time.Second))
	if drift > time.Second || drift < -time.Second {
		fail(w, http.StatusUnprocessableEntity, "expiry")
		return
	}
	record := s.records[s.byKey[key]]
	if record != nil && (record.Address != *in.Address || record.ExternalID != *in.ExternalID) {
		fail(w, http.StatusUnprocessableEntity, "idempotency")
		return
	}
	if record == nil {
		s.sequence++
		record = &Record{
			ID: fmt.Sprintf("rst_%04d", s.sequence), State: "active", Address: *in.Address, Host: *in.Host, Method: *in.Method,
			Path: *in.Path, TTL: *in.TTL, ExpiresAt: expires, ExternalID: *in.ExternalID, Key: key,
		}
		if in.ReasonCode != nil {
			record.ReasonCode = *in.ReasonCode
		}
		if s.async > 0 {
			record.State, record.polls, record.next = "pending", s.async, "active"
		}
		s.records[record.ID] = record
		s.order = append(s.order, record.ID)
		s.byKey[key] = record.ID
		s.writes++
	}
	if s.dropped(w) {
		return
	}
	status := http.StatusCreated
	if record.State == "pending" {
		status = http.StatusAccepted
	}
	s.describe(w, status, record)
}

func (s *Server) status(w http.ResponseWriter, body []byte, id string) {
	if len(body) != 0 {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	record := s.records[id]
	if record == nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	if record.next != "" {
		if record.polls > 0 {
			record.polls--
		} else {
			record.State, record.next = record.next, ""
		}
	}
	s.describe(w, http.StatusOK, record)
}

func (s *Server) unban(w http.ResponseWriter, r *http.Request, body []byte, id string) {
	if len(body) != 0 {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	record := s.records[id]
	if record == nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	s.writes++
	status := s.unbanStatus
	switch {
	case s.hardDelete:
		s.forget(id)
	case status == http.StatusAccepted && s.async > 0:
		record.State, record.polls, record.next = "revoking", s.async, "revoked"
	default:
		record.State, record.polls, record.next = "revoked", 0, ""
	}
	if s.dropped(w) {
		return
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	s.describe(w, status, record)
}

func (s *Server) dropped(w http.ResponseWriter) bool {
	if !s.drop {
		return false
	}
	s.drop = false
	if hijacker, ok := w.(http.Hijacker); ok {
		if conn, _, err := hijacker.Hijack(); err == nil {
			conn.Close()
			return true
		}
	}
	panic(http.ErrAbortHandler)
}

func (s *Server) describe(w http.ResponseWriter, status int, record *Record) {
	if s.shape.EmptyBody {
		w.WriteHeader(status)
		return
	}
	if s.shape.NotJSON {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(status)
		io.WriteString(w, "<html><body>ok</body></html>")
		return
	}
	data := map[string]any{"id": record.ID, "state": record.State}
	if s.shape.WrongIDType {
		data["id"] = 9472
	}
	if s.shape.OmitID {
		delete(data, "id")
	}
	if s.shape.WrongStateType {
		data["state"] = 1
	}
	if s.shape.OmitState {
		delete(data, "state")
	}
	reply(w, status, map[string]any{"data": data})
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, code string) {
	reply(w, status, map[string]any{"error": code})
}
