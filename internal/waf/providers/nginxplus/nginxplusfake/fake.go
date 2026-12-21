package nginxplusfake

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	reference = "https://nginx.org/en/docs/http/ngx_http_api_module.html"
	bodyLimit = 64 << 10
)

type Option func(*Server)

func WithPrefix(prefix string) Option {
	return func(s *Server) { s.prefix = strings.TrimRight(prefix, "/") }
}

func Plain() Option {
	return func(s *Server) { s.plain = true }
}

type Zone struct {
	Sync    bool
	State   bool
	Timeout bool
	Type    string
}

type Call struct {
	Method string
	Path   string
	Query  string
	Body   string
}

type zone struct {
	spec    Zone
	entries map[string]string
	stored  map[string]string
}

type Server struct {
	mu          sync.Mutex
	now         func() time.Time
	prefix      string
	plain       bool
	zones       map[string]*zone
	versions    int
	build       string
	write       bool
	openSource  bool
	revoked     bool
	failStatus  int
	failRetry   string
	failWrite   int
	dropWrite   bool
	dieAfter    bool
	down        bool
	garble      bool
	pad         int
	peers       []*Server
	hold        bool
	queue       []func()
	writes      int
	zoneDeletes int
	calls       []Call
	serial      int
}

func New(now func() time.Time, options ...Option) *Server {
	s := &Server{now: now, zones: map[string]*zone{}, versions: 10, build: "nginx-plus-r36", write: true}
	for _, option := range options {
		option(s)
	}
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) AddZone(name string, spec Zone) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if spec.Type == "" {
		spec.Type = "string"
	}
	s.zones[name] = &zone{spec: spec, entries: map[string]string{}, stored: map[string]string{}}
}

func (s *Server) RemoveZone(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.zones, name)
}

func (s *Server) Seed(zoneName, key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if z := s.zones[zoneName]; z != nil {
		z.entries[key] = value
		z.stored[key] = value
	}
}

func (s *Server) Drop(zoneName, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if z := s.zones[zoneName]; z != nil {
		delete(z.entries, key)
		delete(z.stored, key)
	}
}

func (s *Server) FailNext(status int, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus, s.failRetry = status, retryAfter
}

func (s *Server) FailWrite(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failWrite = status
}

func (s *Server) DropResponse(dieAfter bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropWrite, s.dieAfter = true, dieAfter
}

func (s *Server) Revive() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = false
}

func (s *Server) Garble() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.garble = true
}

func (s *Server) Pad(bytes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pad = bytes
}

func (s *Server) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
}

func (s *Server) SetWrite(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.write = on
}

func (s *Server) SetOpenSource(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.openSource = on
}

func (s *Server) SetVersions(highest int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.versions = highest
}

func (s *Server) SetBuild(build string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.build = build
}

func (s *Server) Restart() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, z := range s.zones {
		z.entries = map[string]string{}
		if z.spec.State {
			for key, value := range z.stored {
				z.entries[key] = value
			}
		}
	}
	s.down = false
}

func Link(servers ...*Server) {
	for _, s := range servers {
		s.mu.Lock()
		s.peers = s.peers[:0]
		for _, other := range servers {
			if other != s {
				s.peers = append(s.peers, other)
			}
		}
		s.mu.Unlock()
	}
}

func (s *Server) HoldSync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hold = true
}

func (s *Server) ReleaseSync() {
	s.mu.Lock()
	queue := s.queue
	s.queue, s.hold = nil, false
	s.mu.Unlock()
	for _, deliver := range queue {
		deliver()
	}
}

func (s *Server) Entries(zoneName string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	if z := s.zones[zoneName]; z != nil {
		for key, value := range z.entries {
			out[key] = value
		}
	}
	return out
}

func (s *Server) Writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

func (s *Server) ZoneDeletes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.zoneDeletes
}

func (s *Server) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

func (s *Server) ResetCalls() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = nil
}

func (s *Server) receive(zoneName, key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if z := s.zones[zoneName]; z != nil && z.spec.Sync {
		z.entries[key] = value
		if z.spec.State {
			z.stored[key] = value
		}
	}
}

type outcome struct {
	status int
	header map[string]string
	body   []byte
	abort  bool
}

func plainPage(status int, title string) outcome {
	page := "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + title + "</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	return outcome{status: status, header: map[string]string{"Content-Type": "text/html"}, body: []byte(page)}
}

func (s *Server) problem(status int, code, text string) outcome {
	s.serial++
	body, _ := json.Marshal(map[string]any{
		"error":      map[string]any{"status": status, "text": text, "code": code},
		"request_id": fmt.Sprintf("%032x", s.serial),
		"href":       reference,
	})
	return outcome{status: status, header: map[string]string{"Content-Type": "application/json"}, body: body}
}

func object(value any) outcome {
	body, _ := json.Marshal(value)
	return outcome{status: http.StatusOK, header: map[string]string{"Content-Type": "application/json"}, body: body}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, bodyLimit+1))
	verified := r.TLS != nil && len(r.TLS.VerifiedChains) > 0
	out, deliveries := s.handle(r, raw, verified)
	for _, deliver := range deliveries {
		deliver()
	}
	if out.abort {
		panic(http.ErrAbortHandler)
	}
	for name, value := range out.header {
		w.Header().Set(name, value)
	}
	w.WriteHeader(out.status)
	w.Write(out.body)
}

func (s *Server) handle(r *http.Request, raw []byte, verified bool) (outcome, []func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return outcome{abort: true}, nil
	}
	path, ok := strings.CutPrefix(r.URL.Path, s.prefix)
	if !ok || !strings.HasPrefix(path, "/") {
		return plainPage(http.StatusNotFound, "404 Not Found"), nil
	}
	s.calls = append(s.calls, Call{Method: r.Method, Path: path, Query: r.URL.RawQuery, Body: string(raw)})
	if s.failStatus != 0 {
		status, retry := s.failStatus, s.failRetry
		s.failStatus, s.failRetry = 0, ""
		out := s.problem(status, "InternalError", "simulated failure")
		if retry != "" {
			out.header["Retry-After"] = retry
		}
		return out, nil
	}
	if !s.plain && (!verified || s.revoked) {
		if verified {
			return plainPage(http.StatusBadRequest, "400 The SSL certificate error"), nil
		}
		return plainPage(http.StatusBadRequest, "400 No required SSL certificate was sent"), nil
	}
	if s.openSource {
		return plainPage(http.StatusNotFound, "404 Not Found"), nil
	}
	rest, ok := strings.CutPrefix(path, "/api")
	if !ok || (rest != "" && !strings.HasPrefix(rest, "/")) {
		return plainPage(http.StatusNotFound, "404 Not Found"), nil
	}
	if rest == "" || rest == "/" {
		if r.Method != http.MethodGet {
			return s.problem(http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed"), nil
		}
		versions := make([]int, 0, s.versions)
		for i := range s.versions {
			versions = append(versions, i+1)
		}
		return object(versions), nil
	}
	version, tail, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	number, err := strconv.Atoi(version)
	if err != nil || number < 1 || number > s.versions || strconv.Itoa(number) != version {
		return s.problem(http.StatusNotFound, "UnknownVersion", "unknown version"), nil
	}
	switch {
	case tail == "":
		return object([]string{"nginx", "processes", "connections", "slabs", "http", "stream", "resolvers", "ssl", "license", "workers"}), nil
	case tail == "nginx":
		if r.Method != http.MethodGet {
			return s.problem(http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed"), nil
		}
		stamp := s.now().UTC().Format("2006-01-02T15:04:05.000Z")
		return object(map[string]any{"version": "1.29.3", "build": s.build, "address": "127.0.0.1", "generation": 1, "load_timestamp": stamp, "timestamp": stamp, "pid": 4321, "ppid": 4320}), nil
	case tail == "stream/zone_sync" || tail == "stream/zone_sync/":
		if r.Method != http.MethodGet {
			return s.problem(http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed"), nil
		}
		if len(s.peers) == 0 {
			return s.problem(http.StatusNotFound, "PathNotFound", "path not found"), nil
		}
		zones := map[string]any{}
		for name, z := range s.zones {
			if z.spec.Sync {
				zones[name] = map[string]int{"records_pending": len(s.queue), "records_total": len(z.entries)}
			}
		}
		return object(map[string]any{"zones": zones, "status": map[string]int{"bytes_in": 0, "msgs_in": 0, "msgs_out": 0, "bytes_out": 0, "nodes_online": len(s.peers)}}), nil
	case tail == "http/keyvals" || tail == "http/keyvals/":
		if r.Method != http.MethodGet {
			return s.problem(http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed"), nil
		}
		all := map[string]map[string]string{}
		for name, z := range s.zones {
			all[name] = z.entries
		}
		return object(all), nil
	case strings.HasPrefix(tail, "http/keyvals/"):
		name := strings.TrimPrefix(tail, "http/keyvals/")
		if name == "" || strings.Contains(name, "/") {
			return s.problem(http.StatusNotFound, "PathNotFound", "path not found"), nil
		}
		return s.keyval(r, raw, name)
	}
	return s.problem(http.StatusNotFound, "PathNotFound", "path not found"), nil
}

func validKey(kind, key string) bool {
	if key == "" {
		return false
	}
	if kind != "ip" {
		return true
	}
	if _, err := netip.ParseAddr(key); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(key)
	return err == nil
}

type pair struct {
	key     string
	value   string
	removal bool
	expire  bool
}

func decodePairs(raw []byte) ([]pair, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	var pairs []pair
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		key, ok := token.(string)
		if !ok {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		item := pair{key: key}
		switch {
		case string(value) == "null":
			item.removal = true
		case len(value) > 0 && value[0] == '"':
			if json.Unmarshal(value, &item.value) != nil {
				return nil, false
			}
		case len(value) > 0 && value[0] == '{':
			var detail struct {
				Value  *string `json:"value"`
				Expire *int64  `json:"expire"`
			}
			strict := json.NewDecoder(bytes.NewReader(value))
			strict.DisallowUnknownFields()
			if strict.Decode(&detail) != nil || detail.Value == nil {
				return nil, false
			}
			item.value, item.expire = *detail.Value, detail.Expire != nil
		default:
			return nil, false
		}
		pairs = append(pairs, item)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return pairs, true
}

func (s *Server) replicate(z *zone, name, key, value string) []func() {
	if !z.spec.Sync {
		return nil
	}
	var out []func()
	for _, peer := range s.peers {
		out = append(out, func() { peer.receive(name, key, value) })
	}
	if s.hold {
		s.queue = append(s.queue, out...)
		return nil
	}
	return out
}

func (s *Server) finish(out outcome, deliveries []func()) (outcome, []func()) {
	s.writes++
	if s.dropWrite {
		s.dropWrite = false
		s.down = s.dieAfter
		return outcome{abort: true}, deliveries
	}
	return out, deliveries
}

func (s *Server) keyval(r *http.Request, raw []byte, name string) (outcome, []func()) {
	z := s.zones[name]
	if r.Method == http.MethodGet {
		if z == nil {
			return s.problem(http.StatusNotFound, "KeyvalNotFound", "keyval not found"), nil
		}
		query := r.URL.Query()
		for arg := range query {
			if arg != "key" {
				return s.problem(http.StatusBadRequest, "KeyvalFormatError", "unexpected argument"), nil
			}
		}
		if s.garble {
			s.garble = false
			return outcome{status: http.StatusOK, header: map[string]string{"Content-Type": "application/json"}, body: []byte(`{"192.0.2.25":`)}, nil
		}
		if query.Has("key") {
			value, ok := z.entries[query.Get("key")]
			if !ok {
				return s.problem(http.StatusNotFound, "KeyvalKeyNotFound", "keyval key not found"), nil
			}
			return object(map[string]string{query.Get("key"): value}), nil
		}
		keys := make([]string, 0, len(z.entries))
		for key := range z.entries {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		var body bytes.Buffer
		body.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				body.WriteByte(',')
			}
			k, _ := json.Marshal(key)
			v, _ := json.Marshal(z.entries[key])
			body.Write(k)
			body.WriteByte(':')
			body.Write(v)
		}
		if s.pad > 0 {
			if len(keys) > 0 {
				body.WriteByte(',')
			}
			body.WriteString(`"padding":"` + strings.Repeat("x", s.pad) + `"`)
		}
		body.WriteByte('}')
		return outcome{status: http.StatusOK, header: map[string]string{"Content-Type": "application/json"}, body: body.Bytes()}, nil
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPatch && r.Method != http.MethodDelete {
		return s.problem(http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed"), nil
	}
	if !s.write {
		return s.problem(http.StatusMethodNotAllowed, "MethodDisabled", "method disabled"), nil
	}
	if z == nil {
		return s.problem(http.StatusNotFound, "KeyvalNotFound", "keyval not found"), nil
	}
	if s.failWrite != 0 {
		status := s.failWrite
		s.failWrite = 0
		return s.problem(status, "InternalError", "simulated failure"), nil
	}
	if r.Method == http.MethodDelete {
		s.zoneDeletes++
		z.entries = map[string]string{}
		z.stored = map[string]string{}
		return s.finish(outcome{status: http.StatusNoContent}, nil)
	}
	if len(raw) > bodyLimit {
		return s.problem(http.StatusRequestEntityTooLarge, "RequestEntityTooLarge", "request entity too large"), nil
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return s.problem(http.StatusUnsupportedMediaType, "JsonError", "json error"), nil
	}
	pairs, ok := decodePairs(raw)
	if !ok {
		return s.problem(http.StatusBadRequest, "KeyvalFormatError", "invalid JSON"), nil
	}
	if len(pairs) == 0 {
		return s.problem(http.StatusBadRequest, "KeyvalFormatError", "key required"), nil
	}
	for _, item := range pairs {
		if item.expire && !z.spec.Timeout {
			return s.problem(http.StatusBadRequest, "KeyvalFormatError", "keyval timeout is not enabled"), nil
		}
	}
	if r.Method == http.MethodPost {
		if len(pairs) > 1 && len(z.entries) > 0 {
			return s.problem(http.StatusBadRequest, "KeyvalFormatError", "only one key can be added"), nil
		}
		for _, item := range pairs {
			if item.removal || !validKey(z.spec.Type, item.key) {
				return s.problem(http.StatusBadRequest, "KeyvalFormatError", "invalid key format"), nil
			}
			if _, exists := z.entries[item.key]; exists {
				return s.problem(http.StatusConflict, "KeyvalKeyExists", "key already exists"), nil
			}
		}
		var deliveries []func()
		for _, item := range pairs {
			z.entries[item.key] = item.value
			if z.spec.State {
				z.stored[item.key] = item.value
			}
			deliveries = append(deliveries, s.replicate(z, name, item.key, item.value)...)
		}
		return s.finish(outcome{status: http.StatusCreated}, deliveries)
	}
	if len(pairs) != 1 {
		return s.problem(http.StatusBadRequest, "KeyvalFormatError", "only one key can be updated"), nil
	}
	item := pairs[0]
	if _, exists := z.entries[item.key]; !exists {
		return s.problem(http.StatusNotFound, "KeyvalKeyNotFound", "keyval key not found"), nil
	}
	if item.removal {
		delete(z.entries, item.key)
		delete(z.stored, item.key)
		return s.finish(outcome{status: http.StatusNoContent}, nil)
	}
	z.entries[item.key] = item.value
	if z.spec.State {
		z.stored[item.key] = item.value
	}
	return s.finish(outcome{status: http.StatusNoContent}, s.replicate(z, name, item.key, item.value))
}
