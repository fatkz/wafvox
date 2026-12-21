package sim

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/local"
)

const (
	minKeyBytes  = 8
	maxKeyBytes  = 256
	maxTextBytes = 512
)

var (
	endpoints       = []string{EndpointDraft, EndpointDecision}
	failStatuses    = []int{400, 401, 402, 408, 413, 422, 429, 500, 502, 503, 504}
	storedHeaders   = []string{"Accept", "Content-Length", "Content-Type", "User-Agent", "X-Client-Trace-Id"}
	decisionKinds   = []string{KindWrongShape, KindOutOfRange, KindMissingAnswers, KindNotJSON, KindMissingUsage, KindWrongModel}
	draftKinds      = []string{KindWrongShape, KindSchemaInvalid, KindNotJSON, KindMissingUsage, KindWrongModel, KindTruncated}
	compatibleKinds = []string{KindWrongShape, KindOutOfRange, KindMissingAnswers, KindNotJSON, KindSchemaInvalid, KindMissingUsage, KindTruncated}
	kindsByService  = map[string][]string{EndpointDraft: draftKinds, EndpointDecision: decisionKinds, EndpointCompatible: compatibleKinds}
)

type connKey struct{}

type step struct {
	endpoint string
	left     int
	status   int
	retry    string
	kind     string
}

type lag struct {
	millis  int
	left    int
	forever bool
}

type Sim struct {
	secret  ai.Secret
	digest  [sha256.Size]byte
	now     func() time.Time
	drafter *local.Provider
	schema  any

	mu           sync.Mutex
	seq          int64
	calls        map[string]int
	statuses     map[string]map[int]int
	authorized   int
	unauthorized int
	dropped      int
	leaks        int
	tokens       map[string]TokenUsage
	overrides    map[string]TokenOverride
	delays       map[string]lag
	fails        []step
	drops        []step
	malformed    []step
	records      []*Record
	stored       int
	discarded    int
}

func New(opts Options) (*Sim, error) {
	if len(opts.Key) < minKeyBytes || len(opts.Key) > maxKeyBytes {
		return nil, errors.New("API key must be 8 to 256 visible characters")
	}
	for index := 0; index < len(opts.Key); index++ {
		if opts.Key[index] < 0x21 || opts.Key[index] > 0x7e {
			return nil, errors.New("API key must be 8 to 256 visible characters")
		}
	}
	var schema any
	_ = json.Unmarshal(ai.DraftSchema(), &schema)
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	made := &Sim{secret: ai.NewSecret(opts.Key), digest: sha256.Sum256([]byte(opts.Key)), now: now, drafter: local.New(), schema: schema}
	made.clear()
	return made, nil
}

func (s *Sim) Format(state fmt.State, verb rune) {
	_, _ = state.Write([]byte("aisim.Sim"))
}

func (s *Sim) ConnContext(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, conn)
}

func (s *Sim) clear() {
	s.seq, s.authorized, s.unauthorized, s.dropped, s.leaks, s.stored, s.discarded = 0, 0, 0, 0, 0, 0, 0
	s.calls = map[string]int{EndpointDraft: 0, EndpointDecision: 0, EndpointCompatible: 0, EndpointOther: 0}
	s.statuses = map[string]map[int]int{EndpointDraft: {}, EndpointDecision: {}, EndpointCompatible: {}, EndpointOther: {}}
	s.tokens = map[string]TokenUsage{EndpointDraft: {}, EndpointDecision: {}, EndpointCompatible: {}}
	s.overrides = map[string]TokenOverride{}
	s.delays = map[string]lag{}
	s.fails, s.drops, s.malformed, s.records = nil, nil, nil, nil
}

func (s *Sim) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear()
}

func contains[T comparable](list []T, value T) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func targets(endpoint string) ([]string, bool) {
	if endpoint == "" {
		return endpoints, true
	}
	if contains(endpoints, endpoint) || endpoint == EndpointCompatible {
		return []string{endpoint}, true
	}
	return nil, false
}

func repeats(count int) (int, bool) {
	if count < 0 || count > MaxKnobCount {
		return 0, false
	}
	if count == 0 {
		return 1, true
	}
	return count, true
}

func waitSeconds(text string) (string, bool) {
	if text == "" {
		return "", true
	}
	if len(text) > 5 {
		return "", false
	}
	seconds, err := strconv.Atoi(text)
	if err != nil || seconds < 0 || seconds > 86400 || text[0] == '+' || text[0] == '-' {
		return "", false
	}
	return strconv.Itoa(seconds), true
}

func pending(queue []step) int {
	total := 0
	for _, item := range queue {
		total += item.left
	}
	return total
}

func take(queue *[]step, endpoint string) (step, bool) {
	for index := range *queue {
		item := &(*queue)[index]
		if item.endpoint != "" && item.endpoint != endpoint {
			continue
		}
		out := *item
		item.left--
		if item.left <= 0 {
			*queue = append((*queue)[:index], (*queue)[index+1:]...)
		}
		return out, true
	}
	return step{}, false
}

func (s *Sim) enqueue(queue *[]step, item step) error {
	if _, ok := targets(item.endpoint); !ok {
		return ErrInput
	}
	left, ok := repeats(item.left)
	if !ok {
		return ErrInput
	}
	item.left = left
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(*queue) >= MaxQueuedSteps {
		return ErrInput
	}
	*queue = append(*queue, item)
	return nil
}

func (s *Sim) Fail(endpoint string, status int, retryAfter string, count int) error {
	retry, ok := waitSeconds(retryAfter)
	if !ok || !contains(failStatuses, status) {
		return ErrInput
	}
	return s.enqueue(&s.fails, step{endpoint: endpoint, left: count, status: status, retry: retry})
}

func (s *Sim) Drop(endpoint string, count int) error {
	return s.enqueue(&s.drops, step{endpoint: endpoint, left: count})
}

func (s *Sim) Malformed(endpoint, kind string, count int) error {
	names, ok := targets(endpoint)
	if !ok {
		return ErrInput
	}
	for _, name := range names {
		if !contains(kindsByService[name], kind) {
			return ErrInput
		}
	}
	return s.enqueue(&s.malformed, step{endpoint: endpoint, left: count, kind: kind})
}

func (s *Sim) Delay(endpoint string, milliseconds, count int) error {
	names, ok := targets(endpoint)
	if !ok || milliseconds < 0 || milliseconds > MaxDelayMillis || count < 0 || count > MaxKnobCount {
		return ErrInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range names {
		if milliseconds == 0 {
			delete(s.delays, name)
			continue
		}
		s.delays[name] = lag{millis: milliseconds, left: count, forever: count == 0}
	}
	return nil
}

func clone(value *int64) *int64 {
	if value == nil {
		return nil
	}
	out := *value
	return &out
}

func (s *Sim) Usage(endpoint string, override TokenOverride) error {
	names, ok := targets(endpoint)
	if !ok {
		return ErrInput
	}
	for _, value := range []*int64{override.InputTokens, override.CachedTokens, override.OutputTokens} {
		if value != nil && (*value < 0 || *value > MaxTokenOverride) {
			return ErrInput
		}
	}
	if override.InputTokens != nil && override.CachedTokens != nil && *override.CachedTokens > *override.InputTokens {
		return ErrInput
	}
	empty := override.InputTokens == nil && override.CachedTokens == nil && override.OutputTokens == nil
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range names {
		if empty {
			delete(s.overrides, name)
			continue
		}
		s.overrides[name] = TokenOverride{InputTokens: clone(override.InputTokens), CachedTokens: clone(override.CachedTokens), OutputTokens: clone(override.OutputTokens)}
	}
	return nil
}

func rules() Rules {
	return Rules{
		Reviewed:       "state.value when it is a JSON string, otherwise an empty text",
		FirstQuestion:  "the question whose name sorts first takes the marker score, every other question takes the baseline",
		Hostile:        MarkerHostile,
		HostileScore:   ScoreHostile,
		Uncertain:      MarkerUncertain,
		UncertainScore: ScoreUncertain,
		ScorePrefix:    MarkerScore,
		ScoreDivisor:   100,
		Baseline:       ScoreBaseline,
		InputTokens:    "request body bytes divided by four, rounded up",
		OutputTokens:   "decision: zero; draft: content bytes divided by four, rounded up",
		Draft:          "the deterministic local provider applied to the last user message",
	}
}

func (r *Record) copy() Record {
	out := *r
	out.HeaderNames = append([]string{}, r.HeaderNames...)
	out.Headers = make(map[string]string, len(r.Headers))
	for name, value := range r.Headers {
		out.Headers[name] = value
	}
	if r.Scores != nil {
		out.Scores = make(map[string]float64, len(r.Scores))
		for name, value := range r.Scores {
			out.Scores[name] = value
		}
	}
	return out
}

func (s *Sim) State(last int) State {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := State{
		Rules:        rules(),
		Calls:        make(map[string]int, len(s.calls)),
		Statuses:     make(map[string]map[int]int, len(s.statuses)),
		Authorized:   s.authorized,
		Unauthorized: s.unauthorized,
		Dropped:      s.dropped,
		KeyLeaks:     s.leaks,
		Tokens:       make(map[string]TokenUsage, len(s.tokens)),
		Overrides:    make(map[string]TokenOverride, len(s.overrides)),
		Pending:      Pending{Fail: pending(s.fails), Drop: pending(s.drops), Malformed: pending(s.malformed), DelayMS: make(map[string]int, len(s.delays))},
		Recorded:     len(s.records),
		RecordedSize: s.stored,
		Discarded:    s.discarded,
		Requests:     []Record{},
	}
	for name, count := range s.calls {
		out.Calls[name] = count
	}
	for name, counts := range s.statuses {
		out.Statuses[name] = make(map[int]int, len(counts))
		for status, count := range counts {
			out.Statuses[name][status] = count
		}
	}
	for name, total := range s.tokens {
		out.Tokens[name] = total
	}
	for name, override := range s.overrides {
		out.Overrides[name] = TokenOverride{InputTokens: clone(override.InputTokens), CachedTokens: clone(override.CachedTokens), OutputTokens: clone(override.OutputTokens)}
	}
	for name, delay := range s.delays {
		out.Pending.DelayMS[name] = delay.millis
	}
	kept := s.records
	if last >= 0 && last < len(kept) {
		kept = kept[len(kept)-last:]
	}
	for _, record := range kept {
		out.Requests = append(out.Requests, record.copy())
	}
	return out
}

func (s *Sim) matches(header string) bool {
	scheme, value, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(value)))
	return subtle.ConstantTimeCompare(sum[:], s.digest[:]) == 1
}

func (s *Sim) leaked(text string) bool {
	return strings.Contains(text, s.secret.Reveal())
}

func (s *Sim) redact(text string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(text, "\uFFFD"), s.secret.Reveal(), RedactedKey)
}

func (s *Sim) short(text string) string {
	text = s.redact(text)
	if len(text) > maxTextBytes {
		cut := maxTextBytes
		for cut > 0 && text[cut]&0xC0 == 0x80 {
			cut--
		}
		text = text[:cut]
	}
	return text
}

func (s *Sim) open(endpoint string, r *http.Request) *Record {
	presented := r.Header.Get("Authorization")
	record := &Record{
		Endpoint:    endpoint,
		Proto:       r.Proto,
		Method:      s.short(r.Method),
		Host:        s.short(r.Host),
		Path:        s.short(r.URL.Path),
		Query:       s.short(r.URL.RawQuery),
		KeyPresent:  presented != "",
		KeyMatched:  s.matches(presented),
		HeaderNames: make([]string, 0, len(r.Header)),
		Headers:     map[string]string{},
	}
	record.KeyInHeaders = s.leaked(r.Host) || s.leaked(r.URL.Path) || s.leaked(r.URL.RawQuery)
	for name, values := range r.Header {
		record.HeaderNames = append(record.HeaderNames, s.short(name))
		if name == "Authorization" {
			continue
		}
		joined := strings.Join(values, ", ")
		if s.leaked(name) || s.leaked(joined) {
			record.KeyInHeaders = true
		}
		if contains(storedHeaders, name) {
			record.Headers[name] = s.short(joined)
		}
	}
	sort.Strings(record.HeaderNames)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	record.Seq = s.seq
	record.RequestID = RequestIDPrefix + strconv.FormatInt(s.seq, 10)
	s.calls[endpoint]++
	if endpoint != EndpointOther {
		if record.KeyMatched {
			s.authorized++
		} else {
			s.unauthorized++
		}
	}
	if record.KeyInHeaders {
		s.leaks++
	}
	s.records = append(s.records, record)
	s.trim()
	return record
}

func (s *Sim) trim() {
	for len(s.records) > 1 && (len(s.records) > MaxRecords || s.stored > MaxRecordedBytes) {
		s.stored -= len(s.records[0].Body)
		s.records[0] = nil
		s.records = s.records[1:]
		s.discarded++
	}
}

func (s *Sim) held(record *Record) bool {
	for index := len(s.records) - 1; index >= 0; index-- {
		if s.records[index] == record {
			return true
		}
	}
	return false
}

func (s *Sim) attach(record *Record, body []byte, size int) {
	text := string(body)
	found := len(body) > 0 && s.leaked(text)
	kept := s.redact(text)
	s.mu.Lock()
	defer s.mu.Unlock()
	record.Bytes = size
	if found && !record.KeyInHeaders {
		s.leaks++
	}
	record.KeyInBody = found
	if !s.held(record) {
		return
	}
	record.Body = kept
	s.stored += len(kept)
	s.trim()
}

func (s *Sim) finish(record *Record, out answer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record.Status = out.status
	record.Outcome = out.outcome
	record.Scores = out.scores
	if out.status != 0 {
		if s.statuses[record.Endpoint] == nil {
			s.statuses[record.Endpoint] = map[int]int{}
		}
		s.statuses[record.Endpoint][out.status]++
	}
	if out.outcome == OutcomeDropped {
		s.dropped++
	}
	if out.usage != nil {
		record.Usage = *out.usage
		total := s.tokens[record.Endpoint]
		total.InputTokens += out.usage.InputTokens
		total.CachedTokens += out.usage.CachedTokens
		total.OutputTokens += out.usage.OutputTokens
		s.tokens[record.Endpoint] = total
	}
}

func (s *Sim) takeDrop(endpoint string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, found := take(&s.drops, endpoint)
	return found
}

func (s *Sim) takeFail(endpoint string) (step, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return take(&s.fails, endpoint)
}

func (s *Sim) takeMalformed(endpoint string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, _ := take(&s.malformed, endpoint)
	return item.kind
}

func (s *Sim) takeDelay(endpoint string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	delay, found := s.delays[endpoint]
	if !found {
		return 0
	}
	if !delay.forever {
		delay.left--
		if delay.left <= 0 {
			delete(s.delays, endpoint)
		} else {
			s.delays[endpoint] = delay
		}
	}
	return time.Duration(delay.millis) * time.Millisecond
}

func (s *Sim) measured(endpoint string, input, output int64) TokenUsage {
	s.mu.Lock()
	override := s.overrides[endpoint]
	s.mu.Unlock()
	usage := TokenUsage{InputTokens: input, OutputTokens: output}
	if override.InputTokens != nil {
		usage.InputTokens = *override.InputTokens
	}
	if override.OutputTokens != nil {
		usage.OutputTokens = *override.OutputTokens
	}
	if endpoint == EndpointDraft && override.CachedTokens != nil {
		usage.CachedTokens = *override.CachedTokens
		if usage.CachedTokens > usage.InputTokens {
			usage.CachedTokens = usage.InputTokens
		}
	}
	return usage
}
