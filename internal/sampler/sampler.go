package sampler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/ids"
)

const (
	HeadBytes = 32

	defaultInterval    = 2 * time.Second
	longestPause       = time.Minute
	valueWindow        = 64<<10 + 1
	heldBytesLimit     = 2 << 20
	maskBytesPerMinute = 4 << 20
	maskBytesBurst     = 1 << 20
	shapeLimit         = 64
	declaredTypeLimit  = 128
	perMillion         = 1_000_000

	actionAllow       = "allow"
	actionBlock       = "block"
	originPolicy      = "policy"
	originValidation  = "validation"
	originRestriction = "active_restriction"
	kindString        = "string"
)

type Param struct {
	Name      string
	Location  string
	Type      string
	Purpose   string
	Value     string
	Size      int
	Review    bool
	Repeated  bool
	Automatic bool
}

type File struct {
	Field        string
	Filename     string
	DeclaredType string
	Head         []byte
	Size         int64
}

type Candidate struct {
	RouteID       string
	PolicyVersion string
	Method        string
	Route         string
	Action        string
	WouldAction   string
	Origin        string
	Reason        string
	Field         string
	BodyKind      string
	BodyBytes     int
	Params        []Param
	Files         []File
}

type Config struct {
	Masker   *ai.Masker
	Inline   *ai.Masker
	Send     func(ctx context.Context, batch []aisample.Sample) (aisample.Sampling, error)
	Now      func() time.Time
	Random   func() uint32
	NewID    func(time.Time) string
	Interval time.Duration
	Log      io.Writer
}

type Stats struct {
	Offered      uint64 `json:"offered"`
	Accepted     uint64 `json:"accepted"`
	DroppedQueue uint64 `json:"dropped_queue"`
	DroppedRate  uint64 `json:"dropped_rate"`
	Unusable     uint64 `json:"unusable"`
	Sent         uint64 `json:"sent"`
	SendFailed   uint64 `json:"send_failed"`
	Discarded    uint64 `json:"discarded"`
}

type state struct {
	sampling  aisample.Sampling
	random    uint64
	uncertain uint64
	samples   *ai.TokenBucket
	bytes     *ai.TokenBucket
}

type rawShape struct {
	name     string
	location string
	kind     string
	length   int
}

type pending struct {
	at            time.Time
	trigger       string
	routeID       string
	policyVersion string
	method        string
	route         string
	action        string
	reason        string
	bodyKind      string
	bodyBytes     int
	field         aisample.Field
	value         string
	shapes        []rawShape
	files         []aisample.FileShape
}

type Sampler struct {
	send     func(ctx context.Context, batch []aisample.Sample) (aisample.Sampling, error)
	now      func() time.Time
	random   func() uint32
	newID    func(time.Time) string
	interval time.Duration
	limiter  instant

	masker  atomic.Pointer[ai.Masker]
	wide    atomic.Pointer[ai.Masker]
	state   atomic.Pointer[state]
	epoch   atomic.Uint64
	running atomic.Bool

	mu    sync.Mutex
	ring  []*pending
	head  int
	count int
	held  int
	wake  chan struct{}

	logMu sync.Mutex
	log   io.Writer

	offered      atomic.Uint64
	accepted     atomic.Uint64
	droppedQueue atomic.Uint64
	droppedRate  atomic.Uint64
	unusable     atomic.Uint64
	sent         atomic.Uint64
	sendFailed   atomic.Uint64
	discarded    atomic.Uint64
}

var errExhausted = errors.New("limit is exhausted")

type instant struct {
	now func() time.Time
}

func (c instant) Now() time.Time {
	return c.now()
}

func (instant) Sleep(context.Context, time.Duration) error {
	return errExhausted
}

func take(bucket *ai.TokenBucket, n int) bool {
	return bucket.WaitN(context.Background(), n) == nil
}

func New(cfg Config) (*Sampler, error) {
	if cfg.Masker == nil {
		return nil, errors.New("sampler needs a masker")
	}
	if cfg.Send == nil {
		return nil, errors.New("sampler needs a sender")
	}
	if cfg.Interval < 0 {
		return nil, errors.New("sampler interval must not be negative")
	}
	s := &Sampler{
		send: cfg.Send, now: cfg.Now, random: cfg.Random, newID: cfg.NewID, interval: cfg.Interval, log: cfg.Log,
		ring: make([]*pending, aisample.MaxQueue),
		wake: make(chan struct{}, 1),
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.random == nil {
		s.random = rand.Uint32
	}
	if s.newID == nil {
		s.newID = func(at time.Time) string { return ids.NewAt("smp_", at) }
	}
	if s.interval == 0 {
		s.interval = defaultInterval
	}
	s.limiter = instant{now: s.now}
	s.masker.Store(cfg.Masker)
	if cfg.Inline != nil {
		s.wide.Store(cfg.Inline)
	}
	return s, nil
}

func (s *Sampler) SetMasker(masker *ai.Masker) error {
	if masker == nil {
		return errors.New("sampler needs a masker")
	}
	s.masker.Store(masker)
	return nil
}

func (s *Sampler) Configure(next aisample.Sampling) {
	s.mu.Lock()
	current := s.state.Load()
	if next.Validate() != nil || !next.Active() {
		if current == nil {
			s.mu.Unlock()
			return
		}
		s.state.Store(nil)
		s.epoch.Add(1)
		dropped := s.clear()
		s.mu.Unlock()
		s.discarded.Add(uint64(dropped))
		s.logf("sampler: sampling switched off, discarded=%d", dropped)
		return
	}
	if current != nil && current.sampling == next {
		s.mu.Unlock()
		return
	}
	burst := next.PerMinute / 60
	if burst < 1 {
		burst = 1
	}
	s.state.Store(&state{
		sampling:  next,
		random:    uint64(next.RandomPerMillion),
		uncertain: uint64(next.UncertainPerMillion),
		samples:   ai.NewTokenBucket(float64(next.PerMinute)/60, burst, s.limiter),
		bytes:     ai.NewTokenBucket(float64(maskBytesPerMinute)/60, maskBytesBurst, s.limiter),
	})
	s.mu.Unlock()
	s.logf("sampler: sampling on, random_per_million=%d uncertain_per_million=%d per_minute=%d queue=%d", next.RandomPerMillion, next.UncertainPerMillion, next.PerMinute, next.Queue)
}

func (s *Sampler) clear() int {
	dropped := s.count
	for s.count > 0 {
		s.ring[s.head] = nil
		s.head = (s.head + 1) % len(s.ring)
		s.count--
	}
	s.head, s.held = 0, 0
	return dropped
}

func (s *Sampler) Active() bool {
	return s.state.Load() != nil
}

func classify(action, wouldAction, origin string) string {
	if origin == originRestriction {
		return ""
	}
	switch action {
	case actionAllow:
		if wouldAction == actionBlock {
			return aisample.TriggerUncertain
		}
		if wouldAction == actionAllow && origin == originPolicy {
			return aisample.TriggerRandom
		}
	case actionBlock:
		if wouldAction == actionBlock && origin == originValidation {
			return aisample.TriggerUncertain
		}
	}
	return ""
}

func (s *Sampler) Wants(action, wouldAction, origin string) (string, bool) {
	st := s.state.Load()
	if st == nil {
		return "", false
	}
	trigger := classify(action, wouldAction, origin)
	var share uint64
	switch trigger {
	case aisample.TriggerUncertain:
		share = st.uncertain
	case aisample.TriggerRandom:
		share = st.random
	}
	if share == 0 {
		return "", false
	}
	if share < perMillion && uint64(s.random())*perMillion>>32 >= share {
		return "", false
	}
	return trigger, true
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '[' || c == ']' || c == '-') {
			return false
		}
	}
	return true
}

func validLocation(location string) bool {
	return location == "query" || location == "body" || location == "path"
}

func sensitive(name string) bool {
	return aisample.Sensitive(name) || ai.SensitiveFieldName(name)
}

func eligible(p *Param) bool {
	return p.Review && p.Type == kindString && p.Value != "" && validLocation(p.Location) && validName(p.Name)
}

func (s *Sampler) pick(c *Candidate, trigger string) (int, bool) {
	if trigger == aisample.TriggerUncertain {
		location, name, found := strings.Cut(c.Field, ".")
		if !found {
			return 0, false
		}
		for index := range c.Params {
			p := &c.Params[index]
			if p.Name == name && p.Location == location {
				return index, eligible(p) && !sensitive(p.Name)
			}
		}
		return 0, false
	}
	total := 0
	for index := range c.Params {
		if eligible(&c.Params[index]) {
			total++
		}
	}
	if total == 0 {
		return 0, false
	}
	first := int(uint64(s.random()) * uint64(total) >> 32)
	for step := 0; step < total; step++ {
		want, seen := (first+step)%total, 0
		for index := range c.Params {
			if !eligible(&c.Params[index]) {
				continue
			}
			if seen == want {
				if !sensitive(c.Params[index].Name) {
					return index, true
				}
				break
			}
			seen++
		}
	}
	return 0, false
}

func method(name string) string {
	switch name {
	case "GET":
		return "GET"
	case "POST":
		return "POST"
	case "PUT":
		return "PUT"
	case "PATCH":
		return "PATCH"
	case "DELETE":
		return "DELETE"
	}
	return ""
}

func bodyKind(kind string) (string, bool) {
	switch kind {
	case "":
		return "", true
	case "json":
		return "json", true
	case "form":
		return "form", true
	case "multipart":
		return "multipart", true
	}
	return "", false
}

func (s *Sampler) stage(c *Candidate, chosen int, trigger, verb, kind, window string) *pending {
	action := actionAllow
	if c.Action == actionBlock {
		action = actionBlock
	}
	return &pending{
		at: s.now().UTC(), trigger: trigger, method: verb, action: action, bodyKind: kind, bodyBytes: c.BodyBytes,
		routeID: strings.Clone(c.RouteID), policyVersion: strings.Clone(c.PolicyVersion), route: strings.Clone(c.Route), reason: strings.Clone(c.Reason),
		field: aisample.Field{
			Name: strings.Clone(c.Params[chosen].Name), Location: location(c.Params[chosen].Location), Type: kindString,
			Length: utf8.RuneCountInString(c.Params[chosen].Value), Purpose: purpose(c.Params[chosen].Purpose),
		},
		value:  strings.Clone(window),
		shapes: shapes(c.Params, chosen),
		files:  files(c.Files),
	}
}

func (s *Sampler) Offer(c Candidate, trigger string) bool {
	st := s.state.Load()
	if st == nil {
		return false
	}
	s.offered.Add(1)
	verb := method(c.Method)
	kind, known := bodyKind(c.BodyKind)
	if trigger == "" || verb == "" || !known || c.BodyBytes < 0 || classify(c.Action, c.WouldAction, c.Origin) != trigger {
		s.unusable.Add(1)
		return false
	}
	chosen, ok := s.pick(&c, trigger)
	if !ok {
		s.unusable.Add(1)
		return false
	}
	value := c.Params[chosen].Value
	window := value
	if len(window) > valueWindow {
		window = window[:valueWindow]
	}
	s.mu.Lock()
	if s.state.Load() != st || s.count >= st.sampling.Queue || s.held+len(window) > heldBytesLimit {
		s.mu.Unlock()
		s.droppedQueue.Add(1)
		return false
	}
	if !take(st.samples, 1) || !take(st.bytes, len(window)) {
		s.mu.Unlock()
		s.droppedRate.Add(1)
		return false
	}
	p := s.stage(&c, chosen, trigger, verb, kind, window)
	s.ring[(s.head+s.count)%len(s.ring)] = p
	s.count++
	s.held += len(p.value)
	s.mu.Unlock()
	s.accepted.Add(1)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return true
}

func (s *Sampler) pop() *pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.count == 0 {
		return nil
	}
	p := s.ring[s.head]
	s.ring[s.head] = nil
	s.head = (s.head + 1) % len(s.ring)
	s.count--
	s.held -= len(p.value)
	return p
}

func (s *Sampler) depth() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

func (s *Sampler) Stats() Stats {
	return Stats{
		Offered: s.offered.Load(), Accepted: s.accepted.Load(), DroppedQueue: s.droppedQueue.Load(), DroppedRate: s.droppedRate.Load(),
		Unusable: s.unusable.Load(), Sent: s.sent.Load(), SendFailed: s.sendFailed.Load(), Discarded: s.discarded.Load(),
	}
}

func (s *Sampler) logf(format string, args ...any) {
	if s.log == nil {
		return
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	fmt.Fprintf(s.log, format+"\n", args...)
}
