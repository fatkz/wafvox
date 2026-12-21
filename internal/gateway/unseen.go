package gateway

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/policy"
	"wafcore/internal/unseenshape"
)

const (
	DefaultUnseenQueue     = 1024
	DefaultUnseenTemplates = 500
	maxUnseenFields        = 24
	maxUnseenWords         = 8
	maxUnseenQuery         = 4096
	maxUnseenLength        = 2048
	maxUnseenBody          = 1 << 24
	maxUnseenRounds        = 10
	minUnseenHits          = 3
	minUnseenWordRequests  = 5
)

type unseenEntry struct {
	shape  UnseenShape
	words  map[string]map[string]uint64
	rounds int
}

type UnseenField struct {
	Name   string   `json:"name"`
	Kind   string   `json:"kind"`
	Length int      `json:"length"`
	Values []string `json:"values,omitempty"`
	Many   bool     `json:"many,omitempty"`
	Multi  bool     `json:"multi,omitempty"`
	Seen   uint64   `json:"seen"`
}

type UnseenShape struct {
	Method    string        `json:"method"`
	Path      string        `json:"path"`
	Hits      uint64        `json:"hits"`
	Body      string        `json:"body"`
	BodyBytes int           `json:"body_bytes"`
	Query     []UnseenField `json:"query"`
}

type UnseenBatch struct {
	Shapes   []UnseenShape `json:"shapes"`
	Dropped  uint64        `json:"dropped"`
	Overflow uint64        `json:"overflow"`
	Skipped  uint64        `json:"skipped"`
}

type unseenItem struct {
	method string
	path   string
	query  string
	media  string
	size   int64
}

type Unseen struct {
	queue    chan unseenItem
	dropped  atomic.Uint64
	limit    int
	shape    *unseenshape.Classifier
	mu       sync.Mutex
	order    []string
	table    map[string]*unseenEntry
	overflow uint64
	skipped  uint64
}

var (
	unseenUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	unseenInteger = regexp.MustCompile(`^-?[0-9]{1,18}$`)
	unseenNumber  = regexp.MustCompile(`^-?[0-9]{1,18}\.[0-9]{1,18}$`)
)

func NewUnseen(queue, templates int) *Unseen {
	if queue < 1 {
		queue = DefaultUnseenQueue
	}
	if templates < 1 {
		templates = DefaultUnseenTemplates
	}
	return &Unseen{queue: make(chan unseenItem, queue), limit: templates, shape: unseenshape.New(), table: map[string]*unseenEntry{}}
}

func (u *Unseen) Offer(method, path, query, media string, size int64) bool {
	select {
	case u.queue <- unseenItem{method: method, path: path, query: query, media: media, size: size}:
		return true
	default:
		u.dropped.Add(1)
		return false
	}
}

func (u *Unseen) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-u.queue:
			u.add(item)
		}
	}
}

func (e *unseenEntry) ship() UnseenShape {
	out := e.shape
	out.Query = make([]UnseenField, len(e.shape.Query))
	for index, field := range e.shape.Query {
		field.Values = nil
		counts := e.words[field.Name]
		if field.Kind == "word" && !field.Many && len(counts) > 0 {
			kept := true
			for word, requests := range counts {
				if requests < minUnseenWordRequests {
					kept = false
					break
				}
				field.Values = append(field.Values, word)
			}
			if kept {
				slices.Sort(field.Values)
			} else {
				field.Values = nil
			}
		}
		out.Query[index] = field
	}
	return out
}

func (u *Unseen) Take() UnseenBatch {
	u.mu.Lock()
	out := UnseenBatch{Shapes: []UnseenShape{}, Overflow: u.overflow, Skipped: u.skipped}
	kept := make([]string, 0, len(u.order))
	for _, key := range u.order {
		entry := u.table[key]
		switch {
		case entry.shape.Hits >= minUnseenHits:
			out.Shapes = append(out.Shapes, entry.ship())
			delete(u.table, key)
		case entry.rounds+1 >= maxUnseenRounds:
			out.Skipped += entry.shape.Hits
			delete(u.table, key)
		default:
			entry.rounds++
			kept = append(kept, key)
		}
	}
	u.order, u.overflow, u.skipped = kept, 0, 0
	u.mu.Unlock()
	out.Dropped = u.dropped.Swap(0)
	return out
}

func (u *Unseen) evict() bool {
	victim := -1
	for index, key := range u.order {
		entry := u.table[key]
		if entry.shape.Hits == 1 && (victim < 0 || entry.rounds > u.table[u.order[victim]].rounds) {
			victim = index
		}
	}
	if victim < 0 {
		return false
	}
	delete(u.table, u.order[victim])
	u.order = slices.Delete(u.order, victim, victim+1)
	u.skipped++
	return true
}

func (u *Unseen) write(w io.Writer) {
	fmt.Fprintf(w, "waf_unseen_dropped_total %d\n", u.dropped.Load())
}

func bodyKind(media string, size int64) string {
	if size == 0 {
		return ""
	}
	kind, _, err := mime.ParseMediaType(media)
	switch {
	case err != nil:
		return "other"
	case kind == "application/json" || strings.HasSuffix(kind, "+json"):
		return "json"
	case kind == "application/x-www-form-urlencoded":
		return "form"
	case kind == "multipart/form-data":
		return "multipart"
	}
	return "other"
}

func sizeBucket(size int64) int {
	if size <= 0 {
		return 0
	}
	bucket := int64(1024)
	for bucket < size && bucket < maxUnseenBody {
		bucket *= 2
	}
	return int(bucket)
}

func lengthStep(length int) int {
	step := 8
	for step < length && step < maxUnseenLength {
		step *= 2
	}
	return step
}

func widen(a, b string) string {
	switch {
	case a == b:
		return a
	case a == "empty":
		return b
	case b == "empty":
		return a
	case a == "integer" && b == "number" || a == "number" && b == "integer":
		return "number"
	}
	return "text"
}

func (u *Unseen) value(raw string) (string, int, string) {
	value, err := url.QueryUnescape(raw)
	if err != nil {
		return "text", lengthStep(len(raw)), ""
	}
	length := lengthStep(len(value))
	switch {
	case value == "":
		return "empty", 0, ""
	case strings.EqualFold(value, "true") || strings.EqualFold(value, "false"):
		return "boolean", length, ""
	case unseenInteger.MatchString(value):
		return "integer", length, ""
	case unseenNumber.MatchString(value):
		return "number", length, ""
	case unseenUUID.MatchString(value):
		return "uuid", length, ""
	}
	if text, hidden := u.shape.Redacted(value); hidden {
		if strings.Contains(text, "[redacted:email]") {
			return "email", length, ""
		}
		return "token", length, ""
	}
	if u.shape.Word(value) {
		return "word", length, value
	}
	return "text", length, ""
}

func (u *Unseen) add(item unseenItem) {
	if !slices.Contains(policy.Methods, item.method) || len(item.query) > maxUnseenQuery {
		u.count(&u.skipped)
		return
	}
	path, ok := u.shape.Template(item.path)
	if !ok {
		u.count(&u.skipped)
		return
	}
	type observed struct {
		kind   string
		length int
		words  []string
		multi  bool
	}
	fields := map[string]*observed{}
	names := []string{}
	for pair := range strings.SplitSeq(item.query, "&") {
		if pair == "" {
			continue
		}
		rawName, rawValue, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(rawName)
		if err != nil || !u.shape.Name(name) {
			continue
		}
		kind, length, word := u.value(rawValue)
		if aisample.Sensitive(name) || ai.SensitiveFieldName(name) {
			word = ""
		}
		if found := fields[name]; found != nil {
			found.kind, found.length, found.multi = widen(found.kind, kind), max(found.length, length), true
			if word != "" && !slices.Contains(found.words, word) {
				found.words = append(found.words, word)
			}
			continue
		}
		if len(names) == maxUnseenFields {
			continue
		}
		entry := &observed{kind: kind, length: length}
		if word != "" {
			entry.words = []string{word}
		}
		fields[name] = entry
		names = append(names, name)
	}
	key := item.method + " " + path
	u.mu.Lock()
	defer u.mu.Unlock()
	entry := u.table[key]
	if entry == nil {
		if len(u.order) >= u.limit && !u.evict() {
			u.overflow++
			return
		}
		entry = &unseenEntry{shape: UnseenShape{Method: item.method, Path: path, Query: []UnseenField{}}, words: map[string]map[string]uint64{}}
		u.table[key] = entry
		u.order = append(u.order, key)
	}
	shape := &entry.shape
	shape.Hits++
	if kind := bodyKind(item.media, item.size); kind != "" {
		if shape.Body == "" || shape.Body == kind {
			shape.Body = kind
		} else {
			shape.Body = "other"
		}
		shape.BodyBytes = max(shape.BodyBytes, sizeBucket(item.size))
	}
	for _, name := range names {
		seen := fields[name]
		index := slices.IndexFunc(shape.Query, func(field UnseenField) bool { return field.Name == name })
		if index < 0 {
			if len(shape.Query) == maxUnseenFields {
				continue
			}
			shape.Query = append(shape.Query, UnseenField{Name: name, Kind: seen.kind})
			index = len(shape.Query) - 1
		}
		field := &shape.Query[index]
		field.Kind = widen(field.Kind, seen.kind)
		field.Length = max(field.Length, seen.length)
		field.Multi = field.Multi || seen.multi
		field.Seen++
		if field.Many || field.Kind != "word" {
			delete(entry.words, name)
			continue
		}
		counts := entry.words[name]
		if counts == nil {
			counts = map[string]uint64{}
			entry.words[name] = counts
		}
		for _, word := range seen.words {
			counts[word]++
		}
		if len(counts) > maxUnseenWords {
			field.Many = true
			delete(entry.words, name)
		}
	}
}

func (u *Unseen) count(counter *uint64) {
	u.mu.Lock()
	*counter++
	u.mu.Unlock()
}
