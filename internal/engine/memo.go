package engine

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/types"

	"wafcore/internal/policy"
)

const (
	memoEntries   = 1 << 16
	memoParanoia  = 1
	memoBodyLimit = policy.MaxInspectedBody
)

type ScanMemoStats struct {
	Hits   uint64
	Misses uint64
	Stored uint64
}

type scanHeader struct {
	name  string
	value string
}

type scanInput struct {
	remoteAddr string
	method     string
	rawPath    string
	rawQuery   string
	proto      string
	host       string
	headers    []scanHeader
	body       []byte
	state      BodyState
}

func canonicalInput(req *Request) scanInput {
	in := scanInput{remoteAddr: req.RemoteAddr, method: req.Method, rawPath: req.RawPath, rawQuery: req.RawQuery, proto: req.Proto, host: req.Host, state: req.BodyState}
	names := make([]string, 0, len(req.Header))
	count := 0
	for name, values := range req.Header {
		if http.CanonicalHeaderKey(name) != "Host" {
			names = append(names, name)
			count += len(values)
		}
	}
	slices.Sort(names)
	in.headers = make([]scanHeader, 0, count)
	for _, name := range names {
		for _, value := range req.Header[name] {
			in.headers = append(in.headers, scanHeader{name: name, value: value})
		}
	}
	if req.BodyState == BodyComplete && len(req.Body) > 0 {
		in.body = req.Body
	}
	return in
}

func (in *scanInput) feed(tx types.Transaction) bool {
	tx.ProcessConnection(in.remoteAddr, 0, "", 0)
	uri := in.rawPath
	if in.rawQuery != "" {
		uri += "?" + in.rawQuery
	}
	tx.ProcessURI(uri, in.method, in.proto)
	tx.AddRequestHeader("Host", in.host)
	tx.SetServerName(in.host)
	for _, h := range in.headers {
		tx.AddRequestHeader(h.name, h.value)
	}
	if tx.ProcessRequestHeaders() != nil {
		return true
	}
	if in.state == BodyComplete && len(in.body) > 0 {
		interruption, _, err := tx.WriteRequestBody(in.body)
		if interruption != nil || err != nil {
			return true
		}
	}
	interruption, err := tx.ProcessRequestBody()
	return interruption != nil || err != nil
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func foldedName(s string) string {
	if utf8.ValidString(s) {
		return strings.ToLower(s)
	}
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func sameName(a, b string) bool {
	if isASCII(a) && isASCII(b) {
		if len(a) != len(b) {
			return false
		}
		for i := range len(a) {
			x, y := a[i], b[i]
			if 'A' <= x && x <= 'Z' {
				x += 'a' - 'A'
			}
			if 'A' <= y && y <= 'Z' {
				y += 'a' - 'A'
			}
			if x != y {
				return false
			}
		}
		return true
	}
	return foldedName(a) == foldedName(b)
}

func (in *scanInput) memoable() bool {
	if len(in.body) > memoBodyLimit {
		return false
	}
	for i, h := range in.headers {
		if sameName(h.name, "host") {
			return false
		}
		for _, other := range in.headers[i+1:] {
			if sameName(h.name, other.name) {
				return false
			}
		}
		if sameName(h.name, "content-type") && strings.Contains(strings.ToLower(h.value), "multipart") {
			return false
		}
	}
	return true
}

type memoKey [2]uint64

type memoSlot struct {
	seq atomic.Uint64
	hi  atomic.Uint64
	lo  atomic.Uint64
}

type memoHasher struct {
	mac hash.Hash
	buf []byte
	sum [sha256.Size]byte
}

type scanMemo struct {
	slots  []memoSlot
	mask   uint64
	pool   sync.Pool
	hits   atomic.Uint64
	misses atomic.Uint64
	stored atomic.Uint64
}

func newScanMemo(entries int) *scanMemo {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil
	}
	m := &scanMemo{slots: make([]memoSlot, entries), mask: uint64(entries - 1)}
	m.pool.New = func() any {
		return &memoHasher{mac: hmac.New(sha256.New, key), buf: make([]byte, 0, 1024)}
	}
	return m
}

func appendField(buf []byte, field string) []byte {
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(field)))
	return append(buf, field...)
}

func (m *scanMemo) digest(in *scanInput) memoKey {
	h := m.pool.Get().(*memoHasher)
	buf := append(h.buf[:0], "wafvox scan input 1"...)
	buf = appendField(buf, in.remoteAddr)
	buf = appendField(buf, in.method)
	buf = appendField(buf, in.rawPath)
	buf = appendField(buf, in.rawQuery)
	buf = appendField(buf, in.proto)
	buf = appendField(buf, in.host)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(in.headers)))
	for _, header := range in.headers {
		buf = appendField(buf, header.name)
		buf = appendField(buf, header.value)
	}
	buf = binary.BigEndian.AppendUint64(buf, uint64(in.state))
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(in.body)))
	h.mac.Reset()
	h.mac.Write(buf)
	h.mac.Write(in.body)
	sum := h.mac.Sum(h.sum[:0])
	key := memoKey{binary.BigEndian.Uint64(sum[0:8]), binary.BigEndian.Uint64(sum[8:16])}
	if cap(buf) <= 64<<10 {
		h.buf = buf
	}
	m.pool.Put(h)
	return key
}

func (m *scanMemo) lookup(key memoKey) bool {
	slot := &m.slots[key[0]&m.mask]
	before := slot.seq.Load()
	hi, lo := slot.hi.Load(), slot.lo.Load()
	after := slot.seq.Load()
	if before != 0 && before&1 == 0 && before == after && hi == key[0] && lo == key[1] {
		m.hits.Add(1)
		return true
	}
	m.misses.Add(1)
	return false
}

func (m *scanMemo) store(key memoKey) {
	slot := &m.slots[key[0]&m.mask]
	seq := slot.seq.Load()
	if seq&1 != 0 || seq != 0 && slot.hi.Load() == key[0] && slot.lo.Load() == key[1] || !slot.seq.CompareAndSwap(seq, seq+1) {
		return
	}
	slot.hi.Store(key[0])
	slot.lo.Store(key[1])
	slot.seq.Store(seq + 2)
	m.stored.Add(1)
}

func (m *scanMemo) stats() ScanMemoStats {
	return ScanMemoStats{Hits: m.hits.Load(), Misses: m.misses.Load(), Stored: m.stored.Load()}
}

func (s *scanner) useMemo(on bool) {
	if !on || s.paranoia != memoParanoia {
		s.memo.Store(nil)
		return
	}
	if s.memo.Load() == nil {
		if memo := newScanMemo(memoEntries); memo != nil {
			s.memo.CompareAndSwap(nil, memo)
		}
	}
}

func (s *scanner) memoStats() ScanMemoStats {
	if memo := s.memo.Load(); memo != nil {
		return memo.stats()
	}
	return ScanMemoStats{}
}

func (s *Snapshot) ScanMemo(on bool) {
	if s != nil && s.scanner != nil {
		s.scanner.useMemo(on)
	}
}

func (s *Snapshot) ScanMemoStats() ScanMemoStats {
	if s == nil || s.scanner == nil {
		return ScanMemoStats{}
	}
	return s.scanner.memoStats()
}
