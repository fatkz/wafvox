package usage

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"wafcore/internal/ids"
	"wafcore/internal/usagewire"
)

const (
	segmentMagic  = "WAFUSEG1"
	segmentPrefix = "usage-"
	segmentSuffix = ".seg"
	tempSuffix    = ".tmp"
	stateName     = "state.json"
	markName      = "clean.json"
	boundName     = "bound.json"
	epochBytes    = 29
	headerBytes   = 52
	frameMagic    = 0x57554631
	frameBytes    = 28
	frameFloor    = 128
	maxRecord     = 256<<10 - 128
	batchOverhead = 16
)

const (
	waiting = iota
	settled
	dead
)

var (
	castagnoli = crc32.MakeTable(crc32.Castagnoli)
	errRecord  = errors.New("usage record cannot be stored")
)

type spoolConfig struct {
	dir          string
	maxBytes     int64
	segmentBytes int64
	maxAge       time.Duration
	now          func() time.Time
	sync         func(*os.File) error
	guard        bool
}

type mark struct {
	Epoch  string `json:"epoch"`
	Next   uint64 `json:"next"`
	Burned bool   `json:"burned"`
}

type binding struct {
	Agent string `json:"agent"`
	Epoch string `json:"epoch"`
}

type spoolStatus struct {
	uncleanStarts  uint64
	unclean        bool
	epoch          string
	nextSeq        uint64
	pending        int
	retained       int
	bytes          int64
	droppedMinutes uint64
	droppedBytes   uint64
	damaged        uint64
}

type segment struct {
	path  string
	first uint64
	size  int64
	live  int
}

type entry struct {
	seq    uint64
	minute int64
	seg    *segment
	offset int64
	size   int64
	parked int64
	state  uint8
}

type saved struct {
	Epoch   string `json:"epoch"`
	Acked   uint64 `json:"acked"`
	Floor   uint64 `json:"floor"`
	Agent   string `json:"agent"`
	Unclean uint64 `json:"unclean"`
}

type spool struct {
	mu   sync.Mutex
	cfg  spoolConfig
	sync func(*os.File) error

	epoch   string
	nextSeq uint64
	entries []entry
	segs    []*segment
	active  *os.File
	live    int64
	floor   uint64
	stored  saved

	identity string
	bound    bool

	uncleanStarts uint64
	unclean       bool

	droppedMinutes uint64
	droppedBytes   uint64
	damaged        uint64
}

func openSpool(cfg spoolConfig) (*spool, error) {
	if cfg.now == nil {
		cfg.now = time.Now
	}
	s := &spool{cfg: cfg, sync: cfg.sync}
	if s.sync == nil {
		s.sync = (*os.File).Sync
	}
	if err := os.MkdirAll(cfg.dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.dir, 0o700); err != nil {
		return nil, err
	}
	if err := s.load(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func header(epoch string, first uint64) []byte {
	out := make([]byte, headerBytes)
	copy(out, segmentMagic)
	copy(out[8:8+epochBytes], epoch)
	binary.BigEndian.PutUint64(out[40:], first)
	binary.BigEndian.PutUint32(out[48:], crc32.Checksum(out[:48], castagnoli))
	return out
}

func parseHeader(data []byte) (string, uint64, bool) {
	if len(data) < headerBytes || string(data[:8]) != segmentMagic || binary.BigEndian.Uint32(data[48:]) != crc32.Checksum(data[:48], castagnoli) {
		return "", 0, false
	}
	first := binary.BigEndian.Uint64(data[40:])
	return string(data[8 : 8+epochBytes]), first, first > 0
}

func frame(seq uint64, minute int64, payload []byte) []byte {
	out := make([]byte, frameBytes+len(payload))
	binary.BigEndian.PutUint32(out, frameMagic)
	binary.BigEndian.PutUint32(out[4:], uint32(len(payload)))
	binary.BigEndian.PutUint64(out[8:], seq)
	binary.BigEndian.PutUint64(out[16:], uint64(minute))
	copy(out[frameBytes:], payload)
	sum := crc32.Update(crc32.Checksum(out[:24], castagnoli), castagnoli, payload)
	binary.BigEndian.PutUint32(out[24:], sum)
	return out
}

func parseFrame(data []byte) (seq uint64, minute int64, size int64, ok bool) {
	if len(data) < frameBytes || binary.BigEndian.Uint32(data) != frameMagic {
		return 0, 0, 0, false
	}
	length := int64(binary.BigEndian.Uint32(data[4:]))
	if length == 0 || length > maxRecord || frameBytes+length > int64(len(data)) {
		return 0, 0, 0, false
	}
	size = frameBytes + length
	sum := crc32.Update(crc32.Checksum(data[:24], castagnoli), castagnoli, data[frameBytes:size])
	if sum != binary.BigEndian.Uint32(data[24:]) {
		return 0, 0, 0, false
	}
	seq = binary.BigEndian.Uint64(data[8:])
	return seq, int64(binary.BigEndian.Uint64(data[16:])), size, seq > 0
}

func peek(path string) ([]byte, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	head := make([]byte, headerBytes)
	n, err := f.ReadAt(head, 0)
	if err != nil && n < headerBytes {
		return head[:n], info.Size(), nil
	}
	return head, info.Size(), nil
}

func named(name string) uint64 {
	digits := strings.TrimSuffix(strings.TrimPrefix(name, segmentPrefix), segmentSuffix)
	first, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0
	}
	return first
}

func (s *spool) path(name string) string {
	return filepath.Join(s.cfg.dir, name)
}

func (s *spool) load() error {
	listed, err := os.ReadDir(s.cfg.dir)
	if err != nil {
		return err
	}
	var names []string
	for _, item := range listed {
		switch name := item.Name(); {
		case strings.HasSuffix(name, tempSuffix):
			os.Remove(s.path(name))
		case strings.HasPrefix(name, segmentPrefix) && strings.HasSuffix(name, segmentSuffix):
			names = append(names, name)
		}
	}
	sort.Strings(names)
	type found struct {
		seg   *segment
		epoch string
	}
	var files []found
	var past uint64
	for _, name := range names {
		head, size, err := peek(s.path(name))
		if err != nil {
			return err
		}
		epoch, first, ok := parseHeader(head)
		if !ok {
			s.damaged++
			if beyond := named(name) + uint64(size)/frameFloor + 1; beyond > past {
				past = beyond
			}
			os.Remove(s.path(name))
			continue
		}
		files = append(files, found{seg: &segment{path: s.path(name), first: first, size: size}, epoch: epoch})
	}
	var owner binding
	if data, err := os.ReadFile(s.path(boundName)); err == nil && json.Unmarshal(data, &owner) == nil && len(owner.Epoch) == epochBytes && owner.Agent != "" {
		s.epoch, s.identity, s.bound = owner.Epoch, owner.Agent, true
	} else if len(files) > 0 {
		s.epoch = files[len(files)-1].epoch
	}
	kept := files[:0]
	for _, file := range files {
		if file.epoch != s.epoch {
			if !s.bound {
				s.damaged++
			}
			os.Remove(file.seg.path)
			continue
		}
		kept = append(kept, file)
	}
	files = kept
	if len(files) == 0 {
		s.epoch, s.nextSeq = ids.NewAt("ep_", s.cfg.now()), 1
		if !s.bound {
			if s.cfg.guard {
				if err := s.unmark(); err != nil {
					return err
				}
			}
			return s.create(1)
		}
		if err := s.put(boundName, binding{Agent: s.identity, Epoch: s.epoch}); err != nil {
			return err
		}
		past = 0
	}
	next, fits := uint64(1), uint64(0)
	for i, file := range files {
		limit := ^uint64(0)
		if i+1 < len(files) {
			limit = files[i+1].seg.first
		}
		expect := file.seg.first
		if expect < next {
			expect = next
		}
		data, err := os.ReadFile(file.seg.path)
		if err != nil {
			return err
		}
		file.seg.size = int64(len(data))
		position, good, broken := int64(headerBytes), int64(headerBytes), false
		for position < int64(len(data)) {
			seq, minute, size, ok := parseFrame(data[position:])
			if ok && seq < limit && (seq == expect || broken && seq > expect) {
				s.entries = append(s.entries, entry{seq: seq, minute: minute, seg: file.seg, offset: position, size: size})
				file.seg.live++
				expect = seq + 1
				position += size
				good, broken = position, false
				continue
			}
			if !broken {
				broken = true
				s.damaged++
			}
			position++
		}
		fits = expect
		if broken {
			if err := s.cut(file.seg, good); err != nil {
				return err
			}
			if i == len(files)-1 {
				expect++
			}
		}
		next = expect
		s.segs = append(s.segs, file.seg)
	}
	if past > next {
		next = past
	}
	s.nextSeq = next
	for _, e := range s.entries {
		s.live += e.size
	}
	s.live += headerBytes * int64(len(s.segs))
	s.restore()
	burned := false
	if s.cfg.guard {
		left, believed := s.marked()
		if !believed {
			left = mark{Epoch: s.epoch, Next: s.nextSeq + 1, Burned: true}
			if err := s.leave(left); err != nil {
				return err
			}
		}
		s.nextSeq, burned = left.Next, left.Burned
	}
	if fits != s.nextSeq {
		if err := s.create(s.nextSeq); err != nil {
			return err
		}
	} else {
		active, err := os.OpenFile(s.tail().path, os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		s.active = active
	}
	if s.cfg.guard {
		if err := s.unmark(); err != nil {
			return err
		}
		if burned {
			s.unclean = true
			s.uncleanStarts++
		}
	}
	s.sweep()
	s.shrink(0)
	s.save()
	return nil
}

func (s *spool) marked() (mark, bool) {
	var left mark
	data, err := os.ReadFile(s.path(markName))
	if err != nil || json.Unmarshal(data, &left) != nil {
		return mark{}, false
	}
	return left, left.Epoch == s.epoch && left.Next >= s.nextSeq
}

func (s *spool) leave(left mark) error {
	return s.put(markName, left)
}

func (s *spool) put(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	temp := s.path(name + tempSuffix)
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = s.sync(f)
	}
	if closing := f.Close(); err == nil {
		err = closing
	}
	if err == nil {
		err = os.Rename(temp, s.path(name))
	}
	if err == nil {
		err = s.syncDir()
	}
	if err != nil {
		os.Remove(temp)
	}
	return err
}

func (s *spool) unmark() error {
	err := os.Remove(s.path(markName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.syncDir()
}

func (s *spool) resume() error {
	if len(s.segs) == 0 {
		return s.create(s.nextSeq)
	}
	tail := s.tail()
	if tail.size > headerBytes {
		return s.create(s.nextSeq)
	}
	active, err := os.OpenFile(tail.path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := active.Truncate(tail.size); err != nil {
		active.Close()
		return err
	}
	s.active = active
	return nil
}

func (s *spool) cut(seg *segment, size int64) error {
	f, err := os.OpenFile(seg.path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	err = f.Truncate(size)
	if err == nil {
		err = s.sync(f)
	}
	if closing := f.Close(); err == nil {
		err = closing
	}
	seg.size = size
	return err
}

func (s *spool) restore() {
	data, err := os.ReadFile(s.path(stateName))
	if err != nil {
		return
	}
	var state saved
	if json.Unmarshal(data, &state) != nil || state.Epoch != s.epoch {
		return
	}
	s.stored, s.floor, s.uncleanStarts = state, state.Floor, state.Unclean
	if !s.bound {
		s.identity = state.Agent
	}
	for len(s.entries) > 0 && s.entries[0].seq < state.Floor {
		e := s.entries[0]
		s.entries = s.entries[1:]
		s.live -= e.size
		e.seg.live--
	}
	for i := range s.entries {
		if s.entries[i].seq <= state.Acked {
			s.entries[i].state = settled
		}
	}
	if state.Acked >= s.nextSeq {
		s.nextSeq = state.Acked + 1
	}
}

func (s *spool) sweep() {
	kept := s.segs[:0]
	for i, seg := range s.segs {
		if seg.live == 0 && i != len(s.segs)-1 {
			os.Remove(seg.path)
			s.live -= headerBytes
			continue
		}
		kept = append(kept, seg)
	}
	s.segs = kept
}

func (s *spool) syncDir() error {
	dir, err := os.Open(s.cfg.dir)
	if err != nil {
		return err
	}
	err = s.sync(dir)
	dir.Close()
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, errors.ErrUnsupported) {
		return nil
	}
	return err
}

func (s *spool) create(first uint64) error {
	path := s.path(fmt.Sprintf("%s%020d%s", segmentPrefix, first, segmentSuffix))
	temp := path + tempSuffix
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(header(s.epoch, first))
	if err == nil {
		err = s.sync(f)
	}
	if closing := f.Close(); err == nil {
		err = closing
	}
	if err == nil {
		err = os.Rename(temp, path)
	}
	if err == nil {
		err = s.syncDir()
	}
	if err != nil {
		os.Remove(temp)
		return err
	}
	active, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if s.active != nil {
		s.active.Close()
	}
	s.active = active
	s.segs = append(s.segs, &segment{path: path, first: first, size: headerBytes})
	s.live += headerBytes
	return nil
}

func (s *spool) tail() *segment {
	return s.segs[len(s.segs)-1]
}

func (s *spool) discard(seg *segment) {
	for i, held := range s.segs {
		if held == seg {
			s.segs = append(s.segs[:i], s.segs[i+1:]...)
			s.live -= headerBytes
			os.Remove(seg.path)
			return
		}
	}
}

func (s *spool) evict() {
	e := s.entries[0]
	if e.state == waiting {
		s.droppedMinutes++
		s.droppedBytes += uint64(e.size)
	}
	s.entries = s.entries[1:]
	s.live -= e.size
	s.floor = e.seq + 1
	e.seg.live--
	if e.seg.live == 0 && e.seg != s.tail() {
		s.discard(e.seg)
	}
}

func (s *spool) shrink(extra int64) {
	oldest := s.cfg.now().Add(-s.cfg.maxAge).Unix()
	room := s.cfg.maxBytes - s.cfg.segmentBytes
	for len(s.entries) > 0 {
		e := &s.entries[0]
		if e.state != dead && e.minute >= oldest && s.live+extra <= room {
			return
		}
		s.evict()
	}
}

func (s *spool) kill(e *entry) {
	e.state = dead
	s.droppedMinutes++
	s.droppedBytes += uint64(e.size)
}

func (s *spool) save() {
	state := saved{Epoch: s.epoch, Acked: s.nextSeq - 1, Floor: s.floor, Agent: s.identity, Unclean: s.uncleanStarts}
	for i := range s.entries {
		if s.entries[i].state == waiting {
			state.Acked = s.entries[i].seq - 1
			break
		}
	}
	if state == s.stored {
		return
	}
	data, err := json.Marshal(state)
	if err != nil {
		return
	}
	temp := s.path(stateName + tempSuffix)
	if os.WriteFile(temp, data, 0o600) != nil || os.Rename(temp, s.path(stateName)) != nil {
		os.Remove(temp)
		return
	}
	s.stored = state
}

func (s *spool) add(m usagewire.Minute) (usagewire.Minute, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m.Epoch, m.Seq = s.epoch, s.nextSeq
	if m.Validate() != nil {
		return m, errRecord
	}
	payload, err := json.Marshal(m)
	if err != nil || len(payload) > maxRecord {
		return m, errRecord
	}
	data := frame(m.Seq, m.Minute.Unix(), payload)
	size := int64(len(data))
	s.shrink(size)
	if s.active == nil {
		if err := s.resume(); err != nil {
			return m, err
		}
	}
	if tail := s.tail(); tail.size > headerBytes && (tail.size+size > s.cfg.segmentBytes || tail.live == 0) {
		if err := s.create(s.nextSeq); err != nil {
			return m, err
		}
		if tail.live == 0 {
			s.discard(tail)
		}
	}
	seg := s.tail()
	_, err = s.active.WriteAt(data, seg.size)
	if err == nil {
		err = s.sync(s.active)
	}
	if err != nil {
		if s.active.Truncate(seg.size) != nil {
			s.active.Close()
			s.active = nil
		}
		return m, err
	}
	s.entries = append(s.entries, entry{seq: m.Seq, minute: m.Minute.Unix(), seg: seg, offset: seg.size, size: size})
	seg.size += size
	seg.live++
	s.live += size
	s.nextSeq++
	s.save()
	return m, nil
}

func (s *spool) read(e *entry, files map[*segment]*os.File) (usagewire.Minute, bool) {
	var m usagewire.Minute
	f := files[e.seg]
	if f == nil {
		opened, err := os.Open(e.seg.path)
		if err != nil {
			return m, false
		}
		f, files[e.seg] = opened, opened
	}
	data := make([]byte, e.size)
	if _, err := f.ReadAt(data, e.offset); err != nil {
		return m, false
	}
	seq, _, size, ok := parseFrame(data)
	if !ok || seq != e.seq || size != e.size || json.Unmarshal(data[frameBytes:], &m) != nil {
		return m, false
	}
	return m, m.Seq == e.seq && m.Epoch == s.epoch
}

func (s *spool) next(limit int, budget int) []usagewire.Minute {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shrink(0)
	now := s.cfg.now()
	oldest, newest := now.Add(-s.cfg.maxAge).Unix(), now.Add(usagewire.MaxFuture).Unix()
	files := map[*segment]*os.File{}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	var out []usagewire.Minute
	used := batchOverhead
	for i := range s.entries {
		e := &s.entries[i]
		if e.state != waiting {
			continue
		}
		if e.minute < oldest {
			s.kill(e)
			continue
		}
		if e.minute > newest || e.parked > now.UnixNano() {
			continue
		}
		weight := int(e.size-frameBytes) + 1
		if len(out) > 0 && used+weight > budget {
			break
		}
		m, ok := s.read(e, files)
		if !ok {
			s.damaged++
			s.kill(e)
			continue
		}
		out = append(out, m)
		used += weight
		if len(out) >= limit {
			break
		}
	}
	s.save()
	return out
}

func (s *spool) find(seq uint64) *entry {
	i := sort.Search(len(s.entries), func(i int) bool { return s.entries[i].seq >= seq })
	if i == len(s.entries) || s.entries[i].seq != seq {
		return nil
	}
	return &s.entries[i]
}

func (s *spool) settle(seqs []uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	done := 0
	for _, seq := range seqs {
		if e := s.find(seq); e != nil && e.state == waiting {
			e.state = settled
			done++
		}
	}
	s.save()
	return done
}

func (s *spool) reopen(from, to uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	again := 0
	start := sort.Search(len(s.entries), func(i int) bool { return s.entries[i].seq >= from })
	for i := start; i < len(s.entries) && s.entries[i].seq <= to; i++ {
		if s.entries[i].state == settled {
			s.entries[i].state, s.entries[i].parked = waiting, 0
			again++
		}
	}
	s.save()
	return again
}

func (s *spool) bind(identity string) (bool, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if identity == "" || identity == s.identity && s.bound {
		return false, 0, nil
	}
	if s.identity == "" || s.identity == identity {
		if err := s.put(boundName, binding{Agent: identity, Epoch: s.epoch}); err != nil {
			return false, 0, err
		}
		s.identity, s.bound = identity, true
		s.save()
		return false, 0, nil
	}
	epoch := ids.NewAt("ep_", s.cfg.now())
	if err := s.put(boundName, binding{Agent: identity, Epoch: epoch}); err != nil {
		return false, 0, err
	}
	forgotten := 0
	for i := range s.entries {
		if s.entries[i].state == waiting {
			forgotten++
		}
	}
	old := s.segs
	if s.active != nil {
		s.active.Close()
		s.active = nil
	}
	s.epoch, s.identity, s.bound, s.nextSeq = epoch, identity, true, 1
	s.entries, s.segs, s.live, s.floor, s.stored = nil, nil, 0, 0, saved{}
	err := s.create(1)
	for _, seg := range old {
		if len(s.segs) == 0 || seg.path != s.segs[0].path {
			os.Remove(seg.path)
		}
	}
	s.save()
	return true, forgotten, err
}

func (s *spool) current() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

func (s *spool) held(from, to uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	first := sort.Search(len(s.entries), func(i int) bool { return s.entries[i].seq >= from })
	beyond := sort.Search(len(s.entries), func(i int) bool { return s.entries[i].seq > to })
	return beyond - first
}

func (s *spool) issued() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextSeq - 1
}

func (s *spool) park(seq uint64, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.find(seq); e != nil {
		e.parked = until.UnixNano()
	}
}

func (s *spool) status() spoolStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := spoolStatus{
		epoch: s.epoch, nextSeq: s.nextSeq, droppedMinutes: s.droppedMinutes, droppedBytes: s.droppedBytes, damaged: s.damaged,
		uncleanStarts: s.uncleanStarts, unclean: s.unclean,
	}
	for i := range s.entries {
		switch s.entries[i].state {
		case waiting:
			out.pending++
		case settled:
			out.retained++
		}
	}
	for _, seg := range s.segs {
		out.bytes += seg.size
	}
	return out
}

func (s *spool) finish() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.leave(mark{Epoch: s.epoch, Next: s.nextSeq})
}

func (s *spool) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		return nil
	}
	err := s.active.Close()
	s.active = nil
	return err
}
