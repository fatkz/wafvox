package usage

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

var epochShape = regexp.MustCompile(`^ep_[0-9A-HJKMNP-TV-Z]{26}$`)

func record(at time.Time, n uint64) usagewire.Minute {
	c := usagewire.Counts{Allowed: n, Forwarded: n}
	return usagewire.Minute{
		Minute: at.UTC().Truncate(time.Minute), PolicyVersion: "rev-7", Totals: c,
		Routes: []usagewire.Route{{RouteID: "search-v1", Counts: c}},
	}
}

func open(t *testing.T, dir string, now func() time.Time, tune func(*spoolConfig)) *spool {
	t.Helper()
	cfg := spoolConfig{dir: dir, maxBytes: 1 << 20, segmentBytes: 64 << 10, maxAge: usagewire.MaxAge, now: now, sync: skipSync}
	if tune != nil {
		tune(&cfg)
	}
	s, err := openSpool(cfg)
	if err != nil || s == nil {
		t.Fatalf("the spool could not be opened: %v", err)
	}
	t.Cleanup(func() { s.close() })
	return s
}

func fill(t *testing.T, s *spool, at time.Time, n int) []usagewire.Minute {
	t.Helper()
	out := make([]usagewire.Minute, 0, n)
	for i := range n {
		stored, err := s.add(record(at.Add(time.Duration(i)*time.Minute), uint64(i+1)))
		if err != nil {
			t.Fatalf("record %d could not be stored: %v", i, err)
		}
		out = append(out, stored)
	}
	return out
}

func segments(t *testing.T, dir string) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	return names
}

func last(t *testing.T, dir string) string {
	t.Helper()
	names := segments(t, dir)
	if len(names) == 0 {
		t.Fatalf("the spool directory holds no segment file")
	}
	return names[len(names)-1]
}

func size(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}

func footprint(t *testing.T, dir string) int64 {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, entry := range entries {
		total += size(t, filepath.Join(dir, entry.Name()))
	}
	return total
}

func same(t *testing.T, got, want []usagewire.Minute) {
	t.Helper()
	if encode(t, got) != encode(t, want) {
		t.Fatalf("stored records differ:\n got %s\nwant %s", encode(t, got), encode(t, want))
	}
}

func steady() func() time.Time {
	at := start.Add(10 * time.Minute)
	return func() time.Time { return at }
}

func TestSequenceNumbersAreConsecutiveAndSurviveARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	first := open(t, dir, steady(), nil)
	stored := fill(t, first, start, 3)
	epoch := first.status().epoch
	if !epochShape.MatchString(epoch) || !consecutive(seqs(stored), 1) {
		t.Fatalf("epoch %q, sequence numbers %v", epoch, seqs(stored))
	}
	for _, minute := range stored {
		if minute.Epoch != epoch || minute.Validate() != nil {
			t.Fatalf("a stored record is not valid on the wire: %+v", minute)
		}
	}
	first.close()
	second := open(t, dir, steady(), nil)
	if got := second.status(); got.epoch != epoch || got.nextSeq != 4 || got.pending != 3 {
		t.Fatalf("after the restart: %+v", got)
	}
	same(t, second.next(10, usagewire.MaxBody), stored)
	more := fill(t, second, start.Add(3*time.Minute), 2)
	if !consecutive(seqs(more), 4) || more[0].Epoch != epoch {
		t.Fatalf("records after the restart were numbered %v in epoch %q", seqs(more), more[0].Epoch)
	}
	second.close()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	third := open(t, dir, steady(), nil)
	fresh := fill(t, third, start, 1)
	if lost := third.status().epoch; lost == epoch || !epochShape.MatchString(lost) || fresh[0].Seq != 1 {
		t.Fatalf("a lost spool kept epoch %q (was %q), first sequence number %d", lost, epoch, fresh[0].Seq)
	}
}

func TestTheSpoolIsPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s := open(t, dir, steady(), nil)
	fill(t, s, start, 2)
	s.settle([]uint64{1})
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %v (%v)", info.Mode().Perm(), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) < 2 {
		t.Fatalf("%d files in the spool (%v)", len(entries), err)
	}
	for _, entry := range entries {
		detail, err := entry.Info()
		if err != nil || detail.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v (%v)", entry.Name(), detail.Mode().Perm(), err)
		}
	}
}

func TestATornTailIsDroppedWithoutLosingEarlierRecords(t *testing.T) {
	probe := filepath.Join(t.TempDir(), "probe")
	p := open(t, probe, steady(), nil)
	fill(t, p, start, 4)
	four := size(t, last(t, probe))
	fill(t, p, start.Add(4*time.Minute), 1)
	frame := size(t, last(t, probe)) - four
	p.close()
	if four == 0 || frame < 32 {
		t.Fatalf("a record takes %d bytes on disk after %d bytes of earlier records", frame, four)
	}
	for _, keep := range []int64{1, 3, 4, 19, 23, 24, 25, frame / 2, frame - 1} {
		dir := filepath.Join(t.TempDir(), "spool")
		s := open(t, dir, steady(), nil)
		stored := fill(t, s, start, 5)
		s.close()
		path := last(t, dir)
		if err := os.Truncate(path, four+keep); err != nil {
			t.Fatal(err)
		}
		again := open(t, dir, steady(), nil)
		same(t, again.next(10, usagewire.MaxBody), stored[:4])
		status := again.status()
		if status.damaged != 1 || status.epoch != stored[0].Epoch || size(t, path) != four {
			t.Fatalf("%d bytes of a torn record: status %+v, file %d bytes, want %d", keep, status, size(t, path), four)
		}
		if status.nextSeq != 6 {
			t.Fatalf("%d bytes of a torn record: the number of the lost record would be issued again (next %d)", keep, status.nextSeq)
		}
		added := fill(t, again, start.Add(5*time.Minute), 1)
		again.close()
		final := open(t, dir, steady(), nil)
		same(t, final.next(10, usagewire.MaxBody), append(append([]usagewire.Minute(nil), stored[:4]...), added...))
		if got := final.status(); got.damaged != 0 || got.nextSeq != 7 {
			t.Fatalf("%d bytes of a torn record: after the repair %+v", keep, got)
		}
		final.close()
	}
}

func TestBytesAfterTheLastRecordAreNeverParsed(t *testing.T) {
	junk := map[string]func(valid []byte, frame int) []byte{
		"zero filled blocks": func(valid []byte, frame int) []byte { return append(valid, make([]byte, 4096)...) },
		"a repeated record with one changed bit": func(valid []byte, frame int) []byte {
			copied := append([]byte(nil), valid[len(valid)-frame:]...)
			copied[frame-3] ^= 0x10
			return append(valid, copied...)
		},
		"a repeated record with an old number": func(valid []byte, frame int) []byte {
			return append(valid, valid[len(valid)-frame:]...)
		},
		"text": func(valid []byte, frame int) []byte {
			return append(valid, []byte(`{"epoch":"x","seq":9,"totals":{"allowed":900}}`)...)
		},
	}
	for name, spoil := range junk {
		dir := filepath.Join(t.TempDir(), "spool")
		s := open(t, dir, steady(), nil)
		fill(t, s, start, 2)
		before := size(t, last(t, dir))
		fill(t, s, start, 2)
		stored := s.next(10, usagewire.MaxBody)
		s.close()
		path := last(t, dir)
		valid, err := os.ReadFile(path)
		if err != nil || len(stored) != 4 {
			t.Fatalf("%s: %d records before the damage (%v)", name, len(stored), err)
		}
		frame := int(int64(len(valid))-before) / 2
		if err := os.WriteFile(path, spoil(valid, frame), 0o600); err != nil {
			t.Fatal(err)
		}
		again := open(t, dir, steady(), nil)
		same(t, again.next(10, usagewire.MaxBody), stored)
		if got := again.status(); got.pending != 4 || got.damaged != 1 || size(t, path) != int64(len(valid)) {
			t.Fatalf("%s: status %+v, file %d bytes, want %d", name, got, size(t, path), len(valid))
		}
		again.close()
	}
}

func TestDamageInTheMiddleCostsOnlyTheDamagedRecord(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := open(t, dir, steady(), nil)
	fill(t, s, start, 2)
	two := size(t, last(t, dir))
	fill(t, s, start, 3)
	stored := s.next(10, usagewire.MaxBody)
	s.close()
	path := last(t, dir)
	data, err := os.ReadFile(path)
	if err != nil || len(stored) != 5 {
		t.Fatalf("%d records before the damage (%v)", len(stored), err)
	}
	data[two+40] ^= 0x01
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	again := open(t, dir, steady(), nil)
	survivors := append(append([]usagewire.Minute(nil), stored[:2]...), stored[3:]...)
	same(t, again.next(10, usagewire.MaxBody), survivors)
	if got := again.status(); got.damaged != 1 || got.nextSeq != 6 {
		t.Fatalf("after damage in the middle: %+v", got)
	}
	added := fill(t, again, start.Add(9*time.Minute), 1)
	if added[0].Seq != 6 {
		t.Fatalf("the record after the damage was numbered %d", added[0].Seq)
	}
}

func TestNumbersAreNeverIssuedTwiceAfterLosingASegment(t *testing.T) {
	small := func(cfg *spoolConfig) { cfg.segmentBytes = 2 << 10 }
	dir := filepath.Join(t.TempDir(), "spool")
	s := open(t, dir, steady(), small)
	stored := fill(t, s, start, 12)
	s.close()
	files := segments(t, dir)
	if len(files) < 3 {
		t.Fatalf("%d segment files for 12 records with small segments", len(files))
	}
	data, err := os.ReadFile(files[len(files)-1])
	if err != nil {
		t.Fatal(err)
	}
	data[20] ^= 0xff
	if err := os.WriteFile(files[len(files)-1], data, 0o600); err != nil {
		t.Fatal(err)
	}
	again := open(t, dir, steady(), small)
	status := again.status()
	if status.epoch != stored[0].Epoch || status.nextSeq <= 12 || status.damaged == 0 || status.pending == 0 || status.pending >= 12 {
		t.Fatalf("after losing the newest segment: %+v", status)
	}
	same(t, again.next(60, usagewire.MaxBody), stored[:status.pending])
	added := fill(t, again, start.Add(time.Hour), 1)
	if added[0].Seq != status.nextSeq {
		t.Fatalf("the next record was numbered %d, announced %d", added[0].Seq, status.nextSeq)
	}
	again.close()
	final := open(t, dir, steady(), small)
	if got := final.status(); got.nextSeq != added[0].Seq+1 || got.pending != status.pending+1 || got.epoch != status.epoch {
		t.Fatalf("after the repair: %+v", got)
	}
}

func TestAcknowledgedNumbersAreNeverIssuedAgain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := open(t, dir, steady(), nil)
	fill(t, s, start, 3)
	three := size(t, last(t, dir))
	stored := fill(t, s, start.Add(3*time.Minute), 2)
	if n := s.settle([]uint64{1, 2, 3, 4, 5}); n != 5 {
		t.Fatalf("%d records acknowledged", n)
	}
	s.close()
	if err := os.Truncate(last(t, dir), three); err != nil {
		t.Fatal(err)
	}
	again := open(t, dir, steady(), nil)
	if got := again.status(); got.nextSeq != 6 || got.pending != 0 || got.retained != 3 || got.epoch != stored[0].Epoch {
		t.Fatalf("after losing two delivered records: %+v", got)
	}
	added := fill(t, again, start.Add(5*time.Minute), 1)
	if added[0].Seq != 6 {
		t.Fatalf("a delivered number was issued again: %d", added[0].Seq)
	}
	again.close()
	if err := os.Remove(filepath.Join(dir, "state.json")); err != nil {
		t.Fatalf("the acknowledgement mark is not where the test expects it: %v", err)
	}
	forgetful := open(t, dir, steady(), nil)
	if got := forgetful.next(60, usagewire.MaxBody); len(got) != 4 || got[3].Seq != 6 || forgetful.status().nextSeq != 7 {
		t.Fatalf("without the acknowledgement mark every held record must be offered again: %v, %+v", seqs(got), forgetful.status())
	}
}

func TestARecordIsOnDiskBeforeItCanBeDelivered(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	type flush struct {
		name string
		size int64
	}
	var flushes []flush
	var fail error
	s := open(t, dir, steady(), func(cfg *spoolConfig) {
		cfg.sync = func(f *os.File) error {
			if info, err := f.Stat(); err == nil {
				flushes = append(flushes, flush{filepath.Base(f.Name()), info.Size()})
			}
			return fail
		}
	})
	created := len(flushes)
	if created == 0 {
		t.Fatalf("a new spool was not flushed to disk")
	}
	fill(t, s, start, 1)
	path := last(t, dir)
	one := size(t, path)
	if recent := flushes[created:]; len(recent) != 1 || recent[0].name != filepath.Base(path) || recent[0].size != one {
		t.Fatalf("flushes after one record: %+v, the file %s holds %d bytes", recent, filepath.Base(path), one)
	}
	fail = errors.New("disk refused the flush")
	if _, err := s.add(record(start.Add(time.Minute), 2)); err == nil {
		t.Fatalf("a record that could not be flushed was reported as stored")
	}
	if got := s.status(); got.pending != 1 || got.nextSeq != 2 || size(t, last(t, dir)) != one {
		t.Fatalf("after a failed flush: %+v, file %d bytes, want %d", got, size(t, last(t, dir)), one)
	}
	if got := s.next(10, usagewire.MaxBody); len(got) != 1 || got[0].Seq != 1 {
		t.Fatalf("a record that never reached the disk was offered for delivery: %v", seqs(got))
	}
	fail = nil
	stored, err := s.add(record(start.Add(time.Minute), 2))
	if err != nil || stored.Seq != 2 {
		t.Fatalf("the record after the failed flush: seq %d (%v)", stored.Seq, err)
	}
	s.close()
	again := open(t, dir, steady(), nil)
	if got := again.next(10, usagewire.MaxBody); !consecutive(seqs(got), 1) || len(got) != 2 || again.status().damaged != 0 {
		t.Fatalf("after the restart: %v, %+v", seqs(got), again.status())
	}
}

func TestOnlyAcknowledgedRecordsLeaveTheQueue(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := open(t, dir, steady(), nil)
	stored := fill(t, s, start, 6)
	if got := s.next(4, usagewire.MaxBody); !consecutive(seqs(got), 1) || len(got) != 4 {
		t.Fatalf("the oldest four records: %v", seqs(got))
	}
	if got := s.next(4, usagewire.MaxBody); !consecutive(seqs(got), 1) || len(got) != 4 {
		t.Fatalf("records left the queue without an acknowledgement: %v", seqs(got))
	}
	if n := s.settle([]uint64{1, 2, 3, 99}); n != 3 {
		t.Fatalf("%d records acknowledged, want 3", n)
	}
	if got := s.status(); got.pending != 3 || got.retained != 3 || got.droppedMinutes != 0 {
		t.Fatalf("after the acknowledgement: %+v", got)
	}
	if got := s.next(60, usagewire.MaxBody); !consecutive(seqs(got), 4) || len(got) != 3 {
		t.Fatalf("pending records: %v", seqs(got))
	}
	s.close()
	again := open(t, dir, steady(), nil)
	if got := again.next(60, usagewire.MaxBody); !consecutive(seqs(got), 4) || len(got) != 3 {
		t.Fatalf("acknowledgements were forgotten by the restart: %v", seqs(got))
	}
	if n := again.reopen(2, 3); n != 2 {
		t.Fatalf("%d acknowledged records were queued again for a reported gap, want 2", n)
	}
	if n := again.reopen(40, 90); n != 0 {
		t.Fatalf("%d records queued for a gap the spool cannot fill", n)
	}
	same(t, again.next(60, usagewire.MaxBody), stored[1:])
	again.park(2, steady()().Add(time.Hour))
	if got := again.next(60, usagewire.MaxBody); len(got) != 4 || got[0].Seq != 3 {
		t.Fatalf("a parked record was offered again: %v", seqs(got))
	}
}

func TestABatchStaysBelowTheBodyLimit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := open(t, dir, steady(), nil)
	stored := fill(t, s, start, 6)
	one := len(encode(t, stored[0]))
	got := s.next(60, 3*one+one/2)
	if len(got) != 3 || len(encode(t, usagewire.Batch{Minutes: got})) > 3*one+one/2 {
		t.Fatalf("%d records in %d bytes, budget %d", len(got), len(encode(t, usagewire.Batch{Minutes: got})), 3*one+one/2)
	}
	if tight := s.next(60, 10); len(tight) != 1 {
		t.Fatalf("%d records fit a budget smaller than one record, want exactly one", len(tight))
	}
}

func TestTheSpoolIsBoundedInBytes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	const limit = 64 << 10
	s := open(t, dir, steady(), func(cfg *spoolConfig) { cfg.maxBytes, cfg.segmentBytes = limit, 8<<10 })
	var largest int64
	for i := range 600 {
		if _, err := s.add(record(start.Add(time.Duration(i)*time.Second), uint64(i+1))); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		if used := footprint(t, dir); used > largest {
			largest = used
		}
	}
	status := s.status()
	if largest > limit || largest < limit/2 {
		t.Fatalf("the spool grew to %d bytes, limit %d", largest, limit)
	}
	if status.droppedMinutes == 0 || status.droppedBytes == 0 || uint64(status.pending)+status.droppedMinutes != 600 {
		t.Fatalf("drops were not counted: %+v", status)
	}
	left := s.next(usagewire.MaxBatch, usagewire.MaxBody)
	if len(left) == 0 || left[0].Seq != status.droppedMinutes+1 {
		t.Fatalf("the oldest records were not the ones dropped: first kept %v after %d drops", seqs(left[:min(len(left), 1)]), status.droppedMinutes)
	}
	s.settle(seqs(left))
	before := s.status()
	for i := range 200 {
		if _, err := s.add(record(start.Add(time.Hour+time.Duration(i)*time.Second), 1)); err != nil {
			t.Fatal(err)
		}
	}
	after := s.status()
	if after.droppedMinutes-before.droppedMinutes > 200-uint64(len(left)) {
		t.Fatalf("acknowledged records were counted as lost: %+v then %+v", before, after)
	}
	s.close()
	again := open(t, dir, steady(), func(cfg *spoolConfig) { cfg.maxBytes, cfg.segmentBytes = limit, 8<<10 })
	if got := again.status(); got.nextSeq != 801 || got.pending != after.pending || got.damaged != 0 {
		t.Fatalf("after the restart: %+v, before it %+v", got, after)
	}
}

func TestOldRecordsAreDroppedInsteadOfSent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	now := &clock{at: start}
	s := open(t, dir, now.Now, nil)
	fill(t, s, start.Add(-3*time.Minute), 3)
	now.Advance(usagewire.MaxAge - 90*time.Second)
	fill(t, s, now.Now().Add(-time.Minute), 1)
	if _, err := s.add(record(now.Now().Add(time.Hour), 9)); err != nil {
		t.Fatal(err)
	}
	got := s.next(60, usagewire.MaxBody)
	if len(got) != 2 || got[0].Seq != 3 || got[1].Seq != 4 {
		t.Fatalf("fresh records: %v", seqs(got))
	}
	for _, minute := range got {
		if !minute.Fresh(now.Now()) {
			t.Fatalf("a record outside the accepted window was offered: %s", minute.Minute)
		}
	}
	if status := s.status(); status.droppedMinutes != 2 || status.pending != 3 {
		t.Fatalf("after the age limit: %+v", status)
	}
	now.Advance(time.Hour)
	if late := s.next(60, usagewire.MaxBody); len(late) != 2 || late[0].Seq != 4 || late[1].Seq != 5 {
		t.Fatalf("a record stamped ahead of the clock was not delivered once its minute arrived: %v", seqs(late))
	}
	if status := s.status(); status.droppedMinutes != 3 || status.pending != 2 {
		t.Fatalf("after another hour: %+v", status)
	}
}

func TestSegmentsAreRemovedOnceTheirRecordsAreGone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	now := &clock{at: start}
	s := open(t, dir, now.Now, func(cfg *spoolConfig) { cfg.segmentBytes = 2 << 10 })
	fill(t, s, start, 40)
	if many := len(segments(t, dir)); many < 4 {
		t.Fatalf("%d segment files for 40 records with small segments", many)
	}
	now.Advance(usagewire.MaxAge + time.Hour)
	s.next(60, usagewire.MaxBody)
	fill(t, s, now.Now(), 1)
	if left := segments(t, dir); len(left) != 1 {
		t.Fatalf("%d segment files remain after every old record aged out", len(left))
	}
	if got := s.status(); got.nextSeq != 42 || got.pending != 1 || got.droppedMinutes != 40 {
		t.Fatalf("after the clean-up: %+v", got)
	}
	s.close()
	again := open(t, dir, now.Now, nil)
	if got := again.status(); got.nextSeq != 42 || got.pending != 1 {
		t.Fatalf("after the restart: %+v", got)
	}
}
