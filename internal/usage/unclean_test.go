package usage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

const uncleanLine = "usage: previous run did not stop cleanly, burned=1"

func (r *rig) kill(stop context.CancelFunc) {
	if stop != nil {
		stop()
	}
	r.spool.close()
}

func (r *rig) finish(t testing.TB, stop context.CancelFunc) {
	t.Helper()
	if stop != nil {
		stop()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r.Flush(ctx)
	if err := r.Close(); err != nil {
		t.Fatalf("a clean stop failed: %v", err)
	}
}

func guarded(t *testing.T, dir string, tune func(*spoolConfig)) *spool {
	t.Helper()
	return open(t, dir, steady(), func(cfg *spoolConfig) {
		cfg.guard = true
		if tune != nil {
			tune(cfg)
		}
	})
}

func TestAHardStopLeavesAGapAndACleanStopDoesNot(t *testing.T) {
	r := build(t, nil)
	stop := r.run(t)
	r.minutes(t, 2)
	r.settle(t, "two minutes delivered", func(s Stats) bool { return s.Sent == 2 })
	r.traffic("search-v1", 7)
	r.kill(stop)
	r.open(t, nil)
	if got := r.Stats(); got.UncleanStarts != 1 || got.Pending != 0 {
		t.Fatalf("after a hard stop: %+v", got)
	}
	stop = r.run(t)
	r.minutes(t, 1)
	r.settle(t, "the minute after the hard stop delivered", func(s Stats) bool { return s.Sent == 1 })
	r.finish(t, stop)
	r.open(t, nil)
	if got := r.Stats(); got.UncleanStarts != 1 {
		t.Fatalf("a clean stop was counted as a hard one: %+v", got)
	}
	r.run(t)
	r.minutes(t, 1)
	r.settle(t, "the minute after the clean stop delivered", func(s Stats) bool { return s.Sent == 1 })
	kept := r.usage.kept()
	if got := seqs(kept); len(got) != 4 || got[0] != 1 || got[1] != 2 || got[2] != 4 || got[3] != 5 {
		t.Fatalf("the receiver holds %v, want 1 2, then 4 after the hard stop, then 5 after the clean stop", got)
	}
	if requests(kept) != 5 || kept[2].Epoch != kept[0].Epoch {
		t.Fatalf("%d requests delivered in epochs %q and %q", requests(kept), kept[0].Epoch, kept[2].Epoch)
	}
	if n := strings.Count(r.log.String(), uncleanLine+" unclean_starts=1\n"); n != 1 {
		t.Fatalf("the hard stop was logged %d times:\n%s", n, r.log.String())
	}
	var metrics bytes.Buffer
	r.WriteMetrics(&metrics)
	if !strings.Contains(metrics.String(), "waf_usage_unclean_starts_total 1\n") || !strings.Contains(encode(t, r.Stats()), `"unclean_starts":1`) {
		t.Fatalf("the hard stop is not visible in metrics or status:\n%s\n%s", metrics.String(), encode(t, r.Stats()))
	}
}

func TestAFirstStartAndACleanRestartBurnNothing(t *testing.T) {
	r := build(t, nil)
	if got := r.Stats(); got.UncleanStarts != 0 || !epochShape.MatchString(got.Epoch) {
		t.Fatalf("a first start: %+v", got)
	}
	epoch := r.Stats().Epoch
	for round := range 3 {
		r.minutes(t, 1)
		r.finish(t, nil)
		r.open(t, nil)
		if got := r.Stats(); got.UncleanStarts != 0 || got.Epoch != epoch {
			t.Fatalf("clean restart %d: %+v", round, got)
		}
	}
	r.minutes(t, 1)
	r.finish(t, nil)
	if got := seqs(r.usage.kept()); !consecutive(got, 1) || len(got) != 4 {
		t.Fatalf("clean restarts left a gap: %v", got)
	}
	if strings.Contains(r.log.String(), "did not stop cleanly") {
		t.Fatalf("a clean restart was reported as a hard stop:\n%s", r.log.String())
	}
	var metrics bytes.Buffer
	r.WriteMetrics(&metrics)
	if !strings.Contains(metrics.String(), "waf_usage_unclean_starts_total 0\n") {
		t.Fatalf("metrics:\n%s", metrics.String())
	}
}

func TestTwoHardStopsInARowBurnOneNumberEach(t *testing.T) {
	r := build(t, nil)
	r.minutes(t, 1)
	r.kill(nil)
	r.open(t, nil)
	r.kill(nil)
	r.open(t, nil)
	if got := r.Stats(); got.UncleanStarts != 2 || got.Pending != 1 {
		t.Fatalf("after two hard stops: %+v", got)
	}
	r.minutes(t, 1)
	r.finish(t, nil)
	if got := seqs(r.usage.kept()); len(got) != 2 || got[0] != 1 || got[1] != 4 {
		t.Fatalf("the receiver holds %v, want 1 and 4", got)
	}
	if n := strings.Count(r.log.String(), uncleanLine); n != 2 {
		t.Fatalf("two hard stops were logged %d times:\n%s", n, r.log.String())
	}
}

func TestAHardStopBeforeAnyRequestStillBurnsOne(t *testing.T) {
	r := build(t, nil)
	epoch := r.Stats().Epoch
	r.kill(nil)
	r.open(t, nil)
	if got := r.Stats(); got.UncleanStarts != 1 || got.Epoch != epoch {
		t.Fatalf("after a hard stop of an idle agent: %+v", got)
	}
	r.minutes(t, 1)
	r.finish(t, nil)
	if got := seqs(r.usage.kept()); len(got) != 1 || got[0] != 2 {
		t.Fatalf("the receiver holds %v, want the first record to carry number 2", got)
	}
}

func TestACleanStopStoresTheOpenMinuteFirst(t *testing.T) {
	r := build(t, nil)
	r.traffic("search-v1", 4)
	if err := r.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	r.open(t, nil)
	if got := r.Stats(); got.UncleanStarts != 0 || got.Pending != 1 {
		t.Fatalf("after closing with an open minute: %+v", got)
	}
	r.finish(t, nil)
	kept := r.usage.kept()
	if len(kept) != 1 || kept[0].Seq != 1 || kept[0].Totals.Requests() != 4 {
		t.Fatalf("the minute that was open at the stop: %+v", kept)
	}
}

func TestAStopThatCannotStoreTheLastMinuteIsNotClean(t *testing.T) {
	r := build(t, nil)
	r.minutes(t, 1)
	r.traffic("search-v1", 4)
	r.spool.sync = func(*os.File) error { return errors.New("no space left on device") }
	if err := r.Close(); err == nil {
		t.Fatalf("a stop that lost the open minute was reported as clean")
	}
	r.open(t, nil)
	if got := r.Stats(); got.UncleanStarts != 1 || got.Pending != 1 {
		t.Fatalf("after a stop that could not store the last minute: %+v", got)
	}
	r.minutes(t, 1)
	r.finish(t, nil)
	if got := seqs(r.usage.kept()); len(got) != 2 || got[0] != 1 || got[1] != 3 {
		t.Fatalf("the receiver holds %v, want 1 and 3", got)
	}
	if !strings.Contains(r.log.String(), "usage: stop is not clean") {
		t.Fatalf("the failed stop was not logged:\n%s", r.log.String())
	}
}

func TestTheBurnIsDoneOnceWhateverFailsDuringStart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	first := guarded(t, dir, nil)
	if got := first.status(); got.uncleanStarts != 0 || got.nextSeq != 1 {
		t.Fatalf("a new spool: %+v", got)
	}
	fill(t, first, start, 3)
	first.close()
	broken := spoolConfig{dir: dir, maxBytes: 1 << 20, segmentBytes: 64 << 10, maxAge: usagewire.MaxAge, now: steady(), guard: true}
	broken.sync = func(f *os.File) error {
		if strings.HasSuffix(f.Name(), ".seg.tmp") {
			return errors.New("the new segment could not be flushed")
		}
		return nil
	}
	if s, err := openSpool(broken); err == nil {
		s.close()
		t.Fatalf("a start that could not put the burned number on disk went on")
	}
	broken.sync = func(f *os.File) error {
		if info, err := f.Stat(); err == nil && info.IsDir() {
			return errors.New("the directory could not be flushed")
		}
		return nil
	}
	if s, err := openSpool(broken); err == nil {
		s.close()
		t.Fatalf("a start that could not make the new segment durable went on")
	}
	second := guarded(t, dir, nil)
	if got := second.status(); got.nextSeq != 5 || got.uncleanStarts != 1 || got.pending != 3 {
		t.Fatalf("after two failed starts and one good start: %+v", got)
	}
	newest := last(t, dir)
	second.close()
	if err := os.Remove(newest); err != nil {
		t.Fatal(err)
	}
	third := guarded(t, dir, nil)
	if got := third.status(); got.nextSeq != 5 || got.pending != 3 {
		t.Fatalf("a burn that did not reach the disk before the next crash must be made again, once: %+v", got)
	}
	third.close()
	fourth := guarded(t, dir, nil)
	if got := fourth.status(); got.nextSeq != 6 {
		t.Fatalf("a crash right after a completed burn is a second hard stop: %+v", got)
	}
	stored := fill(t, fourth, start.Add(3*time.Minute), 1)
	if stored[0].Seq != 6 {
		t.Fatalf("the record after the burns carries %d", stored[0].Seq)
	}
}

func TestAHardStopDuringAWriteCostsTheTornRecordAndTheOpenMinute(t *testing.T) {
	for name, clean := range map[string]bool{"hard stop": false, "clean stop": true} {
		dir := filepath.Join(t.TempDir(), "spool")
		s := guarded(t, dir, nil)
		fill(t, s, start, 4)
		four := size(t, last(t, dir))
		fill(t, s, start.Add(4*time.Minute), 1)
		if clean {
			if err := s.finish(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		s.close()
		path := last(t, dir)
		if err := os.Truncate(path, four+40); err != nil {
			t.Fatal(err)
		}
		again := guarded(t, dir, nil)
		got := again.status()
		want, starts := uint64(7), uint64(1)
		if clean {
			want, starts = 6, 0
		}
		if got.nextSeq != want || got.uncleanStarts != starts || got.pending != 4 || got.damaged != 1 || len(segments(t, dir)) != 2 {
			t.Fatalf("%s with a torn last record: %+v, want next number %d", name, got, want)
		}
		again.close()
	}
}

func TestTheCleanMarkIsOnlyBelievedWhenNothingWasWrittenAfterIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := guarded(t, dir, nil)
	fill(t, s, start, 2)
	if err := s.finish(); err != nil {
		t.Fatalf("finish: %v", err)
	}
	s.close()
	mark, err := filepath.Glob(filepath.Join(dir, "clean*"))
	if err != nil || len(mark) != 1 {
		t.Fatalf("clean marks on disk after a clean stop: %v (%v)", mark, err)
	}
	if info, err := os.Stat(mark[0]); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the clean mark has mode %v (%v)", info.Mode().Perm(), err)
	}
	kept, err := os.ReadFile(mark[0])
	if err != nil {
		t.Fatal(err)
	}
	blocked := spoolConfig{dir: dir, maxBytes: 1 << 20, segmentBytes: 64 << 10, maxAge: usagewire.MaxAge, now: steady(), guard: true}
	blocked.sync = func(f *os.File) error {
		if info, err := f.Stat(); err == nil && info.IsDir() {
			return errors.New("the directory could not be flushed")
		}
		return nil
	}
	if failed, err := openSpool(blocked); err == nil {
		failed.close()
		t.Fatalf("counting started although the clean mark could not be removed durably")
	}
	if err := os.WriteFile(mark[0], kept, 0o600); err != nil {
		t.Fatal(err)
	}
	again := guarded(t, dir, nil)
	if got := again.status(); got.nextSeq != 3 || got.uncleanStarts != 0 {
		t.Fatalf("after a clean stop: %+v", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "clean*")); len(left) != 0 {
		t.Fatalf("the clean mark is still on disk while the spool is in use: %v", left)
	}
	fill(t, again, start.Add(2*time.Minute), 1)
	again.close()
	if err := os.WriteFile(mark[0], kept, 0o600); err != nil {
		t.Fatal(err)
	}
	stale := guarded(t, dir, nil)
	if got := stale.status(); got.nextSeq != 5 || got.uncleanStarts != 1 {
		t.Fatalf("an old clean mark that came back was believed: %+v", got)
	}
	stale.close()
	if err := os.WriteFile(mark[0], []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	torn := guarded(t, dir, nil)
	if got := torn.status(); got.nextSeq != 6 || got.uncleanStarts != 2 {
		t.Fatalf("a clean mark that cannot be read was believed: %+v", got)
	}
	torn.close()
	failing := guarded(t, dir, nil)
	if got := failing.status(); got.nextSeq != 7 || got.uncleanStarts != 3 {
		t.Fatalf("before the failing stop: %+v", got)
	}
	failing.sync = func(f *os.File) error {
		if strings.Contains(filepath.Base(f.Name()), "clean") {
			return errors.New("the mark could not be flushed")
		}
		return nil
	}
	if err := failing.finish(); err == nil {
		t.Fatalf("a clean mark that did not reach the disk was reported as written")
	}
	failing.close()
	final := guarded(t, dir, nil)
	if got := final.status(); got.nextSeq != 8 || got.uncleanStarts != 4 {
		t.Fatalf("after a stop whose mark was not written: %+v", got)
	}
}
