package usage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

const switchLine = "usage: agent identity changed, forgotten_minutes="

type bearer struct {
	mu sync.Mutex
	id string
}

func (b *bearer) get() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.id
}

func (b *bearer) set(id string) {
	b.mu.Lock()
	b.id = id
	b.mu.Unlock()
}

func enrolled(t testing.TB, id string) (*rig, *bearer) {
	t.Helper()
	who := &bearer{id: id}
	r := build(t, func(cfg *Config) { cfg.Identity = who.get })
	return r, who
}

func (r *rig) again(t testing.TB, who *bearer) {
	t.Helper()
	r.open(t, func(cfg *Config) { cfg.Identity = who.get })
}

func epochs(minutes []usagewire.Minute) map[string]int {
	out := map[string]int{}
	for _, minute := range minutes {
		out[minute.Epoch]++
	}
	return out
}

func TestAnIdentityChangeStartsANewEpochAndDiscardsTheOldCounts(t *testing.T) {
	r, who := enrolled(t, "agent-one")
	r.minutes(t, 3)
	r.traffic("search-v1", 5)
	if got := flood(r.Events, nil, "search-v1", r.clock.Now(), 4); got != 4 {
		t.Fatalf("%d of 4 events queued", got)
	}
	before := r.Stats()
	if before.Pending != 3 || before.IdentityChanges != 0 || before.ForgottenMinutes != 0 {
		t.Fatalf("before the change: %+v", before)
	}
	who.set("agent-two")
	r.run(t)
	changed := r.settle(t, "the change was noticed", func(s Stats) bool {
		return s.IdentityChanges == 1 && s.ForgottenMinutes == 4 && s.EventsForgotten == 4 && s.EventQueueDepth == 0
	})
	if changed.Epoch == before.Epoch || !epochShape.MatchString(changed.Epoch) || changed.Pending != 0 || changed.Retained != 0 {
		t.Fatalf("after the change: %+v, epoch before %q", changed, before.Epoch)
	}
	r.traffic("orders-v1", 2)
	fresh := sample("orders-v1", r.clock.Now(), 99)
	r.Events.Offer(nil, &fresh)
	r.minutes(t, 1)
	done := r.settle(t, "the first minute of the new identity delivered", func(s Stats) bool { return s.Sent == 1 && s.Pending == 0 && s.EventsSent == 1 })
	kept := r.usage.kept()
	if len(kept) != 1 || kept[0].Seq != 1 || kept[0].Epoch != changed.Epoch || kept[0].Totals.Requests() != 3 || kept[0].Validate() != nil {
		t.Fatalf("the receiver holds %+v, want one record numbered 1 in epoch %q with 3 requests", kept, changed.Epoch)
	}
	for i, batch := range r.usage.sent() {
		for _, minute := range batch.Minutes {
			if minute.Epoch == before.Epoch {
				t.Fatalf("call %d carried a minute gathered under the earlier identity: %+v", i, minute)
			}
		}
	}
	for i, caller := range r.usage.senders() {
		if caller != "agent-two" {
			t.Fatalf("usage call %d was made for identity %q", i, caller)
		}
	}
	events := r.events.delivered()
	if len(events) != 1 || events[0].RequestID != fresh.RequestID || done.EventsForgotten != 4 {
		t.Fatalf("events delivered after the change: %+v", events)
	}
	if n := strings.Count(r.log.String(), switchLine+"4\n"); n != 1 || strings.Count(r.log.String(), switchLine) != 1 {
		t.Fatalf("the change was not logged exactly once:\n%s", r.log.String())
	}
	var metrics bytes.Buffer
	r.WriteMetrics(&metrics)
	for _, line := range []string{
		`waf_usage_minutes_total{result="forgotten"} 4`, `waf_events_total{result="forgotten"} 4`, "waf_usage_identity_changes_total 1",
	} {
		if !strings.Contains(metrics.String(), line+"\n") {
			t.Errorf("metrics lack %q:\n%s", line, metrics.String())
		}
	}
	status := encode(t, r.Stats())
	if !strings.Contains(status, `"forgotten_minutes":4`) || !strings.Contains(status, `"events_forgotten":4`) || !strings.Contains(status, `"identity_changes":1`) {
		t.Fatalf("status %s", status)
	}
	if strings.Contains(r.log.String()+metrics.String()+status, "agent-") {
		t.Fatalf("an identity is exposed in logs, metrics or status")
	}
}

func TestAnIdentityChangeWithNothingPendingOnlyStartsANewEpoch(t *testing.T) {
	r, who := enrolled(t, "agent-one")
	r.minutes(t, 2)
	r.run(t)
	first := r.settle(t, "two minutes delivered", func(s Stats) bool { return s.Sent == 2 && s.Retained == 2 })
	who.set("agent-two")
	r.usage.answer(func(call int, batch usagewire.Batch) (usagewire.Reply, error) {
		reply := r.usage.store(batch)
		reply.Gaps = []usagewire.Gap{{Epoch: first.Epoch, From: 1, To: 2}}
		return reply, nil
	})
	r.clock.Advance(time.Minute)
	r.roll(false)
	switched := r.settle(t, "the change was noticed at the cut", func(s Stats) bool { return s.IdentityChanges == 1 })
	if switched.ForgottenMinutes != 0 || switched.EventsForgotten != 0 || switched.Retained != 0 || switched.Epoch == first.Epoch {
		t.Fatalf("a change with nothing pending: %+v", switched)
	}
	r.minutes(t, 1)
	r.settle(t, "the new identity delivered its first minute", func(s Stats) bool { return s.Sent == 3 && s.Pending == 0 })
	time.Sleep(20 * ms)
	kept := r.usage.kept()
	if len(kept) != 3 || kept[2].Seq != 1 || kept[2].Epoch != switched.Epoch || r.Stats().Resent != 0 || r.usage.count() != 2 {
		t.Fatalf("the receiver holds %v in epochs %v after %d calls: %+v", seqs(kept), epochs(kept), r.usage.count(), r.Stats())
	}
	if callers := r.usage.senders(); callers[0] != "agent-one" || callers[1] != "agent-two" {
		t.Fatalf("calls were made for %v", callers)
	}
}

func TestAFirstEnrolmentKeepsWhatWasCountedBefore(t *testing.T) {
	r, who := enrolled(t, "")
	r.minutes(t, 2)
	r.traffic("search-v1", 3)
	epoch := r.Stats().Epoch
	who.set("agent-one")
	r.run(t)
	r.minutes(t, 1)
	stats := r.settle(t, "everything counted before the enrolment delivered", func(s Stats) bool { return s.Sent == 3 })
	kept := r.usage.kept()
	if !consecutive(seqs(kept), 1) || len(epochs(kept)) != 1 || kept[0].Epoch != epoch || requests(kept) != 1+2+4 {
		t.Fatalf("the receiver holds %v in epochs %v with %d requests", seqs(kept), epochs(kept), requests(kept))
	}
	if stats.IdentityChanges != 0 || stats.ForgottenMinutes != 0 || strings.Contains(r.log.String(), switchLine) {
		t.Fatalf("a first enrolment was treated as a change: %+v", stats)
	}
}

func TestTheSameIdentityAcrossRestartsChangesNothing(t *testing.T) {
	r, who := enrolled(t, "agent-one")
	r.minutes(t, 2)
	epoch := r.Stats().Epoch
	r.finish(t, nil)
	r.again(t, who)
	r.minutes(t, 1)
	r.kill(nil)
	r.again(t, who)
	r.minutes(t, 1)
	r.finish(t, nil)
	kept := r.usage.kept()
	if got := seqs(kept); len(got) != 4 || got[0] != 1 || got[1] != 2 || got[2] != 3 || got[3] != 5 || len(epochs(kept)) != 1 || kept[0].Epoch != epoch {
		t.Fatalf("the receiver holds %v in epochs %v", seqs(kept), epochs(kept))
	}
	if got := r.Stats(); got.IdentityChanges != 0 || got.ForgottenMinutes != 0 || got.UncleanStarts != 1 {
		t.Fatalf("after two restarts with the same identity: %+v", got)
	}
}

func TestAnIdentityThatCannotBeReadForAMomentIsNotAChange(t *testing.T) {
	r, who := enrolled(t, "agent-one")
	r.run(t)
	r.minutes(t, 1)
	r.settle(t, "first minute delivered", func(s Stats) bool { return s.Sent == 1 })
	who.set("")
	r.traffic("search-v1", 6)
	e := sample("search-v1", r.clock.Now(), 1)
	r.Events.Offer(nil, &e)
	r.minutes(t, 1)
	r.settle(t, "a minute sealed while the identity was unreadable", func(s Stats) bool { return s.Sealed == 2 })
	who.set("agent-one")
	r.minutes(t, 1)
	stats := r.settle(t, "everything delivered", func(s Stats) bool { return s.Sent == 3 && s.EventsSent == 1 })
	kept := r.usage.kept()
	if !consecutive(seqs(kept), 1) || len(epochs(kept)) != 1 || requests(kept) != 1+7+1 {
		t.Fatalf("the receiver holds %v in epochs %v with %d requests", seqs(kept), epochs(kept), requests(kept))
	}
	if stats.IdentityChanges != 0 || stats.ForgottenMinutes != 0 || stats.EventsForgotten != 0 {
		t.Fatalf("an unreadable identity was treated as a change: %+v", stats)
	}
}

func TestTwoIdentityChangesInARowEachDiscardWhatCameBefore(t *testing.T) {
	r, who := enrolled(t, "agent-one")
	r.minutes(t, 2)
	first := r.Stats().Epoch
	who.set("agent-two")
	r.minutes(t, 1)
	second := r.Stats()
	if second.IdentityChanges != 1 || second.ForgottenMinutes != 3 || second.Epoch == first || second.Pending != 0 {
		t.Fatalf("after the first change: %+v", second)
	}
	r.minutes(t, 1)
	if got := r.Stats(); got.Pending != 1 || got.Epoch != second.Epoch {
		t.Fatalf("the second identity's own minute: %+v", got)
	}
	who.set("agent-three")
	r.minutes(t, 1)
	third := r.Stats()
	if third.IdentityChanges != 2 || third.ForgottenMinutes != 5 || third.Epoch == first || third.Epoch == second.Epoch || third.Pending != 0 {
		t.Fatalf("after the second change: %+v", third)
	}
	r.minutes(t, 1)
	r.finish(t, nil)
	kept := r.usage.kept()
	if len(kept) != 1 || kept[0].Seq != 1 || kept[0].Epoch != third.Epoch || kept[0].Totals.Requests() != 1 {
		t.Fatalf("the receiver holds %+v", kept)
	}
	if callers := r.usage.senders(); len(callers) != 1 || callers[0] != "agent-three" {
		t.Fatalf("calls were made for %v", callers)
	}
}

func TestAnAnswerForTheOldEpochCannotAcknowledgeTheNewOne(t *testing.T) {
	r, who := enrolled(t, "agent-one")
	hold := make(chan struct{})
	r.usage.gate = hold
	r.minutes(t, 2)
	r.run(t)
	if !until(3*time.Second, func() bool { return r.usage.count() == 1 }) {
		t.Fatalf("no delivery was attempted")
	}
	who.set("agent-two")
	r.minutes(t, 1)
	r.minutes(t, 2)
	waiting := r.Stats()
	if waiting.IdentityChanges != 1 || waiting.Pending != 2 || waiting.ForgottenMinutes != 3 {
		t.Fatalf("while the old request was still open: %+v", waiting)
	}
	close(hold)
	r.settle(t, "the new epoch delivered", func(s Stats) bool { return s.Pending == 0 && s.Retained == 2 })
	batches := r.usage.sent()
	if len(batches) != 2 || !consecutive(seqs(batches[1].Minutes), 1) || len(batches[1].Minutes) != 2 || batches[1].Minutes[0].Epoch != waiting.Epoch {
		t.Fatalf("the answer to the old request changed what the new epoch sends: %d calls, the last one %v", len(batches), seqs(batches[len(batches)-1].Minutes))
	}
	if callers := r.usage.senders(); callers[0] != "agent-one" || callers[1] != "agent-two" {
		t.Fatalf("calls were made for %v", callers)
	}
}

func TestTheRequestPathStaysAllocationFreeAcrossAnIdentityChange(t *testing.T) {
	r, who := enrolled(t, "agent-one")
	r.minutes(t, 1)
	who.set("agent-two")
	r.Cut()
	if got := r.Stats(); got.IdentityChanges != 1 {
		t.Fatalf("the change was not noticed at the cut: %+v", got)
	}
	route := r.Meter.Table().Route("search-v1")
	e := sample("search-v1", r.clock.Now(), 1)
	o := Observation{Route: route, Class: BlockedSecurity, Engine: 40 * time.Microsecond, Total: ms}
	if allocs := testing.AllocsPerRun(1000, func() {
		r.Meter.Observe(o)
		if r.Events.Wants(o) {
			r.Events.Offer(route, &e)
		}
	}); allocs != 0 {
		t.Fatalf("the request path allocates %.1f times after an identity change", allocs)
	}
	r.minutes(t, 1)
	r.finish(t, nil)
	kept := r.usage.kept()
	if len(kept) != 1 || kept[0].Seq != 1 || kept[0].Totals.Requests() != 1002 {
		t.Fatalf("the receiver holds %+v", kept)
	}
}

func TestACrashDuringAnIdentityChangeLeavesTheOldStateOrTheNewOne(t *testing.T) {
	prepare := func(t *testing.T) (string, *spool, string) {
		dir := filepath.Join(t.TempDir(), "spool")
		s := guarded(t, dir, nil)
		if switched, forgotten, err := s.bind("agent-one"); switched || forgotten != 0 || err != nil {
			t.Fatalf("a first binding: switched %v, forgotten %d, %v", switched, forgotten, err)
		}
		fill(t, s, start, 3)
		return dir, s, s.status().epoch
	}
	failing := func(part string) func(*os.File) error {
		return func(f *os.File) error {
			if strings.Contains(filepath.Base(f.Name()), part) {
				return errors.New("the disk refused the flush")
			}
			return nil
		}
	}
	t.Run("before the new epoch is recorded", func(t *testing.T) {
		dir, s, epoch := prepare(t)
		s.sync = failing("bound")
		if switched, _, err := s.bind("agent-two"); switched || err == nil {
			t.Fatalf("a change that could not be recorded was carried out: switched %v, %v", switched, err)
		}
		if got := s.status(); got.epoch != epoch || got.pending != 3 {
			t.Fatalf("after the failed change: %+v", got)
		}
		s.close()
		again := guarded(t, dir, nil)
		if got := again.status(); got.epoch != epoch || got.pending != 3 || got.nextSeq != 5 {
			t.Fatalf("after the crash: %+v", got)
		}
		if switched, forgotten, err := again.bind("agent-two"); !switched || forgotten != 3 || err != nil {
			t.Fatalf("the change must happen again after the restart: switched %v, forgotten %d, %v", switched, forgotten, err)
		}
		if got := again.status(); got.epoch == epoch || got.pending != 0 || got.nextSeq != 1 || len(segments(t, dir)) != 1 {
			t.Fatalf("after the repeated change: %+v with %d segment files", got, len(segments(t, dir)))
		}
	})
	t.Run("after the new epoch is recorded and before its first segment exists", func(t *testing.T) {
		dir, s, epoch := prepare(t)
		old := last(t, dir)
		data, err := os.ReadFile(old)
		if err != nil {
			t.Fatal(err)
		}
		s.sync = failing(".seg.tmp")
		switched, forgotten, err := s.bind("agent-two")
		if !switched || forgotten != 3 || err == nil {
			t.Fatalf("switched %v, forgotten %d, %v", switched, forgotten, err)
		}
		recorded := s.status().epoch
		s.close()
		if err := os.WriteFile(old, data, 0o600); err != nil {
			t.Fatal(err)
		}
		again := guarded(t, dir, nil)
		got := again.status()
		if got.epoch == epoch || got.epoch == recorded || !epochShape.MatchString(got.epoch) || got.pending != 0 || got.retained != 0 || got.nextSeq != 2 {
			t.Fatalf("after the crash: %+v, old epoch %q, recorded epoch %q", got, epoch, recorded)
		}
		if switched, forgotten, err := again.bind("agent-two"); switched || forgotten != 0 || err != nil {
			t.Fatalf("the change was carried out twice: switched %v, forgotten %d, %v", switched, forgotten, err)
		}
		if files := segments(t, dir); len(files) != 1 {
			t.Fatalf("segments of the old epoch are still on disk: %v", files)
		}
		stored := fill(t, again, start.Add(time.Minute), 1)
		if stored[0].Seq != 2 || stored[0].Epoch != got.epoch {
			t.Fatalf("the first record after the crash: %+v", stored[0])
		}
	})
	t.Run("after the change is complete", func(t *testing.T) {
		dir, s, epoch := prepare(t)
		if switched, forgotten, err := s.bind("agent-two"); !switched || forgotten != 3 || err != nil {
			t.Fatalf("switched %v, forgotten %d, %v", switched, forgotten, err)
		}
		recorded := s.status().epoch
		s.close()
		again := guarded(t, dir, nil)
		if got := again.status(); got.epoch != recorded || got.epoch == epoch || got.pending != 0 || got.nextSeq != 2 || got.uncleanStarts != 1 {
			t.Fatalf("a hard stop right after the change: %+v", got)
		}
		fill(t, again, start.Add(time.Minute), 2)
		if err := again.finish(); err != nil {
			t.Fatal(err)
		}
		again.close()
		clean := guarded(t, dir, nil)
		if got := clean.status(); got.epoch != recorded || got.pending != 2 || got.nextSeq != 4 || got.uncleanStarts != 1 {
			t.Fatalf("a clean restart after the change: %+v", got)
		}
		if switched, _, err := clean.bind("agent-two"); switched || err != nil {
			t.Fatalf("the same identity after a restart: switched %v, %v", switched, err)
		}
		if switched, _, err := clean.bind(""); switched || err != nil {
			t.Fatalf("an empty identity: switched %v, %v", switched, err)
		}
		if got := clean.status(); got.epoch != recorded || got.pending != 2 {
			t.Fatalf("after binding the same and an empty identity: %+v", got)
		}
	})
	t.Run("a record of the binding that cannot be read", func(t *testing.T) {
		dir, s, epoch := prepare(t)
		if err := s.finish(); err != nil {
			t.Fatal(err)
		}
		s.close()
		found, err := filepath.Glob(filepath.Join(dir, "bound*"))
		if err != nil || len(found) != 1 {
			t.Fatalf("records of the binding on disk: %v (%v)", found, err)
		}
		if info, err := os.Stat(found[0]); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("the record of the binding has mode %v (%v)", info.Mode().Perm(), err)
		}
		if err := os.WriteFile(found[0], []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		again := guarded(t, dir, nil)
		if got := again.status(); got.epoch != epoch || got.pending != 3 || got.uncleanStarts != 0 {
			t.Fatalf("with an unreadable record of the binding: %+v", got)
		}
		if switched, forgotten, err := again.bind("agent-two"); !switched || forgotten != 3 || err != nil {
			t.Fatalf("the identity kept beside the acknowledgements was not used: switched %v, forgotten %d, %v", switched, forgotten, err)
		}
	})
}

func TestTrafficAfterAnImmediateRebindBelongsToTheNewIdentity(t *testing.T) {
	r, who := enrolled(t, "agent-one")
	r.Rebind()
	if bound := r.Stats(); bound.IdentityChanges != 0 {
		t.Fatalf("binding the first identity is not a change: %+v", bound)
	}
	r.traffic("search-v1", 2)
	old := sample("search-v1", r.clock.Now(), 1)
	r.Events.Offer(nil, &old)
	who.set("agent-two")
	r.Rebind()
	after := r.Stats()
	if after.IdentityChanges != 1 || after.ForgottenMinutes != 1 {
		t.Fatalf("the rebind did not discard what the earlier identity gathered: %+v", after)
	}
	r.traffic("orders-v1", 3)
	fresh := sample("orders-v1", r.clock.Now(), 2)
	r.Events.Offer(nil, &fresh)
	r.run(t)
	r.clock.Advance(time.Minute)
	r.roll(false)
	done := r.settle(t, "the minute of the new identity delivered", func(s Stats) bool { return s.Sent == 1 && s.Pending == 0 && s.EventsSent == 1 })
	kept := r.usage.kept()
	if len(kept) != 1 || kept[0].Epoch != after.Epoch || kept[0].Totals.Requests() != 3 {
		t.Fatalf("the receiver holds %+v, want the 3 requests made after the rebind in epoch %q", kept, after.Epoch)
	}
	if events := r.events.delivered(); len(events) != 1 || events[0].RequestID != fresh.RequestID {
		t.Fatalf("events delivered after the rebind: %+v", events)
	}
	if done.IdentityChanges != 1 || done.ForgottenMinutes != 1 || done.EventsForgotten != 1 {
		t.Fatalf("the change was counted more than once: %+v", done)
	}
}
