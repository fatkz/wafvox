package usage

import (
	"sync"
	"testing"
	"time"
)

func TestCutSealsTheOpenMinuteWhileTheCollectorRuns(t *testing.T) {
	r := build(t, nil)
	r.run(t)
	r.traffic("search-v1", 5)
	r.Cut()
	if !until(3*time.Second, func() bool { return len(r.usage.kept()) == 1 }) {
		t.Fatalf("the cut minute was not delivered: %+v", r.Stats())
	}
	first := r.usage.kept()[0]
	if first.Totals.Requests() != 5 || first.Seq != 1 {
		t.Fatalf("first record: %+v", first)
	}
	r.Cut()
	time.Sleep(20 * time.Millisecond)
	if got := r.usage.kept(); len(got) != 1 {
		t.Fatalf("a cut with nothing new must not produce a record: %+v", got)
	}
	const workers, each = 8, 500
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				r.traffic("orders-v1", 1)
				if i%50 == 0 {
					r.Cut()
				}
			}
		}()
	}
	wg.Wait()
	r.Cut()
	want := uint64(5 + workers*each)
	if !until(5*time.Second, func() bool {
		var total uint64
		for _, minute := range r.usage.kept() {
			total += minute.Totals.Requests()
		}
		return total == want
	}) {
		var total uint64
		for _, minute := range r.usage.kept() {
			total += minute.Totals.Requests()
		}
		t.Fatalf("concurrent cuts lost or repeated requests: delivered %d, want %d", total, want)
	}
	seen := map[uint64]bool{}
	for _, minute := range r.usage.kept() {
		if seen[minute.Seq] {
			t.Fatalf("sequence number %d was delivered twice with different content", minute.Seq)
		}
		seen[minute.Seq] = true
	}
}
