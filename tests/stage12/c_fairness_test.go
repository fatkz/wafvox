package stage12

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/usagewire"
	"wafcore/tests/kit"
)

func percentile(values []time.Duration, q float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	index := int(float64(len(sorted))*q+0.999999) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}

func TestFloodingOrganisationIsLimitedWhileAnotherKeepsItsShare(t *testing.T) {
	noisy := newTenant(t, "Noisy Tenant", "noisy-"+strings.ToLower(kit.Token(6))+".example")
	calm := newTenant(t, "Calm Tenant", "calm-"+strings.ToLower(kit.Token(6))+".example")
	base := time.Now().UTC().Add(-55 * time.Minute)
	minuteOf := func(seq uint64) time.Time {
		return base.Add(time.Duration(min(seq, 45)) * time.Minute)
	}
	calmEpoch := newEpoch()
	var calmSeq uint64
	deliver := func() (time.Duration, error) {
		seq := atomic.AddUint64(&calmSeq, 1)
		started := time.Now()
		_, err := calm.send(t, minuteRecord(calmEpoch, seq, minuteOf(seq), usagewire.Counts{Allowed: 3, Forwarded: 3}))
		return time.Since(started), err
	}
	var quiet []time.Duration
	for i := 0; i < 15; i++ {
		took, err := deliver()
		if err != nil {
			t.Fatalf("baseline delivery %d: %v", i, err)
		}
		quiet = append(quiet, took)
		time.Sleep(100 * time.Millisecond)
	}
	stop := make(chan struct{})
	var accepted, limited, other atomic.Int64
	var flood sync.WaitGroup
	for worker := 0; worker < 6; worker++ {
		flood.Add(1)
		go func(worker int) {
			defer flood.Done()
			epoch := newEpoch()
			for seq := uint64(1); ; seq++ {
				select {
				case <-stop:
					return
				default:
				}
				_, err := noisy.send(t, minuteRecord(epoch, seq, minuteOf(seq), usagewire.Counts{Allowed: 1, Forwarded: 1}))
				var refused *agentlink.Rejected
				switch {
				case err == nil:
					accepted.Add(1)
				case errors.As(err, &refused) && refused.Status == http.StatusTooManyRequests:
					limited.Add(1)
				default:
					other.Add(1)
				}
			}
		}(worker)
	}
	for deadline := time.Now().Add(2 * time.Minute); limited.Load() == 0 && other.Load() == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			close(stop)
			flood.Wait()
			t.Fatalf("the flooding organisation was never limited: %d accepted, %d other failures", accepted.Load(), other.Load())
		}
	}
	var busy []time.Duration
	for i := 0; i < 30; i++ {
		took, err := deliver()
		if err != nil {
			close(stop)
			flood.Wait()
			t.Fatalf("delivery %d of the calm organisation failed while another organisation flooded the intake: %v", i, err)
		}
		busy = append(busy, took)
		time.Sleep(100 * time.Millisecond)
	}
	close(stop)
	flood.Wait()
	if limited.Load() == 0 {
		t.Fatalf("the flooding organisation was never limited: %d accepted, %d other failures", accepted.Load(), other.Load())
	}
	if other.Load() != 0 {
		t.Fatalf("the flood produced %d failures that are neither accepted nor rate limited", other.Load())
	}
	quietP95, busyP95 := percentile(quiet, 0.95), percentile(busy, 0.95)
	t.Logf("measured: calm organisation delivery p95 %s alone and %s during the flood; flooding organisation %d accepted, %d limited", quietP95.Round(time.Millisecond), busyP95.Round(time.Millisecond), accepted.Load(), limited.Load())
	if busyP95 > 2*time.Second {
		t.Fatalf("the calm organisation's delivery p95 rose to %s during another organisation's flood", busyP95)
	}
	if got := usageSummary(t, calm.panel, calm.site).Totals; got.Requests != 3*45 {
		t.Fatalf("the calm organisation's ledger lost deliveries during the flood: %+v", got)
	}
	stored := usageSummary(t, noisy.panel, noisy.site).Totals
	if stored.Requests != uint64(accepted.Load()) {
		t.Fatalf("the flooding organisation's ledger holds %d requests for %d accepted deliveries", stored.Requests, accepted.Load())
	}
}

func TestDeletingAnOrganisationRemovesItsUsageAndAlertData(t *testing.T) {
	x := newTenant(t, "Leaving Tenant", "leaving-"+strings.ToLower(kit.Token(6))+".example")
	receiver(t, x.panel)
	epoch := newEpoch()
	at := time.Now().UTC().Add(-6 * time.Minute)
	if _, err := x.send(t, minuteRecord(epoch, 1, at, usagewire.Counts{Allowed: 9, Forwarded: 9}), minuteRecord(epoch, 3, at.Add(2*time.Minute), usagewire.Counts{Allowed: 9, Forwarded: 9})); err != nil {
		t.Fatal(err)
	}
	awaitDeliveries(t, "usage_gap", "firing", 1, 30*time.Second)
	if open := alertsOf(t, x.panel, "usage_gap"); len(open) != 1 || open[0].State != "open" {
		t.Fatalf("setup: want one open alert, got %+v", open)
	}
	var organisation struct {
		Slug string `json:"slug"`
	}
	kit.JSON(t, x.panel.Do("GET", x.panel.Org(""), nil), &organisation)
	if organisation.Slug == "" {
		t.Fatal("setup: organisation slug missing")
	}
	removed := x.panel.Do("DELETE", x.panel.Org(""), map[string]any{"confirm_slug": organisation.Slug, "reason": "stage twelve deletion drill"})
	if removed.Status != http.StatusOK {
		t.Fatalf("deletion: %d %s", removed.Status, removed.Body)
	}
	for _, path := range []string{"/usage/summary?period=hour", "/alerts", "/alert-webhooks", "/alert-deliveries", "/traffic/summary?period=hour"} {
		if reply := x.panel.Do("GET", x.panel.Org(path), nil); reply.Status == http.StatusOK {
			t.Fatalf("%s still answers after the organisation was deleted: %s", path, reply.Body)
		}
	}
	_, err := x.send(t, minuteRecord(epoch, 2, at.Add(time.Minute), usagewire.Counts{Allowed: 1, Forwarded: 1}))
	if err == nil {
		t.Fatal("a deleted organisation's agent could still deliver usage records")
	}
	before := kit.HookSimState(t, 0).Received
	time.Sleep(6 * time.Second)
	if after := kit.HookSimState(t, 0).Received; after != before {
		t.Fatalf("notices were still sent for a deleted organisation: %d -> %d", before, after)
	}
}
