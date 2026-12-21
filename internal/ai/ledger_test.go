package ai

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func openTestLedger(t *testing.T, path string, cfg BudgetConfig, clock Clock) *Ledger {
	t.Helper()
	ledger, err := OpenLedger(path, cfg, clock)
	if err != nil {
		t.Fatalf("ledger could not be opened: %v", err)
	}
	return ledger
}

func TestLedgerZeroCapRefusesEverything(t *testing.T) {
	ledger := openTestLedger(t, filepath.Join(t.TempDir(), "spend.json"), BudgetConfig{MonthlyCapNanoUSD: 0}, newFakeClock())
	if _, err := ledger.Reserve("m", 1); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("every external call should be rejected when the cap is zero, result: %v", err)
	}
}

func TestLedgerReserveCommitRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spend.json")
	clock := newFakeClock()
	ledger := openTestLedger(t, path, BudgetConfig{MonthlyCapNanoUSD: 1000}, clock)
	first, err := ledger.Reserve("m", 600)
	if err != nil {
		t.Fatalf("a reservation within the cap should be accepted: %v", err)
	}
	if _, err := ledger.Reserve("m", 500); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("a request that exceeds the cap together with the reserved amount should be rejected, result: %v", err)
	}
	if err := ledger.Commit(first, Usage{Model: "m", InputTokens: 100, CachedInputTokens: 10, OutputTokens: 5, CostNanoUSD: 250}); err != nil {
		t.Fatalf("reconciliation could not be written: %v", err)
	}
	second, err := ledger.Reserve("m", 700)
	if err != nil {
		t.Fatalf("the remaining amount should be usable after reconciliation: %v", err)
	}
	if err := ledger.Release(second); err != nil {
		t.Fatalf("reservation could not be released: %v", err)
	}
	snap, err := ledger.Snapshot()
	if err != nil {
		t.Fatalf("snapshot could not be read: %v", err)
	}
	if snap.MonthUsedNanoUSD != 250 || snap.ReservedNanoUSD != 0 || snap.RemainingNanoUSD != 750 {
		t.Fatalf("expected spent 250, reserved 0, remaining 750; got %+v", snap)
	}
	model := snap.Models["m"]
	if model.Requests != 1 || model.InputTokens != 100 || model.CachedInputTokens != 10 || model.OutputTokens != 5 || model.SpentNanoUSD != 250 {
		t.Fatalf("model counters should match the usage data, got %+v", model)
	}
}

func TestLedgerPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spend.json")
	clock := newFakeClock()
	ledger := openTestLedger(t, path, BudgetConfig{MonthlyCapNanoUSD: 1000}, clock)
	res, _ := ledger.Reserve("m", 400)
	_ = ledger.Commit(res, Usage{Model: "m", CostNanoUSD: 400})
	reopened := openTestLedger(t, path, BudgetConfig{MonthlyCapNanoUSD: 1000}, clock)
	if _, err := reopened.Reserve("m", 700); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("earlier spending should be remembered after a restart, result: %v", err)
	}
	if _, err := reopened.Reserve("m", 600); err != nil {
		t.Fatalf("the remaining 600 should be usable: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") || strings.HasSuffix(entry.Name(), ".lock") {
			t.Fatalf("no temporary or lock file should be left behind: %s", entry.Name())
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ledger file could not be read: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("the ledger file should be valid JSON: %v", err)
	}
}

func TestLedgerConcurrentReservesNeverExceedCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spend.json")
	clock := newFakeClock()
	first := openTestLedger(t, path, BudgetConfig{MonthlyCapNanoUSD: 50}, clock)
	second := openTestLedger(t, path, BudgetConfig{MonthlyCapNanoUSD: 50}, clock)
	var ok atomic.Int64
	var wg sync.WaitGroup
	for i := range 120 {
		wg.Add(1)
		ledger := first
		if i%2 == 1 {
			ledger = second
		}
		go func() {
			defer wg.Done()
			res, err := ledger.Reserve("m", 1)
			if err != nil {
				return
			}
			ok.Add(1)
			_ = ledger.Commit(res, Usage{Model: "m", CostNanoUSD: 1})
		}()
	}
	wg.Wait()
	if ok.Load() != 50 {
		t.Fatalf("exactly 50 reservations should be accepted across two ledger instances, %d were accepted", ok.Load())
	}
	snap, _ := first.Snapshot()
	if snap.MonthUsedNanoUSD != 50 {
		t.Fatalf("total spending should be 50, got %d", snap.MonthUsedNanoUSD)
	}
}

func TestLedgerMonthlyRolloverKeepsLifetimeCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spend.json")
	clock := newFakeClock()
	ledger := openTestLedger(t, path, BudgetConfig{MonthlyCapNanoUSD: 100, LifetimeCapNanoUSD: 150}, clock)
	res, _ := ledger.Reserve("m", 100)
	_ = ledger.Commit(res, Usage{Model: "m", CostNanoUSD: 100})
	if _, err := ledger.Reserve("m", 1); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("the request should be rejected once the monthly cap is reached, result: %v", err)
	}
	clock.advance(20 * 24 * time.Hour)
	res, err := ledger.Reserve("m", 50)
	if err != nil {
		t.Fatalf("the monthly counter should reset in a new month: %v", err)
	}
	_ = ledger.Commit(res, Usage{Model: "m", CostNanoUSD: 50})
	if _, err := ledger.Reserve("m", 1); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("the total cap of 150 should hold across months, result: %v", err)
	}
	snap, _ := ledger.Snapshot()
	if snap.Month != "2027-01" || snap.MonthUsedNanoUSD != 50 || snap.LifetimeUsedNanoUSD != 150 {
		t.Fatalf("expected month 2027-01, monthly 50, total 150; got %+v", snap)
	}
}

func TestLedgerExpiredReservationCountsAsSpend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spend.json")
	clock := newFakeClock()
	ledger := openTestLedger(t, path, BudgetConfig{MonthlyCapNanoUSD: 1000, ReservationTTL: time.Minute}, clock)
	if _, err := ledger.Reserve("m", 300); err != nil {
		t.Fatalf("the reservation should be accepted: %v", err)
	}
	clock.advance(2 * time.Minute)
	reopened := openTestLedger(t, path, BudgetConfig{MonthlyCapNanoUSD: 1000, ReservationTTL: time.Minute}, clock)
	snap, _ := reopened.Snapshot()
	if snap.MonthUsedNanoUSD != 300 || snap.ReservedNanoUSD != 0 {
		t.Fatalf("an orphaned reservation should count as worst-case spending, got %+v", snap)
	}
	if snap.Models["m"].UnreconciledNanoUSD != 300 || snap.Models["m"].UnreconciledRequests != 1 {
		t.Fatalf("unreconciled spending should be tracked separately, got %+v", snap.Models["m"])
	}
}

func TestLedgerWorstCaseCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spend.json")
	ledger := openTestLedger(t, path, BudgetConfig{MonthlyCapNanoUSD: 1000}, newFakeClock())
	res, _ := ledger.Reserve("m", 200)
	if err := ledger.CommitWorstCase(res); err != nil {
		t.Fatalf("worst-case record could not be written: %v", err)
	}
	snap, _ := ledger.Snapshot()
	if snap.MonthUsedNanoUSD != 200 || snap.Models["m"].UnreconciledNanoUSD != 200 {
		t.Fatalf("a call without usage data should be recorded at the reserved amount, got %+v", snap)
	}
}

func TestLedgerRefusesCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spend.json")
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("file could not be written: %v", err)
	}
	if _, err := OpenLedger(path, BudgetConfig{MonthlyCapNanoUSD: 1000}, newFakeClock()); err == nil {
		t.Fatalf("a corrupt ledger should fail instead of being reset")
	}
}

func TestLedgerRejectsInvalidAmounts(t *testing.T) {
	ledger := openTestLedger(t, filepath.Join(t.TempDir(), "spend.json"), BudgetConfig{MonthlyCapNanoUSD: 1000}, newFakeClock())
	if _, err := ledger.Reserve("m", 0); err == nil {
		t.Fatalf("a zero-amount reservation should be rejected")
	}
	if _, err := ledger.Reserve("", 10); err == nil {
		t.Fatalf("a reservation without a model should be rejected")
	}
	if err := ledger.Commit(Reservation{ID: "missing", Model: "m", NanoUSD: 5}, Usage{CostNanoUSD: 5}); err == nil {
		t.Fatalf("reconciliation for an unknown reservation should be rejected")
	}
}
