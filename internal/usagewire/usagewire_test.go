package usagewire

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func cells(counts ...uint64) []uint64 {
	out := make([]uint64, LatencyCells)
	copy(out, counts)
	return out
}

func valid() Minute {
	search := Counts{Allowed: 7, Observed: 1, BlockedValidation: 2, BlockedSecurity: 1, Forwarded: 8, OriginFailed: 1}
	orders := Counts{Allowed: 3, BlockedRestriction: 1, Unavailable: 1, Forwarded: 3, ResponseHeld: 1, Deferred: 2}
	return Minute{
		Epoch: "ep_01KCA0010025ABCDEFGHJKMNPQ", Seq: 4, Minute: time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC), PolicyVersion: "rev-7",
		Totals: search.Add(orders), Decisions: 2,
		Routes:   []Route{{RouteID: "search-v1", Counts: search}, {RouteID: "orders-create-v1", Counts: orders}},
		Engine:   Histogram{Layout: LatencyLayout, Cells: cells(10, 6), SumNS: 400_000},
		Total:    Histogram{Layout: LatencyLayout, Cells: cells(0, 0, 9, 7), SumNS: 9_000_000},
		Upstream: Histogram{Layout: LatencyLayout, Cells: cells(0, 0, 0, 11), SumNS: 7_000_000},
		Dropped:  Dropped{Events: 1},
	}
}

func TestAValidMinuteIsAcceptedAndRoundTrips(t *testing.T) {
	minute := valid()
	if err := minute.Validate(); err != nil {
		t.Fatalf("a consistent minute was refused: %v", err)
	}
	if minute.Totals.Requests() != 16 || minute.Totals.Blocked() != 4 || minute.Totals.OriginAttempts() != 13 {
		t.Fatalf("requests %d blocked %d origin attempts %d", minute.Totals.Requests(), minute.Totals.Blocked(), minute.Totals.OriginAttempts())
	}
	data, err := json.Marshal(Batch{Minutes: []Minute{minute}})
	if err != nil {
		t.Fatal(err)
	}
	var back Batch
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Validate(); err != nil {
		t.Fatalf("a decoded batch was refused: %v", err)
	}
	for _, private := range []string{"client", "address", "session", "cookie", "host", "query", "value"} {
		if strings.Contains(string(data), private) {
			t.Fatalf("a usage record must carry counts only, found %q in %s", private, data)
		}
	}
}

func TestInconsistentMinutesAreRefused(t *testing.T) {
	cases := map[string]func(m *Minute){
		"no epoch":                     func(m *Minute) { m.Epoch = "" },
		"zero sequence":                func(m *Minute) { m.Seq = 0 },
		"not on a minute boundary":     func(m *Minute) { m.Minute = m.Minute.Add(7 * time.Second) },
		"totals differ from routes":    func(m *Minute) { m.Totals.Allowed++ },
		"more forwarded than allowed":  func(m *Minute) { m.Routes[0].Forwarded, m.Totals.Forwarded = 99, 102 },
		"failures exceed forwarded":    func(m *Minute) { m.Routes[0].OriginFailed, m.Totals.OriginFailed = 9, 9 },
		"route listed twice":           func(m *Minute) { m.Routes[1].RouteID = m.Routes[0].RouteID },
		"route name with a path":       func(m *Minute) { m.Routes[0].RouteID = "/search?q=1" },
		"empty route entry":            func(m *Minute) { m.Routes = append(m.Routes, Route{RouteID: "idle-v1"}) },
		"histogram with wrong layout":  func(m *Minute) { m.Engine.Layout = "other" },
		"histogram with missing cells": func(m *Minute) { m.Total.Cells = m.Total.Cells[:5] },
		"total histogram disagrees":    func(m *Minute) { m.Total.Cells[0]++ },
		"upstream histogram disagrees": func(m *Minute) { m.Upstream.Cells[0]++ },
		"nothing happened":             func(m *Minute) { *m = Minute{Epoch: m.Epoch, Seq: m.Seq, Minute: m.Minute} },
	}
	for name, change := range cases {
		minute := valid()
		change(&minute)
		if err := minute.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	many := valid()
	many.Routes = nil
	many.Totals = Counts{}
	for i := 0; i <= MaxRoutes; i++ {
		many.Routes = append(many.Routes, Route{RouteID: "r" + strings.Repeat("x", i%40) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)), Counts: Counts{Allowed: 1}})
		many.Totals.Allowed++
	}
	many.Total, many.Upstream = Histogram{}, Histogram{}
	if err := many.Validate(); err == nil {
		t.Error("a minute with too many routes was accepted")
	}
}

func TestBatchLimitsAndDuplicates(t *testing.T) {
	if err := (Batch{}).Validate(); err == nil {
		t.Error("an empty batch was accepted")
	}
	twice := Batch{Minutes: []Minute{valid(), valid()}}
	if err := twice.Validate(); err == nil {
		t.Error("the same sequence number twice in one batch was accepted")
	}
	var long Batch
	for i := 0; i <= MaxBatch; i++ {
		minute := valid()
		minute.Seq = uint64(i + 1)
		long.Minutes = append(long.Minutes, minute)
	}
	if err := long.Validate(); err == nil {
		t.Error("a batch above the limit was accepted")
	}
	long.Minutes = long.Minutes[:MaxBatch]
	if err := long.Validate(); err != nil {
		t.Errorf("a batch at the limit was refused: %v", err)
	}
}

func TestFreshnessWindow(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	minute := valid()
	for offset, want := range map[time.Duration]bool{0: true, -MaxAge: true, -MaxAge - time.Minute: false, MaxFuture: true, MaxFuture + time.Minute: false} {
		minute.Minute = now.Add(offset).Truncate(time.Minute)
		if got := minute.Fresh(now); got != want {
			t.Errorf("offset %s: fresh = %v, want %v", offset, got, want)
		}
	}
}
