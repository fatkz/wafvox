package registry_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"wafcore/internal/waf/registry"
	"wafcore/internal/waf/registry/registrytest"
)

func TestPolicyNeverDropsBelowTheFloor(t *testing.T) {
	floor := registry.FloorPolicy()
	cases := []struct {
		name string
		in   registry.Automation
		want registry.Policy
	}{
		{"legacy entry without thresholds", registry.Automation{Enabled: true}, floor},
		{"values below the floor", registry.Automation{Severity: "LOW", WindowSeconds: 900, Threshold: 1, DistinctSignals: 0, TTLSeconds: 5}, registry.Policy{Severity: "HIGH", Window: 120 * time.Second, Threshold: 5, Distinct: 1, TTL: 60 * time.Second}},
		{"stricter values are kept", registry.Automation{Severity: "CRITICAL", WindowSeconds: 30, Threshold: 8, DistinctSignals: 2, TTLSeconds: 1800}, registry.Policy{Severity: "CRITICAL", Window: 30 * time.Second, Threshold: 8, Distinct: 2, TTL: 1800 * time.Second}},
		{"window is not shorter than ten seconds", registry.Automation{WindowSeconds: 1, Threshold: 6}, registry.Policy{Severity: "HIGH", Window: 10 * time.Second, Threshold: 6, Distinct: 1, TTL: 600 * time.Second}},
		{"duration is capped at one hour", registry.Automation{TTLSeconds: 7200}, registry.Policy{Severity: "HIGH", Window: 120 * time.Second, Threshold: 5, Distinct: 1, TTL: 3600 * time.Second}},
		{"distinct signals cannot exceed the threshold", registry.Automation{Threshold: 6, DistinctSignals: 9}, registry.Policy{Severity: "HIGH", Window: 120 * time.Second, Threshold: 6, Distinct: 6, TTL: 600 * time.Second}},
	}
	for _, c := range cases {
		if got := c.in.Policy(); got != c.want {
			t.Fatalf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	if !floor.Floor() || (registry.Automation{Threshold: 6}).Policy().Floor() {
		t.Fatal("floor detection is wrong")
	}
}

func TestEntryRejectsUnknownSeverityAndNegativeThresholds(t *testing.T) {
	for name, change := range map[string]func(*registry.Automation){
		"unknown severity":   func(a *registry.Automation) { a.Severity = "SEVERE" },
		"negative threshold": func(a *registry.Automation) { a.Threshold = -1 },
		"negative window":    func(a *registry.Automation) { a.WindowSeconds = -5 },
		"huge duration":      func(a *registry.Automation) { a.TTLSeconds = 90000 },
	} {
		entry := registrytest.Sample("cf_search")
		change(&entry.Automation)
		if entry.Validate() == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	entry := registrytest.Sample("cf_search")
	entry.Automation.Severity, entry.Automation.Threshold, entry.Automation.WindowSeconds, entry.Automation.DistinctSignals, entry.Automation.TTLSeconds = "CRITICAL", 8, 60, 2, 900
	if err := entry.Validate(); err != nil {
		t.Fatalf("a valid policy was rejected: %v", err)
	}
}

func policyMarks(at time.Time, count int, signal, severity string) []registry.Mark {
	out := make([]registry.Mark, 0, count)
	for i := range count {
		out = append(out, registry.Mark{ID: fmt.Sprintf("%s-%d", signal, i), At: at.Add(-time.Duration(i) * time.Second), Signal: signal, Severity: severity})
	}
	return out
}

func TestPolicyMetCountsWindowSeverityAndDistinctSignals(t *testing.T) {
	now := time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)
	floor := registry.FloorPolicy()
	if floor.Met(policyMarks(now, 4, "xss", "HIGH"), now) || !floor.Met(policyMarks(now, 5, "xss", "HIGH"), now) {
		t.Fatal("the floor policy must be met by exactly five refusals")
	}
	strict := registry.Automation{Threshold: 8, WindowSeconds: 60}.Policy()
	if strict.Met(policyMarks(now, 7, "xss", "HIGH"), now) || !strict.Met(policyMarks(now, 8, "xss", "HIGH"), now) {
		t.Fatal("a stricter threshold must wait for its own count")
	}
	old := policyMarks(now.Add(-61*time.Second), 8, "xss", "HIGH")
	if strict.Met(old, now) {
		t.Fatal("refusals outside the window were counted")
	}
	two := registry.Automation{Threshold: 6, DistinctSignals: 2}.Policy()
	if two.Met(policyMarks(now, 6, "xss", "HIGH"), now) || !two.Met(append(policyMarks(now, 5, "xss", "HIGH"), policyMarks(now, 1, "sqli", "HIGH")...), now) {
		t.Fatal("distinct signal requirement is not applied")
	}
	critical := registry.Automation{Severity: "CRITICAL"}.Policy()
	if critical.Met(policyMarks(now, 9, "xss", "HIGH"), now) || !critical.Met(policyMarks(now, 5, "rce", "CRITICAL"), now) {
		t.Fatal("severity requirement is not applied")
	}
	if floor.Met(policyMarks(now.Add(time.Minute), 5, "xss", "HIGH"), now) {
		t.Fatal("refusals from the future were counted")
	}
}

func TestMemoryTrackKeepsOneWindowPerSubjectAndScope(t *testing.T) {
	store := registry.NewMemoryStore()
	ctx := context.Background()
	now := time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)
	var marks []registry.Mark
	var err error
	for i := range 6 {
		at := now.Add(time.Duration(i) * 30 * time.Second)
		marks, err = store.Track(ctx, "demo", "test", "shop\nGET\n/search\n203.0.113.25", registry.Mark{ID: fmt.Sprintf("evt-%d", i), At: at, Signal: "xss", Severity: "HIGH"}, at)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(marks) != 4 || marks[0].ID != "evt-2" || marks[3].ID != "evt-5" {
		t.Fatalf("only the last 120 seconds must be kept in order: %+v", marks)
	}
	last := now.Add(150 * time.Second)
	again, err := store.Track(ctx, "demo", "test", "shop\nGET\n/search\n203.0.113.25", registry.Mark{ID: "evt-5", At: last, Signal: "xss", Severity: "HIGH"}, last)
	if err != nil || len(again) != 4 {
		t.Fatalf("a repeated refusal was counted twice: %+v %v", again, err)
	}
	for _, other := range [][3]string{{"demo", "test", "shop\nGET\n/search\n203.0.113.26"}, {"other", "test", "shop\nGET\n/search\n203.0.113.25"}, {"demo", "live", "shop\nGET\n/search\n203.0.113.25"}} {
		seen, err := store.Track(ctx, other[0], other[1], other[2], registry.Mark{ID: "evt-x", At: last, Signal: "xss", Severity: "HIGH"}, last)
		if err != nil || len(seen) != 1 {
			t.Fatalf("another subject or scope shared the window: %+v %v", seen, err)
		}
	}
	if _, err := store.Track(ctx, "demo", "test", "", registry.Mark{ID: "evt-y", At: last}, last); err == nil {
		t.Fatal("an empty subject was accepted")
	}
	if _, err := store.Track(ctx, "demo", "test", "subject", registry.Mark{ID: "evt\nz", At: last}, last); err == nil {
		t.Fatal("a mark with a line break was accepted")
	}
}
