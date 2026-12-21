package main

import (
	"math"
	"testing"
)

func near(a, b float64) bool {
	return math.Abs(a-b) < 1e-9
}

func TestSummarizePercentiles(t *testing.T) {
	var values []float64
	for i := 100; i >= 1; i-- {
		values = append(values, float64(i))
	}
	got := summarize(values)
	if got.N != 100 || got.Min != 1 || got.Max != 100 || !near(got.Avg, 50.5) {
		t.Fatalf("the summary should be min 1, max 100, mean 50.5; got %+v", got)
	}
	if got.P50 != 50 || got.P90 != 90 || got.P95 != 95 || got.P99 != 99 {
		t.Fatalf("percentiles should be 50/90/95/99, got %+v", got)
	}
	if empty := summarize(nil); empty.N != 0 || empty.Max != 0 {
		t.Fatalf("an empty slice should give a zero summary, got %+v", empty)
	}
	if single := summarize([]float64{7}); single.P99 != 7 || single.P50 != 7 {
		t.Fatalf("a single-value slice should give that value, got %+v", single)
	}
}

func TestConfusionMetrics(t *testing.T) {
	items := []scored{
		{0.9, true}, {0.8, true}, {0.7, true}, {0.2, true},
		{0.6, false}, {0.1, false}, {0.1, false}, {0.3, false}, {0.4, false}, {0.05, false},
	}
	c := confusion(items, 0.5)
	if c != (Confusion{TP: 3, FP: 1, TN: 5, FN: 1}) {
		t.Fatalf("the confusion matrix should be TP3 FP1 TN5 FN1, got %+v", c)
	}
	if !near(c.Precision(), 0.75) || !near(c.Recall(), 0.75) || !near(c.F1(), 0.75) || !near(c.FPR(), 1.0/6) || !near(c.FNR(), 0.25) {
		t.Fatalf("precision, recall, F1, FPR and FNR are not at the expected values: %v %v %v %v %v", c.Precision(), c.Recall(), c.F1(), c.FPR(), c.FNR())
	}
	zero := Confusion{}
	if zero.Precision() != 0 || zero.Recall() != 0 || zero.F1() != 0 || zero.FPR() != 0 || zero.FNR() != 0 {
		t.Fatalf("an empty matrix should not divide by zero")
	}
}

func TestAUCAndThreshold(t *testing.T) {
	separable := []scored{{0.9, true}, {0.8, true}, {0.3, false}, {0.1, false}}
	if !near(auc(separable), 1) {
		t.Fatalf("AUC should be 1 for separable scores, got %v", auc(separable))
	}
	ties := []scored{{0.5, true}, {0.5, false}, {0.5, true}, {0.5, false}}
	if !near(auc(ties), 0.5) {
		t.Fatalf("AUC should be 0.5 for tied scores, got %v", auc(ties))
	}
	inverted := []scored{{0.1, true}, {0.9, false}}
	if !near(auc(inverted), 0) {
		t.Fatalf("AUC should be 0 for inverted scores, got %v", auc(inverted))
	}
	threshold := bestThreshold(separable)
	if threshold <= 0.3 || threshold > 0.8 {
		t.Fatalf("the best threshold should be between 0.3 and 0.8, got %v", threshold)
	}
	if c := confusion(separable, threshold); c.F1() != 1 {
		t.Fatalf("the chosen threshold should give F1=1, got %+v", c)
	}
}

func TestParseUSDAndPlan(t *testing.T) {
	cases := map[string]int64{"0.90": 900_000_000, "1": 1_000_000_000, "0": 0, "0.000001": 1000, "0.5": 500_000_000}
	for text, want := range cases {
		got, err := parseUSD(text)
		if err != nil || got != want {
			t.Fatalf("for %s expected %d nano USD, got %d and %v", text, want, got, err)
		}
	}
	for _, bad := range []string{"", "-1", "abc", "1.0000000001", "1e3", "2000"} {
		if _, err := parseUSD(bad); err == nil {
			t.Fatalf("amount %q should be rejected", bad)
		}
	}
	if err := checkPlan(1000, 1001); err == nil {
		t.Fatalf("a plan over the remaining budget should be rejected")
	}
	if err := checkPlan(1000, 1000); err != nil {
		t.Fatalf("a plan within the budget should be accepted: %v", err)
	}
}
