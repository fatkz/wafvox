package main

import (
	"context"
	"strings"
	"testing"
)

type fakeJudge struct{}

func (fakeJudge) Name() string {
	return "fake"
}

func (fakeJudge) Judge(ctx context.Context, policy Policy, sample Sample) (LocalVerdict, error) {
	return LocalVerdict{Violation: strings.Contains(sample.Value, "<")}, nil
}

func TestCompareLocalPendingIsNotRun(t *testing.T) {
	samples := []Sample{{ID: "a", Policy: "p", Label: labelViolation, Value: "<x>"}}
	policies := map[string]Policy{"p": {ID: "p"}}
	only, combined := compareLocal(context.Background(), pendingLocalJudge{}, policies, samples, map[string]float64{"a": 0.9}, 0.5)
	if only.Status != "NOT_RUN" || combined.Status != "NOT_RUN" || only.Confusion != nil || combined.Confusion != nil || only.Reason == "" {
		t.Fatalf("an unwired local engine should return NOT_RUN without producing numbers, got %+v %+v", only, combined)
	}
}

func TestCompareLocalCombinesVerdicts(t *testing.T) {
	samples := []Sample{
		{ID: "a", Policy: "p", Label: labelViolation, Value: "<script>"},
		{ID: "b", Policy: "p", Label: labelViolation, Value: "' OR 1=1"},
		{ID: "c", Policy: "p", Label: labelOK, Value: "shoes"},
		{ID: "d", Policy: "p", Label: labelOK, Value: "a < b"},
	}
	policies := map[string]Policy{"p": {ID: "p"}}
	scores := map[string]float64{"a": 0.1, "b": 0.9, "c": 0.2, "d": 0.1}
	only, combined := compareLocal(context.Background(), fakeJudge{}, policies, samples, scores, 0.5)
	if only.Status != "RUN" || *only.Confusion != (Confusion{TP: 1, FP: 1, TN: 1, FN: 1}) {
		t.Fatalf("local rules alone should give TP1 FP1 TN1 FN1, got %+v", only.Confusion)
	}
	if *combined.Confusion != (Confusion{TP: 2, FP: 1, TN: 1, FN: 0}) {
		t.Fatalf("the local rejection should be kept and AI should only add extra flags, got %+v", combined.Confusion)
	}
}
