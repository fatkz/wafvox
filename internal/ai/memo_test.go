package ai

import (
	"context"
	"testing"
	"time"
)

type countingClassifier struct {
	calls int
}

func (c *countingClassifier) Classify(ctx context.Context, req ClassifyRequest) (Classification, error) {
	c.calls++
	return Classification{Scores: map[string]float64{QuestionContradictsUse: 0.25}, Usage: Usage{Model: "m", InputTokens: 100, CostNanoUSD: 400}}, nil
}

func memoRequest(t *testing.T, value string, policy string) ClassifyRequest {
	t.Helper()
	masker, err := NewMasker(MaskConfig{AllowedFields: []string{"q"}, MaxRunes: 100})
	if err != nil {
		t.Fatalf("masker could not be built: %v", err)
	}
	masked, err := masker.Mask("q", value)
	if err != nil {
		t.Fatalf("masking failed: %v", err)
	}
	return ClassifyRequest{Endpoint: EndpointContext{PolicyID: policy, Purpose: policy}, Field: FieldContext{Name: "q"}, Value: masked, Questions: DefaultQuestions()}
}

func TestMemoClassifierReusesIdenticalMaskedInput(t *testing.T) {
	inner := &countingClassifier{}
	clock := newFakeClock()
	memo := NewMemoClassifier(inner, MemoConfig{Capacity: 2, TTL: time.Minute}, clock)
	first, err := memo.Classify(context.Background(), memoRequest(t, "red shoes", "search"))
	if err != nil {
		t.Fatalf("the first call should succeed: %v", err)
	}
	second, _ := memo.Classify(context.Background(), memoRequest(t, "red shoes", "search"))
	if inner.calls != 1 {
		t.Fatalf("the same masked input should not reach the provider a second time, %d calls were made", inner.calls)
	}
	if first.Usage.FromMemo || !second.Usage.FromMemo || second.Usage.CostNanoUSD != 0 || second.Usage.InputTokens != 0 {
		t.Fatalf("a memoised result should be free and flagged, got %+v", second.Usage)
	}
	if second.Scores[QuestionContradictsUse] != 0.25 {
		t.Fatalf("the memoised score should be identical, got %v", second.Scores)
	}
	second.Scores[QuestionContradictsUse] = 0.99
	third, _ := memo.Classify(context.Background(), memoRequest(t, "red shoes", "search"))
	if third.Scores[QuestionContradictsUse] != 0.25 {
		t.Fatalf("a caller's mutation should not corrupt the memo, got %v", third.Scores)
	}
}

func TestMemoClassifierSeparatesPolicyAndExpires(t *testing.T) {
	inner := &countingClassifier{}
	clock := newFakeClock()
	memo := NewMemoClassifier(inner, MemoConfig{Capacity: 2, TTL: time.Minute}, clock)
	_, _ = memo.Classify(context.Background(), memoRequest(t, "select", "search"))
	_, _ = memo.Classify(context.Background(), memoRequest(t, "select", "code"))
	if inner.calls != 2 {
		t.Fatalf("the same value under a different policy should be evaluated separately, %d calls were made", inner.calls)
	}
	clock.advance(2 * time.Minute)
	_, _ = memo.Classify(context.Background(), memoRequest(t, "select", "search"))
	if inner.calls != 3 {
		t.Fatalf("an expired entry should be asked again, %d calls were made", inner.calls)
	}
	_, _ = memo.Classify(context.Background(), memoRequest(t, "one", "search"))
	_, _ = memo.Classify(context.Background(), memoRequest(t, "two", "search"))
	_, _ = memo.Classify(context.Background(), memoRequest(t, "select", "search"))
	if inner.calls != 6 {
		t.Fatalf("the oldest entry should be evicted at capacity 2, %d calls were made", inner.calls)
	}
}
