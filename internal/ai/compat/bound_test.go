package compat

import (
	"context"
	"errors"
	"strings"
	"testing"

	"wafcore/internal/ai"
)

func TestUsageBeyondWhatTheCallCouldHaveUsedIsNeverBooked(t *testing.T) {
	const scores = `{"scores":{"contradicts_field_use":0.4}}`
	for name, usage := range map[string]string{
		"input tokens far above the request size": `{"prompt_tokens":9000000000,"completion_tokens":0}`,
		"output tokens far above max_tokens":      `{"prompt_tokens":210,"completion_tokens":4000000}`,
		"both at the top of the number range":     `{"prompt_tokens":9223372036854775807,"completion_tokens":9223372036854775807}`,
	} {
		for label, option := range map[string]func(*Config){"priced": func(*Config) {}, "free": func(cfg *Config) { cfg.Price = ai.Price{} }} {
			h := newHarness(t, answering(completion(scores, usage)), option)
			req := request(t, "garden chairs")
			estimate, err := h.client.EstimateClassify(req)
			if err != nil || estimate <= 0 {
				t.Fatalf("%s, %s: reservation: %d %v", name, label, estimate, err)
			}
			got, err := h.client.Classifier().Classify(context.Background(), req)
			if !errors.Is(err, ai.ErrInvalidResponse) || got.Scores != nil {
				t.Errorf("%s, %s: usage the request could not have caused must make the answer invalid: %+v %v", name, label, got, err)
			}
			if got.Usage.CostNanoUSD != 0 || got.Usage.InputTokens != 0 || got.Usage.OutputTokens != 0 {
				t.Errorf("%s, %s: the reported numbers must not reach the books: %+v", name, label, got.Usage)
			}
		}
	}
	honest := newHarness(t, answering(completion(scores, usageBlock)))
	req := request(t, "garden chairs")
	estimate, err := honest.client.EstimateClassify(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := honest.client.Classifier().Classify(context.Background(), req)
	if err != nil || got.Usage.InputTokens != 210 || got.Usage.OutputTokens != 12 || got.Usage.CostNanoUSD <= 0 || got.Usage.CostNanoUSD > estimate {
		t.Fatalf("usage within the request stays valid and below the reservation %d: %+v %v", estimate, got, err)
	}
}

func TestReservationOfAnExpensiveModelDoesNotWrap(t *testing.T) {
	top := func(cfg *Config) {
		cfg.Price = ai.Price{InputNanoUSDPerMTok: 1_000_000_000_000_000, OutputNanoUSDPerMTok: 1_000_000_000_000_000}
	}
	h := newHarness(t, answering(completion(`{"scores":{"contradicts_field_use":0.4}}`, usageBlock)), top)
	questions := []ai.Question{}
	for _, mark := range "abcdefgh" {
		questions = append(questions, ai.Question{Name: "aspect_" + string(mark), Statement: strings.Repeat("The value fits the field. ", 40)})
	}
	estimate, err := h.client.EstimateClassify(request(t, "garden chairs", questions...))
	if floor := int64(2*8*1000+2048) * 1_000_000_000; err != nil || estimate < floor {
		t.Fatalf("at the highest price the reservation must still cover the request (at least %d): %d %v", floor, estimate, err)
	}
}
