package local

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"wafcore/internal/ai"
)

var (
	_ ai.Drafter    = (*Provider)(nil)
	_ ai.Classifier = (*Provider)(nil)
)

func mask(t *testing.T, field, value string) ai.Masked {
	t.Helper()
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{field}, MaxRunes: 200})
	if err != nil {
		t.Fatalf("masker could not be built: %v", err)
	}
	masked, err := masker.Mask(field, value)
	if err != nil {
		t.Fatalf("masking failed: %v", err)
	}
	return masked
}

type turkishInputs struct {
	DraftDescription string `json:"draft_description"`
	VagueDescription string `json:"vague_description"`
}

func loadTurkishInputs(t *testing.T) turkishInputs {
	t.Helper()
	raw, err := os.ReadFile("testdata/turkish_inputs.json")
	if err != nil {
		t.Fatalf("turkish inputs could not be read: %v", err)
	}
	var inputs turkishInputs
	if err := json.Unmarshal(raw, &inputs); err != nil {
		t.Fatalf("turkish inputs could not be decoded: %v", err)
	}
	if inputs.DraftDescription == "" || inputs.VagueDescription == "" {
		t.Fatalf("turkish inputs should not be empty: %+v", inputs)
	}
	return inputs
}

func TestDraftExtractsDescribedParameters(t *testing.T) {
	descriptions := []string{
		"`q` is a required string, 1-80 characters. `page` is an optional integer between 1 and 500. `sort` optional string.",
		loadTurkishInputs(t).DraftDescription,
	}
	for _, description := range descriptions {
		assertDraftExtraction(t, description)
	}
}

func assertDraftExtraction(t *testing.T, description string) {
	t.Helper()
	provider := New()
	req := ai.DraftRequest{Method: "GET", Path: "/search", Description: description}
	first, err := provider.Draft(context.Background(), req)
	if err != nil {
		t.Fatalf("local draft could not be produced: %v", err)
	}
	second, _ := provider.Draft(context.Background(), req)
	if !reflect.DeepEqual(first.Draft, second.Draft) {
		t.Fatalf("the local provider should produce the same draft for the same input")
	}
	if err := first.Draft.Validate(); err != nil {
		t.Fatalf("the local draft should pass schema validation: %v", err)
	}
	if len(first.Draft.Parameters) != 3 {
		t.Fatalf("3 parameters were expected, found %d: %+v", len(first.Draft.Parameters), first.Draft.Parameters)
	}
	q, page := first.Draft.Parameters[0], first.Draft.Parameters[1]
	if q.Name != "q" || q.Type != ai.TypeString || !q.Required || q.Location != ai.LocationQuery || q.MinLength == nil || *q.MinLength != 1 || q.MaxLength == nil || *q.MaxLength != 80 {
		t.Fatalf("parameter q should be a required string of 1-80, got %+v", q)
	}
	if page.Name != "page" || page.Type != ai.TypeInteger || page.Required || page.MinNumber == nil || *page.MinNumber != 1 || page.MaxNumber == nil || *page.MaxNumber != 500 {
		t.Fatalf("parameter page should be an optional integer of 1-500, got %+v", page)
	}
	if first.Usage.Provider != "local" || first.Usage.CostNanoUSD != 0 || first.Usage.InputTokens != 0 {
		t.Fatalf("the local provider should not report spending, got %+v", first.Usage)
	}
}

func TestDraftReportsAmbiguityWhenNothingParses(t *testing.T) {
	for _, description := range []string{"The user sends some things.", loadTurkishInputs(t).VagueDescription} {
		assertAmbiguityReported(t, description)
	}
}

func assertAmbiguityReported(t *testing.T, description string) {
	t.Helper()
	result, err := New().Draft(context.Background(), ai.DraftRequest{Method: "POST", Path: "/x", Description: description})
	if err != nil {
		t.Fatalf("local draft could not be produced: %v", err)
	}
	if len(result.Draft.Parameters) != 0 || len(result.Draft.Ambiguities) == 0 {
		t.Fatalf("an unparseable description should be reported as an ambiguity, got %+v", result.Draft)
	}
	if err := result.Draft.Validate(); err != nil {
		t.Fatalf("an empty draft should also be valid: %v", err)
	}
}

func classify(t *testing.T, field ai.FieldContext, value string) float64 {
	t.Helper()
	result, err := New().Classify(context.Background(), ai.ClassifyRequest{
		Endpoint:  ai.EndpointContext{PolicyID: "p", Method: "GET", Path: "/search", Purpose: "product search"},
		Field:     field,
		Value:     mask(t, field.Name, value),
		Questions: ai.DefaultQuestions(),
	})
	if err != nil {
		t.Fatalf("local classification failed: %v", err)
	}
	if len(result.Scores) != 1 {
		t.Fatalf("only the requested questions should be scored, got %v", result.Scores)
	}
	score, ok := result.Scores[ai.QuestionContradictsUse]
	if !ok || score < 0 || score > 1 {
		t.Fatalf("the score should be in the 0-1 range, got %v", result.Scores)
	}
	if result.Usage.CostNanoUSD != 0 || result.Usage.Provider != "local" {
		t.Fatalf("the local provider should not report spending, got %+v", result.Usage)
	}
	return score
}

func TestClassifyIsDeterministicAndContextual(t *testing.T) {
	text := ai.FieldContext{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString}
	number := ai.FieldContext{Name: "page", Location: ai.LocationQuery, Type: ai.TypeInteger}
	if score := classify(t, text, "red running shoes"); score >= 0.5 {
		t.Fatalf("a benign search should score low, score %v", score)
	}
	if score := classify(t, text, "<script>alert(1)</script>"); score <= 0.5 {
		t.Fatalf("a script tag should score high, score %v", score)
	}
	if score := classify(t, number, "abc"); score <= 0.5 {
		t.Fatalf("text in an integer field should score high, score %v", score)
	}
	if score := classify(t, number, "42"); score >= 0.5 {
		t.Fatalf("a number in an integer field should score low, score %v", score)
	}
	if classify(t, text, "' OR 1=1 --") != classify(t, text, "' OR 1=1 --") {
		t.Fatalf("the same input should get the same score")
	}
}

func TestClassifyRejectsInvalidRequests(t *testing.T) {
	provider := New()
	if _, err := provider.Classify(context.Background(), ai.ClassifyRequest{Field: ai.FieldContext{Name: "q"}, Questions: ai.DefaultQuestions()}); err == nil {
		t.Fatalf("an unmasked value should be rejected")
	}
	if _, err := provider.Classify(context.Background(), ai.ClassifyRequest{Field: ai.FieldContext{Name: "q"}, Value: mask(t, "q", "a")}); err == nil {
		t.Fatalf("a request without questions should be rejected")
	}
}
