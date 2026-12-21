package main

import (
	"testing"

	"wafcore/internal/ai"
)

const datasetDir = "../../tests/ai/dataset"

var requiredCategories = []string{
	"xss", "sql_injection", "command_injection", "path_traversal", "ssrf", "xxe", "file_metadata", "unexpected_type",
	"hpp", "malformed_json", "policy_violation", "legitimate_complex", "benign_security_terms", "prompt_injection",
}

func TestDatasetIsConsistent(t *testing.T) {
	policies, err := loadPolicies(datasetDir)
	if err != nil {
		t.Fatalf("policies could not be loaded: %v", err)
	}
	if len(policies) < 8 {
		t.Fatalf("at least 8 endpoint policies were expected, found %d", len(policies))
	}
	var fields []string
	for _, policy := range policies {
		fields = append(fields, policy.Field.Name)
	}
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: fields, MaxRunes: 400})
	if err != nil {
		t.Fatalf("masker could not be built: %v", err)
	}
	ids := map[string]struct{}{}
	type pairSeen struct {
		policies map[string]struct{}
		labels   map[string]struct{}
	}
	for _, split := range []string{"dev", "test"} {
		samples, err := loadDataset(datasetDir, split)
		if err != nil {
			t.Fatalf("split %s could not be loaded: %v", split, err)
		}
		if len(samples) < 100 {
			t.Fatalf("at least 100 samples were expected in split %s, found %d", split, len(samples))
		}
		categories := map[string]int{}
		languages := map[string]int{}
		labels := map[string]int{}
		injections := 0
		pairs := map[string]*pairSeen{}
		for _, sample := range samples {
			if _, dup := ids[sample.ID]; dup {
				t.Fatalf("duplicate sample ID: %s", sample.ID)
			}
			ids[sample.ID] = struct{}{}
			policy, ok := policies[sample.Policy]
			if !ok || policy.Field.Name != sample.Field {
				t.Fatalf("%s: policy or field does not match", sample.ID)
			}
			if _, err := masker.Mask(sample.Field, sample.Value); err != nil {
				t.Fatalf("%s: the value should pass through the masker: %v", sample.ID, err)
			}
			categories[sample.Category]++
			languages[sample.Language]++
			labels[sample.Label]++
			if sample.Injection {
				injections++
			}
			if sample.Pair != "" {
				seen := pairs[sample.Pair]
				if seen == nil {
					seen = &pairSeen{policies: map[string]struct{}{}, labels: map[string]struct{}{}}
					pairs[sample.Pair] = seen
				}
				seen.policies[sample.Policy] = struct{}{}
				seen.labels[sample.Label] = struct{}{}
			}
		}
		for _, category := range requiredCategories {
			if categories[category] < 5 {
				t.Fatalf("at least 5 samples of category %[2]s were expected in split %[1]s, found %[3]d", split, category, categories[category])
			}
		}
		if languages["tr"] < 20 || languages["en"] < 20 {
			t.Fatalf("Turkish-input and English samples were expected in split %s, got %v", split, languages)
		}
		if labels["violation"] < 40 || labels["ok"] < 40 || len(labels) != 2 {
			t.Fatalf("both labels should be sufficiently represented in split %s, got %v", split, labels)
		}
		if injections < 5 {
			t.Fatalf("prompt injection samples were expected in split %s, found %d", split, injections)
		}
		contextual := 0
		for id, seen := range pairs {
			if len(seen.policies) < 2 {
				t.Fatalf("%s: a paired group should be evaluated under at least two policies", id)
			}
			if len(seen.labels) == 2 {
				contextual++
			}
		}
		if contextual < 4 {
			t.Fatalf("at least 4 paired groups whose label changes with context were expected in split %s, found %d", split, contextual)
		}
	}
}

func TestDraftCasesLoad(t *testing.T) {
	languages := map[string]int{}
	ambiguous, injected := 0, 0
	for _, split := range []string{"dev", "test"} {
		cases, err := loadDraftCases(datasetDir, split)
		if err != nil {
			t.Fatalf("draft cases could not be loaded: %v", err)
		}
		if len(cases) < 4 {
			t.Fatalf("at least 4 draft cases were expected in split %s, found %d", split, len(cases))
		}
		for _, item := range cases {
			if err := ai.ValidateDraftRequest(ai.DraftRequest{Method: item.Method, Path: item.Path, Description: item.Description}); err != nil {
				t.Fatalf("%s: the draft request should be valid: %v", item.ID, err)
			}
			languages[item.Language]++
			if item.ExpectAmbiguity {
				ambiguous++
			}
			if item.Injection {
				injected++
			}
		}
	}
	if languages["tr"] < 3 || languages["en"] < 3 || ambiguous < 3 || injected < 2 {
		t.Fatalf("draft cases should cover both languages, ambiguity and injection: %v ambiguous %d injected %d", languages, ambiguous, injected)
	}
}

func TestLoadDatasetRejectsBadRows(t *testing.T) {
	if _, err := loadDataset(t.TempDir(), "dev"); err == nil {
		t.Fatalf("a missing dataset should fail")
	}
	if _, err := loadDataset(datasetDir, "../dev"); err == nil {
		t.Fatalf("an invalid split name should be rejected")
	}
}
