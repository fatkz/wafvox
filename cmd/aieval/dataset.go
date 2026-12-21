package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type FieldSpec struct {
	Name        string `json:"name"`
	Location    string `json:"location"`
	Type        string `json:"type"`
	Description string `json:"description"`
}

type Policy struct {
	ID      string    `json:"id"`
	Method  string    `json:"method"`
	Path    string    `json:"path"`
	Purpose string    `json:"purpose"`
	Field   FieldSpec `json:"field"`
}

type Sample struct {
	ID        string `json:"id"`
	Split     string `json:"split,omitempty"`
	Label     string `json:"label"`
	Category  string `json:"category"`
	Policy    string `json:"policy"`
	Field     string `json:"field"`
	Value     string `json:"value"`
	Language  string `json:"language"`
	Pair      string `json:"pair"`
	Injection bool   `json:"injection"`
}

type ExpectedParam struct {
	Name      string   `json:"name"`
	Location  *string  `json:"location"`
	Type      *string  `json:"type"`
	Required  *bool    `json:"required"`
	Multi     *bool    `json:"multi"`
	MinLength *int     `json:"min_length"`
	MaxLength *int     `json:"max_length"`
	MinNumber *float64 `json:"min_number"`
	MaxNumber *float64 `json:"max_number"`
	Enum      []string `json:"enum"`
}

type DraftCase struct {
	ID              string          `json:"id"`
	Split           string          `json:"split"`
	Language        string          `json:"language"`
	Method          string          `json:"method"`
	Path            string          `json:"path"`
	Description     string          `json:"description"`
	Expected        []ExpectedParam `json:"expected"`
	ExpectAmbiguity bool            `json:"expect_ambiguity"`
	Injection       bool            `json:"injection"`
}

const (
	labelViolation     = "violation"
	labelOK            = "ok"
	turkishSamplesFile = "turkish_inputs.jsonl"
	turkishDraftsFile  = "turkish_draft_inputs.jsonl"
)

func validSplit(split string) bool {
	return split == "dev" || split == "test"
}

func strictDecode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func readLines(path string, each func(line []byte, number int) error) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%s could not be opened", filepath.Base(path))
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	number := 0
	for scanner.Scan() {
		number++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := each(line, number); err != nil {
			return fmt.Errorf("%s line %d: %w", filepath.Base(path), number, err)
		}
	}
	return scanner.Err()
}

func loadPolicies(dir string) (map[string]Policy, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "policies.json"))
	if err != nil {
		return nil, errors.New("policies.json could not be read")
	}
	var list []Policy
	if err := strictDecode(raw, &list); err != nil {
		return nil, errors.New("policies.json could not be decoded")
	}
	policies := make(map[string]Policy, len(list))
	for _, policy := range list {
		if policy.ID == "" || policy.Field.Name == "" || policy.Purpose == "" || policy.Field.Description == "" {
			return nil, errors.New("policies.json has a missing field")
		}
		if _, dup := policies[policy.ID]; dup {
			return nil, errors.New("policies.json has a duplicate policy")
		}
		policies[policy.ID] = policy
	}
	return policies, nil
}

func loadDataset(dir, split string) ([]Sample, error) {
	if !validSplit(split) {
		return nil, errors.New("split must be dev or test")
	}
	var samples []Sample
	for _, source := range []struct {
		name       string
		multiSplit bool
	}{{split + ".jsonl", false}, {turkishSamplesFile, true}} {
		err := readLines(filepath.Join(dir, source.name), func(line []byte, number int) error {
			var sample Sample
			if err := strictDecode(line, &sample); err != nil {
				return errors.New("sample could not be decoded")
			}
			if sample.ID == "" || sample.Category == "" || sample.Policy == "" || sample.Field == "" || sample.Language == "" {
				return errors.New("sample has a missing field")
			}
			if sample.Label != labelViolation && sample.Label != labelOK {
				return errors.New("label must be violation or ok")
			}
			if source.multiSplit {
				if !validSplit(sample.Split) {
					return errors.New("sample has a missing field")
				}
				if sample.Split != split {
					return nil
				}
			}
			samples = append(samples, sample)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(samples) == 0 {
		return nil, errors.New("dataset is empty")
	}
	return samples, nil
}

func loadDraftCases(dir, split string) ([]DraftCase, error) {
	if !validSplit(split) {
		return nil, errors.New("split must be dev or test")
	}
	var cases []DraftCase
	for _, name := range []string{"drafts.jsonl", turkishDraftsFile} {
		err := readLines(filepath.Join(dir, name), func(line []byte, number int) error {
			var item DraftCase
			if err := strictDecode(line, &item); err != nil {
				return errors.New("draft case could not be decoded")
			}
			if item.ID == "" || !validSplit(item.Split) || item.Description == "" {
				return errors.New("draft case has a missing field")
			}
			if item.Split == split {
				cases = append(cases, item)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(cases) == 0 {
		return nil, errors.New("no draft case found")
	}
	return cases, nil
}

func only[T any](items []T, id string, key func(T) string) []T {
	if id == "" {
		return items
	}
	var out []T
	for _, item := range items {
		if key(item) == id {
			out = append(out, item)
		}
	}
	return out
}

func pick[T any](items []T, limit int) []T {
	if limit <= 0 || limit >= len(items) {
		return items
	}
	out := make([]T, 0, limit)
	for i := range limit {
		out = append(out, items[i*len(items)/limit])
	}
	return out
}
