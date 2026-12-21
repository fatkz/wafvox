package main

import (
	"errors"

	"wafcore/internal/engine"
	"wafcore/internal/policy"
)

func decisionFields(getenv func(string) string) (func(*policy.Bundle) *policy.Bundle, error) {
	switch getenv("AGENT_MODEL_DECISION_FIELDS") {
	case "", "offered":
		return nil, nil
	case "all":
		return policy.OfferAll, nil
	}
	return nil, errors.New("AGENT_MODEL_DECISION_FIELDS must be offered or all")
}

func compilePrepared(bundle *policy.Bundle, prepare func(*policy.Bundle) *policy.Bundle) (*engine.Snapshot, error) {
	if prepare != nil {
		bundle = prepare(bundle)
	}
	return engine.Compile(bundle)
}
