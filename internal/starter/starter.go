package starter

import (
	"bytes"
	_ "embed"
	"encoding/json"

	"wafcore/internal/policy"
)

//go:embed starter.json
var raw []byte

func Bundle() (*policy.Bundle, error) {
	var bundle policy.Bundle
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return nil, err
	}
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	return &bundle, nil
}
