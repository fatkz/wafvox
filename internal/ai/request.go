package ai

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	MaxDescriptionRunes = 4000
	maxContextRunes     = 600
)

var draftMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}

func ValidateDraftRequest(req DraftRequest) error {
	if !contains(draftMethods, req.Method) {
		return errors.New("HTTP method in the draft request is not supported")
	}
	if !strings.HasPrefix(req.Path, "/") || utf8.RuneCountInString(req.Path) > 512 {
		return errors.New("path in the draft request is invalid")
	}
	length := utf8.RuneCountInString(req.Description)
	if strings.TrimSpace(req.Description) == "" || length > MaxDescriptionRunes {
		return errors.New("draft description is empty or too long")
	}
	return nil
}

func ValidateClassifyRequest(req ClassifyRequest) error {
	if !req.Value.Valid() {
		return errors.New("classification value has not passed through the masker")
	}
	if req.Field.Name == "" || req.Field.Name != req.Value.Field() {
		return errors.New("classification field does not match the masked field")
	}
	for _, text := range []string{req.Endpoint.PolicyID, req.Endpoint.Method, req.Endpoint.Path, req.Endpoint.Purpose, req.Field.Name, req.Field.Description} {
		if utf8.RuneCountInString(text) > maxContextRunes {
			return errors.New("classification context is too long")
		}
	}
	return ValidateQuestions(req.Questions)
}
