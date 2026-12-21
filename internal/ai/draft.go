package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"unicode/utf8"
)

const (
	MaxDraftParameters  = 32
	MaxDraftAmbiguities = 16
	MaxDraftExamples    = 8
	MaxDraftEnumValues  = 64
	maxDraftNameRunes   = 64
	maxDraftEnumRunes   = 128
	maxDraftExampleRune = 256
	maxDraftAmbiguity   = 300
	maxDraftLength      = 1 << 20
)

var (
	draftLocations      = []Location{LocationQuery, LocationPath, LocationHeader, LocationCookie, LocationForm, LocationJSON}
	draftTypes          = []ParamType{TypeString, TypeInteger, TypeNumber, TypeBoolean}
	draftContentClasses = []ContentClass{ContentXSS, ContentSQLInjection, ContentCommandInjection, ContentPathTraversal, ContentSSRF, ContentXXE, ContentMarkup, ContentControlChars}
	reParameterName     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,63}$`)
	reQuestionName      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	draftSchema         = buildDraftSchema()
)

func ContentClasses() []ContentClass {
	return append([]ContentClass(nil), draftContentClasses...)
}

func buildDraftSchema() json.RawMessage {
	stringList := func(maxItems, maxLength int) map[string]any {
		return map[string]any{"type": "array", "maxItems": maxItems, "items": map[string]any{"type": "string", "maxLength": maxLength}}
	}
	parameter := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"name", "location", "type", "required", "multi", "forbidden_content", "positive_examples", "negative_examples"},
		"properties": map[string]any{
			"name":              map[string]any{"type": "string", "minLength": 1, "maxLength": maxDraftNameRunes},
			"location":          map[string]any{"type": "string", "enum": draftLocations},
			"type":              map[string]any{"type": "string", "enum": draftTypes},
			"required":          map[string]any{"type": "boolean"},
			"multi":             map[string]any{"type": "boolean"},
			"min_length":        map[string]any{"type": "integer", "minimum": 0},
			"max_length":        map[string]any{"type": "integer", "minimum": 0},
			"min_number":        map[string]any{"type": "number"},
			"max_number":        map[string]any{"type": "number"},
			"enum":              stringList(MaxDraftEnumValues, maxDraftEnumRunes),
			"forbidden_content": map[string]any{"type": "array", "maxItems": len(draftContentClasses), "items": map[string]any{"type": "string", "enum": draftContentClasses}},
			"positive_examples": stringList(MaxDraftExamples, maxDraftExampleRune),
			"negative_examples": stringList(MaxDraftExamples, maxDraftExampleRune),
		},
	}
	schema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"parameters", "ambiguities"},
		"properties": map[string]any{
			"parameters":  map[string]any{"type": "array", "maxItems": MaxDraftParameters, "items": parameter},
			"ambiguities": stringList(MaxDraftAmbiguities, maxDraftAmbiguity),
		},
	}
	encoded, err := json.Marshal(schema)
	if err != nil {
		panic(err)
	}
	return encoded
}

func DraftSchema() json.RawMessage {
	return append(json.RawMessage(nil), draftSchema...)
}

type rawParameter struct {
	Name             *string         `json:"name"`
	Location         *Location       `json:"location"`
	Type             *ParamType      `json:"type"`
	Required         *bool           `json:"required"`
	Multi            *bool           `json:"multi"`
	MinLength        *int            `json:"min_length"`
	MaxLength        *int            `json:"max_length"`
	MinNumber        *float64        `json:"min_number"`
	MaxNumber        *float64        `json:"max_number"`
	Enum             []string        `json:"enum"`
	ForbiddenContent *[]ContentClass `json:"forbidden_content"`
	PositiveExamples *[]string       `json:"positive_examples"`
	NegativeExamples *[]string       `json:"negative_examples"`
}

type rawDraft struct {
	Parameters  *[]rawParameter `json:"parameters"`
	Ambiguities *[]string       `json:"ambiguities"`
}

func invalidDraft(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidResponse, fmt.Sprintf(format, args...))
}

func DecodeDraft(data []byte) (PolicyDraft, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return PolicyDraft{}, invalidDraft("draft is not a JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	var raw rawDraft
	if err := decoder.Decode(&raw); err != nil {
		return PolicyDraft{}, invalidDraft("draft does not match the schema")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return PolicyDraft{}, invalidDraft("extra data after the draft")
	}
	if raw.Parameters == nil || raw.Ambiguities == nil {
		return PolicyDraft{}, invalidDraft("required top-level field is missing")
	}
	draft := PolicyDraft{Parameters: make([]ParameterDraft, 0, len(*raw.Parameters)), Ambiguities: *raw.Ambiguities}
	for index, param := range *raw.Parameters {
		if param.Name == nil || param.Location == nil || param.Type == nil || param.Required == nil || param.Multi == nil ||
			param.ForbiddenContent == nil || param.PositiveExamples == nil || param.NegativeExamples == nil {
			return PolicyDraft{}, invalidDraft("parameter %d: required field is missing", index+1)
		}
		draft.Parameters = append(draft.Parameters, ParameterDraft{
			Name: *param.Name, Location: *param.Location, Type: *param.Type, Required: *param.Required, Multi: *param.Multi,
			MinLength: param.MinLength, MaxLength: param.MaxLength, MinNumber: param.MinNumber, MaxNumber: param.MaxNumber,
			Enum: param.Enum, ForbiddenContent: *param.ForbiddenContent,
			PositiveExamples: *param.PositiveExamples, NegativeExamples: *param.NegativeExamples,
		})
	}
	if err := draft.Validate(); err != nil {
		return PolicyDraft{}, err
	}
	return draft, nil
}

func contains[T comparable](list []T, value T) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func checkStrings(values []string, maxItems, maxRunes int, allowEmpty bool) bool {
	if len(values) > maxItems {
		return false
	}
	for _, value := range values {
		if !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxRunes || (!allowEmpty && value == "") {
			return false
		}
	}
	return true
}

func (d PolicyDraft) Validate() error {
	if len(d.Parameters) > MaxDraftParameters {
		return invalidDraft("at most %d parameters are supported", MaxDraftParameters)
	}
	if !checkStrings(d.Ambiguities, MaxDraftAmbiguities, maxDraftAmbiguity, false) {
		return invalidDraft("ambiguity list is out of bounds")
	}
	seen := map[string]struct{}{}
	for index, param := range d.Parameters {
		if err := param.validate(); err != nil {
			return invalidDraft("parameter %d: %s", index+1, err.Error())
		}
		key := string(param.Location) + "\x00" + param.Name
		if _, dup := seen[key]; dup {
			return invalidDraft("parameter %d: duplicate name in the same location", index+1)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func (p ParameterDraft) validate() error {
	if !reParameterName.MatchString(p.Name) {
		return fmt.Errorf("name is invalid")
	}
	if !contains(draftLocations, p.Location) {
		return fmt.Errorf("location is not supported")
	}
	if !contains(draftTypes, p.Type) {
		return fmt.Errorf("type is not supported")
	}
	if p.MinLength != nil || p.MaxLength != nil {
		if p.Type != TypeString {
			return fmt.Errorf("length limit is only allowed for the string type")
		}
		if p.MinLength != nil && (*p.MinLength < 0 || *p.MinLength > maxDraftLength) {
			return fmt.Errorf("minimum length is out of bounds")
		}
		if p.MaxLength != nil && (*p.MaxLength < 0 || *p.MaxLength > maxDraftLength) {
			return fmt.Errorf("maximum length is out of bounds")
		}
		if p.MinLength != nil && p.MaxLength != nil && *p.MinLength > *p.MaxLength {
			return fmt.Errorf("minimum length is greater than maximum length")
		}
	}
	if p.MinNumber != nil || p.MaxNumber != nil {
		if p.Type != TypeInteger && p.Type != TypeNumber {
			return fmt.Errorf("number limit is only allowed for numeric types")
		}
		for _, bound := range []*float64{p.MinNumber, p.MaxNumber} {
			if bound != nil && (math.IsNaN(*bound) || math.IsInf(*bound, 0)) {
				return fmt.Errorf("number limit must be finite")
			}
		}
		if p.MinNumber != nil && p.MaxNumber != nil && *p.MinNumber > *p.MaxNumber {
			return fmt.Errorf("minimum number is greater than maximum number")
		}
	}
	if len(p.Enum) > 0 {
		if p.Type == TypeBoolean {
			return fmt.Errorf("enum list is not allowed for the boolean type")
		}
		if !checkStrings(p.Enum, MaxDraftEnumValues, maxDraftEnumRunes, false) {
			return fmt.Errorf("enum list is out of bounds")
		}
		unique := map[string]struct{}{}
		for _, value := range p.Enum {
			if _, dup := unique[value]; dup {
				return fmt.Errorf("duplicate value in the enum list")
			}
			unique[value] = struct{}{}
			if p.Type != TypeString {
				if _, err := strconv.ParseFloat(value, 64); err != nil {
					return fmt.Errorf("enum values must be numbers for numeric types")
				}
			}
		}
	}
	classes := map[ContentClass]struct{}{}
	for _, class := range p.ForbiddenContent {
		if !contains(draftContentClasses, class) {
			return fmt.Errorf("forbidden content class is not supported")
		}
		if _, dup := classes[class]; dup {
			return fmt.Errorf("forbidden content class is duplicated")
		}
		classes[class] = struct{}{}
	}
	if !checkStrings(p.PositiveExamples, MaxDraftExamples, maxDraftExampleRune, true) || !checkStrings(p.NegativeExamples, MaxDraftExamples, maxDraftExampleRune, true) {
		return fmt.Errorf("example list is out of bounds")
	}
	return nil
}

func (p ParameterDraft) Accepts(value string) bool {
	switch p.Type {
	case TypeString:
		length := utf8.RuneCountInString(value)
		if p.MinLength != nil && length < *p.MinLength {
			return false
		}
		if p.MaxLength != nil && length > *p.MaxLength {
			return false
		}
	case TypeInteger, TypeNumber:
		number, err := strconv.ParseFloat(value, 64)
		if err != nil || math.IsNaN(number) || math.IsInf(number, 0) {
			return false
		}
		if p.Type == TypeInteger {
			if _, err := strconv.ParseInt(value, 10, 64); err != nil {
				return false
			}
		}
		if p.MinNumber != nil && number < *p.MinNumber {
			return false
		}
		if p.MaxNumber != nil && number > *p.MaxNumber {
			return false
		}
	case TypeBoolean:
		if value != "true" && value != "false" {
			return false
		}
	}
	if len(p.Enum) > 0 && !contains(p.Enum, value) {
		return false
	}
	return true
}

func ValidateQuestions(questions []Question) error {
	if len(questions) == 0 || len(questions) > MaxQuestions {
		return fmt.Errorf("question count must be between 1 and %d", MaxQuestions)
	}
	seen := map[string]struct{}{}
	for _, question := range questions {
		if !reQuestionName.MatchString(question.Name) {
			return fmt.Errorf("question name is invalid")
		}
		if _, dup := seen[question.Name]; dup {
			return fmt.Errorf("question name is duplicated")
		}
		seen[question.Name] = struct{}{}
		statement := utf8.RuneCountInString(question.Statement)
		if statement == 0 || statement > 1200 {
			return fmt.Errorf("question text is out of bounds")
		}
		if utf8.RuneCountInString(question.WhenTrue) > 600 || utf8.RuneCountInString(question.WhenFalse) > 600 {
			return fmt.Errorf("question criterion is too long")
		}
	}
	return nil
}
