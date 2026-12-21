package ai

import (
	"context"
	"math"
	"math/bits"
	"time"
)

const perMillion = 1_000_000

type Location string

const (
	LocationQuery  Location = "query"
	LocationPath   Location = "path"
	LocationHeader Location = "header"
	LocationCookie Location = "cookie"
	LocationForm   Location = "form"
	LocationJSON   Location = "json"
)

type ParamType string

const (
	TypeString  ParamType = "string"
	TypeInteger ParamType = "integer"
	TypeNumber  ParamType = "number"
	TypeBoolean ParamType = "boolean"
)

type ContentClass string

const (
	ContentXSS              ContentClass = "xss"
	ContentSQLInjection     ContentClass = "sql_injection"
	ContentCommandInjection ContentClass = "command_injection"
	ContentPathTraversal    ContentClass = "path_traversal"
	ContentSSRF             ContentClass = "ssrf"
	ContentXXE              ContentClass = "xxe"
	ContentMarkup           ContentClass = "markup"
	ContentControlChars     ContentClass = "control_characters"
)

type ParameterDraft struct {
	Name             string         `json:"name"`
	Location         Location       `json:"location"`
	Type             ParamType      `json:"type"`
	Required         bool           `json:"required"`
	Multi            bool           `json:"multi"`
	MinLength        *int           `json:"min_length,omitempty"`
	MaxLength        *int           `json:"max_length,omitempty"`
	MinNumber        *float64       `json:"min_number,omitempty"`
	MaxNumber        *float64       `json:"max_number,omitempty"`
	Enum             []string       `json:"enum,omitempty"`
	ForbiddenContent []ContentClass `json:"forbidden_content"`
	PositiveExamples []string       `json:"positive_examples"`
	NegativeExamples []string       `json:"negative_examples"`
}

type PolicyDraft struct {
	Parameters  []ParameterDraft `json:"parameters"`
	Ambiguities []string         `json:"ambiguities"`
}

type DraftRequest struct {
	Method      string
	Path        string
	Description string
}

type DraftResult struct {
	Draft PolicyDraft
	Usage Usage
}

type Drafter interface {
	Draft(ctx context.Context, req DraftRequest) (DraftResult, error)
}

type EndpointContext struct {
	PolicyID string
	Method   string
	Path     string
	Purpose  string
}

type FieldContext struct {
	Name        string
	Location    Location
	Type        ParamType
	Description string
}

type Question struct {
	Name      string
	Statement string
	WhenTrue  string
	WhenFalse string
}

type ClassifyRequest struct {
	Endpoint  EndpointContext
	Field     FieldContext
	Value     Masked
	Questions []Question
}

type Classification struct {
	Scores map[string]float64
	Usage  Usage
}

type Classifier interface {
	Classify(ctx context.Context, req ClassifyRequest) (Classification, error)
}

type Usage struct {
	Provider          string
	Model             string
	InputTokens       int64
	CachedInputTokens int64
	OutputTokens      int64
	CostNanoUSD       int64
	Latency           time.Duration
	ServerProcessing  time.Duration
	ConnectTime       time.Duration
	RequestID         string
	Attempts          int
	ConnReused        bool
	FromMemo          bool
}

func (u Usage) CostMicroUSD() float64 {
	return float64(u.CostNanoUSD) / 1000
}

type Price struct {
	InputNanoUSDPerMTok       int64
	CachedInputNanoUSDPerMTok int64
	OutputNanoUSDPerMTok      int64
}

func (p Price) Cost(input, cachedInput, output int64) int64 {
	if cachedInput > input {
		cachedInput = input
	}
	if cachedInput < 0 {
		cachedInput = 0
	}
	if input < 0 {
		input = 0
	}
	if output < 0 {
		output = 0
	}
	if p.InputNanoUSDPerMTok < 0 || p.CachedInputNanoUSDPerMTok < 0 || p.OutputNanoUSDPerMTok < 0 {
		return -1
	}
	var high, low uint64
	for _, part := range [3][2]int64{{input - cachedInput, p.InputNanoUSDPerMTok}, {cachedInput, p.CachedInputNanoUSDPerMTok}, {output, p.OutputNanoUSDPerMTok}} {
		upper, lower := bits.Mul64(uint64(part[0]), uint64(part[1]))
		var carry uint64
		low, carry = bits.Add64(low, lower, 0)
		high, _ = bits.Add64(high, upper, carry)
	}
	low, carry := bits.Add64(low, perMillion-1, 0)
	high += carry
	if high >= perMillion {
		return math.MaxInt64
	}
	cost, _ := bits.Div64(high, low, perMillion)
	return int64(min(cost, math.MaxInt64))
}

const (
	QuestionContradictsUse = "contradicts_field_use"
	MaxQuestions           = 8
)

func DefaultQuestions() []Question {
	return []Question{{
		Name:      QuestionContradictsUse,
		Statement: "The text in state.value clearly contradicts the documented use of the field described in state.field and state.endpoint.",
		WhenTrue:  "The value is not something a legitimate user of this endpoint would send in this field.",
		WhenFalse: "The value is plausible for this field, even if it is unusual or mentions technical or security terms.",
	}}
}
