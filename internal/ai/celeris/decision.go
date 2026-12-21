package celeris

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strconv"

	"wafcore/internal/ai"
)

type decisionClient struct {
	core    *core
	allowed bool
	cfg     ModelConfig
	price   ai.Price
	guard   *ai.Guard
}

type decisionQuestion struct {
	Type         string            `json:"type"`
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria,omitempty"`
}

type decisionState struct {
	Endpoint struct {
		Method  string `json:"method"`
		Path    string `json:"path"`
		Purpose string `json:"purpose"`
	} `json:"endpoint"`
	Field struct {
		Name        string `json:"name"`
		Location    string `json:"location"`
		Type        string `json:"type"`
		Description string `json:"description"`
	} `json:"field"`
	Value string `json:"value"`
}

type decisionRequest struct {
	Model     string                      `json:"model"`
	State     decisionState               `json:"state"`
	Questions map[string]decisionQuestion `json:"questions"`
}

type decisionResponse struct {
	Model   string `json:"model"`
	Answers map[string]struct {
		Type string          `json:"type"`
		Noul json.RawMessage `json:"noul"`
	} `json:"answers"`
	Usage *struct {
		InputTokens  *int64 `json:"input_tokens"`
		OutputTokens *int64 `json:"output_tokens"`
	} `json:"usage"`
}

func (d *decisionClient) build(req ai.ClassifyRequest) ([]byte, ai.CallSpec, error) {
	if err := ai.ValidateClassifyRequest(req); err != nil {
		return nil, ai.CallSpec{}, localReject(err)
	}
	body := decisionRequest{Model: ModelDecision, Questions: make(map[string]decisionQuestion, len(req.Questions))}
	body.State.Endpoint.Method = req.Endpoint.Method
	body.State.Endpoint.Path = req.Endpoint.Path
	body.State.Endpoint.Purpose = req.Endpoint.Purpose
	body.State.Field.Name = req.Field.Name
	body.State.Field.Location = string(req.Field.Location)
	body.State.Field.Type = string(req.Field.Type)
	body.State.Field.Description = req.Field.Description
	body.State.Value = req.Value.Text()
	for _, question := range req.Questions {
		entry := decisionQuestion{Type: "noul", Instructions: question.Statement}
		if question.WhenTrue != "" && question.WhenFalse != "" {
			entry.Criteria = map[string]string{"true": question.WhenTrue, "false": question.WhenFalse}
		}
		body.Questions[question.Name] = entry
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, ai.CallSpec{}, localReject(err)
	}
	worstInput := int64(2*len(payload) + 2048)
	spec := ai.CallSpec{
		Model:           ModelDecision,
		WorstNanoUSD:    d.price.Cost(worstInput, 0, int64(64*len(req.Questions))),
		InputTokens:     len(payload)/3 + 128,
		MaxOutputTokens: 16 * len(req.Questions),
	}
	return payload, spec, nil
}

func (d *decisionClient) Classify(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
	if !d.allowed {
		return ai.Classification{}, ai.ErrExternalDisabled
	}
	payload, spec, err := d.build(req)
	if err != nil {
		return ai.Classification{}, err
	}
	var scores map[string]float64
	usage, err := d.guard.Do(ctx, spec, func(ctx context.Context) (ai.Usage, error) {
		scores = nil
		result, err := d.core.post(ctx, ModelDecision, decisionURL, payload)
		if err != nil {
			return d.core.baseUsage(ModelDecision, result), err
		}
		usage, parsed, err := d.parse(result, req.Questions)
		d.core.log(ctx, ModelDecision, result, err)
		scores = parsed
		return usage, err
	})
	if err != nil {
		return ai.Classification{Usage: usage}, err
	}
	return ai.Classification{Scores: scores, Usage: usage}, nil
}

func parseScore(raw json.RawMessage) (float64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	first := raw[0]
	if first != '-' && (first < '0' || first > '9') {
		return 0, false
	}
	value, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1 {
		return 0, false
	}
	return value, true
}

func (d *decisionClient) parse(result *httpResult, questions []ai.Question) (ai.Usage, map[string]float64, error) {
	usage := d.core.baseUsage(ModelDecision, result)
	if result.status != http.StatusOK {
		return usage, nil, d.core.statusError(ModelDecision, result)
	}
	var response decisionResponse
	if err := json.Unmarshal(result.body, &response); err != nil {
		return usage, nil, d.core.invalid(result, "response is not JSON")
	}
	if response.Usage == nil || response.Usage.InputTokens == nil || response.Usage.OutputTokens == nil || *response.Usage.InputTokens < 0 || *response.Usage.OutputTokens < 0 {
		return usage, nil, d.core.invalid(result, "usage fields are missing or inconsistent")
	}
	usage.InputTokens = *response.Usage.InputTokens
	usage.OutputTokens = *response.Usage.OutputTokens
	usage.CostNanoUSD = d.price.Cost(usage.InputTokens, 0, usage.OutputTokens)
	if response.Model != ModelDecision {
		return usage, nil, d.core.invalid(result, "response came from a different model")
	}
	if len(response.Answers) != len(questions) {
		return usage, nil, d.core.invalid(result, "question count in the response does not match the request")
	}
	scores := make(map[string]float64, len(questions))
	for _, question := range questions {
		answer, ok := response.Answers[question.Name]
		if !ok || answer.Type != "noul" {
			return usage, nil, d.core.invalid(result, "requested question is missing from the response or has a different type")
		}
		score, ok := parseScore(answer.Noul)
		if !ok {
			return usage, nil, d.core.invalid(result, "score is not a number in the 0-1 range")
		}
		scores[question.Name] = score
	}
	return usage, scores, nil
}
