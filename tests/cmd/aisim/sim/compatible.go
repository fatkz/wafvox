package sim

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"

	"wafcore/internal/ai"
)

type compatibleCall struct {
	Model    string `json:"model"`
	Stream   bool   `json:"stream"`
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
	ResponseFormat *struct {
		Type       string `json:"type"`
		JSONSchema *struct {
			Name string `json:"name"`
		} `json:"json_schema"`
	} `json:"response_format"`
}

type compatibleData struct {
	State struct {
		Value string `json:"value"`
	} `json:"state"`
	Questions []struct {
		Name      string `json:"name"`
		Statement string `json:"statement"`
	} `json:"questions"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Description string `json:"description"`
}

func unknownModel() answer {
	body := encode(map[string]any{"error": map[string]string{"message": "The model does not exist or you do not have access to it.", "type": "invalid_request_error", "code": "model_not_found"}})
	return answer{status: http.StatusNotFound, outcome: OutcomeRefused, media: jsonMedia, body: body}
}

func (s *Sim) compatibleScores(data compatibleData, kind string) ([]byte, map[string]float64, bool) {
	if len(data.Questions) == 0 || len(data.Questions) > MaxQuestions {
		return nil, nil, false
	}
	names := make([]string, 0, len(data.Questions))
	for _, question := range data.Questions {
		if question.Name == "" || question.Statement == "" {
			return nil, nil, false
		}
		names = append(names, question.Name)
	}
	sort.Strings(names)
	scores := make(map[string]float64, len(names))
	for _, name := range names {
		scores[name] = ScoreBaseline
	}
	scores[names[0]] = markerScore(data.State.Value)
	shown := make(map[string]float64, len(names))
	for name, score := range scores {
		shown[name] = score
	}
	switch kind {
	case KindOutOfRange:
		shown[names[0]] = 1.7
	case KindMissingAnswers:
		shown = map[string]float64{}
	}
	return encode(map[string]any{"scores": shown}), scores, true
}

func (s *Sim) compatible(ctx context.Context, record *Record, body []byte) answer {
	var call compatibleCall
	if err := json.Unmarshal(body, &call); err != nil {
		return invalid("The request body is not valid JSON.")
	}
	if call.Model != ModelCompatible {
		return unknownModel()
	}
	if call.Stream {
		return invalid("Streaming is not supported for structured output.")
	}
	user := -1
	for index, message := range call.Messages {
		if !contains([]string{"system", "user", "assistant"}, message.Role) {
			return invalid("A message role is not supported.")
		}
		if message.Role == "user" {
			user = index
		}
	}
	if user < 0 {
		return invalid("A user message is required.")
	}
	format := call.ResponseFormat
	if format == nil || format.Type != "json_schema" || format.JSONSchema == nil {
		return invalid("response_format must be a named json_schema.")
	}
	var data compatibleData
	if json.Unmarshal([]byte(call.Messages[user].Content), &data) != nil {
		return invalid("The user message is not a JSON object.")
	}
	kind := s.takeMalformed(EndpointCompatible)
	out := answer{status: http.StatusOK, outcome: OutcomeAnswered, media: jsonMedia}
	var text []byte
	switch format.JSONSchema.Name {
	case SchemaScores:
		encoded, scores, ok := s.compatibleScores(data, kind)
		if !ok {
			return invalid("At least one named question with a statement is required.")
		}
		text, out.scores = encoded, scores
	case SchemaDraft:
		request := ai.DraftRequest{Method: http.MethodGet, Path: "/", Description: data.Description}
		if data.Method != "" {
			request.Method = data.Method
		}
		if data.Path != "" {
			request.Path = data.Path
		}
		derived, err := s.drafter.Draft(ctx, request)
		if err != nil {
			return invalid("The description could not be drafted.")
		}
		text = encode(derived.Draft)
	default:
		return invalid("response_format names a schema this simulator does not serve.")
	}
	if kind != "" {
		out.outcome, out.scores = OutcomeMalformed, nil
	}
	finish := "stop"
	switch kind {
	case KindSchemaInvalid:
		var loose map[string]any
		_ = json.Unmarshal(text, &loose)
		loose["publish"] = "immediately"
		text = encode(loose)
	case KindNotJSON:
		text = []byte("The value looks plausible for this field.")
	case KindTruncated:
		text = text[:len(text)/2]
		finish = "length"
	}
	usage := s.measured(EndpointCompatible, tokens(len(body)), tokens(len(text)))
	out.usage = &usage
	reply := map[string]any{
		"id":      "chatcmpl-" + record.RequestID,
		"object":  "chat.completion",
		"created": s.now().Unix(),
		"model":   ModelCompatible,
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": string(text)}, "finish_reason": finish}},
		"usage":   map[string]any{"prompt_tokens": usage.InputTokens, "completion_tokens": usage.OutputTokens, "total_tokens": usage.InputTokens + usage.OutputTokens},
	}
	switch kind {
	case KindWrongShape:
		reply["choices"] = []any{}
	case KindMissingUsage:
		delete(reply, "usage")
		out.usage = nil
	}
	out.body = encode(reply)
	return out
}
