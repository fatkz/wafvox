package sim

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/ai"
)

const (
	jsonMedia = "application/json"
	htmlMedia = "text/html; charset=utf-8"
)

type answer struct {
	status  int
	outcome string
	media   string
	body    []byte
	retry   string
	usage   *TokenUsage
	scores  map[string]float64
}

type fault struct {
	message string
	kind    string
	code    string
}

var faults = map[int]fault{
	http.StatusBadRequest:            {"The request could not be processed.", "invalid_request_error", "invalid_request"},
	http.StatusUnauthorized:          {"Invalid or missing API key.", "authentication_error", "invalid_api_key"},
	http.StatusPaymentRequired:       {"Your prepaid credit balance is exhausted. Add credit to continue.", "insufficient_quota", "insufficient_quota"},
	http.StatusNotFound:              {"The requested path does not exist.", "invalid_request_error", "not_found"},
	http.StatusMethodNotAllowed:      {"This path accepts POST only.", "invalid_request_error", "method_not_allowed"},
	http.StatusRequestTimeout:        {"The request timed out.", "api_error", "request_timeout"},
	http.StatusRequestEntityTooLarge: {"The request body exceeds the maximum allowed size for this model.", "invalid_request_error", "payload_too_large"},
	http.StatusUnsupportedMediaType:  {"The request body must be application/json.", "invalid_request_error", "unsupported_media_type"},
	http.StatusTooManyRequests:       {"You have exceeded your workspace's request rate.", "rate_limit_exceeded", "rate_limit_exceeded"},
	http.StatusInternalServerError:   {"An internal error occurred.", "api_error", "internal_error"},
	http.StatusBadGateway:            {"The model service is temporarily unavailable.", "api_error", "upstream_error"},
	http.StatusServiceUnavailable:    {"The service is temporarily unavailable.", "api_error", "service_unavailable"},
	http.StatusGatewayTimeout:        {"The model service did not answer in time.", "api_error", "gateway_timeout"},
}

func encode(value any) []byte {
	body, _ := json.Marshal(value)
	return body
}

func problem(message string, location ...any) answer {
	body := encode(map[string]any{"detail": []any{map[string]any{"loc": location, "msg": message, "type": "value_error"}}})
	return answer{status: http.StatusUnprocessableEntity, outcome: OutcomeRefused, media: jsonMedia, body: body}
}

func failure(status int, outcome, message string) answer {
	if status == http.StatusUnprocessableEntity {
		out := problem("value is not valid", "body")
		out.outcome = outcome
		return out
	}
	known := faults[status]
	if message != "" {
		known.message = message
	}
	body := encode(map[string]any{"error": map[string]string{"message": known.message, "type": known.kind, "code": known.code}})
	return answer{status: status, outcome: outcome, media: jsonMedia, body: body}
}

func invalid(message string) answer {
	return failure(http.StatusBadRequest, OutcomeRefused, message)
}

func tokens(size int) int64 {
	return int64((size + 3) / 4)
}

func (s *Sim) send(w http.ResponseWriter, record *Record, out answer) {
	s.finish(record, out)
	header := w.Header()
	header.Set("Content-Type", out.media)
	header.Set("Cache-Control", "no-store")
	header.Set("X-Request-Id", record.RequestID)
	header.Set("Server-Timing", ServerTiming)
	if out.retry != "" {
		header.Set("Retry-After", out.retry)
	}
	w.WriteHeader(out.status)
	_, _ = w.Write(out.body)
}

func abort(w http.ResponseWriter, r *http.Request) {
	if conn, held := r.Context().Value(connKey{}).(net.Conn); held {
		_ = conn.Close()
		panic(http.ErrAbortHandler)
	}
	if hijacker, able := w.(http.Hijacker); able {
		if conn, _, err := hijacker.Hijack(); err == nil {
			_ = conn.Close()
			return
		}
	}
	panic(http.ErrAbortHandler)
}

func (s *Sim) model(endpoint string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record := s.open(endpoint, r)
		if r.Method != http.MethodPost {
			s.send(w, record, failure(http.StatusMethodNotAllowed, OutcomeRefused, ""))
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
		if err != nil {
			s.finish(record, answer{outcome: OutcomeClientGone})
			return
		}
		if len(body) > MaxBodyBytes || r.ContentLength > MaxBodyBytes {
			size := len(body)
			if r.ContentLength > int64(size) {
				size = int(r.ContentLength)
			}
			s.attach(record, nil, size)
			s.send(w, record, failure(http.StatusRequestEntityTooLarge, OutcomeTooLarge, ""))
			return
		}
		s.attach(record, body, len(body))
		if s.takeDrop(endpoint) {
			s.finish(record, answer{outcome: OutcomeDropped})
			abort(w, r)
			return
		}
		if wait := s.takeDelay(endpoint); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-r.Context().Done():
				timer.Stop()
				s.finish(record, answer{outcome: OutcomeClientGone})
				return
			}
		}
		if !record.KeyMatched {
			s.send(w, record, failure(http.StatusUnauthorized, OutcomeUnauthorized, ""))
			return
		}
		if queued, found := s.takeFail(endpoint); found {
			out := failure(queued.status, OutcomeFailed, "")
			out.retry = queued.retry
			if out.retry == "" && queued.status == http.StatusTooManyRequests {
				out.retry = "1"
			}
			s.send(w, record, out)
			return
		}
		if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != jsonMedia {
			s.send(w, record, failure(http.StatusUnsupportedMediaType, OutcomeRefused, ""))
			return
		}
		if endpoint == EndpointDraft {
			s.send(w, record, s.draft(r.Context(), record, body))
			return
		}
		if endpoint == EndpointCompatible {
			s.send(w, record, s.compatible(r.Context(), record, body))
			return
		}
		s.send(w, record, s.decide(body))
	})
}

func (s *Sim) other(w http.ResponseWriter, r *http.Request) {
	s.send(w, s.open(EndpointOther, r), failure(http.StatusNotFound, OutcomeRefused, ""))
}

func markerScore(value string) float64 {
	if index := strings.Index(value, MarkerScore); index >= 0 {
		digits := value[index+len(MarkerScore):]
		end := 0
		for end < len(digits) && end < 4 && digits[end] >= '0' && digits[end] <= '9' {
			end++
		}
		if end >= 1 && end <= 3 {
			if number, err := strconv.Atoi(digits[:end]); err == nil && number <= 100 {
				return float64(number) / 100
			}
		}
	}
	if strings.Contains(value, MarkerHostile) {
		return ScoreHostile
	}
	if strings.Contains(value, MarkerUncertain) {
		return ScoreUncertain
	}
	return ScoreBaseline
}

func (s *Sim) decide(body []byte) answer {
	var call struct {
		Model     string          `json:"model"`
		State     json.RawMessage `json:"state"`
		Questions map[string]struct {
			Type         string `json:"type"`
			Instructions string `json:"instructions"`
		} `json:"questions"`
	}
	if err := json.Unmarshal(body, &call); err != nil {
		return problem("body is not valid JSON", "body")
	}
	if call.Model != ModelDecision {
		return problem("model is not served on this path", "body", "model")
	}
	var state struct {
		Value json.RawMessage `json:"value"`
	}
	if trimmed := strings.TrimSpace(string(call.State)); !strings.HasPrefix(trimmed, "{") || json.Unmarshal(call.State, &state) != nil {
		return problem("field required", "body", "state")
	}
	if len(call.Questions) == 0 {
		return problem("at least one question is required", "body", "questions")
	}
	if len(call.Questions) > MaxQuestions {
		return problem("too many questions", "body", "questions")
	}
	names := make([]string, 0, len(call.Questions))
	for name := range call.Questions {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if call.Questions[name].Type != "noul" {
			return problem("unsupported question type", "body", "questions", name, "type")
		}
		if call.Questions[name].Instructions == "" {
			return problem("field required", "body", "questions", name, "instructions")
		}
	}
	var value string
	_ = json.Unmarshal(state.Value, &value)
	scores := make(map[string]float64, len(names))
	for _, name := range names {
		scores[name] = ScoreBaseline
	}
	scores[names[0]] = markerScore(value)
	usage := s.measured(EndpointDecision, tokens(len(body)), 0)
	out := answer{status: http.StatusOK, outcome: OutcomeAnswered, media: jsonMedia, usage: &usage, scores: scores}
	kind := s.takeMalformed(EndpointDecision)
	if kind != "" {
		out.outcome = OutcomeMalformed
		out.scores = nil
	}
	if kind == KindNotJSON {
		out.media, out.usage = htmlMedia, nil
		out.body = []byte("<html><body>upstream gateway answered</body></html>")
		return out
	}
	answers := make(map[string]any, len(names))
	for _, name := range names {
		answers[name] = map[string]any{"type": "noul", "noul": scores[name]}
	}
	reply := map[string]any{"model": ModelDecision, "answers": answers, "usage": map[string]int64{"input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens}}
	switch kind {
	case KindWrongShape:
		listed := make([]any, 0, len(names))
		for _, name := range names {
			listed = append(listed, map[string]any{"name": name, "noul": scores[name]})
		}
		reply["answers"] = listed
	case KindOutOfRange:
		answers[names[0]] = map[string]any{"type": "noul", "noul": 1.7}
	case KindMissingAnswers:
		reply["answers"] = map[string]any{}
	case KindMissingUsage:
		delete(reply, "usage")
		out.usage = nil
	case KindWrongModel:
		reply["model"] = "celeris-0-sim"
	}
	out.body = encode(reply)
	return out
}

func (s *Sim) draft(ctx context.Context, record *Record, body []byte) answer {
	var call struct {
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
		ResponseFormat *struct {
			Type       string `json:"type"`
			JSONSchema *struct {
				Name   string          `json:"name"`
				Schema json.RawMessage `json:"schema"`
			} `json:"json_schema"`
		} `json:"response_format"`
	}
	if err := json.Unmarshal(body, &call); err != nil {
		return invalid("The request body is not valid JSON.")
	}
	if call.Model != ModelDraft {
		return invalid("The model is not served on this path.")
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
	if format == nil || format.Type != "json_schema" || format.JSONSchema == nil || format.JSONSchema.Name == "" {
		return invalid("response_format must be a named json_schema.")
	}
	var schema any
	if json.Unmarshal(format.JSONSchema.Schema, &schema) != nil || !reflect.DeepEqual(schema, s.schema) {
		return invalid("response_format could not be satisfied: the schema is not the policy draft schema.")
	}
	content := call.Messages[user].Content
	request := ai.DraftRequest{Method: http.MethodGet, Path: "/", Description: content}
	var data struct {
		Method      string `json:"method"`
		Path        string `json:"path"`
		Description string `json:"description"`
	}
	if json.Unmarshal([]byte(content), &data) == nil && data.Description != "" {
		request.Description = data.Description
		if data.Method != "" {
			request.Method = data.Method
		}
		if data.Path != "" {
			request.Path = data.Path
		}
	}
	derived, err := s.drafter.Draft(ctx, request)
	if err != nil {
		return invalid("The description could not be drafted.")
	}
	text := encode(derived.Draft)
	if _, err := ai.DecodeDraft(text); err != nil {
		return failure(http.StatusInternalServerError, OutcomeRefused, "")
	}
	out := answer{status: http.StatusOK, outcome: OutcomeAnswered, media: jsonMedia}
	kind := s.takeMalformed(EndpointDraft)
	if kind != "" {
		out.outcome = OutcomeMalformed
	}
	finish := "stop"
	switch kind {
	case KindSchemaInvalid:
		var loose map[string]any
		_ = json.Unmarshal(text, &loose)
		loose["publish"] = "immediately"
		text = encode(loose)
	case KindNotJSON:
		text = []byte("The policy has a search text and a page number.")
	case KindTruncated:
		text = text[:len(text)/2]
		finish = "length"
	}
	usage := s.measured(EndpointDraft, tokens(len(body)), tokens(len(text)))
	out.usage = &usage
	reply := map[string]any{
		"id":      "chatcmpl-" + record.RequestID,
		"object":  "chat.completion",
		"created": s.now().Unix(),
		"model":   ModelDraft,
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": string(text)}, "finish_reason": finish}},
		"usage": map[string]any{
			"prompt_tokens": usage.InputTokens, "completion_tokens": usage.OutputTokens, "total_tokens": usage.InputTokens + usage.OutputTokens,
			"prompt_tokens_details": map[string]int64{"cached_tokens": usage.CachedTokens},
		},
	}
	switch kind {
	case KindWrongShape:
		reply["choices"] = []any{}
	case KindMissingUsage:
		delete(reply, "usage")
		out.usage = nil
	case KindWrongModel:
		reply["model"] = "celeris-0-sim"
	}
	out.body = encode(reply)
	return out
}
