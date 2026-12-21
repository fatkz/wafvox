package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

const answerLimit = 64 << 10

type decision struct {
	DecisionID    string `json:"decision_id"`
	RequestID     string `json:"request_id"`
	RouteID       string `json:"route_id"`
	PolicyVersion string `json:"policy_version"`
	Mode          string `json:"mode"`
	Action        string `json:"action"`
	WouldAction   string `json:"would_action"`
	Origin        string `json:"origin"`
	Severity      string `json:"severity"`
	ReasonCode    string `json:"reason_code"`
	RuleID        string `json:"rule_id"`
	Field         string `json:"field"`
	ClientStatus  *int   `json:"client_status"`
	RetryAfter    *int   `json:"retry_after_seconds"`
	ModelState    string `json:"model_state"`
}

type responseDecision struct {
	RequestID        string `json:"request_id"`
	DecisionID       string `json:"decision_id"`
	ParentDecisionID string `json:"parent_decision_id"`
	PolicyVersion    string `json:"policy_version"`
	Mode             string `json:"mode"`
	Action           string `json:"action"`
	WouldAction      string `json:"would_action"`
	ReasonCode       string `json:"reason_code"`
}

func (d *decision) valid(id string) bool {
	if d.RequestID != id || d.DecisionID == "" || d.Mode != "observe" && d.Mode != "enforce" {
		return false
	}
	switch d.Action {
	case "allow":
		return d.ClientStatus == nil && d.RetryAfter == nil
	case "block":
		if d.Mode != "enforce" || d.ClientStatus == nil {
			return false
		}
		switch *d.ClientStatus {
		case http.StatusBadRequest, http.StatusForbidden, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
			return true
		}
	case "rate_limit":
		return d.Mode == "enforce" && d.ClientStatus != nil && *d.ClientStatus == http.StatusTooManyRequests &&
			d.RetryAfter != nil && *d.RetryAfter >= 1 && *d.RetryAfter <= 86400
	}
	return false
}

func (d *responseDecision) valid(id, parent string) bool {
	if d.RequestID != id || d.ParentDecisionID != parent || d.DecisionID == "" {
		return false
	}
	switch d.Mode {
	case "observe":
		return d.Action == "forward"
	case "enforce":
		return d.Action == "forward" || d.Action == "hold"
	}
	return false
}

func decodeStrict(data []byte, into any) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(into) != nil {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

func retryable(status int, err error) bool {
	return err != nil || status >= 500 || status == http.StatusTooManyRequests
}

func (a *Adapter) post(ctx context.Context, target string, payload []byte, timeout time.Duration, read bool) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if !read || resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, answerLimit+1))
	if err != nil {
		return 0, nil, err
	}
	if len(data) > answerLimit {
		return 0, nil, errors.New("decision response exceeds the limit")
	}
	return resp.StatusCode, data, nil
}

func turn(cursor *atomic.Uint32, count int) int {
	return int((cursor.Add(1) - 1) % uint32(count))
}

func (a *Adapter) decide(ctx context.Context, id string, payload []byte) (decision, bool) {
	count := len(a.decideURLs)
	start := turn(&a.decideTurn, count)
	for i := range min(count, 3) {
		status, data, err := a.post(ctx, a.decideURLs[(start+i)%count], payload, a.timeout, true)
		if retryable(status, err) {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		var verdict decision
		if status == http.StatusOK && decodeStrict(data, &verdict) && verdict.valid(id) {
			return verdict, true
		}
		break
	}
	return decision{}, false
}

func (a *Adapter) checkResponse(ctx context.Context, id, decisionID string, status int, body []byte) (responseDecision, bool) {
	payload := encodeResponseCheck(id, decisionID, status, body)
	code, data, err := a.post(ctx, a.checkURLs[turn(&a.checkTurn, len(a.checkURLs))], payload, a.timeout, true)
	var verdict responseDecision
	if err == nil && code == http.StatusOK && decodeStrict(data, &verdict) && verdict.valid(id, decisionID) {
		return verdict, true
	}
	return responseDecision{}, false
}
