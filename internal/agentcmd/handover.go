package agentcmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"wafcore/internal/waf/tasks"
)

const (
	KindHandover     = "ownership.handover"
	maxHandoverTasks = 200
)

type HandedTask struct {
	ActionID    string    `json:"action_id"`
	ParentID    string    `json:"parent_id"`
	ConnectorID string    `json:"connector_id"`
	State       string    `json:"state"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type HandoverResult struct {
	Owner     string       `json:"owner"`
	Moved     int          `json:"moved"`
	Ownerless int          `json:"ownerless"`
	Until     *time.Time   `json:"until"`
	Tasks     []HandedTask `json:"tasks"`
	Truncated bool         `json:"truncated"`
}

func (e *Executor) handover(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	out, err := e.deps.Tasks.Handover(ctx, e.deps.Tenant, e.deps.Environment, in.From, in.To)
	if errors.Is(err, tasks.ErrInvalid) {
		return nil, fail("PAYLOAD_INVALID")
	}
	if err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	result := HandoverResult{Owner: out.Owner, Moved: len(out.Moved), Ownerless: out.Ownerless, Tasks: []HandedTask{}}
	for _, detail := range out.Moved {
		expires := detail.ExpiresAt.UTC()
		if result.Until == nil || expires.After(*result.Until) {
			result.Until = &expires
		}
		if len(result.Tasks) == maxHandoverTasks {
			result.Truncated = true
			continue
		}
		result.Tasks = append(result.Tasks, HandedTask{ActionID: detail.ActionID, ParentID: detail.ParentID, ConnectorID: detail.ConnectorID, State: detail.State, ExpiresAt: expires})
	}
	fmt.Fprintf(e.deps.Log, "task ownership handed over, tasks %d, successor present %t, ownerless %d\n", result.Moved, out.Owner != "", result.Ownerless)
	return result, nil
}
