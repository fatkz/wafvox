package agentcmd

import (
	"context"
	"encoding/json"

	"wafcore/internal/agentcmd/probe"
)

const KindConnection = probe.CommandKind

type Connection func(ctx context.Context, order probe.Order) (probe.Report, string)

func (e *Executor) Connect(run Connection) {
	e.conn = run
}

func (e *Executor) connection(ctx context.Context, payload json.RawMessage) (any, error) {
	if e.conn == nil {
		return nil, fail("PROBE_UNAVAILABLE")
	}
	var order probe.Order
	if err := decode(payload, &order); err != nil {
		return nil, err
	}
	report, code := e.conn(ctx, order)
	if code != "" {
		return nil, fail(code)
	}
	return report, nil
}
