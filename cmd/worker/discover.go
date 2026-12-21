package main

import (
	"context"
	"encoding/json"

	"wafcore/internal/agentcmd"
	"wafcore/internal/waf"
)

func (r *runtime) discover(ctx context.Context, payload json.RawMessage) (any, string) {
	var in agentcmd.DiscoverRequest
	if json.Unmarshal(payload, &in) != nil || in.Provider == "" {
		return nil, "PAYLOAD_INVALID"
	}
	deps := r.deps
	deps.Endpoint = r.endpoints[in.Provider]
	found, err := waf.Discover(ctx, in.Provider, in.Settings, deps)
	if err != nil {
		return nil, waf.CodeOf(err)
	}
	return found, ""
}
