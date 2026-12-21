package gateway

import (
	"wafcore/internal/engine"
	"wafcore/internal/sampler"
)

func (g *Gateway) reviewState(snap *engine.Snapshot, req *engine.Request, d engine.Decision, method string, received int, eligible bool) string {
	trigger, state := sampler.Select(g.sampler, eligible, d.Action, d.WouldAction, d.Origin)
	if trigger == "" {
		return state
	}
	view, ok := snap.Review(req, d)
	if !ok {
		return state
	}
	return sampler.Queue(g.sampler, candidate(view, d, method, received), trigger)
}
