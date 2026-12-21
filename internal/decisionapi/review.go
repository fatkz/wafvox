package decisionapi

import (
	"context"

	"wafcore/internal/engine"
	"wafcore/internal/sampler"
)

type Sampler = sampler.Source

func candidate(view engine.Reviewed, d engine.Decision, method string, received int) sampler.Candidate {
	c := sampler.Candidate{
		RouteID: d.RouteID, PolicyVersion: d.PolicyVersion, Method: method, Route: view.Route,
		Action: d.Action, WouldAction: d.WouldAction, Origin: d.Origin, Reason: d.ReasonCode, Field: d.Field,
		BodyKind: view.BodyKind, BodyBytes: received,
	}
	if len(view.Params) > 0 {
		c.Params = make([]sampler.Param, len(view.Params))
		for index, item := range view.Params {
			c.Params[index] = sampler.Param{Name: item.Name, Location: item.Location, Type: item.Type, Purpose: item.Purpose, Value: item.Value, Size: item.Size, Review: item.Review, Automatic: item.Automatic}
		}
	}
	return c
}

func (s *Service) review(ctx context.Context, snap *engine.Snapshot, raw *engine.Request, d engine.Decision, eligible bool) string {
	trigger, state := sampler.Select(s.sampler, eligible && raw != nil, d.Action, d.WouldAction, d.Origin)
	if trigger == "" {
		return state
	}
	if _, seen, err := s.store.Replay(ctx, s.scope, raw.ID); err != nil || seen {
		return state
	}
	view, ok := snap.Review(raw, d)
	if !ok {
		return state
	}
	return sampler.Queue(s.sampler, candidate(view, d, raw.Method, len(raw.Body)), trigger)
}
