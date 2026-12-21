package gateway

import (
	"wafcore/internal/engine"
	"wafcore/internal/sampler"
)

func candidate(view engine.Reviewed, d engine.Decision, method string, received int) sampler.Candidate {
	c := sampler.Candidate{
		RouteID: d.RouteID, PolicyVersion: d.PolicyVersion, Method: method, Route: view.Route,
		Action: d.Action, WouldAction: d.WouldAction, Origin: d.Origin, Reason: d.ReasonCode, Field: d.Field,
		BodyKind: view.BodyKind, BodyBytes: received,
	}
	if len(view.Params) > 0 {
		c.Params = make([]sampler.Param, len(view.Params))
		for index, item := range view.Params {
			c.Params[index] = sampler.Param{Name: item.Name, Location: item.Location, Type: item.Type, Purpose: item.Purpose, Value: item.Value, Size: item.Size, Review: item.Review, Repeated: item.Repeated, Automatic: item.Automatic}
		}
	}
	if len(view.Files) > 0 {
		c.Files = make([]sampler.File, len(view.Files))
		for index, item := range view.Files {
			c.Files[index] = sampler.File{Field: item.Field, Filename: item.Filename, DeclaredType: item.Type, Head: item.Head, Size: item.Size}
		}
	}
	return c
}
