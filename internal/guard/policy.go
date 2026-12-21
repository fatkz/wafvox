package guard

import (
	"context"

	"wafcore/internal/enforce"
	"wafcore/internal/offence"
)

type Thresholds interface {
	Note(ctx context.Context, event offence.Event)
	Follow(ctx context.Context, restriction enforce.Restriction, event offence.Event) int
}

func (g *Guard) note(ctx context.Context, event offence.Event) {
	if thresholds, ok := g.cfg.External.(Thresholds); ok {
		thresholds.Note(ctx, event)
	}
}

func (g *Guard) follow(ctx context.Context, event offence.Event) {
	thresholds, ok := g.cfg.External.(Thresholds)
	if !ok || !g.cfg.Automation || !event.IPVerified || event.IP == "" || g.protected(event.IP) {
		return
	}
	hit, found := g.cfg.Cache.Load().Match(event.Host, event.Method, event.Route, "", event.IP, event.At)
	if !found || hit.Kind != enforce.KindIP || hit.Family == enforce.FamilyManual {
		return
	}
	limited, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.cfg.Timeout)
	defer cancel()
	g.planned.Add(uint64(thresholds.Follow(limited, hit, event)))
}
