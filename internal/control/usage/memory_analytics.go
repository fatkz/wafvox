package usage

import (
	"context"
	"sort"
	"time"
)

type MemoryRefusal struct {
	Site    string
	Origin  string
	Action  string
	Reason  string
	Rule    string
	Route   string
	Address string
	At      time.Time
}

func (m *Memory) AddRefusal(org string, in MemoryRefusal) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenant(org)
	t.events = append(t.events, memoryEvent{site: in.Site, origin: in.Origin, action: in.Action, reason: in.Reason, rule: in.Rule, route: in.Route, address: in.Address, at: in.At})
}

type refusalGroup struct {
	row      RefusalRow
	sources  map[string]bool
	routes   map[string]bool
	rules    map[string]int
	reasons  map[string]bool
	origins  map[string]bool
	assigned bool
}

func (g *refusalGroup) add(event memoryEvent) {
	g.row.Refusals++
	switch event.origin {
	case "security":
		g.row.Security++
	case "validation":
		g.row.Validation++
	case "active_restriction":
		g.row.Restriction++
	default:
		g.row.Policy++
	}
	if event.address != "" {
		g.sources[event.address] = true
	}
	g.routes[event.site+"/"+event.route] = true
	if event.rule != "" {
		g.rules[event.rule]++
	}
	g.reasons[event.reason] = true
	g.origins[event.origin] = true
	if !g.assigned || event.at.Before(g.row.FirstAt) {
		g.row.FirstAt = event.at
	}
	if !g.assigned || event.at.After(g.row.LastAt) {
		g.row.LastAt = event.at
	}
	g.assigned = true
}

func only(values map[string]bool) string {
	if len(values) != 1 {
		return ""
	}
	for value := range values {
		return value
	}
	return ""
}

func (g *refusalGroup) finish() RefusalRow {
	row := g.row
	row.Sources, row.Routes, row.Rules = uint64(len(g.sources)), uint64(len(g.routes)), uint64(len(g.rules))
	best := 0
	for rule, count := range g.rules {
		if count > best || count == best && rule < row.TopRule {
			row.TopRule, best = rule, count
		}
	}
	row.OnlyReason, row.OnlyOrigin = only(g.reasons), only(g.origins)
	row.FirstAt, row.LastAt = row.FirstAt.UTC(), row.LastAt.UTC()
	return row
}

func (m *Memory) Refusals(_ context.Context, org string, query Query, by string, limit int) ([]RefusalRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tenants[org]
	groups := map[string]*refusalGroup{}
	order := []string{}
	if by == RefusalsTotal {
		groups[""] = &refusalGroup{sources: map[string]bool{}, routes: map[string]bool{}, rules: map[string]int{}, reasons: map[string]bool{}, origins: map[string]bool{}}
		order = append(order, "")
	}
	if t != nil {
		for _, event := range t.events {
			if event.action == "allow" || event.at.Before(query.From) || !event.at.Before(query.To) || !t.visible(event.site, query) {
				continue
			}
			row := RefusalRow{}
			switch by {
			case RefusalsByReason:
				row.ReasonCode, row.Origin = event.reason, event.origin
			case RefusalsByFamily:
				row.Family = RuleFamily(event.origin, event.rule)
			case RefusalsByRoute:
				row.SiteID, row.RouteID = event.site, event.route
			case RefusalsBySource:
				if event.address == "" {
					continue
				}
				row.Address = event.address
			}
			key := row.ReasonCode + "\x00" + row.Origin + "\x00" + row.Family + "\x00" + row.SiteID + "\x00" + row.RouteID + "\x00" + row.Address
			group := groups[key]
			if group == nil {
				group = &refusalGroup{row: row, sources: map[string]bool{}, routes: map[string]bool{}, rules: map[string]int{}, reasons: map[string]bool{}, origins: map[string]bool{}}
				groups[key] = group
				order = append(order, key)
			}
			group.add(event)
		}
	}
	out := make([]RefusalRow, 0, len(order))
	for _, key := range order {
		out = append(out, groups[key].finish())
	}
	sort.SliceStable(out, func(i, j int) bool {
		left, right := out[i], out[j]
		if by == RefusalsByRoute && left.Security != right.Security {
			return left.Security > right.Security
		}
		if left.Refusals != right.Refusals {
			return left.Refusals > right.Refusals
		}
		for _, pair := range [][2]string{{left.ReasonCode, right.ReasonCode}, {left.Origin, right.Origin}, {left.Family, right.Family}, {left.SiteID, right.SiteID}, {left.RouteID, right.RouteID}, {left.Address, right.Address}} {
			if pair[0] != pair[1] {
				return pair[0] < pair[1]
			}
		}
		return false
	})
	for index := range out {
		out[index].Groups = uint64(len(out))
	}
	if limit = scopeLimit(limit, MaxRefusalRows+1); len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
