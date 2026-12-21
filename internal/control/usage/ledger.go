package usage

import (
	"crypto/sha256"
	"encoding/json"
	"sort"
	"time"

	"wafcore/internal/usagewire"
)

func canonical(minute usagewire.Minute) usagewire.Minute {
	out := minute
	out.Minute = minute.Minute.UTC()
	out.Routes = append([]usagewire.Route(nil), minute.Routes...)
	sort.Slice(out.Routes, func(i, j int) bool { return out.Routes[i].RouteID < out.Routes[j].RouteID })
	if len(out.Routes) == 0 {
		out.Routes = nil
	}
	plain := func(h usagewire.Histogram) usagewire.Histogram {
		if len(h.Cells) == 0 {
			return usagewire.Histogram{}
		}
		return usagewire.Histogram{Layout: h.Layout, Cells: append([]uint64(nil), h.Cells...), SumNS: h.SumNS}
	}
	out.Engine, out.Total, out.Upstream = plain(minute.Engine), plain(minute.Total), plain(minute.Upstream)
	return out
}

func encode(minute usagewire.Minute) ([]byte, [32]byte, error) {
	encoded, err := json.Marshal(minute)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return encoded, sha256.Sum256(encoded), nil
}

func withinLimits(minute usagewire.Minute) bool {
	counts := func(c usagewire.Counts) bool {
		return c.Requests() <= MaxCount && c.Forwarded <= MaxCount && c.OriginFailed <= MaxCount && c.ResponseHeld <= MaxCount && c.Deferred <= MaxCount &&
			c.Allowed <= MaxCount && c.Observed <= MaxCount && c.BlockedValidation <= MaxCount && c.BlockedSecurity <= MaxCount &&
			c.BlockedPolicy <= MaxCount && c.BlockedRestriction <= MaxCount && c.Unavailable <= MaxCount
	}
	histogram := func(h usagewire.Histogram) bool {
		if h.SumNS > MaxSumNS {
			return false
		}
		var total uint64
		for _, cell := range h.Cells {
			if cell > MaxCount {
				return false
			}
			total += cell
		}
		return total <= MaxCount
	}
	if minute.Seq > 1<<62 || !counts(minute.Totals) || minute.Decisions > MaxCount || minute.Dropped.Events > MaxCount || minute.Dropped.Samples > MaxCount {
		return false
	}
	return histogram(minute.Engine) && histogram(minute.Total) && histogram(minute.Upstream)
}

func ordered(minutes []usagewire.Minute) []usagewire.Minute {
	rank := map[string]int{}
	for _, minute := range minutes {
		if _, known := rank[minute.Epoch]; !known {
			rank[minute.Epoch] = len(rank)
		}
	}
	out := append([]usagewire.Minute(nil), minutes...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Epoch != out[j].Epoch {
			return rank[out[i].Epoch] < rank[out[j].Epoch]
		}
		return out[i].Seq < out[j].Seq
	})
	return out
}

type span struct {
	From     uint64
	To       uint64
	OpenedAt time.Time
	After    time.Time
	Before   time.Time
}

func fill(gap span, seq uint64, minute time.Time) []span {
	if seq < gap.From || seq > gap.To {
		return []span{gap}
	}
	out := make([]span, 0, 2)
	if seq > gap.From {
		out = append(out, span{From: gap.From, To: seq - 1, OpenedAt: gap.OpenedAt, After: gap.After, Before: minute})
	}
	if seq < gap.To {
		out = append(out, span{From: seq + 1, To: gap.To, OpenedAt: gap.OpenedAt, After: minute, Before: gap.Before})
	}
	return out
}

func validStep(step string) bool {
	return step == "" || step == StepMinute || step == StepHour || step == StepDay
}

func stepSize(step string) time.Duration {
	switch step {
	case StepHour:
		return time.Hour
	case StepDay:
		return Day
	}
	return time.Minute
}

func bucketStart(at time.Time, query Query) time.Time {
	if query.Step == "" {
		return query.From.UTC()
	}
	return at.UTC().Truncate(stepSize(query.Step))
}

type bucketKey struct {
	site  string
	start int64
}

type bucketSet struct {
	query Query
	items map[bucketKey]*Bucket
}

func newBucketSet(query Query) *bucketSet {
	return &bucketSet{query: query, items: map[bucketKey]*Bucket{}}
}

func (b *bucketSet) add(site string, at time.Time, totals Totals) {
	start := bucketStart(at, b.query)
	if !b.query.BySite {
		site = ""
	}
	key := bucketKey{site: site, start: start.Unix()}
	found := b.items[key]
	if found == nil {
		found = &Bucket{SiteID: site, Start: start}
		b.items[key] = found
	}
	found.Totals.Merge(totals)
}

func (b *bucketSet) list() []Bucket {
	out := make([]Bucket, 0, len(b.items))
	for _, item := range b.items {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Start.Equal(out[j].Start) {
			return out[i].Start.Before(out[j].Start)
		}
		return out[i].SiteID < out[j].SiteID
	})
	return out
}

func overlaps(lower, upper, from, to time.Time) bool {
	if from.IsZero() && to.IsZero() {
		return true
	}
	return (to.IsZero() || lower.Before(to)) && (from.IsZero() || !upper.Before(from))
}

func sortRoutes(routes []RouteTotal) {
	sort.Slice(routes, func(i, j int) bool {
		left, right := routes[i].Counts.Requests()+routes[i].Counts.Deferred, routes[j].Counts.Requests()+routes[j].Counts.Deferred
		if left != right {
			return left > right
		}
		if routes[i].SiteID != routes[j].SiteID {
			return routes[i].SiteID < routes[j].SiteID
		}
		return routes[i].RouteID < routes[j].RouteID
	})
}

func scopeLimit(limit, most int) int {
	if limit < 1 || limit > most {
		return most
	}
	return limit
}
