package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	SeverityHigh     = "HIGH"
	SeverityCritical = "CRITICAL"

	FloorThreshold = 5
	FloorDistinct  = 1
	FloorWindow    = 120 * time.Second
	FloorTTL       = 600 * time.Second
	MinWindow      = 10 * time.Second
	MinTTL         = 60 * time.Second
	MaxTTL         = 3600 * time.Second
	MaxThreshold   = 1000
	MaxMarks       = 1024

	EndpointProvider = "provider"
	EndpointOverride = "override"
	EndpointCustom   = "custom"
)

var ranks = map[string]int{"NONE": 0, "LOW": 1, "MEDIUM": 2, SeverityHigh: 3, SeverityCritical: 4}

type Policy struct {
	Severity  string
	Window    time.Duration
	Threshold int
	Distinct  int
	TTL       time.Duration
}

type Mark struct {
	ID       string
	At       time.Time
	Signal   string
	Severity string
}

type Tracker interface {
	Track(ctx context.Context, tenant, environment, subject string, mark Mark, now time.Time) ([]Mark, error)
}

func FloorPolicy() Policy {
	return Policy{Severity: SeverityHigh, Window: FloorWindow, Threshold: FloorThreshold, Distinct: FloorDistinct, TTL: FloorTTL}
}

func (a Automation) valid() bool {
	if _, known := ranks[a.Severity]; a.Severity != "" && !known {
		return false
	}
	for _, value := range []int{a.WindowSeconds, a.Threshold, a.DistinctSignals, a.TTLSeconds} {
		if value < 0 || value > 86400 {
			return false
		}
	}
	return true
}

func (a Automation) Policy() Policy {
	out := FloorPolicy()
	if ranks[a.Severity] > ranks[SeverityHigh] {
		out.Severity = a.Severity
	}
	if window := time.Duration(a.WindowSeconds) * time.Second; window > 0 && window < FloorWindow {
		out.Window = max(window, MinWindow)
	}
	if a.Threshold > FloorThreshold {
		out.Threshold = min(a.Threshold, MaxThreshold)
	}
	if a.DistinctSignals > FloorDistinct {
		out.Distinct = min(a.DistinctSignals, out.Threshold)
	}
	if ttl := time.Duration(a.TTLSeconds) * time.Second; ttl > 0 {
		out.TTL = min(max(ttl, MinTTL), MaxTTL)
	}
	return out
}

func (p Policy) Floor() bool {
	return p.Severity == SeverityHigh && p.Window == FloorWindow && p.Threshold == FloorThreshold && p.Distinct == FloorDistinct
}

func (p Policy) Met(marks []Mark, now time.Time) bool {
	least, since := ranks[p.Severity], now.Add(-p.Window)
	count, signals := 0, map[string]bool{}
	for _, mark := range marks {
		if ranks[mark.Severity] < least || !mark.At.After(since) || mark.At.After(now) {
			continue
		}
		count++
		signals[mark.Signal] = true
	}
	return count >= p.Threshold && len(signals) >= p.Distinct
}

func checkMark(subject string, mark Mark) error {
	if subject == "" || mark.ID == "" || mark.At.IsZero() || len(mark.ID) > 120 || len(mark.Signal) > 120 || len(mark.Severity) > 16 || strings.ContainsAny(mark.ID+mark.Signal+mark.Severity, "\n\x00") {
		return errors.New("refusal mark is invalid")
	}
	return nil
}

func (m *MemoryStore) Track(_ context.Context, tenant, environment, subject string, mark Mark, now time.Time) ([]Mark, error) {
	if err := checkMark(subject, mark); err != nil {
		return nil, err
	}
	key, since := tenant+"/"+environment+"/"+subject, now.Add(-FloorWindow)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.marks == nil {
		m.marks = map[string][]Mark{}
	}
	kept, seen := make([]Mark, 0, len(m.marks[key])+1), false
	for _, item := range m.marks[key] {
		if !item.At.After(since) {
			continue
		}
		seen = seen || item.ID == mark.ID
		kept = append(kept, item)
	}
	if !seen && mark.At.After(since) {
		kept = append(kept, mark)
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].At.Before(kept[j].At) })
	if len(kept) > MaxMarks {
		kept = kept[len(kept)-MaxMarks:]
	}
	if len(kept) == 0 {
		delete(m.marks, key)
		return nil, nil
	}
	m.marks[key] = kept
	return append([]Mark(nil), kept...), nil
}

var trackScript = redis.NewScript(`
local since = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', since)
if tonumber(ARGV[1]) > since then
	redis.call('ZADD', KEYS[1], 'NX', ARGV[1], ARGV[2])
end
redis.call('ZREMRANGEBYRANK', KEYS[1], 0, -(tonumber(ARGV[5]) + 1))
redis.call('PEXPIRE', KEYS[1], ARGV[4])
return redis.call('ZRANGE', KEYS[1], 0, -1, 'WITHSCORES')
`)

func (r *RedisStore) Track(ctx context.Context, tenant, environment, subject string, mark Mark, now time.Time) ([]Mark, error) {
	if err := checkMark(subject, mark); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(subject))
	base := prefix(tenant, environment) + "tally:" + hex.EncodeToString(sum[:16])
	mark.At = mark.At.UTC().Truncate(time.Millisecond)
	member := mark.ID + "\n" + mark.Severity + "\n" + mark.Signal
	rows, err := trackScript.Run(ctx, r.client, []string{base}, mark.At.UnixMilli(), member, now.Add(-FloorWindow).UnixMilli(), FloorWindow.Milliseconds()*2, MaxMarks).StringSlice()
	if err != nil {
		return nil, err
	}
	out := make([]Mark, 0, len(rows)/2)
	for i := 0; i+1 < len(rows); i += 2 {
		parts := strings.SplitN(rows[i], "\n", 3)
		score, err := strconv.ParseFloat(rows[i+1], 64)
		if len(parts) != 3 || err != nil {
			continue
		}
		out = append(out, Mark{ID: parts[0], Severity: parts[1], Signal: parts[2], At: time.UnixMilli(int64(score)).UTC()})
	}
	return out, nil
}
