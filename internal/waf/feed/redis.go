package feed

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"wafcore/internal/waf"
)

const (
	versionField   = "#v"
	publishedField = "#p"
)

var createScript = redis.NewScript(`
local v = redis.call('HGET', KEYS[1], '#v')
if not v then
  v = 1
  redis.call('HSET', KEYS[1], '#v', v, '#p', ARGV[1])
end
for i = 1, #KEYS do
  redis.call('PEXPIRE', KEYS[i], ARGV[2])
end
return tonumber(v)
`)

var putScript = redis.NewScript(`
local v = tonumber(redis.call('HGET', KEYS[1], '#v') or '0')
if redis.call('HEXISTS', KEYS[1], ARGV[1]) == 0 then
  local size = redis.call('HLEN', KEYS[1])
  if v > 0 then
    size = size - 2
  end
  if size >= tonumber(ARGV[4]) then
    return -1
  end
  v = redis.call('HINCRBY', KEYS[1], '#v', 1)
  redis.call('HSET', KEYS[1], '#p', ARGV[3], ARGV[1], string.format('%d', v) .. ' ' .. ARGV[2])
  redis.call('ZREM', KEYS[2], ARGV[1])
end
for i = 1, #KEYS do
  redis.call('PEXPIRE', KEYS[i], ARGV[5])
end
return v
`)

var dropScript = redis.NewScript(`
local v = redis.call('HGET', KEYS[1], '#v')
if not v then
  return 0
end
if redis.call('HDEL', KEYS[1], ARGV[1]) == 1 then
  v = redis.call('HINCRBY', KEYS[1], '#v', 1)
  redis.call('HSET', KEYS[1], '#p', ARGV[2])
  redis.call('ZADD', KEYS[2], v, ARGV[1])
  redis.call('ZREMRANGEBYRANK', KEYS[2], 0, -(tonumber(ARGV[4]) + 1))
end
for i = 1, #KEYS do
  redis.call('PEXPIRE', KEYS[i], ARGV[3])
end
return tonumber(v)
`)

var fetchedScript = redis.NewScript(`
if redis.call('HEXISTS', KEYS[1], '#v') == 0 then
  return 0
end
local last = redis.call('HGET', KEYS[3], ARGV[1])
if last then
  local at = tonumber(string.match(last, ' (%-?%d+)$'))
  if at and at > tonumber(ARGV[3]) then
    return 0
  end
end
redis.call('HSET', KEYS[3], ARGV[1], ARGV[2] .. ' ' .. ARGV[3])
for i = 1, #KEYS do
  redis.call('PEXPIRE', KEYS[i], ARGV[4])
end
return 1
`)

type RedisStore struct {
	client redis.UniversalClient
}

func NewRedisStore(client redis.UniversalClient) *RedisStore {
	return &RedisStore{client: client}
}

func keys(space Space, feedID string) []string {
	p := prefix(space)
	return []string{p + "f:" + feedID, p + "g:" + feedID, p + "d:" + feedID}
}

func millis(t time.Time) string {
	return strconv.FormatInt(t.UnixMilli(), 10)
}

func lifetime() string {
	return strconv.FormatInt(retention.Milliseconds(), 10)
}

func pair(value string) (int64, string, bool) {
	head, tail, ok := strings.Cut(value, " ")
	number, err := strconv.ParseInt(head, 10, 64)
	return number, tail, ok && err == nil
}

func (s *RedisStore) Create(ctx context.Context, space Space, feedID string, now time.Time) (int64, error) {
	return createScript.Run(ctx, s.client, keys(space, feedID), millis(now), lifetime()).Int64()
}

func (s *RedisStore) Put(ctx context.Context, space Space, feedID string, ip netip.Addr, marker string, now time.Time, limit int) (int64, error) {
	version, err := putScript.Run(ctx, s.client, keys(space, feedID), ip.String(), marker, millis(now), limit, lifetime()).Int64()
	if err == nil && version < 0 {
		return 0, ErrFull
	}
	return version, err
}

func (s *RedisStore) Drop(ctx context.Context, space Space, feedID string, ip netip.Addr, now time.Time) (int64, error) {
	return dropScript.Run(ctx, s.client, keys(space, feedID), ip.String(), millis(now), lifetime(), Tombstones).Int64()
}

func (s *RedisStore) Snapshot(ctx context.Context, space Space, feedID string) (Snapshot, error) {
	fields, err := s.client.HGetAll(ctx, keys(space, feedID)[0]).Result()
	if err != nil || len(fields) == 0 {
		return Snapshot{}, err
	}
	version, err1 := strconv.ParseInt(fields[versionField], 10, 64)
	published, err2 := strconv.ParseInt(fields[publishedField], 10, 64)
	if err1 != nil || err2 != nil || version < 1 {
		return Snapshot{}, errReply
	}
	out := Snapshot{Version: version, PublishedAt: time.UnixMilli(published).UTC(), Entries: make([]waf.FeedEntry, 0, len(fields)-2)}
	for field, value := range fields {
		if field == versionField || field == publishedField {
			continue
		}
		ip, err := netip.ParseAddr(field)
		since, marker, ok := pair(value)
		if err != nil || !ok {
			return Snapshot{}, errReply
		}
		out.Entries = append(out.Entries, waf.FeedEntry{IP: ip, Marker: marker, Since: since})
	}
	return out, nil
}

func (s *RedisStore) Gone(ctx context.Context, space Space, feedID string, ip netip.Addr) (int64, error) {
	score, err := s.client.ZScore(ctx, keys(space, feedID)[1], ip.String()).Result()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	return int64(score), err
}

func (s *RedisStore) Fetched(ctx context.Context, space Space, feedID string, fetch waf.FeedFetch) error {
	return fetchedScript.Run(ctx, s.client, keys(space, feedID), fetch.Device, fetch.Version, millis(fetch.At), lifetime()).Err()
}

func (s *RedisStore) Fetches(ctx context.Context, space Space, feedID string) ([]waf.FeedFetch, error) {
	fields, err := s.client.HGetAll(ctx, keys(space, feedID)[2]).Result()
	if err != nil {
		return nil, err
	}
	out := make([]waf.FeedFetch, 0, len(fields))
	for device, value := range fields {
		version, text, ok := pair(value)
		at, err := strconv.ParseInt(text, 10, 64)
		if !ok || err != nil {
			return nil, errReply
		}
		out = append(out, waf.FeedFetch{Device: device, Version: version, At: time.UnixMilli(at).UTC()})
	}
	slices.SortFunc(out, func(a, b waf.FeedFetch) int { return cmp.Compare(a.Device, b.Device) })
	return out, nil
}
