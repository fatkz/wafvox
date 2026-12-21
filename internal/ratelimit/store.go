package ratelimit

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

var errReply = errors.New("unexpected store reply")

var takeScript = redis.NewScript(`
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local found = redis.call('HMGET', KEYS[1], 'n', 'reset')
local count = tonumber(found[1])
local reset = tonumber(found[2])
if not count or not reset or now >= reset or reset - now > window then
  count = 0
  reset = now + window
end
if count >= limit then
  return {0, count, reset}
end
count = count + 1
redis.call('HSET', KEYS[1], 'n', count, 'reset', reset)
redis.call('PEXPIRE', KEYS[1], reset - now)
return {1, count, reset}
`)

type Store struct {
	client redis.Scripter
}

func NewStore(client redis.Scripter) *Store {
	return &Store{client: client}
}

func number(value any) (int64, bool) {
	switch v := value.(type) {
	case int64:
		return v, true
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func (s *Store) Take(ctx context.Context, key string, rule Rule, now time.Time) (Result, error) {
	at := now.UnixMilli()
	reply, err := takeScript.Run(ctx, s.client, []string{key}, at, rule.Window.Milliseconds(), rule.Limit).Slice()
	if err != nil {
		return Result{}, err
	}
	if len(reply) != 3 {
		return Result{}, errReply
	}
	allowed, first := number(reply[0])
	count, second := number(reply[1])
	reset, third := number(reply[2])
	if !first || !second || !third {
		return Result{}, errReply
	}
	return Result{Allowed: allowed == 1, Count: int(count), RetryAfter: time.Duration(reset-at) * time.Millisecond}, nil
}
