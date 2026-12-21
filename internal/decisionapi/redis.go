package decisionapi

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

var reserveScript = redis.NewScript(`
local cur = redis.call('HMGET', KEYS[1], 'f', 'p')
if cur[1] then
  return {0, cur[1], cur[2]}
end
redis.call('HSET', KEYS[1], 'f', ARGV[1], 'p', ARGV[2])
redis.call('PEXPIRE', KEYS[1], ARGV[4])
redis.call('SET', KEYS[2], ARGV[3], 'PX', ARGV[5])
return {1, ARGV[1], ARGV[2]}
`)

var enqueueScript = redis.NewScript(`
local e = redis.call('HMGET', KEYS[1], 'f', 'r')
if e[1] then
  if e[1] == ARGV[1] then return {2, e[2]} end
  return {3, ''}
end
local o = redis.call('HMGET', KEYS[2], 'c', 'r')
if o[1] then
  if o[1] == ARGV[2] then return {2, o[2]} end
  return {3, ''}
end
local t = redis.call('TIME')
local floor = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000) - tonumber(ARGV[7])
if floor > 0 then
  redis.call('XTRIM', KEYS[3], 'MINID', floor)
end
if redis.call('XLEN', KEYS[3]) >= tonumber(ARGV[6]) then
  return {5, ''}
end
redis.call('XADD', KEYS[3], '*', 'e', ARGV[4])
redis.call('HSET', KEYS[1], 'f', ARGV[1], 'r', ARGV[3])
redis.call('PEXPIRE', KEYS[1], ARGV[5])
redis.call('HSET', KEYS[2], 'c', ARGV[2], 'r', ARGV[3])
redis.call('PEXPIRE', KEYS[2], ARGV[5])
return {1, ARGV[3]}
`)

var actionScript = redis.NewScript(`
local v = redis.call('HMGET', KEYS[1], 'base', 'state', 'expires_ms', 'checked_ms', 'level')
if not v[1] then
  return {}
end
local state = v[2]
if (state == 'pending' or state == 'submitted' or state == 'confirmed') and tonumber(v[3]) <= tonumber(ARGV[1]) then
  redis.call('HSET', KEYS[1], 'state', 'expired', 'level', 'none')
  return {v[1], 'expired', v[4] or '', 'none'}
end
return {v[1], state, v[4] or '', v[5] or ''}
`)

var revokeScript = redis.NewScript(`
local op = redis.call('HMGET', KEYS[1], 'a', 'f', 'r')
if op[1] then
  if op[1] == ARGV[1] and op[2] == ARGV[2] then return {2, op[3]} end
  return {3, ''}
end
local v = redis.call('HMGET', KEYS[2], 'state', 'expires_ms')
if not v[1] then
  return {4, ''}
end
local state = v[1]
if (state == 'pending' or state == 'submitted' or state == 'confirmed') and tonumber(v[2]) <= tonumber(ARGV[4]) then
  redis.call('HSET', KEYS[2], 'state', 'expired', 'level', 'none')
  state = 'expired'
end
if state == 'pending' or state == 'submitted' or state == 'confirmed' then
  redis.call('HSET', KEYS[2], 'state', 'revoking')
  redis.call('HSET', KEYS[1], 'a', ARGV[1], 'f', ARGV[2], 'r', ARGV[3], 'reason', ARGV[6], 'caller', ARGV[7], 'at_ms', ARGV[4])
  redis.call('PEXPIRE', KEYS[1], ARGV[5])
  redis.call('SADD', KEYS[3], ARGV[1])
  return {1, ARGV[3]}
end
return {3, ''}
`)

var settleScript = redis.NewScript(`
local done = 0
local ids = redis.call('SMEMBERS', KEYS[1])
for _, id in ipairs(ids) do
  local k = ARGV[2] .. id
  local v = redis.call('HMGET', k, 'state', 'provider')
  if v[1] == 'revoking' and v[2] == 'local' then
    redis.call('HSET', k, 'state', 'revoked', 'checked_ms', ARGV[1], 'level', 'removal_checked')
    redis.call('SREM', KEYS[1], id)
    done = done + 1
  elseif v[1] ~= 'revoking' then
    redis.call('SREM', KEYS[1], id)
  end
end
return done
`)

type RedisStore struct {
	client   redis.UniversalClient
	durable  bool
	limit    int
	lifetime time.Duration
}

func NewRedisStore(client redis.UniversalClient, durable bool) *RedisStore {
	return &RedisStore{client: client, durable: durable, limit: QueueLimit, lifetime: QueueTTL}
}

func (s *RedisStore) SetQueueLifetime(lifetime time.Duration) {
	s.lifetime = lifetime
}

func prefix(scope Scope) string {
	return "waf:{" + scope.Tenant + "/" + scope.Environment + "}:"
}

func ms(d time.Duration) string {
	return strconv.FormatInt(d.Milliseconds(), 10)
}

func (s *RedisStore) Reserve(ctx context.Context, scope Scope, requestID, fingerprint string, payload, record []byte, decisionID string) (Reservation, error) {
	p := prefix(scope)
	out, err := reserveScript.Run(ctx, s.client, []string{p + "req:" + requestID, p + "dec:" + decisionID}, fingerprint, payload, record, ms(ReplayTTL), ms(RecordTTL)).Slice()
	if err != nil {
		return Reservation{}, err
	}
	if len(out) != 3 {
		return Reservation{}, errors.New("unexpected store reply")
	}
	won, _ := out[0].(int64)
	stored, _ := out[1].(string)
	body, _ := out[2].(string)
	return Reservation{Won: won == 1, Fingerprint: stored, Payload: []byte(body)}, nil
}

func (s *RedisStore) Replay(ctx context.Context, scope Scope, requestID string) ([]byte, bool, error) {
	value, err := s.client.HGet(ctx, prefix(scope)+"req:"+requestID, "p").Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	return value, err == nil, err
}

func (s *RedisStore) PutRecord(ctx context.Context, scope Scope, decisionID string, record []byte) error {
	return s.client.Set(ctx, prefix(scope)+"dec:"+decisionID, record, RecordTTL).Err()
}

func (s *RedisStore) Record(ctx context.Context, scope Scope, decisionID string) ([]byte, bool, error) {
	value, err := s.client.Get(ctx, prefix(scope)+"dec:"+decisionID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	return value, err == nil, err
}

func (s *RedisStore) Enqueue(ctx context.Context, scope Scope, entry OutcomeEntry) (string, Status, error) {
	p := prefix(scope)
	out, err := enqueueScript.Run(ctx, s.client, []string{p + "evt:" + entry.EventID, p + "out:" + entry.DecisionID, p + "outcomes"},
		entry.Fingerprint, entry.Content, entry.Receipt, entry.Entry, ms(EventTTL), s.limit, ms(s.lifetime)).Slice()
	if err != nil {
		return "", 0, err
	}
	if len(out) != 2 {
		return "", 0, errors.New("unexpected store reply")
	}
	code, _ := out[0].(int64)
	receipt, _ := out[1].(string)
	status := Status(code)
	if status == Accepted && s.durable {
		synced, err := s.client.Do(ctx, "WAITAOF", 1, 0, 1000).Int64Slice()
		if err != nil {
			return "", 0, err
		}
		if len(synced) == 0 || synced[0] < 1 {
			return "", 0, errors.New("queue entry could not be written to disk")
		}
	}
	return receipt, status, nil
}

func (s *RedisStore) Outcomes(ctx context.Context, scope Scope, limit int) ([][]byte, error) {
	if limit < 1 {
		limit = 50
	}
	messages, err := s.client.XRevRangeN(ctx, prefix(scope)+"outcomes", "+", "-", int64(limit)).Result()
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(messages))
	for index := len(messages) - 1; index >= 0; index-- {
		if value, ok := messages[index].Values["e"].(string); ok {
			out = append(out, []byte(value))
		}
	}
	return out, nil
}

type actionBase struct {
	ActionID         string    `json:"action_id"`
	Provider         string    `json:"provider"`
	ParentID         string    `json:"parent_id,omitempty"`
	ConnectorID      string    `json:"connector_id,omitempty"`
	ConnectorVersion int       `json:"connector_version,omitempty"`
	ScopeDigest      string    `json:"scope_digest,omitempty"`
	ReasonCode       string    `json:"reason_code,omitempty"`
	RouteID          string    `json:"route_id"`
	ExpiresAt        time.Time `json:"expires_at"`
	ErrorCode        string    `json:"error_code,omitempty"`
	RemoteRef        string    `json:"remote_ref,omitempty"`
}

func (s *RedisStore) PutAction(ctx context.Context, scope Scope, action Action) (bool, error) {
	base, err := json.Marshal(actionBase{
		ActionID: action.ActionID, Provider: action.Provider, ParentID: action.ParentID, ConnectorID: action.ConnectorID, ConnectorVersion: action.ConnectorVersion,
		ScopeDigest: action.ScopeDigest, ReasonCode: action.ReasonCode, RouteID: action.RouteID, ExpiresAt: action.ExpiresAt, ErrorCode: action.ErrorCode, RemoteRef: action.RemoteRef,
	})
	if err != nil {
		return false, err
	}
	k := prefix(scope) + "act:" + action.ActionID
	created, err := s.client.HSetNX(ctx, k, "base", base).Result()
	if err != nil || !created {
		return false, err
	}
	fields := []any{"state", action.State, "provider", action.Provider, "expires_ms", action.ExpiresAt.UnixMilli(), "level", action.VerificationLevel}
	if action.CheckedAt != nil {
		fields = append(fields, "checked_ms", action.CheckedAt.UnixMilli())
	}
	return true, s.client.HSet(ctx, k, fields...).Err()
}

func (s *RedisStore) Action(ctx context.Context, scope Scope, id string, now time.Time) (Action, bool, error) {
	out, err := actionScript.Run(ctx, s.client, []string{prefix(scope) + "act:" + id}, now.UnixMilli()).Slice()
	if err != nil {
		return Action{}, false, err
	}
	if len(out) != 4 {
		return Action{}, false, nil
	}
	raw, _ := out[0].(string)
	var base actionBase
	if err := json.Unmarshal([]byte(raw), &base); err != nil {
		return Action{}, false, err
	}
	action := Action{
		ActionID: base.ActionID, Provider: base.Provider, ParentID: base.ParentID, ConnectorID: base.ConnectorID, ConnectorVersion: base.ConnectorVersion,
		ScopeDigest: base.ScopeDigest, ReasonCode: base.ReasonCode, RouteID: base.RouteID, ExpiresAt: base.ExpiresAt, ErrorCode: base.ErrorCode, RemoteRef: base.RemoteRef,
	}
	action.State, _ = out[1].(string)
	action.VerificationLevel, _ = out[3].(string)
	if text, _ := out[2].(string); text != "" {
		if value, err := strconv.ParseInt(text, 10, 64); err == nil {
			checked := time.UnixMilli(value).UTC()
			action.CheckedAt = &checked
		}
	}
	return action, true, nil
}

func (s *RedisStore) Revoke(ctx context.Context, scope Scope, req RevokeRequest) (string, Status, error) {
	p := prefix(scope)
	out, err := revokeScript.Run(ctx, s.client, []string{p + "op:" + req.OperationID, p + "act:" + req.ActionID, p + "revoking"},
		req.ActionID, req.Fingerprint, req.Receipt, req.Now.UnixMilli(), ms(OperationTTL), req.Reason, req.Caller).Slice()
	if err != nil {
		return "", 0, err
	}
	if len(out) != 2 {
		return "", 0, errors.New("unexpected store reply")
	}
	code, _ := out[0].(int64)
	receipt, _ := out[1].(string)
	return receipt, Status(code), nil
}

func (s *RedisStore) Settle(ctx context.Context, scope Scope, now time.Time) (int, error) {
	p := prefix(scope)
	done, err := settleScript.Run(ctx, s.client, []string{p + "revoking"}, now.UnixMilli(), p+"act:").Int()
	return done, err
}

func (s *RedisStore) Ping(ctx context.Context) error {
	return s.client.Ping(ctx).Err()
}
