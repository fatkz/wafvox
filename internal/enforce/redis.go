package enforce

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	dedupeTTL  = 2 * DedupeWindow
	counterTTL = 2 * time.Hour
	recordTTL  = 2 * HistoryRetention
	listPage   = 256
)

var errReply = errors.New("unexpected store reply")

var observeScript = redis.NewScript(`
local now = tonumber(ARGV[1])
local seen = redis.call('GET', KEYS[1])
if seen and tonumber(seen) > tonumber(ARGV[11]) then
  return {1}
end
seen = redis.call('GET', KEYS[2])
if seen and tonumber(seen) > tonumber(ARGV[11]) then
  return {2}
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[26])
redis.call('SET', KEYS[2], ARGV[1], 'PX', ARGV[26])
local session = ARGV[4]
local has_s = session ~= ''
local has_i = ARGV[5] == '1'
local need = tonumber(ARGV[8])
local function count(key, cut)
  return redis.call('ZCOUNT', key, '(' .. cut, '+inf')
end
local function floored(key)
  local value = redis.call('GET', key)
  if value and tonumber(value) > tonumber(ARGV[9]) then
    return value
  end
  return ARGV[9]
end
local sc, sa, st, ic, ia, it = 0, 0, 0, 0, 0, 0
local icut = ARGV[9]
if has_s then
  redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', ARGV[10])
  redis.call('ZADD', KEYS[3], 'NX', ARGV[2], ARGV[3])
  redis.call('PEXPIRE', KEYS[3], ARGV[27])
  sc = count(KEYS[3], ARGV[9])
  sa = count(KEYS[3], ARGV[7])
  st = count(KEYS[3], floored(KEYS[9]))
end
if has_i then
  redis.call('ZREMRANGEBYSCORE', KEYS[4], '-inf', ARGV[10])
  redis.call('ZADD', KEYS[4], 'NX', ARGV[2], ARGV[3])
  redis.call('PEXPIRE', KEYS[4], ARGV[27])
  redis.call('ZREMRANGEBYSCORE', KEYS[5], '-inf', ARGV[10])
  if has_s then
    redis.call('ZADD', KEYS[5], 'GT', ARGV[2], session)
    redis.call('PEXPIRE', KEYS[5], ARGV[27])
  end
  ic = count(KEYS[4], ARGV[9])
  ia = count(KEYS[4], ARGV[7])
  icut = floored(KEYS[10])
  it = count(KEYS[4], icut)
end
local s_hit = has_s and st >= need
local i_hit = has_i and it >= need
local alerts = sa
if ia > alerts then
  alerts = ia
end
local inc = redis.call('HMGET', KEYS[6], 'id', 'opened', 'last', 'events', 'review')
local inc_id, inc_new, inc_opened, inc_events, inc_review = '', 0, '0', 0, '0'
if inc[1] and inc[3] and tonumber(inc[3]) > tonumber(ARGV[13]) then
  inc_id = inc[1]
  inc_opened = inc[2] or '0'
  inc_review = inc[5] or '0'
  inc_events = redis.call('HINCRBY', KEYS[6], 'events', 1)
  if now > tonumber(inc[3]) then
    redis.call('HSET', KEYS[6], 'last', ARGV[1])
  end
  redis.call('PEXPIRE', KEYS[6], ARGV[28])
elseif alerts >= tonumber(ARGV[6]) or s_hit or i_hit then
  inc_id = ARGV[15]
  inc_new = 1
  inc_opened = ARGV[1]
  inc_events = alerts
  if inc_events < 1 then
    inc_events = 1
  end
  redis.call('HSET', KEYS[6], 'id', inc_id, 'opened', ARGV[1], 'last', ARGV[1], 'events', inc_events, 'review', '0')
  redis.call('PEXPIRE', KEYS[6], ARGV[28])
end
local function keep(key)
  redis.call('PEXPIRE', key, ARGV[28], 'NX')
  redis.call('PEXPIRE', key, ARGV[28], 'GT')
end
local function current(key)
  local v = redis.call('HMGET', key, 'id', 'starts', 'expires', 'family', 'severity', 'incident', 'reason', 'imposed')
  if v[1] and v[3] and now < tonumber(v[3]) then
    return v
  end
  return false
end
local changed = false
local function create(slot, record, id, kind, subject)
  redis.call('HSET', slot, 'id', id, 'starts', ARGV[1], 'expires', ARGV[12], 'family', ARGV[21], 'severity', ARGV[22], 'incident', inc_id, 'reason', '', 'imposed', '')
  redis.call('PEXPIRE', slot, ARGV[28])
  redis.call('HSET', record, 'kind', kind, 'subject', subject, 'host', ARGV[18], 'method', ARGV[19], 'route', ARGV[20], 'family', ARGV[21], 'severity', ARGV[22], 'incident', inc_id, 'starts', ARGV[1], 'expires', ARGV[12], 'state', 'active')
  redis.call('PEXPIRE', record, ARGV[28])
  redis.call('ZADD', KEYS[13], ARGV[1], id)
  redis.call('ZADD', KEYS[14], ARGV[12], id)
  changed = true
  return {id, ARGV[1], ARGV[12], ARGV[21], ARGV[22], inc_id, '', ''}
end
local s_cur, s_new, i_cur, i_new, jobs, review = false, 0, false, 0, 0, 0
if has_s then
  s_cur = current(KEYS[7])
  if not s_cur and s_hit then
    s_cur = create(KEYS[7], KEYS[11], ARGV[16], 'session', session)
    s_new = 1
  end
end
if has_i then
  i_cur = current(KEYS[8])
  if i_hit then
    if ARGV[14] == '1' then
      if not i_cur then
        i_cur = create(KEYS[8], KEYS[12], ARGV[17], 'ip', ARGV[23])
        i_new = 1
        for index = 29, #ARGV do
          redis.call('ZADD', KEYS[15], ARGV[1], ARGV[index])
          jobs = jobs + 1
        end
        if jobs > 0 then
          redis.call('ZREMRANGEBYSCORE', KEYS[15], '-inf', ARGV[25])
          redis.call('PEXPIRE', KEYS[15], ARGV[28])
        end
      end
    elseif not s_cur and inc_review ~= '1' and redis.call('ZCOUNT', KEYS[5], '(' .. icut, '+inf') >= 2 then
      redis.call('HSET', KEYS[6], 'review', '1')
      inc_review = '1'
      review = 1
    end
  end
end
if changed then
  local old = redis.call('ZRANGEBYSCORE', KEYS[14], '-inf', ARGV[25], 'LIMIT', 0, 128)
  for _, id in ipairs(old) do
    redis.call('ZREM', KEYS[13], id)
    redis.call('ZREM', KEYS[14], id)
  end
  keep(KEYS[13])
  keep(KEYS[14])
  redis.call('PUBLISH', ARGV[24], ARGV[1])
end
local none = {'', '0', '0', '', '', '', '', ''}
local s = s_cur or none
local i = i_cur or none
return {0, sc, ic, inc_id, inc_new, inc_opened, inc_events, inc_review, review,
  s_new, s[1], s[2] or '0', s[3], s[4] or '', s[5] or '', s[6] or '', s[7] or '', s[8] or '',
  i_new, i[1], i[2] or '0', i[3], i[4] or '', i[5] or '', i[6] or '', i[7] or '', i[8] or '', jobs}
`)

var imposeScript = redis.NewScript(`
local found = redis.call('HGETALL', KEYS[1])
if #found > 0 then
  local out = {2}
  for index = 1, #found do
    out[index + 1] = found[index]
  end
  return out
end
local now = tonumber(ARGV[1])
if tonumber(ARGV[2]) <= now then
  return {0}
end
local v = redis.call('HMGET', KEYS[2], 'id', 'starts', 'expires', 'family', 'severity', 'incident', 'reason', 'imposed')
if v[1] and v[3] and now < tonumber(v[3]) then
  return {3, v[1], v[2] or '0', v[3], v[4] or '', v[5] or '', v[6] or '', v[7] or '', v[8] or ''}
end
redis.call('HSET', KEYS[2], 'id', ARGV[12], 'starts', ARGV[1], 'expires', ARGV[2], 'family', ARGV[8], 'severity', ARGV[9], 'incident', '', 'reason', ARGV[10], 'imposed', ARGV[11])
redis.call('PEXPIRE', KEYS[2], ARGV[14])
redis.call('HSET', KEYS[1], 'kind', ARGV[3], 'subject', ARGV[4], 'host', ARGV[5], 'method', ARGV[6], 'route', ARGV[7], 'family', ARGV[8], 'severity', ARGV[9], 'incident', '', 'starts', ARGV[1], 'expires', ARGV[2], 'state', 'active', 'reason', ARGV[10], 'imposed_by', ARGV[11])
redis.call('PEXPIRE', KEYS[1], ARGV[14])
redis.call('ZADD', KEYS[3], ARGV[1], ARGV[12])
redis.call('ZADD', KEYS[4], ARGV[2], ARGV[12])
local old = redis.call('ZRANGEBYSCORE', KEYS[4], '-inf', ARGV[15], 'LIMIT', 0, 128)
for _, id in ipairs(old) do
  redis.call('ZREM', KEYS[3], id)
  redis.call('ZREM', KEYS[4], id)
end
for index = 3, 4 do
  redis.call('PEXPIRE', KEYS[index], ARGV[14], 'NX')
  redis.call('PEXPIRE', KEYS[index], ARGV[14], 'GT')
end
redis.call('PUBLISH', ARGV[13], ARGV[1])
return {1}
`)

var revokeScript = redis.NewScript(`
local v = redis.call('HMGET', KEYS[1], 'state', 'expires')
if not v[1] or not v[2] or v[1] ~= 'active' or tonumber(ARGV[1]) >= tonumber(v[2]) then
  return 0
end
redis.call('HSET', KEYS[1], 'state', 'revoked', 'revoked_at', ARGV[1], 'reason', ARGV[2], 'revoked_by', ARGV[3])
if redis.call('HGET', KEYS[2], 'id') == ARGV[4] then
  redis.call('DEL', KEYS[2])
end
local floor = redis.call('GET', KEYS[3])
if not floor or tonumber(floor) < tonumber(ARGV[1]) then
  redis.call('SET', KEYS[3], ARGV[1], 'PX', ARGV[6])
end
redis.call('PUBLISH', ARGV[5], ARGV[1])
return 1
`)

type RedisStore struct {
	client redis.UniversalClient
}

func NewRedisStore(client redis.UniversalClient) *RedisStore {
	return &RedisStore{client: client}
}

func millis(t time.Time) string {
	return strconv.FormatInt(t.UnixMilli(), 10)
}

func span(d time.Duration) string {
	return strconv.FormatInt(d.Milliseconds(), 10)
}

func mark(on bool) string {
	if on {
		return "1"
	}
	return "0"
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

func instant(value any) (time.Time, bool) {
	n, ok := number(value)
	return time.UnixMilli(n).UTC(), ok
}

func (s *RedisStore) Observe(ctx context.Context, in Observation) (Outcome, error) {
	event, limits, now := in.Event, in.Limits, in.Now
	p := prefix(event.Tenant, event.Environment)
	scope := join(event.Host, event.Method, event.Route, event.Family, event.Severity)
	path := join(event.Host, event.Method, event.Route)
	bySession, byIP := "|"+escape(event.Session, "%|"), "|"+escape(event.IP, "%|")
	incidentKey := p + "n:s:" + scope + bySession
	if event.IPVerified {
		incidentKey = p + "n:i:" + scope + byIP
	}
	keys := []string{
		p + "e:" + event.EventID, p + "q:" + event.RequestID,
		p + "cs:" + scope + bySession, p + "ci:" + scope + byIP, p + "cv:" + scope + byIP,
		incidentKey,
		p + "as:" + path + bySession, p + "ai:" + path + byIP,
		p + "fs:" + path + bySession, p + "fi:" + path + byIP,
		p + "r:" + in.SessionRestrictionID, p + "r:" + in.IPRestrictionID,
		p + "rs", p + "rx", p + "jobs",
	}
	expires := now.Add(limits.Duration)
	args := make([]any, 0, 28+len(in.Targets))
	args = append(args,
		millis(now), millis(event.At), event.RequestID, event.Session, mark(event.IPVerified),
		limits.AlertCount, millis(now.Add(-limits.AlertWindow)), limits.BlockCount, millis(now.Add(-limits.BlockWindow)),
		millis(now.Add(-limits.retention())), millis(now.Add(-DedupeWindow)), millis(expires), millis(now.Add(-IncidentHold)),
		mark(in.Guarded), in.IncidentID, in.SessionRestrictionID, in.IPRestrictionID,
		event.Host, event.Method, event.Route, event.Family, event.Severity, event.IP,
		p+"changes", millis(now.Add(-HistoryRetention)), span(dedupeTTL), span(counterTTL), span(recordTTL+limits.Duration),
	)
	targets := in.Targets[:min(len(in.Targets), len(in.JobIDs))]
	for i, target := range targets {
		args = append(args, in.JobIDs[i]+"\n"+target+"\n"+in.IPRestrictionID)
	}
	reply, err := observeScript.Run(ctx, s.client, keys, args...).Slice()
	if err != nil {
		return Outcome{}, err
	}
	if len(reply) == 1 {
		switch code, _ := number(reply[0]); code {
		case 1:
			return Outcome{Excluded: ExcludedDuplicateEvent}, nil
		case 2:
			return Outcome{Excluded: ExcludedDuplicateDecision}, nil
		}
		return Outcome{}, errReply
	}
	if len(reply) != 28 {
		return Outcome{}, errReply
	}
	var out Outcome
	sessionCount, ok1 := number(reply[1])
	ipCount, ok2 := number(reply[2])
	if !ok1 || !ok2 {
		return Outcome{}, errReply
	}
	out.SessionCount, out.IPCount = int(sessionCount), int(ipCount)
	if id, _ := reply[3].(string); id != "" {
		opened, _ := number(reply[4])
		openedAt, ok3 := instant(reply[5])
		events, ok4 := number(reply[6])
		review, _ := reply[7].(string)
		if !ok3 || !ok4 {
			return Outcome{}, errReply
		}
		out.Alert = &Incident{ID: id, Opened: opened == 1, OpenedAt: openedAt, Events: int(events), Review: review == "1"}
	}
	review, _ := number(reply[8])
	out.Review = review == 1
	for _, part := range []struct {
		kind, subject string
		at            int
	}{{KindSession, event.Session, 9}, {KindIP, event.IP, 18}} {
		id, _ := reply[part.at+1].(string)
		if id == "" {
			continue
		}
		starts, ok3 := instant(reply[part.at+2])
		ends, ok4 := instant(reply[part.at+3])
		if !ok3 || !ok4 {
			return Outcome{}, errReply
		}
		item := Restriction{
			ID: id, Kind: part.kind, Subject: part.subject, Tenant: event.Tenant, Environment: event.Environment,
			Host: event.Host, Method: event.Method, Route: event.Route, StartsAt: starts, ExpiresAt: ends, State: StateActive,
		}
		item.Family, _ = reply[part.at+4].(string)
		item.Severity, _ = reply[part.at+5].(string)
		item.IncidentID, _ = reply[part.at+6].(string)
		item.Reason, _ = reply[part.at+7].(string)
		item.ImposedBy, _ = reply[part.at+8].(string)
		out.Active = append(out.Active, item)
		if created, _ := number(reply[part.at]); created == 1 {
			out.Created = append(out.Created, item)
		}
	}
	if planned, _ := number(reply[27]); planned > 0 {
		out.Jobs = make([]Job, len(targets))
		for i, target := range targets {
			out.Jobs[i] = Job{ID: in.JobIDs[i], RestrictionID: in.IPRestrictionID, Target: target, Kind: JobAdd, CreatedAt: now}
		}
	}
	return out, nil
}

func (s *RedisStore) Counts(ctx context.Context, scope Scope, session, ip string, since time.Time) (int, int, error) {
	p := prefix(scope.Tenant, scope.Environment)
	name := join(scope.Host, scope.Method, scope.Route, scope.Family, scope.Severity)
	floor := "(" + millis(since)
	var sessions, addresses *redis.IntCmd
	_, err := s.client.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		if ip != "" {
			addresses = pipe.ZCount(ctx, p+"ci:"+name+"|"+escape(ip, "%|"), floor, "+inf")
		}
		if session != "" {
			sessions = pipe.ZCount(ctx, p+"cs:"+name+"|"+escape(session, "%|"), floor, "+inf")
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	ipCount, sessionCount := 0, 0
	if addresses != nil {
		ipCount = int(addresses.Val())
	}
	if sessions != nil {
		sessionCount = int(sessions.Val())
	}
	return ipCount, sessionCount, nil
}

func decode(tenant, environment, id string, fields map[string]string) (Restriction, bool) {
	starts, err1 := strconv.ParseInt(fields["starts"], 10, 64)
	expires, err2 := strconv.ParseInt(fields["expires"], 10, 64)
	if err1 != nil || err2 != nil || fields["kind"] == "" {
		return Restriction{}, false
	}
	item := Restriction{
		ID: id, Kind: fields["kind"], Subject: fields["subject"], Tenant: tenant, Environment: environment,
		Host: fields["host"], Method: fields["method"], Route: fields["route"], Family: fields["family"], Severity: fields["severity"],
		IncidentID: fields["incident"], StartsAt: time.UnixMilli(starts).UTC(), ExpiresAt: time.UnixMilli(expires).UTC(),
		State: fields["state"], RevokedBy: fields["revoked_by"], Reason: fields["reason"], ImposedBy: fields["imposed_by"],
	}
	if revoked, err := strconv.ParseInt(fields["revoked_at"], 10, 64); err == nil {
		at := time.UnixMilli(revoked).UTC()
		item.RevokedAt = &at
	}
	return item, true
}

func (s *RedisStore) load(ctx context.Context, tenant, environment string, list []string) ([]Restriction, error) {
	if len(list) == 0 {
		return nil, nil
	}
	p := prefix(tenant, environment)
	cmds := make([]*redis.MapStringStringCmd, len(list))
	_, err := s.client.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for i, id := range list {
			cmds[i] = pipe.HGetAll(ctx, p+"r:"+id)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]Restriction, 0, len(list))
	for i, cmd := range cmds {
		if item, ok := decode(tenant, environment, list[i], cmd.Val()); ok {
			out = append(out, item)
		}
	}
	return out, nil
}

func (s *RedisStore) Active(ctx context.Context, tenant, environment string, now time.Time) ([]Restriction, error) {
	list, err := s.client.ZRangeArgs(ctx, redis.ZRangeArgs{Key: prefix(tenant, environment) + "rx", Start: "(" + millis(now), Stop: "+inf", ByScore: true}).Result()
	if err != nil {
		return nil, err
	}
	items, err := s.load(ctx, tenant, environment, list)
	if err != nil {
		return nil, err
	}
	out := items[:0]
	for _, item := range items {
		if item.State == StateActive && now.Before(item.ExpiresAt) {
			out = append(out, item)
		}
	}
	newest(out)
	return out, nil
}

func (s *RedisStore) Restrictions(ctx context.Context, tenant, environment string, now time.Time, limit int) ([]Restriction, error) {
	key := prefix(tenant, environment) + "rs"
	cut := now.Add(-HistoryRetention)
	var out []Restriction
	for from := int64(0); ; from += listPage {
		list, err := s.client.ZRangeArgs(ctx, redis.ZRangeArgs{Key: key, Start: from, Stop: from + listPage - 1, Rev: true}).Result()
		if err != nil {
			return nil, err
		}
		items, err := s.load(ctx, tenant, environment, list)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			if item.ExpiresAt.After(cut) {
				out = append(out, item)
			}
		}
		if len(list) < listPage || (limit > 0 && len(out) >= limit) {
			break
		}
	}
	newest(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *RedisStore) Revoke(ctx context.Context, tenant, environment, id, reason, actor string, now time.Time) (Restriction, bool, error) {
	items, err := s.load(ctx, tenant, environment, []string{id})
	if err != nil || len(items) == 0 {
		return Restriction{}, false, err
	}
	item := items[0]
	p := prefix(tenant, environment)
	slot, floor := p+"as:", p+"fs:"
	if item.Kind == KindIP {
		slot, floor = p+"ai:", p+"fi:"
	}
	name := join(item.Host, item.Method, item.Route, item.Subject)
	done, err := revokeScript.Run(ctx, s.client, []string{p + "r:" + id, slot + name, floor + name},
		millis(now), reason, actor, id, p+"changes", span(recordTTL)).Int()
	if err != nil {
		return Restriction{}, false, err
	}
	if done == 1 {
		at := now
		item.State, item.RevokedAt, item.RevokedBy, item.Reason = StateRevoked, &at, actor, reason
		return item, true, nil
	}
	items, err = s.load(ctx, tenant, environment, []string{id})
	if err != nil || len(items) == 0 {
		return Restriction{}, false, err
	}
	return items[0], false, nil
}

func (s *RedisStore) Impose(ctx context.Context, item Restriction, now time.Time) (Restriction, bool, error) {
	p := prefix(item.Tenant, item.Environment)
	slot := p + "as:"
	if item.Kind == KindIP {
		slot = p + "ai:"
	}
	keys := []string{p + "r:" + item.ID, slot + join(item.Host, item.Method, item.Route, item.Subject), p + "rs", p + "rx"}
	reply, err := imposeScript.Run(ctx, s.client, keys,
		millis(now), millis(item.ExpiresAt), item.Kind, item.Subject, item.Host, item.Method, item.Route, item.Family, item.Severity,
		item.Reason, item.ImposedBy, item.ID, p+"changes", span(recordTTL+MaxImposition), millis(now.Add(-HistoryRetention)),
	).Slice()
	if err != nil {
		return Restriction{}, false, err
	}
	if len(reply) == 0 {
		return Restriction{}, false, errReply
	}
	switch code, _ := number(reply[0]); code {
	case 0:
		return Restriction{}, false, nil
	case 1:
		return item, true, nil
	case 2:
		fields := make(map[string]string, len(reply)/2)
		for i := 1; i+1 < len(reply); i += 2 {
			name, _ := reply[i].(string)
			fields[name], _ = reply[i+1].(string)
		}
		known, ok := decode(item.Tenant, item.Environment, item.ID, fields)
		if !ok {
			return Restriction{}, false, errReply
		}
		return known, false, nil
	case 3:
		if len(reply) != 9 {
			return Restriction{}, false, errReply
		}
		starts, ok1 := instant(reply[2])
		ends, ok2 := instant(reply[3])
		if !ok1 || !ok2 {
			return Restriction{}, false, errReply
		}
		held := Restriction{
			Kind: item.Kind, Subject: item.Subject, Tenant: item.Tenant, Environment: item.Environment,
			Host: item.Host, Method: item.Method, Route: item.Route, StartsAt: starts, ExpiresAt: ends, State: StateActive,
		}
		held.ID, _ = reply[1].(string)
		held.Family, _ = reply[4].(string)
		held.Severity, _ = reply[5].(string)
		held.IncidentID, _ = reply[6].(string)
		held.Reason, _ = reply[7].(string)
		held.ImposedBy, _ = reply[8].(string)
		return held, false, nil
	}
	return Restriction{}, false, errReply
}

func (s *RedisStore) Jobs(ctx context.Context, tenant, environment string, now time.Time, limit int) ([]Job, error) {
	stop := int64(-1)
	if limit > 0 {
		stop = int64(limit) - 1
	}
	list, err := s.client.ZRangeArgsWithScores(ctx, redis.ZRangeArgs{Key: prefix(tenant, environment) + "jobs", Start: 0, Stop: stop, Rev: true}).Result()
	if err != nil {
		return nil, err
	}
	cut := now.Add(-HistoryRetention)
	out := make([]Job, 0, len(list))
	for _, entry := range list {
		member, _ := entry.Member.(string)
		parts := strings.Split(member, "\n")
		created := time.UnixMilli(int64(entry.Score)).UTC()
		if len(parts) != 3 || !created.After(cut) {
			continue
		}
		out = append(out, Job{ID: parts[0], Target: parts[1], RestrictionID: parts[2], Kind: JobAdd, CreatedAt: created})
	}
	newestJobs(out)
	return out, nil
}

func (s *RedisStore) Changes(ctx context.Context, tenant, environment string) (<-chan struct{}, error) {
	sub := s.client.Subscribe(ctx, prefix(tenant, environment)+"changes")
	if _, err := sub.Receive(ctx); err != nil {
		sub.Close()
		return nil, err
	}
	in := sub.ChannelWithSubscriptions()
	out := make(chan struct{}, 1)
	go func() {
		defer close(out)
		defer sub.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-in:
				if !ok {
					return
				}
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out, nil
}
