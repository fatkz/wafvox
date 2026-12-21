package tasks

import "github.com/redis/go-redis/v9"

const luaLibrary = `
local P = ARGV[1]
local now = tonumber(ARGV[2])
local nows = ARGV[2]
local RET = 604800000

local function num(n)
  return string.format('%.0f', n)
end

local function load(id)
  local raw = redis.call('HGETALL', P .. 'a:' .. id)
  if #raw == 0 then
    return nil
  end
  local a = {}
  for i = 1, #raw, 2 do
    a[raw[i]] = raw[i + 1]
  end
  return a
end

local function dump(id)
  return redis.call('HGETALL', P .. 'a:' .. id)
end

local function put(a, ...)
  local args = {...}
  for i = 1, #args, 2 do
    a[args[i]] = args[i + 1]
  end
  redis.call('HSET', P .. 'a:' .. a.id, unpack(args))
end

local function visible(a)
  return a.fin == '0' or a.job ~= '' or tonumber(a.fin) + RET > now
end

local function slot(kind)
  if kind == 'add' then
    return 'add'
  elseif kind == 'remove' then
    return 'rem'
  end
  return 'ver'
end

local function class(a, kind)
  if kind == 'remove' then
    return 0
  end
  if kind == 'add' then
    if a.mode == 'dry_run' then
      return 3
    end
    return 2
  end
  return 1
end

local function qname(a)
  return a.lane .. '|' .. a.conn
end

local function mname(a)
  return a.conn .. '|' .. a.ip
end

local function place(a)
  local q = qname(a)
  if tonumber(a.due) <= now then
    redis.call('ZADD', P .. 'q:' .. q, num(tonumber(a.class) * 1e13 + tonumber(a.jseq)), a.id)
    redis.call('ZREM', P .. 'w:' .. q, a.id)
  else
    redis.call('ZADD', P .. 'w:' .. q, a.due, a.id)
    redis.call('ZREM', P .. 'q:' .. q, a.id)
  end
  redis.call('ZADD', P .. 'due', a.due, a.id)
  redis.call('SADD', P .. 'lc:' .. a.lane, a.conn)
  redis.call('ZADD', P .. 'lanes', 'NX', 0, a.lane)
end

local function dequeue(a)
  if a.job == '' then
    return
  end
  local q = qname(a)
  redis.call('ZREM', P .. 'q:' .. q, a.id)
  redis.call('ZREM', P .. 'w:' .. q, a.id)
  redis.call('ZREM', P .. 'due', a.id)
  redis.call('ZREM', P .. 'rm', a.id)
  redis.call('HINCRBY', P .. 'n', slot(a.job), -1)
  put(a, 'job', '', 'due', '0', 'redo', '0')
end

local function enqueue(a, kind, due)
  dequeue(a)
  local seq = redis.call('INCR', P .. 'seq')
  put(a, 'job', kind, 'class', num(class(a, kind)), 'jseq', num(seq), 'due', num(due))
  redis.call('HINCRBY', P .. 'n', slot(kind), 1)
  place(a)
  if kind == 'remove' or kind == 'uncheck' then
    redis.call('ZADD', P .. 'rm', a.exp_ms, a.id)
  end
end

local function requeue(a, due)
  put(a, 'due', num(due))
  place(a)
end

local function raise(kind, severity, subject, action, conn, code)
  local key = kind .. '|' .. subject
  if redis.call('HEXISTS', P .. 'alo', key) == 1 then
    return
  end
  local n = redis.call('INCR', P .. 'seq')
  local id = string.format('alr_%012.0f', n)
  redis.call('HSET', P .. 'al:' .. id, 'id', id, 'kind', kind, 'severity', severity, 'action', action, 'conn', conn, 'code', code, 'at', nows, 'open', '1')
  redis.call('ZADD', P .. 'alx', num(n), id)
  redis.call('HSET', P .. 'alo', key, id)
end

local function settle(kind, subject)
  local key = kind .. '|' .. subject
  local id = redis.call('HGET', P .. 'alo', key)
  if id then
    redis.call('HSET', P .. 'al:' .. id, 'open', '0', 'closed', nows)
    redis.call('HDEL', P .. 'alo', key)
    redis.call('ZADD', P .. 'alc', nows, id)
  end
end

local function flag(a)
  if a.overdue == '1' then
    return
  end
  put(a, 'overdue', '1', 'err', 'REMOVAL_OVERDUE', 'upd', nows)
  redis.call('SADD', P .. 'ov', a.id)
  raise('REMOVAL_OVERDUE', 'critical', a.id, a.id, a.conn, 'REMOVAL_OVERDUE')
end

local function finish(a)
  local state = 'expired'
  if a.cause == 'revoked' then
    state = 'revoked'
  elseif a.cause == 'failed' then
    state = 'failed'
  end
  local code = a.fcode
  if state == 'failed' and code == '' then
    code = 'ADD_FAILED'
  end
  if a.overdue == '1' then
    settle('REMOVAL_OVERDUE', a.id)
    redis.call('SREM', P .. 'ov', a.id)
  end
  put(a, 'state', state, 'err', code, 'overdue', '0', 'owned', '0', 'fin', nows, 'upd', nows)
  if redis.call('SREM', P .. 'orph', a.id) == 1 and redis.call('SCARD', P .. 'orph') == 0 then
    settle('TASK_OWNERLESS', 'tasks')
  end
  redis.call('ZREM', P .. 't', a.id)
  redis.call('ZREM', P .. 'rm', a.id)
  redis.call('ZADD', P .. 'done', nows, a.id)
end

local function conclude(a)
  if a.held == '1' then
    local m = mname(a)
    put(a, 'held', '0')
    if redis.call('EXISTS', P .. 'm:' .. m) == 1 then
      redis.call('SREM', P .. 'h:' .. m, a.id)
      if redis.call('SCARD', P .. 'h:' .. m) == 0 and redis.call('HGET', P .. 'm:' .. m, 'removing') ~= '1' then
        enqueue(a, 'remove', now)
        return
      end
    end
    finish(a)
    return
  end
  if a.maybe == '1' then
    enqueue(a, 'remove', now)
    return
  end
  finish(a)
end

local function retire(a, cause)
  if a.fin ~= '0' then
    return false
  end
  if a.cause == '' then
    put(a, 'cause', cause, 'upd', nows)
    if cause == 'revoked' and (a.state == 'pending' or a.state == 'submitted' or a.state == 'confirmed') then
      put(a, 'state', 'revoking')
    end
  end
  if a.job == 'remove' or a.job == 'uncheck' then
    return true
  end
  if a.job == 'add' or a.job == 'check' then
    local lk = P .. 'l:' .. a.lane
    local l = redis.call('HMGET', lk, 'action', 'until', 'call')
    if l[1] == a.id then
      if tonumber(l[2]) > now then
        return true
      end
      if l[3] == 'add' then
        put(a, 'maybe', '1')
      end
      redis.call('DEL', lk)
    end
    dequeue(a)
  end
  conclude(a)
  return true
end

local function reset(conn, ip, force)
  local m = conn .. '|' .. ip
  if redis.call('EXISTS', P .. 'm:' .. m) == 0 or redis.call('HGET', P .. 'm:' .. m, 'removing') == '1' then
    return false
  end
  local ids = redis.call('SMEMBERS', P .. 'h:' .. m)
  if #ids == 0 and not force then
    return false
  end
  table.sort(ids)
  for _, id in ipairs(ids) do
    local h = load(id)
    if h then
      put(h, 'held', '0', 'owned', '0', 'ref', '', 'pend', '', 'upd', nows)
      if h.fin == '0' and h.cause == '' and (h.job == '' or h.job == 'check') then
        put(h, 'state', 'pending', 'level', 'none', 'checked', '0', 'attempts', '0', 'epoch', num(tonumber(h.epoch) + 1))
        enqueue(h, 'add', now)
      end
    end
  end
  redis.call('DEL', P .. 'm:' .. m, P .. 'h:' .. m, P .. 'k:' .. m)
  redis.call('SREM', P .. 'mx:' .. conn, ip)
  return true
end

local function takeover(lane)
  local lk = P .. 'l:' .. lane
  local l = redis.call('HMGET', lk, 'until', 'action', 'call')
  if not l[1] then
    return true
  end
  if tonumber(l[1]) > now then
    return false
  end
  if l[3] == 'add' and l[2] and l[2] ~= '' and redis.call('EXISTS', P .. 'a:' .. l[2]) == 1 then
    redis.call('HSET', P .. 'a:' .. l[2], 'maybe', '1')
  end
  redis.call('DEL', lk)
  return true
end

local function ledger(m, ref, proven)
  redis.call('HSET', P .. 'm:' .. m, 'ref', ref, 'op', '', 'removing', '0', 'proven', proven)
end

local function leased(a)
  local l = redis.call('HMGET', P .. 'l:' .. a.lane, 'action', 'until')
  return l[1] == a.id and tonumber(l[2]) > now
end

local function inflight(m)
  if redis.call('EXISTS', P .. 'k:' .. m) == 1 then
    return true
  end
  local e = redis.call('HMGET', P .. 'm:' .. m, 'op', 'removing', 'proven')
  if not e[2] or e[2] == '1' then
    return false
  end
  local ids = redis.call('SMEMBERS', P .. 'h:' .. m)
  if #ids == 0 then
    return false
  end
  if e[1] ~= '' or e[3] ~= '1' then
    return true
  end
  for _, id in ipairs(ids) do
    local h = load(id)
    if h and h.fin == '0' and (h.job ~= '' or h.state == 'submitted' or leased(h)) then
      return true
    end
  end
  return false
end

local function known(operation)
  local o = redis.call('HMGET', P .. 'op:' .. operation, 'target', 'reason', 'receipt', 'at', 'children')
  if o[1] and tonumber(o[4]) + RET > now then
    return o
  end
  return nil
end

local function record(operation, target, reason, receipt, children)
  local key = P .. 'op:' .. operation
  redis.call('HSET', key, 'target', target, 'reason', reason, 'receipt', receipt, 'at', nows, 'children', children)
  redis.call('PEXPIRE', key, RET + 86400000)
end

local function withdraw(a, reason, actor)
  if a.fin ~= '0' then
    return false
  end
  if a.rreason == '' then
    put(a, 'rreason', reason, 'rby', actor)
  end
  put(a, 'upd', nows)
  retire(a, 'revoked')
  return true
end
`

const luaPlan = `
local limit = tonumber(ARGV[3])
local parent = ARGV[4]
local ip = ARGV[5]
local count = tonumber(ARGV[13])
local owner = ARGV[14 + count * 6] or ''
local orphan = '0'
if owner ~= '' and redis.call('HEXISTS', P .. 'gone', owner) == 1 then
  owner, orphan = '', '1'
end
local found = {}
local fresh = 0
for i = 1, count do
  local base = 14 + (i - 1) * 6
  local id = redis.call('HGET', P .. 'p:' .. parent, ARGV[base + 1])
  if id and redis.call('EXISTS', P .. 'a:' .. id) == 1 then
    found[i] = id
  else
    fresh = fresh + 1
  end
end
if fresh > 0 and tonumber(redis.call('HGET', P .. 'n', 'add') or '0') > limit then
  return {0}
end
local out = {1}
for i = 1, count do
  local base = 14 + (i - 1) * 6
  local id, conn, ver, provider, lane, mode = ARGV[base], ARGV[base + 1], ARGV[base + 2], ARGV[base + 3], ARGV[base + 4], ARGV[base + 5]
  if tonumber(ver) > tonumber(redis.call('HGET', P .. 'cv', conn) or '0') then
    redis.call('HSET', P .. 'cv', conn, ver)
  end
  local paused = redis.call('HGET', P .. 'pc', conn)
  if paused and tonumber(ver) > tonumber(paused) then
    redis.call('HDEL', P .. 'pc', conn)
    settle('CONNECTOR_AUTH_FAILED', conn)
  end
  if found[i] then
    out[#out + 1] = 0
    out[#out + 1] = dump(found[i])
  else
    local born = num(redis.call('INCR', P .. 'seq'))
    redis.call('HSET', P .. 'a:' .. id, 'id', id, 'parent', parent, 'conn', conn, 'ver', ver, 'provider', provider, 'lane', lane, 'mode', mode,
      'ip', ip, 'scope', ARGV[6], 'route', ARGV[7], 'reason', ARGV[8], 'digest', ARGV[9], 'req', ARGV[10], 'exp', ARGV[11], 'exp_ms', ARGV[12],
      'born', born, 'state', 'pending', 'level', 'none', 'err', '', 'ref', '', 'pend', '', 'cause', '', 'fcode', '', 'job', '',
      'checked', '0', 'upd', nows, 'due', '0', 'fin', '0', 'jseq', '0', 'class', '0', 'owned', '0', 'foreign', '0', 'overdue', '0',
      'held', '0', 'maybe', '0', 'redo', '0', 'attempts', '0', 'conflicts', '0', 'epoch', '0', 'rreason', '', 'rby', '', 'steps', '',
      'owner', owner, 'orphan', orphan)
    if orphan == '1' then
      redis.call('SADD', P .. 'orph', id)
      raise('TASK_OWNERLESS', 'high', 'tasks', '', '', 'TASK_OWNERLESS')
    end
    redis.call('HSET', P .. 'p:' .. parent, conn, id)
    redis.call('ZADD', P .. 'pz:' .. parent, born, id)
    redis.call('ZADD', P .. 'all', born, id)
    redis.call('ZADD', P .. 'ci:' .. conn .. '|' .. ip, born, id)
    redis.call('ZADD', P .. 't', ARGV[12], id)
    enqueue(load(id), 'add', now)
    out[#out + 1] = 1
    out[#out + 1] = dump(id)
  end
end
return out
`

const luaTick = `
local limit = tonumber(ARGV[4])
local changed, seen = {}, {}
local function mark(id)
  if not seen[id] then
    seen[id] = true
    changed[#changed + 1] = id
  end
end
for _, id in ipairs(redis.call('ZRANGEBYSCORE', P .. 'rm', '-inf', num(now - tonumber(ARGV[3])), 'LIMIT', 0, limit)) do
  redis.call('ZREM', P .. 'rm', id)
  local a = load(id)
  if a and (a.job == 'remove' or a.job == 'uncheck') and a.overdue ~= '1' then
    flag(a)
    mark(id)
  end
end
for _, id in ipairs(redis.call('ZRANGEBYSCORE', P .. 't', '-inf', nows, 'LIMIT', 0, limit)) do
  redis.call('ZREM', P .. 't', id)
  local a = load(id)
  if a and retire(a, 'expired') then
    mark(id)
  end
end
local cut = num(now - RET)
for _, id in ipairs(redis.call('ZRANGEBYSCORE', P .. 'done', '-inf', cut, 'LIMIT', 0, limit)) do
  local a = load(id)
  if not a then
    redis.call('ZREM', P .. 'done', id)
  elseif a.job == '' then
    redis.call('DEL', P .. 'a:' .. id)
    redis.call('ZREM', P .. 'done', id)
    redis.call('ZREM', P .. 't', id)
    redis.call('ZREM', P .. 'rm', id)
    redis.call('SREM', P .. 'ov', id)
    redis.call('ZREM', P .. 'all', id)
    redis.call('ZREM', P .. 'pz:' .. a.parent, id)
    if redis.call('HGET', P .. 'p:' .. a.parent, a.conn) == id then
      redis.call('HDEL', P .. 'p:' .. a.parent, a.conn)
    end
    redis.call('ZREM', P .. 'ci:' .. mname(a), id)
  end
end
for _, id in ipairs(redis.call('ZRANGEBYSCORE', P .. 'alc', '-inf', cut, 'LIMIT', 0, limit)) do
  redis.call('DEL', P .. 'al:' .. id)
  redis.call('ZREM', P .. 'alx', id)
  redis.call('ZREM', P .. 'alc', id)
end
local out = {}
for _, id in ipairs(changed) do
  local raw = dump(id)
  if #raw > 0 then
    out[#out + 1] = raw
  end
end
return out
`

const luaLease = `
local function decide(a)
  local m = mname(a)
  local entry = nil
  if redis.call('EXISTS', P .. 'm:' .. m) == 1 then
    entry = redis.call('HMGET', P .. 'm:' .. m, 'ref', 'op', 'removing')
  end
  local claim = redis.call('EXISTS', P .. 'k:' .. m) == 1
  local kind = a.job
  local function grant(call, ref, op, claimed)
    local token = num(redis.call('INCR', P .. 'fence'))
    redis.call('HSET', P .. 'l:' .. a.lane, 'token', token, 'until', num(now + tonumber(ARGV[4])), 'action', a.id, 'kind', kind, 'call', call, 'worker', ARGV[3])
    local version = tonumber(a.ver)
    local latest = tonumber(redis.call('HGET', P .. 'cv', a.conn) or '0')
    if latest > version then
      version = latest
    end
    return {2, token, kind, call, ref or '', op or '', claimed and '1' or '0', num(version), dump(a.id)}
  end
  local function settled()
    put(a, 'upd', nows)
    return {1, kind, dump(a.id)}
  end
  local late = a.cause ~= '' or now >= tonumber(a.exp_ms)
  if kind == 'add' or kind == 'check' then
    if late then
      if a.cause == '' then
        put(a, 'cause', 'expired')
      end
      dequeue(a)
      conclude(a)
      return settled()
    end
    if kind == 'add' and a.mode == 'dry_run' then
      return grant('preview', '', '', false)
    end
    if not entry then
      if kind == 'add' then
        return grant('add', '', '', claim)
      end
      return grant('status', a.ref, a.pend, claim)
    end
    if kind == 'add' and entry[3] == '1' then
      requeue(a, now + tonumber(ARGV[5]))
      return settled()
    end
    if kind == 'add' and a.redo == '1' then
      return grant('add', entry[1], entry[2], true)
    end
    return grant('status', entry[1], entry[2], true)
  end
  if kind == 'remove' then
    if not entry then
      if a.maybe ~= '1' then
        dequeue(a)
        finish(a)
        return settled()
      end
      return grant('remove', '', '', claim)
    end
    if redis.call('SCARD', P .. 'h:' .. m) > 0 then
      dequeue(a)
      finish(a)
      return settled()
    end
    redis.call('HSET', P .. 'm:' .. m, 'removing', '1')
    return grant('remove', entry[1], entry[2], true)
  end
  if not entry then
    return grant('status', a.ref, a.pend, claim)
  end
  return grant('status', entry[1], entry[2], true)
end

local halt = redis.call('HGET', P .. 'halt', 'level') or ''
local ranges = {{'0', '(40000000000000'}}
if halt == 'adds' then
  ranges = {{'0', '(20000000000000'}, {'30000000000000', '(40000000000000'}}
elseif halt == 'all' then
  ranges = {{'10000000000000', '(20000000000000'}, {'30000000000000', '(40000000000000'}}
end
for _, lane in ipairs(redis.call('ZRANGE', P .. 'lanes', 0, -1)) do
  if takeover(lane) then
    local best, score = nil, nil
    local live = 0
    for _, conn in ipairs(redis.call('SMEMBERS', P .. 'lc:' .. lane)) do
      local q = lane .. '|' .. conn
      for _, id in ipairs(redis.call('ZRANGEBYSCORE', P .. 'w:' .. q, '-inf', nows)) do
        local v = redis.call('HMGET', P .. 'a:' .. id, 'class', 'jseq')
        if v[1] and v[2] then
          redis.call('ZADD', P .. 'q:' .. q, num(tonumber(v[1]) * 1e13 + tonumber(v[2])), id)
        end
        redis.call('ZREM', P .. 'w:' .. q, id)
      end
      local ready = redis.call('ZCARD', P .. 'q:' .. q)
      if ready == 0 and redis.call('ZCARD', P .. 'w:' .. q) == 0 then
        redis.call('SREM', P .. 'lc:' .. lane, conn)
      else
        live = live + 1
        if ready > 0 and redis.call('HEXISTS', P .. 'pc', conn) == 0 then
          local hold = redis.call('HGET', P .. 'ch', q)
          if not hold or tonumber(hold) <= now then
            for _, range in ipairs(ranges) do
              local top = redis.call('ZRANGEBYSCORE', P .. 'q:' .. q, range[1], range[2], 'WITHSCORES', 'LIMIT', 0, 1)
              if top[1] and (not score or tonumber(top[2]) < score) then
                best, score = top[1], tonumber(top[2])
              end
            end
          end
        end
      end
    end
    if live == 0 then
      redis.call('ZREM', P .. 'lanes', lane)
    elseif best then
      local a = load(best)
      if not a then
        redis.call('ZREM', P .. 'due', best)
        for _, conn in ipairs(redis.call('SMEMBERS', P .. 'lc:' .. lane)) do
          redis.call('ZREM', P .. 'q:' .. lane .. '|' .. conn, best)
        end
        return {0}
      end
      redis.call('ZADD', P .. 'lanes', num(redis.call('INCR', P .. 'seq')), lane)
      return decide(a)
    end
  end
end
return {0}
`

const luaComplete = `
local lane, token, id, result = ARGV[3], ARGV[4], ARGV[5], ARGV[6]
local lk = P .. 'l:' .. lane
local l = redis.call('HMGET', lk, 'token', 'action', 'kind')
if not l[1] or l[1] ~= token or l[2] ~= id then
  return {0}
end
redis.call('DEL', lk)
local a = load(id)
if not a or a.job ~= l[3] then
  return {0}
end
local m = mname(a)
local mk, hk, kk = P .. 'm:' .. m, P .. 'h:' .. m, P .. 'k:' .. m
local level, ref, op, code = ARGV[7], ARGV[8], ARGV[9], ARGV[10]
local checked = ARGV[11]
if checked == '0' then
  checked = nows
end
local due = now + tonumber(ARGV[12])
put(a, 'upd', nows)
if ARGV[16] == '1' then
  put(a, 'maybe', '1')
end
if ARGV[17] == '1' then
  redis.call('SET', kk, '1')
end
if ARGV[15] == '1' then
  put(a, 'conflicts', num(tonumber(a.conflicts) + 1))
else
  put(a, 'conflicts', '0')
end
if ARGV[18] == '1' then
  local version = tonumber(ARGV[19])
  local prior = tonumber(redis.call('HGET', P .. 'pc', a.conn) or '0')
  if prior > version then
    version = prior
  end
  redis.call('HSET', P .. 'pc', a.conn, num(version))
  raise('CONNECTOR_AUTH_FAILED', 'high', a.conn, '', a.conn, code)
end
if tonumber(ARGV[13]) > 0 then
  redis.call('HSET', P .. 'ch', qname(a), num(now + tonumber(ARGV[13])))
end
local function exists()
  return redis.call('EXISTS', mk) == 1
end
local function join()
  if not exists() then
    ledger(m, '', '0')
    redis.call('SADD', P .. 'mx:' .. a.conn, a.ip)
  end
  if ref ~= '' then
    redis.call('HSET', mk, 'ref', ref)
  end
  redis.call('SADD', hk, a.id)
  put(a, 'held', '1')
  redis.call('DEL', kk)
end
local function drop()
  if exists() and redis.call('SCARD', hk) == 0 then
    redis.call('DEL', mk, hk)
    redis.call('SREM', P .. 'mx:' .. a.conn, a.ip)
  end
end
local function late()
  if (a.job == 'remove' or a.job == 'uncheck') and now >= tonumber(a.exp_ms) then
    flag(a)
  end
end
local function rise()
  if a.state == 'pending' or a.state == 'submitted' then
    put(a, 'state', 'confirmed')
  end
end
local function note()
  if op ~= '' then
    put(a, 'pend', op)
    if exists() then
      redis.call('HSET', mk, 'op', op)
    end
  end
end
local function again()
  put(a, 'attempts', num(tonumber(a.attempts) + 1))
end
if result == 'preview' then
  put(a, 'steps', ARGV[20])
  dequeue(a)
elseif result == 'ours' then
  join()
  redis.call('HSET', mk, 'op', '', 'proven', '1')
  put(a, 'owned', '1', 'foreign', '0', 'maybe', '0', 'ref', redis.call('HGET', mk, 'ref'), 'pend', '', 'err', '', 'attempts', '0', 'level', level, 'checked', checked)
  rise()
  dequeue(a)
elseif result == 'foreign' then
  if a.held == '1' then
    put(a, 'held', '0')
    if exists() then
      redis.call('SREM', hk, a.id)
      if redis.call('HGET', mk, 'removing') ~= '1' then
        drop()
      end
    end
  end
  if a.maybe == '1' and redis.call('EXISTS', kk) == 0 then
    raise('OWNERSHIP_UNPROVEN', 'medium', a.id, a.id, a.conn, 'OWNERSHIP_UNPROVEN')
  end
  redis.call('DEL', kk)
  put(a, 'owned', '0', 'foreign', '1', 'maybe', '0', 'ref', '', 'pend', '', 'err', '', 'attempts', '0', 'level', 'membership_checked', 'checked', checked)
  rise()
  dequeue(a)
elseif result == 'pending' then
  join()
  if op ~= '' then
    redis.call('HSET', mk, 'op', op)
  end
  local e = redis.call('HMGET', mk, 'ref', 'op')
  local owned = '0'
  if e[1] ~= '' or e[2] ~= '' then
    owned = '1'
  end
  put(a, 'owned', owned, 'foreign', '0', 'maybe', '0', 'ref', e[1], 'pend', e[2], 'err', '', 'level', level)
  if a.redo ~= '1' then
    put(a, 'attempts', '0')
  end
  if a.state == 'pending' then
    put(a, 'state', 'submitted')
  end
  enqueue(a, 'check', due)
elseif result == 'poll' then
  note()
  again()
  requeue(a, due)
elseif result == 'retry' then
  if a.overdue ~= '1' then
    put(a, 'err', code)
  end
  if ARGV[14] == '1' then
    again()
  end
  requeue(a, due)
  late()
elseif result == 'fail' then
  put(a, 'err', code, 'fcode', code)
  if a.cause == '' then
    put(a, 'cause', 'failed')
  end
  dequeue(a)
elseif result == 'keep' then
  dequeue(a)
elseif result == 'stale' then
  reset(a.conn, a.ip, true)
  a = load(id)
  requeue(a, now)
elseif result == 'absent' then
  drop()
  redis.call('DEL', kk)
  local proof = 'removal_checked'
  if level == 'accepted' then
    proof = 'accepted'
  end
  put(a, 'owned', '0', 'maybe', '0', 'pend', '', 'level', proof, 'checked', checked)
  dequeue(a)
  finish(a)
elseif result == 'lost' then
  drop()
  redis.call('DEL', kk)
  put(a, 'owned', '0', 'maybe', '0', 'pend', '', 'fcode', 'OWNERSHIP_LOST')
  raise('OWNERSHIP_LOST', 'high', a.id, a.id, a.conn, 'OWNERSHIP_LOST')
  dequeue(a)
  finish(a)
elseif result == 'again' then
  again()
  enqueue(a, 'remove', due)
  late()
elseif result == 'await' then
  note()
  put(a, 'attempts', '0')
  enqueue(a, 'uncheck', due)
elseif result == 'redo' then
  again()
  if a.job == 'check' then
    enqueue(a, 'add', due)
    put(a, 'redo', '1')
  elseif a.job == 'uncheck' then
    enqueue(a, 'remove', due)
  else
    requeue(a, due)
  end
end
if a.cause ~= '' and a.fin == '0' then
  if a.job == 'add' or a.job == 'check' then
    dequeue(a)
    conclude(a)
  elseif a.job == '' then
    conclude(a)
  end
end
return {1, dump(id)}
`

const luaHold = `
if not takeover(ARGV[3]) then
  return {0}
end
local token = num(redis.call('INCR', P .. 'fence'))
redis.call('HSET', P .. 'l:' .. ARGV[3], 'token', token, 'until', num(now + tonumber(ARGV[5])), 'action', '', 'kind', '', 'call', 'hold', 'worker', ARGV[4])
return {1, token}
`

const luaRelease = `
if redis.call('HGET', P .. 'l:' .. ARGV[3], 'token') == ARGV[4] then
  redis.call('DEL', P .. 'l:' .. ARGV[3])
end
return 1
`

const luaRevoke = `
local o = known(ARGV[4])
local target = 'a:' .. ARGV[3]
if o then
  if o[1] == target and o[2] == ARGV[5] then
    return {2, o[3]}
  end
  return {3, ''}
end
local a = load(ARGV[3])
if not a or not visible(a) then
  return {4, ''}
end
record(ARGV[4], target, ARGV[5], ARGV[7], '')
if withdraw(a, ARGV[5], ARGV[6]) then
  return {1, ARGV[7], dump(a.id)}
end
return {1, ARGV[7]}
`

const luaRevokeParent = `
local o = known(ARGV[4])
local target = 'p:' .. ARGV[3]
if o then
  if o[1] == target and o[2] == ARGV[5] then
    return {2, o[5]}
  end
  return {3, ''}
end
local children, records = {}, {}
for _, id in ipairs(redis.call('ZRANGE', P .. 'pz:' .. ARGV[3], 0, -1)) do
  local a = load(id)
  if a and visible(a) then
    children[#children + 1] = id
    records[#records + 1] = a
  end
end
if #children == 0 then
  return {4, ''}
end
local joined = table.concat(children, '\n')
record(ARGV[4], target, ARGV[5], ARGV[7], joined)
local out = {1, joined}
for _, a in ipairs(records) do
  if withdraw(a, ARGV[5], ARGV[6]) then
    out[#out + 1] = dump(a.id)
  end
end
return out
`

const luaResumeConnector = `
redis.call('HDEL', P .. 'pc', ARGV[3])
settle('CONNECTOR_AUTH_FAILED', ARGV[3])
return 1
`

const luaRaise = `
raise(ARGV[3], ARGV[4], ARGV[5], ARGV[6], ARGV[7], ARGV[8])
return 1
`

const luaSettle = `
settle(ARGV[3], ARGV[4])
return 1
`

const luaStats = `
local n = redis.call('HMGET', P .. 'n', 'add', 'rem', 'ver')
local depth = {}
for _, lane in ipairs(redis.call('ZRANGE', P .. 'lanes', 0, -1)) do
  local total = 0
  for _, conn in ipairs(redis.call('SMEMBERS', P .. 'lc:' .. lane)) do
    local q = lane .. '|' .. conn
    total = total + redis.call('ZCARD', P .. 'q:' .. q) + redis.call('ZCARD', P .. 'w:' .. q)
  end
  if total > 0 then
    depth[#depth + 1] = lane
    depth[#depth + 1] = num(total)
  end
end
local oldest = redis.call('ZRANGE', P .. 'due', 0, 0, 'WITHSCORES')
return {n[1] or '0', n[2] or '0', n[3] or '0', oldest[2] or '', redis.call('SCARD', P .. 'ov'), redis.call('HKEYS', P .. 'pc'), redis.call('HGET', P .. 'halt', 'level') or '', depth, redis.call('SCARD', P .. 'orph')}
`

const luaRepair = `
local conn, ip = ARGV[4], ARGV[5]
if ARGV[3] == 'readd' then
  if inflight(conn .. '|' .. ip) then
    return 'inflight'
  end
  if reset(conn, ip, false) then
    return 'readded'
  end
  return 'none'
end
local m = conn .. '|' .. ip
if ARGV[3] ~= 'adopt' or redis.call('EXISTS', P .. 'm:' .. m) == 1 then
  return 'none'
end
local waiting, last, busy, unclear = {}, nil, false, false
for _, id in ipairs(redis.call('ZRANGE', P .. 'ci:' .. m, 0, -1)) do
  local a = load(id)
  if a and a.mode == 'live' then
    if a.job == 'remove' or a.job == 'uncheck' then
      busy = true
    elseif a.fin == '0' then
      if a.cause == '' and a.job == 'add' then
        waiting[#waiting + 1] = a
      else
        unclear = true
      end
    else
      last = a
    end
  end
end
if busy then
  return 'none'
end
local flying = redis.call('EXISTS', P .. 'k:' .. m) == 1
for _, a in ipairs(waiting) do
  flying = flying or a.maybe == '1' or leased(a)
end
if flying then
  return 'inflight'
end
if #waiting > 0 then
  ledger(m, ARGV[6], '1')
  redis.call('SADD', P .. 'mx:' .. conn, ip)
  for _, a in ipairs(waiting) do
    redis.call('SADD', P .. 'h:' .. m, a.id)
    put(a, 'held', '1', 'owned', '1', 'ref', ARGV[6], 'upd', nows)
  end
  return 'adopted'
end
if unclear or not last then
  return 'unknown'
end
ledger(m, ARGV[6], '1')
redis.call('SADD', P .. 'mx:' .. conn, ip)
redis.call('ZREM', P .. 'done', last.id)
enqueue(last, 'remove', now)
return 'removed'
`

const luaLedger = `
local conn = ARGV[3]
local ips = redis.call('SMEMBERS', P .. 'mx:' .. conn)
table.sort(ips)
local out = {}
for _, ip in ipairs(ips) do
  local m = conn .. '|' .. ip
  local e = redis.call('HMGET', P .. 'm:' .. m, 'ref', 'op', 'removing', 'proven')
  if e[3] then
    local holders = redis.call('SMEMBERS', P .. 'h:' .. m)
    table.sort(holders)
    out[#out + 1] = {ip, e[1] or '', e[2] or '', e[3], e[4] or '0', inflight(m) and '1' or '0', holders}
  end
end
return out
`

func script(body string) *redis.Script {
	return redis.NewScript(luaLibrary + body)
}

var (
	planScript            = script(luaPlan)
	tickScript            = script(luaTick)
	leaseScript           = script(luaLease)
	completeScript        = script(luaComplete)
	holdScript            = script(luaHold)
	releaseScript         = script(luaRelease)
	revokeScript          = script(luaRevoke)
	revokeParentScript    = script(luaRevokeParent)
	resumeConnectorScript = script(luaResumeConnector)
	raiseScript           = script(luaRaise)
	settleScript          = script(luaSettle)
	statsScript           = script(luaStats)
	repairScript          = script(luaRepair)
	ledgerScript          = script(luaLedger)
)
