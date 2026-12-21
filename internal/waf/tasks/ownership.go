package tasks

import (
	"context"
	"fmt"
)

const luaHandover = `
local from, to = ARGV[3], ARGV[4]
if from ~= '' then
  redis.call('HSETNX', P .. 'gone', from, nows)
end
if to == from or (to ~= '' and redis.call('HEXISTS', P .. 'gone', to) == 1) then
  to = ''
end
local moved = {}
for _, id in ipairs(redis.call('ZRANGE', P .. 'all', 0, -1)) do
  local o = redis.call('HMGET', P .. 'a:' .. id, 'owner', 'fin', 'job', 'orphan')
  if o[2] == '0' or (o[3] and o[3] ~= '') then
    if (from ~= '' and o[1] == from) or (from == '' and to ~= '' and o[4] == '1') then
      if to ~= '' then
        redis.call('HSET', P .. 'a:' .. id, 'owner', to, 'orphan', '0', 'upd', nows)
        redis.call('SREM', P .. 'orph', id)
      else
        redis.call('HSET', P .. 'a:' .. id, 'owner', '', 'orphan', '1', 'upd', nows)
        redis.call('SADD', P .. 'orph', id)
      end
      moved[#moved + 1] = id
    end
  end
end
local left = redis.call('SCARD', P .. 'orph')
if left > 0 then
  raise('TASK_OWNERLESS', 'high', 'tasks', '', '', 'TASK_OWNERLESS')
else
  settle('TASK_OWNERLESS', 'tasks')
end
local out = {to, left}
for _, id in ipairs(moved) do
  out[#out + 1] = dump(id)
end
return out
`

var handoverScript = script(luaHandover)

func (s *RedisStore) Handover(ctx context.Context, in HandoverInput) (Handover, error) {
	reply, err := s.run(ctx, handoverScript, in.Space, in.Now, in.From, in.To).Slice()
	if err != nil {
		return Handover{}, err
	}
	if len(reply) < 2 {
		return Handover{}, errReply
	}
	out := Handover{Owner: text(reply[0]), Ownerless: int(integer(text(reply[1])))}
	for _, raw := range reply[2:] {
		detail, ok := decode(in.Space, fields(raw))
		if !ok {
			return Handover{}, errReply
		}
		out.Moved = append(out.Moved, detail)
	}
	return out, nil
}

func (r *realm) entrust(owner string) (string, bool) {
	if owner == "" {
		return "", false
	}
	if _, departed := r.gone[owner]; departed {
		return "", true
	}
	return owner, false
}

func (r *realm) adrift(a *record, now int64) {
	if !a.orphan {
		return
	}
	r.orphans[a.id] = true
	r.raise(AlertOwnerless, SeverityHigh, ownerlessSubject, "", "", AlertOwnerless, now)
}

func (r *realm) disown(a *record, now int64) {
	if !r.orphans[a.id] {
		return
	}
	delete(r.orphans, a.id)
	if len(r.orphans) == 0 {
		r.settle(AlertOwnerless, ownerlessSubject, now)
	}
}

func (m *MemoryStore) Handover(_ context.Context, in HandoverInput) (Handover, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.realm(in.Space)
	now := in.Now.UnixMilli()
	to := in.To
	if in.From != "" {
		if _, departed := r.gone[in.From]; !departed {
			r.gone[in.From] = now
		}
	}
	if _, departed := r.gone[to]; departed || to == in.From {
		to = ""
	}
	var moved []*record
	for _, id := range r.order {
		a := r.actions[id]
		if a == nil || (a.finished != 0 && a.job == "") {
			continue
		}
		leaving := in.From != "" && a.owner == in.From
		adopted := in.From == "" && to != "" && a.orphan
		if !leaving && !adopted {
			continue
		}
		a.owner, a.orphan, a.updated = to, to == "", now
		if a.orphan {
			r.orphans[a.id] = true
		} else {
			delete(r.orphans, a.id)
		}
		moved = append(moved, a)
	}
	if len(r.orphans) > 0 {
		r.raise(AlertOwnerless, SeverityHigh, ownerlessSubject, "", "", AlertOwnerless, now)
	} else {
		r.settle(AlertOwnerless, ownerlessSubject, now)
	}
	return Handover{Owner: to, Moved: r.details(moved), Ownerless: len(r.orphans)}, nil
}

func (s *Service) Owned(owner func() string) {
	if owner == nil {
		s.owner.Store(nil)
		return
	}
	s.owner.Store(&owner)
}

func (s *Service) Handover(ctx context.Context, tenant, environment, from, to string) (Handover, error) {
	if err := validSpace(tenant, environment); err != nil {
		return Handover{}, err
	}
	if from != "" && !ownerShape.MatchString(from) || to != "" && !ownerShape.MatchString(to) {
		return Handover{}, fmt.Errorf("%w: owner", ErrInvalid)
	}
	out, err := s.store.Handover(ctx, HandoverInput{Space: Space{tenant, environment}, From: from, To: to, Now: s.now()})
	if err != nil {
		return Handover{}, err
	}
	subject := from
	if subject == "" {
		subject = "ownerless"
	}
	code := "HANDED_OVER"
	if out.Owner == "" {
		code = AlertOwnerless
	}
	if len(out.Moved) > 0 {
		s.remark(fmt.Sprintf("ownership moved count=%d", len(out.Moved)), tenant, environment, subject, code)
	}
	return out, nil
}
