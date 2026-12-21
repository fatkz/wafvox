package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const listPage = 256

var errReply = errors.New("unexpected store response")

type RedisStore struct {
	client redis.UniversalClient
}

func NewRedisStore(client redis.UniversalClient) *RedisStore {
	return &RedisStore{client: client}
}

const hexDigits = "0123456789ABCDEF"

func escape(value string) string {
	if !strings.ContainsAny(value, "%/{}") {
		return value
	}
	var b strings.Builder
	b.Grow(len(value) + 8)
	for i := range len(value) {
		c := value[i]
		if strings.IndexByte("%/{}", c) < 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&15])
	}
	return b.String()
}

func prefix(space Space) string {
	return "wq:{" + escape(space.Tenant) + "/" + escape(space.Environment) + "}:"
}

func millis(at time.Time) string {
	return strconv.FormatInt(at.UnixMilli(), 10)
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

func integer(text string) int64 {
	if n, err := strconv.ParseInt(text, 10, 64); err == nil {
		return n
	}
	value, _ := strconv.ParseFloat(text, 64)
	return int64(value)
}

func text(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case int64:
		return strconv.FormatInt(v, 10)
	}
	return ""
}

func (s *RedisStore) run(ctx context.Context, sc *redis.Script, space Space, now time.Time, args ...any) *redis.Cmd {
	p := prefix(space)
	full := make([]any, 0, len(args)+2)
	full = append(full, p, millis(now))
	full = append(full, args...)
	return sc.Run(ctx, s.client, []string{p + "seq"}, full...)
}

func fields(raw any) map[string]string {
	switch list := raw.(type) {
	case []any:
		out := make(map[string]string, len(list)/2)
		for i := 0; i+1 < len(list); i += 2 {
			out[text(list[i])] = text(list[i+1])
		}
		return out
	case map[any]any:
		out := make(map[string]string, len(list))
		for key, value := range list {
			out[text(key)] = text(value)
		}
		return out
	}
	return nil
}

func decode(space Space, f map[string]string) (Detail, bool) {
	if f["id"] == "" || f["state"] == "" {
		return Detail{}, false
	}
	expires, err1 := time.Parse(time.RFC3339Nano, f["exp"])
	requested, err2 := time.Parse(time.RFC3339Nano, f["req"])
	if err1 != nil || err2 != nil {
		return Detail{}, false
	}
	d := Detail{
		Action: Action{
			ActionID: f["id"], Provider: f["provider"], ParentID: f["parent"], ConnectorID: f["conn"], ConnectorVersion: int(integer(f["ver"])),
			ScopeDigest: f["digest"], VerificationLevel: f["level"], ReasonCode: f["reason"], RouteID: f["route"], State: f["state"],
			ExpiresAt: expires.UTC(), ErrorCode: f["err"], RemoteRef: wireRef(f["ref"]),
		},
		Tenant: space.Tenant, Environment: space.Environment, IP: f["ip"], Account: f["lane"], Mode: f["mode"], Owned: f["owned"] == "1",
		Foreign: f["foreign"] == "1", Overdue: f["overdue"] == "1", Attempts: int(integer(f["attempts"])), RequestedAt: requested.UTC(),
		UpdatedAt: instant(integer(f["upd"])), RevokeReason: f["rreason"], RevokedBy: f["rby"], Owner: f["owner"], Ownerless: f["orphan"] == "1",
	}
	if json.Unmarshal([]byte(f["scope"]), &d.Scope) != nil {
		return Detail{}, false
	}
	if checked := integer(f["checked"]); checked > 0 {
		at := instant(checked)
		d.CheckedAt = &at
	}
	if f["job"] != "" {
		d.NextAttempt = instant(integer(f["due"]))
	}
	if f["steps"] != "" {
		json.Unmarshal([]byte(f["steps"]), &d.Steps)
	}
	return d, true
}

func shown(f map[string]string, now time.Time) bool {
	return visible(integer(f["fin"]), f["job"], now.UnixMilli())
}

func (s *RedisStore) Plan(ctx context.Context, in PlanInput) ([]Detail, []bool, error) {
	plan := in.Plan
	space := Space{plan.Tenant, plan.Environment}
	scope, err := json.Marshal(plan.Scope)
	if err != nil {
		return nil, nil, err
	}
	args := make([]any, 0, 11+6*len(plan.Connectors))
	args = append(args, in.Limit, plan.ParentID, plan.IP.String(), string(scope), plan.RouteID, plan.ReasonCode, plan.ScopeDigest,
		plan.RequestedAt.UTC().Format(time.RFC3339Nano), plan.ExpiresAt.UTC().Format(time.RFC3339Nano), millis(plan.ExpiresAt), len(plan.Connectors))
	for i, ref := range plan.Connectors {
		args = append(args, in.IDs[i], ref.ID, ref.Version, ref.Provider, ref.Account, ref.Mode)
	}
	args = append(args, plan.Owner)
	reply, err := s.run(ctx, planScript, space, in.Now, args...).Slice()
	if err != nil {
		return nil, nil, err
	}
	if len(reply) == 1 {
		return nil, nil, ErrQueueFull
	}
	if len(reply) != 1+2*len(plan.Connectors) {
		return nil, nil, errReply
	}
	out := make([]Detail, 0, len(plan.Connectors))
	created := make([]bool, 0, len(plan.Connectors))
	for i := 1; i < len(reply); i += 2 {
		detail, ok := decode(space, fields(reply[i+1]))
		if !ok {
			return nil, nil, errReply
		}
		out, created = append(out, detail), append(created, text(reply[i]) == "1")
	}
	return out, created, nil
}

func (s *RedisStore) Tick(ctx context.Context, space Space, now time.Time, grace time.Duration, limit int) ([]Detail, error) {
	reply, err := s.run(ctx, tickScript, space, now, span(grace), limit).Slice()
	if err != nil {
		return nil, err
	}
	out := make([]Detail, 0, len(reply))
	for _, raw := range reply {
		if detail, ok := decode(space, fields(raw)); ok {
			out = append(out, detail)
		}
	}
	return out, nil
}

func (s *RedisStore) Lease(ctx context.Context, in LeaseInput) (Lease, bool, error) {
	reply, err := s.run(ctx, leaseScript, in.Space, in.Now, in.Worker, span(in.Length), span(in.Defer)).Slice()
	if err != nil {
		return Lease{}, false, err
	}
	switch {
	case len(reply) == 1:
		return Lease{}, false, nil
	case len(reply) == 3:
		detail, ok := decode(in.Space, fields(reply[2]))
		if !ok {
			return Lease{}, false, errReply
		}
		return Lease{Kind: text(reply[1]), Detail: detail}, true, nil
	case len(reply) == 9:
		f := fields(reply[8])
		detail, ok := decode(in.Space, f)
		if !ok {
			return Lease{}, false, errReply
		}
		return Lease{
			Token: integer(text(reply[1])), Kind: text(reply[2]), Call: text(reply[3]), Ref: text(reply[4]), Operation: text(reply[5]),
			Claimed: text(reply[6]) == "1", Version: int(integer(text(reply[7]))), Detail: detail,
			Conflicts: int(integer(f["conflicts"])), Epoch: int(integer(f["epoch"])),
		}, true, nil
	}
	return Lease{}, false, errReply
}

func (s *RedisStore) Complete(ctx context.Context, in Completion) (Detail, bool, error) {
	checked := "0"
	if !in.CheckedAt.IsZero() {
		checked = millis(in.CheckedAt)
	}
	steps := ""
	if in.Result == ResultPreview {
		data, err := json.Marshal(in.Steps)
		if err != nil {
			return Detail{}, false, err
		}
		steps = string(data)
	}
	reply, err := s.run(ctx, completeScript, in.Space, in.Now, in.Lane, strconv.FormatInt(in.Token, 10), in.ActionID, in.Result, in.Level, in.Ref,
		in.Operation, in.Code, checked, span(in.Delay), span(in.Hold), mark(in.Count), mark(in.Conflict), mark(in.Maybe), mark(in.Claim),
		mark(in.Pause), in.Version, steps).Slice()
	if err != nil {
		return Detail{}, false, err
	}
	if len(reply) != 2 {
		return Detail{}, false, nil
	}
	detail, ok := decode(in.Space, fields(reply[1]))
	if !ok {
		return Detail{}, false, errReply
	}
	return detail, true, nil
}

func (s *RedisStore) Hold(ctx context.Context, space Space, lane, worker string, now time.Time, length time.Duration) (int64, bool, error) {
	reply, err := s.run(ctx, holdScript, space, now, lane, worker, span(length)).Slice()
	if err != nil || len(reply) != 2 {
		return 0, false, err
	}
	return integer(text(reply[1])), true, nil
}

func (s *RedisStore) Release(ctx context.Context, space Space, lane string, token int64) error {
	return s.run(ctx, releaseScript, space, time.UnixMilli(0), lane, strconv.FormatInt(token, 10)).Err()
}

func (s *RedisStore) Revoke(ctx context.Context, in RevokeInput) (string, Status, []Detail, error) {
	reply, err := s.run(ctx, revokeScript, in.Space, in.Now, in.TargetID, in.OperationID, in.Reason, in.Actor, in.Receipt).Slice()
	if err != nil {
		return "", 0, nil, err
	}
	if len(reply) < 2 {
		return "", 0, nil, errReply
	}
	status := Status(integer(text(reply[0])))
	var changed []Detail
	if len(reply) > 2 {
		if detail, ok := decode(in.Space, fields(reply[2])); ok {
			changed = append(changed, detail)
		}
	}
	return text(reply[1]), status, changed, nil
}

func (s *RedisStore) RevokeParent(ctx context.Context, in RevokeInput) ([]string, Status, []Detail, error) {
	reply, err := s.run(ctx, revokeParentScript, in.Space, in.Now, in.TargetID, in.OperationID, in.Reason, in.Actor, in.Receipt).Slice()
	if err != nil {
		return nil, 0, nil, err
	}
	if len(reply) < 2 {
		return nil, 0, nil, errReply
	}
	status := Status(integer(text(reply[0])))
	var children []string
	if joined := text(reply[1]); joined != "" {
		children = strings.Split(joined, "\n")
	}
	var changed []Detail
	for _, raw := range reply[2:] {
		if detail, ok := decode(in.Space, fields(raw)); ok {
			changed = append(changed, detail)
		}
	}
	return children, status, changed, nil
}

func (s *RedisStore) Halt(ctx context.Context, space Space, level, reason, actor string, now time.Time) error {
	return s.client.HSet(ctx, prefix(space)+"halt", "level", level, "reason", reason, "actor", actor, "at", millis(now)).Err()
}

func (s *RedisStore) Resume(ctx context.Context, space Space) error {
	return s.client.Del(ctx, prefix(space)+"halt").Err()
}

func (s *RedisStore) Halted(ctx context.Context, space Space) (string, string, string, error) {
	values, err := s.client.HMGet(ctx, prefix(space)+"halt", "level", "reason", "actor").Result()
	if err != nil || len(values) != 3 {
		return "", "", "", err
	}
	return text(values[0]), text(values[1]), text(values[2]), nil
}

func (s *RedisStore) Paused(ctx context.Context, space Space, connectorID string) (bool, error) {
	return s.client.HExists(ctx, prefix(space)+"pc", connectorID).Result()
}

func (s *RedisStore) ResumeConnector(ctx context.Context, space Space, connectorID string, now time.Time) error {
	return s.run(ctx, resumeConnectorScript, space, now, connectorID).Err()
}

func (s *RedisStore) Action(ctx context.Context, space Space, actionID string, now time.Time) (Detail, bool, error) {
	f, err := s.client.HGetAll(ctx, prefix(space)+"a:"+actionID).Result()
	if err != nil || len(f) == 0 || !shown(f, now) {
		return Detail{}, false, err
	}
	detail, ok := decode(space, f)
	return detail, ok, nil
}

func (s *RedisStore) load(ctx context.Context, space Space, ids []string, now time.Time) ([]Detail, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	p := prefix(space)
	cmds := make([]*redis.MapStringStringCmd, len(ids))
	_, err := s.client.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for i, id := range ids {
			cmds[i] = pipe.HGetAll(ctx, p+"a:"+id)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]Detail, 0, len(ids))
	for _, cmd := range cmds {
		f := cmd.Val()
		if len(f) == 0 || !shown(f, now) {
			continue
		}
		if detail, ok := decode(space, f); ok {
			out = append(out, detail)
		}
	}
	return out, nil
}

func (s *RedisStore) Children(ctx context.Context, space Space, parentID string, now time.Time) ([]Detail, error) {
	ids, err := s.client.ZRange(ctx, prefix(space)+"pz:"+parentID, 0, -1).Result()
	if err != nil {
		return nil, err
	}
	return s.load(ctx, space, ids, now)
}

func (s *RedisStore) List(ctx context.Context, space Space, now time.Time, limit int) ([]Detail, error) {
	key := prefix(space) + "all"
	var out []Detail
	for from := int64(0); ; from += listPage {
		ids, err := s.client.ZRevRange(ctx, key, from, from+listPage-1).Result()
		if err != nil {
			return nil, err
		}
		items, err := s.load(ctx, space, ids, now)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
		if len(ids) < listPage || (limit > 0 && len(out) >= limit) {
			break
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *RedisStore) Stats(ctx context.Context, space Space, now time.Time) (Stats, error) {
	reply, err := s.run(ctx, statsScript, space, now).Slice()
	if err != nil {
		return Stats{}, err
	}
	if len(reply) != 9 {
		return Stats{}, errReply
	}
	stats := Stats{
		Depth: map[string]int{}, Adds: int(integer(text(reply[0]))), Removals: int(integer(text(reply[1]))), Verifications: int(integer(text(reply[2]))),
		OverdueRemovals: int(integer(text(reply[4]))), Halt: text(reply[6]), Ownerless: int(integer(text(reply[8]))),
	}
	if oldest := text(reply[3]); oldest != "" {
		if due := integer(oldest); due < now.UnixMilli() {
			stats.OldestAge = time.Duration(now.UnixMilli()-due) * time.Millisecond
		}
	}
	if paused, ok := reply[5].([]any); ok {
		for _, id := range paused {
			stats.PausedConnectors = append(stats.PausedConnectors, text(id))
		}
		slices.Sort(stats.PausedConnectors)
	}
	if depth, ok := reply[7].([]any); ok {
		for i := 0; i+1 < len(depth); i += 2 {
			stats.Depth[text(depth[i])] = int(integer(text(depth[i+1])))
		}
	}
	return stats, nil
}

func (s *RedisStore) Alerts(ctx context.Context, space Space, limit int) ([]Alert, error) {
	p := prefix(space)
	stop := int64(-1)
	if limit > 0 {
		stop = int64(limit) - 1
	}
	ids, err := s.client.ZRevRange(ctx, p+"alx", 0, stop).Result()
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	cmds := make([]*redis.MapStringStringCmd, len(ids))
	_, err = s.client.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for i, id := range ids {
			cmds[i] = pipe.HGetAll(ctx, p+"al:"+id)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(ids))
	for _, cmd := range cmds {
		f := cmd.Val()
		if f["id"] == "" {
			continue
		}
		out = append(out, Alert{
			ID: f["id"], Kind: f["kind"], Severity: f["severity"], ActionID: f["action"], ConnectorID: f["conn"], Code: f["code"],
			At: instant(integer(f["at"])), Open: f["open"] == "1",
		})
	}
	return out, nil
}

func (s *RedisStore) Raise(ctx context.Context, space Space, alert Alert, subject string, now time.Time) error {
	return s.run(ctx, raiseScript, space, now, alert.Kind, alert.Severity, subject, alert.ActionID, alert.ConnectorID, alert.Code).Err()
}

func (s *RedisStore) Settle(ctx context.Context, space Space, kind, subject string, now time.Time) error {
	return s.run(ctx, settleScript, space, now, kind, subject).Err()
}

func (s *RedisStore) Ledger(ctx context.Context, space Space, connectorID string, now time.Time) ([]Membership, error) {
	reply, err := s.run(ctx, ledgerScript, space, now, connectorID).Slice()
	if err != nil {
		return nil, err
	}
	var out []Membership
	for _, raw := range reply {
		row, ok := raw.([]any)
		if !ok || len(row) != 7 {
			return nil, errReply
		}
		item := Membership{
			IP: text(row[0]), Ref: text(row[1]), Operation: text(row[2]), Removing: text(row[3]) == "1",
			Verified: text(row[4]) == "1", InFlight: text(row[5]) == "1",
		}
		if holders, ok := row[6].([]any); ok {
			for _, holder := range holders {
				item.Holders = append(item.Holders, text(holder))
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *RedisStore) Repair(ctx context.Context, in Repair) (string, error) {
	return s.run(ctx, repairScript, in.Space, in.Now, in.Kind, in.ConnectorID, in.IP, in.Ref).Text()
}

var (
	_ Store = (*RedisStore)(nil)
	_ Store = (*MemoryStore)(nil)
)
