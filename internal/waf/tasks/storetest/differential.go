package storetest

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/tasks"
)

type pair struct {
	t      *testing.T
	stores [2]tasks.Store
	spaces [2]tasks.Space
	seed   uint64
	step   int
}

func canon(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return "error: " + err.Error()
	}
	return string(data)
}

func (p *pair) same(what string, left, right any, errs [2]error) {
	p.t.Helper()
	if (errs[0] == nil) != (errs[1] == nil) || (errs[0] != nil && errs[0].Error() != errs[1].Error()) {
		p.t.Fatalf("seed %d step %d %s: errors diverged: %v and %v", p.seed, p.step, what, errs[0], errs[1])
	}
	if a, b := canon(left), canon(right); a != b {
		p.t.Fatalf("seed %d step %d %s: stores diverged\nleft: %s\nright: %s", p.seed, p.step, what, a, b)
	}
}

func plainDetail(detail tasks.Detail) tasks.Detail {
	detail.Tenant, detail.Environment = "", ""
	return detail
}

func plainDetails(items []tasks.Detail) []tasks.Detail {
	out := make([]tasks.Detail, len(items))
	for i, item := range items {
		out[i] = plainDetail(item)
	}
	return out
}

func (p *pair) snapshot(now time.Time, connectors []string, parents []string) {
	p.t.Helper()
	ctx := context.Background()
	var lists [2][]tasks.Detail
	var stats [2]tasks.Stats
	var alerts [2][]tasks.Alert
	var halts [2][3]string
	var errs [2]error
	for i, store := range p.stores {
		lists[i], errs[i] = store.List(ctx, p.spaces[i], now, 1000)
	}
	p.same("list", plainDetails(lists[0]), plainDetails(lists[1]), errs)
	for i, store := range p.stores {
		stats[i], errs[i] = store.Stats(ctx, p.spaces[i], now)
	}
	p.same("metrics", stats[0], stats[1], errs)
	for i, store := range p.stores {
		alerts[i], errs[i] = store.Alerts(ctx, p.spaces[i], 1000)
	}
	p.same("alerts", alerts[0], alerts[1], errs)
	for i, store := range p.stores {
		halts[i][0], halts[i][1], halts[i][2], errs[i] = store.Halted(ctx, p.spaces[i])
	}
	p.same("stop", halts[0], halts[1], errs)
	for _, connector := range connectors {
		var ledgers [2][]tasks.Membership
		var paused [2]bool
		for i, store := range p.stores {
			ledgers[i], errs[i] = store.Ledger(ctx, p.spaces[i], connector, now)
			for n := range ledgers[i] {
				if len(ledgers[i][n].Holders) == 0 {
					ledgers[i][n].Holders = nil
				}
			}
		}
		p.same("membership ledger "+connector, ledgers[0], ledgers[1], errs)
		for i, store := range p.stores {
			paused[i], errs[i] = store.Paused(ctx, p.spaces[i], connector)
		}
		p.same("pause "+connector, paused[0], paused[1], errs)
	}
	if len(parents) > 0 {
		parent := parents[p.step%len(parents)]
		var children [2][]tasks.Detail
		for i, store := range p.stores {
			children[i], errs[i] = store.Children(ctx, p.spaces[i], parent, now)
		}
		p.same("child actions", plainDetails(children[0]), plainDetails(children[1]), errs)
	}
}

func Differential(t *testing.T, left, right tasks.Store, unique func(prefix string) string, runs int) {
	for seed := range runs {
		differentialRun(t, left, right, unique, uint64(seed)+1)
	}
}

func differentialRun(t *testing.T, left, right tasks.Store, unique func(prefix string) string, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, seed*0x9e3779b97f4a7c15+1))
	tenant, environment := unique("tenant"), unique("environment")
	p := &pair{t: t, stores: [2]tasks.Store{left, right}, seed: seed}
	p.spaces = [2]tasks.Space{{Tenant: tenant, Environment: environment}, {Tenant: tenant, Environment: environment}}
	ctx := context.Background()
	now := epoch
	type connector struct{ id, lane string }
	connectors := []connector{{"cf_main", "account-1"}, {"cf_backup", "account-1"}, {"aws_edge", "account|2"}}
	names := []string{"cf_main", "cf_backup", "aws_edge"}
	pool := []string{"203.0.113.10", "203.0.113.11", "2001:db8::7"}
	codes := []string{"PROVIDER_UNAVAILABLE", "RESPONSE_LOST", "RATE_LIMITED", "VERSION_CONFLICT", "AUTH_REJECTED", "REQUEST_REJECTED"}
	var plans []tasks.PlanInput
	var parents, actions, operations []string
	var leases []tasks.Lease
	serial := 0
	next := func(prefix string) string {
		serial++
		return fmt.Sprintf("%s%026d", prefix, serial)
	}
	choose := func(options ...string) string {
		return options[rng.IntN(len(options))]
	}
	for step := range 90 {
		p.step = step
		var errs [2]error
		switch roll := rng.IntN(100); {
		case roll < 16:
			var in tasks.PlanInput
			if len(plans) > 0 && rng.IntN(4) == 0 {
				in = plans[rng.IntN(len(plans))]
				in.Plan.Connectors = append([]tasks.ConnectorRef(nil), in.Plan.Connectors...)
				in.Plan.ExpiresAt = in.Plan.ExpiresAt.Add(time.Duration(rng.IntN(100)) * time.Second)
				in.Now = now
				in.IDs = make([]string, len(in.Plan.Connectors))
				for i := range in.IDs {
					in.IDs[i] = next("act_")
				}
				for i := range in.Plan.Connectors {
					in.Plan.Connectors[i].Version += rng.IntN(2)
				}
			} else {
				parent := next("res_")
				var refs []tasks.ConnectorRef
				var candidates []string
				for _, c := range connectors {
					if rng.IntN(2) == 0 || len(refs) == 0 && c.id == "aws_edge" {
						mode := waf.ModeLive
						if rng.IntN(8) == 0 {
							mode = waf.ModeDryRun
						}
						refs = append(refs, tasks.ConnectorRef{ID: c.id, Version: 1 + rng.IntN(2), Provider: "cloudflare", Account: c.lane, Mode: mode})
						candidates = append(candidates, next("act_"))
					}
				}
				in = tasks.PlanInput{Plan: tasks.Plan{
					Tenant: tenant, Environment: environment, ParentID: parent, IP: netip.MustParseAddr(pool[rng.IntN(len(pool))]), Scope: scope(),
					RouteID: "route", ReasonCode: "REASON", ScopeDigest: strings.Repeat("cd", 32), RequestedAt: now, Owner: choose("", "agent-a", "agent-b", "agent-c"),
					ExpiresAt: now.Add(time.Duration(1+rng.IntN(300))*time.Second + time.Duration(rng.IntN(1000))*time.Microsecond), Connectors: refs,
				}, IDs: candidates, Now: now, Limit: 12 + rng.IntN(4)*1000}
				parents = append(parents, parent)
			}
			plans = append(plans, tasks.PlanInput{Plan: in.Plan, Limit: in.Limit})
			var out [2][]tasks.Detail
			var created [2][]bool
			for i, store := range p.stores {
				out[i], created[i], errs[i] = store.Plan(ctx, in)
			}
			p.same("plan", plainDetails(out[0]), plainDetails(out[1]), errs)
			p.same("plan freshness", created[0], created[1], errs)
			for i, item := range out[0] {
				if created[0][i] {
					actions = append(actions, item.ActionID)
				}
			}
		case roll < 28:
			var out [2][]tasks.Detail
			grace := time.Duration(rng.IntN(40)) * time.Second
			limit := 1 + rng.IntN(8)
			for i, store := range p.stores {
				out[i], errs[i] = store.Tick(ctx, p.spaces[i], now, grace, limit)
			}
			p.same("timeout", plainDetails(out[0]), plainDetails(out[1]), errs)
		case roll < 50:
			in := tasks.LeaseInput{Worker: choose("worker-a", "worker-b"), Now: now, Length: time.Duration(5+rng.IntN(30)) * time.Second, Defer: time.Second}
			var out [2]tasks.Lease
			var ok [2]bool
			for i, store := range p.stores {
				in.Space = p.spaces[i]
				out[i], ok[i], errs[i] = store.Lease(ctx, in)
				out[i].Detail = plainDetail(out[i].Detail)
			}
			p.same("lease", out[0], out[1], errs)
			p.same("lease result", ok[0], ok[1], errs)
			if ok[0] && out[0].Call != "" {
				leases = append(leases, out[0])
			}
		case roll < 72:
			if len(leases) == 0 {
				continue
			}
			at := rng.IntN(len(leases))
			held := leases[at]
			if rng.IntN(5) != 0 {
				leases = append(leases[:at], leases[at+1:]...)
			}
			var results []string
			switch {
			case held.Call == tasks.CallPreview:
				results = []string{tasks.ResultPreview, tasks.ResultRetry, tasks.ResultFail}
			case held.Kind == tasks.JobAdd && held.Call == tasks.CallAdd:
				results = []string{tasks.ResultOurs, tasks.ResultOurs, tasks.ResultForeign, tasks.ResultPending, tasks.ResultRetry, tasks.ResultRetry, tasks.ResultFail}
			case held.Kind == tasks.JobAdd:
				results = []string{tasks.ResultOurs, tasks.ResultForeign, tasks.ResultPending, tasks.ResultStale, tasks.ResultRetry, tasks.ResultFail}
			case held.Kind == tasks.JobCheck:
				results = []string{tasks.ResultOurs, tasks.ResultForeign, tasks.ResultPoll, tasks.ResultRetry, tasks.ResultKeep, tasks.ResultRedo}
			case held.Kind == tasks.JobRemove:
				results = []string{tasks.ResultAbsent, tasks.ResultAbsent, tasks.ResultLost, tasks.ResultAwait, tasks.ResultRetry}
			default:
				results = []string{tasks.ResultAbsent, tasks.ResultLost, tasks.ResultPoll, tasks.ResultAgain, tasks.ResultRedo, tasks.ResultRetry}
			}
			done := tasks.Completion{
				Lane: held.Detail.Account, Token: held.Token, ActionID: held.Detail.ActionID, Now: now, Result: results[rng.IntN(len(results))],
				Ref: choose("", "record-1", "record-2", strings.Repeat("u", 200)), Operation: choose("", "", "operation-1"), Code: codes[rng.IntN(len(codes))],
				Delay: time.Duration(rng.IntN(5000)) * time.Millisecond, Count: rng.IntN(2) == 0, Version: held.Version,
			}
			switch done.Result {
			case tasks.ResultOurs:
				done.Level = choose(waf.EvidenceMembership, waf.EvidenceEnforcement)
			case tasks.ResultPending:
				done.Level = choose(waf.EvidenceAccepted, waf.EvidenceFeed)
			case tasks.ResultAbsent:
				done.Level = choose("", waf.EvidenceRemoval, waf.EvidenceAccepted, waf.EvidenceMembership)
			case tasks.ResultPreview:
				done.Steps = []waf.Step{{Operation: waf.OpAdd, Method: "POST", URL: "https://waf.invalid/x", Headers: map[string]string{"A": "b"}, Body: map[string]any{"ip": held.Detail.IP}}}
			case tasks.ResultRetry:
				done.Conflict = rng.IntN(4) == 0
				done.Maybe = held.Call == tasks.CallAdd && rng.IntN(3) == 0
				done.Claim = done.Maybe && rng.IntN(2) == 0
				done.Pause = rng.IntN(8) == 0
				if rng.IntN(6) == 0 {
					done.Hold = done.Delay
				}
			}
			if rng.IntN(3) == 0 {
				done.CheckedAt = now.Add(-time.Duration(rng.IntN(1000)) * time.Millisecond)
			}
			if rng.IntN(10) == 0 {
				done.Token += int64(1 + rng.IntN(3))
			}
			var out [2]tasks.Detail
			var applied [2]bool
			for i, store := range p.stores {
				done.Space = p.spaces[i]
				out[i], applied[i], errs[i] = store.Complete(ctx, done)
			}
			p.same("completion "+done.Result, plainDetail(out[0]), plainDetail(out[1]), errs)
			p.same("completion result", applied[0], applied[1], errs)
		case roll < 80:
			if len(actions) == 0 {
				continue
			}
			operation := next("op_")
			if len(operations) > 0 && rng.IntN(3) == 0 {
				operation = operations[rng.IntN(len(operations))]
			}
			operations = append(operations, operation)
			in := tasks.RevokeInput{OperationID: operation, Reason: choose("false alarm", "manual"), Actor: "auditor", Receipt: next("rcp_"), Now: now}
			if rng.IntN(4) == 0 && len(parents) > 0 {
				in.TargetID = parents[rng.IntN(len(parents))]
				var out [2][]string
				var status [2]tasks.Status
				var changed [2][]tasks.Detail
				for i, store := range p.stores {
					in.Space = p.spaces[i]
					out[i], status[i], changed[i], errs[i] = store.RevokeParent(ctx, in)
				}
				p.same("parent rollback", out[0], out[1], errs)
				p.same("parent rollback state", status[0], status[1], errs)
				p.same("parent rollback changed", plainDetails(changed[0]), plainDetails(changed[1]), errs)
				continue
			}
			in.TargetID = actions[rng.IntN(len(actions))]
			if rng.IntN(12) == 0 {
				in.TargetID = "act_unknown"
			}
			var receipts [2]string
			var status [2]tasks.Status
			var changed [2][]tasks.Detail
			for i, store := range p.stores {
				in.Space = p.spaces[i]
				receipts[i], status[i], changed[i], errs[i] = store.Revoke(ctx, in)
			}
			p.same("rollback", receipts[0], receipts[1], errs)
			p.same("rollback state", status[0], status[1], errs)
			p.same("rollback changed", plainDetails(changed[0]), plainDetails(changed[1]), errs)
		case roll < 84:
			level := choose(tasks.HaltAdds, tasks.HaltAll, "")
			for i, store := range p.stores {
				if level == "" {
					errs[i] = store.Resume(ctx, p.spaces[i])
				} else {
					errs[i] = store.Halt(ctx, p.spaces[i], level, "reason", "auditor", now)
				}
			}
			p.same("stop", nil, nil, errs)
		case roll < 87:
			id := names[rng.IntN(len(names))]
			for i, store := range p.stores {
				errs[i] = store.ResumeConnector(ctx, p.spaces[i], id, now)
			}
			p.same("connector resume", nil, nil, errs)
		case roll < 91:
			in := tasks.Repair{ConnectorID: names[rng.IntN(len(names))], IP: pool[rng.IntN(len(pool))], Ref: choose("", "record-9"), Kind: choose(tasks.RepairReadd, tasks.RepairAdopt), Now: now}
			var out [2]string
			for i, store := range p.stores {
				in.Space = p.spaces[i]
				out[i], errs[i] = store.Repair(ctx, in)
			}
			p.same("repair "+in.Kind, out[0], out[1], errs)
		case roll < 94:
			lane := choose("account-1", "account|2")
			length := time.Duration(1+rng.IntN(20)) * time.Second
			var tokens [2]int64
			var ok [2]bool
			for i, store := range p.stores {
				tokens[i], ok[i], errs[i] = store.Hold(ctx, p.spaces[i], lane, "worker-u", now, length)
			}
			p.same("lane hold", tokens[0], tokens[1], errs)
			p.same("lane hold result", ok[0], ok[1], errs)
			if ok[0] && rng.IntN(2) == 0 {
				for i, store := range p.stores {
					errs[i] = store.Release(ctx, p.spaces[i], lane, tokens[i])
				}
				p.same("lane release", nil, nil, errs)
			}
		case roll < 96:
			if rng.IntN(2) == 0 {
				in := tasks.HandoverInput{From: choose("", "agent-a", "agent-b", "agent-c"), To: choose("", "agent-a", "agent-b", "agent-c", "agent-d"), Now: now}
				var out [2]tasks.Handover
				for i, store := range p.stores {
					in.Space = p.spaces[i]
					out[i], errs[i] = store.Handover(ctx, in)
					out[i].Moved = plainDetails(out[i].Moved)
				}
				p.same("hand-over", out[0], out[1], errs)
				p.snapshot(now, names, parents)
				continue
			}
			subject := names[rng.IntN(len(names))]
			open := rng.IntN(2) == 0
			for i, store := range p.stores {
				if open {
					errs[i] = store.Raise(ctx, p.spaces[i], tasks.Alert{Kind: tasks.AlertReconcile, Severity: tasks.SeverityMedium, ConnectorID: subject, Code: tasks.AlertReconcile}, subject, now)
				} else {
					errs[i] = store.Settle(ctx, p.spaces[i], tasks.AlertReconcile, subject, now)
				}
			}
			p.same("alert", nil, nil, errs)
		default:
			now = now.Add(time.Duration(rng.IntN(40000)) * time.Millisecond)
			if rng.IntN(40) == 0 {
				now = now.Add(tasks.Retention)
			}
		}
		p.snapshot(now, names, parents)
	}
}
