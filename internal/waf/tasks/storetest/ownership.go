package storetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/tasks"
	"wafcore/internal/waf/tasks/tasktest"
)

func (k *kit) owned(owner, ip string, ttl time.Duration, refs ...tasks.ConnectorRef) (tasks.Plan, []tasks.Action) {
	k.t.Helper()
	plan := k.draft(k.parent(), ip, ttl, refs...)
	plan.Owner = owner
	return plan, k.submit(plan)
}

func (k *kit) handover(from, to string) tasks.Handover {
	k.t.Helper()
	out, err := k.services[0].Handover(context.Background(), k.space.Tenant, k.space.Environment, from, to)
	if err != nil {
		k.t.Fatalf("hand-over from %q to %q failed: %v", from, to, err)
	}
	for _, detail := range out.Moved {
		if !k.check(detail.Action) {
			k.t.FailNow()
		}
	}
	return out
}

func movedIDs(out tasks.Handover) []string {
	ids := make([]string, 0, len(out.Moved))
	for _, detail := range out.Moved {
		ids = append(ids, detail.ActionID)
	}
	return ids
}

func (k *kit) holder(id, owner string, ownerless bool) tasks.Detail {
	k.t.Helper()
	detail := k.detail(id)
	if detail.Owner != owner || detail.Ownerless != ownerless {
		k.t.Fatalf("%s owner %q ownerless %v, expected %q %v", id, detail.Owner, detail.Ownerless, owner, ownerless)
	}
	if !detail.ExpiresAt.Equal(k.end(id)) {
		k.t.Fatalf("%s expiry time moved to %s, expected %s", id, detail.ExpiresAt, k.end(id))
	}
	return detail
}

func (k *kit) expire(ids ...string) {
	k.t.Helper()
	ends := make([]time.Time, 0, len(ids))
	for _, id := range ids {
		ends = append(ends, k.end(id))
	}
	slices.SortFunc(ends, func(x, y time.Time) int { return x.Compare(y) })
	for _, end := range ends {
		if wait := end.Sub(k.clock.Now()); wait > 0 {
			k.clock.Advance(wait)
		}
		k.drain()
	}
}

func handoverCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	a := k.connector("cf_main", "cloudflare:account-1")
	b := k.connector("aws_edge", "aws:account-2")
	_, settled := k.owned("agent-a", "203.0.113.200", 10*time.Minute, live(a))
	_, withdrawn := k.owned("agent-a", "203.0.113.201", 20*time.Minute, live(a))
	_, finished := k.owned("agent-a", "203.0.113.204", time.Minute, dry(b))
	_, foreign := k.owned("agent-b", "203.0.113.203", 30*time.Minute, live(b))
	k.drain()
	k.want(settled[0].ActionID, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(foreign[0].ActionID, tasks.StateConfirmed, waf.EvidenceMembership)
	k.expire(finished[0].ActionID)
	if got := k.detail(finished[0].ActionID); got.State != tasks.StateExpired {
		t.Fatalf("dry-run action state %s, expected expired", got.State)
	}
	a.Break(waf.OpRemove, temporary())
	if _, status := k.revoke(withdrawn[0].ActionID, k.operation(), "false alarm"); status != tasks.Accepted {
		t.Fatalf("rollback before the hand-over was not accepted: %d", status)
	}
	k.drain()
	k.want(withdrawn[0].ActionID, tasks.StateRevoking, waf.EvidenceMembership)
	queuedPlan, queued := k.owned("agent-a", "203.0.113.202", 30*time.Minute, live(a), live(b))
	adds := k.calls(a, waf.OpAdd) + k.calls(b, waf.OpAdd)
	out := k.handover("agent-a", "agent-b")
	want := []string{settled[0].ActionID, withdrawn[0].ActionID, queued[0].ActionID, queued[1].ActionID}
	if out.Owner != "agent-b" || out.Ownerless != 0 || !slices.Equal(movedIDs(out), want) {
		t.Fatalf("hand-over result owner %q ownerless %d moved %v, expected agent-b 0 %v", out.Owner, out.Ownerless, movedIDs(out), want)
	}
	for _, id := range want {
		k.holder(id, "agent-b", false)
	}
	k.holder(foreign[0].ActionID, "agent-b", false)
	if got := k.detail(finished[0].ActionID); got.Owner != "agent-a" {
		t.Fatalf("finished action changed owner to %q", got.Owner)
	}
	if again := k.handover("agent-a", "agent-b"); len(again.Moved) != 0 || again.Owner != "agent-b" {
		t.Fatalf("repeated hand-over moved %v", movedIDs(again))
	}
	if stats := k.stats(); stats.Ownerless != 0 || len(k.alertsOf(tasks.AlertOwnerless, true)) != 0 {
		t.Fatalf("hand-over to a present owner left %d ownerless tasks", stats.Ownerless)
	}
	queuedPlan.Owner = "agent-b"
	replay := k.submit(queuedPlan)
	if replay[0].ActionID != queued[0].ActionID || replay[1].ActionID != queued[1].ActionID {
		t.Fatalf("replayed plan created new actions: %+v", replay)
	}
	k.drain()
	k.want(queued[0].ActionID, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(queued[1].ActionID, tasks.StateConfirmed, waf.EvidenceMembership)
	if got := k.calls(a, waf.OpAdd) + k.calls(b, waf.OpAdd) - adds; got != 2 {
		t.Fatalf("queued actions were added %d times after the hand-over, expected 2", got)
	}
	if k.world.Duplicates() != 0 || k.world.Overlaps() != 0 {
		t.Fatalf("hand-over caused duplicates %d overlaps %d", k.world.Duplicates(), k.world.Overlaps())
	}
	a.Break(waf.OpRemove, nil)
	k.clock.Advance(2 * time.Minute)
	k.drain()
	k.want(withdrawn[0].ActionID, tasks.StateRevoked, waf.EvidenceRemoval)
	k.holder(withdrawn[0].ActionID, "agent-b", false)
	k.expire(settled[0].ActionID, queued[0].ActionID, queued[1].ActionID, foreign[0].ActionID)
	for _, id := range []string{settled[0].ActionID, queued[0].ActionID, queued[1].ActionID, foreign[0].ActionID} {
		k.want(id, tasks.StateExpired, waf.EvidenceRemoval)
		k.holder(id, "agent-b", false)
	}
	if a.Ours() != 0 || b.Ours() != 0 {
		t.Fatalf("records left at the provider after expiry: %d and %d", a.Ours(), b.Ours())
	}
	if removes := k.calls(a, waf.OpRemove) + k.calls(b, waf.OpRemove); removes < 5 {
		t.Fatalf("removals executed %d times, expected at least one per added record", removes)
	}
	k.quiet()
}

func ownerlessCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	a := k.connector("cf_main", "cloudflare:account-1")
	_, first := k.owned("agent-a", "203.0.113.210", 10*time.Minute, live(a))
	k.drain()
	_, second := k.owned("agent-a", "203.0.113.211", 30*time.Minute, live(a))
	out := k.handover("agent-a", "")
	if out.Owner != "" || out.Ownerless != 2 || !slices.Equal(movedIDs(out), []string{first[0].ActionID, second[0].ActionID}) {
		t.Fatalf("hand-over without a successor: owner %q ownerless %d moved %v", out.Owner, out.Ownerless, movedIDs(out))
	}
	k.holder(first[0].ActionID, "", true)
	k.holder(second[0].ActionID, "", true)
	open := k.alertsOf(tasks.AlertOwnerless, true)
	if len(open) != 1 || open[0].Severity != tasks.SeverityHigh || open[0].Code != tasks.AlertOwnerless || k.stats().Ownerless != 2 {
		t.Fatalf("ownerless alert %+v, ownerless count %d", open, k.stats().Ownerless)
	}
	_, late := k.owned("agent-a", "203.0.113.212", 40*time.Minute, live(a))
	k.holder(late[0].ActionID, "", true)
	if k.stats().Ownerless != 3 || len(k.alertsOf(tasks.AlertOwnerless, true)) != 1 {
		t.Fatalf("a plan from a departed owner was not counted as ownerless: %d", k.stats().Ownerless)
	}
	if refusedTo := k.handover("", "agent-a"); refusedTo.Owner != "" || len(refusedTo.Moved) != 0 || refusedTo.Ownerless != 3 {
		t.Fatalf("a departed owner took tasks back: %+v", refusedTo)
	}
	k.drain()
	k.expire(first[0].ActionID)
	k.want(first[0].ActionID, tasks.StateExpired, waf.EvidenceRemoval)
	if k.stats().Ownerless != 2 || len(k.alertsOf(tasks.AlertOwnerless, true)) != 1 {
		t.Fatalf("ownerless count after one expiry %d, expected 2", k.stats().Ownerless)
	}
	adopted := k.handover("", "agent-c")
	if adopted.Owner != "agent-c" || adopted.Ownerless != 0 || !slices.Equal(movedIDs(adopted), []string{second[0].ActionID, late[0].ActionID}) {
		t.Fatalf("adoption: owner %q ownerless %d moved %v", adopted.Owner, adopted.Ownerless, movedIDs(adopted))
	}
	k.holder(second[0].ActionID, "agent-c", false)
	k.holder(late[0].ActionID, "agent-c", false)
	if k.stats().Ownerless != 0 || len(k.alertsOf(tasks.AlertOwnerless, true)) != 0 || len(k.alertsOf(tasks.AlertOwnerless, false)) != 1 {
		t.Fatalf("ownerless alert stayed open after adoption")
	}
	_, lone := k.owned("agent-d", "203.0.113.213", 5*time.Minute, live(a))
	k.drain()
	if left := k.handover("agent-d", "agent-d"); left.Owner != "" || left.Ownerless != 1 {
		t.Fatalf("hand-over to the departing owner itself: %+v", left)
	}
	if len(k.alertsOf(tasks.AlertOwnerless, true)) != 1 {
		t.Fatalf("second ownerless alert was not raised")
	}
	k.expire(lone[0].ActionID)
	k.want(lone[0].ActionID, tasks.StateExpired, waf.EvidenceRemoval)
	if k.stats().Ownerless != 0 || len(k.alertsOf(tasks.AlertOwnerless, true)) != 0 {
		t.Fatalf("ownerless alert stayed open after the last ownerless task was removed")
	}
	k.expire(second[0].ActionID, late[0].ActionID)
	if a.Ours() != 0 {
		t.Fatalf("records left at the provider: %d", a.Ours())
	}
	ctx := context.Background()
	for _, name := range []string{"bad owner", "-lead", strings.Repeat("a", 81), "line\nbreak"} {
		if _, err := k.services[0].Handover(ctx, k.space.Tenant, k.space.Environment, name, ""); !errors.Is(err, tasks.ErrInvalid) {
			t.Fatalf("invalid departing owner %q was accepted", name)
		}
		if _, err := k.services[0].Handover(ctx, k.space.Tenant, k.space.Environment, "", name); !errors.Is(err, tasks.ErrInvalid) {
			t.Fatalf("invalid successor %q was accepted", name)
		}
		plan := k.draft(k.parent(), "203.0.113.214", time.Minute, live(a))
		plan.Owner = name
		if _, err := k.services[0].Plan(ctx, plan); !errors.Is(err, tasks.ErrInvalid) {
			t.Fatalf("plan with invalid owner %q was accepted", name)
		}
	}
	k.quiet()
}

func departureRaceCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	connectors := []*tasktest.Connector{k.connector("cf_main", "cloudflare:account-1"), k.connector("aws_edge", "aws:account-2")}
	rounds := min(h.Rounds, 25)
	for round := range rounds {
		left, right := fmt.Sprintf("agent-l%d", round), fmt.Sprintf("agent-r%d", round)
		var ids []string
		for n := range 4 {
			owner := left
			if n%2 == 1 {
				owner = right
			}
			_, planned := k.owned(owner, fmt.Sprintf("203.0.113.%d", 220+n), 10*time.Minute, live(connectors[n%2]))
			ids = append(ids, planned[0].ActionID)
		}
		if round%2 == 0 {
			k.drain()
		}
		var wg sync.WaitGroup
		results := make([]tasks.Handover, 2)
		errs := make([]error, 2)
		start := make(chan struct{})
		for i, pair := range [][2]string{{left, right}, {right, left}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				results[i], errs[i] = k.services[i].Handover(context.Background(), k.space.Tenant, k.space.Environment, pair[0], pair[1])
			}()
		}
		close(start)
		wg.Wait()
		must(t, errs[0], "first concurrent hand-over")
		must(t, errs[1], "second concurrent hand-over")
		if (results[0].Owner == "") == (results[1].Owner == "") {
			t.Fatalf("round %d: exactly one hand-over must find its successor departed, owners %q and %q", round, results[0].Owner, results[1].Owner)
		}
		seen := map[string]int{}
		for _, result := range results {
			for _, id := range movedIDs(result) {
				seen[id]++
			}
		}
		for _, id := range ids {
			if seen[id] == 0 {
				t.Fatalf("round %d: %s was not part of any hand-over", round, id)
			}
			k.holder(id, "", true)
		}
		if k.stats().Ownerless != len(ids) || len(k.alertsOf(tasks.AlertOwnerless, true)) != 1 {
			t.Fatalf("round %d: ownerless count %d, open alerts %d", round, k.stats().Ownerless, len(k.alertsOf(tasks.AlertOwnerless, true)))
		}
		k.drain()
		k.expire(ids...)
		for _, id := range ids {
			k.want(id, tasks.StateExpired, waf.EvidenceRemoval)
		}
		if k.stats().Ownerless != 0 || len(k.alertsOf(tasks.AlertOwnerless, true)) != 0 {
			t.Fatalf("round %d: ownerless state survived the removal of every task", round)
		}
		for _, c := range connectors {
			if c.Ours() != 0 {
				t.Fatalf("round %d: %d records left at %s", round, c.Ours(), c.ID())
			}
		}
	}
	if k.world.Duplicates() != 0 || k.world.Overlaps() != 0 {
		t.Fatalf("concurrent departures caused duplicates %d overlaps %d", k.world.Duplicates(), k.world.Overlaps())
	}
	k.quiet()
}
