package storetest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/tasks"
	"wafcore/internal/waf/tasks/tasktest"
)

func addr(ip string) netip.Addr {
	return netip.MustParseAddr(ip)
}

func raceCase(t *testing.T, h Harness) {
	const distinct, same, workers = 50, 10, 20
	const shared = "198.51.100.77"
	ctx := context.Background()
	for round := range h.Rounds {
		k := newKit(t, h)
		a := k.connector("cf_main", "cloudflare:account-1")
		b := k.connector("cf_backup", "cloudflare:account-1")
		c := k.connector("aws_edge", "aws:account-2")
		plans := make([]tasks.Plan, 0, distinct+same)
		firsts := make([]*tasktest.Connector, 0, distinct)
		for i := range distinct {
			first := a
			if i%2 == 1 {
				first = b
			}
			firsts = append(firsts, first)
			plans = append(plans, k.draft(k.parent(), fmt.Sprintf("203.0.113.%d", i+1), time.Hour, live(first), live(c)))
		}
		for range same {
			plans = append(plans, k.draft(k.parent(), shared, time.Hour, live(a), live(c)))
		}
		results := make([][2][]tasks.Action, len(plans))
		failures := make([][2]error, len(plans))
		gate := make(chan struct{})
		stop := make(chan struct{})
		var planners, steppers sync.WaitGroup
		for i, plan := range plans {
			for j := range 2 {
				planners.Go(func() {
					<-gate
					results[i][j], failures[i][j] = k.services[j].Plan(ctx, plan)
				})
			}
		}
		stepFailures := make([]error, workers)
		for w := range workers {
			steppers.Go(func() {
				<-gate
				for {
					select {
					case <-stop:
						return
					default:
					}
					worked, err := k.services[w%2].Step(ctx, k.space.Tenant, k.space.Environment)
					if err != nil {
						stepFailures[w] = err
						return
					}
					if !worked {
						time.Sleep(200 * time.Microsecond)
					}
				}
			})
		}
		close(gate)
		planners.Wait()
		total := 0
		var sharedIDs []string
		for i := range plans {
			for j := range 2 {
				if failures[i][j] != nil {
					close(stop)
					t.Fatalf("round %d: plan error: %v", round, failures[i][j])
				}
			}
			if len(results[i][0]) != 2 || len(results[i][1]) != 2 {
				close(stop)
				t.Fatalf("round %d: unexpected plan action count", round)
			}
			for n := range 2 {
				if results[i][0][n].ActionID != results[i][1][n].ActionID {
					close(stop)
					t.Fatalf("round %d: the same plan produced two separate actions: %s and %s", round, results[i][0][n].ActionID, results[i][1][n].ActionID)
				}
				k.check(results[i][0][n])
				k.check(results[i][1][n])
				total++
			}
			if i >= distinct {
				sharedIDs = append(sharedIDs, results[i][0][0].ActionID)
			}
		}
		deadline := time.Now().Add(patient)
		for {
			confirmed := 0
			items := k.list()
			for _, item := range items {
				if item.State == tasks.StateConfirmed {
					confirmed++
				}
			}
			if len(items) == total && confirmed == total {
				break
			}
			if time.Now().After(deadline) {
				close(stop)
				t.Fatalf("round %d: %[3]d of %[2]d actions were verified", round, total, confirmed)
			}
			time.Sleep(2 * time.Millisecond)
		}
		close(stop)
		steppers.Wait()
		for w, err := range stepFailures {
			if err != nil {
				t.Fatalf("round %d: worker %d step error: %v", round, w, err)
			}
		}
		if overlaps := k.world.Overlaps(); overlaps != 0 {
			t.Fatalf("round %d: %d concurrent provider calls in the same lane", round, overlaps)
		}
		if duplicates := k.world.Duplicates(); duplicates != 0 {
			t.Fatalf("round %d: %d duplicate remote records were written", round, duplicates)
		}
		for i := range distinct {
			ip := fmt.Sprintf("203.0.113.%d", i+1)
			if firsts[i].Count(ip) != 1 || c.Count(ip) != 1 {
				t.Fatalf("round %d: remote record count for %s is %d and %d, expected 1", round, ip, firsts[i].Count(ip), c.Count(ip))
			}
		}
		if a.Count(shared) != 1 || c.Count(shared) != 1 {
			t.Fatalf("round %d: remote record count for the shared address is %d and %d, expected 1", round, a.Count(shared), c.Count(shared))
		}
		if a.Writes()+b.Writes() != distinct+1 || c.Writes() != distinct+1 {
			t.Fatalf("round %d: write count is %d and %d, expected %d", round, a.Writes()+b.Writes(), c.Writes(), distinct+1)
		}
		if len(a.Entries())+len(b.Entries()) != distinct+1 || len(c.Entries()) != distinct+1 {
			t.Fatalf("round %d: the remote list has a duplicate record", round)
		}
		ref := ""
		for _, id := range sharedIDs {
			detail := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
			if ref == "" {
				ref = detail.RemoteRef
			}
			if detail.RemoteRef == "" || detail.RemoteRef != ref || !detail.Owned || detail.Foreign {
				t.Fatalf("round %d: shared membership was not shared: %+v", round, detail)
			}
		}
		var membership *tasks.Membership
		for _, entry := range k.ledger(a) {
			if entry.IP == shared {
				membership = &entry
			}
		}
		if membership == nil || membership.Ref != ref || len(membership.Holders) != same {
			t.Fatalf("round %d: unexpected shared membership ledger: %+v", round, membership)
		}
		slices.Sort(sharedIDs)
		holders := slices.Clone(membership.Holders)
		slices.Sort(holders)
		if !slices.Equal(holders, sharedIDs) {
			t.Fatalf("round %d: unexpected membership owners: %v", round, holders)
		}
		k.quiet()
	}
}

func lostResponseCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	const ip = "203.0.113.5"
	c.Script(waf.OpAdd, tasktest.Fault{Err: lost(), Applied: true})
	id := k.one(ip, time.Hour, live(c))
	if !k.step(0) {
		t.Fatalf("add task did not run")
	}
	detail := k.want(id, tasks.StatePending, waf.EvidenceNone)
	if detail.ErrorCode != "RESPONSE_LOST" || detail.Attempts != 1 || detail.RemoteRef != "" {
		t.Fatalf("unexpected state after the lost response: %+v", detail)
	}
	entries := c.Entries()
	if len(entries) != 1 || c.Count(ip) != 1 {
		t.Fatalf("write did not reach the provider: %+v", entries)
	}
	original := entries[0].Ref
	k.restart()
	if k.step(1) {
		t.Fatalf("retried before the backoff elapsed")
	}
	k.clock.Advance(time.Second)
	k.drain()
	detail = k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	if detail.RemoteRef != original || !detail.Owned || detail.ErrorCode != "" || detail.CheckedAt == nil {
		t.Fatalf("unexpected action after restart: %+v", detail)
	}
	if c.Count(ip) != 1 || c.Writes() != 1 || len(c.Entries()) != 1 || k.calls(c, waf.OpAdd) != 2 {
		t.Fatalf("a second remote record was created: records=%d writes=%d calls=%d", c.Count(ip), c.Writes(), k.calls(c, waf.OpAdd))
	}
	if !detail.ExpiresAt.Equal(epoch.Add(time.Hour)) {
		t.Fatalf("expiry time changed: %s", detail.ExpiresAt)
	}
}

func backoffCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	k.jitter.Store(10)
	c := k.connector("cf_main", "cloudflare:account-1")
	const ip = "203.0.113.6"
	for range 5 {
		c.Script(waf.OpAdd, tasktest.Fault{Err: temporary()})
	}
	id := k.one(ip, time.Hour, live(c))
	for i, base := range []time.Duration{1, 2, 4, 8, 16} {
		if !k.step(i % 2) {
			t.Fatalf("attempt %d did not run", i+1)
		}
		wait := base*time.Second + base*time.Second/10
		detail := k.want(id, tasks.StatePending, waf.EvidenceNone)
		if detail.Attempts != i+1 || detail.ErrorCode != "PROVIDER_UNAVAILABLE" || !detail.NextAttempt.Equal(k.clock.Now().Add(wait)) {
			t.Fatalf("attempt %d: counter=%d code=%s next=%s, expected wait %s", i+1, detail.Attempts, detail.ErrorCode, detail.NextAttempt.Sub(k.clock.Now()), wait)
		}
		if k.step(0) || k.step(1) {
			t.Fatalf("attempt %d: retried during the wait", i+1)
		}
		k.clock.Advance(wait - time.Millisecond)
		if k.step(0) || k.calls(c, waf.OpAdd) != i+1 {
			t.Fatalf("attempt %d: retried before the wait elapsed", i+1)
		}
		k.clock.Advance(time.Millisecond)
	}
	if !k.step(1) {
		t.Fatalf("successful attempt did not run")
	}
	detail := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	if !detail.ExpiresAt.Equal(epoch.Add(time.Hour)) || detail.ErrorCode != "" {
		t.Fatalf("retries corrupted the action: %+v", detail)
	}
	if c.Count(ip) != 1 || c.Writes() != 1 || k.calls(c, waf.OpAdd) != 6 {
		t.Fatalf("remote records=%d writes=%d calls=%d", c.Count(ip), c.Writes(), k.calls(c, waf.OpAdd))
	}
}

func immutableCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	ctx := context.Background()
	const ip = "203.0.113.7"
	plan := k.draft(k.parent(), ip, 10*time.Minute, live(c))
	plan.ExpiresAt = plan.ExpiresAt.Add(123456 * time.Nanosecond)
	first := k.submit(plan)
	id := first[0].ActionID
	end := plan.ExpiresAt
	if !first[0].ExpiresAt.Equal(end) || first[0].State != tasks.StatePending || first[0].VerificationLevel != waf.EvidenceNone {
		t.Fatalf("unexpected new action: %+v", first[0])
	}
	later := plan
	later.ExpiresAt = end.Add(time.Hour)
	later.Connectors = []tasks.ConnectorRef{live(c)}
	replays := make([][]tasks.Action, 16)
	failures := make([]error, 16)
	var wg sync.WaitGroup
	for i := range replays {
		wg.Go(func() {
			replays[i], failures[i] = k.services[i%2].Plan(ctx, later)
		})
	}
	wg.Wait()
	for i, replay := range replays {
		must(t, failures[i], "plan replay")
		if len(replay) != 1 || replay[0].ActionID != id || !replay[0].ExpiresAt.Equal(end) {
			t.Fatalf("plan replay changed the action: %+v", replay)
		}
		k.check(replay[0])
	}
	if len(k.list()) != 1 || len(k.children(plan.ParentID)) != 1 {
		t.Fatalf("plan replay produced a new action")
	}
	c.Script(waf.OpAdd, tasktest.Fault{Err: temporary()})
	k.drain()
	k.want(id, tasks.StatePending, waf.EvidenceNone)
	k.clock.Advance(2 * time.Second)
	k.drain()
	k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	if drift := k.reconcile(c); drift != (tasks.Drift{}) {
		t.Fatalf("reconciliation found drift: %+v", drift)
	}
	c.Drop(ip)
	if drift := k.reconcile(c); drift.Readded != 1 {
		t.Fatalf("a re-add was expected: %+v", drift)
	}
	k.drain()
	k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	k.clock.Advance(end.Sub(k.clock.Now()) - time.Millisecond)
	k.drain()
	if detail := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership); c.Count(ip) != 1 || k.calls(c, waf.OpRemove) != 0 || detail.Overdue {
		t.Fatalf("removed before the expiry time")
	}
	k.clock.Advance(time.Millisecond)
	k.drain()
	detail := k.want(id, tasks.StateExpired, waf.EvidenceRemoval)
	if c.Count(ip) != 0 || k.calls(c, waf.OpRemove) != 1 || detail.CheckedAt == nil || !detail.ExpiresAt.Equal(end) {
		t.Fatalf("removal was expected at the expiry time: records=%d calls=%d", c.Count(ip), k.calls(c, waf.OpRemove))
	}
	adds := k.calls(c, waf.OpAdd)
	late := k.one("203.0.113.8", time.Minute, live(c))
	k.clock.Advance(time.Minute)
	k.drain()
	detail = k.want(late, tasks.StateExpired, waf.EvidenceNone)
	if k.calls(c, waf.OpAdd) != adds || c.Count("203.0.113.8") != 0 || detail.CheckedAt != nil {
		t.Fatalf("an add was sent after the expiry time")
	}
	unseen := k.one("203.0.113.12", time.Minute, live(c))
	k.clock.Advance(time.Minute)
	direct, ok, err := h.Store.Lease(ctx, tasks.LeaseInput{Space: k.space, Worker: "direct", Now: k.clock.Now(), Length: lease, Defer: time.Second})
	must(t, err, "lease of the expired task")
	if !ok || direct.Call != "" || direct.Token != 0 || direct.Detail.ActionID != unseen || direct.Detail.State != tasks.StateExpired {
		t.Fatalf("an add was leased after the expiry time: %+v", direct)
	}
	k.drain()
	if k.calls(c, waf.OpAdd) != adds || c.Count("203.0.113.12") != 0 {
		t.Fatalf("an add was sent after the expiry time")
	}
	stale := later
	stale.ExpiresAt = k.clock.Now().Add(time.Hour)
	replay, err := k.services[1].Plan(ctx, stale)
	must(t, err, "replay of the finished plan")
	if len(replay) != 1 || replay[0].ActionID != id || !replay[0].ExpiresAt.Equal(end) || replay[0].State != tasks.StateExpired {
		t.Fatalf("finished plan came back to life: %+v", replay)
	}
	k.check(replay[0])
	c.Script(waf.OpAdd, tasktest.Fault{Err: temporary()})
	retried := k.one("203.0.113.9", 30*time.Minute, live(c))
	want := k.clock.Now().Add(30 * time.Minute)
	k.drain()
	if _, status := k.revoke(retried, k.operation(), "false alarm"); status != tasks.Accepted {
		t.Fatalf("rollback was not accepted: %d", status)
	}
	k.drain()
	detail = k.want(retried, tasks.StateRevoked, waf.EvidenceNone)
	if !detail.ExpiresAt.Equal(want) || c.Count("203.0.113.9") != 0 {
		t.Fatalf("rollback changed the expiry time: %+v", detail)
	}
	k.quiet()
}

func asyncCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	const ip = "2001:db8::25"
	c.Script(waf.OpAdd, tasktest.Fault{Pending: 3})
	id := k.one(ip, time.Hour, live(c))
	seen := []string{k.want(id, tasks.StatePending, waf.EvidenceNone).State}
	if !k.step(0) {
		t.Fatalf("add task did not run")
	}
	detail := k.want(id, tasks.StateSubmitted, waf.EvidenceAccepted)
	if !detail.Owned || detail.CheckedAt != nil || !detail.NextAttempt.Equal(k.clock.Now().Add(time.Second)) {
		t.Fatalf("unexpected accepted add: %+v", detail)
	}
	seen = append(seen, detail.State)
	polls := 0
	for detail.State == tasks.StateSubmitted {
		if polls++; polls > 10 {
			t.Fatalf("verification did not conclude")
		}
		if k.step(1) {
			t.Fatalf("ran before the probe time")
		}
		k.clock.Advance(detail.NextAttempt.Sub(k.clock.Now()))
		if !k.step(1) {
			t.Fatalf("probe did not run")
		}
		detail = k.detail(id)
		if detail.State != seen[len(seen)-1] {
			seen = append(seen, detail.State)
		}
	}
	if !slices.Equal(seen, []string{tasks.StatePending, tasks.StateSubmitted, tasks.StateConfirmed}) {
		t.Fatalf("unexpected state order: %v", seen)
	}
	detail = k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	if detail.CheckedAt == nil || detail.RemoteRef == "" || k.calls(c, waf.OpStatus) != 4 || k.calls(c, waf.OpAdd) != 1 || c.Count(ip) != 1 {
		t.Fatalf("unexpected verified action: %+v probes=%d", detail, k.calls(c, waf.OpStatus))
	}
	for _, call := range k.world.Calls() {
		if call.Operation == waf.OpStatus && (!strings.HasPrefix(call.Pending, "operation-") || !call.Claimed) {
			t.Fatalf("pending provider operation was not moved to probing: %+v", call)
		}
	}
	c.Script(waf.OpRemove, tasktest.Fault{Pending: 2})
	k.clock.Advance(detail.ExpiresAt.Sub(k.clock.Now()))
	k.drain()
	waiting := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	if c.Count(ip) != 1 || waiting.NextAttempt.IsZero() {
		t.Fatalf("delayed removal finished immediately: %+v", waiting)
	}
	for range 4 {
		k.clock.Advance(8 * time.Second)
		k.drain()
	}
	k.want(id, tasks.StateExpired, waf.EvidenceRemoval)
	if c.Count(ip) != 0 || k.calls(c, waf.OpRemove) != 1 {
		t.Fatalf("delayed removal was not verified")
	}
}

func throttleCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	c.Script(waf.OpAdd, tasktest.Fault{Err: waf.Slow(7 * time.Second)})
	first := k.one("203.0.113.30", time.Hour, live(c))
	if !k.step(0) {
		t.Fatalf("add task did not run")
	}
	detail := k.want(first, tasks.StatePending, waf.EvidenceNone)
	if detail.ErrorCode != "RATE_LIMITED" || !detail.NextAttempt.Equal(k.clock.Now().Add(7*time.Second)) {
		t.Fatalf("unexpected rate limit wait: %+v", detail)
	}
	second := k.one("203.0.113.31", time.Hour, live(c))
	k.clock.Advance(7*time.Second - time.Millisecond)
	if k.drain() != 0 || k.calls(c, waf.OpAdd) != 1 {
		t.Fatalf("provider was called before Retry-After elapsed: %d", k.calls(c, waf.OpAdd))
	}
	k.clock.Advance(time.Millisecond)
	k.drain()
	k.want(first, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(second, tasks.StateConfirmed, waf.EvidenceMembership)
	if k.calls(c, waf.OpAdd) != 3 {
		t.Fatalf("add call count is %d, expected 3", k.calls(c, waf.OpAdd))
	}
	before := k.calls(c, waf.OpAdd)
	for range 5 {
		c.Script(waf.OpAdd, tasktest.Fault{Err: waf.Fail(waf.Conflict, "VERSION_CONFLICT")})
	}
	third := k.one("203.0.113.32", time.Hour, live(c))
	start := k.clock.Now()
	if n := k.drain(); n != 4 || k.calls(c, waf.OpAdd)-before != 4 {
		t.Fatalf("immediate attempt count on conflict is %d, expected the first attempt and 3 retries", k.calls(c, waf.OpAdd)-before)
	}
	detail = k.want(third, tasks.StatePending, waf.EvidenceNone)
	if detail.ErrorCode != "VERSION_CONFLICT" || !detail.NextAttempt.Equal(start.Add(time.Second)) {
		t.Fatalf("unexpected backoff after the conflict: %+v", detail)
	}
	k.clock.Advance(time.Second)
	if n := k.drain(); n != 1 || k.calls(c, waf.OpAdd)-before != 5 {
		t.Fatalf("a single attempt was expected after the backoff: %d", n)
	}
	if detail = k.detail(third); !detail.NextAttempt.Equal(k.clock.Now().Add(2 * time.Second)) {
		t.Fatalf("unexpected second backoff: %s", detail.NextAttempt.Sub(k.clock.Now()))
	}
	k.clock.Advance(2 * time.Second)
	k.drain()
	k.want(third, tasks.StateConfirmed, waf.EvidenceMembership)
	if c.Count("203.0.113.32") != 1 || k.calls(c, waf.OpAdd)-before != 6 {
		t.Fatalf("unexpected record after the conflict")
	}
	conflict := tasktest.Fault{Err: waf.Fail(waf.Conflict, "VERSION_CONFLICT")}
	c.Script(waf.OpAdd, conflict, tasktest.Fault{Err: temporary()}, conflict, conflict, conflict)
	fourth := k.one("203.0.113.33", time.Hour, live(c))
	before = k.calls(c, waf.OpAdd)
	if n := k.drain(); n != 2 {
		t.Fatalf("%d attempts were made for the conflict and the connection error, expected 2", n)
	}
	k.clock.Advance(time.Second)
	if n := k.drain(); n != 4 || k.calls(c, waf.OpAdd)-before != 6 {
		t.Fatalf("conflict counter was not reset after another error: %d", n)
	}
	k.want(fourth, tasks.StateConfirmed, waf.EvidenceMembership)
}

func foreignCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	c.Seed("203.0.113.0/24")
	c.Seed("198.51.100.40/32")
	wide := k.one("203.0.113.40", 10*time.Minute, live(c))
	exact := k.one("198.51.100.40", 10*time.Minute, live(c))
	k.drain()
	for _, id := range []string{wide, exact} {
		detail := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
		if !detail.Foreign || detail.Owned || detail.RemoteRef != "" || detail.CheckedAt == nil {
			t.Fatalf("customer record was adopted: %+v", detail)
		}
	}
	if c.Writes() != 0 || len(c.Entries()) != 2 || len(k.ledger(c)) != 0 {
		t.Fatalf("a record was written next to the customer record")
	}
	if _, status := k.revoke(exact, k.operation(), "removed manually"); status != tasks.Accepted {
		t.Fatalf("rollback was not accepted")
	}
	k.drain()
	k.want(exact, tasks.StateRevoked, waf.EvidenceMembership)
	k.clock.Advance(10 * time.Minute)
	k.drain()
	detail := k.want(wide, tasks.StateExpired, waf.EvidenceMembership)
	if detail.Overdue || detail.ErrorCode != "" {
		t.Fatalf("an overdue alert was produced for the customer record: %+v", detail)
	}
	if k.calls(c, waf.OpRemove) != 0 || c.Removes() != 0 || len(c.Entries()) != 2 || c.Count("198.51.100.40") != 1 {
		t.Fatalf("customer record was touched: removal calls=%d records=%d", k.calls(c, waf.OpRemove), len(c.Entries()))
	}
	if len(k.alerts()) != 0 {
		t.Fatalf("an alert was opened for the customer record: %+v", k.alerts())
	}
	const taken = "192.0.2.41"
	mine := k.one(taken, 5*time.Minute, live(c))
	k.drain()
	if detail := k.want(mine, tasks.StateConfirmed, waf.EvidenceMembership); !detail.Owned || len(k.ledger(c)) != 1 {
		t.Fatalf("our own record was not created: %+v", detail)
	}
	c.Usurp(taken)
	k.clock.Advance(5 * time.Minute)
	k.drain()
	detail = k.want(mine, tasks.StateExpired, waf.EvidenceMembership)
	if detail.ErrorCode != tasks.AlertOwnershipLost || detail.Owned || detail.Overdue {
		t.Fatalf("unexpected record with lost ownership: %+v", detail)
	}
	open := k.alertsOf(tasks.AlertOwnershipLost, true)
	if len(open) != 1 || len(k.alerts()) != 1 || open[0].ActionID != mine || open[0].Severity != tasks.SeverityHigh {
		t.Fatalf("unexpected ownership alert: %+v", k.alerts())
	}
	if c.Count(taken) != 1 || c.Removes() != 0 || k.calls(c, waf.OpRemove) != 1 || len(k.ledger(c)) != 0 {
		t.Fatalf("record with lost ownership was deleted or stayed in the ledger")
	}
	k.clock.Advance(10 * time.Minute)
	k.drain()
	if k.calls(c, waf.OpRemove) != 1 || len(k.alertsOf(tasks.AlertOwnershipLost, true)) != 1 {
		t.Fatalf("record with lost ownership was retried")
	}
}

func sharedCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	const ip = "203.0.113.50"
	short := k.one(ip, 5*time.Minute, live(c))
	long := k.one(ip, 10*time.Minute, live(c))
	k.drain()
	a := k.want(short, tasks.StateConfirmed, waf.EvidenceMembership)
	b := k.want(long, tasks.StateConfirmed, waf.EvidenceMembership)
	if a.RemoteRef == "" || a.RemoteRef != b.RemoteRef || !a.Owned || !b.Owned {
		t.Fatalf("the two reasons did not share the same membership: %q and %q", a.RemoteRef, b.RemoteRef)
	}
	if c.Writes() != 1 || k.calls(c, waf.OpAdd) != 1 || k.calls(c, waf.OpStatus) != 1 || c.Count(ip) != 1 {
		t.Fatalf("second reason wrote again: writes=%d adds=%d reads=%d", c.Writes(), k.calls(c, waf.OpAdd), k.calls(c, waf.OpStatus))
	}
	if ledger := k.ledger(c); len(ledger) != 1 || len(ledger[0].Holders) != 2 {
		t.Fatalf("unexpected membership ledger: %+v", ledger)
	}
	k.clock.Advance(5 * time.Minute)
	k.drain()
	k.want(short, tasks.StateExpired, waf.EvidenceMembership)
	k.want(long, tasks.StateConfirmed, waf.EvidenceMembership)
	if k.calls(c, waf.OpRemove) != 0 || c.Count(ip) != 1 {
		t.Fatalf("remote record was removed when the first reason ended")
	}
	k.clock.Advance(5 * time.Minute)
	k.drain()
	k.want(long, tasks.StateExpired, waf.EvidenceRemoval)
	if k.calls(c, waf.OpRemove) != 1 || c.Count(ip) != 0 || len(k.ledger(c)) != 0 {
		t.Fatalf("record was not removed when the last reason ended")
	}
	const other = "203.0.113.51"
	first := k.one(other, 5*time.Minute, live(c))
	second := k.one(other, 10*time.Minute, live(c))
	k.drain()
	if _, status := k.revoke(first, k.operation(), "early removal"); status != tasks.Accepted {
		t.Fatalf("rollback was not accepted")
	}
	k.drain()
	k.want(first, tasks.StateRevoked, waf.EvidenceMembership)
	if k.calls(c, waf.OpRemove) != 1 || c.Count(other) != 1 {
		t.Fatalf("first rollback removed the remote record")
	}
	if _, status := k.revoke(second, k.operation(), "early removal"); status != tasks.Accepted {
		t.Fatalf("rollback was not accepted")
	}
	if detail := k.want(second, tasks.StateRevoking, waf.EvidenceMembership); detail.RevokeReason != "early removal" || detail.RevokedBy != "auditor" {
		t.Fatalf("unexpected rollback record: %+v", detail)
	}
	k.drain()
	k.want(second, tasks.StateRevoked, waf.EvidenceRemoval)
	if k.calls(c, waf.OpRemove) != 2 || c.Removes() != 2 || c.Count(other) != 0 {
		t.Fatalf("two rollbacks did not produce a single removal: %d", k.calls(c, waf.OpRemove))
	}
	k.clock.Advance(time.Hour)
	k.drain()
	if k.calls(c, waf.OpRemove) != 2 || len(k.alerts()) != 0 {
		t.Fatalf("removal was attempted again at the expiry time")
	}
	const vanished = "203.0.113.53"
	holder := k.one(vanished, 2*time.Hour, live(c))
	k.drain()
	old := k.want(holder, tasks.StateConfirmed, waf.EvidenceMembership).RemoteRef
	c.Drop(vanished)
	writes := c.Writes()
	joiner := k.one(vanished, 2*time.Hour, live(c))
	k.drain()
	x := k.want(holder, tasks.StateConfirmed, waf.EvidenceMembership)
	y := k.want(joiner, tasks.StateConfirmed, waf.EvidenceMembership)
	if x.RemoteRef == "" || x.RemoteRef == old || x.RemoteRef != y.RemoteRef || c.Count(vanished) != 1 || c.Writes() != writes+1 {
		t.Fatalf("lost remote record was not re-added: %q %q writes=%d", x.RemoteRef, y.RemoteRef, c.Writes()-writes)
	}
	const reused = "203.0.113.52"
	written := c.Writes()
	c.Script(waf.OpAdd, tasktest.Fault{Err: lost(), Applied: true})
	c.Script(waf.OpRemove, tasktest.Fault{Err: temporary()})
	orphaned := k.one(reused, time.Second, live(c))
	k.drain()
	k.clock.Advance(time.Second)
	k.drain()
	if detail := k.want(orphaned, tasks.StatePending, waf.EvidenceNone); !detail.Overdue || c.Count(reused) != 1 || k.calls(c, waf.OpRemove) != 3 {
		t.Fatalf("unexpected cleanup of the unfinished add: %+v", detail)
	}
	relying := k.one(reused, time.Hour, live(c))
	k.drain()
	adopted := k.want(relying, tasks.StateConfirmed, waf.EvidenceMembership)
	if !adopted.Owned || adopted.RemoteRef == "" || c.Writes() != written+1 {
		t.Fatalf("new reason did not adopt the existing record: %+v", adopted)
	}
	k.clock.Advance(2 * time.Second)
	k.drain()
	k.want(orphaned, tasks.StateExpired, waf.EvidenceNone)
	k.want(relying, tasks.StateConfirmed, waf.EvidenceMembership)
	if c.Count(reused) != 1 || k.calls(c, waf.OpRemove) != 3 || len(k.alertsOf(tasks.AlertRemovalOverdue, true)) != 0 {
		t.Fatalf("cleanup deleted a record another reason relies on: records=%d calls=%d", c.Count(reused), k.calls(c, waf.OpRemove))
	}
}

func authCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	other := k.connector("cf_other", "cloudflare:account-1")
	ctx := context.Background()
	c.Deny(true)
	var waiting []string
	for i := range 3 {
		waiting = append(waiting, k.one(fmt.Sprintf("203.0.113.%d", 60+i), time.Hour, live(c)))
	}
	short := k.one("203.0.113.69", 5*time.Minute, live(c))
	healthy := k.one("203.0.113.70", time.Hour, live(other))
	k.drain()
	if k.calls(c, "") != 1 {
		t.Fatalf("call count after the credential error is %d, expected 1", k.calls(c, ""))
	}
	k.want(healthy, tasks.StateConfirmed, waf.EvidenceMembership)
	if stats := k.stats(); !slices.Equal(stats.PausedConnectors, []string{c.ID()}) {
		t.Fatalf("unexpected paused connectors: %v", stats.PausedConnectors)
	}
	for range 60 {
		k.clock.Advance(10 * time.Second)
		k.drain()
	}
	if k.calls(c, "") != 1 {
		t.Fatalf("paused connector was called %d times in 10 minutes", k.calls(c, "")-1)
	}
	open := k.alertsOf(tasks.AlertAuthFailed, true)
	if len(open) != 1 || len(k.alerts()) != 1 || open[0].Severity != tasks.SeverityHigh || open[0].ConnectorID != c.ID() || open[0].Code != "AUTH_REJECTED" {
		t.Fatalf("a single open credential alert was expected: %+v", k.alerts())
	}
	k.want(short, tasks.StateExpired, waf.EvidenceNone)
	if _, err := k.services[0].Reconcile(ctx, k.space.Tenant, k.space.Environment, c.ID(), 1); !errors.Is(err, tasks.ErrPaused) {
		t.Fatalf("reconciliation on a paused connector: %v", err)
	}
	c.Deny(false)
	k.drain()
	if k.calls(c, "") != 1 {
		t.Fatalf("a call was made without a resume command")
	}
	must(t, k.services[1].ResumeConnector(ctx, k.space.Tenant, k.space.Environment, c.ID()), "connector resume")
	k.drain()
	for _, id := range waiting {
		k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	}
	if len(k.alertsOf(tasks.AlertAuthFailed, true)) != 0 || len(k.alertsOf(tasks.AlertAuthFailed, false)) != 1 || len(k.stats().PausedConnectors) != 0 {
		t.Fatalf("alert did not close after resume: %+v", k.alerts())
	}
	c.Deny(true)
	old := k.one("203.0.113.71", time.Hour, live(c))
	k.drain()
	if len(k.alertsOf(tasks.AlertAuthFailed, true)) != 1 || len(k.stats().PausedConnectors) != 1 {
		t.Fatalf("second credential error did not pause")
	}
	c.Deny(false)
	newer := live(c)
	newer.Version = 2
	fresh := k.one("203.0.113.72", time.Hour, newer)
	if len(k.stats().PausedConnectors) != 0 || len(k.alertsOf(tasks.AlertAuthFailed, true)) != 0 {
		t.Fatalf("plan with a higher version did not lift the pause")
	}
	k.clock.Advance(2 * time.Second)
	k.drain()
	k.want(old, tasks.StateConfirmed, waf.EvidenceMembership)
	if detail := k.want(fresh, tasks.StateConfirmed, waf.EvidenceMembership); detail.ConnectorVersion != 2 {
		t.Fatalf("unexpected connector version: %d", detail.ConnectorVersion)
	}
	calls := k.world.Calls()
	if last := calls[len(calls)-1]; last.Version != 2 || calls[len(calls)-2].Version != 2 {
		t.Fatalf("a call was made with the old version after the new one: %+v", last)
	}
	k.quiet()
}

func overdueCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	const ip = "203.0.113.80"
	id := k.one(ip, 5*time.Minute, live(c))
	k.drain()
	checked := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership).CheckedAt
	c.Break(waf.OpRemove, temporary())
	k.clock.Advance(5 * time.Minute)
	k.drain()
	for round := range 6 {
		detail := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
		if !detail.Overdue || detail.ErrorCode != tasks.AlertRemovalOverdue || !detail.Owned || detail.CheckedAt == nil || !detail.CheckedAt.Equal(*checked) {
			t.Fatalf("round %d: overdue removal was not flagged: %+v", round, detail)
		}
		open := k.alertsOf(tasks.AlertRemovalOverdue, true)
		if len(open) != 1 || len(k.alerts()) != 1 || open[0].Severity != tasks.SeverityCritical || open[0].ActionID != id || open[0].ConnectorID != c.ID() {
			t.Fatalf("round %d: a single open critical alert was expected: %+v", round, k.alerts())
		}
		if stats := k.stats(); stats.OverdueRemovals != 1 || stats.Removals != 1 {
			t.Fatalf("round %d: unexpected metrics: %+v", round, stats)
		}
		if c.Count(ip) != 1 || k.calls(c, waf.OpRemove) != round+1 {
			t.Fatalf("round %d: removal attempt count %d", round, k.calls(c, waf.OpRemove))
		}
		if round == 2 {
			c.Break(waf.OpRemove, waf.Fail(waf.Rejected, "REQUEST_REJECTED"))
		}
		k.clock.Advance(61 * time.Second)
		k.drain()
	}
	c.Break(waf.OpRemove, nil)
	k.clock.Advance(61 * time.Second)
	k.drain()
	detail := k.want(id, tasks.StateExpired, waf.EvidenceRemoval)
	if detail.Overdue || detail.ErrorCode != "" || detail.Owned || c.Count(ip) != 0 {
		t.Fatalf("action did not close when the provider recovered: %+v", detail)
	}
	if len(k.alertsOf(tasks.AlertRemovalOverdue, true)) != 0 || len(k.alertsOf(tasks.AlertRemovalOverdue, false)) != 1 {
		t.Fatalf("overdue alert did not close: %+v", k.alerts())
	}
	if stats := k.stats(); stats.OverdueRemovals != 0 || stats.Removals != 0 || len(stats.Depth) != 0 {
		t.Fatalf("unexpected metrics after removal: %+v", stats)
	}
	failing := k.one("203.0.113.81", time.Hour, live(c))
	c.Script(waf.OpAdd, tasktest.Fault{Err: waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")})
	k.drain()
	if detail := k.want(failing, tasks.StateFailed, waf.EvidenceNone); detail.ErrorCode != "QUOTA_EXCEEDED" || c.Count("203.0.113.81") != 0 {
		t.Fatalf("unexpected permanent add error: %+v", detail)
	}
	k.clock.Advance(2 * time.Hour)
	k.drain()
	k.want(failing, tasks.StateFailed, waf.EvidenceNone)
	k.quiet()
}

func dryRunCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	id := k.one("203.0.113.90", 10*time.Minute, dry(c))
	gone := k.one("203.0.113.91", 10*time.Minute, dry(c))
	k.drain()
	detail := k.want(id, tasks.StatePending, waf.EvidenceNone)
	if len(detail.Steps) != 1 || detail.Mode != waf.ModeDryRun || detail.Owned || detail.RemoteRef != "" {
		t.Fatalf("dry run steps were not recorded: %+v", detail)
	}
	step := detail.Steps[0]
	body, _ := step.Body.(map[string]any)
	if step.Operation != waf.OpAdd || step.Method != "POST" || step.Headers["Authorization"] != "Bearer [REDACTED]" || body["ip"] != "203.0.113.90/32" || body["comment"] != tasktest.Owner+" "+id {
		t.Fatalf("unexpected dry run step: %+v", step)
	}
	if _, status := k.revoke(gone, k.operation(), "no longer needed"); status != tasks.Accepted {
		t.Fatalf("rollback was not accepted")
	}
	k.drain()
	k.want(gone, tasks.StateRevoked, waf.EvidenceNone)
	k.clock.Advance(10 * time.Minute)
	k.drain()
	detail = k.want(id, tasks.StateExpired, waf.EvidenceNone)
	if len(detail.Steps) != 1 || k.calls(c, "") != 0 || len(c.Entries()) != 0 || k.world.Previews() != 2 {
		t.Fatalf("dry run called the provider: calls=%d previews=%d", k.calls(c, ""), k.world.Previews())
	}
	if stats := k.stats(); stats.Adds != 0 || len(stats.Depth) != 0 {
		t.Fatalf("dry run stayed in the queue: %+v", stats)
	}
	k.quiet()
}

func haltCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	ctx := context.Background()
	tenant, environment := k.space.Tenant, k.space.Environment
	short := k.one("203.0.113.100", 5*time.Minute, live(c))
	long := k.one("203.0.113.101", 20*time.Minute, live(c))
	k.drain()
	if err := k.services[0].Halt(ctx, tenant, environment, "everything", "maintenance", "bob"); !errors.Is(err, tasks.ErrInvalid) {
		t.Fatalf("invalid stop level was accepted: %v", err)
	}
	must(t, k.services[0].Halt(ctx, tenant, environment, tasks.HaltAdds, "maintenance", "bob"), "stop")
	level, reason, err := k.services[1].Halted(ctx, tenant, environment)
	if err != nil || level != tasks.HaltAdds || reason != "maintenance" {
		t.Fatalf("unexpected stop record: %q %q %v", level, reason, err)
	}
	held := k.one("203.0.113.102", time.Hour, live(c))
	k.drain()
	k.want(held, tasks.StatePending, waf.EvidenceNone)
	if k.calls(c, waf.OpAdd) != 2 {
		t.Fatalf("an add was made during the stop")
	}
	k.clock.Advance(5 * time.Minute)
	k.drain()
	k.want(short, tasks.StateExpired, waf.EvidenceRemoval)
	if k.calls(c, waf.OpRemove) != 1 || k.calls(c, waf.OpAdd) != 2 {
		t.Fatalf("adds level also stopped removal")
	}
	must(t, k.services[0].Halt(ctx, tenant, environment, tasks.HaltAll, "incident review", "zo\u00eb"), "full stop")
	k.clock.Advance(15 * time.Minute)
	k.drain()
	k.want(long, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(held, tasks.StatePending, waf.EvidenceNone)
	if k.calls(c, waf.OpRemove) != 1 || k.calls(c, waf.OpAdd) != 2 || c.Count("203.0.113.101") != 1 {
		t.Fatalf("all level did not stop writes")
	}
	k.restart()
	level, reason, err = k.services[0].Halted(ctx, tenant, environment)
	if err != nil || level != tasks.HaltAll || reason != "incident review" || k.stats().Halt != tasks.HaltAll {
		t.Fatalf("stop is missing in the new service: %q %q %v", level, reason, err)
	}
	k.clock.Advance(lease + time.Second)
	k.drain()
	if detail := k.want(long, tasks.StateConfirmed, waf.EvidenceMembership); !detail.Overdue || len(k.alertsOf(tasks.AlertRemovalOverdue, true)) != 1 {
		t.Fatalf("pending removal was not counted as overdue: %+v", detail)
	}
	if k.calls(c, waf.OpRemove) != 1 || k.calls(c, waf.OpAdd) != 2 {
		t.Fatalf("new service ignored the stop")
	}
	must(t, k.services[1].Resume(ctx, tenant, environment, "zo\u00eb"), "resume")
	if level, _, _ := k.services[0].Halted(ctx, tenant, environment); level != "" {
		t.Fatalf("stop remained after resume: %q", level)
	}
	k.drain()
	k.want(long, tasks.StateExpired, waf.EvidenceRemoval)
	k.want(held, tasks.StateConfirmed, waf.EvidenceMembership)
	if k.calls(c, waf.OpRemove) != 2 || k.calls(c, waf.OpAdd) != 3 || len(k.alertsOf(tasks.AlertRemovalOverdue, true)) != 0 {
		t.Fatalf("queue was not processed after resume")
	}
}

func revokeCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	a := k.connector("cf_main", "cloudflare:account-1")
	b := k.connector("cf_backup", "cloudflare:account-1")
	c := k.connector("aws_edge", "aws:account-2")
	ctx := context.Background()
	tenant, environment := k.space.Tenant, k.space.Environment
	id := k.one("203.0.113.110", time.Hour, live(a))
	other := k.one("203.0.113.111", time.Hour, live(a))
	k.drain()
	op := k.operation()
	receipt, status := k.revoke(id, op, "false alarm")
	if status != tasks.Accepted || !strings.HasPrefix(receipt, "rcp_") || len(receipt) != 30 {
		t.Fatalf("first rollback: %d %q", status, receipt)
	}
	k.want(id, tasks.StateRevoking, waf.EvidenceMembership)
	if again, status := k.revoke(id, op, "false alarm"); status != tasks.Duplicate || again != receipt {
		t.Fatalf("same operation id: %d %q", status, again)
	}
	if got, status := k.revoke(id, op, "another reason"); status != tasks.Conflict || got != "" {
		t.Fatalf("different reason: %d %q", status, got)
	}
	if got, status := k.revoke(other, op, "false alarm"); status != tasks.Conflict || got != "" {
		t.Fatalf("different action: %d %q", status, got)
	}
	if got, status := k.revoke("act_00000000000000000000000000", k.operation(), "none"); status != tasks.Missing || got != "" {
		t.Fatalf("unknown action: %d %q", status, got)
	}
	k.want(other, tasks.StateConfirmed, waf.EvidenceMembership)
	k.drain()
	done := k.want(id, tasks.StateRevoked, waf.EvidenceRemoval)
	if done.RevokeReason != "false alarm" || done.RevokedBy != "auditor" || k.calls(a, waf.OpRemove) != 1 {
		t.Fatalf("unexpected rolled-back action: %+v", done)
	}
	if again, status := k.revoke(id, op, "false alarm"); status != tasks.Duplicate || again != receipt {
		t.Fatalf("same operation on a finished action: %d", status)
	}
	if second, status := k.revoke(id, k.operation(), "second request"); status != tasks.Accepted || second == receipt || second == "" {
		t.Fatalf("new operation on a finished action: %d", status)
	}
	k.drain()
	after := k.want(id, tasks.StateRevoked, waf.EvidenceRemoval)
	if after.RevokeReason != "false alarm" || k.calls(a, waf.OpRemove) != 1 {
		t.Fatalf("finished action changed: %+v", after)
	}
	for _, reason := range []string{"", strings.Repeat("a", 251), "line\nbreak", "with\ttab"} {
		if _, _, err := k.services[0].Revoke(ctx, tenant, environment, other, k.operation(), reason, "auditor"); !errors.Is(err, tasks.ErrInvalid) {
			t.Fatalf("invalid reason was accepted: %q", reason)
		}
	}
	if _, _, err := k.services[0].Revoke(ctx, tenant, environment, other, "short", "reason", "auditor"); !errors.Is(err, tasks.ErrInvalid) {
		t.Fatalf("invalid operation id was accepted")
	}
	if _, status := k.revoke(other, k.operation(), strings.Repeat("é", 250)); status != tasks.Accepted {
		t.Fatalf("250-character reason was rejected")
	}
	k.drain()
	parent := k.parent()
	children := k.submit(k.draft(parent, "203.0.113.112", time.Hour, live(a), live(b), live(c)))
	k.drain()
	removes := k.calls(a, waf.OpRemove) + k.calls(b, waf.OpRemove) + k.calls(c, waf.OpRemove)
	want := []string{children[0].ActionID, children[1].ActionID, children[2].ActionID}
	parentOp := k.operation()
	got, err := k.services[0].RevokeParent(ctx, tenant, environment, parent, parentOp, "restriction removed", "auditor")
	must(t, err, "parent restriction rollback")
	if !slices.Equal(got, want) {
		t.Fatalf("rolled-back child actions %v, expected %v", got, want)
	}
	for _, child := range want {
		k.want(child, tasks.StateRevoking, waf.EvidenceMembership)
	}
	k.drain()
	again, err := k.services[1].RevokeParent(ctx, tenant, environment, parent, parentOp, "restriction removed", "auditor")
	must(t, err, "parent restriction rollback replay")
	k.drain()
	if !slices.Equal(again, want) {
		t.Fatalf("replay gave a different result: %v", again)
	}
	for _, child := range want {
		if detail := k.want(child, tasks.StateRevoked, waf.EvidenceRemoval); detail.RevokeReason != "restriction removed" {
			t.Fatalf("unexpected child action reason: %+v", detail)
		}
	}
	if total := k.calls(a, waf.OpRemove) + k.calls(b, waf.OpRemove) + k.calls(c, waf.OpRemove); total-removes != 3 {
		t.Fatalf("each child action was not removed exactly once: %d", total-removes)
	}
	if _, err := k.services[0].RevokeParent(ctx, tenant, environment, parent, parentOp, "another reason", "auditor"); !errors.Is(err, tasks.ErrConflict) {
		t.Fatalf("replay with a different reason: %v", err)
	}
	if _, err := k.services[0].RevokeParent(ctx, tenant, environment, "res_unknown", k.operation(), "none", "auditor"); !errors.Is(err, tasks.ErrNotFound) {
		t.Fatalf("unknown parent restriction: %v", err)
	}
	if _, status := k.revoke(id, parentOp, "restriction removed"); status != tasks.Conflict {
		t.Fatalf("parent restriction operation id was accepted on a single action: %d", status)
	}
	k.quiet()
}

func takeoverCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	ctx := context.Background()
	id := k.one("203.0.113.120", time.Hour, live(c))
	take := func(worker string) (tasks.Lease, bool) {
		t.Helper()
		got, ok, err := h.Store.Lease(ctx, tasks.LeaseInput{Space: k.space, Worker: worker, Now: k.clock.Now(), Length: lease, Defer: time.Second})
		must(t, err, "lease take")
		return got, ok
	}
	first, ok := take("dead-worker")
	if !ok || first.Call != tasks.CallAdd || first.Kind != tasks.JobAdd || first.Detail.ActionID != id || first.Token < 1 {
		t.Fatalf("unexpected first lease: %+v", first)
	}
	if _, ok := take("live-worker"); ok {
		t.Fatalf("leased lane was given to a second worker")
	}
	k.clock.Advance(lease - time.Millisecond)
	if _, ok := take("live-worker"); ok {
		t.Fatalf("handed over before the lease expired")
	}
	k.clock.Advance(time.Millisecond)
	second, ok := take("live-worker")
	if !ok || second.Detail.ActionID != id || second.Token <= first.Token || second.Call != tasks.CallAdd {
		t.Fatalf("unexpected lease handover: %+v", second)
	}
	now := k.clock.Now()
	late := tasks.Completion{
		Space: k.space, Lane: c.Lane(), Token: first.Token, ActionID: id, Now: now, Result: tasks.ResultOurs,
		Level: waf.EvidenceMembership, Ref: "late-record", CheckedAt: now, Version: 1,
	}
	_, applied, err := h.Store.Complete(ctx, late)
	must(t, err, "late completion")
	if applied {
		t.Fatalf("result of the worker whose lease was handed over was written")
	}
	if detail := k.want(id, tasks.StatePending, waf.EvidenceNone); detail.RemoteRef != "" {
		t.Fatalf("late result changed the action: %+v", detail)
	}
	good := late
	good.Token, good.Ref = second.Token, "right-record"
	_, applied, err = h.Store.Complete(ctx, good)
	must(t, err, "completion")
	if !applied {
		t.Fatalf("result of the valid lease was rejected")
	}
	if detail := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership); detail.RemoteRef != "right-record" {
		t.Fatalf("unexpected action: %+v", detail)
	}
	if _, applied, _ = h.Store.Complete(ctx, good); applied {
		t.Fatalf("the same result was written twice")
	}
	const ip = "203.0.113.121"
	gate := tasktest.NewGate()
	c.Script(waf.OpAdd, tasktest.Fault{Gate: gate})
	stuck := k.one(ip, time.Hour, live(c))
	type outcome struct {
		worked bool
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		worked, err := k.services[0].Step(ctx, k.space.Tenant, k.space.Environment)
		done <- outcome{worked, err}
	}()
	await(t, gate.Reached(), "provider call of the first worker")
	if c.Count(ip) != 1 {
		t.Fatalf("write did not reach the provider")
	}
	if k.step(1) {
		t.Fatalf("second worker ran in the leased lane")
	}
	k.clock.Advance(lease)
	if !k.step(1) {
		t.Fatalf("second worker did not take over when the lease expired")
	}
	detail := k.want(stuck, tasks.StateConfirmed, waf.EvidenceMembership)
	ref := detail.RemoteRef
	gate.Open()
	select {
	case got := <-done:
		if !got.worked || !errors.Is(got.err, tasks.ErrLeaseLost) {
			t.Fatalf("late-returning worker was not rejected: %+v", got)
		}
	case <-time.After(patient):
		t.Fatalf("first worker did not return")
	}
	detail = k.want(stuck, tasks.StateConfirmed, waf.EvidenceMembership)
	if detail.RemoteRef != ref || ref == "" || c.Count(ip) != 1 || c.Writes() != 1 {
		t.Fatalf("a second remote record was created on lease handover: records=%d writes=%d", c.Count(ip), c.Writes())
	}
	for i, ttl := range []time.Duration{20 * time.Second, 40 * time.Second} {
		dead := k.connector(fmt.Sprintf("cf_dead_%d", i), fmt.Sprintf("cloudflare:dead-%d", i))
		const victim = "203.0.113.122"
		hang := tasktest.NewGate()
		dead.Script(waf.OpAdd, tasktest.Fault{Gate: hang})
		doomed := k.one(victim, ttl, live(dead))
		go func() {
			worked, err := k.services[0].Step(ctx, k.space.Tenant, k.space.Environment)
			done <- outcome{worked, err}
		}()
		await(t, hang.Reached(), "provider call of the dead worker")
		if dead.Count(victim) != 1 {
			t.Fatalf("write did not reach the provider")
		}
		k.clock.Advance(ttl)
		k.drain()
		if ttl < lease && (dead.Count(victim) != 1 || k.detail(doomed).State != tasks.StatePending || k.calls(dead, waf.OpRemove) != 0) {
			t.Fatalf("another worker cut in while the lease was held")
		}
		k.clock.Advance(lease)
		k.drain()
		final := k.want(doomed, tasks.StateExpired, waf.EvidenceRemoval)
		if dead.Count(victim) != 0 || k.calls(dead, waf.OpRemove) != 1 || k.calls(dead, waf.OpAdd) != 1 || final.Overdue {
			t.Fatalf("record written by the dead worker was not cleaned up: records=%d removals=%d", dead.Count(victim), k.calls(dead, waf.OpRemove))
		}
		hang.Open()
		select {
		case got := <-done:
			if !got.worked || !errors.Is(got.err, tasks.ErrLeaseLost) {
				t.Fatalf("late result of the dead worker was not rejected: %+v", got)
			}
		case <-time.After(patient):
			t.Fatalf("dead worker did not return")
		}
		if detail := k.want(doomed, tasks.StateExpired, waf.EvidenceRemoval); dead.Count(victim) != 0 || detail.RemoteRef != "" {
			t.Fatalf("late result changed the finished action: %+v", detail)
		}
	}
}

func reconcileCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	blind := k.connector("cf_blind", "cloudflare:account-3")
	blind.Listing(false)
	c.Seed("198.51.100.0/24")
	blind.Seed("198.51.100.0/24")
	const ip = "203.0.113.130"
	id := k.one(ip, time.Hour, live(c))
	hidden := k.one(ip, time.Hour, live(blind))
	k.drain()
	if drift := k.reconcile(c); drift != (tasks.Drift{}) {
		t.Fatalf("a repair was made without drift: %+v", drift)
	}
	c.Restart()
	blind.Restart()
	if c.Count(ip) != 0 || len(c.Entries()) != 1 {
		t.Fatalf("remote memory was not reset")
	}
	if drift := k.reconcile(c); drift != (tasks.Drift{Readded: 1}) {
		t.Fatalf("unexpected drift for the lost membership: %+v", drift)
	}
	if detail := k.want(id, tasks.StatePending, waf.EvidenceNone); detail.Owned || detail.RemoteRef != "" {
		t.Fatalf("unexpected action to be re-added: %+v", detail)
	}
	if drift := k.reconcile(blind); drift != (tasks.Drift{Readded: 1}) {
		t.Fatalf("unexpected drift on a connector that does not list: %+v", drift)
	}
	k.drain()
	k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(hidden, tasks.StateConfirmed, waf.EvidenceMembership)
	if c.Count(ip) != 1 || blind.Count(ip) != 1 || c.Writes() != 2 || len(c.Entries()) != 2 || len(blind.Entries()) != 2 {
		t.Fatalf("unexpected re-add: records=%d writes=%d", c.Count(ip), c.Writes())
	}
	const gone = "203.0.113.131"
	expired := k.one(gone, time.Minute, live(c))
	k.drain()
	k.clock.Advance(time.Minute)
	k.drain()
	k.want(expired, tasks.StateExpired, waf.EvidenceRemoval)
	c.Orphan(gone, expired)
	removes := k.calls(c, waf.OpRemove)
	if drift := k.reconcile(c); drift != (tasks.Drift{Removed: 1}) {
		t.Fatalf("unexpected drift for the orphan record: %+v", drift)
	}
	k.drain()
	k.want(expired, tasks.StateExpired, waf.EvidenceRemoval)
	if c.Count(gone) != 0 || k.calls(c, waf.OpRemove) != removes+1 || len(k.alertsOf(tasks.AlertRemovalOverdue, true)) != 0 {
		t.Fatalf("orphan record was not removed")
	}
	const lostIP = "203.0.113.132"
	c.Script(waf.OpAdd, tasktest.Fault{Err: lost(), Applied: true})
	pending := k.one(lostIP, time.Hour, live(c))
	k.drain()
	writes := c.Writes()
	if drift := k.reconcile(c); drift != (tasks.Drift{InFlight: 1}) {
		t.Fatalf("an add with a lost answer must be left alone: %+v", drift)
	}
	k.clock.Advance(time.Second)
	k.drain()
	if detail := k.want(pending, tasks.StateConfirmed, waf.EvidenceMembership); detail.RemoteRef == "" || !detail.Owned || c.Writes() != writes || c.Count(lostIP) != 1 {
		t.Fatalf("unexpected adopted record: %+v", detail)
	}
	const stray = "203.0.113.133"
	c.Orphan(stray, "act_UNKNOWN0000000000000000000")
	if drift := k.reconcile(c); drift != (tasks.Drift{Unknown: 1}) {
		t.Fatalf("ambiguous record was not counted: %+v", drift)
	}
	k.drain()
	open := k.alertsOf(tasks.AlertReconcile, true)
	if c.Count(stray) != 1 || len(open) != 1 || open[0].ConnectorID != c.ID() || open[0].Severity != tasks.SeverityMedium {
		t.Fatalf("ambiguous record was deleted or no alert was opened: %+v", k.alerts())
	}
	c.Drop(stray)
	if drift := k.reconcile(c); drift != (tasks.Drift{}) || len(k.alertsOf(tasks.AlertReconcile, true)) != 0 {
		t.Fatalf("alert did not close when the ambiguity was resolved: %+v", drift)
	}
	if len(c.Entries()) != 3 || c.Count(ip) != 1 || c.Count(lostIP) != 1 {
		t.Fatalf("reconciliation touched foreign or valid records: %+v", c.Entries())
	}
	for _, entry := range c.Entries() {
		if entry.Prefix.String() == "198.51.100.0/24" && entry.Ours() {
			t.Fatalf("customer record was adopted")
		}
	}
	k.clock.Advance(time.Hour)
	k.drain()
	if c.Ours() != 0 || blind.Ours() != 0 || len(c.Entries()) != 1 || len(blind.Entries()) != 1 {
		t.Fatalf("records were not removed at the expiry time")
	}
	k.quiet()
}

func inFlightCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	tenant, environment := k.space.Tenant, k.space.Environment
	c := k.connector("cf_main", "cloudflare:account-1")
	blind := k.connector("cf_blind", "cloudflare:account-3")
	blind.Listing(false)
	together := func(what string, target *tasktest.Connector, want tasks.Drift) {
		t.Helper()
		results := make([]tasks.Drift, 4)
		failures := make([]error, 4)
		var wg sync.WaitGroup
		for i := range results {
			wg.Go(func() {
				results[i], failures[i] = k.services[i%2].Reconcile(ctx, tenant, environment, target.ID(), 1)
			})
		}
		wg.Wait()
		var total tasks.Drift
		for i, drift := range results {
			must(t, failures[i], what)
			total.Readded += drift.Readded
			total.Adopted += drift.Adopted
			total.Removed += drift.Removed
			total.Unknown += drift.Unknown
			total.InFlight += drift.InFlight
		}
		if total != want {
			t.Fatalf("%s: concurrent reconciliations reported %+v, want %+v", what, total, want)
		}
	}
	readOnly := func(what string, mark int) {
		t.Helper()
		for _, call := range k.world.Calls()[mark:] {
			if call.Operation != "members" {
				t.Fatalf("%s: reconciliation called the provider: %+v", what, call)
			}
		}
	}
	const ip = "203.0.113.190"
	c.Script(waf.OpAdd, tasktest.Fault{Pending: 3})
	blind.Script(waf.OpAdd, tasktest.Fault{Pending: 3})
	id := k.one(ip, time.Hour, live(c))
	hidden := k.one(ip, time.Hour, live(blind))
	k.drain()
	before := k.want(id, tasks.StateSubmitted, waf.EvidenceAccepted)
	veiled := k.want(hidden, tasks.StateSubmitted, waf.EvidenceAccepted)
	entries := k.ledger(c)
	if len(entries) != 1 || entries[0].Operation == "" || !entries[0].InFlight || entries[0].Verified {
		t.Fatalf("accepted add is not recorded as in flight: %+v", entries)
	}
	operation := entries[0].Operation
	k.restart()
	mark := len(k.world.Calls())
	if drift := k.reconcile(c); drift != (tasks.Drift{InFlight: 1}) {
		t.Fatalf("accepted add was not left alone: %+v", drift)
	}
	if drift := k.reconcile(blind); drift != (tasks.Drift{InFlight: 1}) {
		t.Fatalf("accepted add on a connector without listing was not left alone: %+v", drift)
	}
	together("accepted add", c, tasks.Drift{InFlight: 4})
	together("accepted add without listing", blind, tasks.Drift{InFlight: 4})
	readOnly("accepted add", mark)
	for target, was := range map[string]tasks.Detail{id: before, hidden: veiled} {
		now := k.want(target, tasks.StateSubmitted, waf.EvidenceAccepted)
		if now.Attempts != was.Attempts || !now.NextAttempt.Equal(was.NextAttempt) || now.ErrorCode != "" || now.Owned != was.Owned || now.RemoteRef != was.RemoteRef {
			t.Fatalf("reconciliation changed an in-flight add: %+v, was %+v", now, was)
		}
	}
	if entries = k.ledger(c); len(entries) != 1 || entries[0].Operation != operation || len(entries[0].Holders) != 1 || len(k.alerts()) != 0 {
		t.Fatalf("reconciliation changed the in-flight ledger record: %+v", entries)
	}
	for range 8 {
		k.clock.Advance(8 * time.Second)
		k.drain()
	}
	k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(hidden, tasks.StateConfirmed, waf.EvidenceMembership)
	for _, target := range []*tasktest.Connector{c, blind} {
		if target.Count(ip) != 1 || target.Writes() != 1 || k.calls(target, waf.OpAdd) != 1 || k.calls(target, waf.OpRemove) != 0 {
			t.Fatalf("%s: in-flight add was repeated: records=%d writes=%d adds=%d", target.ID(), target.Count(ip), target.Writes(), k.calls(target, waf.OpAdd))
		}
	}
	for _, call := range k.world.Calls() {
		if call.Connector == c.ID() && call.Operation == waf.OpStatus && call.Pending != operation {
			t.Fatalf("verification lost the pending operation: %+v", call)
		}
	}
	if entries = k.ledger(c); len(entries) != 1 || entries[0].InFlight || !entries[0].Verified {
		t.Fatalf("verified membership is still marked in flight: %+v", entries)
	}
	if drift := k.reconcile(c); drift != (tasks.Drift{}) {
		t.Fatalf("verified membership reported drift: %+v", drift)
	}

	const lostIP = "203.0.113.191"
	c.Script(waf.OpAdd, tasktest.Fault{Err: lost(), Applied: true})
	unsure := k.one(lostIP, time.Hour, live(c))
	k.drain()
	was := k.want(unsure, tasks.StatePending, waf.EvidenceNone)
	if was.ErrorCode != "RESPONSE_LOST" || was.Attempts != 1 || c.Count(lostIP) != 1 {
		t.Fatalf("unexpected state after a lost answer: %+v", was)
	}
	k.restart()
	written := c.Writes()
	mark = len(k.world.Calls())
	if drift := k.reconcile(c); drift != (tasks.Drift{InFlight: 1}) {
		t.Fatalf("add with a claim mark was not left alone: %+v", drift)
	}
	together("claim mark", c, tasks.Drift{InFlight: 4})
	readOnly("claim mark", mark)
	now := k.want(unsure, tasks.StatePending, waf.EvidenceNone)
	if now.Attempts != 1 || !now.NextAttempt.Equal(was.NextAttempt) || now.Owned || now.RemoteRef != "" || now.ErrorCode != "RESPONSE_LOST" || len(k.ledger(c)) != 1 || len(k.alerts()) != 0 {
		t.Fatalf("reconciliation changed an add with a claim mark: %+v", now)
	}
	k.clock.Advance(time.Second)
	k.drain()
	calls := k.world.Calls()
	if detail := k.want(unsure, tasks.StateConfirmed, waf.EvidenceMembership); !detail.Owned || c.Writes() != written || c.Count(lostIP) != 1 || !calls[len(calls)-1].Claimed || calls[len(calls)-1].Operation != waf.OpAdd {
		t.Fatalf("add with a claim mark did not finish through its own retry: %+v", detail)
	}

	c.Drop(ip)
	blind.Drop(ip)
	written = c.Writes()
	together("verified membership lost remotely", c, tasks.Drift{Readded: 1})
	if detail := k.want(id, tasks.StatePending, waf.EvidenceNone); detail.Owned || detail.RemoteRef != "" {
		t.Fatalf("lost membership was not queued for a re-add: %+v", detail)
	}
	if drift := k.reconcile(c); drift != (tasks.Drift{}) {
		t.Fatalf("queued re-add reported drift again: %+v", drift)
	}
	if drift := k.reconcile(blind); drift != (tasks.Drift{Readded: 1}) {
		t.Fatalf("lost membership on a connector without listing: %+v", drift)
	}
	k.drain()
	k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(hidden, tasks.StateConfirmed, waf.EvidenceMembership)
	if c.Writes() != written+1 || c.Count(ip) != 1 || blind.Writes() != 2 || blind.Count(ip) != 1 || k.world.Duplicates() != 0 {
		t.Fatalf("lost membership was not re-added exactly once: writes=%d", c.Writes()-written)
	}

	must(t, k.services[0].Halt(ctx, tenant, environment, tasks.HaltAdds, "maintenance", "auditor"), "halt")
	const queuedIP = "203.0.113.192"
	queued := k.one(queuedIP, time.Hour, live(c))
	ref := c.Orphan(queuedIP, queued)
	written = c.Writes()
	if drift := k.reconcile(c); drift != (tasks.Drift{Adopted: 1}) {
		t.Fatalf("entry of a queued add was not adopted: %+v", drift)
	}
	if drift := k.reconcile(c); drift != (tasks.Drift{InFlight: 1}) {
		t.Fatalf("adopted but unverified membership is not in flight: %+v", drift)
	}
	must(t, k.services[0].Resume(ctx, tenant, environment, "auditor"), "resume")
	k.drain()
	if detail := k.want(queued, tasks.StateConfirmed, waf.EvidenceMembership); detail.RemoteRef != ref || c.Writes() != written || c.Count(queuedIP) != 1 {
		t.Fatalf("adopted entry was not confirmed in place: %+v", detail)
	}
	if k.world.Overlaps() != 0 || k.world.Duplicates() != 0 || len(k.alerts()) != 0 {
		t.Fatalf("reconciliation broke lane order or wrote a duplicate: %+v", k.alerts())
	}
	k.quiet()
}

func queueFullCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	const width, batches = 250, 41
	refs := make([]tasks.ConnectorRef, width)
	for i := range refs {
		refs[i] = tasks.ConnectorRef{ID: fmt.Sprintf("queue-%03d", i), Version: 1, Provider: "custom_rest", Account: "queue:account", Mode: waf.ModeLive}
	}
	var first tasks.Plan
	var firstIDs []tasks.Action
	for i := range batches {
		plan := k.draft(k.parent(), fmt.Sprintf("203.0.113.%d", i+1), time.Hour, refs...)
		out := k.submit(plan)
		if i == 0 {
			first, firstIDs = plan, out
		}
	}
	if stats := k.stats(); stats.Adds != width*batches || stats.Depth["queue:account"] != width*batches {
		t.Fatalf("unexpected queue depth: %+v", stats)
	}
	_, err := k.services[0].Plan(ctx, k.draft(k.parent(), "203.0.113.200", time.Hour, refs[0]))
	refused(t, err, tasks.ErrQueueFull, "new plan on a full queue")
	replay, err := k.services[1].Plan(ctx, first)
	must(t, err, "plan replay on a full queue")
	if len(replay) != width || replay[0].ActionID != firstIDs[0].ActionID || replay[width-1].ActionID != firstIDs[width-1].ActionID {
		t.Fatalf("plan replay returned a different action")
	}
	if _, status := k.revoke(firstIDs[0].ActionID, k.operation(), "queue full"); status != tasks.Accepted {
		t.Fatalf("removal was not accepted on a full queue: %d", status)
	}
	k.want(firstIDs[0].ActionID, tasks.StateRevoked, waf.EvidenceNone)
	if stats := k.stats(); stats.Adds != width*batches-1 {
		t.Fatalf("cancelled add stayed in the queue: %d", stats.Adds)
	}
	_, err = k.services[0].Plan(ctx, k.draft(k.parent(), "203.0.113.201", time.Hour, refs[0]))
	refused(t, err, tasks.ErrQueueFull, "new plan above the limit")
	if len(k.list()) != 1000 {
		t.Fatalf("list limit was not applied")
	}
}

func laneCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	k.length = 2 * time.Minute
	k.restart()
	ctx := context.Background()
	slow := k.connector("cf_slow", "account-a")
	fast := k.connector("cf_fast", "account-b")
	gate := tasktest.NewGate()
	slow.Script(waf.OpAdd, tasktest.Fault{Gate: gate})
	stuck := k.one("203.0.113.140", time.Hour, live(slow))
	behind := k.one("203.0.113.141", time.Hour, live(slow))
	quick := k.one("203.0.113.142", time.Hour, live(fast))
	failure := make(chan error, 1)
	go func() {
		_, err := k.services[0].Step(ctx, k.space.Tenant, k.space.Environment)
		failure <- err
	}()
	await(t, gate.Reached(), "slow provider call")
	k.drain()
	k.want(quick, tasks.StateConfirmed, waf.EvidenceMembership)
	for i := range 6 {
		k.clock.Advance(10 * time.Second)
		next := k.one(fmt.Sprintf("203.0.113.%d", 150+i), time.Hour, live(fast))
		started := k.clock.Now()
		k.drain()
		if detail := k.want(next, tasks.StateConfirmed, waf.EvidenceMembership); !detail.CheckedAt.Equal(started) {
			t.Fatalf("slow lane delayed the other lane: %+v", detail)
		}
	}
	k.want(stuck, tasks.StatePending, waf.EvidenceNone)
	k.want(behind, tasks.StatePending, waf.EvidenceNone)
	if k.calls(slow, "") != 1 || k.calls(fast, waf.OpAdd) != 7 {
		t.Fatalf("unexpected lane calls: slow=%d fast=%d", k.calls(slow, ""), k.calls(fast, waf.OpAdd))
	}
	if stats := k.stats(); stats.Depth["account-a"] != 2 || stats.Depth["account-b"] != 0 || stats.OldestAge != time.Minute {
		t.Fatalf("unexpected lane metrics: %+v", stats)
	}
	gate.Open()
	select {
	case err := <-failure:
		must(t, err, "slow step")
	case <-time.After(patient):
		t.Fatalf("slow step did not return")
	}
	k.drain()
	k.want(stuck, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(behind, tasks.StateConfirmed, waf.EvidenceMembership)
	if k.world.Overlaps() != 0 {
		t.Fatalf("a concurrent call was made in the same lane")
	}
}

func orderCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	c.Script(waf.OpAdd, tasktest.Fault{}, tasktest.Fault{Pending: 5})
	ending := k.one("203.0.113.210", time.Minute, live(c))
	polling := k.one("203.0.113.211", time.Hour, live(c))
	k.drain()
	k.want(ending, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(polling, tasks.StateSubmitted, waf.EvidenceAccepted)
	k.clock.Advance(time.Minute - time.Second)
	first := k.one("203.0.113.212", time.Hour, live(c))
	second := k.one("203.0.113.213", time.Hour, live(c))
	cancelled := k.one("203.0.113.214", time.Hour, live(c))
	if _, status := k.revoke(cancelled, k.operation(), "cancel before start"); status != tasks.Accepted {
		t.Fatalf("rollback was not accepted")
	}
	k.want(cancelled, tasks.StateRevoked, waf.EvidenceNone)
	k.clock.Advance(time.Second)
	before := len(k.world.Calls())
	k.drain()
	var got []string
	for _, call := range k.world.Calls()[before:] {
		got = append(got, call.Operation+" "+call.IP)
	}
	want := []string{"remove 203.0.113.210", "status 203.0.113.211", "add 203.0.113.212", "add 203.0.113.213"}
	if !slices.Equal(got, want) {
		t.Fatalf("order within the lane %v, expected %v", got, want)
	}
	k.want(ending, tasks.StateExpired, waf.EvidenceRemoval)
	k.want(first, tasks.StateConfirmed, waf.EvidenceMembership)
	k.want(second, tasks.StateConfirmed, waf.EvidenceMembership)
	for _, call := range k.world.Calls() {
		if call.ActionID == cancelled {
			t.Fatalf("an add cancelled before start was sent: %+v", call)
		}
	}
	const ip = "203.0.113.215"
	leaving := k.one(ip, time.Minute, live(c))
	k.drain()
	c.Script(waf.OpRemove, tasktest.Fault{Pending: 2})
	k.clock.Advance(time.Minute)
	k.drain()
	if detail := k.want(leaving, tasks.StateConfirmed, waf.EvidenceMembership); detail.NextAttempt.IsZero() || c.Count(ip) != 1 {
		t.Fatalf("a delayed removal was expected: %+v", detail)
	}
	adds, reads := k.calls(c, waf.OpAdd), k.calls(c, waf.OpStatus)
	arriving := k.one(ip, time.Hour, live(c))
	k.drain()
	if k.want(arriving, tasks.StatePending, waf.EvidenceNone); k.calls(c, waf.OpAdd) != adds || k.calls(c, waf.OpStatus) != reads {
		t.Fatalf("a new reason was added to a membership being removed")
	}
	for range 6 {
		k.clock.Advance(2 * time.Second)
		k.drain()
	}
	k.want(leaving, tasks.StateExpired, waf.EvidenceRemoval)
	fresh := k.want(arriving, tasks.StateConfirmed, waf.EvidenceMembership)
	if c.Count(ip) != 1 || k.calls(c, waf.OpAdd) != adds+1 || !fresh.Owned || len(k.alertsOf(tasks.AlertRemovalOverdue, true)) != 0 {
		t.Fatalf("a re-add was expected once the removal was verified: records=%d", c.Count(ip))
	}
}

func Smoke(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	ctx := context.Background()
	c.Script(waf.OpAdd, tasktest.Fault{Pending: 1}, tasktest.Fault{}, tasktest.Fault{Err: lost(), Applied: true})
	first := k.one("203.0.113.240", time.Minute, live(c))
	second := k.one("203.0.113.241", time.Hour, live(c))
	third := k.one("203.0.113.242", time.Hour, live(c))
	k.one("203.0.113.243", time.Hour, dry(c))
	k.drain()
	must(t, k.services[0].Halt(ctx, k.space.Tenant, k.space.Environment, tasks.HaltAdds, "smoke test", "auditor"), "stop")
	for range 2 {
		k.clock.Advance(time.Second)
		k.drain()
	}
	k.want(first, tasks.StateConfirmed, waf.EvidenceMembership)
	c.Break(waf.OpRemove, waf.Fail(waf.Auth, "AUTH_REJECTED"))
	if _, status := k.revoke(second, k.operation(), "smoke test"); status != tasks.Accepted {
		t.Fatalf("rollback was not accepted")
	}
	k.drain()
	k.clock.Advance(time.Minute)
	k.drain()
	k.clock.Advance(lease + time.Second)
	k.drain()
	if detail := k.detail(first); !detail.Overdue || len(k.alerts()) < 2 || len(k.stats().PausedConnectors) != 1 {
		t.Fatalf("smoke scenario did not leave the expected traces: %+v", detail)
	}
	k.want(third, tasks.StatePending, waf.EvidenceNone)
}

func claimCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("aws_cluster", "aws:account-9")
	c.Markerless(true)
	ctx := context.Background()
	since := func(mark int) []string {
		var out []string
		for _, call := range k.world.Calls()[mark:] {
			out = append(out, fmt.Sprintf("%s %s %v", call.Operation, call.IP, call.Claimed))
		}
		return out
	}
	expect := func(what string, mark int, want ...string) {
		t.Helper()
		if got := since(mark); !slices.Equal(got, want) {
			t.Fatalf("%s: calls %v, expected %v", what, got, want)
		}
	}
	const ip = "203.0.113.220"
	first := k.one(ip, 10*time.Minute, live(c))
	second := k.one(ip, 20*time.Minute, live(c))
	k.drain()
	expect("first add and join", 0, "add "+ip+" false", "status "+ip+" true")
	a := k.want(first, tasks.StateConfirmed, waf.EvidenceMembership)
	b := k.want(second, tasks.StateConfirmed, waf.EvidenceMembership)
	if !a.Owned || !b.Owned || a.RemoteRef == "" || a.RemoteRef != b.RemoteRef {
		t.Fatalf("membership was not shared on a provider without markers: %+v %+v", a, b)
	}
	mark := len(k.world.Calls())
	k.clock.Advance(20 * time.Minute)
	k.drain()
	expect("removal", mark, "remove "+ip+" true")
	if calls := k.world.Calls(); calls[len(calls)-1].Ref != a.RemoteRef || c.Count(ip) != 0 {
		t.Fatalf("removal did not show our own record: %+v", calls[len(calls)-1])
	}
	const lostIP = "203.0.113.221"
	c.Script(waf.OpAdd, tasktest.Fault{Err: lost(), Applied: true})
	mark = len(k.world.Calls())
	retried := k.one(lostIP, time.Hour, live(c))
	k.drain()
	k.clock.Advance(time.Second)
	k.drain()
	expect("retry after a lost response", mark, "add "+lostIP+" false", "add "+lostIP+" true")
	if detail := k.want(retried, tasks.StateConfirmed, waf.EvidenceMembership); !detail.Owned || detail.Foreign || c.Count(lostIP) != 1 || len(k.alerts()) != 0 {
		t.Fatalf("record was not adopted after the lost response: %+v", detail)
	}
	const cleanupIP = "203.0.113.222"
	c.Script(waf.OpAdd, tasktest.Fault{Err: lost(), Applied: true})
	mark = len(k.world.Calls())
	short := k.one(cleanupIP, time.Second, live(c))
	k.drain()
	k.clock.Advance(time.Second)
	k.drain()
	expect("cleanup after a lost response", mark, "add "+cleanupIP+" false", "remove "+cleanupIP+" true")
	if k.want(short, tasks.StateExpired, waf.EvidenceRemoval); c.Count(cleanupIP) != 0 {
		t.Fatalf("unfinished write was not cleaned up")
	}
	const customer = "203.0.113.223"
	c.Seed(customer + "/32")
	removes := c.Removes()
	mark = len(k.world.Calls())
	foreign := k.one(customer, time.Minute, live(c))
	again := k.one(customer, 2*time.Minute, live(c))
	k.drain()
	for _, id := range []string{foreign, again} {
		if detail := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership); !detail.Foreign || detail.Owned {
			t.Fatalf("customer address was adopted: %+v", detail)
		}
	}
	k.clock.Advance(2 * time.Minute)
	k.drain()
	expect("customer address", mark, "add "+customer+" false", "add "+customer+" false")
	if c.Count(customer) != 1 || c.Removes() != removes || len(k.ledger(c)) != 1 {
		t.Fatalf("customer address was touched")
	}
	const deadIP = "203.0.113.224"
	gate := tasktest.NewGate()
	c.Script(waf.OpAdd, tasktest.Fault{Gate: gate})
	stuck := k.one(deadIP, time.Hour, live(c))
	failure := make(chan error, 1)
	go func() {
		_, err := k.services[0].Step(ctx, k.space.Tenant, k.space.Environment)
		failure <- err
	}()
	await(t, gate.Reached(), "provider call of the dead worker")
	k.clock.Advance(lease)
	mark = len(k.world.Calls())
	k.drain()
	expect("takeover without evidence", mark, "add "+deadIP+" false")
	detail := k.want(stuck, tasks.StateConfirmed, waf.EvidenceMembership)
	open := k.alertsOf(tasks.AlertUnproven, true)
	if !detail.Foreign || detail.Owned || len(open) != 1 || open[0].ActionID != stuck || open[0].Severity != tasks.SeverityMedium {
		t.Fatalf("record without evidence was adopted or no alert was opened: %+v %+v", detail, k.alerts())
	}
	gate.Open()
	select {
	case err := <-failure:
		refused(t, err, tasks.ErrLeaseLost, "late result of the dead worker")
	case <-time.After(patient):
		t.Fatalf("dead worker did not return")
	}
	if c.Count(deadIP) != 1 || c.Removes() != removes {
		t.Fatalf("unprovable record was deleted")
	}
}

func notifyCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	hook := k.connector("hook_main", "webhook:account-1")
	hook.NotifyOnly(true)
	count := func(ip, operation string) int {
		n := 0
		for _, call := range k.world.Calls() {
			if call.IP == ip && (operation == "" || call.Operation == operation) {
				n++
			}
		}
		return n
	}
	const lastingIP, revokedIP, expiringIP = "203.0.113.200", "203.0.113.201", "203.0.113.202"
	lasting := k.one(lastingIP, 3*time.Hour, live(hook))
	revoked := k.one(revokedIP, 3*time.Hour, live(hook))
	expiring := k.one(expiringIP, 2*time.Hour, live(hook))
	k.drain()
	for i := range 720 {
		k.clock.Advance(5 * time.Second)
		k.drain()
		if i%90 == 0 {
			for _, id := range []string{lasting, revoked, expiring} {
				if detail := k.want(id, tasks.StateSubmitted, waf.EvidenceAccepted); detail.CheckedAt != nil || detail.ErrorCode != "" {
					t.Fatalf("notified add looks verified: %+v", detail)
				}
			}
		}
	}
	for _, ip := range []string{lastingIP, revokedIP, expiringIP} {
		if polls := count(ip, waf.OpStatus); count(ip, waf.OpAdd) != 1 || polls < 50 || polls > 70 || !hook.Notified(ip) {
			t.Fatalf("%s: unexpected call volume over one hour: adds=%d polls=%d", ip, count(ip, waf.OpAdd), polls)
		}
	}
	detail := k.want(lasting, tasks.StateSubmitted, waf.EvidenceAccepted)
	k.clock.Advance(detail.NextAttempt.Sub(k.clock.Now()))
	polls := count(lastingIP, waf.OpStatus)
	k.drain()
	detail = k.want(lasting, tasks.StateSubmitted, waf.EvidenceAccepted)
	if count(lastingIP, waf.OpStatus) != polls+1 || detail.NextAttempt.Sub(k.clock.Now()) != tasks.MaxBackoff {
		t.Fatalf("steady poll interval is %s, want %s", detail.NextAttempt.Sub(k.clock.Now()), tasks.MaxBackoff)
	}
	k.clock.Advance(tasks.MaxBackoff - time.Millisecond)
	k.drain()
	if count(lastingIP, waf.OpStatus) != polls+1 {
		t.Fatalf("notified add was polled before the back-off elapsed")
	}
	k.clock.Advance(time.Millisecond)
	k.drain()
	if count(lastingIP, waf.OpStatus) != polls+2 {
		t.Fatalf("notified add was not polled after the back-off elapsed")
	}
	if entries := k.ledger(hook); len(entries) != 3 || entries[0].Verified {
		t.Fatalf("notified memberships look verified: %+v", entries)
	}

	if _, status := k.revoke(revoked, k.operation(), "false alarm"); status != tasks.Accepted {
		t.Fatalf("revoke was not accepted")
	}
	k.drain()
	done := k.want(revoked, tasks.StateRevoked, waf.EvidenceAccepted)
	if done.Overdue || done.ErrorCode != "" || done.Owned || count(revokedIP, waf.OpRemove) != 1 || hook.Notified(revokedIP) {
		t.Fatalf("revoked notification did not finish cleanly: %+v", done)
	}
	k.clock.Advance(k.end(expiring).Sub(k.clock.Now()))
	k.drain()
	done = k.want(expiring, tasks.StateExpired, waf.EvidenceAccepted)
	if done.Overdue || done.ErrorCode != "" || count(expiringIP, waf.OpRemove) != 1 || hook.Notified(expiringIP) {
		t.Fatalf("expired notification did not finish cleanly: %+v", done)
	}
	settled := count(revokedIP, "") + count(expiringIP, "")
	for range 40 {
		k.clock.Advance(30 * time.Second)
		k.drain()
	}
	if count(revokedIP, "")+count(expiringIP, "") != settled || len(k.alerts()) != 0 || len(k.ledger(hook)) != 1 {
		t.Fatalf("finished notifications were called again or raised an alert: %+v", k.alerts())
	}
	k.want(revoked, tasks.StateRevoked, waf.EvidenceAccepted)
	k.want(expiring, tasks.StateExpired, waf.EvidenceAccepted)
	k.want(lasting, tasks.StateSubmitted, waf.EvidenceAccepted)

	legacy := k.connector("hook_legacy", "webhook:account-2")
	legacy.NotifyOnly(true)
	const legacyIP = "203.0.113.203"
	old := k.one(legacyIP, time.Hour, live(legacy))
	k.drain()
	queued := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted}
	delivered := waf.Status{Presence: waf.Absent, Evidence: waf.EvidenceAccepted}
	legacy.Script(waf.OpRemove, tasktest.Fault{Reply: &queued})
	if _, status := k.revoke(old, k.operation(), "false alarm"); status != tasks.Accepted {
		t.Fatalf("revoke was not accepted")
	}
	k.drain()
	k.want(old, tasks.StateRevoking, waf.EvidenceAccepted)
	legacy.Script(waf.OpStatus, tasktest.Fault{Reply: &delivered})
	k.clock.Advance(time.Second)
	k.drain()
	if done = k.want(old, tasks.StateRevoked, waf.EvidenceAccepted); count(legacyIP, waf.OpRemove) != 1 || len(k.ledger(legacy)) != 0 {
		t.Fatalf("status answer did not conclude the removal: %+v", done)
	}

	c := k.connector("cf_main", "cloudflare:account-1")
	const membershipIP, removalIP = "203.0.113.204", "203.0.113.205"
	witnessed := k.one(membershipIP, time.Hour, live(c))
	verified := k.one(removalIP, time.Hour, live(c))
	k.drain()
	absent := waf.Status{Presence: waf.Absent, Evidence: waf.EvidenceMembership}
	c.Script(waf.OpRemove, tasktest.Fault{Reply: &absent})
	for _, id := range []string{witnessed, verified} {
		if _, status := k.revoke(id, k.operation(), "false alarm"); status != tasks.Accepted {
			t.Fatalf("revoke was not accepted")
		}
		k.drain()
		if done = k.want(id, tasks.StateRevoked, waf.EvidenceRemoval); done.CheckedAt == nil {
			t.Fatalf("verified removal lost its evidence: %+v", done)
		}
	}
	if count(membershipIP, waf.OpRemove) != 1 || count(removalIP, waf.OpRemove) != 1 || c.Count(removalIP) != 0 || len(k.alerts()) != 0 {
		t.Fatalf("normal removals changed behaviour")
	}

	stuck := k.connector("cf_stuck", "cloudflare:account-5")
	const stuckIP = "203.0.113.206"
	accepted := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted}
	needsWrite := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceNone}
	for range 80 {
		stuck.Script(waf.OpAdd, tasktest.Fault{Reply: &accepted})
		stuck.Script(waf.OpStatus, tasktest.Fault{Reply: &needsWrite})
	}
	waiting := k.one(stuckIP, time.Hour, live(stuck))
	k.drain()
	for range 120 {
		k.clock.Advance(time.Second)
		k.drain()
	}
	if adds := count(stuckIP, waf.OpAdd); adds < 5 || adds > 8 {
		t.Fatalf("follow-up writes are not backed off: %d adds in two minutes", adds)
	}
	k.want(waiting, tasks.StateSubmitted, waf.EvidenceAccepted)
	k.quiet()
}

func followUpCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("allow_list", "akamai:account-4")
	since := func(mark int) []string {
		var out []string
		for _, call := range k.world.Calls()[mark:] {
			out = append(out, fmt.Sprintf("%s %v", call.Operation, call.Claimed))
		}
		return out
	}
	const ip = "203.0.113.230"
	c.Script(waf.OpAdd, tasktest.Fault{Staged: true})
	id := k.one(ip, 10*time.Minute, live(c))
	k.drain()
	k.want(id, tasks.StateSubmitted, waf.EvidenceAccepted)
	for range 2 {
		k.clock.Advance(time.Second)
		k.drain()
	}
	if got := since(0); !slices.Equal(got, []string{"add false", "status true", "add true"}) {
		t.Fatalf("unexpected add calls requiring an extra write: %v", got)
	}
	detail := k.want(id, tasks.StateConfirmed, waf.EvidenceMembership)
	if !detail.Owned || detail.RemoteRef == "" || c.Count(ip) != 1 || c.Writes() != 1 || c.Entries()[0].Staged {
		t.Fatalf("membership was not verified after the extra write: %+v", detail)
	}
	c.Script(waf.OpRemove, tasktest.Fault{Staged: true})
	mark := len(k.world.Calls())
	k.clock.Advance(k.end(id).Sub(k.clock.Now()))
	k.drain()
	for range 3 {
		k.clock.Advance(time.Second)
		k.drain()
	}
	if got := since(mark); !slices.Equal(got, []string{"remove true", "status true", "remove true"}) {
		t.Fatalf("unexpected removal calls requiring an extra write: %v", got)
	}
	k.want(id, tasks.StateExpired, waf.EvidenceRemoval)
	if c.Count(ip) != 0 || len(k.ledger(c)) != 0 || len(k.alertsOf(tasks.AlertRemovalOverdue, true)) != 0 {
		t.Fatalf("record was not removed after the extra write")
	}
	const late = "203.0.113.231"
	c.Script(waf.OpAdd, tasktest.Fault{Err: waf.Fail(waf.Unsupported, "ACTIVATION_NOT_TIMELY")})
	removes := k.calls(c, waf.OpRemove)
	refusedID := k.one(late, time.Hour, live(c))
	k.drain()
	if detail := k.want(refusedID, tasks.StateFailed, waf.EvidenceNone); detail.ErrorCode != "ACTIVATION_NOT_TIMELY" || detail.Owned || len(k.ledger(c)) != 0 || k.calls(c, waf.OpRemove) != removes {
		t.Fatalf("unexpected add unsupported at call time: %+v", detail)
	}
	const half = "203.0.113.232"
	c.Script(waf.OpAdd, tasktest.Fault{Staged: true}, tasktest.Fault{Err: waf.Fail(waf.Unsupported, "ACTIVATION_NOT_TIMELY")})
	halfID := k.one(half, time.Hour, live(c))
	k.drain()
	if len(k.ledger(c)) != 1 || c.Count(half) != 1 {
		t.Fatalf("accepted write was not recorded in the ledger")
	}
	for range 2 {
		k.clock.Advance(time.Second)
		k.drain()
	}
	if detail := k.want(halfID, tasks.StateFailed, waf.EvidenceRemoval); detail.ErrorCode != "ACTIVATION_NOT_TIMELY" || detail.Owned || detail.Overdue {
		t.Fatalf("unfinished add did not become a permanent error: %+v", detail)
	}
	if len(k.ledger(c)) != 0 || c.Count(half) != 0 || k.calls(c, waf.OpRemove) != removes+1 {
		t.Fatalf("permanent error left a record in the ledger or at the provider: ledger=%d records=%d", len(k.ledger(c)), c.Count(half))
	}
	k.clock.Advance(2 * time.Hour)
	k.drain()
	k.want(halfID, tasks.StateFailed, waf.EvidenceRemoval)
	k.quiet()
}

func mappingCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	tenant, environment := k.space.Tenant, k.space.Environment
	const lane = "cloudflare:account-7"
	ghost := tasks.ConnectorRef{ID: "cf_late", Version: 1, Provider: "cloudflare", Account: lane, Mode: waf.ModeLive}
	waiting := k.one("203.0.113.250", time.Hour, ghost)
	k.drain()
	if detail := k.want(waiting, tasks.StatePending, waf.EvidenceNone); detail.ErrorCode != "CONNECTOR_UNAVAILABLE" || detail.Attempts != 1 {
		t.Fatalf("unexpected unresolvable connector: %+v", detail)
	}
	c := k.connector("cf_late", lane)
	k.clock.Advance(time.Second)
	k.drain()
	k.want(waiting, tasks.StateConfirmed, waf.EvidenceMembership)

	feed := waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, Evidence: waf.EvidenceFeed}
	strong := waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, Evidence: waf.EvidenceEnforcement}
	c.Script(waf.OpAdd, tasktest.Fault{Reply: &feed, Applied: true})
	c.Script(waf.OpStatus, tasktest.Fault{Reply: &strong})
	published := k.one("203.0.113.251", time.Hour, live(c))
	k.drain()
	weak := k.want(published, tasks.StateSubmitted, waf.EvidenceFeed)
	if !weak.Owned || weak.RemoteRef == "" || weak.CheckedAt != nil {
		t.Fatalf("weak evidence was counted as verified: %+v", weak)
	}
	k.clock.Advance(time.Second)
	k.drain()
	if detail := k.want(published, tasks.StateConfirmed, waf.EvidenceEnforcement); detail.RemoteRef != weak.RemoteRef || detail.CheckedAt == nil {
		t.Fatalf("unexpected enforcement evidence: %+v", detail)
	}

	missing := waf.Status{Presence: waf.Absent}
	c.Script(waf.OpAdd, tasktest.Fault{Reply: &missing})
	absent := k.one("203.0.113.252", time.Hour, live(c))
	k.drain()
	if detail := k.want(absent, tasks.StatePending, waf.EvidenceNone); detail.ErrorCode != "ADD_NOT_APPLIED" || c.Count("203.0.113.252") != 0 {
		t.Fatalf("unexpected unapplied add: %+v", detail)
	}
	k.clock.Advance(time.Second)
	k.drain()
	k.want(absent, tasks.StateConfirmed, waf.EvidenceMembership)

	const takenIP = "203.0.113.253"
	c.Script(waf.OpAdd, tasktest.Fault{Pending: 3})
	taken := k.one(takenIP, time.Minute, live(c))
	k.drain()
	k.want(taken, tasks.StateSubmitted, waf.EvidenceAccepted)
	c.Usurp(takenIP)
	k.clock.Advance(time.Second)
	k.drain()
	if detail := k.want(taken, tasks.StateConfirmed, waf.EvidenceMembership); !detail.Foreign || detail.Owned || detail.RemoteRef != "" {
		t.Fatalf("a record found foreign during verification was adopted: %+v", detail)
	}
	for _, entry := range k.ledger(c) {
		if entry.IP == takenIP {
			t.Fatalf("foreign record stayed in the ledger: %+v", entry)
		}
	}
	removes := k.calls(c, waf.OpRemove)
	k.clock.Advance(time.Minute)
	k.drain()
	if k.want(taken, tasks.StateExpired, waf.EvidenceMembership); k.calls(c, waf.OpRemove) != removes || c.Count(takenIP) != 1 {
		t.Fatalf("removal of a foreign record was attempted")
	}

	const stubbornIP = "203.0.113.254"
	stay := waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs}
	queued := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted, Operation: "operation-pending"}
	stubborn := k.one(stubbornIP, time.Hour, live(c))
	k.drain()
	c.Script(waf.OpRemove, tasktest.Fault{Reply: &stay}, tasktest.Fault{Reply: &queued})
	mark := len(k.world.Calls())
	if _, status := k.revoke(stubborn, k.operation(), "stubborn record"); status != tasks.Accepted {
		t.Fatalf("rollback was not accepted")
	}
	k.drain()
	if detail := k.want(stubborn, tasks.StateRevoking, waf.EvidenceMembership); detail.ErrorCode != "REMOVAL_NOT_APPLIED" || detail.Attempts != 1 || detail.Overdue {
		t.Fatalf("unexpected unapplied removal: %+v", detail)
	}
	for range 4 {
		k.clock.Advance(2 * time.Second)
		k.drain()
	}
	k.want(stubborn, tasks.StateRevoked, waf.EvidenceRemoval)
	var trail []string
	for _, call := range k.world.Calls()[mark:] {
		trail = append(trail, call.Operation+" "+call.Pending)
	}
	if !slices.Equal(trail, []string{"remove ", "remove ", "status operation-pending", "remove operation-pending"}) || c.Count(stubbornIP) != 0 {
		t.Fatalf("removal was not retried: %v", trail)
	}

	const blindIP = "198.51.100.3"
	c.Script(waf.OpAdd, tasktest.Fault{Pending: 9})
	blind := k.one(blindIP, time.Minute, live(c))
	k.drain()
	c.Break(waf.OpStatus, waf.Fail(waf.Unsupported, "READ_NOT_SUPPORTED"))
	k.clock.Advance(time.Second)
	k.drain()
	reads := k.calls(c, waf.OpStatus)
	if detail := k.want(blind, tasks.StateSubmitted, waf.EvidenceAccepted); !detail.NextAttempt.IsZero() || !detail.Owned {
		t.Fatalf("unreadable membership is still being probed: %+v", detail)
	}
	for range 5 {
		k.clock.Advance(5 * time.Second)
		k.drain()
	}
	if k.calls(c, waf.OpStatus) != reads {
		t.Fatalf("probing continued although reads are unsupported")
	}
	c.Script(waf.OpRemove, tasktest.Fault{Reply: &queued})
	k.clock.Advance(k.end(blind).Sub(k.clock.Now()))
	k.drain()
	for range 3 {
		k.clock.Advance(2 * time.Second)
		k.drain()
	}
	c.Break(waf.OpStatus, nil)
	if k.want(blind, tasks.StateExpired, waf.EvidenceRemoval); c.Count(blindIP) != 0 || len(k.alertsOf(tasks.AlertRemovalOverdue, true)) != 0 {
		t.Fatalf("unreadable membership was not removed")
	}

	gate := tasktest.NewGate()
	c.Script(waf.OpAdd, tasktest.Fault{Gate: gate})
	busy := k.one("198.51.100.4", time.Hour, live(c))
	stepped := make(chan error, 1)
	go func() {
		_, err := k.services[0].Step(ctx, tenant, environment)
		stepped <- err
	}()
	await(t, gate.Reached(), "add holding the lane")
	reconciled := make(chan error, 1)
	go func() {
		_, err := k.services[1].Reconcile(ctx, tenant, environment, c.ID(), 1)
		reconciled <- err
	}()
	select {
	case err := <-reconciled:
		t.Fatalf("reconciliation did not wait for the busy lane: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	gate.Open()
	must(t, <-stepped, "step holding the lane")
	must(t, <-reconciled, "waiting reconciliation")
	k.want(busy, tasks.StateConfirmed, waf.EvidenceMembership)
	if k.world.Overlaps() != 0 {
		t.Fatalf("reconciliation called the provider without waiting for the lane lease")
	}

	const cutIP = "198.51.100.5"
	hang := tasktest.NewGate()
	c.Script(waf.OpAdd, tasktest.Fault{Err: errors.New("connection was cut"), Gate: hang})
	cut := k.one(cutIP, time.Minute, live(c))
	stopping, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		_, err := k.services[0].Step(stopping, tenant, environment)
		stepped <- err
	}()
	await(t, hang.Reached(), "add to be interrupted")
	cancel()
	hang.Open()
	must(t, <-stepped, "interrupted step")
	if detail := k.want(cut, tasks.StatePending, waf.EvidenceNone); detail.ErrorCode != "CALL_ABANDONED" || detail.Attempts != 1 {
		t.Fatalf("unexpected interrupted call: %+v", detail)
	}
	k.clock.Advance(time.Minute)
	k.drain()
	k.want(cut, tasks.StateExpired, waf.EvidenceRemoval)
	calls := k.world.Calls()
	if last := calls[len(calls)-1]; last.Operation != waf.OpRemove || last.IP != cutIP || last.Claimed {
		t.Fatalf("a cleanup was expected for the interrupted write: %+v", last)
	}
	k.quiet()
}

func statsCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	a := k.connector("cf_main", "account-1")
	b := k.connector("aws_edge", "account-2")
	ctx := context.Background()
	tenant, environment := k.space.Tenant, k.space.Environment
	expect := func(stage string, want tasks.Stats) {
		t.Helper()
		got := k.stats()
		if want.Depth == nil {
			want.Depth = map[string]int{}
		}
		same := len(got.Depth) == len(want.Depth)
		for lane, depth := range want.Depth {
			same = same && got.Depth[lane] == depth
		}
		if !same || got.Adds != want.Adds || got.Removals != want.Removals || got.Verifications != want.Verifications || got.OldestAge != want.OldestAge ||
			got.OverdueRemovals != want.OverdueRemovals || !slices.Equal(got.PausedConnectors, want.PausedConnectors) || got.Halt != want.Halt {
			t.Fatalf("%s: metrics %+v, expected %+v", stage, got, want)
		}
	}
	expect("empty", tasks.Stats{})
	a.Script(waf.OpAdd, tasktest.Fault{}, tasktest.Fault{Pending: 1})
	first := k.one("203.0.113.160", 10*time.Minute, live(a))
	second := k.one("203.0.113.161", 20*time.Minute, live(a))
	third := k.one("203.0.113.162", 30*time.Minute, live(b))
	expect("planned", tasks.Stats{Depth: map[string]int{"account-1": 2, "account-2": 1}, Adds: 3})
	k.clock.Advance(5 * time.Second)
	expect("waiting", tasks.Stats{Depth: map[string]int{"account-1": 2, "account-2": 1}, Adds: 3, OldestAge: 5 * time.Second})
	k.step(0)
	k.want(first, tasks.StateConfirmed, waf.EvidenceMembership)
	expect("first add", tasks.Stats{Depth: map[string]int{"account-1": 1, "account-2": 1}, Adds: 2, OldestAge: 5 * time.Second})
	k.step(1)
	k.want(third, tasks.StateConfirmed, waf.EvidenceMembership)
	expect("second lane", tasks.Stats{Depth: map[string]int{"account-1": 1}, Adds: 1, OldestAge: 5 * time.Second})
	k.step(0)
	k.want(second, tasks.StateSubmitted, waf.EvidenceAccepted)
	expect("awaiting verification", tasks.Stats{Depth: map[string]int{"account-1": 1}, Verifications: 1})
	k.clock.Advance(time.Second)
	expect("verification time", tasks.Stats{Depth: map[string]int{"account-1": 1}, Verifications: 1})
	k.clock.Advance(3 * time.Second)
	expect("verification overdue", tasks.Stats{Depth: map[string]int{"account-1": 1}, Verifications: 1, OldestAge: 3 * time.Second})
	k.drain()
	k.clock.Advance(time.Second)
	k.drain()
	k.want(second, tasks.StateConfirmed, waf.EvidenceMembership)
	expect("all verified", tasks.Stats{})
	must(t, k.services[0].Halt(ctx, tenant, environment, tasks.HaltAdds, "maintenance", "bob"), "stop")
	fourth := k.one("203.0.113.163", time.Hour, live(b))
	k.clock.Advance(2 * time.Second)
	k.drain()
	expect("stopped", tasks.Stats{Depth: map[string]int{"account-2": 1}, Adds: 1, OldestAge: 2 * time.Second, Halt: tasks.HaltAdds})
	must(t, k.services[0].Resume(ctx, tenant, environment, "bob"), "resume")
	b.Deny(true)
	k.drain()
	expect("paused", tasks.Stats{Depth: map[string]int{"account-2": 1}, Adds: 1, PausedConnectors: []string{b.ID()}})
	b.Deny(false)
	must(t, k.services[0].ResumeConnector(ctx, tenant, environment, b.ID()), "connector resume")
	k.clock.Advance(time.Second)
	k.drain()
	k.want(fourth, tasks.StateConfirmed, waf.EvidenceMembership)
	expect("resumed", tasks.Stats{})
	a.Break(waf.OpRemove, temporary())
	k.clock.Advance(k.end(first).Sub(k.clock.Now()))
	k.drain()
	expect("removal overdue", tasks.Stats{Depth: map[string]int{"account-1": 1}, Removals: 1, OverdueRemovals: 1})
	a.Break(waf.OpRemove, nil)
	k.clock.Advance(time.Second)
	k.drain()
	k.want(first, tasks.StateExpired, waf.EvidenceRemoval)
	expect("removed", tasks.Stats{})
	a.Script(waf.OpRemove, tasktest.Fault{Pending: 2})
	k.clock.Advance(k.end(second).Sub(k.clock.Now()))
	k.drain()
	expect("removal being verified", tasks.Stats{Depth: map[string]int{"account-1": 1}, Verifications: 1})
	for range 3 {
		k.clock.Advance(4 * time.Second)
		k.drain()
	}
	k.want(second, tasks.StateExpired, waf.EvidenceRemoval)
	expect("final", tasks.Stats{})
}

func validationCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	ctx := context.Background()
	good := k.draft(k.parent(), "203.0.113.170", time.Hour, live(c))
	bad := map[string]func(*tasks.Plan){
		"past expiry":       func(p *tasks.Plan) { p.ExpiresAt = k.clock.Now() },
		"zero expiry":       func(p *tasks.Plan) { p.ExpiresAt = time.Time{} },
		"no connector":      func(p *tasks.Plan) { p.Connectors = nil },
		"invalid address":   func(p *tasks.Plan) { p.IP = netip.Addr{} },
		"loopback":          func(p *tasks.Plan) { p.IP = addr("127.0.0.1") },
		"ambiguous address": func(p *tasks.Plan) { p.IP = addr("0.0.0.0") },
		"multicast":         func(p *tasks.Plan) { p.IP = addr("224.0.0.1") },
		"link-local":        func(p *tasks.Plan) { p.IP = addr("169.254.10.1") },
		"zoned address":     func(p *tasks.Plan) { p.IP = addr("fe80::1%eth0") },
		"no parent id":      func(p *tasks.Plan) { p.ParentID = "" },
		"no route":          func(p *tasks.Plan) { p.RouteID = "" },
		"corrupt scope":     func(p *tasks.Plan) { p.Scope.Method = "TRACE" },
		"corrupt digest":    func(p *tasks.Plan) { p.ScopeDigest = "abc" },
		"unknown provider": func(p *tasks.Plan) {
			p.Connectors = []tasks.ConnectorRef{{ID: "cf_main", Version: 1, Provider: "unknown", Account: "h", Mode: waf.ModeLive}}
		},
		"corrupt mode": func(p *tasks.Plan) {
			p.Connectors = []tasks.ConnectorRef{{ID: "cf_main", Version: 1, Provider: "cloudflare", Account: "h", Mode: "enforce"}}
		},
		"no version": func(p *tasks.Plan) {
			p.Connectors = []tasks.ConnectorRef{{ID: "cf_main", Provider: "cloudflare", Account: "h", Mode: waf.ModeLive}}
		},
		"no account": func(p *tasks.Plan) {
			p.Connectors = []tasks.ConnectorRef{{ID: "cf_main", Version: 1, Provider: "cloudflare", Mode: waf.ModeLive}}
		},
		"duplicate connector": func(p *tasks.Plan) { p.Connectors = []tasks.ConnectorRef{live(c), live(c)} },
		"no tenant":           func(p *tasks.Plan) { p.Tenant = "" },
	}
	for name, mutate := range bad {
		plan := good
		plan.Connectors = slices.Clone(good.Connectors)
		mutate(&plan)
		if out, err := k.services[0].Plan(ctx, plan); !errors.Is(err, tasks.ErrInvalid) || out != nil {
			t.Errorf("%s was accepted: %v", name, err)
		}
	}
	if len(k.list()) != 0 {
		t.Fatalf("rejected plan left a record")
	}
	mapped := good
	mapped.IP = addr("::ffff:203.0.113.170")
	id := k.submit(mapped)[0].ActionID
	if detail := k.detail(id); detail.IP != "203.0.113.170" || detail.Account != c.Lane() || detail.Mode != waf.ModeLive || detail.Scope != scope() || !detail.RequestedAt.Equal(epoch) {
		t.Fatalf("unexpected action detail: %+v", detail)
	}
	if _, ok, err := k.services[0].Get(ctx, k.space.Tenant, k.space.Environment, "act_none"); ok || err != nil {
		t.Fatalf("a non-existent action was found")
	}
	if worked, err := k.services[0].Step(ctx, "", "x"); worked || !errors.Is(err, tasks.ErrInvalid) {
		t.Fatalf("step without a tenant was accepted")
	}
	for name, cfg := range map[string]tasks.Config{
		"no store":    {Resolve: k.world.Resolve, Now: k.clock.Now},
		"no resolver": {Store: h.Store, Now: k.clock.Now},
		"no clock":    {Store: h.Store, Resolve: k.world.Resolve},
		"short lease": {Store: h.Store, Resolve: k.world.Resolve, Now: k.clock.Now, Lease: time.Millisecond},
	} {
		if service, err := tasks.New(cfg); err == nil || service != nil {
			t.Errorf("service was built %s", name)
		}
	}
	runner, err := tasks.New(tasks.Config{Store: h.Store, Resolve: k.world.Resolve, Now: k.clock.Now})
	must(t, err, "service with default settings")
	running, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() {
		runner.Run(running, k.space.Tenant, k.space.Environment, time.Millisecond)
		close(finished)
	}()
	deadline := time.Now().Add(patient)
	for k.detail(id).State != tasks.StateConfirmed {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("continuously running worker did not process the task")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	await(t, finished, "worker stop")
}

func retentionCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	stranger := newKit(t, h)
	c := k.connector("cf_main", "cloudflare:account-1")
	ctx := context.Background()
	id := k.one("203.0.113.180", time.Minute, live(c))
	kept := k.one("203.0.113.181", 30*24*time.Hour, live(c))
	k.drain()
	if _, ok, _ := stranger.services[0].Get(ctx, stranger.space.Tenant, stranger.space.Environment, id); ok {
		t.Fatalf("action was read from another tenant")
	}
	if len(stranger.list()) != 0 || stranger.drain() != 0 {
		t.Fatalf("another tenant sees the queue")
	}
	if _, status := stranger.revoke(id, stranger.operation(), "another tenant"); status != tasks.Missing {
		t.Fatalf("another tenant rolled back the action: %d", status)
	}
	k.clock.Advance(time.Minute)
	k.drain()
	k.want(id, tasks.StateExpired, waf.EvidenceRemoval)
	k.clock.Advance(tasks.Retention - time.Millisecond)
	k.drain()
	k.want(id, tasks.StateExpired, waf.EvidenceRemoval)
	k.clock.Advance(time.Millisecond)
	if _, ok, err := k.services[0].Get(ctx, k.space.Tenant, k.space.Environment, id); ok || err != nil {
		t.Fatalf("action past its retention is readable")
	}
	k.drain()
	items := k.list()
	if len(items) != 1 || items[0].ActionID != kept {
		t.Fatalf("action past its retention is in the list: %d", len(items))
	}
	if _, status := k.revoke(id, k.operation(), "late request"); status != tasks.Missing {
		t.Fatalf("deleted action was rolled back: %d", status)
	}
	k.want(kept, tasks.StateConfirmed, waf.EvidenceMembership)
	if c.Count("203.0.113.181") != 1 {
		t.Fatalf("record of the active action was removed")
	}
}
