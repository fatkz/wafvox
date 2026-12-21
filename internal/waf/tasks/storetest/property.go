package storetest

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/tasks"
	"wafcore/internal/waf/tasks/tasktest"
)

type planned struct {
	id        string
	ip        string
	connector *tasktest.Connector
	expires   time.Time
}

func Property(t *testing.T, h Harness, runs int) {
	total := 0
	for seed := range runs {
		total += sequence(t, h, uint64(seed)+1)
		if t.Failed() {
			t.Fatalf("seed %d failed", seed+1)
		}
	}
	if total < runs*10 {
		t.Fatalf("random sequences produced too few actions: %d", total)
	}
}

func sequence(t *testing.T, h Harness, seed uint64) int {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	k := newKit(t, h)
	ctx := context.Background()
	tenant, environment := k.space.Tenant, k.space.Environment
	connectors := []*tasktest.Connector{
		k.connector("cf_main", "account-1"),
		k.connector("cf_backup", "account-1"),
		k.connector("aws_edge", "account-2"),
	}
	pool := []string{"203.0.113.10", "203.0.113.11", "2001:db8::7", "198.51.100.9"}
	seeded := rng.IntN(3) == 0
	if seeded {
		connectors[2].Seed("198.51.100.0/24")
	}
	switch rng.IntN(4) {
	case 0:
		connectors[1].Listing(false)
	case 1:
		connectors[1].Markerless(true)
	}
	var known []planned
	operations := []string{k.operation()}
	fail := func(step int, format string, args ...any) {
		t.Helper()
		t.Fatalf("seed %d step %d: %s", seed, step, fmt.Sprintf(format, args...))
	}
	inspect := func(step int, schema bool) {
		t.Helper()
		if overlaps := k.world.Overlaps(); overlaps != 0 {
			fail(step, "%d concurrent calls in the same lane", overlaps)
		}
		for _, c := range connectors {
			for _, ip := range pool {
				if n := c.Count(ip); n > 1 {
					fail(step, "%[3]d remote records for %[2]s on %[1]s", c.ID(), ip, n)
				}
			}
		}
		now := k.clock.Now()
		for _, item := range known {
			detail, ok, err := k.services[0].Get(ctx, tenant, environment, item.id)
			if err != nil || !ok {
				fail(step, "action could not be read: %s %v", item.id, err)
			}
			if !detail.ExpiresAt.Equal(item.expires) {
				fail(step, "%s expiry time became %s, expected %s", item.id, detail.ExpiresAt, item.expires)
			}
			if schema && !k.check(detail.Action) {
				fail(step, "%s does not follow the contract", item.id)
			}
			if detail.Owned && detail.Foreign {
				fail(step, "%s is both ours and foreign", item.id)
			}
			if detail.State == tasks.StateConfirmed && detail.Owned && now.Before(detail.ExpiresAt) && item.connector.Count(item.ip) != 1 {
				fail(step, "%s appears verified but there is no remote record", item.id)
			}
		}
	}
	faults := []func() tasktest.Fault{
		func() tasktest.Fault { return tasktest.Fault{Err: temporary()} },
		func() tasktest.Fault { return tasktest.Fault{Err: lost(), Applied: true} },
		func() tasktest.Fault { return tasktest.Fault{Err: lost()} },
		func() tasktest.Fault {
			return tasktest.Fault{Err: waf.Slow(time.Duration(1+rng.IntN(5)) * time.Second)}
		},
		func() tasktest.Fault { return tasktest.Fault{Err: waf.Fail(waf.Conflict, "VERSION_CONFLICT")} },
		func() tasktest.Fault { return tasktest.Fault{Err: waf.Fail(waf.Rejected, "REQUEST_REJECTED")} },
		func() tasktest.Fault { return tasktest.Fault{Err: waf.Fail(waf.Unsupported, "NOT_SUPPORTED")} },
		func() tasktest.Fault { return tasktest.Fault{Err: waf.Fail(waf.Auth, "AUTH_REJECTED")} },
		func() tasktest.Fault { return tasktest.Fault{Pending: 1 + rng.IntN(3)} },
		func() tasktest.Fault { return tasktest.Fault{Staged: true} },
		func() tasktest.Fault { return tasktest.Fault{Err: errors.New("network dropped")} },
	}
	const steps = 60
	for step := range steps {
		schema := step%8 == 7
		switch roll := rng.IntN(100); {
		case roll < 24:
			ip := pool[rng.IntN(len(pool))]
			var refs []tasks.ConnectorRef
			var chosen []*tasktest.Connector
			for _, c := range connectors {
				if rng.IntN(2) == 0 {
					refs = append(refs, live(c))
					chosen = append(chosen, c)
				}
			}
			if len(refs) == 0 {
				refs, chosen = []tasks.ConnectorRef{live(connectors[0])}, connectors[:1]
			}
			ttl := time.Duration(5+rng.IntN(600)) * time.Second
			plan := k.draft(k.parent(), ip, ttl, refs...)
			out, err := k.services[rng.IntN(2)].Plan(ctx, plan)
			if err != nil {
				fail(step, "plan error: %v", err)
			}
			for i, action := range out {
				if !k.check(action) {
					fail(step, "plan action does not follow the contract")
				}
				known = append(known, planned{id: action.ActionID, ip: ip, connector: chosen[i], expires: plan.ExpiresAt})
			}
			if rng.IntN(3) == 0 {
				replay := plan
				replay.ExpiresAt = plan.ExpiresAt.Add(time.Duration(1+rng.IntN(900)) * time.Second)
				again, err := k.services[rng.IntN(2)].Plan(ctx, replay)
				if err != nil || len(again) != len(out) {
					fail(step, "plan replay error: %v", err)
				}
				for i := range again {
					if again[i].ActionID != out[i].ActionID || !again[i].ExpiresAt.Equal(plan.ExpiresAt) {
						fail(step, "plan replay changed the action")
					}
				}
			}
		case roll < 62:
			for range 1 + rng.IntN(4) {
				if _, err := k.services[rng.IntN(2)].Step(ctx, tenant, environment); err != nil {
					fail(step, "step error: %v", err)
				}
			}
		case roll < 76:
			k.clock.Advance(time.Duration(200+rng.IntN(90000)) * time.Millisecond)
		case roll < 84:
			if len(known) == 0 {
				continue
			}
			target := known[rng.IntN(len(known))]
			operation := operations[rng.IntN(len(operations))]
			if rng.IntN(2) == 0 {
				operation = k.operation()
				operations = append(operations, operation)
			}
			if _, _, err := k.services[rng.IntN(2)].Revoke(ctx, tenant, environment, target.id, operation, "random rollback", "auditor"); err != nil {
				fail(step, "rollback error: %v", err)
			}
		case roll < 94:
			c := connectors[rng.IntN(len(connectors))]
			operation := []string{waf.OpAdd, waf.OpAdd, waf.OpStatus, waf.OpRemove, waf.OpRemove, "members"}[rng.IntN(6)]
			c.Script(operation, faults[rng.IntN(len(faults))]())
		case roll < 96:
			k.restart()
		case roll < 98:
			if rng.IntN(2) == 0 {
				level := []string{tasks.HaltAdds, tasks.HaltAll}[rng.IntN(2)]
				if err := k.services[0].Halt(ctx, tenant, environment, level, "random stop", "auditor"); err != nil {
					fail(step, "stop error: %v", err)
				}
			} else if err := k.services[0].Resume(ctx, tenant, environment, "auditor"); err != nil {
				fail(step, "resume error: %v", err)
			}
		default:
			c := connectors[rng.IntN(len(connectors))]
			var provider *waf.Error
			if _, err := k.services[rng.IntN(2)].Reconcile(ctx, tenant, environment, c.ID(), 1); err != nil && !errors.Is(err, tasks.ErrPaused) && !errors.As(err, &provider) {
				fail(step, "reconciliation error: %v", err)
			}
		}
		inspect(step, schema)
	}
	customers := map[string]int{}
	if seeded {
		customers[connectors[2].ID()] = 1
	}
	k.wind(fmt.Sprintf("seed %d", seed), connectors, known, customers, func() { inspect(steps, false) })
	inspect(steps, true)
	return len(known)
}

func (k *kit) wind(label string, connectors []*tasktest.Connector, known []planned, customers map[string]int, check func()) {
	k.t.Helper()
	ctx := context.Background()
	tenant, environment := k.space.Tenant, k.space.Environment
	fail := func(format string, args ...any) {
		k.t.Helper()
		k.t.Fatalf("%s: %s", label, fmt.Sprintf(format, args...))
	}
	resume := func() {
		k.t.Helper()
		for _, c := range connectors {
			if err := k.services[0].ResumeConnector(ctx, tenant, environment, c.ID()); err != nil {
				fail("connector resume error: %v", err)
			}
		}
	}
	for _, c := range connectors {
		c.Calm()
	}
	resume()
	if err := k.services[0].Resume(ctx, tenant, environment, "auditor"); err != nil {
		fail("resume error: %v", err)
	}
	settled := false
	for range 40 {
		k.clock.Advance(61 * time.Second)
		k.drain()
		resume()
		if check != nil {
			check()
		}
		stats := k.stats()
		busy := stats.Adds+stats.Removals+stats.Verifications > 0
		for _, item := range known {
			if k.clock.Now().Before(item.expires) {
				busy = true
			}
		}
		if !busy {
			settled = true
			break
		}
	}
	if !settled {
		fail("queue did not settle: %+v", k.stats())
	}
	for _, item := range known {
		detail := k.detail(item.id)
		switch detail.State {
		case tasks.StateExpired, tasks.StateRevoked, tasks.StateFailed:
		default:
			fail("%s did not finish: %s (%s)", item.id, detail.State, detail.ErrorCode)
		}
		if !detail.ExpiresAt.Equal(item.expires) {
			fail("%s expiry time became %s, expected %s", item.id, detail.ExpiresAt, item.expires)
		}
		if detail.Overdue || detail.Owned || !detail.NextAttempt.IsZero() {
			fail("%s is closed but work is pending: %+v", item.id, detail)
		}
	}
	for _, c := range connectors {
		if c.Ours() != 0 {
			fail("%[2]d records of ours remain on %[1]s: %+[3]v", c.ID(), c.Ours(), c.Entries())
		}
		if len(c.Entries()) != customers[c.ID()] {
			fail("customer record count on %s is %d, expected %d", c.ID(), len(c.Entries()), customers[c.ID()])
		}
		if ledger := k.ledger(c); len(ledger) != 0 {
			fail("%s membership ledger did not drain: %+v", c.ID(), ledger)
		}
	}
	stats := k.stats()
	if len(stats.Depth) != 0 || stats.OverdueRemovals != 0 || len(stats.PausedConnectors) != 0 || stats.Halt != "" {
		fail("unexpected final metrics: %+v", stats)
	}
	if open := k.alertsOf(tasks.AlertRemovalOverdue, true); len(open) != 0 {
		fail("overdue alert stayed open: %+v", open)
	}
	if open := k.alertsOf(tasks.AlertAuthFailed, true); len(open) != 0 {
		fail("credential alert stayed open: %+v", open)
	}
	if k.world.Overlaps() != 0 || k.world.Duplicates() != 0 {
		fail("lane violation or duplicate record: overlap=%d duplicate=%d", k.world.Overlaps(), k.world.Duplicates())
	}
	k.quiet()
}

func chaosCase(t *testing.T, h Harness) {
	ctx := context.Background()
	for round := range 4 {
		k := newKit(t, h)
		k.length = 10 * time.Minute
		k.restart()
		tenant, environment := k.space.Tenant, k.space.Environment
		connectors := []*tasktest.Connector{
			k.connector("cf_main", "account-1"),
			k.connector("cf_backup", "account-1"),
			k.connector("aws_edge", "account-2"),
		}
		connectors[2].Seed("198.51.100.0/24")
		pool := []string{"203.0.113.10", "203.0.113.11", "2001:db8::7", "198.51.100.9"}
		var mu sync.Mutex
		var known []planned
		stop := make(chan struct{})
		failures := make(chan error, 64)
		report := func(err error) {
			select {
			case failures <- err:
			default:
			}
		}
		var background, foreground sync.WaitGroup
		for w := range 8 {
			background.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					worked, err := k.services[w%2].Step(ctx, tenant, environment)
					if err != nil {
						report(fmt.Errorf("step: %w", err))
						return
					}
					if !worked {
						time.Sleep(100 * time.Microsecond)
					}
				}
			})
		}
		background.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				k.clock.Advance(100 * time.Millisecond)
				time.Sleep(200 * time.Microsecond)
			}
		})
		for p := range 2 {
			foreground.Go(func() {
				rng := rand.New(rand.NewPCG(uint64(round)+1, uint64(p)+7))
				for range 18 {
					ip := pool[rng.IntN(len(pool))]
					var refs []tasks.ConnectorRef
					var chosen []*tasktest.Connector
					for _, c := range connectors {
						if rng.IntN(2) == 0 {
							refs, chosen = append(refs, live(c)), append(chosen, c)
						}
					}
					if len(refs) == 0 {
						refs, chosen = []tasks.ConnectorRef{live(connectors[p])}, []*tasktest.Connector{connectors[p]}
					}
					plan := k.draft(k.parent(), ip, time.Duration(5+rng.IntN(40))*time.Second, refs...)
					out, err := k.services[p].Plan(ctx, plan)
					if err != nil {
						report(fmt.Errorf("plan: %w", err))
						return
					}
					mu.Lock()
					for i, action := range out {
						known = append(known, planned{id: action.ActionID, ip: ip, connector: chosen[i], expires: plan.ExpiresAt})
					}
					mu.Unlock()
					time.Sleep(time.Duration(rng.IntN(1500)) * time.Microsecond)
				}
			})
		}
		foreground.Go(func() {
			rng := rand.New(rand.NewPCG(uint64(round)+1, 99))
			faults := []tasktest.Fault{
				{Err: temporary()}, {Err: lost(), Applied: true}, {Err: lost()}, {Pending: 2}, {Staged: true},
				{Err: waf.Fail(waf.Conflict, "VERSION_CONFLICT")}, {Err: waf.Slow(time.Second)}, {Err: waf.Fail(waf.Rejected, "REQUEST_REJECTED")},
			}
			for range 40 {
				c := connectors[rng.IntN(len(connectors))]
				c.Script([]string{waf.OpAdd, waf.OpAdd, waf.OpStatus, waf.OpRemove}[rng.IntN(4)], faults[rng.IntN(len(faults))])
				mu.Lock()
				var target string
				if len(known) > 0 && rng.IntN(3) == 0 {
					target = known[rng.IntN(len(known))].id
				}
				mu.Unlock()
				if target != "" {
					if _, _, err := k.services[rng.IntN(2)].Revoke(ctx, tenant, environment, target, k.operation(), "chaos test", "auditor"); err != nil {
						report(fmt.Errorf("rollback: %w", err))
						return
					}
				}
				time.Sleep(time.Duration(rng.IntN(1500)) * time.Microsecond)
			}
		})
		foreground.Wait()
		time.Sleep(20 * time.Millisecond)
		close(stop)
		background.Wait()
		select {
		case err := <-failures:
			t.Fatalf("round %d: concurrent run error: %v", round, err)
		default:
		}
		k.wind(fmt.Sprintf("round %d", round), connectors, known, map[string]int{connectors[2].ID(): 1}, nil)
	}
}
