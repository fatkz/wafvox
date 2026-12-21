package storetest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/tasks"
	"wafcore/internal/waf/tasks/tasktest"
	"wafcore/tests/contract"
)

type Harness struct {
	Store  tasks.Store
	Unique func(prefix string) string
	Reopen func() tasks.Store
	Rounds int
}

const (
	lease   = 30 * time.Second
	patient = 60 * time.Second
)

var epoch = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type journal struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (j *journal) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.buf.Write(p)
}

func (j *journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.buf.String()
}

func Run(t *testing.T, h Harness) {
	if h.Rounds < 20 {
		h.Rounds = 20
	}
	t.Run("01 two-worker race", func(t *testing.T) { raceCase(t, h) })
	t.Run("02 lost response and restart", func(t *testing.T) { lostResponseCase(t, h) })
	t.Run("03 connection drop and backoff", func(t *testing.T) { backoffCase(t, h) })
	t.Run("04 immutable expiry time", func(t *testing.T) { immutableCase(t, h) })
	t.Run("05 delayed add", func(t *testing.T) { asyncCase(t, h) })
	t.Run("06 rate limit and version conflict", func(t *testing.T) { throttleCase(t, h) })
	t.Run("07 customer record", func(t *testing.T) { foreignCase(t, h) })
	t.Run("08 two active reasons", func(t *testing.T) { sharedCase(t, h) })
	t.Run("09 authentication error", func(t *testing.T) { authCase(t, h) })
	t.Run("10 overdue removal", func(t *testing.T) { overdueCase(t, h) })
	t.Run("11 dry run", func(t *testing.T) { dryRunCase(t, h) })
	t.Run("12 stop levels", func(t *testing.T) { haltCase(t, h) })
	t.Run("13 rollback replay", func(t *testing.T) { revokeCase(t, h) })
	t.Run("14 lease handover", func(t *testing.T) { takeoverCase(t, h) })
	t.Run("15 reconciliation", func(t *testing.T) { reconcileCase(t, h) })
	t.Run("15b reconciliation leaves in-flight adds alone", func(t *testing.T) { inFlightCase(t, h) })
	t.Run("16 full queue and lane independence", func(t *testing.T) {
		t.Run("full queue", func(t *testing.T) { queueFullCase(t, h) })
		t.Run("lane independence", func(t *testing.T) { laneCase(t, h) })
		t.Run("order within a lane", func(t *testing.T) { orderCase(t, h) })
	})
	t.Run("17 metrics", func(t *testing.T) { statsCase(t, h) })
	t.Run("ownership claim", func(t *testing.T) { claimCase(t, h) })
	t.Run("agent hand-over", func(t *testing.T) { handoverCase(t, h) })
	t.Run("ownerless tasks", func(t *testing.T) { ownerlessCase(t, h) })
	t.Run("concurrent agent departures", func(t *testing.T) { departureRaceCase(t, h) })
	t.Run("verification requiring an extra write", func(t *testing.T) { followUpCase(t, h) })
	t.Run("notification-only connector", func(t *testing.T) { notifyCase(t, h) })
	t.Run("mapping of provider responses", func(t *testing.T) { mappingCase(t, h) })
	t.Run("concurrent chaos", func(t *testing.T) { chaosCase(t, h) })
	t.Run("input validation", func(t *testing.T) { validationCase(t, h) })
	t.Run("scope isolation and retention", func(t *testing.T) { retentionCase(t, h) })
}

type kit struct {
	t        testing.TB
	h        Harness
	clock    *clock
	world    *tasktest.World
	services [2]*tasks.Service
	space    tasks.Space
	doc      *contract.Doc
	log      *journal
	length   time.Duration
	jitter   atomic.Int64
	serial   atomic.Int64
	turn     atomic.Int64
	mu       sync.Mutex
	ends     map[string]time.Time
}

func newKit(t testing.TB, h Harness) *kit {
	t.Helper()
	c := &clock{now: epoch}
	k := &kit{
		t: t, h: h, clock: c, world: tasktest.NewWorld(c.Now), doc: contract.Load(t), log: &journal{}, ends: map[string]time.Time{}, length: lease,
		space: tasks.Space{Tenant: h.Unique("tenant"), Environment: h.Unique("environment")},
	}
	k.open(h.Store)
	return k
}

func (k *kit) open(store tasks.Store) {
	k.t.Helper()
	for i, worker := range []string{"worker-a", "worker-b"} {
		service, err := tasks.New(tasks.Config{
			Store: store, Resolve: k.world.Resolve, Now: k.clock.Now, WorkerID: worker, Lease: k.length, Log: k.log,
			Jitter: func(limit time.Duration) time.Duration {
				if share := k.jitter.Load(); share > 0 {
					return limit / time.Duration(share)
				}
				return 0
			},
		})
		if err != nil {
			k.t.Fatalf("task service could not be built: %v", err)
		}
		k.services[i] = service
	}
}

func (k *kit) restart() {
	k.t.Helper()
	store := k.h.Store
	if k.h.Reopen != nil {
		store = k.h.Reopen()
	}
	k.open(store)
}

func (k *kit) connector(id, lane string) *tasktest.Connector {
	return k.world.Connector(id, "cloudflare", lane)
}

func live(c *tasktest.Connector) tasks.ConnectorRef {
	return tasks.ConnectorRef{ID: c.ID(), Version: 1, Provider: c.Kind(), Account: c.Lane(), Mode: waf.ModeLive}
}

func dry(c *tasktest.Connector) tasks.ConnectorRef {
	ref := live(c)
	ref.Mode = waf.ModeDryRun
	return ref
}

func (k *kit) parent() string {
	return fmt.Sprintf("res_%06d", k.serial.Add(1))
}

func (k *kit) operation() string {
	return fmt.Sprintf("op_%012d", k.serial.Add(1))
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func (k *kit) draft(parent, ip string, ttl time.Duration, refs ...tasks.ConnectorRef) tasks.Plan {
	now := k.clock.Now()
	return tasks.Plan{
		Tenant: k.space.Tenant, Environment: k.space.Environment, ParentID: parent, IP: addr(ip), Scope: scope(), RouteID: "route-search",
		ReasonCode: "XSS_REPEATED", ScopeDigest: strings.Repeat("ab", 32), RequestedAt: now, ExpiresAt: now.Add(ttl), Connectors: refs,
	}
}

func (k *kit) check(action tasks.Action) bool {
	k.t.Helper()
	data, err := json.Marshal(action)
	if err != nil {
		k.t.Errorf("action could not be encoded as JSON: %v", err)
		return false
	}
	if err := k.doc.Check("Action", data); err != nil {
		k.t.Errorf("action does not follow the contract: %v\n%s", err, data)
		return false
	}
	k.mu.Lock()
	want, seen := k.ends[action.ActionID]
	if !seen {
		k.ends[action.ActionID] = action.ExpiresAt
	}
	k.mu.Unlock()
	if seen && !action.ExpiresAt.Equal(want) {
		k.t.Errorf("%s expiry time changed: %s, expected %s", action.ActionID, action.ExpiresAt, want)
		return false
	}
	return true
}

func (k *kit) submit(plan tasks.Plan) []tasks.Action {
	k.t.Helper()
	out, err := k.services[0].Plan(context.Background(), plan)
	if err != nil {
		k.t.Fatalf("plan was not accepted: %v", err)
	}
	if len(out) != len(plan.Connectors) {
		k.t.Fatalf("plan returned %d actions, expected %d", len(out), len(plan.Connectors))
	}
	for i, action := range out {
		if !k.check(action) {
			k.t.FailNow()
		}
		if !action.ExpiresAt.Equal(k.end(action.ActionID)) || action.ConnectorID != plan.Connectors[i].ID || action.ParentID != plan.ParentID {
			k.t.Fatalf("unexpected plan action: %+v", action)
		}
	}
	return out
}

func (k *kit) plan(ip string, ttl time.Duration, refs ...tasks.ConnectorRef) []tasks.Action {
	k.t.Helper()
	return k.submit(k.draft(k.parent(), ip, ttl, refs...))
}

func (k *kit) one(ip string, ttl time.Duration, ref tasks.ConnectorRef) string {
	k.t.Helper()
	return k.plan(ip, ttl, ref)[0].ActionID
}

func (k *kit) end(id string) time.Time {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.ends[id]
}

func (k *kit) step(worker int) bool {
	k.t.Helper()
	worked, err := k.services[worker].Step(context.Background(), k.space.Tenant, k.space.Environment)
	if err != nil {
		k.t.Fatalf("step error: %v", err)
	}
	return worked
}

func (k *kit) drain() int {
	k.t.Helper()
	for n := range 20000 {
		if !k.step(int(k.turn.Add(1) % 2)) {
			return n
		}
	}
	k.t.Fatalf("worker did not settle")
	return 0
}

func (k *kit) detail(id string) tasks.Detail {
	k.t.Helper()
	detail, ok, err := k.services[1].Get(context.Background(), k.space.Tenant, k.space.Environment, id)
	if err != nil || !ok {
		k.t.Fatalf("action could not be read: %s found=%v error=%v", id, ok, err)
	}
	if !k.check(detail.Action) {
		k.t.FailNow()
	}
	if detail.Tenant != k.space.Tenant || detail.Environment != k.space.Environment {
		k.t.Fatalf("action came from another scope: %+v", detail)
	}
	return detail
}

func (k *kit) want(id, state, level string) tasks.Detail {
	k.t.Helper()
	detail := k.detail(id)
	if detail.State != state || detail.VerificationLevel != level {
		k.t.Fatalf("%s state %s/%s, expected %s/%s (code %q)", id, detail.State, detail.VerificationLevel, state, level, detail.ErrorCode)
	}
	return detail
}

func (k *kit) list() []tasks.Detail {
	k.t.Helper()
	items, err := k.services[1].List(context.Background(), k.space.Tenant, k.space.Environment, 1000)
	if err != nil {
		k.t.Fatalf("action list could not be read: %v", err)
	}
	for _, item := range items {
		if !k.check(item.Action) {
			k.t.FailNow()
		}
	}
	return items
}

func (k *kit) children(parent string) []tasks.Detail {
	k.t.Helper()
	items, err := k.services[1].Children(context.Background(), k.space.Tenant, k.space.Environment, parent)
	if err != nil {
		k.t.Fatalf("child actions could not be read: %v", err)
	}
	for _, item := range items {
		if !k.check(item.Action) {
			k.t.FailNow()
		}
	}
	return items
}

func (k *kit) stats() tasks.Stats {
	k.t.Helper()
	stats, err := k.services[1].Stats(context.Background(), k.space.Tenant, k.space.Environment)
	if err != nil {
		k.t.Fatalf("metrics could not be read: %v", err)
	}
	return stats
}

func (k *kit) alerts() []tasks.Alert {
	k.t.Helper()
	items, err := k.services[1].Alerts(context.Background(), k.space.Tenant, k.space.Environment, 1000)
	if err != nil {
		k.t.Fatalf("alerts could not be read: %v", err)
	}
	return items
}

func (k *kit) alertsOf(kind string, open bool) []tasks.Alert {
	k.t.Helper()
	var out []tasks.Alert
	for _, alert := range k.alerts() {
		if alert.Kind == kind && alert.Open == open {
			out = append(out, alert)
		}
	}
	return out
}

func (k *kit) revoke(id, operation, reason string) (string, tasks.Status) {
	k.t.Helper()
	receipt, status, err := k.services[0].Revoke(context.Background(), k.space.Tenant, k.space.Environment, id, operation, reason, "auditor")
	if err != nil {
		k.t.Fatalf("rollback error: %v", err)
	}
	return receipt, status
}

func (k *kit) reconcile(c *tasktest.Connector) tasks.Drift {
	k.t.Helper()
	drift, err := k.services[0].Reconcile(context.Background(), k.space.Tenant, k.space.Environment, c.ID(), 1)
	if err != nil {
		k.t.Fatalf("reconciliation error: %v", err)
	}
	return drift
}

func (k *kit) ledger(c *tasktest.Connector) []tasks.Membership {
	k.t.Helper()
	items, err := k.h.Store.Ledger(context.Background(), k.space, c.ID(), k.clock.Now())
	if err != nil {
		k.t.Fatalf("membership ledger could not be read: %v", err)
	}
	return items
}

func (k *kit) calls(c *tasktest.Connector, operation string) int {
	return k.world.Count(c.ID(), operation)
}

func (k *kit) quiet() {
	k.t.Helper()
	text := k.log.String()
	for _, secret := range []string{"top-secret-key", "203.0.113.", "198.51.100.", "2001:db8"} {
		if strings.Contains(text, secret) {
			k.t.Fatalf("log contains secret or address data: %q", secret)
		}
	}
}

func temporary() error {
	return waf.Fail(waf.Temporary, "PROVIDER_UNAVAILABLE")
}

func lost() error {
	return waf.Fail(waf.Unknown, "RESPONSE_LOST")
}

func must(t testing.TB, err error, what string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func refused(t testing.TB, err error, target error, what string) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s: error %v, expected %v", what, err, target)
	}
}

func await(t testing.TB, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(patient):
		t.Fatalf("expected event did not occur: %s", what)
	}
}
