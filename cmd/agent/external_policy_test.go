package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"wafcore/internal/decisionapi"
	"wafcore/internal/enforce"
	"wafcore/internal/engine"
	"wafcore/internal/offence"
	"wafcore/internal/waf"
	"wafcore/internal/waf/registry"
	"wafcore/internal/waf/tasks"
)

type policyBench struct {
	t        *testing.T
	now      time.Time
	registry *registry.MemoryStore
	tasks    *tasks.Service
	external *external
	log      *bytes.Buffer
	serial   int
}

func newPolicyBench(t *testing.T) *policyBench {
	t.Helper()
	b := &policyBench{t: t, now: time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC), registry: registry.NewMemoryStore(), log: &bytes.Buffer{}}
	clock := func() time.Time { return b.now }
	queue, err := tasks.New(tasks.Config{Store: tasks.NewMemoryStore(), Now: clock, WorkerID: "test", Resolve: func(context.Context, string, string, string, int) (waf.Connector, error) {
		return nil, errors.New("no connector in this test")
	}})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := reviewSnapshot(t, false)
	b.tasks = queue
	b.external = &external{scope: decisionapi.Scope{Tenant: "demo", Environment: "test"}, registry: b.registry, tasks: queue, snapshot: func() *engine.Snapshot { return snapshot }, now: clock, log: b.log}
	return b
}

func (b *policyBench) connector(id string, version int, automation registry.Automation) {
	b.t.Helper()
	automation.Enabled = true
	entry := registry.Entry{
		Config: waf.Config{ID: id, Version: version, Provider: "cloudflare", Name: "Search list", Mode: waf.ModeDryRun, Scope: waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"},
			Settings: map[string]string{"account_id": "a1", "token_ref": "agent://secret/cf"}},
		Automation: automation, Account: "cloudflare:a1", Capabilities: waf.Capabilities{RouteScope: true, IPv4: true, IPv6: true}, UpdatedAt: b.now,
	}
	if err := b.registry.Put(context.Background(), "demo", "test", entry); err != nil {
		b.t.Fatal(err)
	}
	b.external.forget()
}

func (b *policyBench) event(origin string) offence.Event {
	b.serial++
	b.now = b.now.Add(time.Second)
	return offence.Event{EventID: fmt.Sprintf("evt_policy_%04d", b.serial), RequestID: fmt.Sprintf("req_policy_%04d", b.serial), At: b.now, Host: "shop.example.com", Method: "GET", Route: "/search",
		Family: "xss", Severity: "HIGH", IP: "203.0.113.25", IPVerified: true, Mode: "enforce", Origin: origin, Action: "block", Applied: "block"}
}

func (b *policyBench) start(id string, counted int) (enforce.Restriction, int) {
	b.t.Helper()
	ctx := context.Background()
	var last offence.Event
	for range counted {
		last = b.event("security")
		b.external.Note(ctx, last)
	}
	targets, err := b.external.Targets(ctx, last)
	if err != nil {
		b.t.Fatal(err)
	}
	restriction := enforce.Restriction{ID: id, Kind: enforce.KindIP, Subject: "203.0.113.25", Tenant: "demo", Environment: "test", Host: "shop.example.com", Method: "GET", Route: "/search",
		Family: "xss", Severity: "HIGH", StartsAt: b.now, ExpiresAt: b.now.Add(600 * time.Second), State: enforce.StateActive}
	return restriction, b.external.Plan(ctx, restriction, last, targets)
}

func (b *policyBench) refuse(restriction enforce.Restriction) int {
	return b.external.Follow(context.Background(), restriction, b.event("active_restriction"))
}

func (b *policyBench) opened(parent string) map[string]time.Time {
	b.t.Helper()
	children, err := b.tasks.Children(context.Background(), "demo", "test", parent)
	if err != nil {
		b.t.Fatal(err)
	}
	out := map[string]time.Time{}
	for _, child := range children {
		out[child.ConnectorID] = child.ExpiresAt
	}
	return out
}

func policyNames(opened map[string]time.Time) string {
	names := make([]string, 0, len(opened))
	for name := range opened {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func TestConnectorsOpenExternalTasksAtTheirOwnThresholds(t *testing.T) {
	b := newPolicyBench(t)
	b.connector("cf_floor", 1, registry.Automation{Severity: "HIGH", WindowSeconds: 120, Threshold: 5, DistinctSignals: 1, TTLSeconds: 600})
	b.connector("cf_strict", 1, registry.Automation{Severity: "HIGH", WindowSeconds: 60, Threshold: 8, DistinctSignals: 1, TTLSeconds: 300})
	restriction, planned := b.start("rst_policy_000000000001", 5)
	if got := policyNames(b.opened(restriction.ID)); planned != 1 || got != "cf_floor" {
		t.Fatalf("only the connector at the floor may open at five refusals: %d %s", planned, got)
	}
	if !strings.Contains(b.log.String(), "external restriction deferred, connector cf_strict") {
		t.Fatalf("the deferred connector must be logged: %s", b.log.String())
	}
	for i := range 2 {
		if b.refuse(restriction) != 0 {
			t.Fatalf("the strict connector opened after %d refusals", 6+i)
		}
	}
	if b.refuse(restriction) != 1 {
		t.Fatal("the strict connector must open at its eighth refusal")
	}
	opened := b.opened(restriction.ID)
	if policyNames(opened) != "cf_floor,cf_strict" {
		t.Fatalf("both connectors must hold a task: %v", opened)
	}
	if !opened["cf_floor"].Equal(restriction.StartsAt.Add(600*time.Second)) || !opened["cf_strict"].Equal(restriction.StartsAt.Add(300*time.Second)) {
		t.Fatalf("each task must carry the duration of its connector: %v", opened)
	}
	if b.refuse(restriction) != 0 || len(b.opened(restriction.ID)) != 2 {
		t.Fatal("no second task may be opened for the same connector")
	}
}

func TestThresholdsBelowTheFloorAreNeverApplied(t *testing.T) {
	b := newPolicyBench(t)
	b.connector("cf_loose", 1, registry.Automation{Severity: "LOW", WindowSeconds: 900, Threshold: 2, DistinctSignals: 0, TTLSeconds: 600})
	event := b.event("security")
	b.external.Note(context.Background(), event)
	if children := b.opened("rst_policy_000000000002"); len(children) != 0 {
		t.Fatalf("no task may exist before a local restriction: %v", children)
	}
	if policy := (registry.Automation{Severity: "LOW", WindowSeconds: 900, Threshold: 2}).Policy(); !policy.Floor() {
		t.Fatalf("a loose policy must be read as the floor: %+v", policy)
	}
	restriction, planned := b.start("rst_policy_000000000002", 4)
	if planned != 1 || policyNames(b.opened(restriction.ID)) != "cf_loose" {
		t.Fatal("a connector below the floor opens together with the local restriction and not earlier")
	}
}

func TestNewConnectorVersionChangesTheThresholdWithoutRestart(t *testing.T) {
	b := newPolicyBench(t)
	b.connector("cf_search", 1, registry.Automation{WindowSeconds: 120, Threshold: 50, DistinctSignals: 1, TTLSeconds: 600})
	restriction, planned := b.start("rst_policy_000000000003", 5)
	if planned != 0 || b.refuse(restriction) != 0 {
		t.Fatal("version 1 asks for fifty refusals")
	}
	b.connector("cf_search", 2, registry.Automation{WindowSeconds: 120, Threshold: 7, DistinctSignals: 1, TTLSeconds: 600})
	if b.refuse(restriction) != 1 {
		t.Fatal("version 2 asks for seven refusals and must open now")
	}
	children, err := b.tasks.Children(context.Background(), "demo", "test", restriction.ID)
	if err != nil || len(children) != 1 || children[0].ConnectorVersion != 2 {
		t.Fatalf("the task must name the new version: %+v %v", children, err)
	}
}

func TestDistinctSignalsAndPendingStateSurviveAnotherAgent(t *testing.T) {
	b := newPolicyBench(t)
	b.connector("cf_two", 1, registry.Automation{WindowSeconds: 120, Threshold: 6, DistinctSignals: 2, TTLSeconds: 600})
	restriction, planned := b.start("rst_policy_000000000004", 5)
	if planned != 0 {
		t.Fatal("one signal family cannot satisfy two distinct signals")
	}
	for range 3 {
		if b.refuse(restriction) != 0 {
			t.Fatal("refusals by the restriction repeat the same signal")
		}
	}
	b.connector("cf_late", 1, registry.Automation{WindowSeconds: 120, Threshold: 6, DistinctSignals: 1, TTLSeconds: 600})
	if b.refuse(restriction) != 0 {
		t.Fatal("the agent that started the restriction keeps the waiting list it built")
	}
	peer := &external{scope: b.external.scope, registry: b.registry, tasks: b.tasks, snapshot: b.external.snapshot, now: b.external.now, log: b.log}
	if got := peer.Follow(context.Background(), restriction, b.event("active_restriction")); got != 1 {
		t.Fatalf("an agent that did not start the restriction must rebuild the waiting list: %d", got)
	}
	if got := policyNames(b.opened(restriction.ID)); got != "cf_late" {
		t.Fatalf("unexpected tasks: %s", got)
	}
}
