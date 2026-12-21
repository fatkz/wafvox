package storetest

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"wafcore/internal/enforce"
)

type expected struct {
	IPCount            int            `json:"ip_count"`
	SessionCounts      map[string]int `json:"session_counts"`
	AlertEver          bool           `json:"alert_ever"`
	RestrictedSessions []string       `json:"restricted_sessions"`
	IPRestricted       bool           `json:"ip_restricted"`
	WAFAddJobs         int            `json:"waf_add_jobs"`
}

type scenario struct {
	ID       string           `json:"id"`
	Context  map[string]any   `json:"context"`
	Events   []map[string]any `json:"events"`
	CheckAt  float64          `json:"check_at"`
	Expected expected         `json:"expected"`
}

type spec struct {
	Semantics       []string       `json:"semantics"`
	EventDefaults   map[string]any `json:"event_defaults"`
	ContextDefaults map[string]any `json:"context_defaults"`
	Scenarios       []scenario     `json:"scenarios"`
}

func loadSpec(t *testing.T) *spec {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory could not be read: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("repository root was not found")
		}
		dir = parent
	}
	data, err := os.ReadFile(filepath.Join(dir, "tests", "fixtures", "threshold-scenarios.json"))
	if err != nil {
		t.Fatalf("scenario file could not be read: %v", err)
	}
	var sp spec
	if err := json.Unmarshal(data, &sp); err != nil {
		t.Fatalf("scenario file could not be decoded: %v", err)
	}
	if len(sp.Semantics) == 0 || len(sp.EventDefaults) == 0 || len(sp.ContextDefaults) == 0 {
		t.Fatalf("scenario file is missing the semantics or defaults fields")
	}
	known := map[string]bool{}
	for _, sc := range sp.Scenarios {
		if known[sc.ID] {
			t.Fatalf("duplicate scenario ID: %s", sc.ID)
		}
		known[sc.ID] = true
	}
	for i := range 18 {
		if id := fmt.Sprintf("S%02d", i+1); !known[id] {
			t.Fatalf("scenario is missing: %s", id)
		}
	}
	return &sp
}

func merge(base, over map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for key, value := range base {
		out[key] = value
	}
	for key, value := range over {
		out[key] = value
	}
	return out
}

func text(t *testing.T, values map[string]any, key string) string {
	t.Helper()
	switch value := values[key].(type) {
	case nil:
		return ""
	case string:
		return value
	default:
		t.Fatalf("field %s is not a string: %v", key, value)
		return ""
	}
}

func flag(t *testing.T, values map[string]any, key string) bool {
	t.Helper()
	value, ok := values[key].(bool)
	if !ok {
		t.Fatalf("field %s is not a boolean: %v", key, values[key])
	}
	return value
}

func offset(t *testing.T, value any) time.Duration {
	t.Helper()
	seconds, ok := value.(float64)
	if !ok {
		t.Fatalf("time field is not a number: %v", value)
	}
	return time.Duration(math.Round(seconds*1000)) * time.Millisecond
}

type step struct {
	at    time.Duration
	event enforce.Event
	home  bool
}

func runScenario(t *testing.T, h Harness, sp *spec, sc scenario, parallel, manual bool) {
	ctx := context.Background()
	c := &clock{now: epoch}
	cfg := enforce.Config{Now: c.Now}
	engines := [2]*enforce.Engine{enforce.New(h.Store, cfg), enforce.New(h.Store, cfg)}
	names := map[string]string{}
	alias := func(kind, value string) string {
		key := kind + "/" + value
		if names[key] == "" {
			names[key] = h.Unique(value)
		}
		return names[key]
	}
	scopeOf := func(values map[string]any) enforce.Scope {
		return enforce.Scope{
			Tenant: alias("tenant", text(t, values, "tenant")), Environment: alias("environment", text(t, values, "environment")),
			Host: text(t, values, "host"), Method: text(t, values, "method"), Route: text(t, values, "route"),
			Family: text(t, values, "family"), Severity: text(t, values, "severity"),
		}
	}
	target := scopeOf(sp.EventDefaults)
	ip := text(t, sp.EventDefaults, "ip")
	settings := merge(sp.ContextDefaults, sc.Context)
	guards := enforce.Guards{
		DedicatedIP: flag(t, settings, "dedicated_ip"), IndependentEvidence: flag(t, settings, "independent_evidence"),
		ProtectedIP: flag(t, settings, "protected_ip"), ScopeSupported: flag(t, settings, "scope_supported"),
		AutomationEnabled: flag(t, settings, "automation_enabled"),
	}
	if guards.AutomationEnabled && guards.ScopeSupported {
		guards.Targets = []string{"waf-test"}
	}
	verified := flag(t, settings, "ip_verified")
	steps := make([]step, 0, len(sc.Events))
	for _, raw := range sc.Events {
		values := merge(sp.EventDefaults, raw)
		at := offset(t, values["t"])
		scope := scopeOf(values)
		steps = append(steps, step{at: at, home: scope == target, event: enforce.Event{
			Scope: scope, EventID: text(t, values, "event_id"), RequestID: text(t, values, "request_id"), At: epoch.Add(at),
			Session: text(t, values, "session"), IP: text(t, values, "ip"), IPVerified: verified,
			Mode: text(t, values, "mode"), Origin: text(t, values, "origin"), Action: text(t, values, "action"),
			Applied: text(t, values, "applied"), ApprovedRule: flag(t, values, "approved_rule"),
		}})
	}
	slices.SortStableFunc(steps, func(a, b step) int { return cmp.Compare(a.at, b.at) })
	var extras []enforce.Restriction
	if manual {
		for i, in := range []enforce.Imposition{
			{Kind: enforce.KindSession, Subject: "A", Route: "/manual"},
			{Kind: enforce.KindIP, Subject: ip, Route: "/manual"},
			{Kind: enforce.KindIP, Subject: "203.0.113.9", Route: target.Route},
			{Kind: enforce.KindSession, Subject: "Z", Route: target.Route, Host: "api.example.com"},
		} {
			in.Tenant, in.Environment, in.Method = target.Tenant, target.Environment, target.Method
			if in.Host == "" {
				in.Host = target.Host
			}
			in.ID, in.ExpiresAt, in.Reason, in.Actor = fmt.Sprintf("rst_scenario_%06d", i), epoch.Add(enforce.MaxImposition), "scenario noise", "test"
			item, created, err := engines[i%2].Impose(ctx, in)
			if err != nil || !created {
				t.Fatalf("manual restriction could not be set up: %+v %v %v", item, created, err)
			}
			extras = append(extras, item)
		}
	}
	verdicts := make([]enforce.Verdict, len(steps))
	errs := make([]error, len(steps))
	var waves [][]int
	for i := range steps {
		if i == 0 || steps[i].at != steps[i-1].at {
			waves = append(waves, nil)
		}
		waves[len(waves)-1] = append(waves[len(waves)-1], i)
	}
	for _, wave := range waves {
		c.Set(epoch.Add(steps[wave[0]].at))
		var wg sync.WaitGroup
		for _, i := range wave {
			if !parallel {
				verdicts[i], errs[i] = engines[0].Observe(ctx, steps[i].event, guards)
				continue
			}
			wg.Go(func() {
				verdicts[i], errs[i] = engines[i%2].Observe(ctx, steps[i].event, guards)
			})
		}
		wg.Wait()
		for _, i := range wave {
			if errs[i] != nil {
				t.Fatalf("event %d could not be observed: %v", i+1, errs[i])
			}
		}
	}
	checkAt := epoch.Add(offset(t, sc.CheckAt))
	c.Set(checkAt)
	alert, planned := false, 0
	for i, verdict := range verdicts {
		if !steps[i].home {
			continue
		}
		alert = alert || verdict.Alert != nil
		planned += len(verdict.Jobs)
	}
	want := sc.Expected
	if alert != want.AlertEver {
		t.Errorf("alert_ever %v, want %v", alert, want.AlertEver)
	}
	for name, count := range want.SessionCounts {
		ipCount, sessionCount, err := engines[1].Counts(ctx, target, name, ip)
		if err != nil {
			t.Fatalf("counter could not be read: %v", err)
		}
		if ipCount != want.IPCount {
			t.Errorf("ip_count %d, want %d", ipCount, want.IPCount)
		}
		if sessionCount != count {
			t.Errorf("session_counts[%s] %d, want %d", name, sessionCount, count)
		}
	}
	active, err := engines[1].Active(ctx, target.Tenant, target.Environment)
	if err != nil {
		t.Fatalf("active restrictions could not be read: %v", err)
	}
	sessions := []string{}
	restricted := false
	for _, extra := range extras {
		if !slices.ContainsFunc(active, func(item enforce.Restriction) bool { return item.ID == extra.ID }) {
			t.Errorf("manual restriction disappeared during the scenario: %+v", extra)
		}
	}
	for _, item := range active {
		if item.Host != target.Host || item.Method != target.Method || item.Route != target.Route {
			continue
		}
		switch item.Kind {
		case enforce.KindSession:
			sessions = append(sessions, item.Subject)
		case enforce.KindIP:
			restricted = restricted || item.Subject == ip
		}
	}
	slices.Sort(sessions)
	wanted := slices.Clone(want.RestrictedSessions)
	slices.Sort(wanted)
	if !slices.Equal(sessions, wanted) {
		t.Errorf("restricted_sessions %v, want %v", sessions, wanted)
	}
	if restricted != want.IPRestricted {
		t.Errorf("ip_restricted %v, want %v", restricted, want.IPRestricted)
	}
	table := enforce.NewTable(active)
	for name := range want.SessionCounts {
		_, hit := table.Match(target.Host, target.Method, target.Route, name, "", checkAt)
		if hit != slices.Contains(wanted, name) {
			t.Errorf("local match for session %s is %v", name, hit)
		}
	}
	if _, hit := table.Match(target.Host, target.Method, target.Route, "", ip, checkAt); hit != want.IPRestricted {
		t.Errorf("local match for IP is %v, want %v", hit, want.IPRestricted)
	}
	jobs, err := engines[1].Jobs(ctx, target.Tenant, target.Environment, 1000)
	if err != nil {
		t.Fatalf("job list could not be read: %v", err)
	}
	adds := 0
	for _, job := range jobs {
		if job.Kind == enforce.JobAdd {
			adds++
		}
	}
	if adds != want.WAFAddJobs || planned != want.WAFAddJobs {
		t.Errorf("waf_add_jobs in the store %d, in responses %d, want %d", adds, planned, want.WAFAddJobs)
	}
}
