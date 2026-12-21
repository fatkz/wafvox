package enforce_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"wafcore/internal/enforce"
)

type tally struct {
	kind    string
	scope   enforce.Scope
	subject string
}

type slot struct{ kind, host, method, route, subject string }

type sample struct {
	key tally
	at  time.Time
}

type model struct {
	rules    map[string]enforce.Limits
	events   map[string]bool
	requests map[string]bool
	clean    map[tally]map[string]bool
	samples  []sample
	revoked  map[slot]bool
}

func (m *model) count(key tally, now time.Time, window time.Duration) int {
	n := 0
	for _, s := range m.samples {
		if s.key == key && s.at.After(now.Add(-window)) {
			n++
		}
	}
	return n
}

func (m *model) verdict(event enforce.Event, clock time.Time) (string, time.Time) {
	if code := enforce.Ineligible(event, m.rules); code != "" {
		return code, clock
	}
	limits := m.rules[event.Severity]
	if event.At.After(clock.Add(enforce.FutureTolerance)) {
		return enforce.ExcludedFuture, clock
	}
	now := clock
	if event.At.After(now) {
		now = event.At
	}
	if !event.At.After(now.Add(-limits.BlockWindow)) {
		return enforce.ExcludedStale, now
	}
	if event.Session == "" && !event.IPVerified {
		return enforce.ExcludedNoSubject, now
	}
	if m.events[event.EventID] {
		return enforce.ExcludedDuplicateEvent, now
	}
	if m.requests[event.RequestID] {
		return enforce.ExcludedDuplicateDecision, now
	}
	return "", now
}

func pickOne[T any](rng *rand.Rand, values ...T) T {
	return values[rng.IntN(len(values))]
}

func TestProperties(t *testing.T) {
	const sequences = 2000
	total := 0
	for seed := range sequences {
		total += runSequence(t, uint64(seed))
		if t.Failed() {
			t.Fatalf("property test failed at seed %d", seed)
		}
	}
	if total < sequences*10 {
		t.Fatalf("only %d events were counted", total)
	}
}

func runSequence(t *testing.T, seed uint64) int {
	ctx := context.Background()
	rng := rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15))
	rules := map[string]enforce.Limits{
		"HIGH":     enforce.DefaultLimits(),
		"CRITICAL": {AlertCount: 2, AlertWindow: 30 * time.Second, BlockCount: 3, BlockWindow: 60 * time.Second, Duration: 300 * time.Second},
	}
	clock := &ticking{now: dawn}
	engine := enforce.New(enforce.NewMemoryStore(), enforce.Config{Rules: rules, Now: clock.Now})
	m := &model{rules: rules, events: map[string]bool{}, requests: map[string]bool{}, clean: map[tally]map[string]bool{}, revoked: map[slot]bool{}}
	guards := enforce.Guards{
		DedicatedIP: rng.IntN(100) < 85, IndependentEvidence: rng.IntN(100) < 85, ProtectedIP: rng.IntN(100) < 15,
		ScopeSupported: rng.IntN(100) < 85, AutomationEnabled: rng.IntN(100) < 85, Targets: []string{"waf-a", "waf-b"},
	}
	allowed := guards.DedicatedIP && guards.IndependentEvidence && !guards.ProtectedIP && guards.ScopeSupported && guards.AutomationEnabled
	var eventIDs, requestIDs []string
	counted := 0
	steps := 30 + rng.IntN(30)
	for step := range steps {
		switch roll := rng.IntN(100); {
		case roll < 60:
			clock.Advance(time.Duration(rng.IntN(3000)) * time.Millisecond)
		case roll < 90:
			clock.Advance(time.Duration(5+rng.IntN(36)) * time.Second)
		case roll < 98:
			clock.Advance(time.Duration(60+rng.IntN(141)) * time.Second)
		default:
			clock.Advance(700 * time.Second)
		}
		now := clock.Now()
		event := enforce.Event{
			Scope: enforce.Scope{
				Tenant: "demo", Environment: "test", Host: shopHost, Method: "GET", Route: pickOne(rng, "/a", "/a", "/b"),
				Family: pickOne(rng, "xss", "xss", "sqli"), Severity: pickOne(rng, "HIGH", "HIGH", "HIGH", "HIGH", "HIGH", "HIGH", "HIGH", "CRITICAL", "CRITICAL", "MEDIUM"),
			},
			EventID: fmt.Sprintf("evt_%d_%d", seed, step), RequestID: fmt.Sprintf("req_%d_%d", seed, step), At: now,
			Session: pickOne(rng, "A", "A", "A", "B", "B", "C", ""), IP: pickOne(rng, "198.51.100.7", "198.51.100.7", "198.51.100.8"),
			IPVerified: rng.IntN(100) < 80, Mode: "enforce", Origin: "security", Action: "block", Applied: "block", ApprovedRule: true,
		}
		if rng.IntN(100) < 15 {
			switch rng.IntN(6) {
			case 0:
				event.Origin = "active_restriction"
			case 1:
				event.Mode = "observe"
			case 2:
				event.Origin = "validation"
			case 3:
				event.Action = "allow"
			case 4:
				event.Applied = "failed"
			case 5:
				event.ApprovedRule = false
			}
		}
		switch roll := rng.IntN(100); {
		case roll < 8:
			event.At = now.Add(-time.Duration(rng.IntN(100000)) * time.Millisecond)
		case roll < 12:
			event.At = now.Add(-200 * time.Second)
		case roll < 16:
			event.At = now.Add(time.Duration(rng.IntN(5001)) * time.Millisecond)
		case roll < 20:
			event.At = now.Add(6 * time.Second)
		}
		if len(requestIDs) > 0 && rng.IntN(100) < 15 {
			event.RequestID = pickOne(rng, requestIDs...)
		}
		if len(eventIDs) > 0 && rng.IntN(100) < 10 {
			event.EventID = pickOne(rng, eventIDs...)
		}
		eventIDs, requestIDs = append(eventIDs, event.EventID), append(requestIDs, event.RequestID)

		want, effective := m.verdict(event, now)
		verdict, err := engine.Observe(ctx, event, guards)
		if err != nil {
			t.Errorf("seed %d step %d: observe error: %v", seed, step, err)
			return counted
		}
		if verdict.Excluded != want || verdict.Counted != (want == "") {
			t.Errorf("seed %d step %d: exclusion %q counted=%v, want %q", seed, step, verdict.Excluded, verdict.Counted, want)
			return counted
		}
		if !verdict.Counted {
			if verdict.IPCount != 0 || verdict.SessionCount != 0 || verdict.Alert != nil || len(verdict.Created)+len(verdict.Active)+len(verdict.Jobs) != 0 || verdict.Review {
				t.Errorf("seed %d step %d: excluded event left an effect: %+v", seed, step, verdict)
				return counted
			}
		} else {
			counted++
			limits := rules[event.Severity]
			m.events[event.EventID], m.requests[event.RequestID] = true, true
			sessionKey := tally{enforce.KindSession, event.Scope, event.Session}
			ipKey := tally{enforce.KindIP, event.Scope, event.IP}
			wantSession, wantIP := 0, 0
			if event.Session != "" {
				m.samples = append(m.samples, sample{sessionKey, event.At})
				if m.clean[sessionKey] == nil {
					m.clean[sessionKey] = map[string]bool{}
				}
				m.clean[sessionKey][event.RequestID] = true
				wantSession = m.count(sessionKey, effective, limits.BlockWindow)
			}
			if event.IPVerified {
				m.samples = append(m.samples, sample{ipKey, event.At})
				if m.clean[ipKey] == nil {
					m.clean[ipKey] = map[string]bool{}
				}
				m.clean[ipKey][event.RequestID] = true
				wantIP = m.count(ipKey, effective, limits.BlockWindow)
			}
			if verdict.SessionCount != wantSession || verdict.IPCount != wantIP {
				t.Errorf("seed %d step %d: counter session=%d ip=%d, want session=%d ip=%d", seed, step, verdict.SessionCount, verdict.IPCount, wantSession, wantIP)
				return counted
			}
			if verdict.SessionCount > len(m.clean[sessionKey]) || verdict.IPCount > len(m.clean[ipKey]) {
				t.Errorf("seed %d step %d: counter exceeded the eligible request count: %+v", seed, step, verdict)
				return counted
			}
			sessionSlot := slot{enforce.KindSession, event.Host, event.Method, event.Route, event.Session}
			ipSlot := slot{enforce.KindIP, event.Host, event.Method, event.Route, event.IP}
			hasSession, hasIP := false, false
			for _, item := range verdict.Active {
				hasSession = hasSession || item.Kind == enforce.KindSession && item.Subject == event.Session
				hasIP = hasIP || item.Kind == enforce.KindIP && item.Subject == event.IP
				if item.State != enforce.StateActive || !effective.Before(item.ExpiresAt) || item.Route != event.Route {
					t.Errorf("seed %d step %d: inactive restriction was reported: %+v", seed, step, item)
					return counted
				}
			}
			if len(verdict.Active) > 2 || len(verdict.Created) > len(verdict.Active) {
				t.Errorf("seed %d step %d: extra restriction was reported: %+v", seed, step, verdict)
				return counted
			}
			if wantSession >= limits.BlockCount && !m.revoked[sessionSlot] && !hasSession {
				t.Errorf("seed %d step %d: threshold exceeded but no session restriction: %+v", seed, step, verdict)
				return counted
			}
			if wantIP >= limits.BlockCount && allowed && !m.revoked[ipSlot] && !hasIP {
				t.Errorf("seed %d step %d: threshold exceeded but no IP restriction: %+v", seed, step, verdict)
				return counted
			}
			for _, item := range verdict.Created {
				ok := item.Kind == enforce.KindSession && wantSession >= limits.BlockCount || item.Kind == enforce.KindIP && wantIP >= limits.BlockCount && allowed
				if !ok || !item.StartsAt.Equal(effective) || !item.ExpiresAt.Equal(effective.Add(limits.Duration)) || verdict.Alert == nil || item.IncidentID != verdict.Alert.ID {
					t.Errorf("seed %d step %d: unnecessary or wrong restriction: %+v", seed, step, item)
					return counted
				}
			}
			if (!allowed || len(pickKind(verdict.Created, enforce.KindIP)) == 0) && len(verdict.Jobs) != 0 {
				t.Errorf("seed %d step %d: job without an IP restriction: %+v", seed, step, verdict)
				return counted
			}
			if verdict.Review && (allowed || hasSession || verdict.Alert == nil || !verdict.Alert.Review || wantIP < limits.BlockCount) {
				t.Errorf("seed %d step %d: unwarranted review: %+v", seed, step, verdict)
				return counted
			}
		}
		if rng.IntN(100) < 6 {
			active, err := engine.Active(ctx, "demo", "test")
			if err != nil {
				t.Errorf("seed %d step %d: %v", seed, step, err)
				return counted
			}
			if len(active) > 0 {
				victim := pickOne(rng, active...)
				got, changed, err := engine.Revoke(ctx, "demo", "test", victim.ID, "test", "property")
				if err != nil || !changed || got.State != enforce.StateRevoked {
					t.Errorf("seed %d step %d: revoke %+v %v %v", seed, step, got, changed, err)
					return counted
				}
				m.revoked[slot{victim.Kind, victim.Host, victim.Method, victim.Route, victim.Subject}] = true
			}
		}
		if rng.IntN(100) < 5 {
			in := enforce.Imposition{
				Tenant: "demo", Environment: "test", Host: shopHost, Method: "GET", Route: pickOne(rng, "/a", "/b"),
				Kind: enforce.KindSession, Subject: pickOne(rng, "A", "B", "C"), ID: fmt.Sprintf("rst_property_%06d_%03d", seed, step),
				ExpiresAt: clock.Now().Add(time.Duration(1+rng.IntN(3600)) * time.Second), Reason: "property test", Actor: "property",
			}
			if rng.IntN(2) == 0 {
				in.Kind, in.Subject = enforce.KindIP, pickOne(rng, "198.51.100.7", "198.51.100.8")
			}
			key := slot{in.Kind, in.Host, in.Method, in.Route, in.Subject}
			before, err := engine.Active(ctx, "demo", "test")
			held := slices.IndexFunc(before, func(item enforce.Restriction) bool {
				return slot{item.Kind, item.Host, item.Method, item.Route, item.Subject} == key
			})
			got, created, impErr := engine.Impose(ctx, in)
			if err != nil || impErr != nil || created != (held < 0) || created && (got.ID != in.ID || got.Family != enforce.FamilyManual) || !created && got.ID != before[held].ID {
				t.Errorf("seed %d step %d: manual restriction %+v created=%v, previous %d, error %v %v", seed, step, got, created, held, err, impErr)
				return counted
			}
		}
		if (step%4 == 3 || step == steps-1) && !checkInvariants(t, engine, m, clock.Now(), seed, step) {
			return counted
		}
	}
	return counted
}

func pickKind(items []enforce.Restriction, kind string) []enforce.Restriction {
	var out []enforce.Restriction
	for _, item := range items {
		if item.Kind == kind {
			out = append(out, item)
		}
	}
	return out
}

func checkInvariants(t *testing.T, engine *enforce.Engine, m *model, now time.Time, seed uint64, step int) bool {
	ctx := context.Background()
	for key, requests := range m.clean {
		session, ip := key.subject, ""
		if key.kind == enforce.KindIP {
			session, ip = "", key.subject
		}
		ipCount, sessionCount, err := engine.Counts(ctx, key.scope, session, ip)
		got := max(ipCount, sessionCount)
		want := m.count(key, now, m.rules[key.scope.Severity].BlockWindow)
		if err != nil || got != want || got > len(requests) {
			t.Errorf("seed %d step %d: counter %+v is %d, want %d, eligible requests %d, error %v", seed, step, key, got, want, len(requests), err)
			return false
		}
	}
	active, err := engine.Active(ctx, "demo", "test")
	if err != nil {
		t.Errorf("seed %d step %d: %v", seed, step, err)
		return false
	}
	seen := map[slot]bool{}
	for _, item := range active {
		key := slot{item.Kind, item.Host, item.Method, item.Route, item.Subject}
		if seen[key] || item.State != enforce.StateActive || !now.Before(item.ExpiresAt) {
			t.Errorf("seed %d step %d: multiple active restrictions for the same subject and route: %+v", seed, step, active)
			return false
		}
		seen[key] = true
	}
	history, err := engine.Restrictions(ctx, "demo", "test", 1000)
	if err != nil {
		t.Errorf("seed %d step %d: %v", seed, step, err)
		return false
	}
	ends := map[slot]time.Time{}
	addresses := map[string]bool{}
	for _, item := range slices.Backward(history) {
		key := slot{item.Kind, item.Host, item.Method, item.Route, item.Subject}
		end := item.ExpiresAt
		if item.RevokedAt != nil {
			end = *item.RevokedAt
		}
		if item.Kind == enforce.KindIP {
			addresses[item.ID] = true
		}
		if !strings.HasPrefix(item.ID, "rst_") || (item.IncidentID == "") != (item.Family == enforce.FamilyManual) {
			t.Errorf("seed %d step %d: incomplete restriction record: %+v", seed, step, item)
			return false
		}
		if !end.After(item.StartsAt) {
			continue
		}
		if last, ok := ends[key]; ok && item.StartsAt.Before(last) {
			t.Errorf("seed %d step %d: restriction periods overlap: %+v", seed, step, history)
			return false
		}
		ends[key] = end
	}
	jobs, err := engine.Jobs(ctx, "demo", "test", 1000)
	if err != nil {
		t.Errorf("seed %d step %d: %v", seed, step, err)
		return false
	}
	pairs := map[string]bool{}
	for _, job := range jobs {
		pair := job.RestrictionID + "/" + job.Target
		if pairs[pair] || !addresses[job.RestrictionID] || job.Kind != enforce.JobAdd {
			t.Errorf("seed %d step %d: job is not unique or has no parent record: %+v", seed, step, jobs)
			return false
		}
		pairs[pair] = true
	}
	if len(jobs) > 2*len(addresses) {
		t.Errorf("seed %d step %d: %d jobs, %d IP restrictions", seed, step, len(jobs), len(addresses))
		return false
	}
	return true
}

func TestConstructorRequiresClockAndStore(t *testing.T) {
	for name, build := range map[string]func(){
		"clock": func() { enforce.New(enforce.NewMemoryStore(), enforce.Config{}) },
		"store": func() { enforce.New(nil, enforce.Config{Now: func() time.Time { return dawn }}) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("engine was built without %s", name)
				}
			}()
			build()
		}()
	}
}

type broken struct{ enforce.Store }

var errDown = errors.New("store is down")

func (broken) Observe(context.Context, enforce.Observation) (enforce.Outcome, error) {
	return enforce.Outcome{}, errDown
}

func (broken) Counts(context.Context, enforce.Scope, string, string, time.Time) (int, int, error) {
	return 0, 0, errDown
}

func (broken) Active(context.Context, string, string, time.Time) ([]enforce.Restriction, error) {
	return nil, errDown
}

func (broken) Restrictions(context.Context, string, string, time.Time, int) ([]enforce.Restriction, error) {
	return nil, errDown
}

func (broken) Revoke(context.Context, string, string, string, string, string, time.Time) (enforce.Restriction, bool, error) {
	return enforce.Restriction{}, false, errDown
}

func (broken) Impose(context.Context, enforce.Restriction, time.Time) (enforce.Restriction, bool, error) {
	return enforce.Restriction{}, false, errDown
}

func (broken) Jobs(context.Context, string, string, time.Time, int) ([]enforce.Job, error) {
	return nil, errDown
}

func (broken) Changes(context.Context, string, string) (<-chan struct{}, error) {
	return nil, errDown
}

func TestStoreErrorsSurface(t *testing.T) {
	ctx := context.Background()
	engine := enforce.New(broken{}, enforce.Config{Now: func() time.Time { return dawn }})
	scope := enforce.Scope{Tenant: "demo", Environment: "test", Host: shopHost, Method: "GET", Route: shopRoute, Family: "xss", Severity: "HIGH"}
	event := enforce.Event{Scope: scope, EventID: "evt_1", RequestID: "req_1", At: dawn, Session: "A", Mode: "enforce", Origin: "security", Action: "block", Applied: "block", ApprovedRule: true}
	if verdict, err := engine.Observe(ctx, event, enforce.Guards{}); !errors.Is(err, errDown) || verdict.Counted || verdict.Excluded != "" {
		t.Errorf("observe hid the store error: %+v %v", verdict, err)
	}
	if _, _, err := engine.Counts(ctx, scope, "A", clientIP); !errors.Is(err, errDown) {
		t.Errorf("counter hid the store error: %v", err)
	}
	if _, err := engine.Active(ctx, "demo", "test"); !errors.Is(err, errDown) {
		t.Errorf("active restrictions hid the store error: %v", err)
	}
	if _, err := engine.Restrictions(ctx, "demo", "test", 10); !errors.Is(err, errDown) {
		t.Errorf("records hid the store error: %v", err)
	}
	if _, _, err := engine.Revoke(ctx, "demo", "test", "rst_1", "false positive", "oncall"); !errors.Is(err, errDown) {
		t.Errorf("revoke hid the store error: %v", err)
	}
	manual := enforce.Imposition{
		Tenant: "demo", Environment: "test", Host: shopHost, Method: "GET", Route: shopRoute, Kind: enforce.KindIP, Subject: clientIP,
		ID: "rst_manual_000001", ExpiresAt: dawn.Add(time.Minute), Reason: "manual block", Actor: "oncall",
	}
	if _, created, err := engine.Impose(ctx, manual); !errors.Is(err, errDown) || created {
		t.Errorf("manual restriction hid the store error: %v", err)
	}
	if _, err := engine.Jobs(ctx, "demo", "test", 10); !errors.Is(err, errDown) {
		t.Errorf("jobs hid the store error: %v", err)
	}
	if _, err := engine.Changes(ctx, "demo", "test"); !errors.Is(err, errDown) {
		t.Errorf("subscription hid the store error: %v", err)
	}
	cache := enforce.NewCache()
	kept := restriction(enforce.KindSession, "A", dawn)
	cache.Add(kept)
	before := cache.Load()
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	cache.Run(runCtx, engine, "demo", "test", time.Millisecond, nil)
	if cache.Load() != before {
		t.Errorf("cache table changed while the store was down")
	}
}
