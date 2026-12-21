package storetest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/enforce"
)

func raceCase(t *testing.T, h Harness) {
	const workers = 50
	for round := range 25 {
		k := newKit(t, h, nil)
		guards := open("waf-a", "waf-b")
		events := make([]enforce.Event, workers)
		for i := range events {
			events[i] = k.event("visitor", address)
		}
		verdicts := make([]enforce.Verdict, workers)
		errs := make([]error, workers)
		gate := make(chan struct{})
		var wg sync.WaitGroup
		for i := range workers {
			wg.Go(func() {
				<-gate
				verdicts[i], errs[i] = k.engines[i%2].Observe(context.Background(), events[i], guards)
			})
		}
		close(gate)
		wg.Wait()
		var sessions, addresses []enforce.Restriction
		var jobs []enforce.Job
		opened := 0
		incident := ""
		counts := make([]int, 0, workers)
		for i, verdict := range verdicts {
			if errs[i] != nil {
				t.Fatalf("round %d: observe error: %v", round, errs[i])
			}
			if !verdict.Counted {
				t.Fatalf("round %d: event was not counted: %+v", round, verdict)
			}
			if verdict.SessionCount != verdict.IPCount {
				t.Fatalf("round %d: counters diverged: %+v", round, verdict)
			}
			counts = append(counts, verdict.SessionCount)
			sessions = append(sessions, pick(verdict.Created, enforce.KindSession, "visitor")...)
			addresses = append(addresses, pick(verdict.Created, enforce.KindIP, address)...)
			jobs = append(jobs, verdict.Jobs...)
			if verdict.SessionCount < 3 {
				if verdict.Alert != nil {
					t.Fatalf("round %d: incident record before the threshold: %+v", round, verdict)
				}
				continue
			}
			if verdict.Alert == nil {
				t.Fatalf("round %d: no incident record: %+v", round, verdict)
			}
			if incident == "" {
				incident = verdict.Alert.ID
			}
			if verdict.Alert.ID != incident || verdict.Alert.Events != verdict.SessionCount {
				t.Fatalf("round %d: inconsistent incident record: %+v", round, verdict.Alert)
			}
			if verdict.Alert.Opened {
				opened++
			}
		}
		slices.Sort(counts)
		for i, count := range counts {
			if count != i+1 {
				t.Fatalf("round %d: observations were not processed in order: %v", round, counts)
			}
		}
		if len(sessions) != 1 || len(addresses) != 1 || opened != 1 {
			t.Fatalf("round %d: session restrictions %d, IP restrictions %d, opened incidents %d", round, len(sessions), len(addresses), opened)
		}
		if len(jobs) != 2 || jobs[0].Target == jobs[1].Target || jobs[0].ID == jobs[1].ID {
			t.Fatalf("round %d: wrong jobs: %+v", round, jobs)
		}
		for _, job := range jobs {
			if job.RestrictionID != addresses[0].ID || job.Kind != enforce.JobAdd {
				t.Fatalf("round %d: job is not linked to the parent record: %+v", round, job)
			}
		}
		for _, verdict := range verdicts {
			if verdict.SessionCount < 5 {
				if len(verdict.Active) != 0 || len(verdict.Created) != 0 {
					t.Fatalf("round %d: restriction before the threshold: %+v", round, verdict)
				}
				continue
			}
			if len(verdict.Active) != 2 {
				t.Fatalf("round %d: active restriction count %d", round, len(verdict.Active))
			}
			same(t, one(t, verdict.Active, enforce.KindSession, "visitor"), sessions[0])
			same(t, one(t, verdict.Active, enforce.KindIP, address), addresses[0])
		}
		active := k.active()
		if len(active) != 2 || len(k.restrictions()) != 2 {
			t.Fatalf("round %d: store has %d active restrictions, %d records", round, len(active), len(k.restrictions()))
		}
		same(t, one(t, active, enforce.KindSession, "visitor"), sessions[0])
		same(t, one(t, active, enforce.KindIP, address), addresses[0])
		if stored := k.jobs(); len(stored) != 2 {
			t.Fatalf("round %d: store has %d jobs", round, len(stored))
		}
	}
}

func immutableCase(t *testing.T, h Harness) {
	k := newKit(t, h, nil)
	guards := open("waf-a")
	first := k.event("visitor", address)
	k.counted(first, guards)
	verdicts := k.burst(4, "visitor", address, guards)
	created := verdicts[3].Created
	session := one(t, created, enforce.KindSession, "visitor")
	ip := one(t, created, enforce.KindIP, address)
	if len(verdicts[3].Jobs) != 1 {
		t.Fatalf("%d jobs on the first restriction", len(verdicts[3].Jobs))
	}
	for i := range 100 {
		k.clock.Advance(5 * time.Second)
		event := k.event("visitor", address)
		want := ""
		switch i % 4 {
		case 1:
			event.Origin = enforce.OriginActiveRestriction
			want = enforce.ExcludedActiveRestriction
		case 2:
			event.EventID = first.EventID
			want = enforce.ExcludedDuplicateEvent
		case 3:
			event.RequestID = first.RequestID
			want = enforce.ExcludedDuplicateDecision
		}
		verdict, err := k.engines[i%2].Observe(context.Background(), event, guards)
		if err != nil {
			t.Fatalf("report %d error: %v", i, err)
		}
		if verdict.Excluded != want || verdict.Counted != (want == "") {
			t.Fatalf("report %d is %+v, want exclusion %q", i, verdict, want)
		}
		if len(verdict.Created) != 0 || len(verdict.Jobs) != 0 {
			t.Fatalf("report %d produced a new restriction or job: %+v", i, verdict)
		}
		if verdict.Counted {
			same(t, one(t, verdict.Active, enforce.KindSession, "visitor"), session)
			same(t, one(t, verdict.Active, enforce.KindIP, address), ip)
		}
	}
	active := k.active()
	if len(active) != 2 || len(k.restrictions()) != 2 {
		t.Fatalf("restriction count changed: %d active, %d records", len(active), len(k.restrictions()))
	}
	same(t, one(t, active, enforce.KindSession, "visitor"), session)
	same(t, one(t, active, enforce.KindIP, address), ip)
	if jobs := k.jobs(); len(jobs) != 1 || jobs[0].RestrictionID != ip.ID || jobs[0].Target != "waf-a" {
		t.Fatalf("jobs changed: %+v", jobs)
	}
}

func boundaryCase(t *testing.T, h Harness) {
	none := enforce.Guards{}
	limits := enforce.DefaultLimits()
	t.Run("left edge of the upper window is exclusive", func(t *testing.T) {
		k := newKit(t, h, nil)
		k.counted(k.event("old", ""), none)
		k.clock.Advance(limits.BlockWindow)
		verdicts := k.burst(4, "old", "", none)
		if last := verdicts[3]; last.SessionCount != 4 || len(last.Created) != 0 || len(last.Active) != 0 {
			t.Fatalf("event exactly 120 seconds old was counted: %+v", last)
		}
		k.wantCounts(k.scope(), "old", "", 0, 4)
	})
	t.Run("inside of the upper window is inclusive", func(t *testing.T) {
		k := newKit(t, h, nil)
		k.counted(k.event("new", ""), none)
		k.clock.Advance(limits.BlockWindow - time.Millisecond)
		verdicts := k.burst(4, "new", "", none)
		last := verdicts[3]
		if last.SessionCount != 5 || len(last.Created) != 1 {
			t.Fatalf("event 119.999 seconds old was not counted: %+v", last)
		}
		k.wantCounts(k.scope(), "new", "", 0, 5)
		k.clock.Advance(time.Millisecond)
		k.wantCounts(k.scope(), "new", "", 0, 4)
	})
	t.Run("left edge of the alert window is exclusive", func(t *testing.T) {
		k := newKit(t, h, nil)
		k.counted(k.event("old", ""), none)
		k.clock.Advance(limits.AlertWindow)
		for _, verdict := range k.burst(2, "old", "", none) {
			if verdict.Alert != nil {
				t.Fatalf("event exactly 60 seconds old counted towards the alert: %+v", verdict)
			}
		}
	})
	t.Run("inside of the alert window is inclusive", func(t *testing.T) {
		k := newKit(t, h, nil)
		k.counted(k.event("new", ""), none)
		k.clock.Advance(limits.AlertWindow - time.Millisecond)
		verdicts := k.burst(2, "new", "", none)
		if verdicts[0].Alert != nil {
			t.Fatalf("an alert was raised with two events: %+v", verdicts[0])
		}
		alert := verdicts[1].Alert
		if alert == nil || !alert.Opened || alert.Events != 3 || !alert.OpenedAt.Equal(k.clock.Now()) || !strings.HasPrefix(alert.ID, "inc_") {
			t.Fatalf("event 59.999 seconds old did not count towards the alert: %+v", alert)
		}
	})
	t.Run("incident record closing boundary", func(t *testing.T) {
		k := newKit(t, h, nil)
		opened := k.burst(3, "visitor", "", none)[2].Alert
		if opened == nil || !opened.Opened || opened.Events != 3 {
			t.Fatalf("incident record was not opened: %+v", opened)
		}
		k.clock.Advance(enforce.IncidentHold - time.Millisecond)
		attached := k.counted(k.event("visitor", ""), none).Alert
		if attached == nil || attached.Opened || attached.ID != opened.ID || attached.Events != 4 || !attached.OpenedAt.Equal(opened.OpenedAt) {
			t.Fatalf("event before closing was not attached to the record: %+v", attached)
		}
		k.clock.Advance(enforce.IncidentHold - time.Millisecond)
		extended := k.counted(k.event("visitor", ""), none).Alert
		if extended == nil || extended.Opened || extended.ID != opened.ID || extended.Events != 5 {
			t.Fatalf("last event did not extend the record's open period: %+v", extended)
		}
		k.clock.Advance(enforce.IncidentHold)
		verdicts := k.burst(3, "visitor", "", none)
		if verdicts[0].Alert != nil || verdicts[1].Alert != nil {
			t.Fatalf("closed incident record was reused: %+v %+v", verdicts[0].Alert, verdicts[1].Alert)
		}
		renewed := verdicts[2].Alert
		if renewed == nil || !renewed.Opened || renewed.ID == opened.ID || renewed.Events != 3 || !renewed.OpenedAt.Equal(k.clock.Now()) {
			t.Fatalf("no new incident record was opened after closing: %+v", renewed)
		}
	})
	t.Run("expiry instant and new restriction", func(t *testing.T) {
		k := newKit(t, h, nil)
		verdicts := k.burst(5, "visitor", "", none)
		first := one(t, verdicts[4].Created, enforce.KindSession, "visitor")
		if !first.StartsAt.Equal(k.clock.Now()) || !first.ExpiresAt.Equal(first.StartsAt.Add(limits.Duration)) || first.State != enforce.StateActive {
			t.Fatalf("wrong restriction duration: %+v", first)
		}
		if !strings.HasPrefix(first.ID, "rst_") || len(first.ID) != 30 || first.IncidentID == "" || first.Tenant != k.tenant || first.Environment != k.environment {
			t.Fatalf("incomplete restriction record: %+v", first)
		}
		if first.Host != host || first.Method != method || first.Route != route || first.Family != "xss" || first.Severity != "HIGH" {
			t.Fatalf("wrong restriction scope: %+v", first)
		}
		edge := first.ExpiresAt.Add(-time.Millisecond)
		k.clock.Set(edge)
		active := k.active()
		same(t, one(t, active, enforce.KindSession, "visitor"), first)
		if listed := k.restrictions(); len(listed) != 1 || listed[0].State != enforce.StateActive {
			t.Fatalf("wrong state before expiry: %+v", listed)
		}
		table := enforce.NewTable(active)
		if _, hit := table.Match(host, method, route, "visitor", "", edge); !hit {
			t.Fatalf("no match one millisecond before expiry")
		}
		if _, hit := table.Match(host, method, route, "visitor", "", first.ExpiresAt); hit {
			t.Fatalf("matched at the expiry instant")
		}
		k.clock.Set(first.ExpiresAt)
		if active := k.active(); len(active) != 0 {
			t.Fatalf("restriction is active at the expiry instant: %+v", active)
		}
		if got, changed, err := k.engines[0].Revoke(context.Background(), k.tenant, k.environment, first.ID, "late", "oncall"); err != nil || changed || got.State != enforce.StateExpired || got.RevokedAt != nil {
			t.Fatalf("expired restriction was revoked: %+v %v %v", got, changed, err)
		}
		if listed := k.restrictions(); len(listed) != 1 || listed[0].State != enforce.StateExpired || listed[0].ID != first.ID {
			t.Fatalf("wrong state at the expiry instant: %+v", listed)
		}
		fresh := k.burst(5, "visitor", "", none)
		for i, verdict := range fresh[:4] {
			if len(verdict.Created) != 0 || len(verdict.Active) != 0 || verdict.SessionCount != i+1 {
				t.Fatalf("event %d after expiry produced an early restriction: %+v", i+1, verdict)
			}
		}
		second := one(t, fresh[4].Created, enforce.KindSession, "visitor")
		if second.ID == first.ID || !second.StartsAt.Equal(first.ExpiresAt) || !second.ExpiresAt.Equal(first.ExpiresAt.Add(limits.Duration)) {
			t.Fatalf("wrong new restriction: %+v", second)
		}
		same(t, one(t, k.active(), enforce.KindSession, "visitor"), second)
		listed := k.restrictions()
		if len(listed) != 2 || listed[0].ID != second.ID || listed[1].ID != first.ID || listed[1].State != enforce.StateExpired {
			t.Fatalf("wrong restriction history: %+v", listed)
		}
	})
}

func multiSignalCase(t *testing.T, h Harness) {
	k := newKit(t, h, nil)
	guards := open("waf-a")
	base := k.event("visitor", address)
	k.counted(base, guards)
	for _, family := range []string{"sqli", "rce"} {
		again := base
		again.EventID = "evt_" + family
		again.Family = family
		if verdict := k.observe(again, guards); verdict.Excluded != enforce.ExcludedDuplicateDecision || verdict.Counted {
			t.Fatalf("the %s signal of the same request was counted separately: %+v", family, verdict)
		}
		scope := k.scope()
		scope.Family = family
		k.wantCounts(scope, "visitor", address, 0, 0)
	}
	k.wantCounts(k.scope(), "visitor", address, 1, 1)
	free := k.event("visitor", address)
	free.EventID = "evt_sqli"
	if verdict := k.counted(free, guards); verdict.SessionCount != 2 || verdict.IPCount != 2 {
		t.Fatalf("ID of the excluded report was stored: %+v", verdict)
	}
	repeat := k.event("visitor", address)
	repeat.EventID = free.EventID
	if verdict := k.observe(repeat, guards); verdict.Excluded != enforce.ExcludedDuplicateEvent || verdict.Counted {
		t.Fatalf("the same event was counted twice: %+v", verdict)
	}
	if verdict := k.observe(free, guards); verdict.Excluded != enforce.ExcludedDuplicateEvent {
		t.Fatalf("the same event was counted again: %+v", verdict)
	}
	k.wantCounts(k.scope(), "visitor", address, 2, 2)
	other := k.event("other", address)
	other.IPVerified = false
	if verdict := k.counted(other, guards); verdict.IPCount != 0 || verdict.SessionCount != 1 {
		t.Fatalf("unverified IP was counted: %+v", verdict)
	}
	k.wantCounts(k.scope(), "other", address, 2, 1)
	bare := k.event("", address)
	if verdict := k.counted(bare, guards); verdict.IPCount != 3 || verdict.SessionCount != 0 {
		t.Fatalf("event without a session was counted incorrectly: %+v", verdict)
	}
}

func eligibilityCase(t *testing.T, h Harness) {
	guards := open("waf-a")
	rules := map[string]enforce.Limits{"HIGH": enforce.DefaultLimits()}
	cases := []struct {
		code   string
		static bool
		change func(event *enforce.Event)
	}{
		{enforce.ExcludedActiveRestriction, true, func(event *enforce.Event) { event.Origin = "active_restriction" }},
		{enforce.ExcludedNotEnforced, true, func(event *enforce.Event) { event.Mode = "observe" }},
		{enforce.ExcludedOrigin, true, func(event *enforce.Event) { event.Origin = "validation" }},
		{enforce.ExcludedAction, true, func(event *enforce.Event) { event.Action = "allow" }},
		{enforce.ExcludedNotApplied, true, func(event *enforce.Event) { event.Applied = "failed" }},
		{enforce.ExcludedRule, true, func(event *enforce.Event) { event.ApprovedRule = false }},
		{enforce.ExcludedSeverity, true, func(event *enforce.Event) { event.Severity = "MEDIUM" }},
		{enforce.ExcludedFuture, false, func(event *enforce.Event) {
			event.At = event.At.Add(enforce.FutureTolerance + time.Millisecond)
		}},
		{enforce.ExcludedStale, false, func(event *enforce.Event) { event.At = event.At.Add(-enforce.DefaultLimits().BlockWindow) }},
		{enforce.ExcludedNoSubject, false, func(event *enforce.Event) { event.Session, event.IPVerified = "", false }},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			k := newKit(t, h, nil)
			clean := k.event("visitor", address)
			event := clean
			tc.change(&event)
			verdict := k.observe(event, guards)
			if verdict.Excluded != tc.code || verdict.Counted || verdict.Alert != nil || len(verdict.Created)+len(verdict.Active)+len(verdict.Jobs) != 0 {
				t.Fatalf("exclusion %+v, want %s", verdict, tc.code)
			}
			for _, table := range []map[string]enforce.Limits{nil, rules} {
				early := enforce.Ineligible(event, table)
				if tc.static && early != verdict.Excluded {
					t.Fatalf("precheck %q, observe %q", early, verdict.Excluded)
				}
				if !tc.static && early != "" {
					t.Fatalf("precheck excluded an event that needs the store: %q", early)
				}
			}
			k.wantCounts(k.scope(), "visitor", address, 0, 0)
			k.wantCounts(event.Scope, "visitor", address, 0, 0)
			if again := k.counted(clean, guards); again.SessionCount != 1 || again.IPCount != 1 {
				t.Fatalf("excluded event left a trace: %+v", again)
			}
		})
	}
	t.Run("check order", func(t *testing.T) {
		k := newKit(t, h, nil)
		now := k.clock.Now()
		event := k.event("", address)
		event.IPVerified = false
		event.Origin, event.Mode, event.Action, event.Applied, event.ApprovedRule, event.Severity = "active_restriction", "observe", "allow", "allow", false, "LOW"
		event.At = now.Add(time.Minute)
		steps := []struct {
			code string
			fix  func()
		}{
			{enforce.ExcludedActiveRestriction, func() { event.Origin = "quota" }},
			{enforce.ExcludedNotEnforced, func() { event.Mode = "enforce" }},
			{enforce.ExcludedOrigin, func() { event.Origin = "security" }},
			{enforce.ExcludedAction, func() { event.Action = "block" }},
			{enforce.ExcludedNotApplied, func() { event.Applied = "block" }},
			{enforce.ExcludedRule, func() { event.ApprovedRule = true }},
			{enforce.ExcludedSeverity, func() { event.Severity = "HIGH" }},
			{enforce.ExcludedFuture, func() { event.At = now.Add(-time.Hour) }},
			{enforce.ExcludedStale, func() { event.At = now }},
			{enforce.ExcludedNoSubject, func() { event.Session = "visitor" }},
		}
		for i, step := range steps {
			verdict := k.observe(event, guards)
			if verdict.Excluded != step.code || verdict.Counted {
				t.Fatalf("step %d is %+v, want %s", i+1, verdict, step.code)
			}
			early := enforce.Ineligible(event, nil)
			if i < 7 && early != step.code {
				t.Fatalf("step %d precheck %q, want %s", i+1, early, step.code)
			}
			if i >= 7 && early != "" {
				t.Fatalf("step %d precheck %q", i+1, early)
			}
			step.fix()
		}
		k.counted(event, guards)
		if verdict := k.observe(event, guards); verdict.Excluded != enforce.ExcludedDuplicateEvent {
			t.Fatalf("duplicate event %+v", verdict)
		}
		event.EventID = "evt_other"
		if verdict := k.observe(event, guards); verdict.Excluded != enforce.ExcludedDuplicateDecision {
			t.Fatalf("duplicate decision %+v", verdict)
		}
		if enforce.Ineligible(event, nil) != "" {
			t.Fatalf("precheck excluded an eligible event")
		}
	})
	t.Run("precheck rule table", func(t *testing.T) {
		k := newKit(t, h, map[string]enforce.Limits{"CRITICAL": enforce.DefaultLimits()})
		custom := map[string]enforce.Limits{"CRITICAL": enforce.DefaultLimits()}
		high := k.event("visitor", address)
		if verdict := k.observe(high, guards); verdict.Excluded != enforce.ExcludedSeverity || enforce.Ineligible(high, custom) != verdict.Excluded {
			t.Fatalf("severity outside the rule table was counted: %+v", verdict)
		}
		critical := k.event("visitor", address)
		critical.Severity = "CRITICAL"
		if verdict := k.observe(critical, guards); !verdict.Counted || enforce.Ineligible(critical, custom) != "" {
			t.Fatalf("severity in the rule table was not counted: %+v", verdict)
		}
		if enforce.Ineligible(critical, nil) != enforce.ExcludedSeverity || enforce.Ineligible(critical, map[string]enforce.Limits{}) != enforce.ExcludedSeverity {
			t.Fatalf("the default table must accept only HIGH")
		}
		if enforce.Ineligible(high, nil) != "" || enforce.Ineligible(high, map[string]enforce.Limits{}) != enforce.ExcludedSeverity {
			t.Fatalf("an empty rule table must accept no severity")
		}
	})
	t.Run("future limit", func(t *testing.T) {
		k := newKit(t, h, nil)
		event := k.event("visitor", address)
		event.At = event.At.Add(enforce.FutureTolerance)
		verdict := k.counted(event, guards)
		if verdict.SessionCount != 1 || verdict.IPCount != 1 {
			t.Fatalf("event five seconds ahead was counted incorrectly: %+v", verdict)
		}
		k.wantCounts(k.scope(), "visitor", address, 1, 1)
		verdicts := k.burst(4, "visitor", address, guards)
		created := one(t, verdicts[3].Created, enforce.KindSession, "visitor")
		if !created.StartsAt.Equal(k.clock.Now()) {
			t.Fatalf("restriction start drifted from the clock: %+v", created)
		}
	})
	t.Run("empty IP is not treated as verified", func(t *testing.T) {
		k := newKit(t, h, nil)
		blank := k.event("", "")
		blank.IPVerified = true
		if verdict := k.observe(blank, guards); verdict.Excluded != enforce.ExcludedNoSubject {
			t.Fatalf("event without a subject was accepted: %+v", verdict)
		}
		lone := k.event("visitor", "")
		lone.IPVerified = true
		if verdict := k.counted(lone, guards); verdict.IPCount != 0 || verdict.SessionCount != 1 {
			t.Fatalf("empty IP was counted: %+v", verdict)
		}
		for range 4 {
			lone = k.event("visitor", "")
			lone.IPVerified = true
			k.counted(lone, guards)
		}
		if active := k.active(); len(active) != 1 || active[0].Kind != enforce.KindSession {
			t.Fatalf("a restriction was created for an empty IP: %+v", active)
		}
	})
	t.Run("late event", func(t *testing.T) {
		k := newKit(t, h, nil)
		k.burst(4, "visitor", "", guards)
		k.clock.Advance(enforce.DefaultLimits().BlockWindow)
		late := k.event("visitor", "")
		late.At = epoch
		if verdict := k.observe(late, guards); verdict.Excluded != enforce.ExcludedStale {
			t.Fatalf("late stale event was accepted: %+v", verdict)
		}
		if active := k.active(); len(active) != 0 {
			t.Fatalf("late stale event produced a restriction: %+v", active)
		}
	})
}

func restartCase(t *testing.T, h Harness) {
	k := newKit(t, h, nil)
	guards := open("waf-a", "waf-b")
	first := k.event("visitor", address)
	k.counted(first, guards)
	verdicts := k.burst(4, "visitor", address, guards)
	session := one(t, verdicts[3].Created, enforce.KindSession, "visitor")
	ip := one(t, verdicts[3].Created, enforce.KindIP, address)
	before := k.jobs()
	if len(before) != 2 {
		t.Fatalf("%d jobs before restart", len(before))
	}
	store := h.Store
	if h.Reopen != nil {
		store = h.Reopen()
	}
	ctx := context.Background()
	k.clock.Advance(time.Second)
	engine := enforce.New(store, enforce.Config{Now: k.clock.Now})
	ipCount, sessionCount, err := engine.Counts(ctx, k.scope(), "visitor", address)
	if err != nil || ipCount != 5 || sessionCount != 5 {
		t.Fatalf("counter after restart ip=%d session=%d error=%v", ipCount, sessionCount, err)
	}
	active, err := engine.Active(ctx, k.tenant, k.environment)
	if err != nil || len(active) != 2 {
		t.Fatalf("active restrictions after restart: %+v %v", active, err)
	}
	same(t, one(t, active, enforce.KindSession, "visitor"), session)
	same(t, one(t, active, enforce.KindIP, address), ip)
	after, err := engine.Jobs(ctx, k.tenant, k.environment, 10)
	if err != nil || len(after) != 2 {
		t.Fatalf("jobs after restart: %+v %v", after, err)
	}
	for i := range after {
		if !sameJob(after[i], before[i]) {
			t.Fatalf("job changed: %+v, before %+v", after[i], before[i])
		}
	}
	verdict, err := engine.Observe(ctx, k.event("visitor", address), guards)
	if err != nil || !verdict.Counted || verdict.SessionCount != 6 || verdict.IPCount != 6 || len(verdict.Created) != 0 || len(verdict.Jobs) != 0 {
		t.Fatalf("observe after restart: %+v %v", verdict, err)
	}
	same(t, one(t, verdict.Active, enforce.KindSession, "visitor"), session)
	same(t, one(t, verdict.Active, enforce.KindIP, address), ip)
	if verdict.Alert == nil || verdict.Alert.Opened || verdict.Alert.ID != session.IncidentID {
		t.Fatalf("incident record after restart: %+v", verdict.Alert)
	}
	repeat, err := engine.Observe(ctx, first, guards)
	if err != nil || repeat.Excluded != enforce.ExcludedDuplicateEvent {
		t.Fatalf("repeat after restart: %+v %v", repeat, err)
	}
	listed, err := engine.Restrictions(ctx, k.tenant, k.environment, 10)
	if err != nil || len(listed) != 2 {
		t.Fatalf("records after restart: %+v %v", listed, err)
	}
}

func revokeCase(t *testing.T, h Harness) {
	k := newKit(t, h, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals, err := k.engines[1].Changes(ctx, k.tenant, k.environment)
	if err != nil {
		t.Fatalf("change subscription could not be established: %v", err)
	}
	guards := open("waf-a")
	olds := make([]enforce.Event, 5)
	var verdict enforce.Verdict
	for i := range olds {
		olds[i] = k.event("A", address)
		verdict = k.counted(olds[i], guards)
	}
	await(t, signals, "restriction creation")
	first := one(t, verdict.Created, enforce.KindSession, "A")
	ip := one(t, verdict.Created, enforce.KindIP, address)
	other := one(t, k.burst(5, "B", "", guards)[4].Created, enforce.KindSession, "B")
	await(t, signals, "second session restriction")

	k.clock.Advance(time.Second)
	revokedAt := k.clock.Now()
	got, changed, err := k.engines[0].Revoke(ctx, k.tenant, k.environment, first.ID, "false alarm", "oncall")
	if err != nil || !changed {
		t.Fatalf("revoke failed: %+v %v %v", got, changed, err)
	}
	await(t, signals, "revoke")
	if got.ID != first.ID || got.State != enforce.StateRevoked || got.RevokedAt == nil || !got.RevokedAt.Equal(revokedAt) || got.RevokedBy != "oncall" || got.Reason != "false alarm" {
		t.Fatalf("wrong revoked record: %+v", got)
	}
	if !got.ExpiresAt.Equal(first.ExpiresAt) || !got.StartsAt.Equal(first.StartsAt) || got.Subject != "A" || got.Kind != enforce.KindSession {
		t.Fatalf("revoke corrupted the record's immutable fields: %+v", got)
	}
	active := k.active()
	if len(active) != 2 || len(pick(active, enforce.KindSession, "A")) != 0 {
		t.Fatalf("revoked restriction is still active: %+v", active)
	}
	same(t, one(t, active, enforce.KindSession, "B"), other)
	same(t, one(t, active, enforce.KindIP, address), ip)
	table := enforce.NewTable(active)
	if _, hit := table.Match(host, method, route, "A", "", revokedAt); hit {
		t.Fatalf("revoked session matched locally")
	}
	if _, hit := table.Match(host, method, route, "B", "", revokedAt); !hit {
		t.Fatalf("the other session's restriction disappeared")
	}
	listed := k.restrictions()
	if len(listed) != 3 {
		t.Fatalf("record count %d", len(listed))
	}
	stored := one(t, listed, enforce.KindSession, "A")
	if stored.State != enforce.StateRevoked || stored.RevokedAt == nil || !stored.RevokedAt.Equal(revokedAt) || stored.RevokedBy != "oncall" || stored.Reason != "false alarm" {
		t.Fatalf("wrong revoke record in the store: %+v", stored)
	}
	again, changed, err := k.engines[1].Revoke(ctx, k.tenant, k.environment, first.ID, "again", "someone-else")
	if err != nil || changed || again.State != enforce.StateRevoked || again.RevokedBy != "oncall" || again.Reason != "false alarm" {
		t.Fatalf("second revoke was accepted: %+v %v %v", again, changed, err)
	}
	if missing, changed, err := k.engines[0].Revoke(ctx, k.tenant, k.environment, "rst_yok", "x", "y"); err != nil || changed || missing.ID != "" {
		t.Fatalf("unknown restriction was revoked: %+v %v %v", missing, changed, err)
	}

	for _, old := range olds {
		if verdict := k.observe(old, guards); verdict.Excluded != enforce.ExcludedDuplicateEvent {
			t.Fatalf("old event was counted again: %+v", verdict)
		}
	}
	late := k.event("A", address)
	late.At = revokedAt
	if verdict := k.counted(late, guards); len(verdict.Created) != 0 || len(pick(verdict.Active, enforce.KindSession, "A")) != 0 || verdict.SessionCount != 6 {
		t.Fatalf("event at the revoke instant brought the restriction back: %+v", verdict)
	}
	k.clock.Advance(time.Second)
	for i := range 4 {
		verdict := k.counted(k.event("A", address), guards)
		if len(verdict.Created) != 0 || len(pick(verdict.Active, enforce.KindSession, "A")) != 0 || verdict.SessionCount != 7+i {
			t.Fatalf("event %d after the revoke produced an early restriction: %+v", i+1, verdict)
		}
	}
	if active := k.active(); len(pick(active, enforce.KindSession, "A")) != 0 {
		t.Fatalf("old events brought the restriction back: %+v", active)
	}
	verdict = k.counted(k.event("A", address), guards)
	second := one(t, verdict.Created, enforce.KindSession, "A")
	if second.ID == first.ID || !second.StartsAt.Equal(k.clock.Now()) || len(verdict.Created) != 1 || len(verdict.Jobs) != 0 {
		t.Fatalf("five new events after the revoke did not produce a restriction: %+v", verdict)
	}
	await(t, signals, "new restriction after revoke")

	k.clock.Advance(time.Second)
	gone, changed, err := k.engines[0].Revoke(ctx, k.tenant, k.environment, ip.ID, "manual", "oncall")
	if err != nil || !changed || gone.Kind != enforce.KindIP || gone.State != enforce.StateRevoked {
		t.Fatalf("IP restriction could not be revoked: %+v %v %v", gone, changed, err)
	}
	await(t, signals, "IP revoke")
	active = k.active()
	if len(active) != 2 {
		t.Fatalf("IP revoke touched other restrictions: %+v", active)
	}
	same(t, one(t, active, enforce.KindSession, "A"), second)
	same(t, one(t, active, enforce.KindSession, "B"), other)
	k.clock.Advance(time.Second)
	for i := range 4 {
		verdict := k.counted(k.event("", address), guards)
		if len(verdict.Created) != 0 || len(verdict.Active) != 0 {
			t.Fatalf("event %d after the IP revoke produced an early restriction: %+v", i+1, verdict)
		}
	}
	verdict = k.counted(k.event("", address), guards)
	renewed := one(t, verdict.Created, enforce.KindIP, address)
	if renewed.ID == ip.ID || len(verdict.Jobs) != 1 || verdict.Jobs[0].RestrictionID != renewed.ID {
		t.Fatalf("five new events after the IP revoke: %+v", verdict)
	}
	if jobs := k.jobs(); len(jobs) != 2 || jobs[0].RestrictionID != renewed.ID || jobs[1].RestrictionID != ip.ID {
		t.Fatalf("wrong job history: %+v", jobs)
	}
	await(t, signals, "new IP restriction")

	cancel()
	deadline := time.After(signal)
	for {
		select {
		case _, ok := <-signals:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatalf("change channel was not closed when the context ended")
		}
	}
}

func isolationCase(t *testing.T, h Harness) {
	rules := map[string]enforce.Limits{"HIGH": enforce.DefaultLimits(), "CRITICAL": enforce.DefaultLimits()}
	guards := open("waf-a")
	cases := []struct {
		name   string
		shared bool
		change func(scope *enforce.Scope)
	}{
		{"tenant", false, func(scope *enforce.Scope) { scope.Tenant = h.Unique("other") }},
		{"environment", false, func(scope *enforce.Scope) { scope.Environment = h.Unique("other") }},
		{"host", false, func(scope *enforce.Scope) { scope.Host = "api.example.com" }},
		{"method", false, func(scope *enforce.Scope) { scope.Method = "POST" }},
		{"route", false, func(scope *enforce.Scope) { scope.Route = "/items" }},
		{"family", true, func(scope *enforce.Scope) { scope.Family = "sqli" }},
		{"severity", true, func(scope *enforce.Scope) { scope.Severity = "CRITICAL" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := newKit(t, h, rules)
			base := k.scope()
			other := base
			tc.change(&other)
			for i := range 4 {
				for _, scope := range []enforce.Scope{base, other} {
					verdict := k.counted(k.eventIn(scope, "visitor", address), guards)
					if verdict.SessionCount != i+1 || verdict.IPCount != i+1 || len(verdict.Created) != 0 || len(verdict.Active) != 0 {
						t.Fatalf("scopes were merged: %+v", verdict)
					}
				}
			}
			k.wantCounts(base, "visitor", address, 4, 4)
			k.wantCounts(other, "visitor", address, 4, 4)
			verdict := k.counted(k.eventIn(base, "visitor", address), guards)
			session := one(t, verdict.Created, enforce.KindSession, "visitor")
			ip := one(t, verdict.Created, enforce.KindIP, address)
			k.wantCounts(base, "visitor", address, 5, 5)
			k.wantCounts(other, "visitor", address, 4, 4)
			now := k.clock.Now()
			home := enforce.NewTable(k.activeIn(base.Tenant, base.Environment))
			if hit, ok := home.Match(base.Host, base.Method, base.Route, "visitor", address, now); !ok || hit.ID != session.ID {
				t.Fatalf("restriction did not match in its own scope: %+v", hit)
			}
			away := enforce.NewTable(k.activeIn(other.Tenant, other.Environment))
			_, leaked := away.Match(other.Host, other.Method, other.Route, "visitor", address, now)
			if leaked != tc.shared {
				t.Fatalf("match in the other scope %v, want %v", leaked, tc.shared)
			}
			verdict = k.counted(k.eventIn(other, "visitor", address), guards)
			if verdict.SessionCount != 5 || verdict.IPCount != 5 {
				t.Fatalf("wrong counter for the other scope: %+v", verdict)
			}
			if tc.shared {
				if len(verdict.Created) != 0 || len(verdict.Jobs) != 0 {
					t.Fatalf("a second restriction was created on the same route: %+v", verdict)
				}
				same(t, one(t, verdict.Active, enforce.KindSession, "visitor"), session)
				same(t, one(t, verdict.Active, enforce.KindIP, address), ip)
				if active := k.active(); len(active) != 2 {
					t.Fatalf("active restriction count %d", len(active))
				}
				return
			}
			foreign := one(t, verdict.Created, enforce.KindSession, "visitor")
			remote := one(t, verdict.Created, enforce.KindIP, address)
			if foreign.ID == session.ID || remote.ID == ip.ID || len(verdict.Jobs) != 1 {
				t.Fatalf("the other scope did not produce its own restriction: %+v", verdict)
			}
			if foreign.Tenant != other.Tenant || foreign.Environment != other.Environment || foreign.Host != other.Host || foreign.Method != other.Method || foreign.Route != other.Route {
				t.Fatalf("the other scope's restriction is in the wrong scope: %+v", foreign)
			}
			same(t, one(t, pickRoute(k.activeIn(base.Tenant, base.Environment), base), enforce.KindSession, "visitor"), session)
			same(t, one(t, pickRoute(k.activeIn(other.Tenant, other.Environment), other), enforce.KindSession, "visitor"), foreign)
		})
	}
	t.Run("sessions", func(t *testing.T) {
		k := newKit(t, h, nil)
		none := enforce.Guards{}
		created := one(t, k.burst(5, "A", "", none)[4].Created, enforce.KindSession, "A")
		k.wantCounts(k.scope(), "B", "", 0, 0)
		for i, verdict := range k.burst(4, "B", "", none) {
			if verdict.SessionCount != i+1 || len(verdict.Created) != 0 || len(verdict.Active) != 0 {
				t.Fatalf("session A affected session B: %+v", verdict)
			}
		}
		k.wantCounts(k.scope(), "A", "", 0, 5)
		k.wantCounts(k.scope(), "B", "", 0, 4)
		active := k.active()
		if len(active) != 1 {
			t.Fatalf("active restriction count %d", len(active))
		}
		same(t, active[0], created)
		table := enforce.NewTable(active)
		if _, hit := table.Match(host, method, route, "B", "", k.clock.Now()); hit {
			t.Fatalf("session B was restricted")
		}
		if _, hit := table.Match(host, method, route, "A", "", k.clock.Now()); !hit {
			t.Fatalf("session A was not restricted")
		}
	})
}

func sameJob(a, b enforce.Job) bool {
	return a.ID == b.ID && a.RestrictionID == b.RestrictionID && a.Target == b.Target && a.Kind == b.Kind && a.CreatedAt.Equal(b.CreatedAt)
}

func pickRoute(items []enforce.Restriction, scope enforce.Scope) []enforce.Restriction {
	var out []enforce.Restriction
	for _, item := range items {
		if item.Host == scope.Host && item.Method == scope.Method && item.Route == scope.Route {
			out = append(out, item)
		}
	}
	return out
}

func guardsCase(t *testing.T, h Harness) {
	cases := []struct {
		name   string
		change func(guards *enforce.Guards)
	}{
		{"dedicated_ip", func(guards *enforce.Guards) { guards.DedicatedIP = false }},
		{"independent_evidence", func(guards *enforce.Guards) { guards.IndependentEvidence = false }},
		{"protected_ip", func(guards *enforce.Guards) { guards.ProtectedIP = true }},
		{"scope_supported", func(guards *enforce.Guards) { guards.ScopeSupported = false }},
		{"automation_enabled", func(guards *enforce.Guards) { guards.AutomationEnabled = false }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			guards := open("waf-a")
			tc.change(&guards)
			k := newKit(t, h, nil)
			verdicts := k.burst(5, "visitor", address, guards)
			for _, verdict := range verdicts {
				if verdict.Review || len(verdict.Jobs) != 0 || len(pick(verdict.Created, enforce.KindIP, address)) != 0 {
					t.Fatalf("IP enforcement or review while the safeguard failed: %+v", verdict)
				}
			}
			created := one(t, verdicts[4].Created, enforce.KindSession, "visitor")
			if len(verdicts[4].Created) != 1 || verdicts[4].IPCount != 5 {
				t.Fatalf("session restriction was not created independently: %+v", verdicts[4])
			}
			if active := k.active(); len(active) != 1 || active[0].ID != created.ID {
				t.Fatalf("wrong active restrictions: %+v", active)
			}
			if jobs := k.jobs(); len(jobs) != 0 {
				t.Fatalf("a job was scheduled while the safeguard failed: %+v", jobs)
			}

			spread := newKit(t, h, nil)
			var last enforce.Verdict
			for i, session := range []string{"A", "B", "A", "B", "A"} {
				last = spread.counted(spread.event(session, address), guards)
				if i < 4 && last.Review {
					t.Fatalf("review before the threshold: %+v", last)
				}
			}
			if !last.Review || len(last.Created) != 0 || len(last.Active) != 0 || len(last.Jobs) != 0 || last.IPCount != 5 {
				t.Fatalf("want a review for scattered sessions: %+v", last)
			}
			if last.Alert == nil || !last.Alert.Review || last.Alert.Opened {
				t.Fatalf("review was not recorded on the incident: %+v", last.Alert)
			}
			next := spread.counted(spread.event("B", address), guards)
			if next.Review || next.Alert == nil || !next.Alert.Review || next.Alert.ID != last.Alert.ID {
				t.Fatalf("review was repeated on the same incident: %+v", next)
			}
			if active := spread.active(); len(active) != 0 {
				t.Fatalf("a restriction was created while the safeguard failed: %+v", active)
			}
			if jobs := spread.jobs(); len(jobs) != 0 {
				t.Fatalf("a job was scheduled while the safeguard failed: %+v", jobs)
			}

			bare := newKit(t, h, nil)
			for _, verdict := range bare.burst(6, "", address, guards) {
				if verdict.Review || len(verdict.Created) != 0 || len(verdict.Jobs) != 0 {
					t.Fatalf("review or restriction for events without a session: %+v", verdict)
				}
			}

			single := newKit(t, h, nil)
			for i, session := range []string{"", "", "", "A", "A", "A"} {
				verdict := single.counted(single.event(session, address), guards)
				if verdict.Review || len(verdict.Created) != 0 || verdict.IPCount != i+1 {
					t.Fatalf("review or restriction for a single session: %+v", verdict)
				}
			}
			second := single.counted(single.event("B", address), guards)
			if !second.Review || second.Alert == nil || !second.Alert.Review || len(second.Created) != 0 {
				t.Fatalf("want a review with the second session: %+v", second)
			}
		})
	}
	t.Run("review looks at the session's latest activity", func(t *testing.T) {
		k := newKit(t, h, nil)
		guards := open("waf-a")
		guards.DedicatedIP = false
		k.counted(k.event("A", address), guards)
		k.clock.Advance(100 * time.Second)
		k.counted(k.event("A", address), guards)
		k.burst(2, "", address, guards)
		k.clock.Advance(30 * time.Second)
		if verdict := k.counted(k.event("", address), guards); verdict.Review || verdict.IPCount != 4 {
			t.Fatalf("review before the threshold: %+v", verdict)
		}
		verdict := k.counted(k.event("B", address), guards)
		if !verdict.Review || verdict.IPCount != 5 || len(verdict.Created) != 0 {
			t.Fatalf("two sessions inside the window require a review: %+v", verdict)
		}
	})
	t.Run("session outside the window does not count towards a review", func(t *testing.T) {
		k := newKit(t, h, nil)
		guards := open("waf-a")
		guards.DedicatedIP = false
		k.counted(k.event("A", address), guards)
		k.clock.Advance(enforce.DefaultLimits().BlockWindow)
		k.burst(4, "", address, guards)
		verdict := k.counted(k.event("B", address), guards)
		if verdict.Review || verdict.IPCount != 5 || len(verdict.Created) != 0 {
			t.Fatalf("session outside the window counted towards a review: %+v", verdict)
		}
	})
	t.Run("restricted session does not ask for a review", func(t *testing.T) {
		k := newKit(t, h, nil)
		guards := open("waf-a")
		guards.ProtectedIP = true
		other := k.scope()
		other.Family = "sqli"
		var verdict enforce.Verdict
		for range 5 {
			verdict = k.counted(k.eventIn(other, "A", ""), guards)
		}
		restricted := one(t, verdict.Created, enforce.KindSession, "A")
		k.counted(k.event("B", address), guards)
		for i := range 4 {
			verdict = k.counted(k.event("A", address), guards)
			if verdict.Review || verdict.IPCount != i+2 || len(verdict.Created) != 0 {
				t.Fatalf("review or new restriction for a restricted session: %+v", verdict)
			}
			same(t, one(t, verdict.Active, enforce.KindSession, "A"), restricted)
		}
		verdict = k.counted(k.event("B", address), guards)
		if !verdict.Review || verdict.IPCount != 6 {
			t.Fatalf("want a review for an unrestricted session: %+v", verdict)
		}
	})
	t.Run("when all safeguards hold", func(t *testing.T) {
		k := newKit(t, h, nil)
		guards := open("waf-a", "waf-a", "waf-b")
		var last enforce.Verdict
		for _, session := range []string{"A", "B", "A", "B", "A"} {
			last = k.counted(k.event(session, address), guards)
			if last.Review {
				t.Fatalf("review while the safeguards hold: %+v", last)
			}
		}
		ip := one(t, last.Created, enforce.KindIP, address)
		if len(last.Created) != 1 || len(last.Jobs) != 2 || last.Jobs[0].Target == last.Jobs[1].Target {
			t.Fatalf("want an IP restriction and one job per target: %+v", last)
		}
		targets := []string{}
		for _, job := range last.Jobs {
			if job.RestrictionID != ip.ID || job.Kind != enforce.JobAdd || !job.CreatedAt.Equal(k.clock.Now()) || !strings.HasPrefix(job.ID, "job_") {
				t.Fatalf("wrong job record: %+v", job)
			}
			targets = append(targets, job.Target)
		}
		slices.Sort(targets)
		if !slices.Equal(targets, []string{"waf-a", "waf-b"}) {
			t.Fatalf("job targets %v", targets)
		}
		stored := k.jobs()
		if len(stored) != 2 {
			t.Fatalf("store has %d jobs", len(stored))
		}
		for _, job := range stored {
			if !slices.ContainsFunc(last.Jobs, func(planned enforce.Job) bool { return sameJob(planned, job) }) {
				t.Fatalf("job in the store does not match the response: %+v", job)
			}
		}
	})
	t.Run("without targets", func(t *testing.T) {
		k := newKit(t, h, nil)
		last := k.burst(5, "", address, open())[4]
		one(t, last.Created, enforce.KindIP, address)
		if len(last.Jobs) != 0 || len(k.jobs()) != 0 {
			t.Fatalf("a job was scheduled without targets: %+v", last)
		}
	})
}

func validationCase(t *testing.T, h Harness) {
	k := newKit(t, h, nil)
	ctx := context.Background()
	guards := open("waf-a")
	long := strings.Repeat("a", enforce.MaxField+1)
	cases := []struct {
		name   string
		change func(event *enforce.Event)
	}{
		{"empty tenant", func(event *enforce.Event) { event.Tenant = "" }},
		{"empty environment", func(event *enforce.Event) { event.Environment = "" }},
		{"empty host", func(event *enforce.Event) { event.Host = "" }},
		{"empty method", func(event *enforce.Event) { event.Method = "" }},
		{"empty route", func(event *enforce.Event) { event.Route = "" }},
		{"empty family", func(event *enforce.Event) { event.Family = "" }},
		{"empty severity", func(event *enforce.Event) { event.Severity = "" }},
		{"empty event id", func(event *enforce.Event) { event.EventID = "" }},
		{"empty request id", func(event *enforce.Event) { event.RequestID = "" }},
		{"long session", func(event *enforce.Event) { event.Session = long }},
		{"long route", func(event *enforce.Event) { event.Route = long }},
		{"long request id", func(event *enforce.Event) { event.RequestID = long }},
		{"ip with line break", func(event *enforce.Event) { event.IP = address + "\n" }},
		{"route with null byte", func(event *enforce.Event) { event.Route = "/a\x00b" }},
		{"session with delete character", func(event *enforce.Event) { event.Session = "a\x7fb" }},
		{"event id with control character", func(event *enforce.Event) { event.EventID = "evt\u0085" }},
		{"origin with tab", func(event *enforce.Event) { event.Origin = "secu\trity" }},
	}
	for _, tc := range cases {
		event := k.event("visitor", address)
		clean := event
		tc.change(&event)
		verdict, err := k.engines[0].Observe(ctx, event, guards)
		if !errors.Is(err, enforce.ErrInvalid) || verdict.Counted || verdict.Excluded != "" {
			t.Fatalf("%s was accepted: %+v %v", tc.name, verdict, err)
		}
		k.wantCounts(k.scope(), "visitor", address, 0, 0)
		if again, err := k.engines[0].Observe(ctx, clean, enforce.Guards{}); err != nil || !again.Counted {
			t.Fatalf("valid event after %s was not counted: %+v %v", tc.name, again, err)
		}
		k = newKit(t, h, nil)
	}
	for _, target := range []string{"", "waf\n", long} {
		event := k.event("visitor", address)
		if _, err := k.engines[0].Observe(ctx, event, open(target)); !errors.Is(err, enforce.ErrInvalid) {
			t.Fatalf("invalid target %q was accepted: %v", target, err)
		}
		k.wantCounts(k.scope(), "visitor", address, 0, 0)
	}
	edge := k.event(strings.Repeat("s", enforce.MaxField), address)
	if verdict := k.counted(edge, guards); verdict.SessionCount != 1 {
		t.Fatalf("length at the limit was rejected: %+v", verdict)
	}
	odd := k.event("a|b%7C{c}/d e", address)
	odd.Route = "/a|b"
	if verdict := k.counted(odd, guards); verdict.SessionCount != 1 || verdict.IPCount != 1 {
		t.Fatalf("fields with special characters were counted incorrectly: %+v", verdict)
	}
	for _, session := range []string{"x|y", "x%7Cy", "x%257Cy"} {
		if verdict := k.counted(k.event(session, ""), guards); verdict.SessionCount != 1 {
			t.Fatalf("session %q containing a separator collided with another session: %+v", session, verdict)
		}
	}
	split := k.event("b", "")
	split.Route = "/r|a"
	k.counted(split, guards)
	shared := k.event("a|b", "")
	shared.Route = "/r"
	if verdict := k.counted(shared, guards); verdict.SessionCount != 1 {
		t.Fatalf("fields containing a separator collided: %+v", verdict)
	}
	bad := k.scope()
	bad.Host = ""
	if _, _, err := k.engines[0].Counts(ctx, bad, "visitor", address); !errors.Is(err, enforce.ErrInvalid) {
		t.Fatalf("counter was read with an invalid scope: %v", err)
	}
	if _, _, err := k.engines[0].Counts(ctx, k.scope(), "visi\rtor", address); !errors.Is(err, enforce.ErrInvalid) {
		t.Fatalf("counter was read with an invalid session: %v", err)
	}
	if _, err := k.engines[0].Active(ctx, "", k.environment); !errors.Is(err, enforce.ErrInvalid) {
		t.Fatalf("active restrictions were read with an empty tenant: %v", err)
	}
	if _, err := k.engines[0].Restrictions(ctx, k.tenant, "", 10); !errors.Is(err, enforce.ErrInvalid) {
		t.Fatalf("records were read with an empty environment: %v", err)
	}
	if _, err := k.engines[0].Jobs(ctx, k.tenant+"\n", k.environment, 10); !errors.Is(err, enforce.ErrInvalid) {
		t.Fatalf("jobs were read with an invalid tenant: %v", err)
	}
	if _, err := k.engines[0].Changes(ctx, "", ""); !errors.Is(err, enforce.ErrInvalid) {
		t.Fatalf("a subscription was established with an empty scope: %v", err)
	}
	if _, _, err := k.engines[0].Revoke(ctx, k.tenant, k.environment, "", "false positive", "oncall"); !errors.Is(err, enforce.ErrInvalid) {
		t.Fatalf("revoke with an empty ID was accepted: %v", err)
	}
	if _, _, err := k.engines[0].Revoke(ctx, k.tenant, k.environment, "rst_x", "rea\nson", "who"); !errors.Is(err, enforce.ErrInvalid) {
		t.Fatalf("revoke with an invalid reason was accepted: %v", err)
	}
	mixed := newKit(t, h, nil)
	slash := mixed.event("visitor", address)
	slash.Tenant, slash.Environment = mixed.tenant+"/x", mixed.environment
	mixed.counted(slash, guards)
	shifted := slash.Scope
	shifted.Tenant, shifted.Environment = mixed.tenant, "x/"+mixed.environment
	mixed.wantCounts(shifted, "visitor", address, 0, 0)
	mixed.wantCounts(slash.Scope, "visitor", address, 1, 1)
}
