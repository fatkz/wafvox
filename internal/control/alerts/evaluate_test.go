package alerts

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/control/core"
)

func TestRepeatedFindingsAreMergedIntoOneAlert(t *testing.T) {
	h := newHarness(t)
	h.feed.set(orgA, refusal("checkout", 60))
	h.tick()
	first := h.only(orgA)
	if first.State != ViewOpen || first.Occurrences != 1 || first.Numbers["blocked_security"] != 60 || first.Kind != KindRefusalSeries || first.Severity != SeverityCritical {
		t.Fatalf("first appearance should open one alert: %+v", first)
	}
	if first.Key != "refusal_series:checkout" || first.SiteID == nil || *first.SiteID != siteA || first.Codes["reason"] != "POLICY_BLOCK" || first.RuleID != h.rule(orgA, KindRefusalSeries).ID {
		t.Fatalf("alert should carry the key, the site, the codes and its rule: %+v", first)
	}
	h.feed.set(orgA, refusal("checkout", 75))
	h.tick()
	h.feed.set(orgA, refusal("checkout", 90))
	h.tick()
	merged := h.only(orgA)
	if merged.ID != first.ID || merged.Occurrences != 3 || merged.Numbers["blocked_security"] != 90 || merged.OpenedAt != first.OpenedAt {
		t.Fatalf("repeated evaluations should update the same alert: %+v", merged)
	}
	if merged.LastSeenAt != base.Add(3*interval).Format(time.RFC3339) || merged.FirstSeenAt != base.Add(interval).Format(time.RFC3339) {
		t.Fatalf("first and last sighting should span the evaluations: %+v", merged)
	}
	if sent := h.notices(orgA, EventFiring); sent != 1 {
		t.Fatalf("three evaluations of one key should send one notice, got %d", sent)
	}
	if got := len(h.mails(ownerA)); got != 1 {
		t.Fatalf("the owner should hold one message, got %d", got)
	}
	stats := h.svc.Stats()
	if stats.AlertsOpened != 1 || stats.AlertsMerged != 2 || stats.Notices != 1 {
		t.Fatalf("counters should show one opened alert and two merges: %+v", stats)
	}
}

func TestThresholdDecidesWhetherAFindingBecomesAnAlert(t *testing.T) {
	h := newHarness(t)
	h.feed.set(orgA, refusal("checkout", 49))
	h.tick()
	if found := h.alerts(orgA); len(found) != 0 {
		t.Fatalf("49 refusals stay below the default of 50, got %+v", found)
	}
	h.feed.set(orgA, refusal("checkout", 50))
	h.tick()
	h.only(orgA)
	h.patch(orgA, KindRefusalSeries, RulePatch{Thresholds: map[string]float64{"count": 200}, ResolveAfter: ptr(1)})
	h.tick()
	if state := h.only(orgA).State; state != ViewRecovered {
		t.Fatalf("after the threshold was raised above the number the alert should recover, got %s", state)
	}
	spend := Finding{Key: "spend_cap:ai", Kind: KindSpendCap, Numbers: map[string]float64{"percent": 85}}
	h.feed.set(orgA, spend)
	h.tick()
	open := []AlertView{}
	for _, alert := range h.alerts(orgA) {
		if alert.Kind == KindSpendCap {
			open = append(open, alert)
		}
	}
	if len(open) != 1 || open[0].Severity != SeverityWarning {
		t.Fatalf("85 percent should match the 80 percent rule only: %+v", open)
	}
	spend.Numbers = map[string]float64{"percent": 100}
	h.feed.set(orgA, spend)
	h.tick()
	severities := map[string]int{}
	for _, alert := range h.alerts(orgA) {
		if alert.Kind == KindSpendCap {
			severities[alert.Severity]++
		}
	}
	if severities[SeverityWarning] != 1 || severities[SeverityCritical] != 1 {
		t.Fatalf("100 percent should match both spending rules: %v", severities)
	}
	plain := Finding{Key: "restriction_stuck:block-7", Kind: KindRestrictionStuck}
	h.feed.set(orgB, plain)
	h.tick()
	if got := h.only(orgB); got.Kind != KindRestrictionStuck || got.SiteID != nil || got.AgentID != nil {
		t.Fatalf("a kind without thresholds should alert on every finding: %+v", got)
	}
}

func TestNothingNewIsSentInsideTheCoolDown(t *testing.T) {
	h := newHarness(t)
	h.patch(orgA, KindRefusalSeries, RulePatch{CooldownSeconds: ptr(900)})
	h.feed.set(orgA, refusal("checkout", 60))
	h.tick()
	h.ticks(14)
	if sent := h.notices(orgA, EventFiring); sent != 1 {
		t.Fatalf("fifteen evaluations inside the cool-down should send one notice, got %d", sent)
	}
	if got := h.only(orgA).Occurrences; got != 15 {
		t.Fatalf("every evaluation should still be counted, got %d", got)
	}
	h.tick()
	if sent := h.notices(orgA, EventFiring); sent != 2 {
		t.Fatalf("once the cool-down has passed a still firing alert should send one reminder, got %d", sent)
	}
	h.ticks(14)
	if sent := h.notices(orgA, EventFiring); sent != 2 {
		t.Fatalf("the reminder starts a new cool-down, got %d notices", sent)
	}
	sequences := []int{}
	for _, item := range h.deliveries(orgA, DeliveryQuery{Channel: ChannelEmail}) {
		sequences = append(sequences, item.Sequence)
	}
	if len(sequences) != 2 || sequences[0] != 2 || sequences[1] != 1 {
		t.Fatalf("notices of one alert should be numbered 1 and 2, newest first: %v", sequences)
	}
}

func TestMutedAlertSendsNothingUntilTheMuteEnds(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.patch(orgA, KindRefusalSeries, RulePatch{CooldownSeconds: ptr(600)})
	h.feed.set(orgA, refusal("checkout", 60))
	h.tick()
	alert := h.only(orgA)
	refused := []struct {
		name string
		in   MuteInput
		code string
	}{
		{"no end", MuteInput{}, "MUTE_INVALID"},
		{"two ends", MuteInput{Minutes: ptr(10), Until: ptr(base.Add(time.Hour).Format(time.RFC3339))}, "MUTE_INVALID"},
		{"zero minutes", MuteInput{Minutes: ptr(0)}, "MUTE_INVALID"},
		{"too long", MuteInput{Minutes: ptr(MaxMuteMinutes + 1)}, "MUTE_INVALID"},
		{"end in the past", MuteInput{Until: ptr(base.Add(-time.Hour).Format(time.RFC3339))}, "MUTE_INVALID"},
		{"end that is not a time", MuteInput{Until: ptr("tomorrow")}, "MUTE_INVALID"},
		{"reason too long", MuteInput{Minutes: ptr(10), Reason: ptr(strings.Repeat("r", MaxReasonLength+1))}, "MUTE_REASON_INVALID"},
		{"reason with a control character", MuteInput{Minutes: ptr(10), Reason: ptr("line\nbreak")}, "MUTE_REASON_INVALID"},
	}
	for _, tc := range refused {
		_, err := h.svc.Mute(ctx, owner(orgA), alert.ID, tc.in)
		if err == nil || CodeOf(err) != tc.code {
			t.Fatalf("%s: mute should be refused with %s, got %v", tc.name, tc.code, err)
		}
	}
	_, err := h.svc.Mute(ctx, member(orgA, core.RoleAnalyst), alert.ID, MuteInput{Minutes: ptr(120)})
	wantCode(t, err, "PERMISSION_DENIED")
	muted, err := h.svc.Mute(ctx, owner(orgA), alert.ID, MuteInput{Minutes: ptr(120), Reason: ptr("planned maintenance of the shop")})
	if err != nil {
		t.Fatalf("mute should be accepted: %v", err)
	}
	until := h.clock.Now().Add(120 * time.Minute).Format(time.RFC3339)
	if muted.State != ViewMuted || muted.MutedUntil == nil || *muted.MutedUntil != until || muted.MuteReason != "planned maintenance of the shop" {
		t.Fatalf("muted alert should show its end and its reason: %+v", muted)
	}
	h.ticks(60)
	if sent := h.notices(orgA, EventFiring); sent != 1 {
		t.Fatalf("a muted alert must not send reminders, got %d notices", sent)
	}
	if got := h.only(orgA); got.State != ViewMuted || got.Occurrences != 61 {
		t.Fatalf("a muted alert keeps being evaluated: %+v", got)
	}
	h.ticks(60)
	if got := h.only(orgA); got.State != ViewOpen {
		t.Fatalf("after the end of the mute the alert should be open again: %+v", got)
	}
	if sent := h.notices(orgA, EventFiring); sent != 2 {
		t.Fatalf("after the end of the mute one reminder should be sent, got %d notices", sent)
	}
	again, err := h.svc.Mute(ctx, owner(orgA), alert.ID, MuteInput{Until: ptr(h.clock.Now().Add(6 * time.Hour).Format(time.RFC3339))})
	if err != nil || again.State != ViewMuted {
		t.Fatalf("mute with an end time should be accepted: %+v %v", again, err)
	}
	_, err = h.svc.Unmute(ctx, member(orgA, core.RoleAnalyst), alert.ID)
	wantCode(t, err, "PERMISSION_DENIED")
	lifted, err := h.svc.Unmute(ctx, member(orgA, core.RoleAdmin), alert.ID)
	if err != nil || lifted.State != ViewOpen || lifted.MutedUntil != nil || lifted.MuteReason != "" {
		t.Fatalf("unmute should reopen the alert: %+v %v", lifted, err)
	}
	h.ticks(11)
	if sent := h.notices(orgA, EventFiring); sent != 3 {
		t.Fatalf("an unmuted alert follows the cool-down again, got %d notices", sent)
	}
	if _, err := h.svc.Mute(ctx, owner(orgA), alert.ID, MuteInput{Minutes: ptr(600)}); err != nil {
		t.Fatal(err)
	}
	h.feed.set(orgA)
	h.ticks(5)
	closed := h.only(orgA)
	if closed.State != ViewRecovered || closed.RecoveredAt == nil {
		t.Fatalf("a muted alert should still recover: %+v", closed)
	}
	if sent := h.notices(orgA, EventResolved); sent != 0 {
		t.Fatalf("recovery during a mute must not send a notice, got %d", sent)
	}
	_, err = h.svc.Mute(ctx, owner(orgA), alert.ID, MuteInput{Minutes: ptr(5)})
	wantCode(t, err, "ALERT_NOT_FIRING")
	_, err = h.svc.Mute(ctx, owner(orgA), "alt_0000000000000000000000000Z", MuteInput{Minutes: ptr(5)})
	wantCode(t, err, "ALERT_UNKNOWN")
	actions := []string{}
	for _, record := range h.store.AuditTrail(orgA) {
		if record.TargetID == alert.ID {
			actions = append(actions, record.Action)
			if record.TargetType != "alert" {
				t.Fatalf("audit record should name the alert as its target: %+v", record)
			}
		}
	}
	if strings.Join(actions, ",") != "alert.mute,alert.mute,alert.unmute,alert.mute" {
		t.Fatalf("every mute and unmute should be audited: %v", actions)
	}
	first := h.store.AuditTrail(orgA)
	found := false
	for _, record := range first {
		if record.Action == "alert.mute" && record.Reason == "planned maintenance of the shop" && record.Summary["until"] == until {
			found = true
		}
	}
	if !found {
		t.Fatal("the audit record of a mute should carry the reason and the end")
	}
}

func TestExactlyOneRecoveryNoticeIsSent(t *testing.T) {
	h := newHarness(t, receivers(1))
	h.endpoint(orgA, h.rcv[0])
	h.patch(orgA, KindRefusalSeries, RulePatch{ResolveAfter: ptr(3)})
	h.feed.set(orgA, refusal("checkout", 60))
	h.tick()
	h.feed.set(orgA)
	h.ticks(2)
	if got := h.only(orgA); got.State != ViewOpen || got.RecoveredAt != nil {
		t.Fatalf("two evaluations without the key are fewer than the configured three: %+v", got)
	}
	if sent := h.notices(orgA, EventResolved); sent != 0 {
		t.Fatalf("no recovery notice before the alert resolved, got %d", sent)
	}
	h.tick()
	resolved := h.only(orgA)
	if resolved.State != ViewRecovered || resolved.RecoveredAt == nil || *resolved.RecoveredAt != h.clock.Now().Format(time.RFC3339) || resolved.Resolution != ResolutionRecovered {
		t.Fatalf("the third evaluation without the key should resolve the alert: %+v", resolved)
	}
	h.drain()
	h.ticks(30)
	h.drain()
	if sent := h.notices(orgA, EventResolved); sent != 1 {
		t.Fatalf("exactly one recovery notice was expected, got %d", sent)
	}
	if got := len(h.mails(ownerA)); got != 2 {
		t.Fatalf("the owner should hold one firing and one recovery message, got %d", got)
	}
	events := []string{}
	for _, record := range h.rcv[0].accepted() {
		events = append(events, record.Event)
	}
	if strings.Join(events, ",") != "alert.firing,alert.resolved" {
		t.Fatalf("the receiver should see one firing and one recovery delivery, got %v", events)
	}
	if stats := h.svc.Stats(); stats.AlertsResolved != 1 {
		t.Fatalf("one resolved alert should be counted: %+v", stats)
	}
}

func TestKeyThatReappearsAfterResolutionIsANewAlert(t *testing.T) {
	h := newHarness(t)
	h.patch(orgA, KindRefusalSeries, RulePatch{ResolveAfter: ptr(2)})
	h.feed.set(orgA, refusal("checkout", 60))
	h.tick()
	first := h.only(orgA)
	h.feed.set(orgA)
	h.tick()
	h.feed.set(orgA, refusal("checkout", 70))
	h.tick()
	if same := h.only(orgA); same.ID != first.ID || same.State != ViewOpen || same.Occurrences != 2 {
		t.Fatalf("one missed evaluation inside the recovery count keeps the same alert: %+v", same)
	}
	h.feed.set(orgA)
	h.ticks(2)
	h.feed.set(orgA, refusal("checkout", 80))
	h.tick()
	found := h.alerts(orgA)
	if len(found) != 2 {
		t.Fatalf("a key that returns after resolution should open a second alert, got %d", len(found))
	}
	fresh, old := found[0], found[1]
	if fresh.ID == first.ID || fresh.State != ViewOpen || fresh.Occurrences != 1 || fresh.Numbers["blocked_security"] != 80 || fresh.Key != first.Key {
		t.Fatalf("the new alert should start from one occurrence: %+v", fresh)
	}
	if old.ID != first.ID || old.State != ViewRecovered || old.Occurrences != 2 {
		t.Fatalf("the resolved alert should stay as it was: %+v", old)
	}
	if firing, recovered := h.notices(orgA, EventFiring), h.notices(orgA, EventResolved); firing != 2 || recovered != 1 {
		t.Fatalf("two firing notices and one recovery notice were expected, got %d and %d", firing, recovered)
	}
}

func TestTwoConcurrentEvaluatorsSendOnce(t *testing.T) {
	h := newHarness(t, receivers(1))
	second := newHarness(t, func(s *setup) {
		s.store, s.clock = h.store, h.clock
		s.deps = func(d *Deps) { d.Allow, d.RootCAs, d.Feeds = h.deps.Allow, h.deps.RootCAs, h.deps.Feeds }
	})
	h.endpoint(orgA, h.rcv[0])
	h.patch(orgA, KindRefusalSeries, RulePatch{CooldownSeconds: ptr(300), ResolveAfter: ptr(1)})
	const rounds = 30
	keys := []Finding{refusal("checkout", 60), refusal("login", 70), refusal("search", 80)}
	run := func(work func(svc *Service)) {
		var group sync.WaitGroup
		for _, svc := range []*Service{h.svc, second.svc, h.svc, second.svc} {
			group.Add(1)
			go func(svc *Service) {
				defer group.Done()
				work(svc)
			}(svc)
		}
		group.Wait()
	}
	for round := 0; round < rounds; round++ {
		h.feed.set(orgA, keys...)
		h.clock.Advance(interval)
		run(func(svc *Service) {
			if _, err := svc.EvaluateDue(context.Background()); err != nil {
				t.Errorf("evaluation failed: %v", err)
			}
			for {
				found, err := svc.DeliverNext(context.Background())
				if err != nil {
					t.Errorf("delivery failed: %v", err)
				}
				if !found {
					return
				}
			}
		})
	}
	h.feed.set(orgA)
	h.clock.Advance(interval)
	run(func(svc *Service) {
		svc.EvaluateDue(context.Background())
	})
	h.drain()
	found := h.alerts(orgA)
	if len(found) != len(keys) {
		t.Fatalf("each key should have exactly one alert, got %d", len(found))
	}
	for _, alert := range found {
		if alert.Occurrences != rounds || alert.State != ViewRecovered {
			t.Fatalf("each evaluation slot should be applied once, alert %s counts %d of %d (%s)", alert.Key, alert.Occurrences, rounds, alert.State)
		}
	}
	firing := len(keys) * (1 + (rounds-1)*60/300)
	if sent := h.notices(orgA, EventFiring); sent != firing {
		t.Fatalf("%d firing notices were expected from one evaluator's worth of work, got %d", firing, sent)
	}
	if sent := h.notices(orgA, EventResolved); sent != len(keys) {
		t.Fatalf("%d recovery notices were expected, got %d", len(keys), sent)
	}
	state := h.rcv[0].state()
	if state.Accepted != firing+len(keys) || state.Duplicates != 0 || state.Rejected != 0 {
		t.Fatalf("the receiver should see every delivery once: accepted %d of %d, duplicates %d, rejected %d", state.Accepted, firing+len(keys), state.Duplicates, state.Rejected)
	}
	if got := len(h.mails(ownerA)); got != firing+len(keys) {
		t.Fatalf("the owner should hold %d messages, got %d", firing+len(keys), got)
	}
	lost := h.svc.Stats().SlotsLost + second.svc.Stats().SlotsLost
	applied := h.svc.Stats().Evaluations + second.svc.Stats().Evaluations
	if applied != 2*(rounds+1) || lost == 0 {
		t.Fatalf("each slot should be applied once per organisation and the other attempts should lose it: applied %d lost %d", applied, lost)
	}
}

func TestSourceFailureDoesNotResolveAlerts(t *testing.T) {
	h := newHarness(t)
	h.patch(orgA, KindRefusalSeries, RulePatch{ResolveAfter: ptr(1)})
	h.fleet.Set(orgA, AgentRecord{AgentID: agentOne, SiteID: siteA, EnrolledAt: base.Add(-48 * time.Hour), LastSeen: base.Add(-30 * time.Minute), CertificateNotAfter: base.Add(300 * 24 * time.Hour)})
	h.feed.set(orgA, refusal("checkout", 60))
	h.tick()
	if got := len(h.alerts(orgA)); got != 2 {
		t.Fatalf("one refusal alert and one silent agent alert were expected, got %d", got)
	}
	h.feed.fail(orgA, errors.New("ledger is not reachable"))
	h.ticks(5)
	for _, alert := range h.alerts(orgA) {
		if alert.State != ViewOpen {
			t.Fatalf("an alert must not recover because its source failed: %+v", alert)
		}
		if alert.Kind == KindAgentSilent && alert.Occurrences != 6 {
			t.Fatalf("a working source should keep being evaluated while another fails: %+v", alert)
		}
		if alert.Kind == KindRefusalSeries && alert.Occurrences != 1 {
			t.Fatalf("an alert of the failed source should be left untouched: %+v", alert)
		}
	}
	if stats := h.svc.Stats(); stats.SourceErrors != 5 {
		t.Fatalf("five source failures should be counted: %+v", stats)
	}
	if strings.Contains(h.logs.String(), "ledger is not reachable") {
		t.Fatal("the text of a source failure must not be written to the log")
	}
	h.feed.fail(orgA, nil)
	h.feed.set(orgA)
	h.tick()
	for _, alert := range h.alerts(orgA) {
		if alert.Kind == KindRefusalSeries && alert.State != ViewRecovered {
			t.Fatalf("once the source answers again the missing key should resolve: %+v", alert)
		}
	}
}

func TestDisabledRuleClosesItsAlertsWithoutANotice(t *testing.T) {
	h := newHarness(t)
	h.feed.set(orgA, refusal("checkout", 60))
	h.tick()
	h.patch(orgA, KindRefusalSeries, RulePatch{Enabled: ptr(false)})
	h.tick()
	closed := h.only(orgA)
	if closed.State != ViewRecovered || closed.Resolution != ResolutionRuleDisabled {
		t.Fatalf("alerts of a disabled rule should be closed with that reason: %+v", closed)
	}
	if sent := h.notices(orgA, EventResolved); sent != 0 {
		t.Fatalf("closing by disabling the rule is not a recovery, got %d notices", sent)
	}
	h.ticks(3)
	if got := len(h.alerts(orgA)); got != 1 {
		t.Fatalf("a disabled rule must not open alerts, got %d", got)
	}
	h.patch(orgA, KindRefusalSeries, RulePatch{Enabled: ptr(true)})
	h.tick()
	if got := len(h.alerts(orgA)); got != 2 {
		t.Fatalf("an enabled rule should alert again, got %d alerts", got)
	}
}

func TestFindingsThatAreNotCodesAreRejected(t *testing.T) {
	h := newHarness(t)
	valid := refusal("checkout", 60)
	mutate := func(change func(*Finding)) Finding {
		copied := refusal("other", 60)
		copied.Codes = map[string]string{"reason": "POLICY_BLOCK"}
		change(&copied)
		return copied
	}
	bad := []Finding{
		mutate(func(f *Finding) { f.Key = "" }),
		mutate(func(f *Finding) { f.Key = "refusal series with spaces" }),
		mutate(func(f *Finding) { f.Key = "client:203.0.113.9" }),
		mutate(func(f *Finding) { f.Key = "client:2001:db8::1" }),
		mutate(func(f *Finding) { f.Key = "block/198.51.100.0/24" }),
		mutate(func(f *Finding) { f.Key = "limits/client/203.0.113.9" }),
		mutate(func(f *Finding) { f.Key = strings.Repeat("k", 161) }),
		mutate(func(f *Finding) { f.Kind = "invoice_overdue" }),
		mutate(func(f *Finding) { f.Kind = KindAgentSilent }),
		mutate(func(f *Finding) { f.SiteID = "shop.example.com" }),
		mutate(func(f *Finding) { f.AgentID = "agent one" }),
		mutate(func(f *Finding) { f.Codes = map[string]string{"note": "the customer said this is wrong"} }),
		mutate(func(f *Finding) { f.Codes = map[string]string{"client": "198.51.100.4"} }),
		mutate(func(f *Finding) { f.Codes = map[string]string{"contact": "person@example.com"} }),
		mutate(func(f *Finding) { f.Codes = map[string]string{"Reason Text": "X"} }),
		mutate(func(f *Finding) { f.Numbers = map[string]float64{"Refusals Count": 60} }),
		mutate(func(f *Finding) {
			f.Numbers = map[string]float64{}
			for index := 0; index <= MaxNumbers; index++ {
				f.Numbers["n"+string(rune('a'+index))] = 1
			}
		}),
	}
	h.feed.set(orgA, append(bad, valid)...)
	h.tick()
	if got := h.only(orgA); got.Key != valid.Key {
		t.Fatalf("only the well-formed finding should become an alert: %+v", got)
	}
	if stats := h.svc.Stats(); stats.FindingsRejected != int64(len(bad)) {
		t.Fatalf("%d rejected findings should be counted, got %d", len(bad), stats.FindingsRejected)
	}
}

func TestOpenAlertsAreBoundedPerOrganisation(t *testing.T) {
	h := newHarness(t, limited(func(l *Limits) { l.OpenAlerts = 3 }))
	h.feed.set(orgA, refusal("a", 60), refusal("b", 60), refusal("c", 60), refusal("d", 60), refusal("e", 60))
	h.feed.set(orgB, refusal("a", 60))
	h.tick()
	if got := len(h.alerts(orgA)); got != 3 {
		t.Fatalf("at most three open alerts were configured, got %d", got)
	}
	if got := len(h.alerts(orgB)); got != 1 {
		t.Fatalf("the bound of one organisation must not affect another, got %d", got)
	}
	if stats := h.svc.Stats(); stats.AlertsSuppressed != 2 {
		t.Fatalf("two suppressed alerts should be counted: %+v", stats)
	}
}

func TestRunEvaluatesOnItsTickerUntilCancelled(t *testing.T) {
	h := newHarness(t)
	h.feed.set(orgA, refusal("checkout", 60))
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { finished <- h.svc.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if found, err := h.svc.Alerts(context.Background(), owner(orgA), AlertQuery{}); err == nil && len(found) == 1 && found[0].Occurrences >= 3 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("the loop should end cleanly when cancelled: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the loop did not stop")
	}
	if got := h.only(orgA); got.Occurrences < 3 {
		t.Fatalf("the loop should evaluate once per interval of the injected clock, got %d evaluations", got.Occurrences)
	}
	elapsed := h.clock.Now().Sub(base)
	if got := h.only(orgA).Occurrences; got > int64(elapsed/interval)+1 {
		t.Fatalf("no interval may be evaluated twice: %d evaluations in %s", got, elapsed)
	}
}

func TestFindingsOfTheLedgerAreAccepted(t *testing.T) {
	h := newHarness(t)
	h.feed.set(orgA,
		Finding{Key: "traffic_surge:" + siteA, Kind: KindTrafficSurge, SiteID: siteA, Numbers: map[string]float64{"window_requests": 9000, "baseline_requests": 1000, "ratio_percent": 250, "factor_percent": 200}},
		Finding{Key: "traffic_surge:" + siteB, Kind: KindTrafficSurge, SiteID: siteB, Numbers: map[string]float64{"window_requests": 9000, "baseline_requests": 1000, "ratio_percent": 900, "factor_percent": 200}},
		Finding{Key: "events_dropped:" + siteA, Kind: KindEventsDropped, SiteID: siteA, Numbers: map[string]float64{"dropped_events": 100, "threshold": 100, "window_minutes": 15}},
		Finding{Key: "usage_gap:" + agentOne + ":e1", Kind: KindUsageGap, SiteID: siteA, AgentID: agentOne, Numbers: map[string]float64{"gaps": 2, "missing": 7, "repairable": 1, "bound_minutes": 15}},
		Finding{Key: "usage_conflict:" + agentOne + ":e1", Kind: KindUsageConflict, SiteID: siteA, AgentID: agentOne, Numbers: map[string]float64{"records": 1, "attempts": 3}},
		Finding{Key: "usage_storage_full:" + orgA, Kind: KindUsageStorage},
		Finding{Key: "usage_epoch_change:" + agentOne, Kind: KindUsageEpoch, AgentID: agentOne},
	)
	h.tick()
	got := map[string]string{}
	for _, alert := range h.alerts(orgA) {
		got[alert.Key] = alert.Severity
	}
	want := map[string]string{
		"traffic_surge:" + siteB:  SeverityWarning,
		"events_dropped:" + siteA: SeverityWarning, "usage_gap:" + agentOne + ":e1": SeverityWarning, "usage_conflict:" + agentOne + ":e1": SeverityCritical,
		"usage_storage_full:" + orgA: SeverityCritical, "usage_epoch_change:" + agentOne: SeverityInfo,
	}
	if len(got) != len(want) {
		t.Fatalf("findings in the form the usage ledger produces should match the default rules: %v", got)
	}
	for key, severity := range want {
		if got[key] != severity {
			t.Fatalf("%s should alert with the severity of its rule (%s), got %q", key, severity, got[key])
		}
	}
	if stats := h.svc.Stats(); stats.FindingsRejected != 0 {
		t.Fatalf("none of these findings may be rejected: %+v", stats)
	}
}
