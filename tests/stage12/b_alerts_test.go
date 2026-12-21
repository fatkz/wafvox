package stage12

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/internal/usagewire"
	hook "wafcore/tests/cmd/hooksim/sim"
	"wafcore/tests/kit"
)

type alertView struct {
	ID          string             `json:"id"`
	RuleID      string             `json:"rule_id"`
	Kind        string             `json:"kind"`
	State       string             `json:"state"`
	Key         string             `json:"key"`
	Numbers     map[string]float64 `json:"numbers"`
	Occurrences int64              `json:"occurrences"`
	MutedUntil  *string            `json:"muted_until"`
}

type ruleView struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

func alertsOf(t *testing.T, p *kit.Panel, kind string) []alertView {
	t.Helper()
	reply := p.Do("GET", p.Org("/alerts?kind="+kind), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("alert list: %d %s", reply.Status, reply.Body)
	}
	var out []alertView
	kit.JSON(t, reply, &out)
	return out
}

func ruleOf(t *testing.T, p *kit.Panel, kind string) ruleView {
	t.Helper()
	reply := p.Do("GET", p.Org("/alert-rules"), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("rule list: %d %s", reply.Status, reply.Body)
	}
	var rules []ruleView
	kit.JSON(t, reply, &rules)
	for _, rule := range rules {
		if rule.Kind == kind {
			return rule
		}
	}
	t.Fatalf("no default rule of kind %s: %s", kind, reply.Body)
	return ruleView{}
}

func receiver(t *testing.T, p *kit.Panel) string {
	t.Helper()
	kit.HookSimReset(t)
	created := p.Do("POST", p.Org("/alert-webhooks"), map[string]any{"url": kit.HookSimURL(t)})
	if created.Status != http.StatusCreated {
		t.Fatalf("webhook endpoint: %d %s", created.Status, created.Body)
	}
	var endpoint struct {
		ID     string `json:"id"`
		URL    string `json:"url"`
		Secret string `json:"secret"`
	}
	kit.JSON(t, created, &endpoint)
	if !strings.HasPrefix(endpoint.Secret, "whsec_") || !strings.HasSuffix(endpoint.URL, "/***") || strings.Contains(endpoint.URL, hook.PathHook+"?") || strings.HasSuffix(endpoint.URL, hook.PathHook) {
		t.Fatalf("the secret must be shown at creation and the path must be masked in views: %s", created.Body)
	}
	listed := p.Do("GET", p.Org("/alert-webhooks"), nil)
	if listed.Status != http.StatusOK || strings.Contains(string(listed.Body), endpoint.Secret) {
		t.Fatalf("the endpoint list reveals the secret again: %d", listed.Status)
	}
	kit.HookSimKnob(t, "secret", map[string]string{"secret": endpoint.Secret})
	return endpoint.ID
}

func deliveries(t *testing.T, kind, event string) []hook.Record {
	t.Helper()
	var out []hook.Record
	for _, record := range kit.HookSimState(t, 200).Deliveries {
		var body struct {
			Alert struct {
				Kind string `json:"kind"`
			} `json:"alert"`
		}
		if record.Event != "alert."+event || !record.Verified || json.Unmarshal([]byte(record.Body), &body) != nil || body.Alert.Kind != kind {
			continue
		}
		out = append(out, record)
	}
	return out
}

func awaitDeliveries(t *testing.T, kind, event string, want int, limit time.Duration) []hook.Record {
	t.Helper()
	deadline := time.Now().Add(limit)
	var last []hook.Record
	for time.Now().Before(deadline) {
		last = deliveries(t, kind, event)
		if len(last) >= want {
			return last
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("want %d %q deliveries about %s at the receiver, saw %d (%+v)", want, event, kind, len(last), kit.HookSimState(t, 0))
	return nil
}

func TestRefusalSeriesRaisesOneAlertWithOneSignedDeliveryInsideTheCoolDown(t *testing.T) {
	x := newTenant(t, "Alert One", "alert-"+strings.ToLower(kit.Token(6))+".example")
	receiver(t, x.panel)
	rule := ruleOf(t, x.panel, "refusal_series")
	if patched := x.panel.Do("PATCH", x.panel.Org("/alert-rules/"+rule.ID), map[string]any{"thresholds": map[string]float64{"count": 20}, "cooldown_seconds": 120}); patched.Status != http.StatusOK {
		t.Fatalf("rule change: %d %s", patched.Status, patched.Body)
	}
	epoch := newEpoch()
	at := time.Now().UTC().Add(-4 * time.Minute)
	if _, err := x.send(t, minuteRecord(epoch, 1, at, usagewire.Counts{Allowed: 10, BlockedSecurity: 30, Forwarded: 10})); err != nil {
		t.Fatal(err)
	}
	firing := awaitDeliveries(t, "refusal_series", "firing", 1, 30*time.Second)
	record := firing[0]
	if !record.Signed || !record.Verified || record.Outcome != hook.OutcomeAccepted || record.IdempotencyKey == "" || record.Method != http.MethodPost {
		t.Fatalf("the delivery must be signed with the endpoint secret and carry an idempotency key: %+v", record)
	}
	var body struct {
		Event string `json:"event"`
		Alert struct {
			ID      string             `json:"id"`
			Kind    string             `json:"kind"`
			State   string             `json:"state"`
			SiteID  string             `json:"site_id"`
			Numbers map[string]float64 `json:"numbers"`
		} `json:"alert"`
	}
	if err := json.Unmarshal([]byte(record.Body), &body); err != nil {
		t.Fatalf("delivery body: %v", err)
	}
	if body.Event != "firing" || body.Alert.Kind != "refusal_series" || body.Alert.State != "firing" || body.Alert.SiteID != x.site || body.Alert.Numbers["blocked_security"] != 30 {
		t.Fatalf("delivery content: %s", record.Body)
	}
	for _, private := range []string{x.panel.Email, "192.0.2.", "203.0.113.", "rev-1"} {
		if private != "" && strings.Contains(record.Body, private) {
			t.Fatalf("the delivery carries %q", private)
		}
	}
	if _, err := x.send(t, minuteRecord(epoch, 2, at.Add(time.Minute), usagewire.Counts{Allowed: 2, BlockedSecurity: 45, Forwarded: 2})); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	var open []alertView
	for time.Now().Before(deadline) {
		open = alertsOf(t, x.panel, "refusal_series")
		if len(open) == 1 && open[0].Numbers["blocked_security"] == 75 {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if len(open) != 1 || open[0].State != "open" || open[0].Numbers["blocked_security"] != 75 || open[0].Occurrences < 2 {
		t.Fatalf("repeated findings must merge into one alert: %+v", open)
	}
	time.Sleep(6 * time.Second)
	if again := deliveries(t, "refusal_series", "firing"); len(again) != 1 {
		t.Fatalf("a second notice was sent inside the cool-down: %d deliveries", len(again))
	}
	mails := 0
	for _, mail := range kit.Mailbox(t, x.panel.Email) {
		if strings.Contains(strings.ToLower(mail.Kind), "alert") {
			mails++
		}
	}
	if mails != 1 {
		t.Fatalf("the owner must receive exactly one alert mail in the local test mailbox, got %d", mails)
	}
	log := x.panel.Do("GET", x.panel.Org("/alert-deliveries?channel=webhook"), nil)
	var sent []struct {
		State    string `json:"state"`
		Attempts int    `json:"attempts"`
		Event    string `json:"event"`
	}
	kit.JSON(t, log, &sent)
	if log.Status != http.StatusOK || len(sent) != 1 || sent[0].State != "delivered" || sent[0].Attempts != 1 {
		t.Fatalf("delivery log: %d %s", log.Status, log.Body)
	}
}

func TestUsageGapAlertRecoversExactlyOnceAndMuteSilencesIt(t *testing.T) {
	x := newTenant(t, "Alert Two", "gap-"+strings.ToLower(kit.Token(6))+".example")
	receiver(t, x.panel)
	rule := ruleOf(t, x.panel, "usage_gap")
	if patched := x.panel.Do("PATCH", x.panel.Org("/alert-rules/"+rule.ID), map[string]any{"resolve_after": 1, "channels": []string{"webhook"}}); patched.Status != http.StatusOK {
		t.Fatalf("rule change: %d %s", patched.Status, patched.Body)
	}
	epoch := newEpoch()
	at := time.Now().UTC().Add(-6 * time.Minute)
	if _, err := x.send(t, minuteRecord(epoch, 1, at, usagewire.Counts{Allowed: 4, Forwarded: 4}), minuteRecord(epoch, 3, at.Add(2*time.Minute), usagewire.Counts{Allowed: 4, Forwarded: 4})); err != nil {
		t.Fatal(err)
	}
	awaitDeliveries(t, "usage_gap", "firing", 1, 30*time.Second)
	open := alertsOf(t, x.panel, "usage_gap")
	if len(open) != 1 || open[0].State != "open" || !strings.Contains(open[0].Key, x.agent.AgentID) {
		t.Fatalf("gap alert: %+v", open)
	}
	if _, err := x.send(t, minuteRecord(epoch, 2, at.Add(time.Minute), usagewire.Counts{Allowed: 1, Forwarded: 1})); err != nil {
		t.Fatal(err)
	}
	resolved := awaitDeliveries(t, "usage_gap", "resolved", 1, 30*time.Second)
	if !resolved[0].Verified {
		t.Fatalf("the recovery notice must be signed too: %+v", resolved[0])
	}
	time.Sleep(6 * time.Second)
	if firing, recovered := deliveries(t, "usage_gap", "firing"), deliveries(t, "usage_gap", "resolved"); len(firing) != 1 || len(recovered) != 1 {
		t.Fatalf("want one firing and one recovery notice, saw %d and %d", len(firing), len(recovered))
	}
	if after := alertsOf(t, x.panel, "usage_gap"); len(after) != 1 || after[0].State != "recovered" {
		t.Fatalf("the alert must be resolved: %+v", after)
	}
	second := newEpoch()
	if _, err := x.send(t, minuteRecord(second, 1, at, usagewire.Counts{Allowed: 2, Forwarded: 2}), minuteRecord(second, 4, at.Add(3*time.Minute), usagewire.Counts{Allowed: 2, Forwarded: 2})); err != nil {
		t.Fatal(err)
	}
	awaitDeliveries(t, "usage_gap", "firing", 2, 30*time.Second)
	var fresh alertView
	listed := alertsOf(t, x.panel, "usage_gap")
	for _, alert := range listed {
		if alert.State == "open" {
			fresh = alert
		}
	}
	if fresh.ID == "" || fresh.ID == open[0].ID || len(listed) != 2 {
		t.Fatalf("a gap that appears after a recovery must be a new alert: %+v", listed)
	}
	analyst := x.panel.Invite("security_analyst")
	if denied := analyst.Do("POST", x.panel.Org("/alerts/"+fresh.ID+"/mute"), map[string]any{"minutes": 30}); denied.Status != http.StatusForbidden {
		t.Fatalf("an analyst muted an alert: %d %s", denied.Status, denied.Body)
	}
	if muted := x.panel.Do("POST", x.panel.Org("/alerts/"+fresh.ID+"/mute"), map[string]any{"minutes": 30, "reason": "maintenance window"}); muted.Status != http.StatusOK {
		t.Fatalf("mute: %d %s", muted.Status, muted.Body)
	}
	if _, err := x.send(t, minuteRecord(second, 2, at.Add(time.Minute), usagewire.Counts{Allowed: 1, Forwarded: 1}), minuteRecord(second, 3, at.Add(2*time.Minute), usagewire.Counts{Allowed: 1, Forwarded: 1})); err != nil {
		t.Fatal(err)
	}
	time.Sleep(8 * time.Second)
	if recovered := deliveries(t, "usage_gap", "resolved"); len(recovered) != 1 {
		t.Fatalf("a muted alert must not send a recovery notice: %d recovery deliveries", len(recovered))
	}
}

func TestSlowReceiverOfOneOrganisationDoesNotDelayAnother(t *testing.T) {
	slow := newTenant(t, "Slow Receiver", "slow-"+strings.ToLower(kit.Token(6))+".example")
	fast := newTenant(t, "Fast Receiver", "fast-"+strings.ToLower(kit.Token(6))+".example")
	receiver(t, fast.panel)
	stalled := slow.panel.Do("POST", slow.panel.Org("/alert-webhooks"), map[string]any{"url": kit.HookSimURL(t)})
	if stalled.Status != http.StatusCreated {
		t.Fatalf("endpoint: %d %s", stalled.Status, stalled.Body)
	}
	for _, x := range []*tenant{slow, fast} {
		rule := ruleOf(t, x.panel, "usage_gap")
		if patched := x.panel.Do("PATCH", x.panel.Org("/alert-rules/"+rule.ID), map[string]any{"channels": []string{"webhook"}}); patched.Status != http.StatusOK {
			t.Fatalf("rule change: %d %s", patched.Status, patched.Body)
		}
	}
	kit.HookSimKnob(t, "delay", map[string]any{"milliseconds": 20000, "count": 1})
	at := time.Now().UTC().Add(-6 * time.Minute)
	gap := func(x *tenant) {
		epoch := newEpoch()
		if _, err := x.send(t, minuteRecord(epoch, 1, at, usagewire.Counts{Allowed: 1, Forwarded: 1}), minuteRecord(epoch, 3, at.Add(2*time.Minute), usagewire.Counts{Allowed: 1, Forwarded: 1})); err != nil {
			t.Fatal(err)
		}
	}
	gap(slow)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && kit.HookSimState(t, 0).Received == 0 {
		time.Sleep(200 * time.Millisecond)
	}
	if kit.HookSimState(t, 0).Received == 0 {
		t.Fatal("setup: the stalled delivery did not start")
	}
	started := time.Now()
	gap(fast)
	deadline = time.Now().Add(15 * time.Second)
	delivered := false
	for time.Now().Before(deadline) && !delivered {
		log := fast.panel.Do("GET", fast.panel.Org("/alert-deliveries?channel=webhook&state=delivered"), nil)
		var items []json.RawMessage
		if log.Status == http.StatusOK {
			kit.JSON(t, log, &items)
		}
		delivered = len(items) >= 1
		if !delivered {
			time.Sleep(200 * time.Millisecond)
		}
	}
	took := time.Since(started)
	if !delivered {
		t.Fatalf("the other organisation's alert was not delivered within %s while one receiver stalled", took)
	}
	t.Logf("measured: alert of the unaffected organisation delivered %s after its cause while another organisation's receiver stalled for 20 s", took.Round(10*time.Millisecond))
	pending := slow.panel.Do("GET", slow.panel.Org("/alert-deliveries?channel=webhook"), nil)
	if pending.Status != http.StatusOK || strings.Contains(string(pending.Body), `"state":"delivered"`) {
		t.Fatalf("the stalled delivery must not be reported as delivered: %s", pending.Body)
	}
}
