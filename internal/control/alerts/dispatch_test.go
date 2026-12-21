package alerts

import (
	"context"
	"testing"
	"time"
)

func waitFor(t *testing.T, limit time.Duration, done func() bool) (time.Duration, bool) {
	t.Helper()
	began := time.Now()
	for time.Since(began) < limit {
		if done() {
			return time.Since(began), true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return time.Since(began), done()
}

func TestSlowReceiverDoesNotDelayAnotherOrganisationOrChannel(t *testing.T) {
	const stall, timeout = 3 * time.Second, 700 * time.Millisecond
	h := newHarness(t, receivers(3), limited(func(l *Limits) { l.AttemptTimeout = timeout }))
	slow := h.endpoint(orgA, h.rcv[0])
	quick := h.endpoint(orgA, h.rcv[1])
	h.endpoint(orgB, h.rcv[2])
	if err := h.rcv[0].sim.Delay(int(stall/time.Millisecond), 1000); err != nil {
		t.Fatal(err)
	}
	h.feed.set(orgA, refusal("a", 60), refusal("b", 60), refusal("c", 60))
	h.feed.set(orgB, refusal("a", 60), refusal("b", 60), refusal("c", 60))
	h.tick()
	if got := len(h.mails(ownerA)); got != 3 {
		t.Fatalf("messages of the organisation with the slow receiver should be written with the evaluation itself, got %d", got)
	}
	began := time.Now()
	if started := h.svc.Pump(context.Background()); started < 2 {
		t.Fatalf("deliveries of both organisations should start at once, got %d workers", started)
	}
	var otherOrg, sameOrg time.Duration
	_, reached := waitFor(t, 5*time.Second, func() bool {
		if otherOrg == 0 && h.rcv[2].state().Accepted == 3 {
			otherOrg = time.Since(began)
		}
		if sameOrg == 0 && h.rcv[1].state().Accepted == 3 {
			sameOrg = time.Since(began)
		}
		return otherOrg > 0 && sameOrg > 0
	})
	if !reached {
		t.Fatalf("the prompt receivers did not get their deliveries: other organisation after %s, other endpoint after %s", otherOrg, sameOrg)
	}
	stalled := h.rcv[0].state()
	if stalled.Accepted != 0 || time.Since(began) >= timeout {
		t.Fatalf("the comparison is only valid while the slow receiver is still holding its first request: accepted %d after %s", stalled.Accepted, time.Since(began))
	}
	if otherOrg > 500*time.Millisecond || sameOrg > 500*time.Millisecond {
		t.Fatalf("deliveries next to a stalled receiver took too long: other organisation %s, other endpoint of the same organisation %s", otherOrg, sameOrg)
	}
	h.svc.Wait()
	total := time.Since(began)
	t.Logf("measured: receiver stalls %s, attempt timeout %s; 3 deliveries of another organisation done after %s; 3 deliveries to another endpoint of the same organisation done after %s; 3 attempts at the stalled receiver given up after %s", stall, timeout, otherOrg, sameOrg, total)
	if total < 3*timeout || total > 3*timeout+2*time.Second {
		t.Fatalf("the stalled receiver should cost one timeout per queued delivery and nothing more, took %s", total)
	}
	for _, item := range webhookLog(h, orgA) {
		if *item.EndpointID == slow.ID && (item.State != DeliveryQueued || item.ErrorClass != ErrorTimeout || item.Attempts != 1 || item.DurationMS < timeout.Milliseconds()-50) {
			t.Fatalf("a stalled attempt should end as a timeout and wait for its retry: %+v", item)
		}
		if *item.EndpointID == quick.ID && (item.State != DeliveryDelivered || item.DurationMS > 500) {
			t.Fatalf("the prompt endpoint of the same organisation should be delivered quickly: %+v", item)
		}
	}
	for _, item := range webhookLog(h, orgB) {
		if item.State != DeliveryDelivered || item.DurationMS > 500 {
			t.Fatalf("the other organisation should be delivered quickly: %+v", item)
		}
	}
}

func TestConcurrencyIsBoundedPerOrganisation(t *testing.T) {
	const timeout = 600 * time.Millisecond
	h := newHarness(t, receivers(5), limited(func(l *Limits) { l.AttemptTimeout, l.PerOrg, l.Workers = timeout, 2, 16 }))
	for index := 0; index < 4; index++ {
		h.endpoint(orgA, h.rcv[index])
		if err := h.rcv[index].sim.Delay(2000, 1000); err != nil {
			t.Fatal(err)
		}
	}
	h.endpoint(orgB, h.rcv[4])
	fire(h, orgA, "checkout")
	h.feed.set(orgB, refusal("checkout", 60))
	h.tick()
	h.svc.Pump(context.Background())
	if _, ok := waitFor(t, 5*time.Second, func() bool { return h.rcv[4].state().Accepted == 1 }); !ok {
		t.Fatal("the other organisation should be served while one organisation fills its share")
	}
	time.Sleep(timeout / 3)
	busy := 0
	for index := 0; index < 4; index++ {
		busy += h.rcv[index].state().Received
	}
	if busy != 2 {
		t.Fatalf("one organisation may hold two deliveries in flight, %d receivers were contacted", busy)
	}
	h.svc.Wait()
	for index := 0; index < 4; index++ {
		if got := h.rcv[index].state().Received; got != 1 {
			t.Fatalf("each endpoint should be attempted once after a slot became free, receiver %d saw %d", index, got)
		}
	}
}

func TestQueueBoundsDropAndCount(t *testing.T) {
	h := newHarness(t, receivers(2), limited(func(l *Limits) { l.QueuePerEndpoint, l.MailPerHour = 3, 4 }))
	dead := h.endpoint(orgA, h.rcv[0])
	h.endpoint(orgB, h.rcv[1])
	h.patch(orgA, KindRefusalSeries, RulePatch{CooldownSeconds: ptr(MaxCooldownSeconds)})
	h.feed.set(orgA, refusal("a", 60), refusal("b", 60), refusal("c", 60), refusal("d", 60), refusal("e", 60))
	h.feed.set(orgB, refusal("a", 60), refusal("b", 60))
	h.tick()
	if got := len(h.alerts(orgA)); got != 5 {
		t.Fatalf("the alert list is not bounded by the delivery queue, got %d alerts", got)
	}
	states := map[string]int{}
	for _, item := range webhookLog(h, orgA) {
		states[item.State]++
		if item.State == DeliveryDropped && (item.ErrorClass != ErrorQueueFull || item.Attempts != 0 || item.FinishedAt == nil || *item.EndpointID != dead.ID) {
			t.Fatalf("a dropped delivery should be logged with its reason: %+v", item)
		}
	}
	if states[DeliveryQueued] != 3 || states[DeliveryDropped] != 2 {
		t.Fatalf("three deliveries fit into the queue of one endpoint and two are dropped: %v", states)
	}
	mail := map[string]int{}
	for _, item := range h.deliveries(orgA, DeliveryQuery{Channel: ChannelEmail}) {
		mail[item.State+":"+item.ErrorClass]++
	}
	if mail[DeliveryDelivered+":"] != 4 || mail[DeliveryDropped+":"+ErrorMailRate] != 1 || len(h.mails(ownerA)) != 4 {
		t.Fatalf("four messages per hour were allowed and the fifth is dropped: %v, mailbox %d", mail, len(h.mails(ownerA)))
	}
	if queued := webhookLog(h, orgB); len(queued) != 2 || queued[0].State != DeliveryQueued || queued[1].State != DeliveryQueued || len(h.mails(ownerB)) != 2 {
		t.Fatalf("the bounds of one organisation must not cost another organisation anything: %+v", queued)
	}
	stats := h.svc.Stats()
	if stats.Queued != 5 || stats.Dropped != 2 || stats.Mailed != 6 || stats.MailDropped != 1 {
		t.Fatalf("drops should be counted: %+v", stats)
	}
	h.drain()
	if got := h.rcv[0].state().Accepted; got != 3 {
		t.Fatalf("a dropped delivery is never sent, the receiver accepted %d", got)
	}
	h.feed.set(orgA, refusal("a", 60), refusal("b", 60), refusal("c", 60), refusal("d", 60), refusal("e", 60), refusal("f", 60))
	h.clock.Advance(time.Hour)
	h.tick()
	h.drain()
	if got := h.rcv[0].state().Accepted; got != 4 {
		t.Fatalf("once the queue has room a new alert is delivered again, the receiver accepted %d", got)
	}
	if got := len(h.mails(ownerA)); got < 5 {
		t.Fatalf("after an hour messages flow again, mailbox holds %d", got)
	}
}

func TestMessagesGoToMembersWithASuitableRoleOnly(t *testing.T) {
	h := newHarness(t)
	h.store.SetMember(orgA, "left-a@example.com", "owner", false)
	h.patch(orgA, KindRefusalSeries, RulePatch{ResolveAfter: ptr(1)})
	fire(h, orgA, "checkout")
	for _, recipient := range []string{ownerA, adminA, analystA} {
		got := h.mails(recipient)
		if len(got) != 1 || got[0].Kind != "alert" {
			t.Fatalf("%s should receive the alert message: %+v", recipient, got)
		}
	}
	for _, recipient := range []string{devA, ownerB, "left-a@example.com"} {
		if got := h.mails(recipient); len(got) != 0 {
			t.Fatalf("%s must not receive the alert message: %+v", recipient, got)
		}
	}
	message := h.mails(ownerA)[0]
	for _, part := range []string{"wafvox", KindRefusalSeries, SeverityCritical, "blocked_security: 60", siteA, "https://panel.test.invalid"} {
		if !containsText(message.Subject+"\n"+message.Body, part) {
			t.Fatalf("the message should name %q: %s\n%s", part, message.Subject, message.Body)
		}
	}
	log := h.deliveries(orgA, DeliveryQuery{Channel: ChannelEmail})
	if len(log) != 1 || log[0].Recipients != 3 || log[0].State != DeliveryDelivered || log[0].EndpointID != nil || log[0].Attempts != 1 {
		t.Fatalf("the log should hold one row for the message with its number of recipients: %+v", log)
	}
	h.patch(orgA, KindRefusalSeries, RulePatch{Channels: []string{ChannelInApp}})
	h.feed.set(orgA)
	h.tick()
	if got := len(h.mails(ownerA)); got != 1 {
		t.Fatalf("a rule without the e-mail channel must not send messages, mailbox holds %d", got)
	}
	h.store.SetMember(orgB, ownerB, "owner", false)
	fire(h, orgB, "checkout")
	empty := h.deliveries(orgB, DeliveryQuery{Channel: ChannelEmail})
	if len(empty) != 1 || empty[0].State != DeliveryDropped || empty[0].ErrorClass != ErrorNoRecipients {
		t.Fatalf("a message without any recipient should be logged as dropped: %+v", empty)
	}
}

func containsText(text, part string) bool {
	return len(part) > 0 && len(text) >= len(part) && indexOf(text, part) >= 0
}

func indexOf(text, part string) int {
	for index := 0; index+len(part) <= len(text); index++ {
		if text[index:index+len(part)] == part {
			return index
		}
	}
	return -1
}
