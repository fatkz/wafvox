package alerts

import (
	"context"
	"sort"
	"strconv"
	"testing"
	"time"

	"wafcore/internal/ids"
)

func (f *fixture) organisations(every bool) map[string]bool {
	f.t.Helper()
	found, err := f.store.Organisations(context.Background(), every)
	if err != nil {
		f.t.Fatalf("organisations could not be listed: %v", err)
	}
	if !sort.StringsAreSorted(found) {
		f.t.Fatal("organisations should be listed in the order of their identifiers")
	}
	out := map[string]bool{}
	for _, org := range found {
		out[org] = true
	}
	return out
}

func suiteCandidates(t *testing.T, f *fixture) {
	ctx := context.Background()
	idle, busy := f.vacant(), f.vacant()
	f.occupy(busy)
	narrow, wide := f.organisations(false), f.organisations(true)
	if narrow[idle] || !narrow[busy] || !wide[idle] || !wide[busy] {
		t.Fatalf("only the organisation that can produce a finding belongs to an ordinary round, both belong to a full round: ordinary %v %v, full %v %v", narrow[idle], narrow[busy], wide[idle], wide[busy])
	}
	opened, _ := f.raise(idle, f.base, nil, "refusal_series:a")
	if !f.organisations(false)[idle] {
		t.Fatal("an organisation with a firing alert must stay in the ordinary rounds")
	}
	next := f.base.Add(time.Minute)
	_, err := f.store.Evaluate(ctx, Round{Org: idle, Slot: slotOf(next), At: next, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
		closed := snapshot.Open[0]
		closed.State, closed.Resolution, closed.ResolvedAt = StateResolved, ResolutionRecovered, next
		return Changes{Updated: []Alert{closed}}, nil
	})
	if err != nil || len(opened) != 1 {
		t.Fatal(err)
	}
	if f.organisations(false)[idle] {
		t.Fatal("after its last alert resolved the organisation leaves the ordinary rounds again")
	}
	f.deactivate(busy)
	if f.organisations(false)[busy] || f.organisations(true)[busy] {
		t.Fatal("an organisation marked as deleted belongs to no round")
	}
}

func suiteTargetBounds(t *testing.T, f *fixture) {
	ctx := context.Background()
	const pager = "pager.example.com:443"
	orgs := []string{f.orgA, f.orgB}
	for len(orgs) < 10 {
		orgs = append(orgs, f.vacant())
	}
	for index, org := range orgs {
		f.hook(org, "https://pager.example.com/in/"+strconv.Itoa(index), true)
	}
	f.hook(f.orgA, "https://other.example.com/in", true)
	for _, org := range orgs {
		f.raise(org, f.base, []string{ChannelWebhook}, "refusal_series:a", "refusal_series:b")
	}
	limits := ClaimLimits{PerOrg: 4, PerOrgTarget: 1, PerTarget: 8, MaxAttempts: 3}
	first := f.claim(f.base, limits)
	if first == nil || first.Delivery.Org != f.orgA || first.Target != pager {
		t.Fatalf("the oldest delivery should be claimed first: %+v", first)
	}
	second := f.claim(f.base, limits)
	if second == nil || second.Delivery.Org == f.orgA || second.Target != pager {
		t.Fatalf("while one organisation holds a delivery to a host, another organisation's delivery to the same host should be claimed at once: %+v", second)
	}
	held := []*Job{first, second}
	for len(held) < 30 {
		job := f.claim(f.base, limits)
		if job == nil {
			break
		}
		held = append(held, job)
	}
	onPager, elsewhere := map[string]int{}, 0
	for _, job := range held {
		if job.Target == pager {
			onPager[job.Delivery.Org]++
			continue
		}
		elsewhere++
		if job.Delivery.Org != f.orgA {
			t.Fatalf("only the first organisation has another target: %+v", job.Delivery)
		}
	}
	for org, count := range onPager {
		if count != 1 {
			t.Fatalf("organisation %s holds %d deliveries to one host", org, count)
		}
	}
	if len(onPager) != 8 || elsewhere != 1 {
		t.Fatalf("eight organisations may be in flight to one host and a ninth has to wait, the other host is not affected: %d on the shared host, %d elsewhere", len(onPager), elsewhere)
	}
	waiting := 0
	for _, org := range orgs {
		if onPager[org] == 0 {
			waiting++
			if queued := f.log(org, DeliveryFilter{State: DeliveryQueued}); len(queued) != 2 {
				t.Fatalf("the organisation that waits should keep its deliveries queued: %+v", queued)
			}
		}
	}
	if waiting != 2 {
		t.Fatalf("two of ten organisations should be waiting for the shared host, got %d", waiting)
	}
	if err := f.store.FinishDelivery(ctx, second.Delivery.Org, second.Delivery.ID, Attempt{State: DeliveryDelivered, StatusClass: "2xx", At: f.base}); err != nil {
		t.Fatal(err)
	}
	freed := f.claim(f.base, limits)
	if freed == nil || freed.Target != pager {
		t.Fatalf("a freed place on the shared host should be taken at once: %+v", freed)
	}
	if more := f.claim(f.base, limits); more != nil {
		t.Fatalf("with eight in flight again nothing more may be claimed for the shared host: %+v", more.Delivery)
	}
	solo := f.vacant()
	stray := f.hook(solo, "https://solo.example.com/in", true)
	far := f.base.Add(10 * 365 * 24 * time.Hour)
	_, err := f.store.StartTest(ctx, solo, stray.ID, TestStart{
		Delivery:  Delivery{ID: ids.NewAt("dlv_", far), Channel: ChannelWebhook, Event: EventTest, CreatedAt: far, NextAttemptAt: far, ExpiresAt: far.Add(time.Minute)},
		Body:      []byte(`{"event":"test"}`),
		PerMinute: 5, Lease: time.Minute,
	}, AuditEntry{})
	if err != nil {
		t.Fatal(err)
	}
	f.raise(solo, f.base, []string{ChannelWebhook}, "refusal_series:a")
	job := f.claim(f.base, ClaimLimits{PerOrg: 1, PerOrgTarget: 1, PerTarget: 1, MaxAttempts: 3})
	if job == nil || job.Delivery.Org != solo || job.Delivery.Event != EventFiring {
		t.Fatalf("a row left in flight with a lease far in the future must not block the organisation or the host: %+v", job)
	}
}

func suiteSweep(t *testing.T, f *fixture) {
	ctx := context.Background()
	broken := f.hook(f.orgA, "https://broken.example.com/in", true)
	healthy := f.hook(f.orgA, "https://healthy.example.com/in", true)
	foreign := f.hook(f.orgB, "https://broken.example.com/in", true)
	f.raise(f.orgA, f.base, []string{ChannelWebhook}, "refusal_series:a", "refusal_series:b", "refusal_series:c")
	f.raise(f.orgB, f.base, []string{ChannelWebhook}, "refusal_series:a")
	inFlight := []*Job{}
	for round := 0; round < 8 && len(inFlight) < 2; round++ {
		job := f.claim(f.base, wide)
		if job == nil {
			break
		}
		if job.Delivery.EndpointID == broken.ID {
			inFlight = append(inFlight, job)
		}
	}
	if len(inFlight) != 2 {
		t.Fatalf("two deliveries of the endpoint should be in flight for the test, got %d", len(inFlight))
	}
	at := f.base.Add(5 * time.Second)
	if err := f.store.FinishDelivery(ctx, f.orgA, inFlight[0].Delivery.ID, Attempt{State: DeliveryFailed, ErrorClass: ErrorSecret, At: at, Sweep: true}); err != nil {
		t.Fatal(err)
	}
	states := map[string]int{}
	for _, item := range f.log(f.orgA, DeliveryFilter{EndpointID: broken.ID}) {
		states[item.State+":"+item.ErrorClass+":"+strconv.Itoa(item.Attempts)]++
		if item.State == DeliveryFailed && !item.FinishedAt.Equal(at) {
			t.Fatalf("closed deliveries should carry the time of the failure: %+v", item)
		}
	}
	if states[DeliveryFailed+":"+ErrorSecret+":1"] != 1 || states[DeliveryFailed+":"+ErrorSecret+":0"] != 1 || states[DeliverySending+"::1"] != 1 || len(states) != 3 {
		t.Fatalf("the failed delivery and its queued sibling should be closed and the one in flight left alone: %v", states)
	}
	for _, item := range f.log(f.orgA, DeliveryFilter{EndpointID: healthy.ID}) {
		if item.State == DeliveryFailed {
			t.Fatalf("another endpoint of the organisation must not be touched: %+v", item)
		}
	}
	for _, item := range f.log(f.orgB, DeliveryFilter{EndpointID: foreign.ID}) {
		if item.State == DeliveryFailed {
			t.Fatalf("an endpoint of another organisation on the same host must not be touched: %+v", item)
		}
	}
	if err := f.store.FinishDelivery(ctx, f.orgA, inFlight[1].Delivery.ID, Attempt{State: DeliveryFailed, ErrorClass: ErrorSecret, At: at, Sweep: true}); err != nil {
		t.Fatalf("the delivery that was in flight should finish normally: %v", err)
	}
	for round := 0; round < 8; round++ {
		job := f.claim(f.base.Add(time.Minute), wide)
		if job == nil {
			break
		}
		if job.Delivery.EndpointID == broken.ID {
			t.Fatalf("no delivery of the unreadable endpoint may be claimed again: %+v", job.Delivery)
		}
	}
}
