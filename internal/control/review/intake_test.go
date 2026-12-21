package review

import (
	"context"
	"strings"
	"testing"
	"time"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
)

func TestIntakeValidatesEverySampleAgain(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	batch := []aisample.Sample{
		h.sample(),
		h.sample(func(s *aisample.Sample) { s.Field.Name = "password" }),
		h.sample(func(s *aisample.Sample) { s.Excerpt = strings.Repeat("a", aisample.MaxExcerptRunes+1) }),
		h.sample(func(s *aisample.Sample) { s.Outline.Route = "/search?q=1" }),
		h.sample(func(s *aisample.Sample) { s.Outline.Route = "https://shop.test.invalid/search" }),
		h.sample(func(s *aisample.Sample) { s.Field.Name = "otp_code" }),
		h.sample(func(s *aisample.Sample) { s.ID = "req_01HZX3J9K2M4N6P8Q0R2S4T6V8" }),
		h.sample(func(s *aisample.Sample) { s.Outline.Params[1].Name = "api_key" }),
		h.sample(func(s *aisample.Sample) { s.At = s.At.Add(-16 * time.Minute) }),
		h.sample(func(s *aisample.Sample) { s.At = s.At.Add(10 * time.Minute) }),
		h.sample(func(s *aisample.Sample) { s.Trigger = aisample.TriggerRandom }),
	}
	reply := h.send(orgA, siteA, batch...)
	if reply.Accepted != 2 || reply.Refused != "" {
		t.Fatalf("exactly the two valid samples must be accepted: %+v", reply)
	}
	want := map[int]string{1: "SAMPLE_INVALID", 2: "SAMPLE_INVALID", 3: "SAMPLE_INVALID", 4: "SAMPLE_INVALID", 5: "SAMPLE_SENSITIVE_FIELD", 6: "SAMPLE_INVALID", 7: "SAMPLE_INVALID", 8: "SAMPLE_EXPIRED", 9: "SAMPLE_TIME_INVALID"}
	if len(reply.Rejected) != len(want) {
		t.Fatalf("expected %d rejections, got %+v", len(want), reply.Rejected)
	}
	for _, rejection := range reply.Rejected {
		if want[rejection.Index] != rejection.Code {
			t.Fatalf("sample %d was rejected with %s, expected %s", rejection.Index, rejection.Code, want[rejection.Index])
		}
	}
	stored := h.reviews(orgA)
	if len(stored) != 2 {
		t.Fatalf("store holds %d samples", len(stored))
	}
	for _, review := range stored {
		if review.SiteID != siteA || review.State != StateQueued || review.Sample.Field.Name != "q" {
			t.Fatalf("stored sample: %+v", review)
		}
	}
}

func TestIntakeRefusesATriggerTheOrganisationSwitchedOff(t *testing.T) {
	h := newHarness(t)
	in := localOn()
	in.Sampling.RandomPerMillion = 0
	h.put(orgA, in)
	reply := h.send(orgA, siteA, h.sample(func(s *aisample.Sample) { s.Trigger = aisample.TriggerRandom }), h.sample())
	if reply.Accepted != 1 || len(reply.Rejected) != 1 || reply.Rejected[0].Code != "SAMPLE_TRIGGER_DISABLED" {
		t.Fatalf("random sample must be rejected when its share is zero: %+v", reply)
	}
}

func TestIntakeRefusesAnOversizedBatch(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	batch := []aisample.Sample{}
	for len(batch) <= aisample.MaxBatch {
		batch = append(batch, h.sample())
	}
	_, err := h.svc.Intake(context.Background(), agentOf(orgA, siteA), batch)
	wantCode(t, err, "BATCH_TOO_LARGE")
	if len(h.reviews(orgA)) != 0 {
		t.Fatal("an oversized batch left samples behind")
	}
}

func TestIntakeStoresADuplicateIdentifierOnce(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	sample := h.sample()
	first := h.send(orgA, siteA, sample, sample)
	if first.Accepted != 1 || first.Duplicates != 1 {
		t.Fatalf("duplicate inside one batch: %+v", first)
	}
	second := h.send(orgA, siteA, sample)
	if second.Accepted != 0 || second.Duplicates != 1 {
		t.Fatalf("duplicate in a later batch: %+v", second)
	}
	h.drain()
	third := h.send(orgA, siteA, sample)
	if third.Accepted != 0 || third.Duplicates != 1 || len(h.reviews(orgA)) != 1 {
		t.Fatalf("duplicate of a finished review: %+v, stored %d", third, len(h.reviews(orgA)))
	}
	if h.local.count() != 1 {
		t.Fatalf("a duplicate was reviewed again: %d calls", h.local.count())
	}
}

func TestQueueCapHolds(t *testing.T) {
	h := newHarness(t)
	in := localOn()
	in.Limits = &Limits{TimeoutSeconds: 5, CallsPerMinute: 60, IntakePerMinute: 1000, Queue: 5}
	h.put(orgA, in)
	batch := []aisample.Sample{}
	for len(batch) < 8 {
		batch = append(batch, h.sample())
	}
	reply := h.send(orgA, siteA, batch...)
	if reply.Accepted != 5 || reply.Dropped != 3 || reply.DroppedQueueFull != 3 {
		t.Fatalf("queue cap of five: %+v", reply)
	}
	if state := h.status(orgA); state.QueueDepth != 5 {
		t.Fatalf("queue depth: %+v", state)
	}
	if again := h.send(orgA, siteA, h.sample()); again.Accepted != 0 || again.DroppedQueueFull != 1 {
		t.Fatalf("a full queue accepted more: %+v", again)
	}
	h.drain()
	if after := h.send(orgA, siteA, h.sample()); after.Accepted != 1 {
		t.Fatalf("a drained queue must accept again: %+v", after)
	}
}

func TestPerMinuteCapHoldsForTheOrganisation(t *testing.T) {
	h := newHarness(t)
	in := localOn()
	in.Limits = &Limits{TimeoutSeconds: 5, CallsPerMinute: 60, IntakePerMinute: 4, Queue: 1000}
	h.put(orgA, in)
	h.put(orgB, in)
	first := h.send(orgA, siteA, h.sample(), h.sample(), h.sample())
	second := h.send(orgA, siteA, h.sample(), h.sample(), h.sample())
	if first.Accepted != 3 || second.Accepted != 1 || second.DroppedRateLimited != 2 || second.Dropped != 2 {
		t.Fatalf("per-minute cap of four: %+v then %+v", first, second)
	}
	if other := h.send(orgB, siteB, h.sample(), h.sample()); other.Accepted != 2 {
		t.Fatalf("the cap of one organisation throttled another: %+v", other)
	}
	h.clock.Advance(61 * time.Second)
	if later := h.send(orgA, siteA, h.sample(), h.sample(), h.sample()); later.Accepted != 3 {
		t.Fatalf("the cap must open again after a minute: %+v", later)
	}
}

func TestIntakeAnswersWithTheCurrentSampling(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	reply := h.send(orgA, siteA)
	if !reply.Sampling.Enabled || reply.Sampling.UncertainPerMillion != 1_000_000 || reply.Sampling.RandomPerMillion != 1000 || reply.Sampling.PerMinute != 600 || reply.Sampling.Queue != 256 {
		t.Fatalf("an empty batch must return the stored sampling: %+v", reply)
	}
	h.put(orgA, SettingsInput{TrafficReview: ptr(false)})
	reply = h.send(orgA, siteA, h.sample())
	if reply.Sampling.Enabled || reply.Sampling.Active() || reply.Accepted != 0 || reply.Refused != "TRAFFIC_REVIEW_DISABLED" {
		t.Fatalf("the agent must be told to stop: %+v", reply)
	}
	h.put(orgA, SettingsInput{TrafficReview: ptr(true), Sampling: &aisample.Sampling{}})
	reply = h.send(orgA, siteA, h.sample())
	if reply.Sampling.Enabled || reply.Accepted != 0 || reply.Refused != "SAMPLING_DISABLED" {
		t.Fatalf("sampling switched off must refuse: %+v", reply)
	}
}

func TestIntakeNeedsAnAgentOfAnOrganisation(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, localOn())
	_, err := h.svc.Intake(context.Background(), nil, nil)
	wantCode(t, err, "AGENT_UNKNOWN")
	_, err = h.svc.Intake(context.Background(), &core.AgentIdentity{AgentID: "x", OrgID: "not-an-organisation"}, nil)
	wantCode(t, err, "AGENT_UNKNOWN")
}
