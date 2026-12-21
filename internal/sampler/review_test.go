package sampler

import (
	"testing"
	"time"

	"wafcore/internal/aisample"
)

func TestOnlyFieldsOfferedForReviewAreEverPicked(t *testing.T) {
	const rounds = 120
	limits := settings(1_000_000, 1_000_000)
	limits.Queue = aisample.MaxQueue
	r := build(t, limits, func(cfg *Config) { cfg.Random = spread(rounds) })
	r.run(t)
	c := Candidate{
		RouteID: "profile-v1", PolicyVersion: "rev-7", Method: "PUT", Route: "/profile", BodyKind: "form", BodyBytes: 90,
		Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "POLICY_OK",
		Params: []Param{
			{Name: "title", Location: "body", Type: "string", Value: "kept on the agent"},
			{Name: "note", Location: "body", Type: "string", Review: true, Value: "offered"},
			{Name: "bio", Location: "body", Type: "string", Size: 731},
		},
	}
	for i := 0; i < rounds; i++ {
		r.clock.Advance(time.Second)
		if !r.Offer(c, aisample.TriggerRandom) {
			t.Fatalf("offer %d was refused: %+v", i, r.Stats())
		}
	}
	for _, sample := range r.await(t, rounds) {
		if sample.Field.Name != "note" {
			t.Fatalf("a field that was not offered for review was picked: %+v", sample.Field)
		}
		sizes := map[string]int{}
		for _, shape := range sample.Outline.Params {
			sizes[shape.Name] = shape.Length
		}
		if sizes["bio"] != 731 || sizes["title"] != len("kept on the agent") || sizes["note"] != len("offered") {
			t.Fatalf("outline sizes wrong: %v", sizes)
		}
	}
	blocked := observed("query.q", "x")
	blocked.Params[0].Review = false
	before := r.Stats().Unusable
	if r.Offer(blocked, aisample.TriggerUncertain) {
		t.Fatal("the field named by the decision was not offered for review and must not be sampled")
	}
	if got := r.Stats().Unusable; got != before+1 {
		t.Fatalf("unusable counter = %d, want %d", got, before+1)
	}
}

func TestFieldLengthCountsCodePointsWhileTheOutlineCountsBytes(t *testing.T) {
	r := build(t, settings(1_000_000, 0), nil)
	r.run(t)
	value := "caf\u00e9 \u00e7ay \u4e16\u754c"
	if !r.Offer(search(value), aisample.TriggerRandom) {
		t.Fatalf("offer refused: %+v", r.Stats())
	}
	sample := r.await(t, 1)[0]
	if sample.Field.Length != 11 {
		t.Fatalf("field length = %d, want 11 code points", sample.Field.Length)
	}
	for _, shape := range sample.Outline.Params {
		if shape.Name == "q" && shape.Length != len(value) {
			t.Fatalf("outline size = %d, want %d bytes", shape.Length, len(value))
		}
	}
}
