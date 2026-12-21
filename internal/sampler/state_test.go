package sampler

import (
	"testing"

	"wafcore/internal/aisample"
)

func TestReviewStateIsDisabledWithoutASamplerOrWhileSamplingIsOff(t *testing.T) {
	if trigger, state := Select(nil, true, "allow", "allow", "policy"); trigger != "" || state != StateDisabled {
		t.Fatalf("no sampler: %q %q", trigger, state)
	}
	off := build(t, aisample.Sampling{}, nil)
	if trigger, state := Select(off, true, "allow", "allow", "policy"); trigger != "" || state != StateDisabled {
		t.Fatalf("sampling off: %q %q", trigger, state)
	}
	if got := Queue(nil, search("garden chairs"), aisample.TriggerRandom); got != StateNotSelected {
		t.Fatalf("queueing without a sampler: %q", got)
	}
	if stats := off.Stats(); stats != (Stats{}) {
		t.Fatalf("a sampler that is off counted something: %+v", stats)
	}
}

func TestReviewStateIsNotSelectedWhenTheRequestIsNotChosen(t *testing.T) {
	r := build(t, settings(1_000_000, 1_000_000), nil)
	cases := []struct {
		name                        string
		eligible                    bool
		action, wouldAction, origin string
	}{
		{"not eligible", false, "allow", "allow", "policy"},
		{"security block", true, "block", "block", "security"},
		{"active restriction", true, "block", "block", "active_restriction"},
		{"policy block", true, "block", "block", "policy"},
	}
	for _, c := range cases {
		if trigger, state := Select(r, c.eligible, c.action, c.wouldAction, c.origin); trigger != "" || state != StateNotSelected {
			t.Fatalf("%s: %q %q", c.name, trigger, state)
		}
	}
	none := build(t, settings(0, 1_000_000), nil)
	if trigger, state := Select(none, true, "allow", "allow", "policy"); trigger != "" || state != StateNotSelected {
		t.Fatalf("random share of zero: %q %q", trigger, state)
	}
}

func TestReviewStateIsQueuedOnlyWhenTheSampleWasAccepted(t *testing.T) {
	limits := settings(1_000_000, 1_000_000)
	limits.Queue = 1
	r := build(t, limits, nil)
	trigger, state := Select(r, true, "allow", "allow", "policy")
	if trigger != aisample.TriggerRandom || state != StateNotSelected {
		t.Fatalf("selection: %q %q", trigger, state)
	}
	if got := Queue(r, search("garden chairs"), trigger); got != StateQueued {
		t.Fatalf("first sample: %q", got)
	}
	if got := Queue(r, search("garden tables"), trigger); got != StateNotSelected {
		t.Fatalf("sample beyond the queue limit: %q", got)
	}
	unusable := search("garden chairs")
	unusable.Params[0].Review = false
	if got := Queue(r, unusable, trigger); got != StateNotSelected {
		t.Fatalf("candidate without an offered field: %q", got)
	}
	if got := Queue(r, search("garden chairs"), ""); got != StateNotSelected {
		t.Fatalf("empty trigger: %q", got)
	}
	if stats := r.Stats(); stats.Accepted != 1 || stats.DroppedQueue != 1 || stats.Unusable != 1 {
		t.Fatalf("counters: %+v", stats)
	}
}
