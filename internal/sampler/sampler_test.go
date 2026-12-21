package sampler

import (
	"context"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"
	"unsafe"

	"wafcore/internal/aisample"
)

func TestNewRequiresMaskerAndSender(t *testing.T) {
	send := func(context.Context, []aisample.Sample) (aisample.Sampling, error) { return aisample.Sampling{}, nil }
	if s, err := New(Config{Send: send}); err == nil || s != nil {
		t.Fatalf("a sampler without a masker was created: %v", err)
	}
	if s, err := New(Config{Masker: masker(t)}); err == nil || s != nil {
		t.Fatalf("a sampler without a sender was created: %v", err)
	}
	if s, err := New(Config{Masker: masker(t), Send: send, Interval: -time.Second}); err == nil || s != nil {
		t.Fatalf("a sampler with a negative interval was created: %v", err)
	}
	s, err := New(Config{Masker: masker(t), Send: send})
	if err != nil || s == nil {
		t.Fatalf("a sampler with default settings was refused: %v", err)
	}
	if err := s.SetMasker(nil); err == nil {
		t.Fatalf("an empty masker was installed")
	}
}

func TestSamplingStaysOffUntilValidSettingsArrive(t *testing.T) {
	r := build(t, aisample.Sampling{}, nil)
	r.run(t)
	if r.Active() {
		t.Fatalf("sampling is active before any settings arrived")
	}
	for _, decision := range [][3]string{{"allow", "allow", "policy"}, {"allow", "block", "validation"}, {"block", "block", "validation"}} {
		if trigger, ok := r.Wants(decision[0], decision[1], decision[2]); ok || trigger != "" {
			t.Fatalf("decision %v is wanted while sampling is off (%q)", decision, trigger)
		}
	}
	for i := 0; i < 50; i++ {
		if r.Offer(search("garden chairs"), aisample.TriggerRandom) || r.Offer(observed("query.q", "a' or 1=1"), aisample.TriggerUncertain) {
			t.Fatalf("a candidate was accepted while sampling is off")
		}
	}
	time.Sleep(30 * time.Millisecond)
	if r.sink.count() != 0 || r.depth() != 0 || r.Stats() != (Stats{}) {
		t.Fatalf("work happened while off: sends=%d queued=%d stats=%+v", r.sink.count(), r.depth(), r.Stats())
	}
	r.Configure(settings(1_000_000, 1_000_000))
	if !r.Active() {
		t.Fatalf("valid active settings did not switch sampling on")
	}
	if trigger, ok := r.Wants("allow", "allow", "policy"); !ok || trigger != aisample.TriggerRandom {
		t.Fatalf("an allowed request is not wanted after switching on: %q %v", trigger, ok)
	}
}

func TestInvalidOrInactiveSettingsSwitchSamplingOff(t *testing.T) {
	cases := map[string]aisample.Sampling{
		"share above one million":   {Enabled: true, RandomPerMillion: 1_000_001, PerMinute: 60, Queue: 8},
		"negative share":            {Enabled: true, UncertainPerMillion: -1, RandomPerMillion: 10, PerMinute: 60, Queue: 8},
		"queue above the limit":     {Enabled: true, RandomPerMillion: 10, PerMinute: 60, Queue: aisample.MaxQueue + 1},
		"rate above the limit":      {Enabled: true, RandomPerMillion: 10, PerMinute: aisample.MaxPerMinute + 1, Queue: 8},
		"enabled without a queue":   {Enabled: true, RandomPerMillion: 10, PerMinute: 60},
		"enabled without a rate":    {Enabled: true, RandomPerMillion: 10, Queue: 8},
		"enabled with zero shares":  {Enabled: true, PerMinute: 60, Queue: 8},
		"disabled with full shares": {RandomPerMillion: 1_000_000, UncertainPerMillion: 1_000_000, PerMinute: 60, Queue: 8},
		"zero value":                {},
	}
	for name, next := range cases {
		t.Run(name, func(t *testing.T) {
			r := build(t, settings(1_000_000, 1_000_000), nil)
			if !r.Active() {
				t.Fatalf("sampling did not start active")
			}
			r.Configure(next)
			if r.Active() {
				t.Fatalf("settings %+v left sampling active", next)
			}
			if _, ok := r.Wants("allow", "allow", "policy"); ok {
				t.Fatalf("a request is wanted after sampling was switched off")
			}
			if r.Offer(search("garden chairs"), aisample.TriggerRandom) {
				t.Fatalf("a candidate was accepted after sampling was switched off")
			}
		})
	}
}

func TestSharesAreAppliedPerTrigger(t *testing.T) {
	const draws = 1000
	cases := []struct {
		name              string
		random, uncertain int
		source            func() uint32
		wantRandom        int
		wantUncertain     int
	}{
		{"zero share never samples", 0, 1_000_000, func() uint32 { return 0 }, 0, draws},
		{"full share always samples", 1_000_000, 0, func() uint32 { return math.MaxUint32 }, draws, 0},
		{"a quarter share samples a quarter", 250_000, 250_000, nil, 250, 250},
		{"shares are independent", 100_000, 900_000, nil, 100, 900},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			count := func(action, would, origin, want string) int {
				source := tc.source
				if source == nil {
					source = spread(draws)
				}
				r := build(t, settings(tc.random, tc.uncertain), func(cfg *Config) { cfg.Random = source })
				hits := 0
				for i := 0; i < draws; i++ {
					trigger, ok := r.Wants(action, would, origin)
					if ok && trigger != want {
						t.Fatalf("decision %s/%s/%s produced trigger %q, want %q", action, would, origin, trigger, want)
					}
					if !ok && trigger != "" {
						t.Fatalf("an unwanted decision still named trigger %q", trigger)
					}
					if ok {
						hits++
					}
				}
				return hits
			}
			if got := count("allow", "allow", "policy", aisample.TriggerRandom); got != tc.wantRandom {
				t.Fatalf("random trigger fired %d times in %d draws, want %d", got, draws, tc.wantRandom)
			}
			if got := count("allow", "block", "validation", aisample.TriggerUncertain); got != tc.wantUncertain {
				t.Fatalf("observe-mode finding fired %d times in %d draws, want %d", got, draws, tc.wantUncertain)
			}
			if got := count("block", "block", "validation", aisample.TriggerUncertain); got != tc.wantUncertain {
				t.Fatalf("validation block fired %d times in %d draws, want %d", got, draws, tc.wantUncertain)
			}
		})
	}
}

func TestSecurityAndRestrictionBlocksAreNeverSampled(t *testing.T) {
	r := build(t, settings(1_000_000, 1_000_000), nil)
	never := [][3]string{
		{"block", "block", "security"},
		{"block", "block", "active_restriction"},
		{"allow", "block", "active_restriction"},
		{"block", "block", "policy"},
		{"block", "allow", "policy"},
		{"allow", "allow", "security"},
		{"allow", "allow", "validation"},
		{"", "", ""},
		{"drop", "block", "validation"},
	}
	for _, decision := range never {
		if trigger, ok := r.Wants(decision[0], decision[1], decision[2]); ok || trigger != "" {
			t.Fatalf("decision %v is wanted with trigger %q", decision, trigger)
		}
		for _, trigger := range []string{aisample.TriggerUncertain, aisample.TriggerRandom} {
			c := observed("query.q", "a' or 1=1")
			c.Action, c.WouldAction, c.Origin = decision[0], decision[1], decision[2]
			if r.Offer(c, trigger) {
				t.Fatalf("decision %v was accepted under trigger %q", decision, trigger)
			}
		}
	}
	stats := r.Stats()
	if stats.Accepted != 0 || r.depth() != 0 || stats.Unusable != uint64(2*len(never)) || stats.Offered != stats.Unusable {
		t.Fatalf("refused decisions were not counted as unusable: %+v", stats)
	}
	if trigger, ok := r.Wants("allow", "block", "security"); !ok || trigger != aisample.TriggerUncertain {
		t.Fatalf("an observe-mode finding that was allowed through is not reviewed: %q %v", trigger, ok)
	}
}

func TestOfferRefusesTriggerThatDoesNotMatchTheDecision(t *testing.T) {
	r := build(t, settings(1_000_000, 1_000_000), nil)
	if r.Offer(search("garden chairs"), aisample.TriggerUncertain) {
		t.Fatalf("a clean allowed request was accepted as uncertain")
	}
	if r.Offer(observed("query.q", "a' or 1=1"), aisample.TriggerRandom) {
		t.Fatalf("an observe-mode finding was accepted as a random sample")
	}
	if r.Offer(search("garden chairs"), "") || r.Offer(search("garden chairs"), "always") {
		t.Fatalf("an unknown trigger was accepted")
	}
	if stats := r.Stats(); stats.Unusable != 4 || stats.Accepted != 0 {
		t.Fatalf("mismatched triggers were not counted as unusable: %+v", stats)
	}
}

func TestUncertainTriggerReviewsTheFieldNamedByTheDecision(t *testing.T) {
	cases := []struct {
		field, location, name string
	}{
		{"query.q", "query", "q"},
		{"body.note", "body", "note"},
		{"path.id", "path", "id"},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			r := build(t, settings(0, 1_000_000), nil)
			r.run(t)
			c := Candidate{
				RouteID: "orders-v2", PolicyVersion: "rev-7", Method: "POST", Route: "/orders/{id}", BodyKind: "json", BodyBytes: 40,
				Action: "block", WouldAction: "block", Origin: "validation", Reason: "PARAM_PATTERN", Field: tc.field,
				Params: []Param{
					{Name: "q", Location: "query", Type: "string", Review: true, Value: "first value"},
					{Name: "note", Location: "body", Type: "string", Review: true, Purpose: "Delivery note", Value: "second value"},
					{Name: "id", Location: "path", Type: "string", Review: true, Value: "third value"},
					{Name: "note", Location: "query", Type: "string", Review: true, Value: "fourth value"},
				},
			}
			if !r.Offer(c, aisample.TriggerUncertain) {
				t.Fatalf("a validation finding on %s was refused: %+v", tc.field, r.Stats())
			}
			sample := r.await(t, 1)[0]
			if sample.Trigger != aisample.TriggerUncertain || sample.Field.Name != tc.name || sample.Field.Location != tc.location || sample.Field.Type != "string" {
				t.Fatalf("reviewed field is %+v under trigger %q, want %s in %s", sample.Field, sample.Trigger, tc.name, tc.location)
			}
			if sample.Outline.Action != "block" || sample.Outline.Reason != "PARAM_PATTERN" || sample.Outline.Method != "POST" || sample.Outline.Route != "/orders/{id}" || sample.Outline.BodyKind != "json" || sample.Outline.BodyBytes != 40 {
				t.Fatalf("outline does not carry the decision: %+v", sample.Outline)
			}
			if sample.RouteID != "orders-v2" || sample.PolicyVersion != "rev-7" || !sample.At.Equal(start) {
				t.Fatalf("sample identity is wrong: %+v", sample)
			}
			if !regexp.MustCompile(`^smp_[0-9A-HJKMNP-TV-Z]{26}$`).MatchString(sample.ID) {
				t.Fatalf("default identifier %q does not follow the contract", sample.ID)
			}
		})
	}
}

func TestUncertainTriggerNeedsADeclaredStringField(t *testing.T) {
	r := build(t, settings(0, 1_000_000), nil)
	refused := map[string]Candidate{}
	whole := observed("query", "a' or 1=1")
	refused["finding on the whole query"] = whole
	unknown := observed("query.sort", "a' or 1=1")
	refused["finding on an undeclared parameter"] = unknown
	number := observed("query.page", "a' or 1=1")
	refused["finding on an integer parameter"] = number
	header := observed("header.q", "a' or 1=1")
	header.Params[0].Location = "header"
	refused["finding on a header"] = header
	empty := observed("query.q", "")
	refused["finding on an empty value"] = empty
	request := observed("request", "a' or 1=1")
	refused["finding on the whole request"] = request
	for name, c := range refused {
		if r.Offer(c, aisample.TriggerUncertain) {
			t.Fatalf("%s was accepted", name)
		}
	}
	if stats := r.Stats(); stats.Unusable != uint64(len(refused)) || stats.Accepted != 0 || r.depth() != 0 {
		t.Fatalf("candidates without a usable field were not counted: %+v", stats)
	}
}

func TestRandomTriggerPicksAmongEligibleFields(t *testing.T) {
	const rounds = 300
	limits := settings(1_000_000, 0)
	limits.Queue = aisample.MaxQueue
	r := build(t, limits, func(cfg *Config) { cfg.Random = spread(rounds) })
	r.run(t)
	c := Candidate{
		RouteID: "profile-v1", PolicyVersion: "rev-7", Method: "PUT", Route: "/profile", BodyKind: "form", BodyBytes: 120,
		Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "POLICY_OK",
		Params: []Param{
			{Name: "page", Location: "query", Type: "integer", Value: "4"},
			{Name: "title", Location: "body", Type: "string", Review: true, Value: "first"},
			{Name: "bio", Location: "body", Type: "string", Review: true, Value: ""},
			{Name: "note", Location: "body", Type: "string", Review: true, Value: "second"},
			{Name: "comment", Location: "header", Type: "string", Review: true, Value: "from a header"},
			{Name: "text", Location: "query", Type: "string", Review: true, Value: "third"},
			{Name: "id", Location: "path", Type: "boolean", Value: "true"},
		},
	}
	for i := 0; i < rounds; i++ {
		r.clock.Advance(time.Second)
		if !r.Offer(c, aisample.TriggerRandom) {
			t.Fatalf("offer %d was refused: %+v", i, r.Stats())
		}
	}
	seen := map[string]int{}
	for _, sample := range r.await(t, rounds) {
		seen[sample.Field.Name]++
	}
	if len(seen) != 3 || seen["title"] != rounds/3 || seen["note"] != rounds/3 || seen["text"] != rounds/3 {
		t.Fatalf("eligible fields were not picked evenly: %v", seen)
	}
}

func TestCandidateWithoutEligibleFieldIsUnusable(t *testing.T) {
	r := build(t, settings(1_000_000, 1_000_000), nil)
	c := search("")
	c.Params = append(c.Params,
		Param{Name: "comment", Location: "header", Type: "string", Review: true, Value: "from a header"},
		Param{Name: "bad name", Location: "query", Type: "string", Review: true, Value: "spaces in the name"},
		Param{Name: strings.Repeat("n", 65), Location: "query", Type: "string", Review: true, Value: "name too long"},
	)
	if r.Offer(c, aisample.TriggerRandom) {
		t.Fatalf("a candidate without any eligible field was accepted")
	}
	none := search("garden chairs")
	none.Params = nil
	if r.Offer(none, aisample.TriggerRandom) {
		t.Fatalf("a candidate without parameters was accepted")
	}
	if stats := r.Stats(); stats.Unusable != 2 || stats.Offered != 2 || stats.Accepted != 0 || r.depth() != 0 {
		t.Fatalf("unusable candidates were not counted: %+v", stats)
	}
}

func TestQueueLimitDropsAndCounts(t *testing.T) {
	limits := settings(1_000_000, 0)
	limits.Queue = 3
	r := build(t, limits, nil)
	accepted := 0
	for i := 0; i < 10; i++ {
		if r.Offer(search("garden chairs"), aisample.TriggerRandom) {
			accepted++
		}
	}
	stats := r.Stats()
	if accepted != 3 || r.depth() != 3 || stats.Accepted != 3 || stats.DroppedQueue != 7 || stats.DroppedRate != 0 || stats.Offered != 10 {
		t.Fatalf("queue of 3 took %d of 10 (queued %d): %+v", accepted, r.depth(), stats)
	}
	if r.sink.count() != 0 {
		t.Fatalf("Offer called the sender")
	}
}

func TestPerMinuteLimitDropsAndCounts(t *testing.T) {
	limits := settings(1_000_000, 0)
	limits.PerMinute, limits.Queue = 120, aisample.MaxQueue
	r := build(t, limits, nil)
	burst := 0
	for i := 0; i < 50; i++ {
		if r.Offer(search("garden chairs"), aisample.TriggerRandom) {
			burst++
		}
	}
	if burst < 1 || burst > 2 || r.Stats().DroppedRate != uint64(50-burst) {
		t.Fatalf("an instant burst of 50 took %d at 120 per minute: %+v", burst, r.Stats())
	}
	const minutes = 5
	accepted := burst
	for step := 0; step < minutes*60*20; step++ {
		r.clock.Advance(50 * time.Millisecond)
		if r.Offer(search("garden chairs"), aisample.TriggerRandom) {
			accepted++
		}
	}
	if accepted > minutes*120+2 || accepted < minutes*120-2 {
		t.Fatalf("%d minutes at 120 per minute took %d samples", minutes, accepted)
	}
	stats := r.Stats()
	if stats.Accepted != uint64(accepted) || stats.DroppedRate != stats.Offered-stats.Accepted || stats.DroppedQueue != 0 {
		t.Fatalf("rate drops were not counted: %+v", stats)
	}
}

func TestLargeValuesAreBoundedByTheByteBudget(t *testing.T) {
	limits := settings(1_000_000, 0)
	limits.Queue = aisample.MaxQueue
	r := build(t, limits, nil)
	large := strings.Repeat("lorem ipsum ", 70<<10/12)
	accepted := 0
	for i := 0; i < 200; i++ {
		if r.Offer(search(large), aisample.TriggerRandom) {
			accepted++
		}
	}
	stats := r.Stats()
	if accepted < 1 || accepted > 40 || stats.DroppedRate+stats.DroppedQueue != uint64(200-accepted) {
		t.Fatalf("200 offers of %d bytes each took %d: %+v", len(large), accepted, stats)
	}
}

func TestWantsDoesNotAllocate(t *testing.T) {
	r := build(t, settings(500_000, 500_000), func(cfg *Config) { cfg.Random = spread(97) })
	if !r.Active() {
		t.Fatalf("sampling did not start active")
	}
	allocs := testing.AllocsPerRun(1000, func() {
		r.Wants("allow", "allow", "policy")
		r.Wants("allow", "block", "validation")
		r.Wants("block", "block", "security")
	})
	if allocs != 0 {
		t.Fatalf("Wants allocates %.1f times per call", allocs)
	}
	off := build(t, aisample.Sampling{}, nil)
	c := search("garden chairs")
	allocs = testing.AllocsPerRun(1000, func() {
		off.Wants("allow", "allow", "policy")
		off.Offer(c, aisample.TriggerRandom)
		off.Active()
	})
	if allocs != 0 {
		t.Fatalf("a switched-off sampler allocates %.1f times per request", allocs)
	}
}

func TestOfferKeepsNoReferenceToRequestMemory(t *testing.T) {
	r := build(t, settings(1_000_000, 0), nil)
	r.run(t)
	value := []byte("garden chairs with cushions")
	name := []byte("q")
	c := search(unsafe.String(&value[0], len(value)))
	c.Params[0].Name = unsafe.String(&name[0], len(name))
	if !r.Offer(c, aisample.TriggerRandom) {
		t.Fatalf("a plain candidate was refused: %+v", r.Stats())
	}
	for i := range value {
		value[i] = '#'
	}
	name[0] = '#'
	sample := r.await(t, 1)[0]
	if sample.Excerpt != "garden chairs with cushions" || sample.Field.Name != "q" || sample.Outline.Params[0].Name != "q" {
		t.Fatalf("the sample changed after the request buffer was reused: %+v", sample)
	}
}
