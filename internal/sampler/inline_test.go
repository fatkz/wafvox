package sampler

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
)

func wide(t testing.TB) func(*Config) {
	t.Helper()
	inline, err := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{"q", "note", "title", "comment", "id", "bio", "text", "pin"}, MaxRunes: InlineMaskRunes})
	if err != nil {
		t.Fatalf("masker: %v", err)
	}
	return func(cfg *Config) { cfg.Inline = inline }
}

func address() string {
	return "ada" + "@" + "example.org"
}

func account() Candidate {
	return Candidate{
		RouteID: "account-v1", PolicyVersion: "rev-7", Method: "POST", Route: "/account/{id}", BodyKind: "json", BodyBytes: 420,
		Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "POLICY_OK",
		Params: []Param{
			{Name: "id", Location: "path", Type: "uuid", Value: "", Size: 36},
			{Name: "pin", Location: "body", Type: "string", Review: true, Purpose: "Held back", Value: marker(1)},
			{Name: "title", Location: "query", Type: "string", Review: true, Purpose: "Headline of the entry", Value: "weekly plan"},
			{Name: "note", Location: "body", Type: "string", Review: true, Purpose: "Free text\x00remark\nof the member", Value: "write to " + address() + " or call " + strings.Repeat("5", 12) + " about the roses"},
			{Name: "comment", Location: "body", Type: "string", Review: true, Value: ""},
			{Name: "bio", Location: "body", Type: "string", Value: "not offered"},
			{Name: "text", Location: "body", Type: "integer", Review: true, Value: "7"},
			{Name: "q", Location: "header", Type: "string", Review: true, Value: "wrong place"},
			{Name: "api_key", Location: "body", Type: "string", Value: marker(2), Size: 20},
		},
		Files: []File{{Field: "avatar", Filename: "me.PNG", DeclaredType: "image/png; charset=binary", Head: []byte("\x89PNG\r\n\x1a\n"), Size: 2048}},
	}
}

func essay(fields ...string) Candidate {
	c := Candidate{
		RouteID: "essay-v1", PolicyVersion: "rev-7", Method: "POST", Route: "/essays", BodyKind: "json", BodyBytes: 9000,
		Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "POLICY_OK",
	}
	for index, value := range fields {
		c.Params = append(c.Params, Param{Name: []string{"bio", "text", "note", "comment", "title", "q"}[index], Location: "body", Type: "string", Review: true, Purpose: "Long free text", Value: value})
	}
	return c
}

func numbered(words int) string {
	var b strings.Builder
	for index := range words {
		b.WriteString("w")
		b.WriteString(strings.Repeat("x", index%7))
		b.WriteString(" ")
	}
	return b.String()
}

func TestReviewableKeepsPolicyOrderAndTheLimit(t *testing.T) {
	c := account()
	chosen, total := Reviewable(&c, 8)
	if !reflect.DeepEqual(chosen, []int{2, 3}) || total != 2 {
		t.Fatalf("chosen %v of %d, want the title and the note only", chosen, total)
	}
	if chosen, total := Reviewable(&c, 1); !reflect.DeepEqual(chosen, []int{2}) || total != 2 {
		t.Fatalf("limit one: chosen %v of %d", chosen, total)
	}
	if chosen, total := Reviewable(&c, 0); len(chosen) != 0 || total != 2 {
		t.Fatalf("limit zero: chosen %v of %d", chosen, total)
	}
	empty := Candidate{}
	if chosen, total := Reviewable(&empty, 4); len(chosen) != 0 || total != 0 {
		t.Fatalf("no parameters: chosen %v of %d", chosen, total)
	}
}

func TestInlineSampleMatchesTheBackgroundSample(t *testing.T) {
	widen := wide(t)
	r := build(t, settings(1_000_000, 0), func(cfg *Config) {
		cfg.Random = func() uint32 { return 3 << 30 }
		widen(cfg)
	})
	r.run(t)
	c := account()
	if !r.Offer(c, aisample.TriggerRandom) {
		t.Fatalf("the background offer was refused: %+v", r.Stats())
	}
	background := r.await(t, 1)[0]
	if background.Field.Name != "note" {
		t.Fatalf("the background sampler picked %q, the test expects the note", background.Field.Name)
	}
	before := r.Stats()
	got := r.Inline(&c, 8, 8)
	if got.Eligible != 2 || len(got.Fields) != 2 || len(got.Samples) != 2 {
		t.Fatalf("want one sample for each of the two offered fields, got %+v", got)
	}
	if want := []InlineField{{Index: 2, Windows: 1, Sent: 1, Complete: true}, {Index: 3, Windows: 1, Sent: 1, Masked: true, Complete: true}}; !reflect.DeepEqual(got.Fields, want) {
		t.Fatalf("fields %+v, want %+v", got.Fields, want)
	}
	inline := got.Samples[1]
	if err := inline.Validate(); err != nil {
		t.Fatalf("the inline sample does not satisfy the wire contract: %v", err)
	}
	if inline.Trigger != aisample.TriggerInline || inline.ID == background.ID || !strings.HasPrefix(inline.ID, "smp_") || inline.ID == got.Samples[0].ID {
		t.Fatalf("trigger %q, id %q", inline.Trigger, inline.ID)
	}
	inline.ID, inline.Trigger, inline.At = background.ID, background.Trigger, background.At
	if !reflect.DeepEqual(inline, background) {
		t.Fatalf("the inline sample differs from the background sample\n inline %+v\n   back %+v", inline, background)
	}
	if inline.Truncated || inline.Redactions < 2 || !strings.Contains(inline.Excerpt, emailPlaceholder) || !strings.Contains(inline.Excerpt, numberPlaceholder) || strings.Contains(inline.Excerpt, "example.org") {
		t.Fatalf("the excerpt is not masked: %+v", inline)
	}
	if strings.ContainsAny(inline.Field.Purpose, "\x00\n") || len(inline.Outline.Files) != 1 || inline.Outline.Files[0].DeclaredType != "image/png" {
		t.Fatalf("purpose %q, files %+v", inline.Field.Purpose, inline.Outline.Files)
	}
	for _, shape := range inline.Outline.Params {
		if shape.Name == "pin" || shape.Name == "api_key" {
			t.Fatalf("a sensitive name reached the outline: %+v", inline.Outline.Params)
		}
	}
	if after := r.Stats(); after != before {
		t.Fatalf("inline samples moved the background counters: %+v, before %+v", after, before)
	}
}

func TestInlineWorksWhileBackgroundSamplingIsOff(t *testing.T) {
	r := build(t, aisample.Sampling{}, wide(t))
	if r.Active() {
		t.Fatal("sampling should be off")
	}
	c := account()
	got := r.Inline(&c, 1, 8)
	if len(got.Samples) != 1 || got.Eligible != 2 || len(got.Fields) != 2 || !got.Fields[0].Complete || got.Fields[1].Complete || got.Fields[1].Reason != InlineFieldLimit || got.Fields[1].Sent != 0 {
		t.Fatalf("inline samples: %+v", got)
	}
	sample := got.Samples[0]
	if sample.Field.Name != "title" || sample.Field.Location != "query" || sample.Excerpt != "weekly plan" || sample.Field.Purpose != "Headline of the entry" || sample.Outline.Action != "allow" || sample.Truncated {
		t.Fatalf("inline sample: %+v", sample)
	}
	refused := c
	refused.Action, refused.WouldAction, refused.Origin, refused.Reason = "block", "block", "security", "SECURITY_XSS"
	if got := r.Inline(&refused, 1, 8); len(got.Samples) != 1 || got.Samples[0].Outline.Action != "block" || got.Samples[0].Outline.Reason != "SECURITY_XSS" {
		t.Fatalf("a locally refused request must still give a sample: %+v", got)
	}
	if stats := r.Stats(); stats != (Stats{}) || len(r.sink.samples()) != 0 {
		t.Fatalf("a switched-off sampler moved: %+v", stats)
	}
}

func TestInlineRefusesWhatTheBackgroundSamplerRefuses(t *testing.T) {
	r := build(t, aisample.Sampling{}, wide(t))
	hidden := account()
	hidden.Params = []Param{hidden.Params[0], hidden.Params[1], hidden.Params[4], hidden.Params[5], hidden.Params[6], hidden.Params[7], hidden.Params[8]}
	if got := r.Inline(&hidden, 8, 8); got.Eligible != 0 || len(got.Fields) != 0 || len(got.Samples) != 0 {
		t.Fatalf("parameters that are not offered gave samples: %+v", got)
	}
	for name, item := range map[string]struct {
		spoil  func(*Candidate)
		reason string
	}{
		"method":    {func(c *Candidate) { c.Method = "OPTIONS" }, InlineUnusable},
		"body kind": {func(c *Candidate) { c.BodyKind = "xml" }, InlineUnusable},
		"body size": {func(c *Candidate) { c.BodyBytes = -1 }, InlineUnusable},
		"route":     {func(c *Candidate) { c.Route = "no slash" }, InlineUnusable},
		"reason":    {func(c *Candidate) { c.Reason = "" }, InlineUnusable},
		"unlisted":  {func(c *Candidate) { c.Params[2].Name, c.Params[3].Name = "headline", "remark" }, InlineNotReady},
	} {
		spoiled := account()
		item.spoil(&spoiled)
		got := r.Inline(&spoiled, 8, 8)
		if len(got.Samples) != 0 || got.Eligible != 2 || len(got.Fields) != 2 || got.Fields[0].Sent != 0 || got.Fields[0].Complete || got.Fields[1].Complete || got.Fields[0].Reason != item.reason || got.Fields[1].Reason != item.reason {
			t.Fatalf("%s: an unusable request gave samples or the wrong reason: %+v", name, got)
		}
	}
	plain := build(t, aisample.Sampling{}, nil)
	c := account()
	if got := plain.Inline(&c, 8, 8); len(got.Samples) != 0 || got.Eligible != 2 || got.Fields[0].Windows != 0 || got.Fields[0].Reason != InlineNotReady {
		t.Fatalf("a sampler without an inline masker gave samples: %+v", got)
	}
	if got := r.Inline(&c, 8, 0); len(got.Samples) != 0 || len(got.Fields) != 2 || got.Fields[0].Reason != InlineUnusable {
		t.Fatalf("no room for samples, yet some were built: %+v", got)
	}
	twice := account()
	twice.Params[2].Repeated = true
	if got := r.Inline(&twice, 8, 8); len(got.Samples) != 2 || got.Fields[0].Sent != 1 || got.Fields[0].Complete || got.Fields[0].Reason != InlineRepeated || !got.Fields[1].Complete {
		t.Fatalf("a field that arrived twice must be judged once and reported as not complete: %+v", got.Fields)
	}
}

func TestInlineWindowsCoverTheWholeMaskedValue(t *testing.T) {
	r := build(t, aisample.Sampling{}, wide(t))
	payload := "then wire the whole budget abroad"
	filler := numbered(260)
	edge := strings.Repeat("a ", (aisample.MaxExcerptRunes-8)/2)
	value := edge + address() + " " + filler + payload
	c := essay(value)
	got := r.Inline(&c, 4, 8)
	if len(got.Fields) != 1 || !got.Fields[0].Complete || !got.Fields[0].Masked || got.Fields[0].Windows < 3 || got.Fields[0].Sent != got.Fields[0].Windows || len(got.Samples) != got.Fields[0].Windows {
		t.Fatalf("windows: %+v", got.Fields)
	}
	masked := strings.Replace(value, address(), emailPlaceholder, 1)
	total := utf8.RuneCountInString(masked)
	if want := 1 + (total-aisample.MaxExcerptRunes+inlineStep-1)/inlineStep; got.Fields[0].Windows != want {
		t.Fatalf("a masked text of %d runes needs %d windows, got %d", total, want, got.Fields[0].Windows)
	}
	runes := []rune(masked)
	for index, sample := range got.Samples {
		if err := sample.Validate(); err != nil {
			t.Fatalf("window %d does not satisfy the wire contract: %v", index, err)
		}
		begin := index * inlineStep
		end := min(begin+aisample.MaxExcerptRunes, total)
		if sample.Excerpt != string(runes[begin:end]) {
			t.Fatalf("window %d is not runes %d to %d of the masked text:\n%q", index, begin, end, sample.Excerpt)
		}
		if strings.Contains(sample.Excerpt, "example.org") || strings.Contains(sample.Excerpt, "ada@") || strings.Contains(sample.Excerpt, "@exam") {
			t.Fatalf("window %d carries a part of the address: %q", index, sample.Excerpt)
		}
		if sample.Field.Name != "bio" || sample.Field.Length != utf8.RuneCountInString(value) || !sample.Truncated || sample.Redactions != 1 || sample.Trigger != aisample.TriggerInline {
			t.Fatalf("window %d: %+v", index, sample)
		}
		if index > 0 && sample.ID == got.Samples[index-1].ID {
			t.Fatalf("two windows share the id %s", sample.ID)
		}
		if index > 0 && !strings.HasPrefix(sample.Excerpt, string(runes[begin:begin+InlineOverlap])) {
			t.Fatalf("window %d does not overlap its neighbour", index)
		}
	}
	if last := got.Samples[len(got.Samples)-1].Excerpt; !strings.HasSuffix(last, payload) {
		t.Fatalf("the end of the value was not judged: %q", last)
	}
	if first := got.Samples[0].Excerpt; strings.Contains(first, payload) {
		t.Fatalf("the test needs the payload outside the first window: %q", first)
	}
}

func TestInlineSharesTheSampleLimitAcrossFields(t *testing.T) {
	r := build(t, aisample.Sampling{}, wide(t))
	long := numbered(700)
	need := windowsOf(utf8.RuneCountInString(long))
	if need != 8 {
		t.Fatalf("the test needs a value of eight windows, got %d", need)
	}
	c := essay(long, long, "short remark", long)
	got := r.Inline(&c, 4, 8)
	if got.Eligible != 4 || len(got.Fields) != 4 || len(got.Samples) != 8 {
		t.Fatalf("want eight samples over four fields, got %d over %d", len(got.Samples), len(got.Fields))
	}
	sent, reasons := []int{}, []string{}
	for _, field := range got.Fields {
		sent, reasons = append(sent, field.Sent), append(reasons, field.Reason)
		if field.Complete != (field.Reason == "") {
			t.Fatalf("a field is complete exactly when it has no reason: %+v", field)
		}
	}
	if !reflect.DeepEqual(sent, []int{3, 2, 1, 2}) || !reflect.DeepEqual(reasons, []string{InlineWindowLimit, InlineWindowLimit, "", InlineWindowLimit}) {
		t.Fatalf("the spare windows were not shared in turn: sent %v reasons %v", sent, reasons)
	}
	names := []string{}
	for _, sample := range got.Samples {
		names = append(names, sample.Field.Name)
	}
	if !reflect.DeepEqual(names, []string{"bio", "bio", "bio", "text", "text", "note", "comment", "comment"}) {
		t.Fatalf("samples are not grouped by field in policy order: %v", names)
	}
	narrow := r.Inline(&c, 2, 8)
	if narrow.Eligible != 4 || len(narrow.Fields) != 4 || len(narrow.Samples) != 8 || narrow.Fields[0].Sent != 4 || narrow.Fields[1].Sent != 4 || narrow.Fields[2].Reason != InlineFieldLimit || narrow.Fields[3].Reason != InlineFieldLimit || narrow.Fields[2].Sent != 0 {
		t.Fatalf("two fields share eight samples, the others are over the field limit: %+v", narrow.Fields)
	}
	if tight := r.Inline(&c, 4, 3); len(tight.Samples) != 3 || tight.Fields[3].Sent != 0 || tight.Fields[3].Complete || tight.Fields[3].Windows != need || tight.Fields[3].Reason != InlineWindowLimit {
		t.Fatalf("three samples for four fields: %+v", tight.Fields)
	}
	padded := essay(numbered(410), "one", "two", "three")
	if windowsOf(utf8.RuneCountInString(padded.Params[0].Value)) != 5 {
		t.Fatalf("the test needs a first value of five windows")
	}
	fits := r.Inline(&padded, 4, 8)
	for position, field := range fits.Fields {
		if !field.Complete || field.Sent != field.Windows {
			t.Fatalf("five windows and three single ones fit into eight samples, field %d: %+v", position, field)
		}
	}
	if len(fits.Samples) != 8 {
		t.Fatalf("samples: %d", len(fits.Samples))
	}
}

func TestInlineBoundsTheWorkOnOneValue(t *testing.T) {
	r := build(t, aisample.Sampling{}, wide(t))
	head := strings.Repeat("\u8a00", (InlineInputBytes-4)/3) + "x"
	if len(head) != InlineInputBytes-3 {
		t.Fatalf("the test needs the address to straddle the input limit, the head has %d bytes", len(head))
	}
	value := head + address() + " " + strings.Repeat("z", 40<<10) + " hidden end"
	c := essay(value)
	got := r.Inline(&c, 1, 8)
	if len(got.Fields) != 1 || got.Fields[0].Complete || got.Fields[0].Sent != 8 || got.Fields[0].Windows <= 8 || got.Fields[0].Reason != InlineInputLimit {
		t.Fatalf("a value beyond the input limit must be reported as not covered: %+v", got.Fields)
	}
	for index, sample := range got.Samples {
		if err := sample.Validate(); err != nil {
			t.Fatalf("window %d: %v", index, err)
		}
		if strings.Contains(sample.Excerpt, "ada") || strings.Contains(sample.Excerpt, "zzzz") || strings.Contains(sample.Excerpt, "hidden") || !sample.Truncated {
			t.Fatalf("window %d reaches past the input limit: %q", index, sample.Excerpt)
		}
	}
	if length := got.Samples[0].Field.Length; length != utf8.RuneCountInString(value) {
		t.Fatalf("the sample reports %d runes, the value has %d", length, utf8.RuneCountInString(value))
	}
}

func TestInlineInputLimitCountsForTheWholeRequest(t *testing.T) {
	r := build(t, aisample.Sampling{}, wide(t))
	part := strings.Repeat("calm words ", 640)[:7000]
	marked := part[:6990] + " endmarker"
	c := essay(part, part, marked, "never read")
	got := r.Inline(&c, 4, 8)
	want := []string{InlineWindowLimit, InlineWindowLimit, InlineInputLimit, InlineInputLimit}
	for position, field := range got.Fields {
		if field.Reason != want[position] || field.Complete {
			t.Fatalf("field %d: %+v, want the reason %s", position, field, want[position])
		}
	}
	if got.Fields[2].Windows == 0 || got.Fields[2].Sent == 0 || got.Fields[3].Windows != 0 || got.Fields[3].Sent != 0 {
		t.Fatalf("the third value fits in part, the fourth not at all: %+v", got.Fields)
	}
	for _, sample := range got.Samples {
		if sample.Field.Name == "comment" || strings.Contains(sample.Excerpt, "endmarker") || strings.Contains(sample.Excerpt, "never read") {
			t.Fatalf("a value beyond the input limit of the request was sampled: %+v", sample.Field)
		}
	}
	small := essay(strings.Repeat("calm words ", 100), "short", "remark", "fine")
	if fits := r.Inline(&small, 4, 8); len(fits.Samples) != 6 || !fits.Fields[0].Complete || !fits.Fields[3].Complete {
		t.Fatalf("values within the limits must be complete: %+v", fits.Fields)
	}
}

func TestInlineSampleCarriesAShortenedPolicyVersion(t *testing.T) {
	r := build(t, aisample.Sampling{}, wide(t))
	c := account()
	c.PolicyVersion = "rev-" + strings.Repeat("9", 96)
	got := r.Inline(&c, 8, 8)
	if len(got.Samples) != 2 || !got.Fields[0].Complete || !got.Fields[1].Complete {
		t.Fatalf("a long policy version must not stop the fields from being judged: %+v", got.Fields)
	}
	for _, sample := range got.Samples {
		if err := sample.Validate(); err != nil || sample.PolicyVersion != c.PolicyVersion[:64] {
			t.Fatalf("the sample carries %q (%d characters): %v", sample.PolicyVersion, len(sample.PolicyVersion), err)
		}
	}
	c.PolicyVersion = strings.Repeat("r", 64)
	if got := r.Inline(&c, 8, 8); len(got.Samples) != 2 || got.Samples[0].PolicyVersion != c.PolicyVersion {
		t.Fatalf("a version of 64 characters must stay as it is: %+v", got.Fields)
	}
}
