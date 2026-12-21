package stage16

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"wafcore/tools/perf/quality"
)

const (
	templatesPath = "../../benchmarks/quality/templates.json"
	manifestPath  = "../../benchmarks/quality/manifest.json"
	knownPath     = "../../benchmarks/quality/known-false-refusals.json"
)

func templates(t testing.TB) *quality.Templates {
	t.Helper()
	out, err := quality.Load(templatesPath)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func split(t testing.TB, name string) []quality.Sample {
	t.Helper()
	out, err := templates(t).Generate(name)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWilsonIntervalMatchesReferenceValues(t *testing.T) {
	for _, tc := range []struct {
		k, n      int
		low, high float64
	}{
		{50, 100, 0.403832, 0.596168},
		{0, 5000, 0, 0.000767702},
		{2, 1000, 0.000548644, 0.007262808},
		{1000, 1000, 0.996173242, 1},
	} {
		low, high := quality.Wilson(tc.k, tc.n)
		if !near(low, tc.low, 1e-6) || !near(high, tc.high, 1e-6) {
			t.Errorf("Wilson(%d, %d) = %.9f, %.9f, expected %.9f, %.9f", tc.k, tc.n, low, high, tc.low, tc.high)
		}
	}
	if low, high := quality.Wilson(0, 0); low != 0 || high != 1 {
		t.Errorf("an empty sample must give the whole range, got %v %v", low, high)
	}
}

func TestExactUpperBoundMatchesReferenceValues(t *testing.T) {
	for _, tc := range []struct {
		k, n int
		want float64
	}{
		{0, 100, 0.029513050},
		{1, 100, 0.046559811},
		{3, 1000, 0.007735245},
		{0, 5000, 0.000598967},
		{0, 32000, 0.0000936123},
		{1, 32000, 0.000148237},
	} {
		if got := quality.UpperBound(tc.k, tc.n, 0.95); !near(got, tc.want, 1e-8) {
			t.Errorf("UpperBound(%d, %d) = %.10f, expected %.10f", tc.k, tc.n, got, tc.want)
		}
	}
	if got := quality.UpperBound(0, 0, 0.95); got != 1 {
		t.Errorf("an empty sample bounds nothing, got %v", got)
	}
	if got := quality.RequiredZeroErrorSamples(0.0001, 0.95); got != 29956 {
		t.Errorf("samples needed to bound 0.01 percent with zero errors: %d, expected 29956", got)
	}
	if quality.UpperBound(0, 29956, 0.95) > 0.0001 || quality.UpperBound(0, 29955, 0.95) <= 0.0001 {
		t.Error("the required sample size is not the smallest one that reaches the target")
	}
}

func fakeDecider(wrong map[string]quality.Outcome) quality.Decider {
	return func(s quality.Sample) (quality.Outcome, error) {
		if s.ID == "broken" {
			return quality.Outcome{}, errors.New("connection reset")
		}
		if out, ok := wrong[s.ID]; ok {
			return out, nil
		}
		if s.Label == quality.LabelLegitimate {
			return quality.Outcome{Status: s.Expect[0]}, nil
		}
		origin := quality.GroupSecurity
		if s.Group == quality.GroupValidation {
			origin = quality.GroupValidation
		}
		return quality.Outcome{Status: s.Expect[0], Refused: true, Origin: origin}, nil
	}
}

func fabricated() []quality.Sample {
	var out []quality.Sample
	add := func(count int, label, group, class string, expect int) {
		for i := range count {
			out = append(out, quality.Sample{ID: class + "-" + string(rune('a'+i/26)) + string(rune('a'+i%26)), Split: quality.SplitCheck, Label: label, Group: group, Class: class, Carrier: "search", Method: "GET", Path: "/search?q=x", Expect: []int{expect}})
		}
	}
	add(400, quality.LabelLegitimate, "", "search_plain", 200)
	add(100, quality.LabelLegitimate, "", "order_plain", 201)
	add(60, quality.LabelViolation, quality.GroupSecurity, "xss", 403)
	add(40, quality.LabelViolation, quality.GroupSecurity, "sql_injection", 403)
	add(50, quality.LabelViolation, quality.GroupValidation, "page_range", 400)
	return out
}

func class(t *testing.T, r quality.Report, name string) quality.ClassStats {
	t.Helper()
	for _, c := range r.Classes {
		if c.Class == name {
			return c
		}
	}
	t.Fatalf("class %s is missing from the report", name)
	return quality.ClassStats{}
}

func TestEvaluationSeparatesCaughtMissedAndWronglyRefused(t *testing.T) {
	samples := fabricated()
	samples = append(samples, quality.Sample{ID: "broken", Split: quality.SplitCheck, Label: quality.LabelLegitimate, Class: "search_plain", Carrier: "search", Method: "GET", Path: "/search?q=y", Expect: []int{200}})
	wrong := map[string]quality.Outcome{
		"search_plain-aa":  {Status: 403, Refused: true, Origin: quality.GroupSecurity, Reason: "CRS"},
		"search_plain-ab":  {Status: 400, Refused: true, Origin: quality.GroupValidation},
		"order_plain-aa":   {Status: 403, Refused: true, Origin: quality.GroupSecurity},
		"xss-aa":           {Status: 200},
		"xss-ab":           {Status: 400, Refused: true, Origin: quality.GroupValidation},
		"sql_injection-aa": {Status: 200},
		"sql_injection-ab": {Status: 200},
		"page_range-aa":    {Status: 200},
	}
	report, err := quality.Evaluate(samples, fakeDecider(wrong), 4)
	if err != nil {
		t.Fatal(err)
	}
	if report.Split != quality.SplitCheck || report.Digest != quality.Digest(samples) || report.Digest == "" {
		t.Fatalf("split %q, digest %q", report.Split, report.Digest)
	}
	plain := class(t, report, "search_plain")
	if plain.Total != 401 || plain.WronglyRefused != 2 || plain.Allowed != 398 || plain.Errors != 1 || plain.Caught != 0 || plain.Missed != 0 {
		t.Fatalf("legitimate class: %+v", plain)
	}
	if !near(plain.Rate, 2.0/400, 1e-12) {
		t.Fatalf("the false refusal rate must leave out samples without an answer: %v", plain.Rate)
	}
	xss := class(t, report, "xss")
	if xss.Total != 60 || xss.Caught != 59 || xss.CaughtOtherwise != 1 || xss.Missed != 1 || xss.WronglyRefused != 0 {
		t.Fatalf("violation class: %+v", xss)
	}
	low, high := quality.Wilson(59, 60)
	if !near(xss.Rate, 59.0/60, 1e-12) || xss.Low != low || xss.High != high {
		t.Fatalf("interval of the class: %+v", xss)
	}
	if got := class(t, report, "sql_injection"); got.Missed != 2 || got.Caught != 38 {
		t.Fatalf("second class: %+v", got)
	}
	if got := class(t, report, "page_range"); got.Group != quality.GroupValidation || got.Missed != 1 || got.Caught != 49 {
		t.Fatalf("validation class: %+v", got)
	}
	if report.Legitimate.Total != 501 || report.Legitimate.WronglyRefused != 3 || report.Legitimate.Errors != 1 || !near(report.Legitimate.Rate, 3.0/500, 1e-12) {
		t.Fatalf("legitimate totals: %+v", report.Legitimate)
	}
	if !near(report.Legitimate.UpperBound, quality.UpperBound(3, 500, 0.95), 1e-12) {
		t.Fatalf("upper bound of the false refusal rate: %v", report.Legitimate.UpperBound)
	}
	if report.Violations.Total != 150 || report.Violations.Caught != 146 || report.Violations.Missed != 4 {
		t.Fatalf("violation totals: %+v", report.Violations)
	}
	if report.Unlabelled != 0 || report.FalseRefusalTarget != 0.0001 || report.RequiredZeroErrorSamples != 29956 || !strings.Contains(report.Method, "Wilson") || !strings.Contains(report.Method, "Clopper") {
		t.Fatalf("report header: unlabelled %d, target %v, method %q", report.Unlabelled, report.FalseRefusalTarget, report.Method)
	}
	kinds := map[string]int{}
	for _, example := range report.Examples {
		kinds[example.Kind]++
	}
	if kinds["wrongly_refused"] != 3 || kinds["missed"] != 4 || kinds["error"] != 1 {
		t.Fatalf("examples: %v", kinds)
	}
	unlabelled := append(fabricated(), quality.Sample{ID: "stray", Split: quality.SplitCheck, Class: "search_plain", Method: "GET", Path: "/search?q=z", Expect: []int{200}})
	if _, err := quality.Evaluate(unlabelled, fakeDecider(nil), 2); err == nil {
		t.Fatal("a sample without a label was evaluated")
	}
	two := append(fabricated(), quality.Sample{ID: "other", Split: quality.SplitTuning, Label: quality.LabelLegitimate, Class: "search_plain", Method: "GET", Path: "/search?q=w", Expect: []int{200}})
	if _, err := quality.Evaluate(two, fakeDecider(nil), 2); err == nil {
		t.Fatal("samples from two splits were evaluated together")
	}
}

func verdictFor(legitimate, wrong, violations, missed int, splitName string) (string, []string) {
	r := quality.Report{Schema: 1, Split: splitName, Digest: "sha256:check", Mode: quality.ModeEngine, FalseRefusalTarget: quality.FalseRefusalTarget, Confidence: quality.Confidence}
	r.Legitimate = quality.Totals{Total: legitimate, WronglyRefused: wrong, Rate: float64(wrong) / float64(max(legitimate, 1)), UpperBound: quality.UpperBound(wrong, legitimate, 0.95)}
	r.Violations = quality.Totals{Total: violations, Caught: violations - missed, Missed: missed}
	r.Classes = []quality.ClassStats{{Class: "search_plain", Label: quality.LabelLegitimate, Total: legitimate, Allowed: legitimate - wrong, WronglyRefused: wrong}, {Class: "xss", Label: quality.LabelViolation, Group: quality.GroupSecurity, Total: violations, Caught: violations - missed, Missed: missed}}
	manifest := quality.Manifest{Schema: 1, Digests: map[string]string{quality.SplitCheck: "sha256:check", quality.SplitTuning: "sha256:tuning"}, Counts: map[string]int{quality.SplitCheck: legitimate + violations}}
	return quality.Verdict(r, manifest)
}

func joined(messages []string) string {
	return strings.Join(messages, "\n")
}

func TestVerdictNeverTurnsASmallSampleIntoSuccess(t *testing.T) {
	state, messages := verdictFor(5000, 0, 500, 0, quality.SplitCheck)
	if state != quality.StateNotRun || !strings.Contains(joined(messages), "29956") || !strings.Contains(joined(messages), "0.0599") {
		t.Fatalf("zero errors in 5000 samples: %s %v", state, messages)
	}
	if state, messages := verdictFor(32000, 0, 500, 0, quality.SplitCheck); state != quality.StatePass || !strings.Contains(joined(messages), "bound") {
		t.Fatalf("zero errors in 32000 samples: %s %v", state, messages)
	}
	if state, messages := verdictFor(32000, 1, 500, 0, quality.SplitCheck); state != quality.StateNotRun || !strings.Contains(joined(messages), "0.0148") {
		t.Fatalf("one error in 32000 samples: %s %v", state, messages)
	}
	if state, messages := verdictFor(32000, 4, 500, 0, quality.SplitCheck); state != quality.StateFail || !strings.Contains(joined(messages), "false refusal rate") {
		t.Fatalf("four errors in 32000 samples: %s %v", state, messages)
	}
	if state, messages := verdictFor(32000, 0, 500, 1, quality.SplitCheck); state != quality.StateFail || !strings.Contains(joined(messages), "missed") {
		t.Fatalf("a missed violation: %s %v", state, messages)
	}
	if state, messages := verdictFor(32000, 0, 500, 0, quality.SplitTuning); state != quality.StateFail || !strings.Contains(joined(messages), "tuning") {
		t.Fatalf("the tuning split as final check: %s %v", state, messages)
	}
	if state, _ := verdictFor(0, 0, 0, 0, quality.SplitCheck); state != quality.StateNotRun {
		t.Fatalf("an empty report: %s", state)
	}
	r := quality.Report{Schema: 1, Split: quality.SplitCheck, Digest: "sha256:other", Legitimate: quality.Totals{Total: 32000}, Violations: quality.Totals{Total: 10, Caught: 10}}
	if state, messages := quality.Verdict(r, quality.Manifest{Digests: map[string]string{quality.SplitCheck: "sha256:check"}}); state != quality.StateFail || !strings.Contains(joined(messages), "digest") {
		t.Fatalf("a foreign data set: %s %v", state, messages)
	}
	withErrors := quality.Report{Schema: 1, Split: quality.SplitCheck, Digest: "sha256:check", Legitimate: quality.Totals{Total: 32000, Errors: 3}, Violations: quality.Totals{Total: 10, Caught: 10}}
	if state, messages := quality.Verdict(withErrors, quality.Manifest{Digests: map[string]string{quality.SplitCheck: "sha256:check"}}); state != quality.StateNotRun || !strings.Contains(joined(messages), "without an answer") {
		t.Fatalf("samples without an answer: %s %v", state, messages)
	}
}

func TestLabelledSetIsRepeatableAndSplit(t *testing.T) {
	tuning, check := split(t, quality.SplitTuning), split(t, quality.SplitCheck)
	manifest, err := quality.LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if quality.Digest(tuning) != manifest.Digests[quality.SplitTuning] || quality.Digest(check) != manifest.Digests[quality.SplitCheck] {
		t.Fatalf("the generated sets differ from the recorded digests: tuning %s, check %s", quality.Digest(tuning), quality.Digest(check))
	}
	if manifest.Counts[quality.SplitTuning] != len(tuning) || manifest.Counts[quality.SplitCheck] != len(check) || manifest.Seed != templates(t).Seed {
		t.Fatalf("recorded counts %v, generated %d and %d", manifest.Counts, len(tuning), len(check))
	}
	if again := split(t, quality.SplitCheck); quality.Digest(again) != quality.Digest(check) {
		t.Fatal("generation is not repeatable")
	}
	seen := map[string]string{}
	for _, s := range tuning {
		if s.Split != quality.SplitTuning {
			t.Fatalf("sample %s carries split %q", s.ID, s.Split)
		}
		if other, ok := seen[quality.Key(s)]; ok {
			t.Fatalf("samples %s and %s are the same request", other, s.ID)
		}
		seen[quality.Key(s)] = s.ID
	}
	for _, s := range check {
		if s.Split != quality.SplitCheck {
			t.Fatalf("sample %s carries split %q", s.ID, s.Split)
		}
		if other, ok := seen[quality.Key(s)]; ok {
			t.Fatalf("sample %s of the check split repeats %s", s.ID, other)
		}
		seen[quality.Key(s)] = s.ID
	}
	if _, err := templates(t).Generate("final"); err == nil {
		t.Fatal("an unknown split was generated")
	}
}

func TestLabelledSetCoversTheStarterRoutes(t *testing.T) {
	check := split(t, quality.SplitCheck)
	legitimate, violations := 0, 0
	classes, carriers, groups := map[string]int{}, map[string]int{}, map[string]int{}
	unicode, atSearchLimit, atNoteLimit, atMessageLimit := 0, 0, 0, 0
	for _, s := range check {
		if s.ID == "" || s.Class == "" || len(s.Expect) == 0 || (s.Label != quality.LabelLegitimate && s.Label != quality.LabelViolation) {
			t.Fatalf("incomplete sample: %+v", s)
		}
		classes[s.Label+":"+s.Class]++
		carriers[s.Carrier]++
		if s.Label == quality.LabelViolation {
			violations++
			groups[s.Group]++
			if s.Group != quality.GroupSecurity && s.Group != quality.GroupValidation {
				t.Fatalf("violation %s has group %q", s.ID, s.Group)
			}
			continue
		}
		legitimate++
		text := s.Body
		if s.Carrier == "search" {
			_, raw, _ := strings.Cut(s.Path, "?")
			values, err := url.ParseQuery(raw)
			if err != nil || values.Get("q") == "" {
				t.Fatalf("legitimate search %s: %q", s.ID, s.Path)
			}
			text = values.Get("q")
			if utf8.RuneCountInString(text) > 100 {
				t.Fatalf("legitimate search %s is longer than the policy allows", s.ID)
			}
			if utf8.RuneCountInString(text) == 100 {
				atSearchLimit++
			}
		}
		if s.Class == "order_limit" {
			atNoteLimit++
		}
		if s.Class == "contact_limit" {
			atMessageLimit++
		}
		for _, r := range text {
			if r > 0x7f {
				unicode++
				break
			}
		}
	}
	if legitimate < 29956 || violations < 2000 {
		t.Fatalf("check split holds %d legitimate and %d violation samples", legitimate, violations)
	}
	if tuning := split(t, quality.SplitTuning); len(tuning) < 3000 {
		t.Fatalf("tuning split holds %d samples", len(tuning))
	}
	if unicode < 2000 || atSearchLimit < 200 || atNoteLimit < 200 || atMessageLimit < 200 {
		t.Fatalf("unicode %d, searches at the limit %d, notes at the limit %d, messages at the limit %d", unicode, atSearchLimit, atNoteLimit, atMessageLimit)
	}
	for _, carrier := range []string{"search", "order", "contact"} {
		if carriers[carrier] < 1000 {
			t.Errorf("carrier %s has %d samples", carrier, carriers[carrier])
		}
	}
	if groups[quality.GroupSecurity] < 1000 || groups[quality.GroupValidation] < 500 {
		t.Fatalf("violation groups: %v", groups)
	}
	for _, name := range []string{"violation:xss", "violation:sql_injection", "violation:path_traversal", "violation:command_injection", "violation:lookup_injection"} {
		if classes[name] < 100 {
			t.Errorf("class %s has %d samples", name, classes[name])
		}
	}
	if len(classes) < 14 {
		t.Fatalf("only %d classes: %v", len(classes), classes)
	}
}

func TestTuningSplitAgainstTheStarterPolicy(t *testing.T) {
	decide, version, done, err := quality.EngineDecider()
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	report, err := quality.Evaluate(split(t, quality.SplitTuning), decide, 4)
	if err != nil {
		t.Fatal(err)
	}
	if version != "rev-1" || report.Split != quality.SplitTuning {
		t.Fatalf("policy version %q, split %q", version, report.Split)
	}
	if report.Legitimate.Errors != 0 || report.Violations.Errors != 0 {
		t.Fatalf("samples without a decision: %+v %+v", report.Legitimate, report.Violations)
	}
	for _, c := range report.Classes {
		if c.Total != c.Allowed+c.Refused+c.Errors {
			t.Errorf("class %s does not add up: %+v", c.Class, c)
		}
		if c.Label == quality.LabelViolation && (c.Caught+c.Missed != c.Total || c.Refused != c.Caught) {
			t.Errorf("violation class %s does not add up: %+v", c.Class, c)
		}
		if c.Label == quality.LabelLegitimate && c.WronglyRefused != c.Refused {
			t.Errorf("legitimate class %s does not add up: %+v", c.Class, c)
		}
	}
	if report.Violations.Missed != 0 {
		for _, example := range report.Examples {
			if example.Kind == "missed" {
				t.Errorf("labelled violation %s (%s) was allowed: %s %s", example.ID, example.Class, example.Path, example.Body)
			}
		}
		t.Fatalf("%d of %d labelled violations in the tuning split were allowed", report.Violations.Missed, report.Violations.Total)
	}
	known, err := quality.LoadKnown(knownPath)
	if err != nil {
		t.Fatal(err)
	}
	if known.PolicyVersion != version || known.Legitimate != report.Legitimate.Total || known.Violations != report.Violations.Total {
		t.Fatalf("the recorded findings belong to policy %q, %d legitimate samples and %d violations", known.PolicyVersion, known.Legitimate, known.Violations)
	}
	if len(known.History) == 0 {
		t.Fatal("the tuning history is missing")
	}
	if last := known.History[len(known.History)-1]; last.FalseRefusals != report.Legitimate.WronglyRefused || last.Missed != report.Violations.Missed {
		t.Fatalf("the last recorded tuning round says %d false refusals and %d missed violations, the engine gives %d and %d", last.FalseRefusals, last.Missed, report.Legitimate.WronglyRefused, report.Violations.Missed)
	}
	allowed := map[string]int{}
	for _, entry := range known.Entries {
		if entry.Pattern == "" || entry.Example == "" || entry.State == "" {
			t.Errorf("recorded finding %s is incomplete", entry.Rule)
		}
		for _, field := range entry.Fields {
			allowed[entry.Rule+" "+field] = entry.TuningCount
		}
		allowed[entry.Rule] = entry.TuningCount
	}
	seen := map[string]int{}
	for _, example := range report.Examples {
		if example.Kind != "wrongly_refused" {
			continue
		}
		parts := strings.Fields(example.Reason)
		if len(parts) != 3 {
			t.Fatalf("refusal of %s carries no rule and field: %q", example.ID, example.Reason)
		}
		if _, ok := allowed[parts[1]+" "+parts[2]]; !ok {
			t.Errorf("legitimate sample %s (%s) was refused by %s on %s, which is not a recorded finding: %s %s", example.ID, example.Class, parts[1], parts[2], example.Path, example.Body)
		}
		seen[parts[1]]++
	}
	total := 0
	for rule, count := range seen {
		total += count
		if count > allowed[rule] {
			t.Errorf("rule %s refused %d legitimate samples of the tuning split, %d are recorded", rule, count, allowed[rule])
		}
	}
	if total != report.Legitimate.WronglyRefused {
		t.Fatalf("%d false refusals, %d of them with an example", report.Legitimate.WronglyRefused, total)
	}
	if state, messages := quality.Verdict(report, quality.Manifest{Digests: map[string]string{quality.SplitTuning: report.Digest}}); state != quality.StateFail || !strings.Contains(joined(messages), "tuning") {
		t.Fatalf("the tuning split must never pass as the final check: %s %v", state, messages)
	}
}
