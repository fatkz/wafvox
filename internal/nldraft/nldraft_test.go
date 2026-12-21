package nldraft

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"wafcore/internal/policy"
)

type findingCase struct {
	Text   string `json:"text"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Detail string `json:"detail"`
}

type canonicalFile struct {
	Text       string         `json:"text"`
	Language   string         `json:"language"`
	Purpose    string         `json:"purpose"`
	Query      []policy.Param `json:"query"`
	Response   []string       `json:"response"`
	Understood []findingCase  `json:"understood"`
}

type clauseCase struct {
	Name  string         `json:"name"`
	Text  string         `json:"text"`
	Kinds []string       `json:"kinds"`
	Query []policy.Param `json:"query"`
}

type rejected struct {
	Text string `json:"text"`
	Kind string `json:"kind"`
}

type unsupportedCase struct {
	Name     string         `json:"name"`
	Text     string         `json:"text"`
	Rejected []rejected     `json:"rejected"`
	Query    []policy.Param `json:"query"`
}

type mixedFile struct {
	Texts []string `json:"texts"`
}

type routeFile struct {
	Scenario struct {
		Text        string         `json:"text"`
		Method      string         `json:"method"`
		Path        string         `json:"path"`
		Purpose     string         `json:"purpose"`
		PathParams  []policy.Param `json:"path_params"`
		Body        []policy.Param `json:"body"`
		Query       []policy.Param `json:"query"`
		Response    []string       `json:"response"`
		Unsupported []string       `json:"unsupported"`
	} `json:"scenario"`
	Cases []struct {
		Text   string   `json:"text"`
		Method string   `json:"method"`
		Path   string   `json:"path"`
		Params []string `json:"params"`
		Kinds  []string `json:"kinds"`
	} `json:"cases"`
	Carry struct {
		Text  string   `json:"text"`
		Body  []string `json:"body"`
		Query []string `json:"query"`
	} `json:"carry"`
}

type responseFile struct {
	Accepted []struct {
		Text string   `json:"text"`
		Want []string `json:"want"`
	} `json:"accepted"`
	Rejected []string `json:"rejected"`
}

type purposeCase struct {
	Text string `json:"text"`
	Want string `json:"want"`
}

type limitsFile struct {
	Language         string `json:"language"`
	Sentence         string `json:"sentence"`
	FieldTemplate    string `json:"field_template"`
	EnumTemplate     string `json:"enum_template"`
	ResponseTemplate string `json:"response_template"`
}

type contextFile struct {
	Cases []struct {
		Text  string         `json:"text"`
		Query []policy.Param `json:"query"`
	} `json:"cases"`
	Ambiguous string `json:"ambiguous"`
}

type fragmentFile struct {
	Fragments []string `json:"fragments"`
	Joints    []string `json:"joints"`
	Letters   string   `json:"letters"`
}

func load[T any](t *testing.T, language, name string) T {
	t.Helper()
	var out T
	data, err := os.ReadFile(filepath.Join("testdata", language, name+".json"))
	if err != nil {
		t.Fatalf("test data %s/%s is unreadable: %v", language, name, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		t.Fatalf("test data %s/%s is invalid: %v", language, name, err)
	}
	return out
}

func routeOf(d Draft) policy.Route {
	route := policy.Route{ID: "draft-v1", Method: d.Method, Path: d.Path, Mode: "enforce", AdditionalQuery: "reject", Query: d.Query, PathParams: d.PathParams}
	if route.Method == "" {
		route.Method = "GET"
	}
	if route.Path == "" {
		route.Path = "/draft"
	}
	if len(d.Body) > 0 {
		route.Body = &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: d.Body}
	}
	if len(d.Response) > 0 {
		route.Response = &policy.Response{Fields: d.Response}
	}
	return route
}

func validate(d Draft) error {
	bundle := policy.Bundle{
		Format:      policy.Format,
		Version:     "draft-1",
		Tenant:      "demo",
		Environment: "test",
		IssuedAt:    time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
		Site:        policy.Site{ID: "shop", Hosts: []string{"shop.example.com"}, Origin: policy.Origin{URL: "https://shop:8443", ServerName: "shop"}},
		Security:    policy.Security{CRSVersion: policy.CRSVersion, Paranoia: 1, AnomalyThreshold: 5},
		Routes:      []policy.Route{routeOf(d)},
	}
	return bundle.Validate()
}

func invariants(t *testing.T, text string, d Draft) {
	t.Helper()
	if d.Query == nil || d.PathParams == nil || d.Body == nil || d.Response == nil || d.Understood == nil || d.Unsupported == nil {
		t.Fatalf("draft lists must never be nil, even when empty: %q", text)
	}
	if d.Language == "" {
		t.Fatalf("draft must name the detected language: %q", text)
	}
	all := append(append([]Finding{}, d.Understood...), d.Unsupported...)
	for _, f := range all {
		if f.Start < 0 || f.End < f.Start || f.End > len(text) || text[f.Start:f.End] != f.Text {
			t.Fatalf("finding offsets do not slice back to its text: %+v in %q", f, text)
		}
		if f.Kind == "" || f.Detail == "" {
			t.Fatalf("finding kind and detail must not be empty: %+v in %q", f, text)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Start < all[j].Start })
	for i := 1; i < len(all); i++ {
		if all[i].Start < all[i-1].End {
			t.Fatalf("findings overlap: %+v and %+v in %q", all[i-1], all[i], text)
		}
	}
	if err := validate(d); err != nil {
		t.Fatalf("draft breaks the policy model rules: %q: %v", text, err)
	}
	if again := Parse(text); !reflect.DeepEqual(d, again) {
		t.Fatalf("the same text produced two different drafts: %q", text)
	}
}

func kinds(list []Finding) []string {
	out := make([]string, len(list))
	for i, f := range list {
		out[i] = f.Kind
	}
	return out
}

func names(list []policy.Param) []string {
	var out []string
	for _, p := range list {
		out = append(out, p.Name)
	}
	return out
}

func canonicalExample(t *testing.T, language string) {
	c := load[canonicalFile](t, language, "canonical")
	got := Parse(c.Text)
	want := Draft{Language: c.Language, Purpose: c.Purpose, Query: c.Query, PathParams: []policy.Param{}, Body: []policy.Param{}, Response: c.Response, Understood: []Finding{}, Unsupported: []Finding{}}
	for _, f := range c.Understood {
		start := strings.Index(c.Text, f.Text)
		if start < 0 || strings.Count(c.Text, f.Text) != 1 {
			t.Fatalf("expected clause must occur exactly once in the text: %q", f.Text)
		}
		want.Understood = append(want.Understood, Finding{Text: f.Text, Start: start, End: start + len(f.Text), Kind: f.Kind, Target: f.Target, Detail: f.Detail})
	}
	if !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		wantJSON, _ := json.MarshalIndent(want, "", "  ")
		t.Fatalf("draft of the sample text differs from the expected one\ngot:\n%s\nwant:\n%s", gotJSON, wantJSON)
	}
	invariants(t, c.Text, got)
	for _, sentence := range strings.SplitAfter(c.Text, ". ") {
		sentence = strings.TrimSpace(sentence)
		start := strings.Index(c.Text, sentence)
		covered := false
		for _, f := range got.Understood {
			covered = covered || f.Start >= start && f.End <= start+len(sentence)
		}
		if !covered {
			t.Errorf("sentence is missing from the understood list: %q", sentence)
		}
	}
	q := got.Query[0]
	if q.Pattern != "" || len(q.Deny) != 1 || len(q.Enum) != 0 {
		t.Errorf("the allow sentence must not add a constraint that rejects Turkish letters, quotes or plus: %+v", q)
	}
}

func clauses(t *testing.T, language string) {
	cases := load[[]clauseCase](t, language, "clauses")
	if len(cases) < 60 {
		t.Fatalf("clause table needs at least 60 rows, has %d", len(cases))
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			got := Parse(c.Text)
			invariants(t, c.Text, got)
			if len(got.Unsupported) != 0 {
				t.Fatalf("text that must be understood was rejected: %q: %+v", c.Text, got.Unsupported)
			}
			if !reflect.DeepEqual(kinds(got.Understood), c.Kinds) {
				t.Fatalf("finding kinds for %q must be %v, got %v", c.Text, c.Kinds, kinds(got.Understood))
			}
			if !reflect.DeepEqual(got.Query, c.Query) {
				t.Fatalf("query parameters for %q differ\ngot:  %+v\nwant: %+v", c.Text, got.Query, c.Query)
			}
		})
	}
}

func unsupported(t *testing.T, language string) {
	for _, c := range load[[]unsupportedCase](t, language, "unsupported") {
		t.Run(c.Name, func(t *testing.T) {
			got := Parse(c.Text)
			invariants(t, c.Text, got)
			var seen []rejected
			for _, f := range got.Unsupported {
				seen = append(seen, rejected{f.Text, f.Kind})
			}
			if !reflect.DeepEqual(seen, c.Rejected) {
				t.Fatalf("unsupported list for %q must be %+v, got %+v", c.Text, c.Rejected, got.Unsupported)
			}
			if !reflect.DeepEqual(got.Query, c.Query) {
				t.Fatalf("a rejected clause must not change the draft for %q\ngot:  %+v\nwant: %+v", c.Text, got.Query, c.Query)
			}
			if len(got.Body) != 0 {
				t.Fatalf("a rejected clause must not produce body fields for %q: %+v", c.Text, got.Body)
			}
		})
	}
}

func mixedIsNotGuessed(t *testing.T, language string) {
	for _, text := range load[mixedFile](t, language, "mixed").Texts {
		got := Parse(text)
		invariants(t, text, got)
		if len(got.Understood) != 0 || len(got.Unsupported) != 1 || got.Unsupported[0].Text != text || got.Unsupported[0].Kind != "unknown_clause" {
			t.Errorf("mixed-language text must not be guessed: %q gave %+v / %+v", text, got.Understood, got.Unsupported)
		}
		if len(got.Query) != 0 {
			t.Errorf("mixed-language text must not produce parameters: %q gave %+v", text, got.Query)
		}
	}
}

func methodPathAndLocations(t *testing.T, language string) {
	file := load[routeFile](t, language, "routes")
	s := file.Scenario
	got := Parse(s.Text)
	invariants(t, s.Text, got)
	if got.Method != s.Method || got.Path != s.Path || got.Purpose != s.Purpose {
		t.Fatalf("method, path and purpose must be %q %q %q, got %q %q %q", s.Method, s.Path, s.Purpose, got.Method, got.Path, got.Purpose)
	}
	if !reflect.DeepEqual(got.PathParams, s.PathParams) || !reflect.DeepEqual(got.Body, s.Body) || !reflect.DeepEqual(got.Query, s.Query) {
		t.Fatalf("fields were not written to the right location\npath: %+v\nbody: %+v\nquery: %+v", got.PathParams, got.Body, got.Query)
	}
	if !reflect.DeepEqual(got.Response, s.Response) {
		t.Fatalf("top-level response fields must be %v, got %v", s.Response, got.Response)
	}
	rejectedTexts := []string{}
	for _, f := range got.Unsupported {
		rejectedTexts = append(rejectedTexts, f.Text)
	}
	if !reflect.DeepEqual(rejectedTexts, s.Unsupported) {
		t.Fatalf("unsupported clauses must be %q, got %+v", s.Unsupported, got.Unsupported)
	}
	for _, c := range file.Cases {
		got := Parse(c.Text)
		invariants(t, c.Text, got)
		for _, p := range got.PathParams {
			if !p.Required || p.Multi {
				t.Errorf("path parameter must be required and single-valued: %q gave %+v", c.Text, p)
			}
		}
		found := names(got.PathParams)
		if found == nil {
			found = []string{}
		}
		if got.Method != c.Method || got.Path != c.Path || !reflect.DeepEqual(found, c.Params) || !reflect.DeepEqual(kinds(got.Understood), c.Kinds) || len(got.Unsupported) != 0 {
			t.Errorf("method, path or findings differ for %q: %q %q %v %v / %+v", c.Text, got.Method, got.Path, found, kinds(got.Understood), got.Unsupported)
		}
	}
	carried := Parse(file.Carry.Text)
	if !reflect.DeepEqual(names(carried.Body), file.Carry.Body) || !reflect.DeepEqual(names(carried.Query), file.Carry.Query) {
		t.Errorf("a location clause must move the following fields: body %+v, query %+v", carried.Body, carried.Query)
	}
}

func responseFields(t *testing.T, language string) {
	file := load[responseFile](t, language, "response")
	for _, c := range file.Accepted {
		got := Parse(c.Text)
		invariants(t, c.Text, got)
		if !reflect.DeepEqual(got.Response, c.Want) || len(got.Unsupported) != 0 {
			t.Errorf("response fields for %q must be %v, got %v (%+v)", c.Text, c.Want, got.Response, got.Unsupported)
		}
		for _, f := range got.Understood {
			if f.Kind != "response_fields" {
				t.Errorf("only response findings are expected for %q: %+v", c.Text, f)
			}
		}
	}
	for _, text := range file.Rejected {
		got := Parse(text)
		invariants(t, text, got)
		if len(got.Response) != 0 || len(got.Unsupported) == 0 {
			t.Errorf("an ambiguous response sentence must not produce a field list: %q gave %v", text, got.Response)
		}
	}
}

func purpose(t *testing.T, language string) {
	for _, c := range load[[]purposeCase](t, language, "purpose") {
		got := Parse(c.Text)
		invariants(t, c.Text, got)
		if got.Purpose != c.Want || len(got.Unsupported) != 0 {
			t.Errorf("purpose for %q must be %q, got %q (%+v)", c.Text, c.Want, got.Purpose, got.Unsupported)
		}
	}
}

func inputLimits(t *testing.T, language string) {
	limits := load[limitsFile](t, language, "limits")
	for _, c := range []struct {
		name string
		text string
		kind string
	}{
		{"long", strings.Repeat(limits.Sentence, 400), "input_too_long"},
		{"broken", limits.Sentence + "\xff\xfe", "invalid_utf8"},
	} {
		got := Parse(c.text)
		want := Draft{Language: primaryLanguage, Query: []policy.Param{}, PathParams: []policy.Param{}, Body: []policy.Param{}, Response: []string{}, Understood: []Finding{}, Unsupported: got.Unsupported}
		if !reflect.DeepEqual(got, want) || len(got.Unsupported) != 1 || got.Unsupported[0].Kind != c.kind || got.Unsupported[0].Detail == "" {
			t.Errorf("%s input must give an empty draft with one finding: %+v", c.name, got)
			continue
		}
		f := got.Unsupported[0]
		if c.text[f.Start:f.End] != f.Text {
			t.Errorf("%s input finding does not slice back to its text: %+v", c.name, f)
		}
	}
	exact := strings.Repeat(limits.Sentence, 400)[:MaxInput]
	if got := Parse(exact); len(got.Query) != 1 || got.Language != limits.Language {
		t.Errorf("a text of exactly %d bytes must be interpreted in %q, got %q with %d parameters", MaxInput, limits.Language, got.Language, len(got.Query))
	}
	for _, text := range []string{"", "   \n\t ", "...", "!?;"} {
		got := Parse(text)
		invariants(t, text, got)
		if len(got.Understood)+len(got.Unsupported) != 0 {
			t.Errorf("blank text must not produce findings: %q gave %+v", text, got)
		}
	}
	encoded, err := json.Marshal(Parse(""))
	if err != nil || string(encoded) != `{"language":"en","query":[],"path_params":[],"body":[],"response":[],"understood":[],"unsupported":[]}` {
		t.Errorf("JSON shape of the empty draft differs: %s %v", encoded, err)
	}
}

func modelLimits(t *testing.T, language string) {
	limits := load[limitsFile](t, language, "limits")
	var many strings.Builder
	for i := range 70 {
		name := "p" + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		fmt.Fprintf(&many, limits.FieldTemplate, name)
	}
	got := Parse(many.String())
	invariants(t, many.String(), got)
	if len(got.Query) != 64 || len(got.Unsupported) != 6 || got.Unsupported[0].Kind != "unsupported_constraint" {
		t.Errorf("more than 64 query parameters must be rejected: %d parameters, %d rejections", len(got.Query), len(got.Unsupported))
	}
	var values []string
	for i := range 65 {
		values = append(values, "v"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	text := fmt.Sprintf(limits.EnumTemplate, strings.Join(values, ", "))
	got = Parse(text)
	invariants(t, text, got)
	if len(got.Query) != 0 || len(got.Unsupported) != 1 || got.Unsupported[0].Kind != "unsupported_constraint" {
		t.Errorf("an allowed-value list longer than 64 values must be rejected: %+v", got.Unsupported)
	}
	var fields []string
	for i := range 300 {
		fields = append(fields, "f"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	text = fmt.Sprintf(limits.ResponseTemplate, strings.Join(fields, ", "))
	got = Parse(text)
	invariants(t, text, got)
	if len(got.Response) != 0 || len(got.Unsupported) != 1 || got.Unsupported[0].Kind != "unsupported_constraint" {
		t.Errorf("a response list longer than 256 fields must be rejected: %d fields", len(got.Response))
	}
}

func contextCarry(t *testing.T, language string) {
	file := load[contextFile](t, language, "context")
	for _, c := range file.Cases {
		got := Parse(c.Text)
		invariants(t, c.Text, got)
		if !reflect.DeepEqual(got.Query, c.Query) {
			t.Errorf("an unnamed constraint went to the wrong field for %q\ngot:  %+v\nwant: %+v", c.Text, got.Query, c.Query)
		}
	}
	got := Parse(file.Ambiguous)
	invariants(t, file.Ambiguous, got)
	if len(got.Unsupported) != 2 || got.Unsupported[1].Kind != "ambiguous_target" || got.Query[0].MaxLength != nil {
		t.Errorf("a constraint whose target became ambiguous must not be applied: %+v", got.Unsupported)
	}
}

func propertyRecombination(t *testing.T, language string, seed uint64) {
	file := load[fragmentFile](t, language, "fragments")
	random := rand.New(rand.NewPCG(seed, 2026))
	for range 2000 {
		var b strings.Builder
		for range 1 + random.IntN(12) {
			b.WriteString(file.Fragments[random.IntN(len(file.Fragments))])
			b.WriteString(file.Joints[random.IntN(len(file.Joints))])
		}
		text := b.String()
		invariants(t, text, Parse(text))
	}
}

func propertyRandomInput(t *testing.T, language string, seed uint64) {
	file := load[fragmentFile](t, language, "fragments")
	random := rand.New(rand.NewPCG(seed, 2026))
	alphabet := []rune(file.Letters + " 0123456789.,;:!?'’`\"“”«»-–—/{}()[]<>+*%&=_\n\t\r\x00\u0306\u0307…")
	valid := 0
	for range 2000 {
		raw := make([]byte, random.IntN(200))
		for i := range raw {
			raw[i] = byte(random.IntN(256))
		}
		text := string(raw)
		got := Parse(text)
		if utf8.ValidString(text) {
			valid++
			invariants(t, text, got)
			continue
		}
		if len(got.Unsupported) != 1 || got.Unsupported[0].Kind != "invalid_utf8" || len(got.Understood) != 0 || len(got.Query) != 0 {
			t.Fatalf("invalid UTF-8 must give an empty draft with one finding: %q", text)
		}
	}
	if valid == 0 {
		t.Fatal("random inputs must include at least one valid text")
	}
	for range 2000 {
		runes := make([]rune, random.IntN(120))
		for i := range runes {
			runes[i] = alphabet[random.IntN(len(alphabet))]
		}
		text := string(runes)
		invariants(t, text, Parse(text))
	}
}

func TestCanonicalExample(t *testing.T) {
	canonicalExample(t, "tr")
}

func TestClauses(t *testing.T) {
	clauses(t, "tr")
}

func TestUnsupported(t *testing.T) {
	unsupported(t, "tr")
}

func TestEnglishIsNotGuessed(t *testing.T) {
	mixedIsNotGuessed(t, "tr")
}

func TestMethodPathAndLocations(t *testing.T) {
	methodPathAndLocations(t, "tr")
}

func TestResponseFields(t *testing.T) {
	responseFields(t, "tr")
}

func TestPurpose(t *testing.T) {
	purpose(t, "tr")
}

func TestInputLimits(t *testing.T) {
	inputLimits(t, "tr")
}

func TestModelLimits(t *testing.T) {
	modelLimits(t, "tr")
}

func TestContextCarry(t *testing.T) {
	contextCarry(t, "tr")
}

func TestPropertyRecombination(t *testing.T) {
	propertyRecombination(t, "tr", 7)
}

func TestPropertyRandomInput(t *testing.T) {
	propertyRandomInput(t, "tr", 11)
}

func detection(t *testing.T, language string) {
	for _, text := range load[[]string](t, language, "detect") {
		if got := Parse(text); got.Language != language {
			t.Errorf("language of %q must be detected as %q, got %q", text, language, got.Language)
		}
	}
}

func keyPaths(value any, prefix string, out map[string]bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return
	}
	for key, child := range object {
		out[prefix+key] = true
		keyPaths(child, prefix+key+".", out)
	}
}

func verbs(template string) string {
	var out []string
	for i := 0; i+1 < len(template); i++ {
		if template[i] != '%' {
			continue
		}
		end := i + 1
		for end < len(template) && strings.ContainsRune("[]0123456789", rune(template[end])) {
			end++
		}
		if end < len(template) {
			out = append(out, template[i:end+1])
		}
		i = end
	}
	plain := make([]string, len(out))
	for i, verb := range out {
		plain[i] = verb[len(verb)-1:]
	}
	sort.Strings(plain)
	return strings.Join(plain, "")
}

func TestLexiconKeys(t *testing.T) {
	if len(languages) != 2 || languages[0].code != "en" || languages[1].code != "tr" {
		t.Fatalf("exactly the en and tr lexicons must be embedded, with en first; got %d", len(languages))
	}
	paths := map[string]map[string]bool{}
	messages := map[string]map[string]string{}
	for _, code := range []string{"en", "tr"} {
		data, err := os.ReadFile(filepath.Join("lexicon", code+".json"))
		if err != nil {
			t.Fatalf("lexicon %s is unreadable: %v", code, err)
		}
		var tree map[string]any
		var file lexiconFile
		if err := json.Unmarshal(data, &tree); err != nil {
			t.Fatalf("lexicon %s is invalid: %v", code, err)
		}
		if err := json.Unmarshal(data, &file); err != nil || file.Language != code {
			t.Fatalf("lexicon %s must declare its own language code: %q %v", code, file.Language, err)
		}
		paths[code] = map[string]bool{}
		keyPaths(tree, "", paths[code])
		messages[code] = file.Messages
	}
	if len(paths["en"]) < 150 {
		t.Fatalf("lexicon key walk found too few keys: %d", len(paths["en"]))
	}
	for path := range paths["en"] {
		if !paths["tr"][path] {
			t.Errorf("key %s exists in en.json but is missing from tr.json", path)
		}
	}
	for path := range paths["tr"] {
		if !paths["en"][path] {
			t.Errorf("key %s exists in tr.json but is missing from en.json", path)
		}
	}
	for key, template := range messages["en"] {
		if verbs(template) != verbs(messages["tr"][key]) {
			t.Errorf("message %s takes different arguments in en.json and tr.json: %q vs %q", key, template, messages["tr"][key])
		}
		if template == "" || messages["tr"][key] == "" {
			t.Errorf("message %s must not be empty in either lexicon", key)
		}
	}
}

func TestLanguageDetection(t *testing.T) {
	for _, language := range []string{"en", "tr"} {
		t.Run(language, func(t *testing.T) {
			detection(t, language)
		})
	}
}

func TestEnglishCanonicalExample(t *testing.T) {
	canonicalExample(t, "en")
}

func TestEnglishClauses(t *testing.T) {
	clauses(t, "en")
}

func TestEnglishUnsupported(t *testing.T) {
	unsupported(t, "en")
}

func TestEnglishMixedIsNotGuessed(t *testing.T) {
	mixedIsNotGuessed(t, "en")
}

func TestEnglishMethodPathAndLocations(t *testing.T) {
	methodPathAndLocations(t, "en")
}

func TestEnglishResponseFields(t *testing.T) {
	responseFields(t, "en")
}

func TestEnglishPurpose(t *testing.T) {
	purpose(t, "en")
}

func TestEnglishInputLimits(t *testing.T) {
	inputLimits(t, "en")
}

func TestEnglishModelLimits(t *testing.T) {
	modelLimits(t, "en")
}

func TestEnglishContextCarry(t *testing.T) {
	contextCarry(t, "en")
}

func TestEnglishPropertyRecombination(t *testing.T) {
	propertyRecombination(t, "en", 13)
}

func TestEnglishPropertyRandomInput(t *testing.T) {
	propertyRandomInput(t, "en", 17)
}
