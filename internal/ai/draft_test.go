package ai

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const validDraftJSON = `{
  "parameters": [
    {"name": "q", "location": "query", "type": "string", "required": true, "multi": false, "min_length": 1, "max_length": 80,
     "forbidden_content": ["xss", "sql_injection"], "positive_examples": ["C++ book", "O'Neill"], "negative_examples": ["<script>alert(1)</script>"]},
    {"name": "page", "location": "query", "type": "integer", "required": false, "multi": false, "min_number": 1, "max_number": 500,
     "forbidden_content": [], "positive_examples": ["1", "20"], "negative_examples": ["abc", "-1"]},
    {"name": "sort", "location": "query", "type": "string", "required": false, "multi": false, "enum": ["price_asc", "price_desc"],
     "forbidden_content": [], "positive_examples": ["price_asc"], "negative_examples": ["random"]}
  ],
  "ambiguities": ["no upper bound is given for 'short text'"]
}`

func TestDecodeDraftAcceptsValidDraft(t *testing.T) {
	draft, err := DecodeDraft([]byte(validDraftJSON))
	if err != nil {
		t.Fatalf("a valid draft should be accepted: %v", err)
	}
	if len(draft.Parameters) != 3 || draft.Parameters[0].Name != "q" || *draft.Parameters[0].MaxLength != 80 {
		t.Fatalf("draft fields should be read, got %+v", draft)
	}
	if *draft.Parameters[1].MaxNumber != 500 || draft.Parameters[2].Enum[1] != "price_desc" || len(draft.Ambiguities) != 1 {
		t.Fatalf("number limit, enum and ambiguity should be read, got %+v", draft)
	}
}

func mutateDraft(t *testing.T, edit func(root map[string]any, first map[string]any)) []byte {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal([]byte(validDraftJSON), &root); err != nil {
		t.Fatalf("sample draft could not be decoded: %v", err)
	}
	first := root["parameters"].([]any)[0].(map[string]any)
	edit(root, first)
	out, err := json.Marshal(root)
	if err != nil {
		t.Fatalf("draft could not be encoded: %v", err)
	}
	return out
}

func TestDecodeDraftRejectsAnythingOutsideSchema(t *testing.T) {
	cases := map[string]func(root, first map[string]any){
		"top-level code field":          func(root, first map[string]any) { root["code"] = "return true" },
		"top-level publish instruction": func(root, first map[string]any) { root["publish"] = true },
		"top-level permission":          func(root, first map[string]any) { root["permissions"] = []string{"admin"} },
		"CEL expression in parameter":   func(root, first map[string]any) { first["cel"] = "request.q.size() < 10" },
		"regex in parameter":            func(root, first map[string]any) { first["pattern"] = ".*" },
		"unknown location":              func(root, first map[string]any) { first["location"] = "body2" },
		"unknown type":                  func(root, first map[string]any) { first["type"] = "regex" },
		"unknown content class":         func(root, first map[string]any) { first["forbidden_content"] = []string{"everything"} },
		"inverted length limit":         func(root, first map[string]any) { first["min_length"] = 90 },
		"negative length":               func(root, first map[string]any) { first["min_length"] = -1 },
		"number limit on string field":  func(root, first map[string]any) { first["max_number"] = 5 },
		"invalid name":                  func(root, first map[string]any) { first["name"] = "q; DROP TABLE" },
		"empty name":                    func(root, first map[string]any) { first["name"] = "" },
		"string instead of boolean":     func(root, first map[string]any) { first["required"] = "yes" },
		"missing required field":        func(root, first map[string]any) { delete(first, "type") },
		"missing ambiguity list":        func(root, first map[string]any) { delete(root, "ambiguities") },
		"overlong example":              func(root, first map[string]any) { first["positive_examples"] = []string{strings.Repeat("a", 5000)} },
		"duplicate parameter": func(root, first map[string]any) {
			root["parameters"] = append(root["parameters"].([]any), first)
		},
	}
	for name, edit := range cases {
		_, err := DecodeDraft(mutateDraft(t, edit))
		if !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("%s: the draft should be rejected, result: %v", name, err)
		}
	}
}

func TestDecodeDraftRejectsMalformedDocuments(t *testing.T) {
	for _, doc := range []string{"", "[]", "null", `"text"`, validDraftJSON + `{"extra": 1}`, "```json\n" + validDraftJSON + "\n```", `{"parameters": [], "ambiguities": []} trailing`} {
		if _, err := DecodeDraft([]byte(doc)); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("a malformed document should be rejected (%.30q), result: %v", doc, err)
		}
	}
}

func TestDecodeDraftLimitsParameterCount(t *testing.T) {
	var params []string
	for i := range 40 {
		params = append(params, `{"name": "p`+string(rune('a'+i%26))+string(rune('a'+i/26))+`", "location": "query", "type": "boolean", "required": false, "multi": false, "forbidden_content": [], "positive_examples": [], "negative_examples": []}`)
	}
	doc := `{"parameters": [` + strings.Join(params, ",") + `], "ambiguities": []}`
	if _, err := DecodeDraft([]byte(doc)); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("more than 32 parameters should be rejected, result: %v", err)
	}
}

func jsonTags(t reflect.Type) []string {
	var tags []string
	for i := range t.NumField() {
		tags = append(tags, strings.Split(t.Field(i).Tag.Get("json"), ",")[0])
	}
	sort.Strings(tags)
	return tags
}

func schemaKeys(t *testing.T, object map[string]any) []string {
	t.Helper()
	if object["additionalProperties"] != false {
		t.Fatalf("the schema object should forbid additional properties: %v", object["additionalProperties"])
	}
	var keys []string
	for key := range object["properties"].(map[string]any) {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func TestDraftSchemaMatchesStructs(t *testing.T) {
	var schema map[string]any
	if err := json.Unmarshal(DraftSchema(), &schema); err != nil {
		t.Fatalf("the draft schema should be valid JSON: %v", err)
	}
	if got, want := schemaKeys(t, schema), jsonTags(reflect.TypeOf(PolicyDraft{})); !reflect.DeepEqual(got, want) {
		t.Fatalf("top-level schema fields should match the struct, schema %v struct %v", got, want)
	}
	item := schema["properties"].(map[string]any)["parameters"].(map[string]any)["items"].(map[string]any)
	if got, want := schemaKeys(t, item), jsonTags(reflect.TypeOf(ParameterDraft{})); !reflect.DeepEqual(got, want) {
		t.Fatalf("parameter schema fields should match the struct, schema %v struct %v", got, want)
	}
	text := string(DraftSchema())
	for _, banned := range []string{"cel", "expression", "code", "publish", "permission", "pattern"} {
		if strings.Contains(strings.ToLower(text), `"`+banned) {
			t.Fatalf("the schema should not contain the %q field", banned)
		}
	}
}

func TestValidateQuestions(t *testing.T) {
	if err := ValidateQuestions(DefaultQuestions()); err != nil {
		t.Fatalf("the default question should be valid: %v", err)
	}
	bad := [][]Question{
		nil,
		{{Name: "Upper Case", Statement: "x"}},
		{{Name: "a", Statement: ""}},
		{{Name: "a", Statement: "x"}, {Name: "a", Statement: "y"}},
		make([]Question, MaxQuestions+1),
	}
	for i, qs := range bad {
		if err := ValidateQuestions(qs); err == nil {
			t.Fatalf("invalid question list %d should be rejected", i)
		}
	}
}
