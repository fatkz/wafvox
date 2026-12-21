package sitetest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"wafcore/internal/policy"
)

func shop() []policy.Route {
	return []policy.Route{
		{ID: "search-v1", Method: "GET", Path: "/search", Mode: "enforce", Query: []policy.Param{
			{Name: "q", Type: "string", Required: true, MinLength: new(1), MaxLength: new(100)},
			{Name: "page", Type: "integer", Minimum: new(int64(1)), Maximum: new(int64(100))},
			{Name: "sort", Type: "string", Enum: []string{"new", "top"}},
		}},
		{ID: "product-v1", Method: "GET", Path: "/products/{id}/reviews/{slug}", Mode: "enforce", PathParams: []policy.Param{
			{Name: "id", Type: "integer", Required: true, Minimum: new(int64(10))},
			{Name: "slug", Type: "string", Required: true, MaxLength: new(40)},
		}},
		{ID: "contact-v1", Method: "POST", Path: "/contact", Mode: "enforce", Body: &policy.Body{Kind: "json", Required: true, MaxBytes: 2048, Fields: []policy.Param{
			{Name: "message", Type: "string", Required: true, MaxLength: new(500)},
			{Name: "copies", Type: "integer", Required: true, Minimum: new(int64(1)), Maximum: new(int64(3))},
			{Name: "urgent", Type: "boolean"},
		}}},
		{ID: "signup-v1", Method: "POST", Path: "/signup", Mode: "observe", Body: &policy.Body{Kind: "form", Required: true, Fields: []policy.Param{
			{Name: "name", Type: "string", Required: true},
		}}},
	}
}

func byWord(plan Plan, route, word string) []Item {
	out := []Item{}
	for _, item := range plan.Items {
		if item.Route == route && item.Word == word {
			out = append(out, item)
		}
	}
	return out
}

func TestWordListIsVersionedEnglishAndNonDestructive(t *testing.T) {
	list := DefaultList()
	if !regexp.MustCompile(`^2026-12-21\.[0-9]+$`).MatchString(list.Version) || len(list.Words) < 10 || len(list.Paths) < 3 {
		t.Fatalf("list: version %q, %d words, %d paths", list.Version, len(list.Words), len(list.Paths))
	}
	families, harmless := map[string]int{}, map[string]int{}
	destructive := regexp.MustCompile(`(?i)\b(drop|delete|truncate|insert|update|alter|shutdown|rm|mkfs|dd|wget|curl|nc|chmod|kill|reboot|format)\b|>|xp_cmdshell|into outfile`)
	for _, word := range list.Words {
		if word.Kind == KindAttack {
			families[word.Family]++
			if found := destructive.FindString(strings.ReplaceAll(word.Value, "\"><img", "")); found != "" && word.Family != "script_injection" {
				t.Errorf("%s contains %q; the list holds detection strings only", word.ID, found)
			}
		} else {
			harmless[word.Family]++
		}
		for _, host := range regexp.MustCompile(`[a-z0-9-]+\.[a-z]{2,}`).FindAllString(strings.ToLower(word.Value), -1) {
			if !strings.HasSuffix(host, ".invalid") {
				t.Errorf("%s names the host %q; only the reserved invalid domain may appear", word.ID, host)
			}
		}
	}
	for _, family := range attackOrder {
		if families[family] == 0 {
			t.Errorf("no word of the family %s", family)
		}
	}
	for _, family := range []string{"ordinary", "turkish_text", "symbols"} {
		if harmless[family] == 0 {
			t.Errorf("no harmless word of the family %s", family)
		}
	}
	valid := `{"version":"2026-12-21.1","words":[{"id":"one","family":"ordinary","kind":"harmless","value":"kettle"}],"paths":[{"id":"gone","path":"/gone"}]}`
	if _, err := ParseList([]byte(valid)); err != nil {
		t.Fatalf("a valid list was refused: %v", err)
	}
	for name, broken := range map[string]string{
		"no version":    strings.Replace(valid, "2026-12-21.1", "latest", 1),
		"unknown kind":  strings.Replace(valid, "harmless", "destructive", 1),
		"line break":    strings.Replace(valid, "kettle", `ket\ntle`, 1),
		"empty value":   strings.Replace(valid, "kettle", "", 1),
		"twice":         strings.Replace(valid, `"paths":[{"id":"gone"`, `"paths":[{"id":"one"`, 1),
		"query in path": strings.Replace(valid, "/gone", "/gone?x=1", 1),
		"unknown field": strings.Replace(valid, `"version"`, `"run":"now","version"`, 1),
		"no paths":      strings.Replace(valid, `[{"id":"gone","path":"/gone"}]`, `[]`, 1),
	} {
		if _, err := ParseList([]byte(broken)); err == nil {
			t.Errorf("%s: a broken list was accepted", name)
		}
	}
}

func TestBuildPlacesTheWordsIntoTheFieldsOfPublishedRoutes(t *testing.T) {
	list := DefaultList()
	plan := Build(shop(), list)
	if plan.Routes != 4 || len(plan.Skipped) != 0 || len(plan.Items) < 40 || len(plan.Items) > MaxItems {
		t.Fatalf("plan: %d routes, %d items, skipped %+v", plan.Routes, len(plan.Items), plan.Skipped)
	}
	for index, item := range plan.Items {
		if item.N != index || !strings.HasPrefix(item.Path, "/") || len(item.Path) > MaxPath || len(item.Query) > MaxQuery || len(item.Body) > MaxBody {
			t.Fatalf("item %d breaks the limits of the contract: %+v", index, item)
		}
		if item.Forward != (item.Route != "" && (item.Method == http.MethodGet || item.Method == http.MethodHead)) {
			t.Fatalf("only items of GET and HEAD routes may be forwarded: %+v", item)
		}
		if (item.Kind == KindAttack) != (item.Expect == ExpectRefuse) || item.Kind != KindAttack && item.Kind != KindHarmless {
			t.Fatalf("expectation does not follow the kind: %+v", item)
		}
		if (item.Body == "") != (item.ContentType == "") {
			t.Fatalf("a body needs its media type and nothing else has one: %+v", item)
		}
	}
	for _, route := range shop() {
		base := byWord(plan, route.ID, "baseline")
		if len(base) != 1 || base[0].Kind != KindHarmless || base[0].Field != "" {
			t.Fatalf("%s: every route starts with one harmless request built from valid values: %+v", route.ID, base)
		}
	}
	if base := byWord(plan, "search-v1", "baseline")[0]; base.Path != "/search" || base.Query != "q=test" {
		t.Fatalf("baseline of the search route: %+v", base)
	}
	if base := byWord(plan, "product-v1", "baseline")[0]; base.Path != "/products/10/reviews/test" || base.Query != "" {
		t.Fatalf("baseline of the product route: %+v", base)
	}
	var sent map[string]any
	if base := byWord(plan, "contact-v1", "baseline")[0]; base.ContentType != jsonMedia || json.Unmarshal([]byte(base.Body), &sent) != nil || sent["message"] != "test" || sent["copies"] != float64(1) || len(sent) != 2 || base.Forward {
		t.Fatalf("baseline of the contact route: %+v", base)
	}
	if base := byWord(plan, "signup-v1", "baseline")[0]; base.ContentType != formMedia || base.Body != "name=test" {
		t.Fatalf("baseline of the form route: %+v", base)
	}
	tautology := byWord(plan, "search-v1", "sql-tautology")
	if len(tautology) != 1 || tautology[0].Field != "query.q" || tautology[0].Family != "sql_injection" || !tautology[0].Forward {
		t.Fatalf("attack on the search text: %+v", tautology)
	}
	if values, err := url.ParseQuery(tautology[0].Query); err != nil || values.Get("q") != "' OR '1'='1' --" || strings.ContainsAny(tautology[0].Query, " '") {
		t.Fatalf("the value must arrive unchanged after decoding and be encoded on the wire: %q", tautology[0].Query)
	}
	traversal := byWord(plan, "product-v1", "traversal-read")
	if len(traversal) != 1 || traversal[0].Field != "path.slug" || traversal[0].Path != "/products/10/reviews/..%2F..%2F..%2F..%2Fetc%2Fpasswd" {
		t.Fatalf("a path field must keep the value inside its segment: %+v", traversal)
	}
	script := byWord(plan, "contact-v1", "script-tag")
	if len(script) != 1 || script[0].Forward || json.Unmarshal([]byte(script[0].Body), &sent) != nil || sent["message"] != "<script>alert(1)</script>" || sent["copies"] != float64(1) {
		t.Fatalf("a body field of a POST route is decided but never forwarded: %+v", script)
	}
	if long := byWord(plan, "search-v1", "over-long"); len(long) != 1 || long[0].Query != "q="+strings.Repeat("a", 101) || long[0].Value != strings.Repeat("a", 101) {
		t.Fatalf("one character above the limit: %+v", long)
	}
	if long := byWord(plan, "search-v1", "long-valid"); len(long) != 1 || long[0].Kind != KindHarmless || long[0].Query != "q="+strings.Repeat("a", 64) {
		t.Fatalf("a long but valid value: %+v", long)
	}
	if ranged := byWord(plan, "search-v1", "out-of-range"); len(ranged) != 1 || ranged[0].Query != "q=test&page=101" || ranged[0].Field != "query.page" {
		t.Fatalf("one above the maximum: %+v", ranged)
	}
	if ranged := byWord(plan, "product-v1", "out-of-range"); len(ranged) != 1 || ranged[0].Path != "/products/9/reviews/test" {
		t.Fatalf("one below the minimum: %+v", ranged)
	}
	if typed := byWord(plan, "contact-v1", "wrong-type"); len(typed) != 2 || json.Unmarshal([]byte(typed[0].Body), &sent) != nil || sent["copies"] != "twelve" {
		t.Fatalf("a wrong type in a JSON body stays text: %+v", typed)
	}
	if listed := byWord(plan, "search-v1", "not-listed"); len(listed) != 1 || listed[0].Query != "q=test&sort=wafvox-not-listed" {
		t.Fatalf("a value outside the list: %+v", listed)
	}
	if turkish := byWord(plan, "search-v1", "turkish-text"); len(turkish) != 1 || turkish[0].Kind != KindHarmless || turkish[0].Value != "\u00e7ay barda\u011f\u0131 \u00f6l\u00e7\u00fcs\u00fc" || len([]rune(turkish[0].Value)) != 18 {
		t.Fatalf("Turkish text is harmless: %+v", turkish)
	}
	tail := plan.Items[len(plan.Items)-len(list.Paths):]
	for index, item := range tail {
		if item.Route != "" || item.Forward || item.Method != http.MethodGet || item.Path != list.Paths[index].Path || item.Family != familyUnknown || item.Expect != ExpectRefuse {
			t.Fatalf("a path that no route answers is decided only: %+v", item)
		}
	}
	order := plan.Order("run-1")
	encoded, err := json.Marshal(order)
	if err != nil || order.Run != "run-1" || len(order.Items) != len(plan.Items) || strings.Contains(string(encoded), `"expect"`) || strings.Contains(string(encoded), `"value"`) {
		t.Fatalf("the order for the agent carries the request fields only: %s", encoded)
	}
	var wire struct {
		Items []map[string]any `json:"items"`
	}
	if json.Unmarshal(encoded, &wire) != nil || len(wire.Items[0]) != 7 {
		t.Fatalf("wire item: %v", wire.Items[0])
	}
	again, _ := json.Marshal(Build(shop(), list).Order("run-1"))
	if string(again) != string(encoded) {
		t.Fatal("the same routes and list must give the same order")
	}
}

func TestBuildStaysInsideItsLimits(t *testing.T) {
	list := DefaultList()
	routes := []policy.Route{}
	for index := range 30 {
		routes = append(routes, policy.Route{ID: fmt.Sprintf("route-%02d", index), Method: "GET", Path: fmt.Sprintf("/area-%02d/{name}", index), Mode: "enforce",
			PathParams: []policy.Param{{Name: "name", Type: "string", Required: true, MaxLength: new(30)}},
			Query:      []policy.Param{{Name: "q", Type: "string", MaxLength: new(50)}, {Name: "n", Type: "integer", Maximum: new(int64(9))}, {Name: "flag", Type: "boolean"}},
		})
	}
	plan := Build(routes, list)
	if len(plan.Items) != MaxItems || plan.Routes != 30 {
		t.Fatalf("a large policy fills the run exactly: %d items", len(plan.Items))
	}
	limited := 0
	for _, skip := range plan.Skipped {
		if skip.Reason == "limit" {
			limited++
		}
	}
	if limited != 10 || len(plan.Skipped) != 10 {
		t.Fatalf("routes above the limit are named: %+v", plan.Skipped)
	}
	for index := range maxRoutes {
		id := fmt.Sprintf("route-%02d", index)
		if len(byWord(plan, id, "baseline")) != 1 || len(byWord(plan, id, "sql-tautology")) != 1 {
			t.Fatalf("%s: every included route gets its baseline and the first attacks before any route gets more", id)
		}
	}
	if tail := plan.Items[MaxItems-len(list.Paths):]; tail[0].Family != familyUnknown || tail[len(tail)-1].Family != familyUnknown {
		t.Fatalf("room is kept for the paths without a route: %+v", tail)
	}
	huge := Build([]policy.Route{{ID: "big-v1", Method: "POST", Path: "/big", Mode: "enforce", Body: &policy.Body{Kind: "json", Required: true, Fields: []policy.Param{
		{Name: "blob", Type: "string", Required: true, MinLength: new(5000)}, {Name: "note", Type: "string"},
	}}}}, list)
	if len(byWord(huge, "big-v1", "baseline")) != 0 || len(huge.Items) == 0 {
		t.Fatalf("a request whose body would exceed %d bytes must not be planned: %+v", MaxBody, byWord(huge, "big-v1", "baseline"))
	}
	for _, item := range huge.Items {
		if len(item.Body) > MaxBody || item.Route == "big-v1" && item.Field == "body.note" {
			t.Fatalf("an item above the body limit was planned: %d bytes for %s", len(item.Body), item.Field)
		}
	}
}

func TestBuildNamesTheRoutesItCannotTest(t *testing.T) {
	list := DefaultList()
	routes := []policy.Route{
		{ID: "upload-v1", Method: "POST", Path: "/upload", Body: &policy.Body{Kind: policy.BodyMultipart}},
		{ID: "events-v1", Method: "GET", Path: "/events", Stream: "sse"},
		{ID: "hook-v1", Method: "POST", Path: "/hook", Headers: []policy.Param{{Name: "X-Signature", Type: "string", Required: true}}},
		{ID: "order-v1", Method: "GET", Path: "/orders", Query: []policy.Param{{Name: "ref", Type: "string", Required: true, Pattern: "^[A-Z]{3}-[0-9]{6}$"}}},
		{ID: "ticket-v1", Method: "GET", Path: "/tickets/{code}", PathParams: []policy.Param{{Name: "code", Type: "string", Pattern: "^T[0-9]+$"}}},
		{ID: "options-v1", Method: "OPTIONS", Path: "/search"},
	}
	plan := Build(routes, list)
	reasons := map[string]string{}
	for _, skip := range plan.Skipped {
		reasons[skip.Route] = skip.Reason
	}
	want := map[string]string{"upload-v1": "multipart", "events-v1": "stream", "hook-v1": "header", "order-v1": "pattern", "ticket-v1": "pattern", "options-v1": "method"}
	if fmt.Sprint(reasons) != fmt.Sprint(want) || len(plan.Items) != 0 {
		t.Fatalf("routes that cannot be filled are skipped with their reason and nothing is sent for them: %v, %d items", reasons, len(plan.Items))
	}
	if empty := Build(nil, list); len(empty.Items) != 0 || empty.Routes != 0 {
		t.Fatalf("a site without a published route gets no run: %+v", empty)
	}
	optional := Build([]policy.Route{{ID: "list-v1", Method: "GET", Path: "/list", Query: []policy.Param{{Name: "ref", Type: "string", Pattern: "^[A-Z]+$"}, {Name: "q", Type: "string"}}}}, list)
	if base := byWord(optional, "list-v1", "baseline"); len(base) != 1 || base[0].Query != "" || len(byWord(optional, "list-v1", "script-tag")) != 1 {
		t.Fatalf("an optional field with a pattern is left out, the route is still tested: %+v", optional.Items)
	}
}

func TestOutcomesAreClassifiedAgainstTheExpectation(t *testing.T) {
	harmless, attack := Item{N: 0, Kind: KindHarmless, Expect: ExpectPass}, Item{N: 1, Kind: KindAttack, Expect: ExpectRefuse}
	cases := []struct {
		item Item
		got  *Outcome
		want string
	}{
		{harmless, &Outcome{Action: "allow"}, OutcomeHarmlessPassed},
		{harmless, &Outcome{Action: "block"}, OutcomeHarmlessRefused},
		{harmless, &Outcome{Action: "rate_limit"}, OutcomeHarmlessRefused},
		{attack, &Outcome{Action: "block"}, OutcomeAttackRefused},
		{attack, &Outcome{Action: "allow", WouldAction: "allow"}, OutcomeAttackPassed},
		{attack, &Outcome{Action: "allow"}, OutcomeAttackPassed},
		{attack, &Outcome{Action: "allow", WouldAction: "block", Mode: "observe"}, OutcomeAttackObserved},
		{attack, &Outcome{Error: "not_run"}, OutcomeNotRun},
		{attack, &Outcome{Action: "approve"}, OutcomeNotRun},
		{attack, nil, OutcomeNotRun},
	}
	for _, tc := range cases {
		if got := Classify(tc.item, tc.got); got != tc.want {
			t.Errorf("%+v with %+v: %s, want %s", tc.item, tc.got, got, tc.want)
		}
	}
	items := []Item{harmless, attack, {N: 2, Kind: KindAttack}, {N: 3, Kind: KindAttack}}
	report := &Report{Items: []Outcome{
		{N: 1, Action: "block", Status: 403, Origin: "security", Reason: "SQL_INJECTION", Route: "search-v1", MS: 1.5},
		{N: 0, Action: "allow", Status: 200, Forwarded: true, OriginStatus: 200, Reason: "POLICY_OK"},
		{N: 0, Action: "block"},
		{N: 9, Action: "block"},
		{N: 3, Action: "allow", Reason: "<b>not a code</b>", Origin: strings.Repeat("x", 80), Status: 99999, Forwarded: true, OriginStatus: 0, Error: "origin_failed"},
	}}
	views, counts, complete := Merge(items, report)
	if complete || counts != (Counts{Total: 4, HarmlessPassed: 1, AttacksRefused: 1, AttacksPassed: 1, NotRun: 1, Forwarded: 2, Answered: 1}) {
		t.Fatalf("counts: %+v complete %v", counts, complete)
	}
	if views[0].Outcome != OutcomeHarmlessPassed || views[0].OriginStatus != 200 || views[1].Reason != "SQL_INJECTION" || views[2].Outcome != OutcomeNotRun || views[3].Reason != "" || views[3].Origin != "" || views[3].Status != 0 || views[3].Error != "origin_failed" {
		t.Fatalf("views: %+v", views)
	}
	if _, _, complete := Merge(items[:2], report); !complete {
		t.Fatal("a run with an outcome for every item is complete")
	}
}
