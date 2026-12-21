package sitetest

import (
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"wafcore/internal/policy"
)

const (
	CommandKind   = "protection.probe"
	MaxItems      = 80
	MaxBody       = 4096
	MaxPath       = 2048
	MaxQuery      = 4096
	maxRoutes     = 20
	maxOverLong   = 2000
	longValue     = 64
	shownRunes    = 120
	KindHarmless  = "harmless"
	KindAttack    = "attack"
	ExpectPass    = "pass"
	ExpectRefuse  = "refuse"
	jsonMedia     = "application/json"
	formMedia     = "application/x-www-form-urlencoded"
	familyBase    = "baseline"
	familyLong    = "long_value"
	familyOver    = "over_long"
	familyType    = "wrong_type"
	familyRange   = "out_of_range"
	familyEnum    = "not_listed"
	familyUnknown = "unknown_path"
)

//go:embed words.json
var embedded []byte

type Word struct {
	ID     string `json:"id"`
	Family string `json:"family"`
	Kind   string `json:"kind"`
	Value  string `json:"value"`
}

type Stray struct {
	ID   string `json:"id"`
	Path string `json:"path"`
}

type List struct {
	Version string  `json:"version"`
	Words   []Word  `json:"words"`
	Paths   []Stray `json:"paths"`
}

type Item struct {
	N           int    `json:"n"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Query       string `json:"query"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Forward     bool   `json:"forward"`
	Route       string `json:"route"`
	Field       string `json:"field"`
	Word        string `json:"word"`
	Family      string `json:"family"`
	Kind        string `json:"kind"`
	Value       string `json:"value"`
	Expect      string `json:"expect"`
}

type Skip struct {
	Route  string `json:"route"`
	Reason string `json:"reason"`
}

type Plan struct {
	Items   []Item `json:"items"`
	Skipped []Skip `json:"skipped"`
	Routes  int    `json:"routes"`
}

type OrderItem struct {
	N           int    `json:"n"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Query       string `json:"query"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Forward     bool   `json:"forward"`
}

type Order struct {
	Run   string      `json:"run"`
	Items []OrderItem `json:"items"`
}

var (
	wordID       = regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}$`)
	familyName   = regexp.MustCompile(`^[a-z][a-z_]{1,39}$`)
	listVersion  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}\.[0-9]{1,3}$`)
	placeholder  = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	attackOrder  = []string{"sql_injection", "script_injection", "path_traversal", "command_injection", "template_injection", "lookup_injection"}
	sendsBody    = map[string]bool{http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true}
	safeMethod   = map[string]bool{http.MethodGet: true, http.MethodHead: true}
	knownMethods = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true}
)

func ParseList(data []byte) (List, error) {
	var out List
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		return List{}, errors.New("word list could not be decoded")
	}
	if !listVersion.MatchString(out.Version) || len(out.Words) == 0 || len(out.Paths) == 0 {
		return List{}, errors.New("word list needs a version, words and paths")
	}
	seen := map[string]bool{}
	for _, word := range out.Words {
		if !wordID.MatchString(word.ID) || !familyName.MatchString(word.Family) || seen[word.ID] || word.Kind != KindHarmless && word.Kind != KindAttack ||
			word.Value == "" || len(word.Value) > 256 || !utf8.ValidString(word.Value) || strings.ContainsAny(word.Value, "\r\n\x00") {
			return List{}, errors.New("word list entry is invalid: " + word.ID)
		}
		seen[word.ID] = true
	}
	for _, stray := range out.Paths {
		parsed, err := url.Parse(stray.Path)
		if !wordID.MatchString(stray.ID) || seen[stray.ID] || err != nil || !strings.HasPrefix(stray.Path, "/") || parsed.RawQuery != "" || len(stray.Path) > 200 {
			return List{}, errors.New("word list path is invalid: " + stray.ID)
		}
		seen[stray.ID] = true
	}
	return out, nil
}

func DefaultList() List {
	list, err := ParseList(embedded)
	if err != nil {
		panic(err)
	}
	return list
}

type target struct {
	where string
	param policy.Param
}

func (t target) field() string {
	return t.where + "." + t.param.Name
}

func baseline(p policy.Param) (string, bool) {
	switch {
	case len(p.Enum) > 0:
		return p.Enum[0], true
	case p.Type == "boolean":
		return "true", true
	case p.Type == "integer" || p.Type == "number":
		value := int64(1)
		if p.Minimum != nil && value < *p.Minimum {
			value = *p.Minimum
		}
		if p.Maximum != nil && value > *p.Maximum {
			value = *p.Maximum
		}
		return strconv.FormatInt(value, 10), true
	case p.Pattern != "":
		return "", false
	}
	text := "test"
	if p.MinLength != nil && len(text) < *p.MinLength {
		text = strings.Repeat("a", *p.MinLength)
	}
	if p.MaxLength != nil && len(text) > *p.MaxLength {
		text = text[:max(*p.MaxLength, 0)]
	}
	return text, true
}

func fits(p policy.Param, value string) bool {
	length := utf8.RuneCountInString(value)
	return (p.MinLength == nil || length >= *p.MinLength) && (p.MaxLength == nil || length <= *p.MaxLength)
}

func shown(value string) string {
	if utf8.RuneCountInString(value) <= shownRunes {
		return value
	}
	runes := []rune(value)
	return string(runes[:shownRunes]) + "… (" + strconv.Itoa(len(runes)) + " characters)"
}

func typed(p policy.Param, value string) any {
	switch p.Type {
	case "integer", "number":
		if number, err := strconv.ParseFloat(value, 64); err == nil {
			return json.Number(strconv.FormatFloat(number, 'f', -1, 64))
		}
	case "boolean":
		if flag, err := strconv.ParseBool(value); err == nil {
			return flag
		}
	}
	return value
}

type shape struct {
	route   policy.Route
	reason  string
	texts   []target
	typeds  []target
	fixed   map[string]string
	inQuery []policy.Param
	inBody  []policy.Param
}

func describe(route policy.Route) shape {
	out := shape{route: route, fixed: map[string]string{}}
	switch {
	case !knownMethods[route.Method]:
		out.reason = "method"
		return out
	case route.Stream != "":
		out.reason = "stream"
		return out
	case route.Body != nil && route.Body.Kind == policy.BodyMultipart:
		out.reason = "multipart"
		return out
	}
	for _, header := range route.Headers {
		if header.Required {
			out.reason = "header"
			return out
		}
	}
	add := func(where string, params []policy.Param, always bool) bool {
		for _, param := range params {
			value, ok := baseline(param)
			if (param.Required || always) && !ok {
				return false
			}
			if ok {
				out.fixed[where+"."+param.Name] = value
			}
			item := target{where: where, param: param}
			switch {
			case param.Type == "string" && len(param.Enum) == 0 && param.Pattern == "":
				out.texts = append(out.texts, item)
			case param.Pattern == "":
				out.typeds = append(out.typeds, item)
			}
		}
		return true
	}
	declared := map[string]bool{}
	for _, param := range route.PathParams {
		declared[param.Name] = true
	}
	for _, match := range placeholder.FindAllStringSubmatch(route.Path, -1) {
		if !declared[match[1]] {
			out.fixed["path."+match[1]] = "test"
		}
	}
	complete := add("query", route.Query, false) && add("path", route.PathParams, true)
	out.inQuery = route.Query
	if route.Body != nil && sendsBody[route.Method] {
		complete = complete && add("body", route.Body.Fields, false)
		out.inBody = route.Body.Fields
	}
	if !complete {
		out.reason = "pattern"
	}
	return out
}

func (s shape) compose(over *target, value string) (OrderItem, bool) {
	pick := func(where string, param policy.Param) (string, bool) {
		if over != nil && over.where == where && over.param.Name == param.Name {
			return value, true
		}
		fixed, known := s.fixed[where+"."+param.Name]
		return fixed, known && param.Required
	}
	out := OrderItem{Method: s.route.Method}
	out.Path = placeholder.ReplaceAllStringFunc(s.route.Path, func(found string) string {
		name := found[1 : len(found)-1]
		if over != nil && over.where == "path" && over.param.Name == name {
			return url.PathEscape(value)
		}
		return url.PathEscape(s.fixed["path."+name])
	})
	pairs := []string{}
	for _, param := range s.inQuery {
		if chosen, use := pick("query", param); use {
			pairs = append(pairs, url.QueryEscape(param.Name)+"="+url.QueryEscape(chosen))
		}
	}
	out.Query = strings.Join(pairs, "&")
	if body := s.route.Body; body != nil && sendsBody[s.route.Method] {
		fields, form, present := map[string]any{}, url.Values{}, body.Required
		for _, param := range s.inBody {
			if chosen, use := pick("body", param); use {
				fields[param.Name], present = typed(param, chosen), true
				form.Set(param.Name, chosen)
			}
		}
		if present && body.Kind == "json" {
			encoded, err := json.Marshal(fields)
			if err != nil {
				return out, false
			}
			out.ContentType, out.Body = jsonMedia, string(encoded)
		}
		if present && body.Kind == "form" {
			out.ContentType, out.Body = formMedia, form.Encode()
		}
	}
	return out, strings.HasPrefix(out.Path, "/") && len(out.Path) <= MaxPath && len(out.Query) <= MaxQuery && len(out.Body) <= MaxBody
}

type draft struct {
	over   *target
	value  string
	word   string
	family string
	kind   string
}

func (s shape) rounds(list List) [][]draft {
	first := map[string]Word{}
	second := map[string]Word{}
	harmless := []Word{}
	for _, word := range list.Words {
		switch {
		case word.Kind == KindHarmless:
			harmless = append(harmless, word)
		case first[word.Family].ID == "":
			first[word.Family] = word
		case second[word.Family].ID == "":
			second[word.Family] = word
		}
	}
	attacks := func(on *target, from map[string]Word) []draft {
		out := []draft{}
		for _, family := range attackOrder {
			if word, ok := from[family]; ok {
				out = append(out, draft{over: on, value: word.Value, word: word.ID, family: word.Family, kind: KindAttack})
			}
		}
		return out
	}
	rounds := make([][]draft, 5)
	rounds[0] = []draft{{word: familyBase, family: familyBase, kind: KindHarmless}}
	if len(s.texts) > 0 {
		lead := &s.texts[0]
		rounds[1] = attacks(lead, first)
		seen := map[string]bool{}
		for _, word := range harmless {
			if !seen[word.Family] && fits(lead.param, word.Value) {
				seen[word.Family] = true
				rounds[2] = append(rounds[2], draft{over: lead, value: word.Value, word: word.ID, family: word.Family, kind: KindHarmless})
			}
		}
		if limit := lead.param.MaxLength; limit != nil && *limit >= 8 {
			rounds[2] = append(rounds[2], draft{over: lead, value: strings.Repeat("a", min(*limit, longValue)), word: "long-valid", family: familyLong, kind: KindHarmless})
		}
		rounds[4] = attacks(lead, second)
		if len(s.texts) > 1 {
			rounds[4] = append(rounds[4], attacks(&s.texts[1], first)...)
		}
	}
	for index := range s.texts {
		if limit := s.texts[index].param.MaxLength; index < 2 && limit != nil && *limit < maxOverLong {
			rounds[3] = append(rounds[3], draft{over: &s.texts[index], value: strings.Repeat("a", *limit+1), word: "over-long", family: familyOver, kind: KindAttack})
		}
	}
	for index := range s.typeds {
		if index >= 2 {
			break
		}
		on := &s.typeds[index]
		switch p := on.param; {
		case len(p.Enum) > 0:
			rounds[3] = append(rounds[3], draft{over: on, value: "wafvox-not-listed", word: "not-listed", family: familyEnum, kind: KindAttack})
		case p.Type == "boolean":
			rounds[3] = append(rounds[3], draft{over: on, value: "maybe", word: "wrong-type", family: familyType, kind: KindAttack})
		default:
			rounds[3] = append(rounds[3], draft{over: on, value: "twelve", word: "wrong-type", family: familyType, kind: KindAttack})
			if p.Maximum != nil && *p.Maximum < 1<<53 {
				rounds[3] = append(rounds[3], draft{over: on, value: strconv.FormatInt(*p.Maximum+1, 10), word: "out-of-range", family: familyRange, kind: KindAttack})
			} else if p.Minimum != nil && *p.Minimum > -(1<<53) {
				rounds[3] = append(rounds[3], draft{over: on, value: strconv.FormatInt(*p.Minimum-1, 10), word: "out-of-range", family: familyRange, kind: KindAttack})
			}
		}
	}
	return rounds
}

func Build(routes []policy.Route, list List) Plan {
	plan := Plan{Items: []Item{}, Skipped: []Skip{}, Routes: len(routes)}
	shapes := []shape{}
	for _, route := range routes {
		described := describe(route)
		switch {
		case described.reason != "":
			plan.Skipped = append(plan.Skipped, Skip{Route: route.ID, Reason: described.reason})
		case len(shapes) >= maxRoutes:
			plan.Skipped = append(plan.Skipped, Skip{Route: route.ID, Reason: "limit"})
		default:
			shapes = append(shapes, described)
		}
	}
	room := MaxItems - len(list.Paths)
	if len(shapes) > 0 {
		planned := make([][][]draft, len(shapes))
		for index, described := range shapes {
			planned[index] = described.rounds(list)
		}
		for round := 0; round < 5 && len(plan.Items) < room; round++ {
			for position := 0; len(plan.Items) < room; position++ {
				added := false
				for index, described := range shapes {
					if position >= len(planned[index][round]) || len(plan.Items) >= room {
						continue
					}
					added = true
					made := planned[index][round][position]
					wire, ok := described.compose(made.over, made.value)
					if !ok {
						continue
					}
					item := Item{
						N: len(plan.Items), Method: wire.Method, Path: wire.Path, Query: wire.Query, ContentType: wire.ContentType, Body: wire.Body,
						Forward: safeMethod[wire.Method], Route: described.route.ID, Word: made.word, Family: made.family, Kind: made.kind, Value: shown(made.value), Expect: ExpectPass,
					}
					if made.over != nil {
						item.Field = made.over.field()
					}
					if made.kind == KindAttack {
						item.Expect = ExpectRefuse
					}
					plan.Items = append(plan.Items, item)
				}
				if !added {
					break
				}
			}
		}
	}
	if len(plan.Items) == 0 {
		return plan
	}
	for _, stray := range list.Paths {
		plan.Items = append(plan.Items, Item{
			N: len(plan.Items), Method: http.MethodGet, Path: stray.Path, Word: stray.ID, Family: familyUnknown, Kind: KindAttack, Value: stray.Path, Expect: ExpectRefuse,
		})
	}
	return plan
}

func (p Plan) Order(run string) Order {
	out := Order{Run: run, Items: make([]OrderItem, 0, len(p.Items))}
	for _, item := range p.Items {
		out.Items = append(out.Items, OrderItem{N: item.N, Method: item.Method, Path: item.Path, Query: item.Query, ContentType: item.ContentType, Body: item.Body, Forward: item.Forward})
	}
	return out
}
