package engine

import (
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"

	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

type ruleLink struct {
	targets  []string
	operator string
	actions  []string
	active   bool
	position int
}

type ruleChain struct {
	id    string
	links []ruleLink
}

type ruleSet struct {
	level    int
	chains   []ruleChain
	markers  map[string]int
	defaults [][]string
	updates  [][]string
}

var knownDirectives = []string{"Include", "SecRule", "SecAction", "SecMarker", "SecDefaultAction", "SecRuleUpdateTargetById", "SecRuleEngine", "SecRequestBodyAccess", "SecResponseBodyAccess", "SecAuditEngine", "SecRxPreFilter", "SecRequestBodyJsonDepthLimit", "SecRequestBodyLimit", "SecRequestBodyInMemoryLimit", "SecRequestBodyLimitAction", "SecResponseBodyMimeType", "SecResponseBodyLimit", "SecResponseBodyLimitAction", "SecDataDir", "SecAuditLogRelevantStatus", "SecAuditLogParts", "SecAuditLogType", "SecAuditLogFormat", "SecComponentSignature"}

func logicalLines(text string) []string {
	var out []string
	current := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r")
		if current == "" && (strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#")) {
			continue
		}
		if trimmed := strings.TrimRight(line, " \t"); strings.HasSuffix(trimmed, "\\") {
			current += strings.TrimSuffix(trimmed, "\\")
			continue
		}
		out = append(out, strings.TrimSpace(current+line))
		current = ""
	}
	return out
}

func directiveTokens(line string) []string {
	var out []string
	for i := 0; i < len(line); {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		var token strings.Builder
		if line[i] == '"' {
			i++
			for i < len(line) && line[i] != '"' {
				if line[i] == '\\' && i+1 < len(line) && line[i+1] == '"' {
					token.WriteByte('"')
					i += 2
					continue
				}
				token.WriteByte(line[i])
				i++
			}
			i++
		} else {
			for i < len(line) && line[i] != ' ' && line[i] != '\t' {
				token.WriteByte(line[i])
				i++
			}
		}
		out = append(out, token.String())
	}
	return out
}

func splitActions(text string) []string {
	var out []string
	quoted := false
	current := strings.Builder{}
	for _, c := range text {
		switch {
		case c == '\'':
			quoted = !quoted
			current.WriteRune(c)
		case c == ',' && !quoted:
			out = append(out, strings.TrimSpace(current.String()))
			current.Reset()
		default:
			current.WriteRune(c)
		}
	}
	if rest := strings.TrimSpace(current.String()); rest != "" {
		out = append(out, rest)
	}
	return out
}

func splitTargets(text string) []string {
	var out []string
	inRegex := false
	start := 0
	for i := range len(text) {
		switch {
		case text[i] == '/' && !inRegex && i > 0 && text[i-1] == ':' && !strings.EqualFold(strings.TrimLeft(text[start:i-1], "!&"), "XML"):
			inRegex = true
		case text[i] == '/' && inRegex && text[i-1] != '\\':
			inRegex = false
		case text[i] == '|' && !inRegex:
			out = append(out, text[start:i])
			start = i + 1
		}
	}
	return append(out, text[start:])
}

func actionName(action string) string {
	name, _, _ := strings.Cut(action, ":")
	return strings.ToLower(strings.TrimSpace(name))
}

func actionArgument(action string) string {
	_, arg, _ := strings.Cut(action, ":")
	return strings.Trim(strings.TrimSpace(arg), "'")
}

func hasAction(actions []string, name string) bool {
	return slices.ContainsFunc(actions, func(a string) bool { return actionName(a) == name })
}

func loadRuleSet(t *testing.T, directives string) *ruleSet {
	t.Helper()
	rs := &ruleSet{markers: map[string]int{}}
	skipTo := ""
	var pending *ruleChain
	position := 0
	var walk func(text string)
	walk = func(text string) {
		for _, line := range logicalLines(text) {
			tokens := directiveTokens(line)
			if !slices.Contains(knownDirectives, tokens[0]) {
				t.Fatalf("directive %s is not covered by this analysis: %s", tokens[0], line)
			}
			position++
			switch tokens[0] {
			case "Include":
				files, err := fs.Glob(coreruleset.FS, tokens[1])
				if err != nil || len(files) == 0 {
					t.Fatalf("include %s: %v", tokens[1], err)
				}
				slices.Sort(files)
				for _, name := range files {
					data, err := fs.ReadFile(coreruleset.FS, name)
					if err != nil {
						t.Fatal(err)
					}
					walk(string(data))
				}
			case "SecMarker":
				rs.markers[tokens[1]] = position
				if tokens[1] == skipTo {
					skipTo = ""
				}
			case "SecDefaultAction":
				rs.defaults = append(rs.defaults, splitActions(tokens[1]))
			case "SecRuleUpdateTargetById":
				rs.updates = append(rs.updates, tokens[1:])
			case "SecRule", "SecAction":
				link := ruleLink{active: skipTo == "", position: position}
				if tokens[0] == "SecRule" {
					link.targets, link.operator = splitTargets(tokens[1]), tokens[2]
					if len(tokens) > 3 {
						link.actions = splitActions(tokens[3])
					}
				} else {
					link.actions = splitActions(tokens[1])
				}
				for _, action := range link.actions {
					if value, ok := strings.CutPrefix(strings.ToLower(actionArgument(action)), "tx.detection_paranoia_level="); ok && actionName(action) == "setvar" && pending == nil {
						level, err := strconv.Atoi(value)
						if err == nil {
							rs.level = level
						}
					}
				}
				if pending == nil {
					pending = &ruleChain{}
					for _, action := range link.actions {
						if actionName(action) == "id" {
							pending.id = actionArgument(action)
						}
					}
				}
				pending.links = append(pending.links, link)
				if !hasAction(link.actions, "chain") {
					rs.chains = append(rs.chains, *pending)
					pending = nil
				}
				if link.active && len(link.targets) == 1 && strings.EqualFold(link.targets[0], "TX:DETECTION_PARANOIA_LEVEL") && hasAction(link.actions, "skipafter") {
					bound, ok := strings.CutPrefix(link.operator, "@lt ")
					need, err := strconv.Atoi(bound)
					if !ok || err != nil {
						t.Fatalf("paranoia gate of an unknown form: %s", line)
					}
					for _, action := range link.actions {
						if actionName(action) == "skipafter" && rs.level < need {
							skipTo = actionArgument(action)
						}
					}
				}
			}
		}
	}
	walk(directives)
	if pending != nil {
		t.Fatalf("chain of rule %s has no end", pending.id)
	}
	if rs.level < 1 {
		t.Fatal("the directives do not set the detection paranoia level")
	}
	return rs
}

func (rs *ruleSet) chain(t *testing.T, id string) ruleChain {
	t.Helper()
	for _, c := range rs.chains {
		if c.id == id {
			return c
		}
	}
	t.Fatalf("rule %s is not loaded", id)
	return ruleChain{}
}

var logging = []string{"msg", "logdata", "tag", "ver"}

var macro = regexp.MustCompile(`%\{([^}]+)\}`)

var perMatchMacro = regexp.MustCompile(`(?i)%\{\s*(matched_vars?|matched_var_name|matched_vars_names|tx[.:][0-9])\s*\}`)

func outsideInput(name string) bool {
	name = strings.ToUpper(name)
	switch name {
	case "UNIQUE_ID", "DURATION", "REMOTE_PORT", "SERVER_PORT", "ENV", "IP", "SESSION", "USER", "GLOBAL", "RESOURCE", "GEO", "SESSIONID", "USERID", "WEBAPPID", "FILES_TMPNAMES", "FILES_TMP_CONTENT":
		return true
	}
	return name == "TIME" || strings.HasPrefix(name, "TIME_")
}

func targetBase(target string) (string, string) {
	name, key, _ := strings.Cut(strings.TrimLeft(target, "!&"), ":")
	return strings.ToUpper(name), key
}

func outsideFindings(actions []string, where string) []string {
	var out []string
	for _, action := range actions {
		name := actionName(action)
		switch name {
		case "initcol", "setsid", "setuid", "setrsc", "expirevar", "deprecatevar", "exec":
			out = append(out, where+" action "+name)
		case "setvar":
			if collection, _, _ := strings.Cut(strings.TrimLeft(actionArgument(action), "!"), "."); !strings.EqualFold(collection, "tx") {
				out = append(out, where+" setvar into "+collection)
			}
		}
		if slices.Contains(logging, name) {
			continue
		}
		for _, m := range macro.FindAllStringSubmatch(action, -1) {
			if base, _, _ := strings.Cut(strings.ReplaceAll(strings.TrimSpace(m[1]), ":", "."), "."); outsideInput(base) {
				out = append(out, where+" macro "+m[1])
			}
		}
	}
	return out
}

func (rs *ruleSet) outsideFindings() []string {
	var out []string
	for index, actions := range rs.defaults {
		out = append(out, outsideFindings(actions, fmt.Sprintf("default action %d", index))...)
	}
	for _, c := range rs.chains {
		for index, link := range c.links {
			where := fmt.Sprintf("%s/%d", c.id, index)
			for _, target := range link.targets {
				if base, _ := targetBase(target); outsideInput(base) {
					out = append(out, where+" target "+base)
				}
			}
			if operator := strings.ToLower(strings.TrimPrefix(link.operator, "!")); strings.HasPrefix(operator, "@rbl") || strings.HasPrefix(operator, "@geolookup") || strings.HasPrefix(operator, "@inspectfile") {
				out = append(out, where+" operator "+link.operator)
			}
			for _, m := range macro.FindAllStringSubmatch(link.operator, -1) {
				if base, _, _ := strings.Cut(strings.ReplaceAll(strings.TrimSpace(m[1]), ":", "."), "."); outsideInput(base) {
					out = append(out, where+" operator macro "+m[1])
				}
			}
			out = append(out, outsideFindings(link.actions, where)...)
		}
	}
	slices.Sort(out)
	return out
}

func perMatchTarget(target string) bool {
	base, key := targetBase(target)
	switch base {
	case "MATCHED_VAR", "MATCHED_VAR_NAME", "MATCHED_VARS", "MATCHED_VARS_NAMES":
		return true
	}
	return base == "TX" && len(key) == 1 && key[0] >= '0' && key[0] <= '9'
}

func perMatchActions(link ruleLink) []string {
	var out []string
	for _, action := range link.actions {
		if !slices.Contains(logging, actionName(action)) && perMatchMacro.MatchString(action) {
			out = append(out, action)
		}
	}
	return out
}

func (rs *ruleSet) consumers() map[string][]string {
	out := map[string][]string{}
	for _, c := range rs.chains {
		for index, link := range c.links {
			if !link.active {
				continue
			}
			where := fmt.Sprintf("%s/%d", c.id, index)
			if slices.ContainsFunc(link.targets, perMatchTarget) {
				out[where] = append(out[where], "target")
			}
			if perMatchMacro.MatchString(link.operator) {
				out[where] = append(out[where], "operator")
			}
			if len(perMatchActions(link)) > 0 {
				out[where] = append(out[where], "action")
			}
		}
	}
	return out
}

var memoConsumers = map[string]string{
	"901320/2": "default collections off",
	"901410/0": "sampling at 100 percent",
	"920190/1": "single-valued producer",
	"920420/0": "single-valued producer",
	"920440/0": "single-valued producer",
	"920480/0": "single-valued producer",
	"943110/2": "single-valued producer",
	"920450/0": "keyed by the match",
	"943110/0": "read only by logging",
	"943120/0": "read only by logging",
	"922150/0": "multipart bypasses the memo",
	"932180/1": "reads the whole match set",
	"933150/1": "reads the whole match set",
	"941310/1": "reads the whole match set",
	"944110/1": "reads the whole match set",
	"944120/1": "reads the whole match set",
}

var memoOutside = []string{"901320/2 action initcol", "901320/2 action initcol", "901410/0 target UNIQUE_ID"}

func singleValued(target string) bool {
	if strings.HasPrefix(strings.TrimLeft(target, "!"), "&") {
		return true
	}
	base, key := targetBase(target)
	switch base {
	case "REQUEST_BASENAME", "REQUEST_FILENAME", "REQUEST_METHOD", "REQUEST_PROTOCOL", "REQUEST_LINE", "REQUEST_URI", "REQUEST_URI_RAW", "QUERY_STRING", "REMOTE_ADDR", "REQUEST_BODY":
		return key == ""
	case "REQUEST_HEADERS":
		return key != "" && !strings.HasPrefix(key, "/")
	}
	return false
}

func captureGroups(operator string) int {
	pattern, ok := strings.CutPrefix(strings.TrimPrefix(operator, "!"), "@rx ")
	if !ok {
		return -1
	}
	groups := 0
	for i := range len(pattern) {
		if pattern[i] == '(' && (i == 0 || pattern[i-1] != '\\') && (i+1 >= len(pattern) || pattern[i+1] != '?') {
			groups++
		}
	}
	return groups
}

var captureIndex = regexp.MustCompile(`(?i)(?:%\{\s*tx[.:]|^tx:)([0-9])`)

func readCaptures(link ruleLink, places []string) int {
	highest := -1
	var texts []string
	if slices.Contains(places, "target") {
		texts = append(texts, link.targets...)
	}
	if slices.Contains(places, "operator") {
		texts = append(texts, link.operator)
	}
	if slices.Contains(places, "action") {
		texts = append(texts, perMatchActions(link)...)
	}
	for _, text := range texts {
		for _, m := range captureIndex.FindAllStringSubmatch(text, -1) {
			highest = max(highest, int(m[1][0]-'0'))
		}
	}
	return highest
}

func setvarParts(action string) (string, string) {
	name, value, _ := strings.Cut(strings.TrimLeft(actionArgument(action), "!"), "=")
	return name, strings.TrimLeft(value, "+-")
}

func (rs *ruleSet) verifyConsumer(t *testing.T, where, kind string, places []string) {
	t.Helper()
	id, number, _ := strings.Cut(where, "/")
	index, _ := strconv.Atoi(number)
	c := rs.chain(t, id)
	link := c.links[index]
	switch kind {
	case "default collections off":
		first := c.links[0]
		if len(first.targets) != 1 || !strings.EqualFold(first.targets[0], "&TX:ENABLE_DEFAULT_COLLECTIONS") || first.operator != "@eq 1" {
			t.Fatalf("%s is no longer guarded by tx.enable_default_collections: %+v", where, first)
		}
		for _, other := range rs.chains {
			for _, l := range other.links {
				for _, action := range l.actions {
					if name, _ := setvarParts(action); actionName(action) == "setvar" && strings.EqualFold(name, "tx.enable_default_collections") {
						t.Fatalf("rule %s sets tx.enable_default_collections, which turns on persistent collections", other.id)
					}
				}
			}
		}
	case "sampling at 100 percent":
		gate := rs.chain(t, "901400")
		g := gate.links[0]
		if !g.active || len(g.targets) != 1 || !strings.EqualFold(g.targets[0], "TX:sampling_percentage") || g.operator != "@eq 100" || !slices.Contains(g.actions, "skipAfter:END-SAMPLING") {
			t.Fatalf("the sampling gate changed: %+v", g)
		}
		end, ok := rs.markers["END-SAMPLING"]
		if !ok || !(g.position < link.position && link.position < end) {
			t.Fatalf("%s is no longer between the sampling gate and its marker", where)
		}
		for _, other := range rs.chains {
			for _, l := range other.links {
				for _, action := range l.actions {
					if name, value := setvarParts(action); actionName(action) == "setvar" && strings.EqualFold(name, "tx.sampling_percentage") && value != "100" {
						t.Fatalf("rule %s sets the sampling percentage to %s", other.id, value)
					}
				}
			}
		}
	case "single-valued producer":
		producer := link
		if slices.Contains(places, "target") || slices.Contains(places, "operator") {
			if index == 0 {
				t.Fatalf("%s reads per-match state of an earlier rule", where)
			}
			producer = c.links[index-1]
		}
		if !hasAction(producer.actions, "capture") {
			t.Fatalf("%s: the producing link does not capture", where)
		}
		if read := readCaptures(link, places); read > captureGroups(producer.operator) {
			t.Fatalf("%s reads capture %d, the producing link %q sets fewer", where, read, producer.operator)
		}
		for _, target := range producer.targets {
			if !singleValued(target) {
				t.Fatalf("%s: the producing link reads %s, which can hold more than one value", where, target)
			}
		}
	case "keyed by the match":
		if !slices.Equal(places, []string{"action"}) || !slices.Contains(link.actions, "t:lowercase") {
			t.Fatalf("%s: %v", where, places)
		}
		for _, action := range perMatchActions(link) {
			name, value := setvarParts(action)
			if actionName(action) != "setvar" {
				t.Fatalf("%s: %s", where, action)
			}
			for _, m := range perMatchMacro.FindAllString(value, -1) {
				if !strings.Contains(strings.ToLower(name), strings.ToLower(m)) {
					t.Fatalf("%s: %s stores per-match data under a name that does not contain it", where, action)
				}
			}
		}
	case "read only by logging":
		if !slices.Equal(places, []string{"action"}) {
			t.Fatalf("%s: %v", where, places)
		}
		for _, action := range perMatchActions(link) {
			name, _ := setvarParts(action)
			if actionName(action) != "setvar" || strings.Contains(name, "%") {
				t.Fatalf("%s: %s", where, action)
			}
			variable := strings.ToLower(strings.TrimPrefix(strings.ToLower(name), "tx."))
			for _, other := range rs.chains {
				for _, l := range other.links {
					for _, target := range l.targets {
						if base, key := targetBase(target); base == "TX" && strings.EqualFold(key, variable) {
							t.Fatalf("%s: rule %s reads tx.%s", where, other.id, variable)
						}
					}
					uses := append([]string{l.operator}, l.actions...)
					for i, text := range uses {
						if i > 0 && slices.Contains(logging, actionName(text)) || i > 0 && text == action {
							continue
						}
						if strings.Contains(strings.ToLower(text), "tx."+variable) || strings.Contains(strings.ToLower(text), "tx:"+variable) {
							t.Fatalf("%s: rule %s uses tx.%s outside logging: %s", where, other.id, variable, text)
						}
					}
				}
			}
		}
	case "multipart bypasses the memo":
		for _, target := range link.targets {
			if base, _ := targetBase(target); base != "MULTIPART_PART_HEADERS" {
				t.Fatalf("%s reads %s", where, target)
			}
		}
	case "reads the whole match set":
		if !slices.Equal(places, []string{"target"}) || index != len(c.links)-1 || hasAction(link.actions, "capture") {
			t.Fatalf("%s: %v %+v", where, places, link)
		}
		for _, target := range link.targets {
			if base, _ := targetBase(target); perMatchTarget(target) && base != "MATCHED_VARS" && base != "MATCHED_VARS_NAMES" {
				t.Fatalf("%s reads %s", where, target)
			}
		}
	default:
		t.Fatalf("%s: unknown kind %s", where, kind)
	}
}

func starterDirectives(t *testing.T, paranoia int) string {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	security := bundle.Security
	security.Paranoia = paranoia
	routes := slices.Clone(bundle.Routes)
	routes = append(routes, policy.Route{Method: "POST", Path: "/probe", Exclusions: []policy.Exclusion{{Rule: 942100, Field: "query.a"}, {Rule: 932250, Field: "query.b", When: policy.WhenPlainText}}})
	return scanDirectives(security, routes, time.Now())
}

func TestRuleSetAtParanoiaLevelOneDependsOnlyOnTheScanInput(t *testing.T) {
	rs := loadRuleSet(t, starterDirectives(t, 1))
	if rs.level != 1 || len(rs.chains) < 400 {
		t.Fatalf("level %d, %d rules", rs.level, len(rs.chains))
	}
	if got := rs.outsideFindings(); !slices.Equal(got, memoOutside) {
		t.Fatalf("constructs that read state outside the scan input: %q, expected %q", got, memoOutside)
	}
	for _, update := range rs.updates {
		for _, target := range update[1:] {
			for _, single := range splitTargets(target) {
				if !strings.HasPrefix(single, "!") {
					t.Fatalf("SecRuleUpdateTargetById %s adds the target %s", update[0], single)
				}
			}
		}
	}
	for index, actions := range rs.defaults {
		for _, action := range actions {
			if name := actionName(action); name == "capture" || name == "setvar" || perMatchMacro.MatchString(action) {
				t.Fatalf("default action %d carries %s", index, action)
			}
		}
	}
	found := rs.consumers()
	var names []string
	for where := range found {
		names = append(names, where)
	}
	slices.Sort(names)
	var expected []string
	for where := range memoConsumers {
		expected = append(expected, where)
	}
	slices.Sort(expected)
	if !slices.Equal(names, expected) {
		t.Fatalf("active rules that read per-match state: %q, expected %q", names, expected)
	}
	for _, where := range names {
		rs.verifyConsumer(t, where, memoConsumers[where], found[where])
	}
}

func TestRuleSetAboveParanoiaLevelOneHasOrderDependentRules(t *testing.T) {
	rs := loadRuleSet(t, starterDirectives(t, 2))
	found := rs.consumers()
	for _, where := range []string{"942130/1", "942131/1", "942521/1"} {
		if _, ok := found[where]; !ok {
			t.Fatalf("%s is expected to be active and order dependent at level 2: %v", where, found)
		}
	}
}

func TestRuleSetAnalysisNoticesNewDependencies(t *testing.T) {
	base := starterDirectives(t, 1)
	for name, extra := range map[string]string{
		"time":              `SecRule REQUEST_METHOD "@streq GET" "id:5,phase:1,pass,nolog,setvar:tx.seen=%{TIME_EPOCH}"`,
		"environment":       `SecRule ENV:HOME "@rx a" "id:6,phase:1,pass,nolog"`,
		"persistent":        `SecAction "id:7,phase:1,pass,nolog,initcol:ip=%{remote_addr}"`,
		"remote port":       `SecRule REMOTE_PORT "@eq 1" "id:8,phase:1,pass,nolog"`,
		"lookup":            `SecRule REMOTE_ADDR "@rbl bl.example.com" "id:9,phase:1,pass,nolog"`,
		"new consumer":      `SecRule ARGS "@rx (a+)" "id:10,phase:2,pass,nolog,capture,chain"` + "\n" + `SecRule TX:1 "@streq aa" "t:none"`,
		"last match stored": `SecRule ARGS_NAMES "@rx ." "id:11,phase:2,pass,nolog,setvar:tx.last=%{matched_var}"`,
	} {
		rs := loadRuleSet(t, base+"\n"+extra+"\n")
		outside, consumers := rs.outsideFindings(), rs.consumers()
		if slices.Equal(outside, memoOutside) && len(consumers) == len(memoConsumers) {
			t.Fatalf("%s: the analysis did not notice %s", name, extra)
		}
	}
}
