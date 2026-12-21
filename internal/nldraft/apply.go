package nldraft

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"wafcore/internal/policy"
)

const (
	locQuery = iota
	locPath
	locBody
	locBlocked
)

const (
	maxQueryFields    = 64
	maxBodyFields     = 128
	maxResponseFields = 256
	maxResponsePath   = 200
	maxEnumValues     = 64
	maxEnumBytes      = 256
	maxLength         = 2048
	maxPurposeRunes   = 300
	maxPathBytes      = 512
	digitsPattern     = "[0-9]+"
	digitClass        = "digit"
)

var locKeys = [...]string{"query", "path", "body", "blocked"}

type field struct {
	p            policy.Param
	loc          int
	typeExplicit bool
	reqSet       bool
	multiSet     bool
	allow        []string
}

type target struct {
	names    []string
	loc      int
	explicit bool
}

type state struct {
	text   string
	lang   *language
	draft  Draft
	fields map[string]*field
	order  [3][]string
	loc    int
	cur    *target
	clean  bool
}

func (st *state) understood(start, end int, kind, names, detail string) {
	st.draft.Understood = append(st.draft.Understood, Finding{Text: st.text[start:end], Start: start, End: end, Kind: kind, Target: names, Detail: detail})
}

func (st *state) unsupported(start, end int, kind, names, detail string) {
	st.draft.Unsupported = append(st.draft.Unsupported, Finding{Text: st.text[start:end], Start: start, End: end, Kind: kind, Target: names, Detail: detail})
}

func (f *field) hasText() bool {
	return f.p.MinLength != nil || f.p.MaxLength != nil || f.p.Pattern != "" || len(f.p.Deny) > 0 || len(f.allow) > 0
}

func (f *field) hasRange() bool {
	return f.p.Minimum != nil || f.p.Maximum != nil
}

func (f *field) needText(l *language) string {
	if f.p.Type == "string" {
		return ""
	}
	return l.text("need_text", f.p.Name, l.typeNames[f.p.Type])
}

func numeric(value string, integer bool) bool {
	if integer {
		_, err := strconv.ParseInt(value, 10, 64)
		return err == nil
	}
	parsed, err := strconv.ParseFloat(value, 64)
	return err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0)
}

func (f *field) needNumber(l *language) (string, bool) {
	switch {
	case f.p.Type == "integer" || f.p.Type == "number":
		return "", false
	case f.p.Type != "string" || f.typeExplicit || f.hasText():
		return l.text("need_number", f.p.Name, l.typeNames[f.p.Type]), false
	}
	for _, value := range f.p.Enum {
		if !numeric(value, true) {
			return l.text("enum_not_integer", f.p.Name), false
		}
	}
	f.p.Type = "integer"
	return "", true
}

func (f *field) setType(l *language, name string) string {
	current := l.typeNames[f.p.Type]
	wanted := l.typeNames[name]
	switch {
	case f.p.Type == name:
		f.typeExplicit = true
		return ""
	case f.typeExplicit:
		return l.text("type_fixed", f.p.Name, current)
	case name != "string" && f.hasText():
		return l.text("type_has_text", f.p.Name, wanted)
	case name != "integer" && name != "number" && f.hasRange():
		return l.text("type_has_range", f.p.Name, wanted)
	case name == "boolean" && len(f.p.Enum) > 0:
		return l.text("type_has_enum", f.p.Name)
	}
	if name == "integer" || name == "number" {
		for _, value := range f.p.Enum {
			if !numeric(value, name == "integer") {
				return l.text("type_enum_mismatch", f.p.Name, wanted)
			}
		}
	}
	f.p.Type = name
	f.typeExplicit = true
	return ""
}

func bound[T int | int64](l *language, name, what string, current **T, value *int64) string {
	if value == nil {
		return ""
	}
	if *current != nil && int64(**current) != *value {
		return l.text("bound_fixed", name, l.text(what), **current)
	}
	converted := T(*value)
	*current = &converted
	return ""
}

func (f *field) apply(l *language, a atom) (string, string, string) {
	name := f.p.Name
	switch a.kind {
	case "required", "optional":
		want := a.kind == "required"
		if f.loc == locPath && !want {
			return "conflict", l.text("path_not_optional", name), ""
		}
		if f.reqSet && f.p.Required != want {
			was := "word_optional"
			if f.p.Required {
				was = "word_required"
			}
			return "conflict", l.text("required_fixed", name, l.text(was)), ""
		}
		f.p.Required, f.reqSet = want, true
	case "single", "multi":
		want := a.kind == "multi"
		if want && f.loc == locPath {
			return "conflict", l.text("path_not_multi", name), ""
		}
		if want && f.loc == locBody {
			return "conflict", l.text("body_not_multi", name), ""
		}
		if f.multiSet && f.p.Multi != want {
			was := "word_single"
			if f.p.Multi {
				was = "word_multi"
			}
			return "conflict", l.text("cardinality_fixed", name, l.text(was)), ""
		}
		f.p.Multi, f.multiSet = want, true
	case "type":
		if detail := f.setType(l, a.typ); detail != "" {
			return "conflict", detail, ""
		}
	case "length":
		if detail := f.needText(l); detail != "" {
			return "conflict", detail, ""
		}
		low, high := f.p.MinLength, f.p.MaxLength
		if detail := bound(l, name, "bound_min_length", &low, a.min); detail != "" {
			return "conflict", detail, ""
		}
		if detail := bound(l, name, "bound_max_length", &high, a.max); detail != "" {
			return "conflict", detail, ""
		}
		if low != nil && high != nil && *low > *high {
			return "conflict", l.text("length_inverted", name, *low, *high), ""
		}
		f.p.MinLength, f.p.MaxLength = low, high
	case "range":
		detail, inferred := f.needNumber(l)
		if detail != "" {
			return "conflict", detail, ""
		}
		low, high := f.p.Minimum, f.p.Maximum
		if detail := bound(l, name, "bound_minimum", &low, a.min); detail != "" {
			return "conflict", detail, ""
		}
		if detail := bound(l, name, "bound_maximum", &high, a.max); detail != "" {
			return "conflict", detail, ""
		}
		if low != nil && high != nil && *low > *high {
			return "conflict", l.text("range_inverted", name, *low, *high), ""
		}
		f.p.Minimum, f.p.Maximum = low, high
		if inferred {
			return "", "", " " + l.text("inferred_integer")
		}
	case "enum":
		if f.p.Type == "boolean" {
			return "conflict", l.text("enum_boolean", name), ""
		}
		if f.p.Type == "integer" || f.p.Type == "number" {
			for _, value := range a.values {
				if !numeric(value, f.p.Type == "integer") {
					return "conflict", l.text("enum_type_mismatch", name, l.typeNames[f.p.Type], value), ""
				}
			}
		}
		if len(f.p.Enum) > 0 && !slices.Equal(f.p.Enum, a.values) {
			return "conflict", l.text("enum_fixed", name), ""
		}
		f.p.Enum = slices.Clone(a.values)
	case "deny_html", "deny_control":
		if detail := f.needText(l); detail != "" {
			return "conflict", detail, ""
		}
		class := "html_tag"
		if a.kind == "deny_control" {
			class = "control"
		}
		if !slices.Contains(f.p.Deny, class) {
			f.p.Deny = append(slices.Clone(f.p.Deny), class)
		}
	case "allow_chars":
		if detail := f.needText(l); detail != "" {
			return "conflict", detail, ""
		}
		merged := slices.Clone(f.allow)
		for _, class := range a.classes {
			if f.p.Pattern == digitsPattern && class != digitClass {
				return "conflict", l.text("allow_digits_only", name, l.label(class)), ""
			}
			if !slices.Contains(merged, class) {
				merged = append(merged, class)
			}
		}
		f.allow = merged
	case "pattern_digits":
		if detail := f.needText(l); detail != "" {
			return "conflict", detail, ""
		}
		for _, class := range f.allow {
			if class != digitClass {
				return "conflict", l.text("digits_allowed_conflict", name, l.label(class)), ""
			}
		}
		f.p.Pattern = digitsPattern
	}
	return "", "", ""
}

func (l *language) span(low, high *int64) string {
	switch {
	case low != nil && high != nil && *low == *high:
		return l.text("span_exact", *low)
	case low != nil && high != nil:
		return l.text("span_between", *low, *high)
	case low != nil:
		return l.text("span_min", *low)
	}
	return l.text("span_max", *high)
}

func (l *language) describe(a atom, names string) string {
	switch a.kind {
	case "type":
		return l.text("done_type", names, l.typeNames[a.typ])
	case "length", "range":
		return l.text("done_"+a.kind, names, l.span(a.min, a.max))
	case "enum":
		return l.text("done_enum", names, strings.Join(a.values, ", "))
	case "allow_chars":
		labels := make([]string, len(a.classes))
		for i, class := range a.classes {
			labels[i] = l.label(class)
		}
		return l.text("done_allow_chars", names, strings.Join(labels, ", "))
	}
	return l.text("done_"+a.kind, names)
}

func (l *language) intrinsic(a atom) (string, string) {
	switch a.kind {
	case "length", "range":
		if a.min != nil && a.max != nil && *a.min > *a.max {
			return "conflict", l.text("inverted", *a.min, *a.max)
		}
		if a.kind == "range" {
			return "", ""
		}
		for _, value := range []*int64{a.min, a.max} {
			if value != nil && (*value < 0 || *value > maxLength) {
				return "unsupported_constraint", l.text("length_limit", maxLength)
			}
		}
	case "enum":
		if len(a.values) > maxEnumValues {
			return "unsupported_constraint", l.text("enum_too_many", maxEnumValues)
		}
		for _, value := range a.values {
			if len(value) > maxEnumBytes || strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				return "unsupported_constraint", l.text("enum_value_invalid")
			}
		}
	}
	return "", ""
}

func (st *state) creatable(name string, loc, staged int) string {
	switch {
	case loc == locBlocked:
		return st.lang.text("blocked_location", name)
	case loc == locPath:
		return st.lang.text("path_missing", name)
	case loc == locQuery && len(st.order[locQuery])+staged >= maxQueryFields:
		return st.lang.text("query_limit", maxQueryFields, name)
	case loc == locBody && len(st.order[locBody])+staged >= maxBodyFields:
		return st.lang.text("body_limit", maxBodyFields, name)
	}
	return ""
}

func (st *state) param(a atom, tgt *target, start, end int) {
	if kind, detail := st.lang.intrinsic(a); kind != "" {
		names := ""
		if tgt != nil {
			names = strings.Join(tgt.names, ", ")
		}
		st.unsupported(start, end, kind, names, detail)
		return
	}
	if tgt == nil {
		st.unsupported(start, end, "ambiguous_target", "", st.lang.text("no_target"))
		return
	}
	names := strings.Join(tgt.names, ", ")
	staged := make([]*field, 0, len(tgt.names))
	created := 0
	note := ""
	for _, name := range tgt.names {
		var candidate field
		if existing, ok := st.fields[name]; ok {
			if tgt.explicit && existing.loc != tgt.loc {
				st.unsupported(start, end, "conflict", names, st.lang.text("already_located", name, st.lang.locationNames[locKeys[existing.loc]]))
				return
			}
			candidate = *existing
		} else {
			if detail := st.creatable(name, tgt.loc, created); detail != "" {
				st.unsupported(start, end, "unsupported_constraint", names, detail)
				return
			}
			created++
			candidate = field{p: policy.Param{Name: name, Type: "string"}, loc: tgt.loc}
		}
		kind, detail, extra := candidate.apply(st.lang, a)
		if kind != "" {
			st.unsupported(start, end, kind, names, detail)
			return
		}
		if extra != "" {
			note = extra
		}
		staged = append(staged, &candidate)
	}
	for _, f := range staged {
		if _, ok := st.fields[f.p.Name]; !ok {
			st.order[f.loc] = append(st.order[f.loc], f.p.Name)
		}
		st.fields[f.p.Name] = f
	}
	st.understood(start, end, a.kind, names, st.lang.describe(a, names)+note)
}

func segmentOK(segment string) bool {
	if segment == "" || segment == "." || segment == ".." {
		return false
	}
	for i := range len(segment) {
		c := segment[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '~' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func placeholderOK(name string) bool {
	if name == "" || len(name) > 32 || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func placeholders(path string) ([]string, bool) {
	if path == "/" {
		return nil, true
	}
	if len(path) > maxPathBytes || !strings.HasPrefix(path, "/") {
		return nil, false
	}
	var names []string
	for _, segment := range strings.Split(path[1:], "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") && len(segment) > 2 {
			name := segment[1 : len(segment)-1]
			if !placeholderOK(name) || slices.Contains(names, name) {
				return nil, false
			}
			names = append(names, name)
			continue
		}
		if !segmentOK(segment) {
			return nil, false
		}
	}
	return names, true
}

func (st *state) declare(a atom) bool {
	names, ok := placeholders(a.path)
	if !ok {
		return false
	}
	st.draft.Method, st.draft.Path = a.method, a.path
	for _, name := range names {
		st.fields[name] = &field{p: policy.Param{Name: name, Type: "string", Required: true}, loc: locPath, reqSet: true, multiSet: true}
		st.order[locPath] = append(st.order[locPath], name)
	}
	return true
}

func (st *state) route(a atom, start, end int) {
	switch _, ok := placeholders(a.path); {
	case !ok:
		st.unsupported(start, end, "unsupported_constraint", "", st.lang.text("path_invalid"))
	case st.draft.Method == a.method && st.draft.Path == a.path:
		st.understood(start, end, "method_path", "", st.lang.text("route_set", a.method, a.path))
	default:
		st.unsupported(start, end, "conflict", "", st.lang.text("route_fixed", st.draft.Method, st.draft.Path))
	}
}

func responsePathOK(path string) bool {
	if path == "" || len(path) > maxResponsePath {
		return false
	}
	for _, part := range strings.Split(path, ".") {
		part = strings.TrimSuffix(part, "[]")
		if part == "" {
			return false
		}
		for i := range len(part) {
			c := part[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func (st *state) response(a atom, start, end int) {
	fields := slices.Clone(st.draft.Response)
	for _, item := range a.values {
		path := item
		if a.array != "" {
			path = a.array + "[]." + item
		}
		if !responsePathOK(path) {
			st.unsupported(start, end, "unsupported_constraint", "", st.lang.text("response_invalid", path))
			return
		}
		if !slices.Contains(fields, path) {
			fields = append(fields, path)
		}
	}
	if len(fields) > maxResponseFields {
		st.unsupported(start, end, "unsupported_constraint", "", st.lang.text("response_limit", maxResponseFields))
		return
	}
	added := fields[len(st.draft.Response):]
	detail := st.lang.text("response_known")
	if len(added) > 0 {
		detail = st.lang.text("response_added", strings.Join(added, ", "))
	}
	st.draft.Response = fields
	st.understood(start, end, "response_fields", "", detail)
}

func (st *state) purpose(text string, start, end int) {
	switch {
	case st.draft.Purpose != "":
		st.unsupported(start, end, "conflict", "", st.lang.text("purpose_fixed"))
	case utf8.RuneCountInString(text) > maxPurposeRunes || strings.ContainsFunc(text, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		st.unsupported(start, end, "unsupported_constraint", "", st.lang.text("purpose_invalid", maxPurposeRunes))
	default:
		st.draft.Purpose = text
		st.understood(start, end, "purpose", "", st.lang.text("purpose_set"))
	}
}

func (st *state) locationProblem(loc int) string {
	switch {
	case loc == locBody && st.draft.Method == "":
		return st.lang.text("body_needs_method")
	case loc == locBody && (st.draft.Method == "GET" || st.draft.Method == "HEAD" || st.draft.Method == "OPTIONS"):
		return st.lang.text("body_method_forbidden", st.draft.Method)
	case loc == locPath && len(st.order[locPath]) == 0:
		return st.lang.text("path_needs_template")
	}
	return ""
}

func (st *state) finish() Draft {
	lists := [3][]policy.Param{}
	for loc := range lists {
		lists[loc] = make([]policy.Param, 0, len(st.order[loc]))
		for _, name := range st.order[loc] {
			lists[loc] = append(lists[loc], st.fields[name].p)
		}
	}
	st.draft.Query, st.draft.PathParams, st.draft.Body = lists[locQuery], lists[locPath], lists[locBody]
	return st.draft
}
