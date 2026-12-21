package openapi

import (
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode/utf8"

	"wafcore/internal/policy"
)

const (
	maxRefDepth    = 32
	maxLength      = 2048
	maxEnum        = 64
	maxEnumBytes   = 256
	maxPattern     = 256
	maxPurpose     = 300
	maxBound       = 1_000_000_000_000_000_000
	maxFieldPaths  = 256
	maxFieldDepth  = 8
	maxFieldLength = 200
	maxIssues      = 1000
	maxWork        = 2_000_000
	maxIssueText   = 512
	maxReference   = 1024
)

func clip(text string) string {
	if len(text) <= maxIssueText {
		return text
	}
	cut := maxIssueText
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "…"
}

var (
	paramName    = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,128}$`)
	hasAlnum     = regexp.MustCompile(`[A-Za-z0-9]`)
	responseName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	composition  = []string{"oneOf", "anyOf", "allOf", "not", "discriminator"}
)

type importer struct {
	root        *object
	mode        string
	swagger     bool
	base        string
	consumes    []string
	produces    []string
	unsupported []Issue
	conflicts   []Issue
	refFailed   bool
	truncated   bool
	work        int
}

func (im *importer) note(pointer, code, detail string) {
	if len(im.unsupported) >= maxIssues {
		im.truncated = true
		return
	}
	im.unsupported = append(im.unsupported, Issue{Pointer: clip(pointer), Code: code, Detail: clip(detail)})
}

func (im *importer) conflict(pointer, detail string) {
	if len(im.conflicts) >= maxIssues {
		im.truncated = true
		return
	}
	im.conflicts = append(im.conflicts, Issue{Pointer: clip(pointer), Code: "route_conflict", Detail: clip(detail)})
}

func (im *importer) spend(steps int) bool {
	im.work += steps
	return im.work <= maxWork
}

func (im *importer) exhausted() bool {
	return im.work > maxWork
}

func (im *importer) deref(value any, pointer string) (any, string, bool) {
	if !im.spend(1) {
		im.refFailed = true
		return nil, "", false
	}
	visited := map[string]bool{}
	origin := pointer
	for hops := 0; ; hops++ {
		holder, ok := value.(*object)
		if !ok {
			return value, pointer, true
		}
		raw, has := holder.get("$ref")
		if !has {
			return value, pointer, true
		}
		reference, _ := raw.(string)
		if len(reference) > maxReference {
			im.refFailed = true
			im.note(origin, "ref_unresolved", "Reference is longer than 1 KiB.")
			return nil, "", false
		}
		if !strings.HasPrefix(reference, "#/") {
			im.refFailed = true
			im.note(origin, "remote_ref", "Only in-document references are resolved; external references are not fetched.")
			return nil, "", false
		}
		if visited[reference] {
			im.refFailed = true
			im.note(origin, "ref_cycle", "Reference chain loops back on itself.")
			return nil, "", false
		}
		if hops >= maxRefDepth {
			im.refFailed = true
			im.note(origin, "ref_depth", "Reference chain exceeds the allowed depth.")
			return nil, "", false
		}
		visited[reference] = true
		target, at, found := lookup(im.root, reference)
		if !found {
			im.refFailed = true
			im.note(origin, "ref_unresolved", "Referenced document fragment was not found.")
			return nil, "", false
		}
		value, pointer = target, at
	}
}

func (im *importer) schema(value any, pointer string) (*object, string, bool) {
	resolved, at, ok := im.deref(value, pointer)
	if !ok {
		return nil, "", false
	}
	schema, ok := resolved.(*object)
	if !ok {
		im.note(at, "type_not_supported", "Schema is not defined as an object.")
		return nil, "", false
	}
	for _, key := range composition {
		if _, has := schema.get(key); has {
			im.note(at, "composition_not_supported", "Composite schemas ("+key+") cannot be converted to policy.")
			return nil, "", false
		}
	}
	return schema, at, true
}

func typeOf(schema *object) string {
	value, _ := schema.get("type")
	switch typed := value.(type) {
	case string:
		return typed
	case []any:
		found := ""
		for _, item := range typed {
			name, ok := item.(string)
			if !ok {
				return ""
			}
			if name == "null" {
				continue
			}
			if found != "" && found != name {
				return ""
			}
			found = name
		}
		return found
	case nil:
		if _, has := schema.get("properties"); has {
			return "object"
		}
		if _, has := schema.get("items"); has {
			return "array"
		}
	}
	return ""
}

func isScalar(kind string) bool {
	return kind == "string" || kind == "integer" || kind == "number" || kind == "boolean"
}

func scalarUnion(schema *object) bool {
	list, ok := schema.values["type"].([]any)
	if !ok {
		return false
	}
	found := false
	for _, item := range list {
		name, _ := item.(string)
		switch {
		case isScalar(name):
			found = true
		case name != "null":
			return false
		}
	}
	return found
}

func validName(name string) bool {
	return paramName.MatchString(name) && hasAlnum.MatchString(name)
}

func purpose(text string) string {
	text = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, text))
	if utf8.RuneCountInString(text) > maxPurpose {
		text = strings.TrimSpace(string([]rune(text)[:maxPurpose]))
	}
	return text
}

func (im *importer) length(schema *object, pointer, key string) *int {
	raw, has := schema.get(key)
	if !has {
		return nil
	}
	value, ok := raw.(number)
	count, integral := value.integer()
	if !ok || !integral || count < 0 {
		im.note(pointer+"/"+key, "bound_not_supported", "Length limit must be a non-negative integer.")
		return nil
	}
	if count > maxLength {
		im.note(pointer+"/"+key, "limit_clamped", "Length limit was lowered to 2048.")
		count = maxLength
	}
	return new(int(count))
}

func (im *importer) bound(schema *object, pointer, key, exclusive, kind string) *int64 {
	var out *int64
	if raw, has := schema.get(key); has {
		value, ok := raw.(number)
		limit, integral := value.integer()
		switch {
		case !ok || !integral:
			im.note(pointer+"/"+key, "bound_not_supported", "A non-integer bound cannot be applied to a "+kind+" field.")
		case limit > maxBound || limit < -maxBound:
			im.note(pointer+"/"+key, "bound_not_supported", "Bound is outside the supported number range.")
		default:
			out = &limit
		}
	}
	if raw, has := schema.get(exclusive); has && raw != false {
		im.note(pointer+"/"+exclusive, "bound_not_supported", "Exclusive bounds are not supported; the bound was not applied.")
		if raw == true {
			out = nil
		}
	}
	return out
}

func anchored(node *syntax.Regexp) bool {
	switch node.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		return true
	}
	for _, sub := range node.Sub {
		if anchored(sub) {
			return true
		}
	}
	return false
}

func convertPattern(pattern string) (string, bool) {
	if pattern == "" || len(pattern) > maxPattern {
		return "", false
	}
	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", false
	}
	parts := []*syntax.Regexp{tree}
	if tree.Op == syntax.OpConcat {
		parts = tree.Sub
	}
	head, tail := false, false
	if len(parts) > 0 && parts[0].Op == syntax.OpBeginText && strings.HasPrefix(pattern, "^") {
		head, pattern, parts = true, pattern[1:], parts[1:]
	}
	if len(parts) > 0 && parts[len(parts)-1].Op == syntax.OpEndText && strings.HasSuffix(pattern, "$") {
		tail, pattern, parts = true, pattern[:len(pattern)-1], parts[:len(parts)-1]
	}
	for _, part := range parts {
		if anchored(part) {
			return "", false
		}
	}
	if pattern == "" {
		return "", false
	}
	if !head || !tail {
		pattern = "(?:" + pattern + ")"
		if !head {
			pattern = `[\s\S]*` + pattern
		}
		if !tail {
			pattern += `[\s\S]*`
		}
	}
	if len(pattern) > maxPattern {
		return "", false
	}
	if _, err := regexp.Compile("^(?:" + pattern + ")$"); err != nil {
		return "", false
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return "", false
	}
	return pattern, true
}

func (im *importer) enum(schema *object, pointer, kind string) []string {
	raw, has := schema.get("enum")
	if !has {
		return nil
	}
	fail := func(detail string) []string {
		im.note(pointer+"/enum", "enum_not_supported", detail)
		return nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return fail("Allowed value list is empty or not a list.")
	}
	if kind != "string" && kind != "integer" {
		return fail("Allowed value lists are supported only on string and integer fields.")
	}
	if len(list) > maxEnum {
		return fail("Allowed value list is longer than 64 values.")
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		text, isText := item.(string)
		if kind == "integer" {
			value, isNumber := item.(number)
			whole, integral := value.integer()
			if !isNumber || !integral {
				return fail("Allowed values of an integer field must be integers.")
			}
			text, isText = strconv.FormatInt(whole, 10), true
		}
		if !isText {
			return fail("Allowed values of a string field must be strings.")
		}
		if len(text) > maxEnumBytes {
			return fail("One of the allowed values is longer than 256 bytes.")
		}
		out = append(out, text)
	}
	return out
}

func (im *importer) constrain(param *policy.Param, schema *object, pointer string) {
	switch param.Type {
	case "string":
		param.MinLength = im.length(schema, pointer, "minLength")
		param.MaxLength = im.length(schema, pointer, "maxLength")
		if param.MinLength != nil && param.MaxLength != nil && *param.MinLength > *param.MaxLength {
			im.note(pointer+"/minLength", "bound_not_supported", "Minimum length is greater than the maximum length; the bounds were not applied.")
			param.MinLength, param.MaxLength = nil, nil
		}
		if raw, has := schema.get("pattern"); has {
			text, _ := raw.(string)
			converted, ok := convertPattern(text)
			if !ok {
				im.note(pointer+"/pattern", "pattern_not_supported", "Pattern cannot be compiled, is too long or cannot be converted to a full match.")
			}
			param.Pattern = converted
		}
		if format := schema.str("format"); format == "binary" || format == "byte" {
			im.note(pointer+"/format", "binary_not_supported", "Binary content is not inspected; the field was treated as plain text.")
		}
	case "integer", "number":
		param.Minimum = im.bound(schema, pointer, "minimum", "exclusiveMinimum", param.Type)
		param.Maximum = im.bound(schema, pointer, "maximum", "exclusiveMaximum", param.Type)
		if param.Minimum != nil && param.Maximum != nil && *param.Minimum > *param.Maximum {
			im.note(pointer+"/minimum", "bound_not_supported", "Lower bound is greater than the upper bound; the bounds were not applied.")
			param.Minimum, param.Maximum = nil, nil
		}
	}
	param.Enum = im.enum(schema, pointer, param.Type)
	if raw, has := schema.get(denyKey); has {
		param.Deny = im.deny(raw, pointer+"/"+denyKey, param.Type)
	}
}

func (im *importer) deny(raw any, pointer, kind string) []string {
	list, ok := raw.([]any)
	if !ok || kind != "string" {
		im.note(pointer, "extension_invalid", denyKey+" must be a list of forbidden content classes on a string field.")
		return nil
	}
	out := []string{}
	for _, item := range list {
		name, _ := item.(string)
		if !contains(policy.DenyClasses, name) || contains(out, name) {
			im.note(pointer, "extension_invalid", denyKey+" contains an unknown or repeated content class.")
			return nil
		}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

type walker struct {
	im     *importer
	fields []string
	listed map[string]bool
	stack  map[string]bool
	failed bool
}

func (w *walker) open(pointer, detail string) {
	if !w.failed {
		w.im.note(pointer, "response_open_schema", detail)
	}
	w.failed = true
}

func (w *walker) add(pointer, path string) {
	if path == "" {
		w.open(pointer, "Response schema is not an object; the field list could not be derived.")
		return
	}
	if len(path) > maxFieldLength {
		w.open(pointer, "Response field path is too long.")
		return
	}
	if w.listed[path] {
		return
	}
	if len(w.fields) >= maxFieldPaths {
		w.open(pointer, "Response schema contains more than 256 field paths.")
		return
	}
	w.listed[path] = true
	w.fields = append(w.fields, path)
}

func (w *walker) walk(value any, pointer, path string, depth int) {
	if w.failed {
		return
	}
	schema, at, ok := w.im.schema(value, pointer)
	if !ok {
		w.failed = true
		return
	}
	if at != pointer {
		if w.stack[at] {
			w.im.note(pointer, "ref_cycle", "Schema references itself; the field list could not be derived.")
			w.failed = true
			return
		}
		w.stack[at] = true
		defer delete(w.stack, at)
	}
	if depth > maxFieldDepth {
		w.open(at, "Response schema is deeper than 8 levels.")
		return
	}
	switch kind := typeOf(schema); {
	case kind == "object":
		extra, declared := schema.get("additionalProperties")
		if declared && extra != false {
			w.open(at, "Response schema is open to additional fields; the field list could not be derived.")
			return
		}
		properties := schema.obj("properties")
		if properties == nil || len(properties.keys) == 0 {
			if !declared || path == "" {
				w.open(at, "Fields of the response object are not defined.")
				return
			}
			w.add(at, path)
			return
		}
		for _, name := range properties.keys {
			if !responseName.MatchString(name) {
				w.open(at+"/properties/"+escape(name), "Response field name does not match the policy format.")
				return
			}
			next := name
			if path != "" {
				next = path + "." + name
			}
			w.walk(properties.values[name], at+"/properties/"+escape(name), next, depth+1)
		}
	case kind == "array":
		items, has := schema.get("items")
		if path == "" || !has || strings.HasSuffix(path, "[]") {
			w.open(at, "Response array cannot be converted to a policy field path.")
			return
		}
		w.walk(items, at+"/items", path+"[]", depth+1)
	case isScalar(kind) || kind == "" && scalarUnion(schema):
		w.add(at, path)
	default:
		w.open(at, "Type of the response field is ambiguous; the field list could not be derived.")
	}
}
