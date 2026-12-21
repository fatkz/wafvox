package policies

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/policy"
	"wafcore/internal/unseenshape"
)

type unseenField struct {
	Name   string   `json:"name"`
	Kind   string   `json:"kind"`
	Length int      `json:"length"`
	Values []string `json:"values,omitempty"`
	Many   bool     `json:"many,omitempty"`
	Multi  bool     `json:"multi,omitempty"`
	Seen   uint64   `json:"seen"`
}

type unseenShape struct {
	Method    string        `json:"method"`
	Path      string        `json:"path"`
	Hits      uint64        `json:"hits"`
	Body      string        `json:"body"`
	BodyBytes int           `json:"body_bytes"`
	Query     []unseenField `json:"query"`
}

type learned struct {
	Wide      bool         `json:"wide"`
	Method    string       `json:"method"`
	Path      string       `json:"path"`
	Hits      uint64       `json:"hits"`
	Templates int          `json:"templates"`
	Notes     []string     `json:"notes"`
	Route     policy.Route `json:"route"`
}

const (
	maxEnumValues   = 8
	minEnumEvidence = 5
	mergeDistinct   = 3
	maxLearnFields  = 64
	maxIDBase       = 56
	maxNameBase     = 24
	uuidPattern     = `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
)

var (
	learnPlaceholders = map[string]bool{"{int}": true, "{uuid}": true, "{email}": true, "{token}": true, "{str}": true}
	literalShape      = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,64}$`)
	learnName         = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,64}$`)
	lengthSteps       = []int{8, 16, 32, 64, 128, 256, 512, 1024, 2048}
)

func learnSegments(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return []string{}
	}
	parts := strings.Split(trimmed, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		switch {
		case part == "":
		case learnPlaceholders[part]:
			out = append(out, part)
		case part == "." || part == ".." || !literalShape.MatchString(part):
			out = append(out, "{str}")
		default:
			out = append(out, part)
		}
	}
	return out
}

func learnJoin(parts []string) string {
	return "/" + strings.Join(parts, "/")
}

func widenKind(a, b string) string {
	switch {
	case a == b:
		return a
	case a == "" || a == "empty":
		return b
	case b == "" || b == "empty":
		return a
	case a == "integer" && b == "number" || a == "number" && b == "integer":
		return "number"
	}
	return "text"
}

func widenBody(a, b string) string {
	switch {
	case a == b:
		return a
	case a == "":
		return b
	case b == "":
		return a
	}
	return "other"
}

func mergeFields(into []unseenField, from []unseenField) []unseenField {
	for _, field := range from {
		index := slices.IndexFunc(into, func(item unseenField) bool { return item.Name == field.Name })
		if index < 0 {
			copied := field
			copied.Values = slices.Clone(field.Values)
			if copied.Many || copied.Kind != "word" {
				copied.Values = nil
			}
			into = append(into, copied)
			continue
		}
		item := &into[index]
		item.Kind = widenKind(item.Kind, field.Kind)
		item.Length = max(item.Length, field.Length)
		item.Seen += field.Seen
		item.Many = item.Many || field.Many
		item.Multi = item.Multi || field.Multi
		if item.Many || item.Kind != "word" {
			item.Values = nil
			continue
		}
		for _, value := range field.Values {
			if !slices.Contains(item.Values, value) {
				item.Values = append(item.Values, value)
			}
		}
		if len(item.Values) > maxEnumValues {
			item.Values, item.Many = nil, true
		}
	}
	return into
}

func learnCombine(into *unseenShape, from unseenShape) {
	into.Hits += from.Hits
	into.Body = widenBody(into.Body, from.Body)
	into.BodyBytes = max(into.BodyBytes, from.BodyBytes)
	into.Query = mergeFields(into.Query, from.Query)
}

func learnCollapse(shapes []unseenShape) []unseenShape {
	index := map[string]int{}
	out := make([]unseenShape, 0, len(shapes))
	for _, shape := range shapes {
		key := shape.Method + " " + shape.Path
		if at, ok := index[key]; ok {
			learnCombine(&out[at], shape)
			continue
		}
		index[key] = len(out)
		fresh := unseenShape{Method: shape.Method, Path: shape.Path}
		learnCombine(&fresh, shape)
		out = append(out, fresh)
	}
	return out
}

func mergeUnseen(shapes []unseenShape) []unseenShape {
	normal := make([]unseenShape, 0, len(shapes))
	for _, shape := range shapes {
		shape.Path = learnJoin(learnSegments(shape.Path))
		normal = append(normal, shape)
	}
	current := learnCollapse(normal)
	for {
		changed := false
		for position := 1; ; position++ {
			buckets := map[string]map[string]bool{}
			longest := 0
			for _, shape := range current {
				parts := learnSegments(shape.Path)
				longest = max(longest, len(parts))
				if key, ok := mergeKey(shape.Method, parts, position); ok {
					if buckets[key] == nil {
						buckets[key] = map[string]bool{}
					}
					buckets[key][parts[position]] = true
				}
			}
			if position >= longest {
				break
			}
			for index := range current {
				parts := learnSegments(current[index].Path)
				if key, ok := mergeKey(current[index].Method, parts, position); ok && len(buckets[key]) >= mergeDistinct {
					parts[position] = "{str}"
					current[index].Path = learnJoin(parts)
					changed = true
				}
			}
		}
		if !changed {
			break
		}
		current = learnCollapse(current)
	}
	slices.SortStableFunc(current, func(a, b unseenShape) int {
		if a.Hits != b.Hits {
			return cmp.Compare(b.Hits, a.Hits)
		}
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Method, b.Method))
	})
	return current
}

func mergeKey(method string, parts []string, position int) (string, bool) {
	if position >= len(parts) || learnPlaceholders[parts[position]] {
		return "", false
	}
	literal := false
	var key strings.Builder
	key.WriteString(method)
	key.WriteString(" ")
	key.WriteString(strconv.Itoa(len(parts)))
	for index, part := range parts {
		key.WriteString("/")
		if index == position {
			key.WriteString("*")
			continue
		}
		key.WriteString(part)
		literal = literal || !learnPlaceholders[part]
	}
	return key.String(), literal
}

func lengthBucket(length, least int) int {
	for _, step := range lengthSteps {
		if step >= length && step >= least {
			return step
		}
	}
	return lengthSteps[len(lengthSteps)-1]
}

func bodyBucket(size int) int {
	limit := 1024
	for limit < size && limit < policy.MaxInspectedBody {
		limit *= 2
	}
	return min(limit, policy.MaxInspectedBody)
}

func learnSlug(text string, separator byte) string {
	var out strings.Builder
	pending := false
	for _, r := range strings.ToLower(text) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			if pending && out.Len() > 0 {
				out.WriteByte(separator)
			}
			pending = false
			out.WriteRune(r)
			continue
		}
		pending = true
	}
	return out.String()
}

func learnSingular(word string) string {
	switch {
	case len(word) > 4 && strings.HasSuffix(word, "ies"):
		return word[:len(word)-3] + "y"
	case len(word) > 3 && strings.HasSuffix(word, "s") && !strings.HasSuffix(word, "ss"):
		return word[:len(word)-1]
	}
	return word
}

func learnUnique(base string, used map[string]bool, separator string) string {
	name := base
	for counter := 2; used[name]; counter++ {
		name = base + separator + strconv.Itoa(counter)
	}
	used[name] = true
	return name
}

func learnRouteID(method string, parts []string, taken map[string]bool) string {
	words := []string{}
	for _, part := range parts {
		if !learnPlaceholders[part] {
			if word := learnSlug(part, '-'); word != "" {
				words = append(words, word)
			}
		}
	}
	base := strings.ToLower(method) + "-"
	switch {
	case len(parts) == 0:
		base += "root"
	case len(words) == 0:
		base += "param"
	default:
		base += strings.Join(words, "-")
	}
	if len(base) > maxIDBase {
		base = strings.TrimRight(base[:maxIDBase], "-")
	}
	return learnUnique(base, taken, "-")
}

func learnPathParam(kind, previous string, used map[string]bool) policy.Param {
	base := ""
	if previous != "" {
		base = learnSingular(learnSlug(previous, '_'))
		if len(base) > maxNameBase {
			base = strings.TrimRight(base[:maxNameBase], "_")
		}
		if base != "" && (base[0] < 'a' || base[0] > 'z') {
			base = "p_" + base
		}
	}
	identifier := kind == "{int}" || kind == "{uuid}"
	switch {
	case base == "" && identifier:
		base = "id"
	case base == "":
		base = "value"
	case identifier:
		base += "_id"
	}
	param := policy.Param{Name: learnUnique(base, used, "_"), Required: true}
	switch kind {
	case "{int}":
		zero := int64(0)
		param.Type, param.Minimum = "integer", &zero
	case "{uuid}":
		limit := 36
		param.Type, param.Pattern, param.MaxLength = "string", uuidPattern, &limit
	default:
		limit := 256
		param.Type, param.MaxLength = "string", &limit
	}
	return param
}

func learnQueryParam(field unseenField) policy.Param {
	param := policy.Param{Name: field.Name, Multi: field.Multi}
	sensitive := aisample.Sensitive(field.Name) || ai.SensitiveFieldName(field.Name)
	switch field.Kind {
	case "integer":
		param.Type = "integer"
		return param
	case "number":
		param.Type = "number"
		return param
	case "boolean":
		param.Type = "boolean"
		return param
	case "uuid":
		limit := 36
		param.Type, param.Pattern, param.MaxLength = "string", uuidPattern, &limit
		return param
	}
	param.Type = "string"
	if field.Kind == "word" && !sensitive && !field.Many && len(field.Values) > 0 && len(field.Values) <= maxEnumValues && field.Seen >= minEnumEvidence &&
		!slices.ContainsFunc(field.Values, func(value string) bool { return !shapeClassifier.Word(value) }) {
		param.Enum = slices.Sorted(slices.Values(field.Values))
		param.Enum = slices.Compact(param.Enum)
		return param
	}
	limit := lengthBucket(field.Length, 16)
	param.MaxLength = &limit
	return param
}

func suggestRoute(shape unseenShape, taken map[string]bool) (policy.Route, []string) {
	parts := learnSegments(shape.Path)
	notes := []string{}
	route := policy.Route{ID: learnRouteID(shape.Method, parts, taken), Method: shape.Method, Mode: "observe", AdditionalQuery: "reject", Query: []policy.Param{}}
	fields := slices.Clone(shape.Query)
	slices.SortFunc(fields, func(a, b unseenField) int { return cmp.Compare(a.Name, b.Name) })
	used := map[string]bool{}
	for _, field := range fields {
		if len(route.Query) == maxLearnFields || !learnName.MatchString(field.Name) || used[field.Name] {
			continue
		}
		used[field.Name] = true
		route.Query = append(route.Query, learnQueryParam(field))
	}
	template := make([]string, len(parts))
	for index, part := range parts {
		if !learnPlaceholders[part] {
			template[index] = part
			continue
		}
		previous := ""
		if index > 0 && !learnPlaceholders[parts[index-1]] {
			previous = parts[index-1]
		}
		param := learnPathParam(part, previous, used)
		route.PathParams = append(route.PathParams, param)
		template[index] = "{" + param.Name + "}"
	}
	route.Path = learnJoin(template)
	switch {
	case shape.Body == "" || shape.Method == "GET" || shape.Method == "HEAD" || shape.Method == "OPTIONS":
	case shape.Body == "json" || shape.Body == "form":
		route.Body = &policy.Body{Kind: shape.Body, MaxBytes: bodyBucket(shape.BodyBytes), Additional: "allow", Fields: []policy.Param{}}
		notes = append(notes, "BODY_FIELDS_UNKNOWN")
	case shape.Body == "multipart":
		notes = append(notes, "BODY_MULTIPART_UNSUPPORTED")
	default:
		notes = append(notes, "BODY_KIND_UNSUPPORTED")
	}
	return route, notes
}

func suggestRoutes(shapes []unseenShape, taken map[string]bool) []learned {
	counts := map[string]int{}
	for _, shape := range shapes {
		counts[shape.Method+" "+learnJoin(learnSegments(shape.Path))]++
	}
	merged := mergeUnseen(shapes)
	out := make([]learned, 0, len(merged))
	for _, shape := range merged {
		route, notes := suggestRoute(shape, taken)
		templates := 0
		pattern := learnSegments(shape.Path)
		for key, count := range counts {
			method, path, _ := strings.Cut(key, " ")
			if method == shape.Method && learnCovers(pattern, learnSegments(path)) {
				templates += count
			}
		}
		wide := slices.Contains(pattern, "{str}") || route.Body != nil && route.Body.Additional == "allow"
		out = append(out, learned{Method: shape.Method, Path: shape.Path, Hits: shape.Hits, Templates: templates, Wide: wide, Notes: notes, Route: route})
	}
	return out
}

var (
	unseenKinds  = map[string]bool{"integer": true, "number": true, "boolean": true, "uuid": true, "email": true, "token": true, "word": true, "text": true, "empty": true}
	unseenBodies = map[string]bool{"": true, "json": true, "form": true, "multipart": true, "other": true}
	sampleParts  = map[string]string{"{int}": "1", "{uuid}": "00000000-0000-4000-8000-000000000000", "{email}": "a@example.com", "{token}": "t0k3n", "{str}": "x"}
)

const (
	maxUnseenFields   = 24
	maxUnseenSegments = 32
	maxUnseenHits     = 1_000_000_000
	maxUnseenBody     = 1 << 24
)

var shapeClassifier = unseenshape.New()

func cleanShape(in unseenShape) (unseenShape, bool) {
	parts := learnSegments(in.Path)
	if !slices.Contains(policy.Methods, in.Method) || in.Path == "" || in.Path[0] != '/' || len(in.Path) > 2048 || len(parts) > maxUnseenSegments {
		return unseenShape{}, false
	}
	if in.Hits < 1 || in.Hits > maxUnseenHits || !unseenBodies[in.Body] || in.BodyBytes < 0 || in.BodyBytes > maxUnseenBody || len(in.Query) > maxUnseenFields {
		return unseenShape{}, false
	}
	for index, part := range parts {
		parts[index] = shapeClassifier.Segment(part)
	}
	out := unseenShape{Method: in.Method, Path: learnJoin(parts), Hits: in.Hits, Body: in.Body, BodyBytes: in.BodyBytes, Query: make([]unseenField, 0, len(in.Query))}
	names := map[string]bool{}
	for _, field := range in.Query {
		if !learnName.MatchString(field.Name) || names[field.Name] || !unseenKinds[field.Kind] || field.Length < 0 || field.Length > 2048 || field.Seen < 1 || field.Seen > in.Hits {
			return unseenShape{}, false
		}
		names[field.Name] = true
		if !shapeClassifier.Name(field.Name) {
			continue
		}
		kept := unseenField{Name: field.Name, Kind: field.Kind, Length: field.Length, Many: field.Many, Multi: field.Multi, Seen: field.Seen}
		if field.Kind == "word" && !field.Many && !aisample.Sensitive(field.Name) && !ai.SensitiveFieldName(field.Name) {
			for _, value := range field.Values {
				if shapeClassifier.Word(value) && !slices.Contains(kept.Values, value) {
					kept.Values = append(kept.Values, value)
				}
			}
			if len(kept.Values) > maxEnumValues {
				kept.Values, kept.Many = nil, true
			}
		}
		out.Query = append(out.Query, kept)
	}
	return out, true
}

func unseenSample(path string) string {
	parts := learnSegments(path)
	for index, part := range parts {
		if sample, ok := sampleParts[part]; ok {
			parts[index] = sample
		}
	}
	return learnJoin(parts)
}

func learnCovers(pattern, parts []string) bool {
	if len(pattern) != len(parts) {
		return false
	}
	for index, part := range pattern {
		if part != parts[index] && part != "{str}" {
			return false
		}
	}
	return true
}
