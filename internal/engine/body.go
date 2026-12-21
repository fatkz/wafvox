package engine

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"cel.dev/cel-go/common/types"

	"wafcore/internal/policy"
)

const maxJSONDepth = 32

type bodySpec struct {
	kind     string
	media    string
	required bool
	strict   bool
	limit    int
	names    map[string]int
	fields   []string
	checks   []check
	files    []policy.File
	slots    map[string]int
	options  *policy.Upload
}

func newBodySpec(def *policy.Body) *bodySpec {
	spec := &bodySpec{kind: def.Kind, required: def.Required, strict: def.Additional == "reject", limit: def.MaxBytes, names: map[string]int{}}
	spec.media = "application/json"
	switch def.Kind {
	case "form":
		spec.media = formMedia
	case policy.BodyMultipart:
		spec.media = multipartMedia
		spec.files = slices.Clone(def.Files)
		spec.slots = make(map[string]int, len(def.Files))
		for index, file := range def.Files {
			spec.slots[file.Name] = index
		}
		if def.Upload != nil {
			options := *def.Upload
			spec.options = &options
		}
	}
	for index, field := range def.Fields {
		spec.names[field.Name] = index
		spec.fields = append(spec.fields, field.Name)
	}
	return spec
}

func structural(reason, rule, field string, status int) *finding {
	return &finding{origin: OriginValidation, severity: SeverityLow, reason: reason, rule: rule, field: field, status: status}
}

func readJSONValue(dec *json.Decoder, depth int) (any, bool) {
	token, err := dec.Token()
	if err != nil {
		return nil, false
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			return readJSONObject(dec, depth+1)
		case '[':
			if depth+1 > maxJSONDepth {
				return nil, false
			}
			items := []any{}
			for dec.More() {
				item, ok := readJSONValue(dec, depth+1)
				if !ok {
					return nil, false
				}
				items = append(items, item)
			}
			if _, err := dec.Token(); err != nil {
				return nil, false
			}
			return items, true
		}
		return nil, false
	case json.Number:
		text := value.String()
		if !strings.ContainsAny(text, ".eE") {
			if number, err := strconv.ParseInt(text, 10, 64); err == nil {
				return number, true
			}
		}
		number, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return nil, false
		}
		return number, true
	case string, bool, nil:
		return value, true
	}
	return nil, false
}

func readJSONObject(dec *json.Decoder, depth int) (map[string]any, bool) {
	if depth > maxJSONDepth {
		return nil, false
	}
	object := map[string]any{}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := token.(string)
		if !ok {
			return nil, false
		}
		if _, duplicate := object[key]; duplicate {
			return nil, false
		}
		value, ok := readJSONValue(dec, depth)
		if !ok {
			return nil, false
		}
		object[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, false
	}
	return object, true
}

func parseJSONObject(data []byte) (map[string]any, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	object, ok := readJSONObject(dec, 1)
	if !ok || len(object) > maxBodyKeys {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return object, true
}

func (b *bodySpec) admit(req *Request) (string, *finding) {
	if req.BodyState == BodyIncomplete {
		return "", structural("BODY_INCOMPLETE", "request-limits-v1", "body", 400)
	}
	if !req.HasBody && b.required {
		return "", structural("BODY_REQUIRED", "request-content-v1", "body", 400)
	}
	if len(req.Header.Values("Content-Encoding")) > 0 {
		return "", structural("CONTENT_ENCODING_UNSUPPORTED", "request-content-v1", "header.content-encoding", 415)
	}
	media, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	charset, hasCharset := params["charset"]
	if err != nil || media != b.media || len(req.Header.Values("Content-Type")) != 1 || hasCharset && !strings.EqualFold(charset, "utf-8") {
		return "", structural("CONTENT_TYPE_UNSUPPORTED", "request-content-v1", "header.content-type", 415)
	}
	if req.BodyState == BodyTooLarge {
		return "", structural("BODY_TOO_LARGE", "request-limits-v1", "body", 413)
	}
	if len(req.Body) > b.limit {
		return "", structural("BODY_TOO_LARGE", "request-limits-v1", "body", 413)
	}
	if len(req.Body) == 0 && b.required {
		return "", structural("BODY_REQUIRED", "request-content-v1", "body", 400)
	}
	return params["boundary"], nil
}

func (b *bodySpec) evaluate(req *Request, vars *activation) (found *finding, blocking bool, pairs []Pair, upload *Upload) {
	boundary, found := b.admit(req)
	if found != nil {
		return found, true, nil, nil
	}
	if b.kind == policy.BodyMultipart {
		return b.inspect(req, boundary, vars)
	}
	malformed := structural("BODY_MALFORMED", "request-syntax-v1", "body", 400)
	var unexpected *finding
	switch b.kind {
	case "json":
		object := map[string]any{}
		if len(req.Body) > 0 {
			parsed, ok := parseJSONObject(req.Body)
			if !ok {
				return malformed, true, nil, nil
			}
			object = parsed
		}
		if b.strict {
			extra := []string{}
			for key := range object {
				if _, known := b.names[key]; !known {
					extra = append(extra, key)
				}
			}
			if len(extra) > 0 {
				sort.Strings(extra)
				unexpected = structural("BODY_UNEXPECTED", "body-names-v1", fieldName("body", extra[0]), 400)
			}
		}
		for key, value := range object {
			if text, ok := value.(string); ok {
				pairs = append(pairs, Pair{Name: key, Value: text})
			}
		}
		vars.body = types.NewStringInterfaceMap(types.DefaultTypeAdapter, object)
	case "form":
		parsed, ok := parseQuery(string(req.Body))
		if !ok {
			return malformed, true, nil, nil
		}
		pairs = parsed
		values := make([][]string, len(b.fields))
		for _, pair := range parsed {
			index, known := b.names[pair.Name]
			if !known {
				if b.strict && unexpected == nil {
					unexpected = structural("BODY_UNEXPECTED", "body-names-v1", fieldName("body", pair.Name), 400)
				}
				continue
			}
			values[index] = append(values[index], pair.Value)
		}
		lists := make(map[string]any, len(b.fields))
		for index, name := range b.fields {
			if values[index] == nil {
				values[index] = []string{}
			}
			lists[name] = stringList(values[index])
		}
		vars.form = queryValue(lists)
	}
	found = run(b.checks, vars)
	if found != nil && found.origin == OriginSecurity {
		return found, true, pairs, nil
	}
	if unexpected != nil {
		return unexpected, false, pairs, nil
	}
	return found, false, pairs, nil
}

func run(checks []check, vars *activation) *finding {
	var first *finding
	failed := -2
	for i := range checks {
		item := &checks[i]
		if !item.security && item.param >= 0 && item.param == failed {
			continue
		}
		if passes(item.program, vars) {
			continue
		}
		if item.security {
			found := item.finding
			return &found
		}
		if item.param >= 0 {
			failed = item.param
		}
		if first == nil {
			found := item.finding
			first = &found
		}
	}
	return first
}
