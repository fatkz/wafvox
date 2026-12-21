package openapi

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/policy"
)

const (
	maxRoutes     = 2000
	maxQuery      = 64
	maxHeaders    = 16
	maxBodyFields = 128
	maxTitle      = 200
	maxIDBase     = 50
	maxMedia      = 32
	maxMediaName  = 255
	longMedia     = "(type longer than 255 characters)"
	denyKey       = "x-wafvox-deny"
	idKey         = "x-wafvox-id"
	modeKey       = "x-wafvox-mode"
	queryKey      = "x-wafvox-additional-query"
	limitKey      = "x-waf-max-bytes"
	jsonMedia     = "application/json"
	formMedia     = "application/x-www-form-urlencoded"
)

type Issue struct {
	Pointer string `json:"pointer"`
	Code    string `json:"code"`
	Detail  string `json:"detail"`
}

type Result struct {
	Title         string         `json:"title"`
	Version       string         `json:"version"`
	Format        string         `json:"format"`
	FormatVersion string         `json:"format_version"`
	Routes        []policy.Route `json:"routes"`
	Unsupported   []Issue        `json:"unsupported"`
	Conflicts     []Issue        `json:"conflicts"`
	Truncated     bool           `json:"truncated"`
}

type Options struct {
	Existing []policy.Route
	Mode     string
}

var (
	versionShape = regexp.MustCompile(`^3\.[01]\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	routeID      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	errVersion   = errors.New("only Swagger 2.0 and OpenAPI 3.0.x and 3.1.x documents are imported")
	errWork      = errors.New("document is too complex to import: shared references expand to too much work")
	literalShape = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	templateName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	headerName   = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

type entry struct {
	param   *object
	usage   string
	pointer string
	in      string
	name    string
}

type pending struct {
	route policy.Route
	hint  string
	fixed string
}

func detect(root *object) (string, string, error) {
	_, open := root.get("openapi")
	raw, legacy := root.get("swagger")
	switch {
	case open && legacy:
		return "", "", errVersion
	case legacy:
		text, _ := raw.(string)
		if value, ok := raw.(number); ok {
			text = value.raw
		}
		if text != "2.0" {
			return "", "", errVersion
		}
		return "swagger", "2.0", nil
	case versionShape.MatchString(root.str("openapi")):
		return "openapi", root.str("openapi"), nil
	}
	return "", "", errVersion
}

func (im *importer) media(raw any, has bool, fallback []string, pointer string) []string {
	if !has {
		return fallback
	}
	list, _ := raw.([]any)
	im.spend(len(list))
	out := []string{}
	seen := map[string]bool{}
	for _, item := range list {
		text, ok := item.(string)
		if !ok {
			continue
		}
		name := longMedia
		if len(text) <= maxMediaName {
			name = mediaType(text)
		} else if !seen[name] {
			im.note(pointer, "limit_exceeded", "A media type longer than 255 characters cannot be used.")
		}
		if seen[name] {
			continue
		}
		if len(out) >= maxMedia {
			im.note(pointer, "limit_exceeded", "At most 32 media types are read from a consumes or produces list; the rest were ignored.")
			break
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func listed(names []string, limit int) string {
	shown := names
	if len(shown) > limit {
		shown = shown[:limit]
	}
	text := strings.Join(shown, ", ")
	if len(names) > limit {
		text += ", …"
	}
	return text
}

func (im *importer) basePath() bool {
	raw, has := im.root.get("basePath")
	if !has {
		return true
	}
	text, isText := raw.(string)
	base := strings.TrimRight(text, "/")
	if isText && base == "" && strings.HasPrefix(text, "/") {
		return true
	}
	if _, _, ok := normalizePath(base); !isText || !ok || strings.ContainsAny(base, "{}") {
		im.note("/basePath", "path_not_supported", "Base path cannot be converted to the policy path format; no routes were generated.")
		return false
	}
	im.base = base
	return true
}

func Import(document []byte, opts Options) (*Result, error) {
	mode := opts.Mode
	if mode == "" {
		mode = "observe"
	}
	if mode != "observe" && mode != "enforce" {
		return nil, fmt.Errorf("invalid mode: %q", mode)
	}
	root, err := parse(document)
	if err != nil {
		return nil, err
	}
	format, version, err := detect(root)
	if err != nil {
		return nil, err
	}
	im := &importer{root: root, mode: mode, swagger: format == "swagger"}
	result := &Result{Routes: []policy.Route{}, Format: format, FormatVersion: version}
	usable := true
	if im.swagger {
		usable = im.basePath()
		consumes, has := root.get("consumes")
		im.consumes = im.media(consumes, has, nil, "/consumes")
		produces, has := root.get("produces")
		im.produces = im.media(produces, has, nil, "/produces")
	}
	if info := root.obj("info"); info != nil {
		result.Title = label(info, "title")
		result.Version = label(info, "version")
	}
	value, present := root.get("paths")
	paths, ok := value.(*object)
	if present && !ok {
		return nil, errors.New("paths field is not an object")
	}
	shapes := map[string]string{}
	ids := map[string]bool{}
	for _, route := range opts.Existing {
		ids[route.ID] = true
		if _, shape, ok := normalizePath(route.Path); ok {
			shapes[route.Method+" "+shape] = route.ID
		}
	}
	var routes []pending
	if paths != nil && usable {
		routes = im.paths(paths, shapes)
	}
	if im.exhausted() {
		return nil, errWork
	}
	sort.SliceStable(routes, func(i, j int) bool {
		if routes[i].route.Path != routes[j].route.Path {
			return routes[i].route.Path < routes[j].route.Path
		}
		return routes[i].route.Method < routes[j].route.Method
	})
	for index := range routes {
		if fixed := routes[index].fixed; fixed != "" && !ids[fixed] {
			ids[fixed] = true
			routes[index].route.ID = fixed
		}
	}
	for _, item := range routes {
		if item.route.ID == "" {
			item.route.ID = unique(ids, item.hint)
		}
		result.Routes = append(result.Routes, item.route)
	}
	result.Unsupported = sorted(im.unsupported)
	result.Conflicts = sorted(im.conflicts)
	result.Truncated = im.truncated
	return result, nil
}

func sorted(issues []Issue) []Issue {
	out := append([]Issue{}, issues...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Pointer != out[j].Pointer {
			return out[i].Pointer < out[j].Pointer
		}
		return out[i].Code < out[j].Code
	})
	return out
}

func label(info *object, key string) string {
	value, _ := info.get(key)
	text := ""
	switch typed := value.(type) {
	case string:
		text = typed
	case number:
		text = typed.raw
	}
	text = purpose(text)
	if utf8.RuneCountInString(text) > maxTitle {
		text = string([]rune(text)[:maxTitle])
	}
	return text
}

func slug(text string) string {
	out := make([]byte, 0, len(text)+8)
	previous := rune(0)
	for _, r := range text {
		switch {
		case r >= 'A' && r <= 'Z':
			if previous >= 'a' && previous <= 'z' || previous >= '0' && previous <= '9' {
				out = append(out, '-')
			}
			out = append(out, byte(unicode.ToLower(r)))
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_':
			out = append(out, byte(r))
		default:
			if len(out) > 0 && out[len(out)-1] != '-' {
				out = append(out, '-')
			}
		}
		previous = r
	}
	if len(out) > maxIDBase {
		out = out[:maxIDBase]
	}
	return strings.Trim(string(out), "-_")
}

func unique(taken map[string]bool, base string) string {
	id := base + "-v1"
	for suffix := 2; taken[id]; suffix++ {
		id = base + "-" + strconv.Itoa(suffix) + "-v1"
	}
	taken[id] = true
	return id
}

func placeholder(name string) (string, bool) {
	out := make([]byte, 0, len(name)+4)
	previous := rune(0)
	for _, r := range name {
		switch {
		case r >= 'A' && r <= 'Z':
			if previous >= 'a' && previous <= 'z' || previous >= '0' && previous <= '9' {
				out = append(out, '_')
			}
			out = append(out, byte(unicode.ToLower(r)))
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			out = append(out, byte(r))
		default:
			out = append(out, '_')
		}
		previous = r
	}
	if len(out) > 0 && (out[0] < 'a' || out[0] > 'z') {
		out = append([]byte{'p'}, out...)
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return string(out), templateName.Match(out)
}

func normalizePath(path string) (string, string, bool) {
	if path == "/" {
		return "/", "/", true
	}
	if len(path) > 512 || !strings.HasPrefix(path, "/") {
		return "", "", false
	}
	var route, shape strings.Builder
	used := map[string]bool{}
	for _, segment := range strings.Split(path[1:], "/") {
		route.WriteByte('/')
		shape.WriteByte('/')
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			name, ok := placeholder(segment[1 : len(segment)-1])
			if !ok || used[name] {
				return "", "", false
			}
			used[name] = true
			route.WriteString("{" + name + "}")
			shape.WriteString("{}")
			continue
		}
		if segment == "." || segment == ".." || !literalShape.MatchString(segment) {
			return "", "", false
		}
		route.WriteString(segment)
		shape.WriteString(segment)
	}
	if route.Len() > 512 {
		return "", "", false
	}
	return route.String(), shape.String(), true
}

func (im *importer) paths(paths *object, shapes map[string]string) []pending {
	var routes []pending
	keys := append([]string{}, paths.keys...)
	sort.Strings(keys)
	methods := append([]string{}, policy.Methods...)
	sort.Strings(methods)
	for _, key := range keys {
		if strings.HasPrefix(key, "x-") {
			continue
		}
		if im.exhausted() {
			return routes
		}
		pointer := "/paths/" + escape(key)
		resolved, at, ok := im.deref(paths.values[key], pointer)
		if !ok {
			continue
		}
		item, ok := resolved.(*object)
		if !ok {
			im.note(pointer, "malformed", "Path definition is not an object.")
			continue
		}
		full := im.base + key
		if key == "/" && im.base != "" {
			full = im.base
		}
		routePath, shape, ok := normalizePath(full)
		if !ok {
			im.note(pointer, "path_not_supported", "Path template cannot be converted to the policy path format.")
			continue
		}
		if _, has := item.get("trace"); has {
			im.note(at+"/trace", "method_not_supported", "No route is generated for the TRACE method.")
		}
		for _, method := range methods {
			lower := strings.ToLower(method)
			raw, has := item.get(lower)
			if !has {
				continue
			}
			opPointer := at + "/" + lower
			if len(routes) >= maxRoutes {
				im.note(opPointer, "limit_exceeded", "At most 2000 routes are imported; the rest of the document was not read.")
				return routes
			}
			operation, ok := raw.(*object)
			if !ok {
				im.note(opPointer, "malformed", "Operation definition is not an object.")
				continue
			}
			route, ok := im.operation(method, full, routePath, item, at, operation, opPointer)
			if !ok {
				continue
			}
			if other, taken := shapes[method+" "+shape]; taken {
				im.conflict(opPointer, "The same method and path shape is already covered by "+other+".")
				continue
			}
			shapes[method+" "+shape] = opPointer
			hint := slug(operation.str("operationId"))
			if hint == "" {
				hint = slug(lower + " " + full)
			}
			fixed := ""
			if raw, has := operation.get(idKey); has {
				text, _ := raw.(string)
				if routeID.MatchString(text) {
					fixed = text
				} else {
					im.note(opPointer+"/"+idKey, "extension_invalid", idKey+" must be a policy route identifier.")
				}
			}
			routes = append(routes, pending{route: route, hint: hint, fixed: fixed})
		}
	}
	return routes
}

func (im *importer) gather(owner *object, base string, entries []entry, lost *bool) []entry {
	raw, has := owner.get("parameters")
	if !has {
		return entries
	}
	list, ok := raw.([]any)
	if !ok {
		im.note(base+"/parameters", "malformed", "Parameter list is not an array.")
		*lost = true
		return entries
	}
	local := map[string]bool{}
	for position, value := range list {
		usage := base + "/parameters/" + strconv.Itoa(position)
		resolved, at, ok := im.deref(value, usage)
		if !ok {
			*lost = true
			continue
		}
		param, ok := resolved.(*object)
		if !ok {
			im.note(usage, "malformed", "Parameter definition is not an object.")
			*lost = true
			continue
		}
		item := entry{param: param, usage: usage, pointer: at, in: param.str("in"), name: param.str("name")}
		key := item.in + "\x00" + item.name
		if item.in == "header" {
			key = strings.ToLower(key)
		}
		if local[key] {
			im.note(usage, "duplicate_param", "The same parameter is defined twice; the second one was skipped.")
			continue
		}
		local[key] = true
		entries = append(entries, item)
	}
	return entries
}

func (im *importer) param(item entry, location string) (policy.Param, bool) {
	param := policy.Param{Name: item.name}
	if !validName(item.name) {
		im.note(item.usage, "name_not_supported", "Parameter name does not match the policy name format.")
		return param, false
	}
	schema, at := item.param, item.pointer
	if !im.swagger {
		raw, has := item.param.get("schema")
		if !has {
			im.note(item.usage, "type_not_supported", "The parameter has no schema or is defined with content.")
			return param, false
		}
		var ok bool
		schema, at, ok = im.schema(raw, item.pointer+"/schema")
		if !ok {
			return param, false
		}
	}
	kind := typeOf(schema)
	if kind == "array" {
		items, has := schema.get("items")
		if im.swagger {
			if location != "query" && location != "formData" || schema.str("collectionFormat") != "multi" || !has {
				im.note(item.usage, "array_style_not_supported", "Only query and form arrays with collectionFormat multi are supported.")
				return param, false
			}
		} else {
			style, declared := item.param.get("style")
			explode, exploded := item.param.get("explode")
			if location != "query" || declared && style != "form" || exploded && explode != true || !has {
				im.note(item.usage, "array_style_not_supported", "Only form-style, exploded query arrays are supported.")
				return param, false
			}
		}
		var ok bool
		schema, at, ok = im.schema(items, at+"/items")
		if !ok {
			return param, false
		}
		kind = typeOf(schema)
		if !isScalar(kind) {
			im.note(item.usage, "array_style_not_supported", "Array items must be scalar values.")
			return param, false
		}
		param.Multi = true
	}
	if !isScalar(kind) {
		im.note(at, "type_not_supported", "Parameter type is not supported.")
		return param, false
	}
	param.Type = kind
	im.constrain(&param, schema, at)
	param.Required = item.param.values["required"] == true
	param.Purpose = purpose(item.param.str("description"))
	if param.Purpose == "" {
		param.Purpose = purpose(schema.str("description"))
	}
	return param, true
}

func (im *importer) operation(method, key, routePath string, item *object, itemPointer string, operation *object, pointer string) (policy.Route, bool) {
	route := policy.Route{Method: method, Path: routePath, Mode: im.mode, Query: []policy.Param{}, AdditionalQuery: "reject"}
	lost := false
	entries := merge(im.gather(operation, pointer, im.gather(item, itemPointer, nil, &lost), &lost))
	names := map[string]string{}
	var order []string
	for _, segment := range strings.Split(key, "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") && len(segment) > 2 {
			name, _ := placeholder(segment[1 : len(segment)-1])
			names[segment[1:len(segment)-1]] = name
			order = append(order, name)
		}
	}
	valid := true
	seen := map[string]bool{}
	folded := map[string]bool{}
	found := map[string]policy.Param{}
	for _, item := range entries {
		if item.in != "path" {
			continue
		}
		name, ok := names[item.name]
		if !ok {
			im.note(item.usage, "path_param_mismatch", "Path parameter does not appear in the path template; the route was skipped.")
			valid = false
			continue
		}
		param, ok := im.param(item, "path")
		if !ok {
			continue
		}
		param.Name, param.Required = name, true
		found[name] = param
	}
	for _, name := range order {
		param, ok := found[name]
		if !ok {
			if valid {
				im.note(pointer, "path_param_mismatch", "Path template parameter "+name+" is not defined; the route was skipped.")
			}
			valid = false
			continue
		}
		seen[name], folded[strings.ToLower(name)] = true, true
		route.PathParams = append(route.PathParams, param)
	}
	if !valid {
		return route, false
	}
	for _, item := range entries {
		switch item.in {
		case "path", "header":
		case "query":
			param, ok := im.param(item, "query")
			switch {
			case !ok:
				lost = true
			case seen[item.name]:
				im.note(item.usage, "duplicate_param", "Query parameter has the same name as a path parameter; it was skipped.")
				lost = true
			case len(route.Query) >= maxQuery:
				im.note(item.usage, "limit_exceeded", "At most 64 query parameters are taken per route.")
				lost = true
			default:
				seen[item.name], folded[strings.ToLower(item.name)] = true, true
				route.Query = append(route.Query, param)
			}
		case "cookie":
			im.note(item.usage, "cookie_param", "Cookie parameters are not included in the policy.")
		case "body", "formData":
			if !im.swagger {
				im.note(item.usage, "param_location_not_supported", "Parameter location is not recognized.")
				lost = true
			}
		default:
			im.note(item.usage, "param_location_not_supported", "Parameter location is not recognized.")
			lost = true
		}
	}
	headers := map[string]bool{}
	for _, item := range entries {
		if item.in != "header" {
			continue
		}
		lower := strings.ToLower(item.name)
		if !headerName.MatchString(item.name) || contains(policy.ForbiddenHeaders, lower) || strings.HasPrefix(lower, "x-forwarded-") {
			im.note(item.usage, "header_not_allowed", "This header cannot be checked by policy.")
			continue
		}
		if folded[lower] || headers[lower] {
			im.note(item.usage, "duplicate_param", "Header name collides with another parameter; it was skipped.")
			continue
		}
		param, ok := im.param(item, "header")
		if !ok {
			continue
		}
		if len(route.Headers) >= maxHeaders {
			im.note(item.usage, "limit_exceeded", "At most 16 header rules are taken per route.")
			continue
		}
		headers[lower] = true
		route.Headers = append(route.Headers, param)
	}
	if raw, has := operation.get(queryKey); has {
		switch raw {
		case "allow":
			lost = true
		case "reject":
		default:
			im.note(pointer+"/"+queryKey, "extension_invalid", queryKey+" must be allow or reject.")
		}
	}
	if lost {
		route.AdditionalQuery = "allow"
	}
	if im.swagger {
		route.Body = im.swaggerBody(method, entries, operation, seen)
	} else if raw, has := operation.get("requestBody"); has {
		if method == "GET" || method == "HEAD" || method == "OPTIONS" {
			im.note(pointer+"/requestBody", "body_not_allowed", method+" request cannot carry a body; the body definition was ignored.")
		} else {
			route.Body = im.body(raw, pointer+"/requestBody", seen)
		}
	}
	if raw, has := operation.get("responses"); has {
		produces := im.produces
		if value, declared := operation.get("produces"); declared {
			produces = im.media(value, true, nil, pointer+"/produces")
		}
		route.Response = im.response(raw, pointer+"/responses", produces)
	}
	return route, true
}

func merge(entries []entry) []entry {
	out := make([]entry, 0, len(entries))
	index := map[string]int{}
	for _, item := range entries {
		key := item.in + "\x00" + item.name
		if item.in == "header" {
			key = strings.ToLower(key)
		}
		if at, exists := index[key]; exists {
			out[at] = item
			continue
		}
		index[key] = len(out)
		out = append(out, item)
	}
	return out
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func mediaType(key string) string {
	name, _, _ := strings.Cut(key, ";")
	return strings.ToLower(strings.TrimSpace(name))
}

func (im *importer) body(raw any, pointer string, taken map[string]bool) *policy.Body {
	before := im.refFailed
	im.refFailed = false
	body := im.readBody(raw, pointer, taken)
	if im.refFailed {
		body = nil
	}
	im.refFailed = before
	return body
}

func (im *importer) readBody(raw any, pointer string, taken map[string]bool) *policy.Body {
	resolved, at, ok := im.deref(raw, pointer)
	if !ok {
		return nil
	}
	request, ok := resolved.(*object)
	if !ok {
		im.note(pointer, "malformed", "Request body definition is not an object.")
		return nil
	}
	content := request.obj("content")
	chosen, kind := "", ""
	if content != nil {
		if !im.spend(2 * len(content.keys)) {
			return nil
		}
		for _, key := range content.keys {
			switch name := mediaType(key); {
			case name == "application/json" && kind != "json":
				chosen, kind = key, "json"
			case name == "application/x-www-form-urlencoded" && kind == "":
				chosen, kind = key, "form"
			}
		}
		skipped := []string{}
		for _, key := range content.keys {
			if key != chosen {
				skipped = append(skipped, key)
			}
		}
		if len(skipped) > 0 {
			im.note(at+"/content/"+escape(skipped[0]), "media_type_not_supported", "No body policy is generated for "+strconv.Itoa(len(skipped))+" content type(s): "+listed(skipped, 5)+".")
		}
	}
	if kind == "" {
		if content == nil || len(content.keys) == 0 {
			im.note(at, "media_type_not_supported", "Content type of the request body is not defined.")
		}
		return nil
	}
	mediaPointer := at + "/content/" + escape(chosen)
	holder, _ := content.values[chosen].(*object)
	value, has := holder.get("schema")
	if !has {
		im.note(mediaPointer, "body_schema_not_supported", "Body schema is not defined.")
		return nil
	}
	return im.objectBody(kind, request, at, value, mediaPointer+"/schema", holder.obj("encoding"), taken)
}

func (im *importer) objectBody(kind string, request *object, at string, value any, pointer string, encoding *object, taken map[string]bool) *policy.Body {
	schema, schemaPointer, ok := im.schema(value, pointer)
	if !ok {
		return nil
	}
	if typeOf(schema) != "object" {
		im.note(schemaPointer, "body_schema_not_supported", "Only object-shaped bodies are supported.")
		return nil
	}
	body := &policy.Body{Kind: kind, MaxBytes: policy.MaxInspectedBody, Required: request.values["required"] == true, Additional: "allow", Fields: []policy.Param{}}
	if raw, has := request.get(limitKey); has {
		value, isNumber := raw.(number)
		limit, integral := value.integer()
		switch {
		case !isNumber || !integral || limit < 1:
			im.note(at+"/"+limitKey, "extension_invalid", "x-waf-max-bytes must be an integer between 1 and 65536.")
		case limit > policy.MaxInspectedBody:
			im.note(at+"/"+limitKey, "limit_clamped", "Body limit was lowered to 65536 bytes.")
		default:
			body.MaxBytes = int(limit)
		}
	}
	if schema.values["additionalProperties"] == false {
		body.Additional = "reject"
	}
	required := map[string]bool{}
	if list, ok := schema.values["required"].([]any); ok {
		for _, item := range list {
			if name, ok := item.(string); ok {
				required[name] = true
			}
		}
	}
	properties := schema.obj("properties")
	if properties == nil {
		return body
	}
	if !im.spend(len(properties.keys)) {
		return nil
	}
	for _, name := range properties.keys {
		fieldPointer := schemaPointer + "/properties/" + escape(name)
		field, ok := im.field(properties.values[name], fieldPointer, name, kind, encoding)
		switch {
		case !ok:
		case taken[name]:
			im.note(fieldPointer, "duplicate_param", "Body field has the same name as a parameter; it was skipped.")
			ok = false
		case len(body.Fields) >= maxBodyFields:
			im.note(fieldPointer, "limit_exceeded", "At most 128 fields are taken per body.")
			ok = false
		}
		if !ok {
			body.Additional = "allow"
			continue
		}
		field.Required = required[name]
		body.Fields = append(body.Fields, field)
	}
	return body
}

func (im *importer) field(raw any, pointer, name, kind string, encoding *object) (policy.Param, bool) {
	field := policy.Param{Name: name}
	if !validName(name) {
		im.note(pointer, "name_not_supported", "Field name does not match the policy name format.")
		return field, false
	}
	schema, at, ok := im.schema(raw, pointer)
	if !ok {
		return field, false
	}
	described := schema
	shape := typeOf(schema)
	if shape == "array" && kind == "form" {
		field.Multi = true
		items, has := schema.get("items")
		if _, styled := encoding.get(name); styled || !has {
			im.note(at, "array_style_not_supported", "Form arrays are supported only with the default encoding.")
			return field, false
		}
		schema, at, ok = im.schema(items, at+"/items")
		if !ok {
			return field, false
		}
		shape = typeOf(schema)
	}
	switch {
	case shape == "object" || shape == "array":
		im.note(at, "nested_body_not_supported", "Nested body fields are not included in the policy.")
		return field, false
	case !isScalar(shape):
		im.note(at, "type_not_supported", "Field type is not supported.")
		return field, false
	}
	field.Type = shape
	im.constrain(&field, schema, at)
	field.Purpose = purpose(described.str("description"))
	return field, true
}

func (im *importer) response(raw any, pointer string, produces []string) *policy.Response {
	responses, ok := raw.(*object)
	if !ok {
		return nil
	}
	codes := []string{}
	for _, code := range responses.keys {
		if len(code) == 3 && code[0] == '2' && code[1] >= '0' && code[1] <= '9' && code[2] >= '0' && code[2] <= '9' {
			codes = append(codes, code)
		}
	}
	sort.Strings(codes)
	for _, wildcard := range []string{"2XX", "2xx"} {
		if _, has := responses.get(wildcard); has {
			codes = append(codes, wildcard)
		}
	}
	for _, code := range codes {
		resolved, at, ok := im.deref(responses.values[code], pointer+"/"+code)
		if !ok {
			return nil
		}
		reply, _ := resolved.(*object)
		if im.swagger {
			value, has := reply.get("schema")
			if !has || len(produces) > 0 && !contains(produces, jsonMedia) {
				continue
			}
			return im.fields(value, at+"/schema")
		}
		content := reply.obj("content")
		if content == nil {
			continue
		}
		if !im.spend(len(content.keys)) {
			return nil
		}
		for _, key := range content.keys {
			if mediaType(key) != "application/json" {
				continue
			}
			mediaPointer := at + "/content/" + escape(key)
			value, has := content.obj(key).get("schema")
			if !has {
				im.note(mediaPointer, "response_open_schema", "Response schema is not defined; the field list could not be derived.")
				return nil
			}
			return im.fields(value, mediaPointer+"/schema")
		}
	}
	return nil
}

func (im *importer) fields(value any, pointer string) *policy.Response {
	w := &walker{im: im, listed: map[string]bool{}, stack: map[string]bool{}}
	w.walk(value, pointer, "", 1)
	if w.failed {
		return nil
	}
	if len(w.fields) == 0 {
		im.note(pointer, "response_open_schema", "No fields are defined in the response schema.")
		return nil
	}
	return &policy.Response{Fields: w.fields}
}
