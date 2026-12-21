package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"wafcore/internal/policy"
)

const exportVersion = "3.1.0"

type Meta struct {
	Title    string
	Version  string
	Site     string
	Source   string
	Revision int64
	Label    string
	Format   string
}

func pairs(items ...any) *object {
	out := newObject()
	for index := 0; index+1 < len(items); index += 2 {
		out.set(items[index].(string), items[index+1])
	}
	return out
}

func Export(routes []policy.Route, meta Meta) ([]byte, error) {
	format := meta.Format
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "yaml" {
		return nil, errors.New("export format must be json or yaml")
	}
	title, version := meta.Title, meta.Version
	if title == "" {
		title = "Endpoint policy"
	}
	if version == "" {
		version = "draft"
	}
	root := pairs("openapi", exportVersion, "info", pairs("title", title, "version", version))
	if meta.Site != "" {
		root.set("servers", []any{pairs("url", "https://"+meta.Site)})
	}
	source := pairs("kind", meta.Source)
	if meta.Label != "" {
		source.set("version", meta.Label)
	}
	if meta.Source == "draft" {
		source.set("revision", meta.Revision)
	}
	root.set("x-wafvox-source", source)
	paths := newObject()
	skipped := []any{}
	for _, route := range routes {
		item := paths.obj(route.Path)
		if item == nil {
			item = newObject()
			paths.set(route.Path, item)
		}
		if !item.set(strings.ToLower(route.Method), operationOf(route)) {
			skipped = append(skipped, route.ID)
		}
	}
	root.set("paths", paths)
	if len(skipped) > 0 {
		root.set("x-wafvox-skipped", skipped)
	}
	if format == "yaml" {
		return yaml.Marshal(yamlNode(root))
	}
	var out bytes.Buffer
	writeValue(&out, root, 0)
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func operationOf(route policy.Route) *object {
	op := pairs("operationId", route.ID)
	if route.Description != "" {
		op.set("summary", route.Description)
	}
	op.set(idKey, route.ID)
	op.set(modeKey, route.Mode)
	op.set(queryKey, route.AdditionalQuery)
	parameters := []any{}
	for _, group := range []struct {
		in     string
		params []policy.Param
	}{{"path", route.PathParams}, {"query", route.Query}, {"header", route.Headers}} {
		for _, param := range group.params {
			parameters = append(parameters, parameterOf(param, group.in))
		}
	}
	if len(parameters) > 0 {
		op.set("parameters", parameters)
	}
	if route.Body != nil {
		op.set("requestBody", bodyOf(route.Body))
	}
	op.set("responses", responsesOf(route.Response))
	return op
}

func parameterOf(param policy.Param, in string) *object {
	out := pairs("name", param.Name, "in", in)
	if param.Required || in == "path" {
		out.set("required", true)
	}
	if param.Purpose != "" {
		out.set("description", param.Purpose)
	}
	if param.Multi {
		out.set("style", "form")
		out.set("explode", true)
		out.set("schema", pairs("type", "array", "items", scalarOf(param)))
		return out
	}
	out.set("schema", scalarOf(param))
	return out
}

func scalarOf(param policy.Param) *object {
	out := pairs("type", param.Type)
	if param.MinLength != nil {
		out.set("minLength", int64(*param.MinLength))
	}
	if param.MaxLength != nil {
		out.set("maxLength", int64(*param.MaxLength))
	}
	if param.Pattern != "" {
		out.set("pattern", patternOf(param.Pattern))
	}
	if param.Minimum != nil {
		out.set("minimum", *param.Minimum)
	}
	if param.Maximum != nil {
		out.set("maximum", *param.Maximum)
	}
	if len(param.Enum) > 0 {
		values := make([]any, 0, len(param.Enum))
		for _, value := range param.Enum {
			values = append(values, enumValue(param.Type, value))
		}
		out.set("enum", values)
	}
	if len(param.Deny) > 0 {
		classes := make([]any, 0, len(param.Deny))
		for _, class := range param.Deny {
			classes = append(classes, class)
		}
		out.set(denyKey, classes)
	}
	return out
}

func enumValue(kind, value string) any {
	switch kind {
	case "integer":
		if _, err := strconv.ParseInt(value, 10, 64); err == nil {
			return number{raw: value}
		}
	case "number":
		if _, err := strconv.ParseFloat(value, 64); err == nil && json.Valid([]byte(value)) {
			return number{raw: value}
		}
	}
	return value
}

func patternOf(pattern string) string {
	if converted, ok := convertPattern("^" + pattern + "$"); ok && converted == pattern {
		return "^" + pattern + "$"
	}
	return "^(?:" + pattern + ")$"
}

func bodyOf(body *policy.Body) *object {
	media := jsonMedia
	switch body.Kind {
	case "form":
		media = formMedia
	case policy.BodyMultipart:
		media = "multipart/form-data"
	}
	schema := pairs("type", "object")
	properties := newObject()
	required := []any{}
	for _, field := range body.Fields {
		var value *object
		if field.Multi {
			value = pairs("type", "array", "items", scalarOf(field))
		} else {
			value = scalarOf(field)
		}
		if field.Purpose != "" {
			value.set("description", field.Purpose)
		}
		properties.set(field.Name, value)
		if field.Required {
			required = append(required, field.Name)
		}
	}
	if len(properties.keys) > 0 {
		schema.set("properties", properties)
	}
	if len(required) > 0 {
		schema.set("required", required)
	}
	if body.Additional == "reject" {
		schema.set("additionalProperties", false)
	}
	return pairs("required", body.Required, limitKey, int64(body.MaxBytes), "content", pairs(media, pairs("schema", schema)))
}

func responsesOf(response *policy.Response) *object {
	if response == nil || len(response.Fields) == 0 {
		return pairs("default", pairs("description", "The response is not described by the endpoint policy."))
	}
	code := "200"
	for _, status := range response.Statuses {
		if status >= 200 && status < 300 {
			code = strconv.Itoa(status)
			break
		}
	}
	schema := pairs("type", "object", "properties", newObject())
	for _, field := range response.Fields {
		current := schema
		segments := strings.Split(field, ".")
		for index, segment := range segments {
			properties := current.obj("properties")
			if properties == nil {
				break
			}
			name, array := strings.CutSuffix(segment, "[]")
			last := index == len(segments)-1
			child := properties.obj(name)
			if child == nil {
				switch {
				case array && last:
					child = pairs("type", "array", "items", leaf())
				case array:
					child = pairs("type", "array", "items", pairs("type", "object", "properties", newObject()))
				case last:
					child = leaf()
				default:
					child = pairs("type", "object", "properties", newObject())
				}
				properties.set(name, child)
			}
			current = child
			if array {
				current = child.obj("items")
			}
			if current == nil {
				break
			}
		}
	}
	return pairs(code, pairs("description", "Response fields allowed by the endpoint policy.", "content", pairs(jsonMedia, pairs("schema", schema))))
}

func leaf() *object {
	return pairs("type", []any{"string", "number", "integer", "boolean"})
}

func writeValue(out *bytes.Buffer, value any, depth int) {
	indent := func(level int) {
		out.WriteByte('\n')
		for range level {
			out.WriteString("  ")
		}
	}
	switch typed := value.(type) {
	case *object:
		if len(typed.keys) == 0 {
			out.WriteString("{}")
			return
		}
		out.WriteByte('{')
		for index, key := range typed.keys {
			if index > 0 {
				out.WriteByte(',')
			}
			indent(depth + 1)
			writeString(out, key)
			out.WriteString(": ")
			writeValue(out, typed.values[key], depth+1)
		}
		indent(depth)
		out.WriteByte('}')
	case []any:
		if len(typed) == 0 {
			out.WriteString("[]")
			return
		}
		out.WriteByte('[')
		for index, item := range typed {
			if index > 0 {
				out.WriteByte(',')
			}
			indent(depth + 1)
			writeValue(out, item, depth+1)
		}
		indent(depth)
		out.WriteByte(']')
	case string:
		writeString(out, typed)
	case bool:
		out.WriteString(strconv.FormatBool(typed))
	case int64:
		out.WriteString(strconv.FormatInt(typed, 10))
	case number:
		out.WriteString(typed.raw)
	default:
		out.WriteString("null")
	}
}

func writeString(out *bytes.Buffer, text string) {
	encoded, _ := json.Marshal(text)
	out.Write(encoded)
}

func yamlNode(value any) *yaml.Node {
	switch typed := value.(type) {
	case *object:
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, key := range typed.keys {
			node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, yamlNode(typed.values[key]))
		}
		return node
	case []any:
		node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, item := range typed {
			node.Content = append(node.Content, yamlNode(item))
		}
		return node
	case string:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: typed}
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(typed)}
	case int64:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.FormatInt(typed, 10)}
	case number:
		tag := "!!float"
		if _, err := strconv.ParseInt(typed.raw, 10, 64); err == nil {
			tag = "!!int"
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: typed.raw}
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
}
