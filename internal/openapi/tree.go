package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	maxDocument = 1 << 20
	maxNodes    = 200_000
	maxDepth    = 64
	maxKey      = 1024
)

var errKey = errors.New("document contains a key longer than 1 KiB")

type object struct {
	keys   []string
	values map[string]any
}

type number struct {
	raw string
}

func (n number) integer() (int64, bool) {
	if value, err := strconv.ParseInt(n.raw, 10, 64); err == nil {
		return value, true
	}
	value, err := strconv.ParseFloat(n.raw, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value != math.Trunc(value) || math.Abs(value) >= 1<<62 {
		return 0, false
	}
	return int64(value), true
}

func (o *object) get(key string) (any, bool) {
	if o == nil {
		return nil, false
	}
	value, ok := o.values[key]
	return value, ok
}

func (o *object) str(key string) string {
	value, _ := o.get(key)
	text, _ := value.(string)
	return text
}

func (o *object) obj(key string) *object {
	value, _ := o.get(key)
	child, _ := value.(*object)
	return child
}

func (o *object) set(key string, value any) bool {
	if _, exists := o.values[key]; exists {
		return false
	}
	o.keys = append(o.keys, key)
	o.values[key] = value
	return true
}

func newObject() *object {
	return &object{values: map[string]any{}}
}

type budget struct {
	nodes int
}

func (b *budget) spend(depth int) error {
	b.nodes++
	if b.nodes > maxNodes {
		return errors.New("document contains too many nodes")
	}
	if depth > maxDepth {
		return errors.New("document is nested too deeply")
	}
	return nil
}

func parse(document []byte) (*object, error) {
	if len(document) > maxDocument {
		return nil, errors.New("document exceeds the 1 MiB limit")
	}
	if !utf8.Valid(document) {
		return nil, errors.New("document is not valid UTF-8")
	}
	document = bytes.TrimSpace(bytes.TrimPrefix(document, []byte("\xef\xbb\xbf")))
	if len(document) == 0 {
		return nil, errors.New("document is empty")
	}
	var value any
	var err error
	if document[0] == '{' {
		value, err = parseJSON(document)
	} else {
		value, err = parseYAML(document)
	}
	if err != nil {
		return nil, err
	}
	root, ok := value.(*object)
	if !ok {
		return nil, errors.New("document root is not an object")
	}
	return root, nil
}

func parseJSON(document []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	b := &budget{}
	value, err := b.jsonValue(decoder, 1)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("extra data after the JSON document")
	}
	return value, nil
}

var errJSON = errors.New("JSON document could not be parsed")

func (b *budget) jsonValue(decoder *json.Decoder, depth int) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, errJSON
	}
	if err := b.spend(depth); err != nil {
		return nil, err
	}
	switch typed := token.(type) {
	case json.Delim:
		switch typed {
		case '{':
			out := newObject()
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, errJSON
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errJSON
				}
				if len(key) > maxKey {
					return nil, errKey
				}
				child, err := b.jsonValue(decoder, depth+1)
				if err != nil {
					return nil, err
				}
				if !out.set(key, child) {
					return nil, errors.New("duplicate key: " + strconv.Quote(key))
				}
			}
			if _, err := decoder.Token(); err != nil {
				return nil, errJSON
			}
			return out, nil
		case '[':
			out := []any{}
			for decoder.More() {
				child, err := b.jsonValue(decoder, depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, child)
			}
			if _, err := decoder.Token(); err != nil {
				return nil, errJSON
			}
			return out, nil
		}
		return nil, errJSON
	case json.Number:
		return number{raw: typed.String()}, nil
	case string, bool, nil:
		return typed, nil
	}
	return nil, errJSON
}

func parseYAML(document []byte) (any, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(document))
	var first, second yaml.Node
	if err := decoder.Decode(&first); err != nil {
		return nil, errors.New("YAML document could not be parsed")
	}
	if err := decoder.Decode(&second); err != io.EOF {
		return nil, errors.New("YAML stream must contain a single document")
	}
	if first.Kind != yaml.DocumentNode || len(first.Content) != 1 {
		return nil, errors.New("YAML document could not be parsed")
	}
	b := &budget{}
	return b.yamlValue(first.Content[0], 1)
}

func (b *budget) yamlValue(node *yaml.Node, depth int) (any, error) {
	if err := b.spend(depth); err != nil {
		return nil, err
	}
	switch node.Kind {
	case yaml.AliasNode:
		if node.Alias == nil {
			return nil, errors.New("YAML alias could not be resolved")
		}
		return b.yamlValue(node.Alias, depth+1)
	case yaml.MappingNode:
		out := newObject()
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Kind == yaml.AliasNode && key.Alias != nil {
				key = key.Alias
			}
			if key.Kind != yaml.ScalarNode {
				return nil, errors.New("YAML key must be a scalar value")
			}
			if key.ShortTag() == "!!merge" {
				return nil, errors.New("YAML merge key is not supported")
			}
			if len(key.Value) > maxKey {
				return nil, errKey
			}
			child, err := b.yamlValue(node.Content[index+1], depth+1)
			if err != nil {
				return nil, err
			}
			if !out.set(key.Value, child) {
				return nil, errors.New("duplicate key: " + strconv.Quote(key.Value))
			}
		}
		return out, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			child, err := b.yamlValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, child)
		}
		return out, nil
	case yaml.ScalarNode:
		return yamlScalar(node), nil
	}
	return nil, errors.New("YAML document could not be parsed")
}

func yamlScalar(node *yaml.Node) any {
	switch node.ShortTag() {
	case "!!null":
		return nil
	case "!!bool":
		var value bool
		if node.Decode(&value) == nil {
			return value
		}
	case "!!int":
		var value int64
		if node.Decode(&value) == nil {
			return number{raw: strconv.FormatInt(value, 10)}
		}
		var wide float64
		if node.Decode(&wide) == nil {
			return number{raw: strconv.FormatFloat(wide, 'g', -1, 64)}
		}
	case "!!float":
		if _, err := strconv.ParseFloat(node.Value, 64); err == nil {
			return number{raw: node.Value}
		}
		var value float64
		if node.Decode(&value) == nil {
			return number{raw: strconv.FormatFloat(value, 'g', -1, 64)}
		}
	}
	return node.Value
}

func escape(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
}

func lookup(root *object, reference string) (any, string, bool) {
	var current any = root
	pointer := ""
	for _, raw := range strings.Split(strings.TrimPrefix(reference, "#/"), "/") {
		token, err := url.PathUnescape(raw)
		if err != nil {
			return nil, "", false
		}
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch typed := current.(type) {
		case *object:
			child, ok := typed.values[token]
			if !ok {
				return nil, "", false
			}
			current = child
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(typed) || strconv.Itoa(index) != token {
				return nil, "", false
			}
			current = typed[index]
		default:
			return nil, "", false
		}
		pointer += "/" + escape(token)
	}
	return current, pointer, true
}
