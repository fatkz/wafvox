package custom

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	errSyntax    = errors.New("not valid JSON")
	errDuplicate = errors.New("field is written twice")
	errDeep      = errors.New("nested structure is too deep")

	safeKey = regexp.MustCompile(`\A[A-Za-z0-9_.-]{1,64}\z`)
)

func child(pointer, key string) string {
	if !safeKey.MatchString(key) {
		return pointer
	}
	return pointer + "/" + key
}

func decodeStrict(data []byte, maxDepth int) (any, string, error) {
	if !utf8.Valid(data) {
		return nil, "", errSyntax
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, pointer, err := readValue(decoder, "", 0, maxDepth)
	if err != nil {
		return nil, pointer, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, "", errSyntax
	}
	return value, "", nil
}

func readValue(decoder *json.Decoder, pointer string, depth, maxDepth int) (any, string, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, "", errSyntax
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return token, "", nil
	}
	if delimiter != '{' && delimiter != '[' {
		return nil, "", errSyntax
	}
	if depth >= maxDepth {
		return nil, pointer, errDeep
	}
	if delimiter == '[' {
		list := []any{}
		for decoder.More() {
			value, at, err := readValue(decoder, pointer+"/"+strconv.Itoa(len(list)), depth+1, maxDepth)
			if err != nil {
				return nil, at, err
			}
			list = append(list, value)
		}
		if _, err := decoder.Token(); err != nil {
			return nil, "", errSyntax
		}
		return list, "", nil
	}
	object := map[string]any{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, "", errSyntax
		}
		key, ok := token.(string)
		if !ok {
			return nil, "", errSyntax
		}
		if _, exists := object[key]; exists {
			return nil, child(pointer, key), errDuplicate
		}
		value, at, err := readValue(decoder, child(pointer, key), depth+1, maxDepth)
		if err != nil {
			return nil, at, err
		}
		object[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, "", errSyntax
	}
	return object, "", nil
}

func lookup(value any, pointer string) (any, bool) {
	for _, token := range strings.Split(pointer, "/")[1:] {
		switch node := value.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return nil, false
			}
			value = next
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(node) || strconv.Itoa(index) != token {
				return nil, false
			}
			value = node[index]
		default:
			return nil, false
		}
	}
	return value, true
}

func marshal(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

type pair struct {
	key   string
	value any
}

type ordered []pair

func (o ordered) MarshalJSON() ([]byte, error) {
	var buffer bytes.Buffer
	buffer.WriteByte('{')
	for i, entry := range o {
		if i > 0 {
			buffer.WriteByte(',')
		}
		key, err := marshal(entry.key)
		if err != nil {
			return nil, err
		}
		value, err := marshal(entry.value)
		if err != nil {
			return nil, err
		}
		buffer.Write(key)
		buffer.WriteByte(':')
		buffer.Write(value)
	}
	buffer.WriteByte('}')
	return buffer.Bytes(), nil
}

func canonical(document ordered) ([]byte, error) {
	compact, err := marshal(document)
	if err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	if err := json.Indent(&buffer, compact, "", "  "); err != nil {
		return nil, err
	}
	buffer.WriteByte('\n')
	return buffer.Bytes(), nil
}
