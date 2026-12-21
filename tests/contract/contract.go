package contract

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/kaptinlin/jsonschema"
	"go.yaml.in/yaml/v3"
)

type Operation struct {
	ID        string
	Method    string
	Path      string
	Tag       string
	Request   string
	Responses map[string]string
	Examples  map[string]map[string]json.RawMessage
}

type Doc struct {
	Operations []Operation
	defs       []byte
	mu         sync.Mutex
	compiled   map[string]*jsonschema.Schema
}

var (
	once   sync.Once
	shared *Doc
	failed error
)

func root() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func ref(node any) string {
	object, _ := node.(map[string]any)
	schema, _ := object["schema"].(map[string]any)
	target, _ := schema["$ref"].(string)
	return strings.TrimPrefix(target, "#/components/schemas/")
}

func examples(node any) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	object, _ := node.(map[string]any)
	items, _ := object["examples"].(map[string]any)
	for name, item := range items {
		entry, _ := item.(map[string]any)
		if data, err := json.Marshal(entry["value"]); err == nil {
			out[name] = data
		}
	}
	return out
}

func load() (*Doc, error) {
	data, err := os.ReadFile(filepath.Join(root(), "api", "decision-v1.yaml"))
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	components, _ := raw["components"].(map[string]any)
	schemas, err := json.Marshal(components["schemas"])
	if err != nil {
		return nil, err
	}
	doc := &Doc{defs: []byte(strings.ReplaceAll(string(schemas), "#/components/schemas/", "#/$defs/")), compiled: map[string]*jsonschema.Schema{}}
	responses, _ := components["responses"].(map[string]any)
	paths, _ := raw["paths"].(map[string]any)
	for path, item := range paths {
		methods, _ := item.(map[string]any)
		for method, body := range methods {
			def, _ := body.(map[string]any)
			op := Operation{Method: strings.ToUpper(method), Path: path, Responses: map[string]string{}, Examples: map[string]map[string]json.RawMessage{}}
			op.ID, _ = def["operationId"].(string)
			if tags, _ := def["tags"].([]any); len(tags) > 0 {
				op.Tag, _ = tags[0].(string)
			}
			if request, ok := def["requestBody"].(map[string]any); ok {
				content, _ := request["content"].(map[string]any)
				op.Request = ref(content["application/json"])
				op.Examples["request"] = examples(content["application/json"])
			}
			answers, _ := def["responses"].(map[string]any)
			for status, answer := range answers {
				entry, _ := answer.(map[string]any)
				if target, ok := entry["$ref"].(string); ok {
					entry, _ = responses[strings.TrimPrefix(target, "#/components/responses/")].(map[string]any)
				}
				content, _ := entry["content"].(map[string]any)
				op.Responses[status] = ref(content["application/json"])
				if found := examples(content["application/json"]); len(found) > 0 {
					op.Examples[status] = found
				}
			}
			doc.Operations = append(doc.Operations, op)
		}
	}
	sort.Slice(doc.Operations, func(i, j int) bool { return doc.Operations[i].ID < doc.Operations[j].ID })
	return doc, nil
}

func Load(t testing.TB) *Doc {
	t.Helper()
	once.Do(func() { shared, failed = load() })
	if failed != nil {
		t.Fatalf("could not read the contract file: %v", failed)
	}
	return shared
}

func (d *Doc) Operation(t testing.TB, id string) Operation {
	t.Helper()
	for _, op := range d.Operations {
		if op.ID == id {
			return op
		}
	}
	t.Fatalf("operation missing from the contract: %s", id)
	return Operation{}
}

func (d *Doc) schema(name string) (*jsonschema.Schema, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if found := d.compiled[name]; found != nil {
		return found, nil
	}
	compiler := jsonschema.NewCompiler()
	compiler.SetAssertFormat(true)
	source := fmt.Sprintf(`{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://contract.invalid/%s.json","$ref":"#/$defs/%s","$defs":%s}`, name, name, d.defs)
	schema, err := compiler.Compile([]byte(source))
	if err != nil {
		return nil, err
	}
	d.compiled[name] = schema
	return schema, nil
}

func (d *Doc) Check(name string, data []byte) error {
	schema, err := d.schema(name)
	if err != nil {
		return fmt.Errorf("schema did not compile: %w", err)
	}
	var instance any
	if err := json.Unmarshal(data, &instance); err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	result := schema.Validate(instance)
	if result.IsValid() {
		return nil
	}
	list, _ := json.Marshal(result.ToList())
	if len(list) > 900 {
		list = list[:900]
	}
	return fmt.Errorf("does not match schema %s: %s", name, list)
}

func (d *Doc) Validate(t testing.TB, name string, data []byte) {
	t.Helper()
	if err := d.Check(name, data); err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
}
