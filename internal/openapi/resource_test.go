package openapi

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

func measure(t *testing.T, document []byte) (*Result, error, time.Duration, uint64) {
	t.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	result, err := Import(document, Options{})
	elapsed := time.Since(started)
	runtime.ReadMemStats(&after)
	return result, err, elapsed, after.TotalAlloc - before.TotalAlloc
}

func bounded(t *testing.T, elapsed time.Duration, allocated uint64) {
	t.Helper()
	if elapsed > 10*time.Second {
		t.Fatalf("import took %v", elapsed)
	}
	if allocated > 512<<20 {
		t.Fatalf("import allocated %d MiB", allocated>>20)
	}
}

func count(issues []Issue, code string) int {
	total := 0
	for _, item := range issues {
		if item.Code == code {
			total++
		}
	}
	return total
}

func TestSwaggerInheritedConsumesStayBounded(t *testing.T) {
	var document strings.Builder
	document.WriteString(`{"swagger":"2.0","consumes":[`)
	for index := range 40_000 {
		if index > 0 {
			document.WriteByte(',')
		}
		fmt.Fprintf(&document, `"a/%d"`, index)
	}
	document.WriteString(`],"parameters":{"B":{"name":"b","in":"body","schema":{"type":"object"}}},"paths":{`)
	for index := range 6_000 {
		if index > 0 {
			document.WriteByte(',')
		}
		fmt.Fprintf(&document, `"/p%d":{"post":{"parameters":[{"$ref":"#/parameters/B"}]}}`, index)
	}
	document.WriteString(`}}`)
	if document.Len() > maxDocument {
		t.Fatalf("test document is %d bytes", document.Len())
	}
	result, err, elapsed, allocated := measure(t, []byte(document.String()))
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	bounded(t, elapsed, allocated)
	if len(result.Routes) != maxRoutes || len(result.Unsupported) > maxIssues || len(result.Conflicts) > maxIssues {
		t.Fatalf("result is not bounded: %d routes, %d findings, %d conflicts", len(result.Routes), len(result.Unsupported), len(result.Conflicts))
	}
	if found := issue(result.Unsupported, "limit_exceeded"); found == nil || found.Pointer != "/consumes" {
		t.Fatalf("long consumes list was not reported: %+v", result.Unsupported[:3])
	}
	if count(result.Unsupported, "media_type_not_supported") != maxIssues-1 || !result.Truncated {
		t.Fatalf("one summarised media finding per operation, capped and flagged, was expected: %d %v", count(result.Unsupported, "media_type_not_supported"), result.Truncated)
	}
	for _, item := range result.Unsupported {
		if len(item.Detail) > 300 {
			t.Fatalf("finding detail is not summarised: %d bytes", len(item.Detail))
		}
	}
}

func TestOperationConsumesAreCapped(t *testing.T) {
	types := make([]string, 50)
	for index := range types {
		types[index] = fmt.Sprintf("x/%d", index)
	}
	document := "swagger: '2.0'\npaths:\n  /a:\n    post:\n      consumes: [" + strings.Join(types, ", ") + ", application/json]\n      parameters: [{name: b, in: body, schema: {type: object}}]\n"
	result := run(t, document, Options{})
	if count(result.Unsupported, "limit_exceeded") != 1 || count(result.Unsupported, "media_type_not_supported") != 1 {
		t.Fatalf("expected one limit and one summarised media finding: %+v", result.Unsupported)
	}
	if result.Routes[0].Body != nil {
		t.Fatalf("JSON past the 32 media type limit must not be taken: %+v", result.Routes[0].Body)
	}
}

func TestFindingsAreCappedAndFlagged(t *testing.T) {
	for name, operation := range map[string]string{
		"openapi": `{"get":{"parameters":[{"name":"c","in":"cookie","schema":{"type":"string"}},{"name":"d","in":"cookie","schema":{"type":"string"}}]}}`,
		"swagger": `{"get":{"parameters":[{"name":"t","in":"query","type":"array","items":{"type":"string"}},{"name":"c","in":"cookie","type":"string"}]}}`,
	} {
		var document strings.Builder
		if name == "openapi" {
			document.WriteString(`{"openapi":"3.0.3","paths":{`)
		} else {
			document.WriteString(`{"swagger":"2.0","paths":{`)
		}
		for index := range 1_500 {
			if index > 0 {
				document.WriteByte(',')
			}
			fmt.Fprintf(&document, `"/p%d":%s`, index, operation)
		}
		document.WriteString(`}}`)
		result, err := Import([]byte(document.String()), Options{})
		if err != nil {
			t.Fatalf("%s: import failed: %v", name, err)
		}
		if len(result.Unsupported) != maxIssues || !result.Truncated || len(result.Routes) != 1_500 {
			t.Fatalf("%s: findings were not capped: %d %v %d", name, len(result.Unsupported), result.Truncated, len(result.Routes))
		}
	}
	existing := run(t, string(fixture(t)), Options{}).Routes
	small := run(t, string(fixture(t)), Options{Existing: existing})
	if small.Truncated || len(small.Conflicts) != 3 {
		t.Fatalf("a short result must not be flagged: %+v", small)
	}
}

func small(t *testing.T, result *Result) {
	t.Helper()
	for _, list := range [][]Issue{result.Unsupported, result.Conflicts} {
		for _, item := range list {
			if len(item.Pointer) > maxIssueText+3 || len(item.Detail) > maxIssueText+3 {
				t.Fatalf("finding carries a long string: %d %d", len(item.Pointer), len(item.Detail))
			}
		}
	}
}

func TestLongMediaTypeIsNotCopiedIntoFindings(t *testing.T) {
	long := strings.Repeat("a", 800_000)
	for name, consumes := range map[string]string{"document": `"consumes":["` + long + `"],`, "form": `"consumes":["` + long + `"],`} {
		var document strings.Builder
		document.WriteString(`{"swagger":"2.0",` + consumes + `"paths":{`)
		for index := range 1_800 {
			if index > 0 {
				document.WriteByte(',')
			}
			if name == "form" {
				fmt.Fprintf(&document, `"/p%d":{"post":{"parameters":[{"name":"f","in":"formData","type":"string"}]}}`, index)
			} else {
				fmt.Fprintf(&document, `"/p%d":{"post":{"parameters":[{"name":"b","in":"body","schema":{"type":"object"}}]}}`, index)
			}
		}
		document.WriteString(`}}`)
		result, err, elapsed, allocated := measure(t, []byte(document.String()))
		if err != nil {
			t.Fatalf("%s: import failed: %v", name, err)
		}
		bounded(t, elapsed, allocated)
		if allocated > 128<<20 {
			t.Fatalf("%s: import allocated %d MiB", name, allocated>>20)
		}
		small(t, result)
		if count(result.Unsupported, "media_type_not_supported") < 999 || result.Routes[0].Body != nil {
			t.Fatalf("%s: an over-long media type must count as unsupported: %+v", name, result.Routes[0])
		}
		if found := issue(result.Unsupported, "limit_exceeded"); found == nil || found.Pointer != "/consumes" {
			t.Fatalf("%s: over-long media type was not reported", name)
		}
	}
}

func TestLongKeysAndReferencesAreRefused(t *testing.T) {
	long := strings.Repeat("k", 450_000)
	for name, document := range map[string]string{
		"YAML key":  "openapi: 3.0.3\n? x-" + long + "\n: 1\npaths: {}\n",
		"JSON key":  `{"openapi":"3.0.3","x-` + long + `":1,"paths":{}}`,
		"path key":  `{"openapi":"3.0.3","paths":{"/` + long + `":{"get":{}}}}`,
		"alias key": "openapi: 3.0.3\nx-k: &k x-" + long + "\npaths:\n  *k : {}\n",
	} {
		result, err := Import([]byte(document), Options{})
		if err == nil || result != nil || !strings.Contains(err.Error(), "1 KiB") {
			t.Fatalf("%s: a key longer than 1 KiB must be refused: %v", name, err)
		}
	}
	var document strings.Builder
	document.WriteString("openapi: 3.0.3\nx-ref: &r '#/x-" + long + "'\npaths:\n")
	for index := range 1_800 {
		fmt.Fprintf(&document, "  /p%d: {$ref: *r}\n", index)
	}
	result, err, elapsed, allocated := measure(t, []byte(document.String()))
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	bounded(t, elapsed, allocated)
	if allocated > 128<<20 {
		t.Fatalf("import allocated %d MiB", allocated>>20)
	}
	small(t, result)
	if len(result.Routes) != 0 || count(result.Unsupported, "ref_unresolved") != maxIssues {
		t.Fatalf("over-long references must be refused at the usage: %d routes, %d findings", len(result.Routes), count(result.Unsupported, "ref_unresolved"))
	}
	if issue(result.Unsupported, "ref_unresolved").Pointer != "/paths/~1p0" {
		t.Fatalf("finding should point at the usage: %+v", result.Unsupported[0])
	}
}

func TestSharedContentMapsAreRefusedAsTooComplex(t *testing.T) {
	for name, shape := range map[string][2]string{
		"request body": {
			`"components":{"requestBodies":{"B":{"content":{%s}}}}`,
			`"/p%d":{"post":{"requestBody":{"$ref":"#/components/requestBodies/B"}}}`,
		},
		"response": {
			`"components":{"responses":{"R":{"description":"x","content":{%s}}}}`,
			`"/p%d":{"get":{"responses":{"200":{"$ref":"#/components/responses/R"}}}}`,
		},
	} {
		keys := make([]string, 50_000)
		for index := range keys {
			keys[index] = fmt.Sprintf(`"t/%d":{}`, index)
		}
		var document strings.Builder
		document.WriteString(`{"openapi":"3.1.0",` + fmt.Sprintf(shape[0], strings.Join(keys, ",")) + `,"paths":{`)
		for index := range 2_000 {
			if index > 0 {
				document.WriteByte(',')
			}
			fmt.Fprintf(&document, shape[1], index)
		}
		document.WriteString(`}}`)
		if document.Len() > maxDocument {
			t.Fatalf("%s: test document is %d bytes", name, document.Len())
		}
		result, err, elapsed, allocated := measure(t, []byte(document.String()))
		bounded(t, elapsed, allocated)
		if err == nil || result != nil || !strings.Contains(err.Error(), "too complex") {
			t.Fatalf("%s: expected a too complex refusal: %v", name, err)
		}
	}
}
