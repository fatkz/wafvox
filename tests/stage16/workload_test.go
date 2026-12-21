package stage16

import (
	"bytes"
	"encoding/json"
	"image"
	_ "image/png"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"wafcore/cmd/loadgen/gen"
	"wafcore/internal/engine"
	"wafcore/internal/starter"
)

var (
	starterOnce sync.Once
	starterSnap *engine.Snapshot
	starterErr  error
)

func starterEngine(t testing.TB) *engine.Snapshot {
	t.Helper()
	starterOnce.Do(func() {
		bundle, err := starter.Bundle()
		if err != nil {
			starterErr = err
			return
		}
		starterSnap, starterErr = engine.Compile(bundle)
	})
	if starterErr != nil {
		t.Fatal(starterErr)
	}
	return starterSnap
}

func decide(t testing.TB, item gen.Item) engine.Decision {
	t.Helper()
	snap := starterEngine(t)
	path, query, _ := strings.Cut(item.Path, "?")
	req := &engine.Request{
		ID: "req_01KCA0010025", Host: "shop.example.com", Method: item.Method, RawPath: path, RawQuery: query, Proto: "HTTP/1.1",
		RemoteAddr: "192.0.2.25", RemotePort: 44321, Header: http.Header{"User-Agent": {"wafvox-loadgen"}, "Accept": {"application/json"}},
	}
	if item.ContentType != "" {
		req.Header.Set("Content-Type", item.ContentType)
	}
	req.HasBody = len(item.Body) > 0
	if plan := snap.Plan(item.Method, path); plan.Read && req.HasBody {
		if len(item.Body) > plan.Limit {
			req.BodyState = engine.BodyTooLarge
		} else {
			req.Body, req.BodyState = item.Body, engine.BodyComplete
		}
	}
	return snap.Decide(req)
}

func source(t *testing.T, w gen.Workload) gen.Source {
	t.Helper()
	out, err := w.Source()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func accepts(item gen.Item, status int) bool {
	for _, want := range item.Expect {
		if want == status {
			return true
		}
	}
	return false
}

func TestSearchWorkloadStaysUnderOneKibibyteAndVaries(t *testing.T) {
	src := source(t, gen.Workload{Class: "search", Seed: 7})
	unique := map[string]bool{}
	for i := range 5000 {
		item := src.Item(i)
		if item.Kind != gen.KindNormal || item.Class != "search" || item.Method != http.MethodGet || !strings.HasPrefix(item.Path, "/search?q=") || len(item.Body) != 0 {
			t.Fatalf("unexpected search item: %+v", item)
		}
		if len(item.Method)+1+len(item.Path) > 1024 {
			t.Fatalf("search request line above 1 KiB: %d", len(item.Path))
		}
		if len(item.Expect) != 1 || item.Expect[0] != 200 {
			t.Fatalf("normal search must expect 200: %v", item.Expect)
		}
		unique[item.Path] = true
	}
	if len(unique) < 4900 {
		t.Fatalf("only %d distinct searches in 5000", len(unique))
	}
	again := source(t, gen.Workload{Class: "search", Seed: 7})
	other := source(t, gen.Workload{Class: "search", Seed: 8})
	if again.Item(41).Path != src.Item(41).Path || other.Item(41).Path == src.Item(41).Path {
		t.Fatal("generation must be repeatable and depend on the seed")
	}
}

func TestJSONWorkloadSizesFollowTheProfile(t *testing.T) {
	src := source(t, gen.Workload{Class: "json", Seed: 7, BodyBytes: [2]int{1024, 4096}})
	low, high := 1<<30, 0
	for i := range 2000 {
		item := src.Item(i)
		if item.Method != http.MethodPost || item.Path != "/orders" || item.ContentType != "application/json" || item.Expect[0] != 201 {
			t.Fatalf("unexpected order item: %+v", item)
		}
		var order map[string]any
		if err := json.Unmarshal(item.Body, &order); err != nil {
			t.Fatalf("order body is not JSON: %v", err)
		}
		low, high = min(low, len(item.Body)), max(high, len(item.Body))
	}
	if low < 1024 || high > 4096 || high < 4000 || low > 1200 {
		t.Fatalf("order bodies span %d to %d bytes, expected 1024 to 4096", low, high)
	}
	refusals := source(t, gen.Workload{Class: "json", Seed: 7, Mix: map[string]float64{"validation": 1}, BodyBytes: [2]int{1024, 4096}, OversizeBytes: [2]int{4097, 16384}})
	oversize, biggest := 0, 0
	for i := range 2000 {
		item := refusals.Item(i)
		if item.Kind != gen.KindValidation {
			t.Fatalf("kind %q in a validation mix", item.Kind)
		}
		if accepts(item, 413) {
			oversize++
			if len(item.Body) < 4097 || len(item.Body) > 16384 {
				t.Fatalf("oversize body of %d bytes", len(item.Body))
			}
			biggest = max(biggest, len(item.Body))
		}
	}
	if oversize < 200 || biggest < 12000 {
		t.Fatalf("oversize refusals %d, largest %d bytes", oversize, biggest)
	}
}

func TestMixSharesAndLabels(t *testing.T) {
	src := source(t, gen.Workload{Class: "search", Seed: 11, Mix: map[string]float64{"normal": 0.7, "validation": 0.2, "security": 0.1}})
	counts := map[string]int{}
	for i := range 10000 {
		item := src.Item(i)
		counts[item.Kind]++
		switch item.Kind {
		case gen.KindNormal:
			if !accepts(item, 200) {
				t.Fatalf("normal item expects %v", item.Expect)
			}
		case gen.KindValidation:
			if !accepts(item, 400) {
				t.Fatalf("validation item expects %v", item.Expect)
			}
		case gen.KindSecurity:
			if !accepts(item, 403) || accepts(item, 200) {
				t.Fatalf("security item expects %v", item.Expect)
			}
		default:
			t.Fatalf("unknown kind %q", item.Kind)
		}
	}
	if counts[gen.KindNormal] < 6800 || counts[gen.KindNormal] > 7200 || counts[gen.KindValidation] < 1850 || counts[gen.KindValidation] > 2150 || counts[gen.KindSecurity] < 900 || counts[gen.KindSecurity] > 1100 {
		t.Fatalf("mix shares: %v", counts)
	}
}

func TestWorkloadRejectsUnknownSettings(t *testing.T) {
	for name, w := range map[string]gen.Workload{
		"class":         {Class: "download"},
		"kind":          {Class: "search", Mix: map[string]float64{"chaos": 1}},
		"share":         {Class: "search", Mix: map[string]float64{"normal": 0.5}},
		"negative":      {Class: "search", Mix: map[string]float64{"normal": 1.5, "security": -0.5}},
		"body":          {Class: "json", BodyBytes: [2]int{4096, 1024}},
		"oversize":      {Class: "json", Mix: map[string]float64{"validation": 1}, BodyBytes: [2]int{1024, 4096}, OversizeBytes: [2]int{100, 200}},
		"response":      {Class: "response", Mix: map[string]float64{"security": 1}},
		"upload":        {Class: "upload", Mix: map[string]float64{"security": 1}},
		"mixed-empty":   {Class: "mixed"},
		"mixed-unknown": {Class: "mixed", Parts: []gen.Part{{Class: "download", Weight: 1}}},
	} {
		if _, err := w.Source(); err == nil {
			t.Errorf("%s: invalid workload was accepted", name)
		}
	}
}

func TestMixedWorkloadCoversReadsAndWrites(t *testing.T) {
	src := source(t, gen.Workload{Class: "mixed", Seed: 5, Mix: map[string]float64{"normal": 0.8, "validation": 0.1, "security": 0.1}, BodyBytes: [2]int{1024, 4096}, OversizeBytes: [2]int{4097, 16384}, Parts: []gen.Part{{Class: "search", Weight: 0.6}, {Class: "json", Weight: 0.3}, {Class: "response", Weight: 0.1}}})
	classes, methods := map[string]int{}, map[string]int{}
	for i := range 5000 {
		item := src.Item(i)
		classes[item.Class]++
		methods[item.Method]++
		if item.Class == "response" && item.Kind != gen.KindNormal {
			t.Fatalf("the response class has no refusal form: %+v", item)
		}
	}
	if classes["search"] < 2800 || classes["json"] < 1300 || classes["response"] < 400 || methods["POST"] < 1300 || methods["GET"] < 3200 {
		t.Fatalf("classes %v, methods %v", classes, methods)
	}
}

func TestUploadWorkloadBuildsRealPictures(t *testing.T) {
	src := source(t, gen.Workload{Class: "upload", Seed: 3, Mix: map[string]float64{"normal": 0.5, "validation": 0.5}})
	digests := map[string]bool{}
	normal, broken := 0, 0
	for i := range 60 {
		item := src.Item(i)
		if item.Method != http.MethodPost || item.Path != "/images" {
			t.Fatalf("unexpected upload item: %s %s", item.Method, item.Path)
		}
		kind, params, err := mime.ParseMediaType(item.ContentType)
		if err != nil || kind != "multipart/form-data" {
			t.Fatalf("content type %q", item.ContentType)
		}
		if item.Kind == gen.KindValidation {
			broken++
			if !accepts(item, 400) || accepts(item, 201) {
				t.Fatalf("broken upload expects %v", item.Expect)
			}
			continue
		}
		normal++
		form, err := multipart.NewReader(bytes.NewReader(item.Body), params["boundary"]).ReadForm(1 << 20)
		if err != nil {
			t.Fatalf("multipart body: %v", err)
		}
		files := form.File["image"]
		if len(files) != 1 || len(form.Value["title"]) != 1 || !accepts(item, 201) {
			t.Fatalf("upload fields: %d files, titles %v, expect %v", len(files), form.Value["title"], item.Expect)
		}
		file, err := files[0].Open()
		if err != nil {
			t.Fatal(err)
		}
		config, format, err := image.DecodeConfig(file)
		file.Close()
		if err != nil || format != "png" || config.Width < 16 || config.Height < 16 {
			t.Fatalf("picture: %v %s %+v", err, format, config)
		}
		digests[string(item.Body)] = true
	}
	if normal < 15 || broken < 15 || len(digests) < normal-1 {
		t.Fatalf("normal %d, broken %d, distinct pictures %d", normal, broken, len(digests))
	}
}

func TestWorkloadLabelsMatchTheStarterPolicy(t *testing.T) {
	sizes := gen.Workload{BodyBytes: [2]int{1024, 4096}, OversizeBytes: [2]int{4097, 16384}}
	for _, class := range []string{"search", "json"} {
		for _, kind := range []string{gen.KindNormal, gen.KindValidation, gen.KindSecurity} {
			w := sizes
			w.Class, w.Seed, w.Mix = class, 20261218, map[string]float64{kind: 1}
			src := source(t, w)
			wrong := 0
			for i := range 1500 {
				item := src.Item(i)
				d := decide(t, item)
				switch kind {
				case gen.KindNormal:
					if d.Action != engine.ActionAllow {
						wrong++
						t.Errorf("%s normal item %d was refused (%s %s %s): %s %s", class, i, d.Origin, d.ReasonCode, d.RuleID, item.Path, item.Body)
					}
				case gen.KindValidation:
					if d.Action != engine.ActionBlock || d.Origin != engine.OriginValidation || !accepts(item, d.ClientStatus) {
						wrong++
						t.Errorf("%s validation item %d: action %s origin %s status %d, expected %v: %s %.120s", class, i, d.Action, d.Origin, d.ClientStatus, item.Expect, item.Path, item.Body)
					}
				case gen.KindSecurity:
					if d.Action != engine.ActionBlock || d.Origin != engine.OriginSecurity || !accepts(item, d.ClientStatus) {
						wrong++
						t.Errorf("%s security item %d: action %s origin %s status %d, expected %v: %s %.120s", class, i, d.Action, d.Origin, d.ClientStatus, item.Expect, item.Path, item.Body)
					}
				}
				if wrong > 5 {
					t.Fatalf("too many label mismatches for %s %s", class, kind)
				}
			}
		}
	}
	account := source(t, gen.Workload{Class: "response", Seed: 1})
	if d := decide(t, account.Item(0)); d.Action != engine.ActionAllow || d.RouteID != "account-v1" {
		t.Fatalf("the response class request is not allowed on the account route: %+v", d)
	}
}

func TestSearchValuesKeepTheirMeaning(t *testing.T) {
	src := source(t, gen.Workload{Class: "search", Seed: 9})
	for i := range 500 {
		item := src.Item(i)
		_, raw, _ := strings.Cut(item.Path, "?")
		values, err := url.ParseQuery(raw)
		if err != nil || len(values["q"]) != 1 || values.Get("q") == "" || len([]rune(values.Get("q"))) > 100 {
			t.Fatalf("search query %q: %v", raw, err)
		}
	}
}
