package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/engine"
	"wafcore/internal/policy"
	"wafcore/internal/sampler"
	"wafcore/internal/starter"
)

type sampleSink struct {
	mu      sync.Mutex
	batches [][]aisample.Sample
	reply   aisample.Sampling
}

func (s *sampleSink) send(ctx context.Context, batch []aisample.Sample) (aisample.Sampling, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches = append(s.batches, append([]aisample.Sample(nil), batch...))
	return s.reply, nil
}

func (s *sampleSink) all() []aisample.Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []aisample.Sample
	for _, batch := range s.batches {
		out = append(out, batch...)
	}
	return out
}

type reviewWorld struct {
	*Gateway
	origin  *origin
	sink    *sampleSink
	sampler *sampler.Sampler
}

func reviewGateway(t *testing.T, limits aisample.Sampling) *reviewWorld {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	short, long := 40, 400
	bundle.Routes = append(bundle.Routes, policy.Route{
		ID: "notes-v1", Method: "POST", Path: "/teams/{team}/notes", Mode: "enforce", AdditionalQuery: "reject",
		PathParams: []policy.Param{{Name: "team", Type: "string", Required: true, MaxLength: &short}},
		Query:      []policy.Param{{Name: "topic", Type: "string", MaxLength: &short, Purpose: "Short topic label chosen by the author", Review: true}},
		Body: &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{
			{Name: "text", Type: "string", Required: true, MaxLength: &long, Purpose: "Free text note shown to team members", Review: true},
			{Name: "reference", Type: "string", MaxLength: &short},
		}},
	})
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	masker, err := ai.NewMasker(ai.MaskConfig{AllowedFields: snap.ReviewFields(), MaxRunes: aisample.MaxExcerptRunes})
	if err != nil {
		t.Fatal(err)
	}
	w := &reviewWorld{sink: &sampleSink{reply: limits}}
	w.sampler, err = sampler.New(sampler.Config{Masker: masker, Send: w.sink.send, Interval: 5 * time.Millisecond, Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	w.sampler.Configure(limits)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.sampler.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	w.origin = newOrigin(t, nil)
	target, err := url.Parse(w.origin.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	w.Gateway, err = New(Options{Target: target, Transport: w.origin.server.Client().Transport, RecordCapacity: 64, Sampler: w.sampler})
	if err != nil {
		t.Fatal(err)
	}
	w.Swap(snap)
	return w
}

func (w *reviewWorld) note(path, body string) int {
	rec := send(w.Gateway, "POST", path, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json")
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
	})
	return rec.Code
}

func (w *reviewWorld) await(t *testing.T, n int) []aisample.Sample {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got := w.sink.all(); len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("want %d samples, got %d (%+v)", n, len(w.sink.all()), w.sampler.Stats())
	return nil
}

func everything() aisample.Sampling {
	return aisample.Sampling{Enabled: true, RandomPerMillion: 1_000_000, UncertainPerMillion: 1_000_000, PerMinute: aisample.MaxPerMinute, Queue: 256}
}

func TestSamplingIsOffByDefaultAndNothingIsOffered(t *testing.T) {
	w := reviewGateway(t, aisample.Sampling{})
	for i := 0; i < 20; i++ {
		if code := w.note("/teams/blue/notes?topic=standup", `{"text":"meet at nine"}`); code != http.StatusOK {
			t.Fatalf("request %d: status %d", i, code)
		}
	}
	time.Sleep(30 * time.Millisecond)
	if stats := w.sampler.Stats(); stats != (sampler.Stats{}) || len(w.sink.all()) != 0 {
		t.Fatalf("sampling is off, yet something moved: %+v, %d sent", stats, len(w.sink.all()))
	}
}

func TestAllowedRequestIsSampledWithABoundedView(t *testing.T) {
	w := reviewGateway(t, everything())
	hidden := "REF-" + strings.Repeat("7", 9)
	if code := w.note("/teams/blue/notes", `{"text":"meet at nine near the harbour","reference":"`+hidden+`"}`); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	sample := w.await(t, 1)[0]
	if err := sample.Validate(); err != nil {
		t.Fatalf("the sample does not satisfy the wire contract: %v", err)
	}
	if sample.Trigger != aisample.TriggerRandom || sample.RouteID != "notes-v1" || sample.Outline.Method != "POST" || sample.Outline.Route != "/teams/{team}/notes" {
		t.Fatalf("outline wrong: %+v", sample)
	}
	if sample.Field.Name != "text" || sample.Field.Location != "body" || sample.Excerpt != "meet at nine near the harbour" {
		t.Fatalf("reviewed field wrong: %+v excerpt %q", sample.Field, sample.Excerpt)
	}
	encoded, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{hidden, "blue", "192.0.2.25", "shop.example.com"} {
		if strings.Contains(string(encoded), private) {
			t.Fatalf("%q left the gateway inside a sample: %s", private, encoded)
		}
	}
	sizes := map[string]int{}
	for _, shape := range sample.Outline.Params {
		sizes[shape.Location+"."+shape.Name] = shape.Length
	}
	if sizes["body.reference"] != len(hidden) || sizes["path.team"] != 4 || sizes["body.text"] != len("meet at nine near the harbour") {
		t.Fatalf("outline sizes wrong: %v", sizes)
	}
}

func TestValidationRefusalOnAnOfferedFieldIsSampledAsUncertain(t *testing.T) {
	w := reviewGateway(t, everything())
	topic := strings.Repeat("t", 55)
	if code := w.note("/teams/blue/notes?topic="+topic, `{"text":"fine"}`); code != http.StatusBadRequest {
		t.Fatalf("status %d", code)
	}
	sample := w.await(t, 1)[0]
	if sample.Trigger != aisample.TriggerUncertain || sample.Field.Name != "topic" || sample.Field.Location != "query" || sample.Excerpt != topic {
		t.Fatalf("want the refused topic under review, got %+v excerpt %q", sample, sample.Excerpt)
	}
	if sample.Outline.Action != "block" || sample.Outline.Reason == "" {
		t.Fatalf("the deterministic verdict is missing: %+v", sample.Outline)
	}
}

func TestSecurityBlocksUnknownRoutesAndUnofferedFieldsAreNeverSampled(t *testing.T) {
	w := reviewGateway(t, everything())
	if code := w.note("/teams/blue/notes", `{"text":"<script>alert(1)</script>"}`); code != http.StatusForbidden {
		t.Fatalf("security probe: status %d", code)
	}
	if code := send(w.Gateway, "GET", "/nowhere", nil).Code; code != http.StatusForbidden {
		t.Fatalf("unknown route: status %d", code)
	}
	if code := w.note("/teams/blue/notes", `{"text":"fine","reference":"`+strings.Repeat("r", 60)+`"}`); code != http.StatusBadRequest {
		t.Fatalf("unoffered field: status %d", code)
	}
	if code := send(w.Gateway, "GET", "/search?q=pen&page=3", func(r *http.Request) { r.Header.Set("X-Probe", "1") }).Code; code != http.StatusOK {
		t.Fatalf("plain search: status %d", code)
	}
	sampled := w.await(t, 1)
	if len(sampled) != 1 || sampled[0].RouteID != "search-v1" || sampled[0].Field.Name != "q" {
		t.Fatalf("only the search term may be sampled, got %+v", sampled)
	}
	time.Sleep(40 * time.Millisecond)
	if got := w.sink.all(); len(got) != 1 {
		t.Fatalf("the refused and unknown requests must not be sampled, got %+v", got)
	}
}
