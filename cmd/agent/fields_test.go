package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/aisample"
	"wafcore/internal/engine"
	"wafcore/internal/gateway"
	"wafcore/internal/modelwire"
	"wafcore/internal/policy"
	"wafcore/internal/sampler"
	"wafcore/internal/starter"
)

func lookupBundle(t *testing.T) *policy.Bundle {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	limit := 80
	bundle.Routes = append(bundle.Routes, policy.Route{
		ID: "lookup-v1", Method: "GET", Path: "/lookup", Mode: "enforce", AdditionalQuery: "reject",
		Query: []policy.Param{{Name: "term", Type: "string", MaxLength: &limit}},
	})
	return bundle
}

func TestModelDecisionFieldsSetting(t *testing.T) {
	for _, value := range []string{"", "offered"} {
		prepare, err := decisionFields(func(string) string { return value })
		if err != nil || prepare != nil {
			t.Fatalf("%q must keep the offered fields: %v", value, err)
		}
	}
	prepare, err := decisionFields(func(key string) string {
		if key == "AGENT_MODEL_DECISION_FIELDS" {
			return "all"
		}
		return ""
	})
	if err != nil || prepare == nil {
		t.Fatalf("all was not accepted: %v", err)
	}
	if offered := prepare(lookupBundle(t)); !offered.Routes[len(offered.Routes)-1].Query[0].Review {
		t.Fatal("all does not offer an unmarked string field")
	}
	if _, err := decisionFields(func(string) string { return "every" }); err == nil || !strings.Contains(err.Error(), "AGENT_MODEL_DECISION_FIELDS") {
		t.Fatalf("an unknown value must stop the start, got %v", err)
	}
}

func TestAllFieldsReachTheDecisionClient(t *testing.T) {
	prepare, err := decisionFields(func(key string) string {
		if key == "AGENT_MODEL_DECISION_FIELDS" {
			return "all"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle := lookupBundle(t)
	if prepare != nil {
		bundle = prepare(bundle)
	}
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	masker, err := masking(snap)
	if err != nil {
		t.Fatal(err)
	}
	wide, err := inlineMasking(snap)
	if err != nil {
		t.Fatal(err)
	}
	samples, err := sampler.New(sampler.Config{Masker: masker, Inline: wide, Send: func(context.Context, []aisample.Sample) (aisample.Sampling, error) {
		return aisample.Sampling{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer origin.Close()
	target, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []modelwire.Request
	gw, err := gateway.New(gateway.Options{Target: target, Transport: origin.Client().Transport, RecordCapacity: 8, Judge: &gateway.Judge{
		Mode: gateway.ModelEnforce, Scope: gateway.ModelScopeAllowed, Threshold: 0.80, MaxFields: 4, Concurrency: 2, Timeout: 2 * time.Second, Samples: samples,
		Ask: func(_ context.Context, in modelwire.Request) (modelwire.Reply, error) {
			mu.Lock()
			asked = append(asked, in)
			mu.Unlock()
			out := modelwire.Reply{Provider: "celeris", Model: "celeris-1.1-decision"}
			for _, sample := range in.Samples {
				out.Verdicts = append(out.Verdicts, modelwire.Verdict{ID: sample.ID, State: modelwire.StateScored, Score: 0.01})
			}
			return out, nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	gw.Swap(snap)
	req := httptest.NewRequest("GET", "/lookup?term=blue+shoes", nil)
	req.Host = "shop.example.com"
	req.TLS = &tls.ConnectionState{}
	req.RemoteAddr = "192.0.2.25:44321"
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	mu.Lock()
	defer mu.Unlock()
	var judged []modelwire.Request
	for _, call := range asked {
		if len(call.Samples) > 0 {
			judged = append(judged, call)
		}
	}
	if rec.Code != http.StatusOK || len(judged) != 1 || len(judged[0].Samples) != 1 {
		t.Fatalf("status %d, model calls %+v", rec.Code, asked)
	}
	if field := judged[0].Samples[0].Field; field.Name != "term" || field.Location != "query" || field.Purpose != "The query field term of GET /lookup." {
		t.Fatalf("the model saw %+v", field)
	}
}
