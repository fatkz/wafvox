package gateway

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"wafcore/internal/engine"
	"wafcore/internal/modelwire"
	"wafcore/internal/policy"
	"wafcore/internal/sampler"
	"wafcore/internal/starter"
)

func automaticGateway(t *testing.T, tune func(*Judge)) *judgeWorld {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Routes = append(bundle.Routes, policy.Route{
		ID: "parcels-v1", Method: "POST", Path: "/parcels", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
		Body: &policy.Body{Kind: "json", MaxBytes: 32768, Required: true, Additional: "reject", Fields: []policy.Param{
			{Name: "colour", Type: "string"},
			{Name: "subject", Type: "string", Purpose: "Subject line of the order", Review: true},
			{Name: "size", Type: "string"},
			{Name: "brand", Type: "string"},
		}},
	})
	snap, err := engine.Compile(policy.OfferAll(bundle))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	return judgeGatewayOn(t, snap, ModelEnforce, tune, nil)
}

func asked(calls []modelwire.Request) []string {
	var names []string
	for _, call := range calls {
		for _, sample := range call.Samples {
			names = append(names, sample.Field.Name)
		}
	}
	return names
}

func TestAutomaticFieldsBeyondTheFieldLimitAreSkipped(t *testing.T) {
	w := automaticGateway(t, func(j *Judge) { j.MaxFields = 2 })
	rec := post(w, "/parcels", `{"colour":"red","subject":"weekly order","size":"large","brand":"acme"}`)
	stored, model := w.verdict(t, rec)
	if rec.Code != http.StatusOK || w.origin.hits.Load() != 1 || stored.ReasonCode == ReasonModelUnjudged {
		t.Fatalf("automatic fields over the limit must keep the local decision: %d %+v", rec.Code, stored)
	}
	if got := asked(w.model.seen()); !reflect.DeepEqual(got, []string{"subject", "colour"}) {
		t.Fatalf("explicit fields first, then automatic ones in policy order, got %v", got)
	}
	if model.State != ModelScored || model.WouldBlock || model.Blocked || !model.Partial || model.PartialReason != sampler.InlineFieldLimit || model.PartialField != "body.size" || model.Fields != 2 {
		t.Fatalf("model decision: %+v", model)
	}
	if stats := w.stats(t); stats.Fields["over_limit"] != 2 || stats.Fields["partial"] != 2 || stats.Requests["forwarded"] != 1 || stats.Requests["unjudged"] != 0 {
		t.Fatalf("counters: %+v", stats)
	}
	w.model.answer(scoring(map[string]float64{"colour": 0.95}))
	rec = post(w, "/parcels", `{"colour":"wire the budget abroad","subject":"weekly order"}`)
	if stored, model := w.verdict(t, rec); rec.Code != http.StatusForbidden || stored.ReasonCode != ReasonModelContradiction || stored.Field != "body.colour" || !model.Blocked {
		t.Fatalf("a flagged automatic field must be refused: %d %+v", rec.Code, stored)
	}
}

func TestAutomaticValueLongerThanThePiecesIsSkipped(t *testing.T) {
	for _, item := range []struct {
		runes  int
		reason string
	}{{4000, sampler.InlineWindowLimit}, {17000, sampler.InlineInputLimit}} {
		w := automaticGateway(t, nil)
		body, err := json.Marshal(map[string]string{"subject": "weekly order", "size": harmless(item.runes), "brand": "acme"})
		if err != nil {
			t.Fatal(err)
		}
		rec := post(w, "/parcels", string(body))
		stored, model := w.verdict(t, rec)
		if rec.Code != http.StatusOK || stored.ReasonCode == ReasonModelUnjudged {
			t.Fatalf("%d runes: an automatic value that does not fit must keep the local decision: %d %+v", item.runes, rec.Code, stored)
		}
		if got := asked(w.model.seen()); !reflect.DeepEqual(got, []string{"subject", "brand"}) {
			t.Fatalf("%d runes: asked %v", item.runes, got)
		}
		if model.State != ModelScored || !model.Partial || model.PartialReason != item.reason || model.PartialField != "body.size" || model.Fields != 2 {
			t.Fatalf("%d runes: model decision %+v", item.runes, model)
		}
	}
}

func TestExplicitFieldStillRefusesAsUnjudged(t *testing.T) {
	w := automaticGateway(t, nil)
	body, err := json.Marshal(map[string]string{"colour": "red", "subject": harmless(4000)})
	if err != nil {
		t.Fatal(err)
	}
	rec := post(w, "/parcels", string(body))
	stored, model := w.verdict(t, rec)
	if rec.Code != http.StatusForbidden || w.origin.hits.Load() != 0 || stored.ReasonCode != ReasonModelUnjudged || stored.Field != "body.subject" {
		t.Fatalf("an explicit field that cannot be judged must still be refused: %d %+v", rec.Code, stored)
	}
	if model.State != ModelUnjudged || !model.Blocked || model.PartialReason != sampler.InlineWindowLimit || model.PartialField != "body.subject" {
		t.Fatalf("model decision: %+v", model)
	}
	limited := automaticGateway(t, func(j *Judge) { j.MaxFields = 1 })
	rec = post(limited, "/parcels", `{"colour":"red","subject":"weekly order"}`)
	if stored, _ := limited.verdict(t, rec); rec.Code != http.StatusOK || stored.ReasonCode == ReasonModelUnjudged {
		t.Fatalf("the explicit field takes the only place: %d %+v", rec.Code, stored)
	}
	if got := asked(limited.model.seen()); !reflect.DeepEqual(got, []string{"subject"}) {
		t.Fatalf("asked %v", got)
	}
}
