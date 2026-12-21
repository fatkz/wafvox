package main

import (
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/ai"
	"wafcore/internal/engine"
	"wafcore/internal/gateway"
	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

func reviewSnapshot(t *testing.T, flagged bool) *engine.Snapshot {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if flagged {
		limit := 80
		bundle.Routes = append(bundle.Routes, policy.Route{
			ID: "remarks-v1", Method: "GET", Path: "/remarks", Mode: "enforce", AdditionalQuery: "reject",
			Query: []policy.Param{{Name: "remark", Type: "string", MaxLength: &limit, Purpose: "Visitor remark about the shop", Review: true}},
		})
	}
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	return snap
}

func TestMaskingAllowsOnlyFieldsThePolicyOffers(t *testing.T) {
	for name, snap := range map[string]*engine.Snapshot{"no policy": nil} {
		masker, err := masking(snap)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if snap != nil {
			continue
		}
		for _, field := range []string{"q", "remark", noReviewField} {
			if _, err := masker.Mask(field, "text"); field != noReviewField && !errors.Is(err, ai.ErrFieldNotAllowed) {
				t.Fatalf("%s: field %q must be refused, got %v", name, field, err)
			}
		}
	}
	masker, err := masking(reviewSnapshot(t, true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := masker.Mask("remark", "text"); err != nil {
		t.Fatalf("an offered field was refused: %v", err)
	}
	if _, err := masker.Mask("sku", "text"); !errors.Is(err, ai.ErrFieldNotAllowed) {
		t.Fatalf("a field that was not offered passed the mask: %v", err)
	}
}

func TestSwapTargetRefreshesTheMaskWithTheNewPolicy(t *testing.T) {
	target, err := url.Parse("https://origin.invalid")
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(gateway.Options{Target: target, Transport: http.DefaultTransport, RecordCapacity: 8})
	if err != nil {
		t.Fatal(err)
	}
	first, second := reviewSnapshot(t, false), reviewSnapshot(t, true)
	gw.Swap(first)
	var seen []*engine.Snapshot
	wrapped := swapTarget{Gateway: gw, after: func(next *engine.Snapshot) { seen = append(seen, next) }}
	if old := wrapped.Swap(second); old != first || gw.Snapshot() != second {
		t.Fatal("the wrapper must swap the running policy and return the previous one")
	}
	if len(seen) != 1 || seen[0] != second {
		t.Fatalf("the refresh hook saw %d policies", len(seen))
	}
	if old := (swapTarget{Gateway: gw}).Swap(first); old != second {
		t.Fatal("a wrapper without a hook must still swap")
	}
}

func TestLinkFailuresAreClassifiedForBackoff(t *testing.T) {
	if linkFailure(nil) != nil {
		t.Fatal("no error must stay no error")
	}
	cases := map[int]error{401: ai.ErrUnauthorized, 403: ai.ErrUnauthorized, 400: ai.ErrBadRequest, 413: ai.ErrBadRequest, 500: ai.ErrUnavailable, 503: ai.ErrUnavailable}
	for status, want := range cases {
		if got := linkFailure(&agentlink.Rejected{Status: status}); !errors.Is(got, want) {
			t.Errorf("status %d: got %v, want %v", status, got, want)
		}
	}
	if got := linkFailure(&agentlink.Rejected{Status: 429}); ai.RetryAfterOf(got) != 30*time.Second {
		t.Errorf("status 429 must ask for a pause, got %v", got)
	}
	if got := linkFailure(errors.New("management service is unreachable")); !errors.Is(got, ai.ErrUnavailable) {
		t.Errorf("a network failure must count as unavailable, got %v", got)
	}
}
