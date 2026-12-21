package alerts

import (
	"testing"
)

func TestOwnerlessTaskAlertFiresAndResolves(t *testing.T) {
	h := newHarness(t)
	h.feed.set(orgA, Finding{
		Key: "task_ownerless:site-a", Kind: KindTaskOwnerless, Severity: SeverityCritical,
		SiteID: siteA, Numbers: map[string]float64{"ownerless": 3},
	})
	h.tick()
	got := h.only(orgA)
	if got.Kind != KindTaskOwnerless || got.Severity != SeverityCritical || got.Numbers["ownerless"] != 3 || got.SiteID == nil || *got.SiteID != siteA {
		t.Fatalf("unexpected ownerless alert: %+v", got)
	}
	h.feed.set(orgA)
	h.ticks(3)
	for _, a := range h.alerts(orgA) {
		if a.Kind == KindTaskOwnerless && a.State != ViewRecovered {
			t.Fatalf("ownerless alert was not resolved after findings disappear: %+v", a)
		}
	}
}

func TestWithheldResponseAlertFiresWithoutContent(t *testing.T) {
	h := newHarness(t)
	h.feed.set(orgA, Finding{
		Key: "response_withheld:site-b", Kind: KindResponseWithheld, Severity: SeverityWarning,
		SiteID: siteB, Numbers: map[string]float64{"withheld": 7},
	})
	h.tick()
	got := h.only(orgA)
	if got.Kind != KindResponseWithheld || got.Severity != SeverityWarning || got.Numbers["withheld"] != 7 {
		t.Fatalf("unexpected withheld response alert: %+v", got)
	}
	if _, hasBody := got.Codes["body"]; hasBody {
		t.Fatalf("withheld response alert contains response content: %+v", got.Codes)
	}
	if _, hasURL := got.Codes["url"]; hasURL {
		t.Fatalf("withheld response alert contains request URL: %+v", got.Codes)
	}
}

func TestOwnerlessAlertMergesOnRepeat(t *testing.T) {
	h := newHarness(t)
	h.feed.set(orgA, Finding{
		Key: "task_ownerless:site-a", Kind: KindTaskOwnerless, Severity: SeverityCritical,
		SiteID: siteA, Numbers: map[string]float64{"ownerless": 2},
	})
	h.tick()
	h.feed.set(orgA, Finding{
		Key: "task_ownerless:site-a", Kind: KindTaskOwnerless, Severity: SeverityCritical,
		SiteID: siteA, Numbers: map[string]float64{"ownerless": 5},
	})
	h.tick()
	got := h.only(orgA)
	if got.Kind != KindTaskOwnerless || got.Occurrences != 2 || got.Numbers["ownerless"] != 5 {
		t.Fatalf("ownerless alert was not merged: %+v", got)
	}
}
