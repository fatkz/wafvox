package review

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/control/core"
)

func assistOn(limit string) SettingsInput {
	return SettingsInput{
		Provider: ptr(ProviderCeleris), ExternalCalls: ptr(true), Acknowledgement: ptr(ExternalAcknowledgement), PrivacyConfirmed: ptr(true),
		MonthlyCap: ptr(limit), DraftAssist: ptr(true),
	}
}

func searchRequest() ai.DraftRequest {
	return ai.DraftRequest{Method: "GET", Path: "/search", Description: "Product search. The `q` parameter is required free text of at most 100 characters."}
}

func (h *harness) assist(org string, req ai.DraftRequest) AssistResult {
	h.t.Helper()
	result, err := h.svc.DraftAssist(context.Background(), member(org, core.RoleDeveloper), req)
	if err != nil {
		h.t.Fatalf("draft assist failed: %v", err)
	}
	return result
}

func (h *harness) draftCalls() int {
	return len(h.external.drafter.seen())
}

func TestDraftAssistStaysLocalWithoutConsentOrWithTheLocalProvider(t *testing.T) {
	h := newHarness(t)
	if got := h.assist(orgA, searchRequest()); got.Used || got.Reason != "DRAFT_ASSIST_DISABLED" || got.Cost != "0.000000000" {
		t.Fatalf("defaults must keep the deterministic path: %+v", got)
	}
	h.put(orgA, SettingsInput{DraftAssist: ptr(true)})
	if got := h.assist(orgA, searchRequest()); got.Used || got.Reason != "LOCAL_PROVIDER" || got.Provider != ProviderLocal || got.Cost != "0.000000000" {
		t.Fatalf("the local provider must keep the deterministic path at zero cost: %+v", got)
	}
	h.put(orgB, celerisOn("5.00"))
	if got := h.assist(orgB, searchRequest()); got.Used || got.Reason != "DRAFT_ASSIST_DISABLED" {
		t.Fatalf("the traffic consent must not open draft assist: %+v", got)
	}
	if h.draftCalls() != 0 || h.local.count() != 0 || h.external.classifier.count() != 0 {
		t.Fatalf("a model was called without the draft consent: %d drafts", h.draftCalls())
	}
	if a, b := h.status(orgA), h.status(orgB); a.Spent != "0.000000000" || b.Spent != "0.000000000" {
		t.Fatalf("spend without a call: %s %s", a.Spent, b.Spent)
	}
}

func TestDraftAssistNeedsTheExternalGates(t *testing.T) {
	cases := map[string]struct {
		change SettingsInput
		reason string
	}{
		"external calls off":    {SettingsInput{ExternalCalls: ptr(false)}, "EXTERNAL_CALLS_DISABLED"},
		"privacy not confirmed": {SettingsInput{PrivacyConfirmed: ptr(false)}, "PRIVACY_CONFIRMATION_REQUIRED"},
		"cap of zero":           {SettingsInput{MonthlyCap: ptr("0")}, "MONTHLY_CAP_REQUIRED"},
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.put(orgA, assistOn("5.00"))
			h.put(orgA, item.change)
			if got := h.assist(orgA, searchRequest()); got.Used || got.Reason != item.reason || h.draftCalls() != 0 {
				t.Fatalf("draft assist without a gate: %+v, %d calls", got, h.draftCalls())
			}
		})
	}
	h := newHarness(t, withoutKey)
	h.store.settings[orgA] = Settings{Provider: ProviderCeleris, ExternalCalls: true, PrivacyConfirmed: true, MonthlyCapNanoUSD: 5_000_000_000, DraftAssist: true, Limits: DefaultSettings().Limits}
	if got := h.assist(orgA, searchRequest()); got.Used || got.Reason != "PROVIDER_KEY_MISSING" {
		t.Fatalf("draft assist without an installation key: %+v", got)
	}
}

func TestDraftAssistCallsTheDrafterWithinTheBudget(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, assistOn("0.006"))
	got := h.assist(orgA, searchRequest())
	if !got.Used || got.Provider != ProviderCeleris || got.Model != draftModel || got.Reason != "" || got.Cost != "0.002000000" {
		t.Fatalf("draft assist with every gate open: %+v", got)
	}
	if len(got.Draft.Parameters) != 1 || got.Draft.Parameters[0].Name != "q" || *got.Draft.Parameters[0].MaxLength != 100 || len(got.Draft.Ambiguities) != 1 {
		t.Fatalf("returned draft: %+v", got.Draft)
	}
	calls := h.external.drafter.seen()
	if len(calls) != 1 || calls[0].Method != "GET" || calls[0].Path != "/search" || !strings.Contains(calls[0].Description, "at most 100 characters") {
		t.Fatalf("drafter request: %+v", calls)
	}
	if state := h.status(orgA); state.Spent != "0.002000000" || state.Reserved != "0.000000000" || state.Connection != ConnectionReady {
		t.Fatalf("status after one draft: %+v", state)
	}
	if h.external.classifier.count() != 0 || len(h.reviews(orgA)) != 0 {
		t.Fatal("draft assist touched the review path")
	}
	trail := h.store.AuditTrail(orgA)
	last := trail[len(trail)-1]
	encoded, _ := json.Marshal(last.Summary)
	if last.Action != "ai.draft_assist" || !strings.Contains(string(encoded), `"model":"celeris-1"`) || !strings.Contains(string(encoded), `"cost":"0.002000000"`) || strings.Contains(string(encoded), "Product search") {
		t.Fatalf("draft assist audit record: %+v %s", last, encoded)
	}
	second := h.assist(orgA, searchRequest())
	if second.Used || second.Reason != "BUDGET_EXCEEDED" || h.draftCalls() != 1 {
		t.Fatalf("a draft above the remaining cap: %+v, %d calls", second, h.draftCalls())
	}
	if state := h.status(orgA); state.Spent != "0.002000000" {
		t.Fatalf("a refused draft was charged: %+v", state)
	}
	if other := h.status(orgB); other.Spent != "0.000000000" {
		t.Fatalf("another organisation was charged: %+v", other)
	}
}

func TestDraftAssistRefusesADraftThatFailsValidation(t *testing.T) {
	low, high := 50, 10
	broken := map[string]ai.PolicyDraft{
		"reversed length range": {Parameters: []ai.ParameterDraft{{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, MinLength: &low, MaxLength: &high}}},
		"unknown location":      {Parameters: []ai.ParameterDraft{{Name: "q", Location: ai.Location("body"), Type: ai.TypeString}}},
		"name with a space":     {Parameters: []ai.ParameterDraft{{Name: "q; drop", Location: ai.LocationQuery, Type: ai.TypeString}}},
		"unknown content class": {Parameters: []ai.ParameterDraft{{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, ForbiddenContent: []ai.ContentClass{"publish_now"}}}},
		"duplicate parameter":   {Parameters: []ai.ParameterDraft{{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString}, {Name: "q", Location: ai.LocationQuery, Type: ai.TypeString}}},
	}
	for name, draft := range broken {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.put(orgA, assistOn("5.00"))
			h.external.drafter.script(drafted(draft, 1_500_000))
			got := h.assist(orgA, searchRequest())
			if got.Used || got.Reason != "PROVIDER_INVALID_RESPONSE" || len(got.Draft.Parameters) != 0 {
				t.Fatalf("a draft that fails validation was handed on: %+v", got)
			}
			if state := h.status(orgA); state.Spent != "0.001500000" {
				t.Fatalf("usage the provider charged must be recorded: %+v", state)
			}
		})
	}
}

func TestDraftAssistMasksSecretsInTheDescription(t *testing.T) {
	secret := "sk-" + strings.Repeat("d", 12) + strings.Repeat("7", 12)
	h := newHarness(t)
	h.put(orgA, assistOn("5.00"))
	req := searchRequest()
	req.Description += " Test with Authorization: Bearer " + secret + " or api_key=" + secret + "."
	if got := h.assist(orgA, req); !got.Used {
		t.Fatalf("draft assist: %+v", got)
	}
	calls := h.external.drafter.seen()
	sent := fmt.Sprintf("%+v", calls)
	if len(calls) != 1 || strings.Contains(sent, secret) || !strings.Contains(sent, "[redacted") || !strings.Contains(sent, "at most 100 characters") {
		t.Fatalf("description sent to the drafter: %s", sent)
	}
	trail, _ := json.Marshal(h.store.AuditTrail(orgA))
	if strings.Contains(h.logs.String(), secret) || strings.Contains(string(trail), secret) || strings.Contains(h.logs.String(), "Product search") {
		t.Fatal("the description reached the logs or the audit trail")
	}
}

func TestDraftAssistFallsBackWhenTheProviderFails(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, assistOn("5.00"))
	h.external.drafter.script(draftFailing(&ai.ProviderError{Kind: ai.ErrRateLimited{RetryAfter: 30 * time.Second}, Status: 429}))
	if got := h.assist(orgA, searchRequest()); got.Used || got.Reason != "PROVIDER_RATE_LIMITED" || h.draftCalls() != 1 {
		t.Fatalf("a rate limited draft must not be retried inside the request: %+v, %d calls", got, h.draftCalls())
	}
	if got := h.assist(orgA, searchRequest()); got.Used || got.Reason != "PROVIDER_RATE_LIMITED" || h.draftCalls() != 1 {
		t.Fatalf("a draft inside the wait the provider asked for: %+v, %d calls", got, h.draftCalls())
	}
	h.clock.Advance(31 * time.Second)
	h.external.drafter.script(draftFailing(status(ai.ErrUnavailable, 503)))
	if got := h.assist(orgA, searchRequest()); got.Used || got.Reason != "PROVIDER_UNAVAILABLE" || h.draftCalls() != 2 {
		t.Fatalf("an unavailable provider: %+v, %d calls", got, h.draftCalls())
	}
	h.external.drafter.script(draftFailing(status(ai.ErrUnauthorized, 401)))
	if got := h.assist(orgA, searchRequest()); got.Used || got.Reason != "PROVIDER_UNAUTHORIZED" || h.draftCalls() != 3 {
		t.Fatalf("a rejected key: %+v, %d calls", got, h.draftCalls())
	}
	if got := h.assist(orgA, searchRequest()); got.Used || got.Reason != "PROVIDER_UNAUTHORIZED" || h.draftCalls() != 3 {
		t.Fatalf("a draft after a rejected key must not call the provider: %+v, %d calls", got, h.draftCalls())
	}
	state := h.status(orgA)
	if state.Connection != ConnectionUnauthorized || state.Spent != "0.000000000" || state.Unreconciled != "0.000000000" {
		t.Fatalf("status after the failures: %+v", state)
	}
	h.put(orgA, SettingsInput{DraftAssist: ptr(true)})
	if got := h.assist(orgA, searchRequest()); !got.Used || h.draftCalls() != 4 {
		t.Fatalf("draft assist after the halt was lifted: %+v, %d calls", got, h.draftCalls())
	}
}

func TestDraftAssistSkipsRequestsTheDrafterCannotTake(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, assistOn("5.00"))
	for name, req := range map[string]ai.DraftRequest{
		"no method":       {Path: "/search", Description: "text"},
		"other method":    {Method: "HEAD", Path: "/search", Description: "text"},
		"no path":         {Method: "GET", Description: "text"},
		"empty text":      {Method: "GET", Path: "/search", Description: "  "},
		"text too long":   {Method: "GET", Path: "/search", Description: strings.Repeat("a", ai.MaxDescriptionRunes+1)},
		"relative target": {Method: "GET", Path: "search", Description: "text"},
	} {
		if got := h.assist(orgA, req); got.Used || got.Reason != "REQUEST_NOT_SUPPORTED" {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	if h.draftCalls() != 0 {
		t.Fatalf("an unsupported request reached the drafter: %d calls", h.draftCalls())
	}
}

func TestDraftAssistFollowsTheReadPermissionOfTheAssistEndpoint(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, assistOn("5.00"))
	ctx := context.Background()
	_, err := h.svc.DraftAssist(ctx, member(orgA, "billing"), searchRequest())
	wantCode(t, err, "PERMISSION_DENIED")
	_, err = h.svc.DraftAssist(ctx, keyActor(orgA, core.AuditRead), searchRequest())
	wantCode(t, err, "PERMISSION_DENIED")
	_, err = h.svc.DraftAssist(ctx, &core.Actor{Kind: "user", UserID: userOne, Role: core.RoleOwner}, searchRequest())
	wantCode(t, err, "ORGANIZATION_UNKNOWN")
	if h.draftCalls() != 0 {
		t.Fatalf("a refused actor reached the drafter: %d calls", h.draftCalls())
	}
	for _, actor := range []*core.Actor{member(orgA, core.RoleReadOnly), keyActor(orgA, core.PolicyRead)} {
		if got, err := h.svc.DraftAssist(ctx, actor, searchRequest()); err != nil || !got.Used {
			t.Fatalf("an actor holding policy.read was refused: %+v %v", got, err)
		}
	}
	if got := h.assist(orgB, searchRequest()); got.Used || got.Reason != "DRAFT_ASSIST_DISABLED" {
		t.Fatalf("the consent of one organisation opened another: %+v", got)
	}
}
