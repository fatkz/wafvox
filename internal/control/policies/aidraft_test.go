package policies_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"wafcore/internal/ai"
	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/control/fleet"
	"wafcore/internal/control/policies"
	"wafcore/internal/control/review"
	"wafcore/internal/policy"
)

type recordingAssistant struct {
	mu     sync.Mutex
	result review.AssistResult
	calls  []ai.DraftRequest
	actors []core.Actor
}

func (a *recordingAssistant) DraftAssist(_ context.Context, actor *core.Actor, req ai.DraftRequest) (review.AssistResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, req)
	a.actors = append(a.actors, *actor)
	return a.result, nil
}

func setupAssist(t *testing.T, assistant policies.Assistant) *harness {
	t.Helper()
	app, clock := coretest.New(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	policies.Register(mux, mux, app, policies.Deps{Signer: private, Canary: 1, Assist: assistant})
	fleet.Register(nil, mux, app, fleet.Deps{})
	return &harness{t: t, app: app, clock: clock, handler: mux, public: public}
}

func modelSearchDraft() ai.PolicyDraft {
	longest := 100
	return ai.PolicyDraft{
		Parameters: []ai.ParameterDraft{{Name: "q", Location: ai.LocationQuery, Type: ai.TypeString, Required: true, MaxLength: &longest,
			ForbiddenContent: []ai.ContentClass{ai.ContentXSS}, PositiveExamples: []string{"garden chairs"}, NegativeExamples: []string{"<b>x</b>"}}},
		Ambiguities: []string{"the page size is not stated"},
	}
}

type assistedView struct {
	Draft  json.RawMessage `json:"draft"`
	Route  json.RawMessage `json:"route"`
	Assist *struct {
		Used        bool          `json:"used"`
		Provider    string        `json:"provider"`
		Model       string        `json:"model"`
		Reason      string        `json:"reason"`
		Cost        string        `json:"cost"`
		Route       *policy.Route `json:"route"`
		RouteDetail string        `json:"route_detail"`
		Notes       []struct {
			Kind string `json:"kind"`
		} `json:"notes"`
	} `json:"assist"`
}

func TestAssistEndpointKeepsItsAnswerAndAddsTheModelRoute(t *testing.T) {
	body := map[string]string{"text": sampleText, "id": "search-v1", "method": "GET", "path": "/search"}
	plain := setup(t)
	reference := plain.tenant("test")
	var before assistedView
	expect(t, reference.owner.Do("POST", reference.base+"/assist/text", body), 200, "", "assist without an assistant").JSON(t, &before)
	if before.Assist != nil {
		t.Fatalf("an assist member appeared without an assistant: %+v", before.Assist)
	}

	assistant := &recordingAssistant{result: review.AssistResult{Used: true, Provider: review.ProviderCeleris, Model: "celeris-1", Cost: "0.002000000", Draft: modelSearchDraft()}}
	h := setupAssist(t, assistant)
	k := h.tenant("test")
	untouched := k.snapshot()
	var got assistedView
	expect(t, k.owner.Do("POST", k.base+"/assist/text", body), 200, "", "assist with an assistant").JSON(t, &got)
	if string(got.Draft) != string(before.Draft) || string(got.Route) != string(before.Route) {
		t.Fatalf("the deterministic answer changed:\n%s\n%s", got.Route, before.Route)
	}
	if got.Assist == nil || !got.Assist.Used || got.Assist.Provider != review.ProviderCeleris || got.Assist.Model != "celeris-1" || got.Assist.Cost != "0.002000000" || got.Assist.Route == nil || got.Assist.RouteDetail != "" {
		t.Fatalf("assist member: %+v", got.Assist)
	}
	if len(assistant.calls) != 1 || assistant.calls[0].Method != "GET" || assistant.calls[0].Path != "/search" || assistant.calls[0].Description != sampleText {
		t.Fatalf("assistant request: %+v", assistant.calls)
	}
	if actor := assistant.actors[0]; actor.OrgID != k.tenant.OrgID || actor.UserID != k.tenant.UserID || actor.Role != core.RoleOwner {
		t.Fatalf("assistant actor: %+v", actor)
	}
	if after := k.snapshot(); !untouched.same(after) {
		t.Fatalf("draft assist wrote a record: %+v -> %+v", untouched, after)
	}
	saved := k.put(*got.Assist.Route)
	if saved.Revision != 1 || len(saved.Routes) != 1 || len(saved.Routes[0].Query) != 1 || *saved.Routes[0].Query[0].MaxLength != 100 {
		t.Fatalf("the model route could not be saved through the draft editor: %+v", saved)
	}
	results := k.simulate("draft", probe("q", "garden chairs"), probe("q", "<b>x</b>"), probe())
	for index, reason := range []string{"POLICY_OK", "SECURITY_XSS", "Q_REQUIRED"} {
		if results[index].Draft == nil || results[index].Draft.ReasonCode != reason {
			t.Fatalf("saved model route, example %d: %+v", index+1, results[index].Draft)
		}
	}
	if h.count(k.tenant, "policy_versions") != 0 {
		t.Fatal("draft assist created a policy version")
	}
	reader, member := k.member(core.RoleReadOnly)
	expect(t, reader.Do("POST", k.base+"/assist/text", body), 200, "", "assist as a read-only member")
	if len(assistant.actors) != 2 || assistant.actors[1].UserID != member.UserID || assistant.actors[1].Role != core.RoleReadOnly {
		t.Fatalf("assistant actor for a read-only member: %+v", assistant.actors)
	}
	expect(t, k.owner.Do("POST", k.base+"/assist/text", map[string]string{"text": samples["required"]}), 200, "", "assist without an endpoint").JSON(t, &got)
	if len(assistant.calls) != 2 || got.Assist == nil || got.Assist.Used || got.Assist.Reason != "REQUEST_NOT_SUPPORTED" {
		t.Fatalf("a text without method and path reached the assistant: %+v, %d calls", got.Assist, len(assistant.calls))
	}

	assistant.result = review.AssistResult{Provider: review.ProviderLocal, Reason: "DRAFT_ASSIST_DISABLED", Cost: "0.000000000"}
	expect(t, k.owner.Do("POST", k.base+"/assist/text", body), 200, "", "assist declined").JSON(t, &got)
	if got.Assist == nil || got.Assist.Used || got.Assist.Route != nil || got.Assist.Reason != "DRAFT_ASSIST_DISABLED" || string(got.Route) != string(before.Route) {
		t.Fatalf("declined assist: %+v", got.Assist)
	}
}

func noteRoute(longest int) policy.Route {
	shortest := 1
	return policy.Route{ID: "order-note-v1", Method: "POST", Path: "/orders/note", Mode: "enforce", Query: []policy.Param{}, AdditionalQuery: "reject",
		Body: &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{
			{Name: "note", Type: "string", Required: true, MinLength: &shortest, MaxLength: &longest},
			{Name: "count", Type: "integer"},
		}}}
}

func owner(k *kit) *core.Actor {
	return &core.Actor{Kind: "user", UserID: k.tenant.UserID, OrgID: k.tenant.OrgID, Role: core.RoleOwner}
}

func TestDraftEditorRaisesTheMaxLengthInTheDraftOnly(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	other := h.tenant("test")
	k.put(noteRoute(100))
	other.put(noteRoute(100))
	editor := policies.NewDraftEditor(h.app)
	ctx := context.Background()
	change := review.Proposal{Operation: review.OperationRaiseMaxLength, SiteID: k.site.SiteID, RouteID: "order-note-v1", Location: "body", Field: "note", MaxLength: 260, ObservedReason: "NOTE_LENGTH"}

	revision, err := editor.Apply(ctx, owner(k), change)
	if err != nil || revision != 2 {
		t.Fatalf("draft edit: revision %d, %v", revision, err)
	}
	saved := k.draft()
	note := saved.Routes[0].Body.Fields[0]
	if saved.Revision != 2 || *note.MaxLength != 260 || *note.MinLength != 1 || note.Revision != 2 || saved.Routes[0].Body.Fields[1].Name != "count" || saved.UpdatedBy == nil || *saved.UpdatedBy != k.tenant.UserID {
		t.Fatalf("draft after the edit: %+v", saved)
	}
	rows := actions(h.audit(k.tenant), "policy.draft_update")
	last := rows[len(rows)-1]
	for _, expected := range []string{`"change": "ai_recommendation"`, `"route_id": "order-note-v1"`, `"field": "note"`, `"max_length": 260`, `"revision": 2`} {
		if !strings.Contains(last.Summary, expected) {
			t.Fatalf("audit summary lacks %s: %s", expected, last.Summary)
		}
	}
	if last.ActorID != k.tenant.UserID || last.TargetID != k.site.SiteID {
		t.Fatalf("audit record header: %+v", last)
	}
	if h.count(k.tenant, "policy_versions") != 0 {
		t.Fatal("the draft editor created a policy version")
	}
	results := k.simulate("draft", map[string]any{"method": "POST", "path": "/orders/note", "query": []any{}, "content_type": "application/json", "body": map[string]any{"note": strings.Repeat("a", 250)}})
	if results[0].Draft == nil || results[0].Draft.ReasonCode != "POLICY_OK" {
		t.Fatalf("a value inside the raised limit: %+v", results[0].Draft)
	}

	refused := map[string]review.Proposal{}
	for name, mutate := range map[string]func(*review.Proposal){
		"same limit again":       func(*review.Proposal) {},
		"unknown route":          func(p *review.Proposal) { p.RouteID = "missing-v1" },
		"number field":           func(p *review.Proposal) { p.Field = "count" },
		"unknown site":           func(p *review.Proposal) { p.SiteID = unknownID },
		"malformed site":         func(p *review.Proposal) { p.SiteID = "everything" },
		"site of another tenant": func(p *review.Proposal) { p.SiteID = other.site.SiteID },
		"another operation":      func(p *review.Proposal) { p.Operation = "publish" },
	} {
		proposal := change
		mutate(&proposal)
		refused[name] = proposal
	}
	for name, proposal := range refused {
		if _, err := editor.Apply(ctx, owner(k), proposal); !errors.Is(err, review.ErrProposalNotApplicable) {
			t.Fatalf("%s: expected the change to be refused as not applicable, got %v", name, err)
		}
	}
	if again := k.draft(); again.Revision != 2 || *again.Routes[0].Body.Fields[0].MaxLength != 260 {
		t.Fatalf("a refused change altered the draft: %+v", again)
	}
	if foreign := other.draft(); foreign.Revision != 1 || *foreign.Routes[0].Body.Fields[0].MaxLength != 100 {
		t.Fatalf("the draft of another tenant changed: %+v", foreign)
	}
	if len(actions(h.audit(k.tenant), "policy.draft_update")) != len(rows) || len(actions(h.audit(other.tenant), "policy.draft_update")) != 1 {
		t.Fatal("a refused change wrote an audit record")
	}
}

func TestDraftEditorRespectsTheEnvironmentOfAnApiKey(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	sibling := k.sibling("production")
	k.put(noteRoute(100))
	sibling.put(noteRoute(100))
	editor := policies.NewDraftEditor(h.app)
	ctx := context.Background()
	var keyID string
	h.apiKey(k.tenant, k.site.EnvironmentID, core.PolicyRead, core.PolicyWrite)
	h.scalar(k.tenant, "SELECT id::text FROM waf.api_keys ORDER BY created_at DESC LIMIT 1", &keyID)
	actor := &core.Actor{Kind: "api_key", KeyID: keyID, OrgID: k.tenant.OrgID, Environment: k.site.EnvironmentID, Permissions: map[string]bool{core.PolicyWrite: true}}
	change := review.Proposal{Operation: review.OperationRaiseMaxLength, SiteID: sibling.site.SiteID, RouteID: "order-note-v1", Location: "body", Field: "note", MaxLength: 260}
	if _, err := editor.Apply(ctx, actor, change); !errors.Is(err, review.ErrProposalNotApplicable) {
		t.Fatalf("a key bound to one environment edited a site of another: %v", err)
	}
	change.SiteID = k.site.SiteID
	revision, err := editor.Apply(ctx, actor, change)
	if err != nil || revision != 2 {
		t.Fatalf("a key edited a site of its own environment: revision %d, %v", revision, err)
	}
	if saved := k.draft(); saved.UpdatedBy == nil || *saved.UpdatedBy != k.tenant.UserID {
		t.Fatalf("the edit of a key must be attributed to its creator: %+v", saved)
	}
	if untouched := sibling.draft(); untouched.Revision != 1 {
		t.Fatalf("the sibling draft changed: %+v", untouched)
	}
}
