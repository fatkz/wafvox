package review

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"wafcore/internal/ai/celeris"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/modelwire"
)

func TestFirstInstallDefaultsAreInert(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	view, err := h.svc.Settings(ctx, member(orgA, core.RoleOwner))
	if err != nil {
		t.Fatalf("settings read failed: %v", err)
	}
	if view.Provider != ProviderLocal || view.ExternalCalls || view.PrivacyConfirmed || view.DraftAssist || view.TrafficReview {
		t.Fatalf("defaults are not inert: %+v", view)
	}
	if view.MonthlyCap != "0.000000000" || view.Sampling.Enabled || view.Sampling.Active() {
		t.Fatalf("default cap or sampling is not zero: cap %q sampling %+v", view.MonthlyCap, view.Sampling)
	}
	if view.PrivacyBasis != "self_declared" || view.PrivacyConfirmedBy != nil || view.PrivacyConfirmedAt != nil {
		t.Fatalf("privacy confirmation must start empty and self declared: %+v", view)
	}
	if view.Limits.TimeoutSeconds < 1 || view.Limits.CallsPerMinute < 1 || view.Limits.IntakePerMinute < 1 || view.Limits.Queue < 1 {
		t.Fatalf("default limits are missing: %+v", view.Limits)
	}
	reply := h.send(orgA, siteA, h.sample())
	if reply.Accepted != 0 || reply.Refused != "TRAFFIC_REVIEW_DISABLED" || reply.Sampling.Enabled {
		t.Fatalf("intake with default settings must refuse everything: %+v", reply)
	}
	if handled := h.drain(); handled != 0 {
		t.Fatalf("worker handled %d samples with default settings", handled)
	}
	if h.local.count() != 0 || h.external.classifier.count() != 0 {
		t.Fatalf("defaults produced classifier calls: local %d external %d", h.local.count(), h.external.classifier.count())
	}
	state := h.status(orgA)
	if state.Connection != ConnectionDisabled || state.QueueDepth != 0 || state.Spent != "0.000000000" || state.Cap != "0.000000000" || !state.KeyInstalled {
		t.Fatalf("status with default settings: %+v", state)
	}
}

func TestSwitchToExternalProviderNeedsEveryConsent(t *testing.T) {
	cases := []struct {
		name    string
		options []func(*Deps)
		change  func(*SettingsInput)
		code    string
	}{
		{"installation key is missing", []func(*Deps){withoutKey}, func(*SettingsInput) {}, "PROVIDER_KEY_MISSING"},
		{"external calls are off", nil, func(in *SettingsInput) { in.ExternalCalls = ptr(false) }, "EXTERNAL_CALLS_REQUIRED"},
		{"external calls are not mentioned", nil, func(in *SettingsInput) { in.ExternalCalls = nil }, "EXTERNAL_CALLS_REQUIRED"},
		{"acknowledgement is missing", nil, func(in *SettingsInput) { in.Acknowledgement = nil }, "ACKNOWLEDGEMENT_REQUIRED"},
		{"acknowledgement has other text", nil, func(in *SettingsInput) { in.Acknowledgement = ptr("yes") }, "ACKNOWLEDGEMENT_REQUIRED"},
		{"privacy is not confirmed", nil, func(in *SettingsInput) { in.PrivacyConfirmed = nil }, "PRIVACY_CONFIRMATION_REQUIRED"},
		{"cap is zero", nil, func(in *SettingsInput) { in.MonthlyCap = ptr("0") }, "MONTHLY_CAP_REQUIRED"},
		{"cap is not given", nil, func(in *SettingsInput) { in.MonthlyCap = nil }, "MONTHLY_CAP_REQUIRED"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			h := newHarness(t, item.options...)
			in := celerisOn("5.00")
			item.change(&in)
			_, err := h.svc.UpdateSettings(context.Background(), member(orgA, core.RoleOwner), in)
			wantCode(t, err, item.code)
			view, err := h.svc.Settings(context.Background(), member(orgA, core.RoleOwner))
			if err != nil || view.Provider != ProviderLocal || view.ExternalCalls || view.PrivacyConfirmed || view.TrafficReview {
				t.Fatalf("a refused change must leave the defaults untouched: %+v %v", view, err)
			}
			if trail := h.store.AuditTrail(orgA); len(trail) != 0 {
				t.Fatalf("a refused change wrote an audit record: %+v", trail)
			}
		})
	}
	h := newHarness(t)
	view := h.put(orgA, celerisOn("5.00"))
	if view.Provider != ProviderCeleris || !view.ExternalCalls || !view.PrivacyConfirmed || view.MonthlyCap != "5.000000000" {
		t.Fatalf("complete request was not applied: %+v", view)
	}
	if view.PrivacyConfirmedBy == nil || *view.PrivacyConfirmedBy != userOne || view.PrivacyConfirmedAt == nil || view.PrivacyBasis != "self_declared" {
		t.Fatalf("privacy confirmation must record who and when as a self declaration: %+v", view)
	}
	if state := h.status(orgA); state.Connection != ConnectionReady {
		t.Fatalf("connection after a complete switch: %+v", state)
	}
}

func TestAcknowledgementIsNeededWheneverExternalCallsAreSwitchedOn(t *testing.T) {
	h := newHarness(t)
	_, err := h.svc.UpdateSettings(context.Background(), member(orgA, core.RoleAdmin), SettingsInput{ExternalCalls: ptr(true)})
	wantCode(t, err, "ACKNOWLEDGEMENT_REQUIRED")
	view := h.put(orgA, SettingsInput{ExternalCalls: ptr(true), Acknowledgement: ptr(ExternalAcknowledgement)})
	if !view.ExternalCalls || view.Provider != ProviderLocal {
		t.Fatalf("external calls with acknowledgement: %+v", view)
	}
	_, err = h.svc.UpdateSettings(context.Background(), member(orgA, core.RoleAdmin), SettingsInput{Provider: ptr(ProviderCeleris), PrivacyConfirmed: ptr(true), MonthlyCap: ptr("1")})
	wantCode(t, err, "ACKNOWLEDGEMENT_REQUIRED")
}

func TestExternalGatesCanBeSwitchedOffAtAnyTime(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	view := h.put(orgA, SettingsInput{ExternalCalls: ptr(false)})
	if view.ExternalCalls || view.Provider != ProviderCeleris {
		t.Fatalf("switching external calls off: %+v", view)
	}
	if state := h.status(orgA); state.Connection != ConnectionDisabled {
		t.Fatalf("connection must be disabled without external calls: %+v", state)
	}
	reply := h.send(orgA, siteA, h.sample())
	if reply.Accepted != 0 || reply.Refused != "EXTERNAL_CALLS_DISABLED" || reply.Sampling.Enabled {
		t.Fatalf("intake must stop when external calls are off: %+v", reply)
	}
	view = h.put(orgA, SettingsInput{PrivacyConfirmed: ptr(false)})
	if view.PrivacyConfirmed || view.PrivacyConfirmedBy != nil || view.PrivacyConfirmedAt != nil {
		t.Fatalf("withdrawn confirmation must clear who and when: %+v", view)
	}
}

func TestDraftAssistAndTrafficReviewAreSeparateConsents(t *testing.T) {
	h := newHarness(t)
	view := h.put(orgA, SettingsInput{DraftAssist: ptr(true), Sampling: sampling()})
	if !view.DraftAssist || view.TrafficReview {
		t.Fatalf("draft assist switched traffic review on: %+v", view)
	}
	if reply := h.send(orgA, siteA, h.sample()); reply.Accepted != 0 || reply.Refused != "TRAFFIC_REVIEW_DISABLED" {
		t.Fatalf("draft assist alone opened the intake: %+v", reply)
	}
	other := h.put(orgB, SettingsInput{TrafficReview: ptr(true), Sampling: sampling()})
	if other.DraftAssist || !other.TrafficReview {
		t.Fatalf("traffic review switched draft assist on: %+v", other)
	}
	if reply := h.send(orgB, siteB, h.sample()); reply.Accepted != 1 {
		t.Fatalf("traffic review alone must open the intake: %+v", reply)
	}
	view = h.put(orgA, SettingsInput{DraftAssist: ptr(false), TrafficReview: ptr(true)})
	if view.DraftAssist || !view.TrafficReview {
		t.Fatalf("consents did not move independently: %+v", view)
	}
}

func TestOnlyOwnerAndAdminChangeSettings(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	for _, actor := range []*core.Actor{
		member(orgA, core.RoleAnalyst), member(orgA, core.RoleDeveloper), member(orgA, core.RolePublisher), member(orgA, core.RoleReadOnly), member(orgA, "billing"),
		keyActor(orgA, core.Permissions...),
	} {
		_, err := h.svc.UpdateSettings(ctx, actor, SettingsInput{DraftAssist: ptr(true)})
		wantCode(t, err, "PERMISSION_DENIED")
	}
	if view, err := h.svc.Settings(ctx, member(orgA, core.RoleOwner)); err != nil || view.DraftAssist || view.Revision != 0 {
		t.Fatalf("a refused actor changed the settings: %+v %v", view, err)
	}
	for _, role := range []string{core.RoleOwner, core.RoleAdmin} {
		if _, err := h.svc.UpdateSettings(ctx, member(orgA, role), SettingsInput{DraftAssist: ptr(true)}); err != nil {
			t.Fatalf("%s could not change settings: %v", role, err)
		}
	}
	for _, role := range []string{core.RoleDeveloper, core.RoleReadOnly, "billing"} {
		_, err := h.svc.Settings(ctx, member(orgA, role))
		wantCode(t, err, "PERMISSION_DENIED")
		_, err = h.svc.Status(ctx, member(orgA, role))
		wantCode(t, err, "PERMISSION_DENIED")
	}
	if _, err := h.svc.Settings(ctx, member(orgA, core.RoleAnalyst)); err != nil {
		t.Fatalf("analyst could not read settings: %v", err)
	}
}

func TestEverySettingsChangeIsAudited(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("12.50"))
	h.put(orgA, SettingsInput{Limits: &Limits{TimeoutSeconds: 5, CallsPerMinute: 30, IntakePerMinute: 100, Queue: 50}})
	trail := h.store.AuditTrail(orgA)
	if len(trail) != 2 {
		t.Fatalf("expected two audit records, got %d: %+v", len(trail), trail)
	}
	first := trail[0]
	if first.Action != "ai.settings_update" || first.ActorKind != "user" || first.ActorID != userOne || first.TargetType != "organization" || first.TargetID != orgA {
		t.Fatalf("audit record header: %+v", first)
	}
	encoded, err := json.Marshal(trail)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, expected := range []string{`"provider":"celeris"`, `"monthly_cap":"12.500000000"`, `"external_calls":true`, `"privacy_confirmed":true`, `"calls_per_minute":30`} {
		if !strings.Contains(text, expected) {
			t.Fatalf("audit summary lacks %s: %s", expected, text)
		}
	}
	for _, forbidden := range []string{ExternalAcknowledgement, "key-one", "acknowledgement"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("audit summary carries %q: %s", forbidden, text)
		}
	}
	if len(h.store.AuditTrail(orgB)) != 0 {
		t.Fatal("audit records leaked into another organisation")
	}
}

func TestSettingsValidationUsesStableCodes(t *testing.T) {
	cases := []struct {
		name string
		in   SettingsInput
		code string
	}{
		{"unknown provider", SettingsInput{Provider: ptr("other")}, "PROVIDER_INVALID"},
		{"negative cap", SettingsInput{MonthlyCap: ptr("-1")}, "MONTHLY_CAP_INVALID"},
		{"cap with letters", SettingsInput{MonthlyCap: ptr("ten")}, "MONTHLY_CAP_INVALID"},
		{"cap with an exponent", SettingsInput{MonthlyCap: ptr("1e3")}, "MONTHLY_CAP_INVALID"},
		{"cap with too many decimals", SettingsInput{MonthlyCap: ptr("1.0000000001")}, "MONTHLY_CAP_INVALID"},
		{"cap above the ceiling", SettingsInput{MonthlyCap: ptr("1000000.01")}, "MONTHLY_CAP_INVALID"},
		{"sampling share above one million", SettingsInput{Sampling: &aisample.Sampling{Enabled: true, RandomPerMillion: 1_000_001, PerMinute: 10, Queue: 10}}, "SAMPLING_INVALID"},
		{"enabled sampling without limits", SettingsInput{Sampling: &aisample.Sampling{Enabled: true, RandomPerMillion: 10}}, "SAMPLING_INVALID"},
		{"timeout of zero", SettingsInput{Limits: &Limits{TimeoutSeconds: 0, CallsPerMinute: 10, IntakePerMinute: 10, Queue: 10}}, "LIMITS_INVALID"},
		{"timeout too long", SettingsInput{Limits: &Limits{TimeoutSeconds: 3600, CallsPerMinute: 10, IntakePerMinute: 10, Queue: 10}}, "LIMITS_INVALID"},
		{"queue of zero", SettingsInput{Limits: &Limits{TimeoutSeconds: 5, CallsPerMinute: 10, IntakePerMinute: 10, Queue: 0}}, "LIMITS_INVALID"},
		{"intake rate above the contract", SettingsInput{Limits: &Limits{TimeoutSeconds: 5, CallsPerMinute: 10, IntakePerMinute: aisample.MaxPerMinute + 1, Queue: 10}}, "LIMITS_INVALID"},
		{"call rate above the provider limit", SettingsInput{Limits: &Limits{TimeoutSeconds: 5, CallsPerMinute: 1501, IntakePerMinute: 10, Queue: 10}}, "LIMITS_INVALID"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			h := newHarness(t)
			_, err := h.svc.UpdateSettings(context.Background(), member(orgA, core.RoleOwner), item.in)
			wantCode(t, err, item.code)
		})
	}
	h := newHarness(t)
	view := h.put(orgA, SettingsInput{MonthlyCap: ptr("0.25")})
	if view.MonthlyCap != "0.250000000" || view.Revision != 1 {
		t.Fatalf("decimal cap round trip: %+v", view)
	}
	view = h.put(orgA, SettingsInput{Limits: &Limits{TimeoutSeconds: 5, CallsPerMinute: 540, IntakePerMinute: 10, Queue: 10}})
	if view.Limits.CallsPerMinute != 540 {
		t.Fatalf("the sustained rate of the default share, 540 calls per minute, was not accepted: %+v", view.Limits)
	}
	_, err := h.svc.UpdateSettings(context.Background(), member(orgA, core.RoleOwner), SettingsInput{Limits: &Limits{TimeoutSeconds: 5, CallsPerMinute: 541, IntakePerMinute: 10, Queue: 10}})
	wantCode(t, err, "LIMITS_INVALID")
}

func TestCallRateLimitIsTheInstallationShareOfTheProviderLimit(t *testing.T) {
	for share, want := range map[float64]int{0: 540, 0.4: 540, 1: 1350} {
		limit := celeris.Config{RateShare: share}.DecisionRequestsPerMinute()
		if limit != want {
			t.Fatalf("share %v gives %d calls per minute, expected %d", share, limit, want)
		}
		h := newHarness(t, func(deps *Deps) { deps.MaxCalls = limit })
		at := &Limits{TimeoutSeconds: 5, CallsPerMinute: limit, IntakePerMinute: 10, Queue: 10}
		if view := h.put(orgA, SettingsInput{Limits: at}); view.Limits.CallsPerMinute != limit {
			t.Fatalf("limit %d: the limit itself was not accepted: %+v", limit, view.Limits)
		}
		above := *at
		above.CallsPerMinute++
		_, err := h.svc.UpdateSettings(context.Background(), member(orgA, core.RoleOwner), SettingsInput{Limits: &above})
		wantCode(t, err, "LIMITS_INVALID")
		if view := h.put(orgA, SettingsInput{DraftAssist: ptr(true)}); view.Limits.CallsPerMinute != limit {
			t.Fatalf("limit %d: a later change lost the stored limits: %+v", limit, view.Limits)
		}
	}
}

func TestStoredCallRateAboveTheShareIsClampedAtUse(t *testing.T) {
	store := NewMemory()
	wide := newHarness(t, func(deps *Deps) { deps.Store, deps.MaxCalls = store, 1500 })
	wide.store = store
	in := celerisOn("5.00")
	in.Limits = &Limits{TimeoutSeconds: 5, CallsPerMinute: 1500, IntakePerMinute: 600, Queue: 64}
	wide.put(orgA, in)
	narrow := newHarness(t, func(deps *Deps) { deps.Store, deps.MaxCalls = store, 20 })
	narrow.store = store
	stored, err := store.Settings(context.Background(), orgA)
	if err != nil || stored.Limits.CallsPerMinute != 1500 || narrow.svc.rate(stored) != 20 || wide.svc.rate(stored) != 1500 {
		t.Fatalf("a stored rate above the ceiling must be cut to the ceiling: %+v %v", stored.Limits, err)
	}
	seen, err := narrow.svc.Settings(context.Background(), member(orgA, core.RoleOwner))
	if err != nil || seen.Limits.CallsPerMinute != 20 || seen.Limits.TimeoutSeconds != 5 || seen.Limits.IntakePerMinute != 600 || seen.Limits.Queue != 64 {
		t.Fatalf("the view must show the rate that is in force: %+v %v", seen.Limits, err)
	}
	if view := narrow.put(orgA, SettingsInput{TrafficReview: ptr(false)}); view.TrafficReview || view.Limits.CallsPerMinute != 20 {
		t.Fatalf("traffic review alone must stay changeable while a rate above the ceiling is stored: %+v", view)
	}
	if view := narrow.put(orgA, SettingsInput{TrafficReview: ptr(true), DraftAssist: ptr(true)}); !view.TrafficReview || !view.DraftAssist {
		t.Fatalf("an unrelated change must stay possible after the ceiling was lowered: %+v", view)
	}
	if view := narrow.put(orgA, SettingsInput{Limits: &seen.Limits}); view.Limits.CallsPerMinute != 20 {
		t.Fatalf("the limits a client read from the view must be accepted when it sends them back: %+v", view.Limits)
	}
	wide.put(orgA, SettingsInput{Limits: in.Limits})
	_, err = narrow.svc.UpdateSettings(context.Background(), member(orgA, core.RoleOwner), SettingsInput{Limits: in.Limits})
	wantCode(t, err, "LIMITS_INVALID")
	samples := []aisample.Sample{}
	for len(samples) < 4 {
		samples = append(samples, narrow.sample(func(s *aisample.Sample) { s.Trigger = aisample.TriggerInline }))
	}
	reply, err := narrow.svc.Decide(context.Background(), agentOf(orgA, siteA), modelwire.Request{Samples: samples})
	if err != nil || narrow.external.classifier.count() != 2 {
		t.Fatalf("twenty calls a minute allow a burst of two, a stored 1500 would allow all four: %+v %v, calls %d", reply, err, narrow.external.classifier.count())
	}
}
