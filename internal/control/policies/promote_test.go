package policies_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

type promoteRouteView struct {
	ID      string   `json:"id"`
	Changes []string `json:"changes"`
}

type promoteView struct {
	Source struct {
		SiteID        string  `json:"site_id"`
		EnvironmentID string  `json:"environment_id"`
		Version       *string `json:"version"`
	} `json:"source"`
	Target struct {
		SiteID   string `json:"site_id"`
		Revision *int64 `json:"revision"`
	} `json:"target"`
	Diff struct {
		Added     []promoteRouteView `json:"added"`
		Changed   []promoteRouteView `json:"changed"`
		Removed   []promoteRouteView `json:"removed"`
		Unchanged int                `json:"unchanged"`
		Settings  []struct {
			Name string `json:"name"`
			From int    `json:"from"`
			To   int    `json:"to"`
		} `json:"settings"`
	} `json:"diff"`
	Applied bool       `json:"applied"`
	Draft   *draftView `json:"draft"`
}

func (k *kit) promoteSecurity(paranoia, threshold int) {
	k.h.t.Helper()
	body := map[string]any{"revision": k.draft().Revision, "paranoia": paranoia, "anomaly_threshold": threshold}
	expect(k.h.t, k.owner.Do("PATCH", k.base+"/draft/security", body), 200, "", "security settings")
}

func (k *kit) promote(body map[string]any, status int, code string) promoteView {
	k.h.t.Helper()
	var out promoteView
	got := expect(k.h.t, k.owner.Do("POST", k.base+"/promote", body), status, code, "promotion")
	if status == 200 {
		got.JSON(k.h.t, &out)
	}
	return out
}

func promoteRouteIDs(routes []policy.Route) []string {
	out := []string{}
	for _, route := range routes {
		out = append(out, route.ID)
	}
	slices.Sort(out)
	return out
}

func promoteViewIDs(items []promoteRouteView) []string {
	out := []string{}
	for _, item := range items {
		out = append(out, item.ID)
	}
	return out
}

func TestPromotePreviewsTheDiffAndAppliesOnlyToTheTargetDraft(t *testing.T) {
	h := setup(t)
	test := h.tenant("test")
	prod := test.sibling("production")
	test.put(searchRoute(t, 50))
	test.put(starterRoute(t, "catalog-v1"))
	test.promoteSecurity(2, 5)
	prod.put(searchRoute(t, 100))
	legacy := starterRoute(t, "catalog-v1")
	legacy.ID, legacy.Path = "legacy-v1", "/legacy"
	prod.put(legacy)
	before := prod.draft()
	preview := test.promote(map[string]any{"target_environment_id": prod.site.EnvironmentID}, 200, "")
	if preview.Applied || preview.Target.SiteID != prod.site.SiteID || preview.Source.Version != nil || preview.Target.Revision == nil || *preview.Target.Revision != before.Revision {
		t.Fatalf("preview should name the matching site by hostname and not apply: %+v", preview)
	}
	if !slices.Equal(promoteViewIDs(preview.Diff.Added), []string{"catalog-v1"}) || !slices.Equal(promoteViewIDs(preview.Diff.Removed), []string{"legacy-v1"}) {
		t.Fatalf("unexpected added or removed routes: %+v", preview.Diff)
	}
	if len(preview.Diff.Changed) != 1 || preview.Diff.Changed[0].ID != "search-v1" || !slices.Contains(preview.Diff.Changed[0].Changes, "query") {
		t.Fatalf("search should be reported as changed in its query: %+v", preview.Diff.Changed)
	}
	if len(preview.Diff.Settings) != 1 || preview.Diff.Settings[0].Name != "paranoia" || preview.Diff.Settings[0].From != 1 || preview.Diff.Settings[0].To != 2 {
		t.Fatalf("paranoia change should be listed: %+v", preview.Diff.Settings)
	}
	if after := prod.draft(); after.Revision != before.Revision || !slices.Equal(promoteRouteIDs(after.Routes), promoteRouteIDs(before.Routes)) {
		t.Fatalf("a preview must not change the target draft: %+v", after)
	}
	stale := map[string]any{"target_environment_id": prod.site.EnvironmentID, "apply": true, "revision": before.Revision - 1}
	expect(t, test.owner.Do("POST", test.base+"/promote", stale), 409, "DRAFT_CHANGED", "apply with an old revision")
	expect(t, test.owner.Do("POST", test.base+"/promote", map[string]any{"target_site_id": prod.site.SiteID, "apply": true}), 400, "REVISION_INVALID", "apply without a revision")
	applied := test.promote(map[string]any{"target_site_id": prod.site.SiteID, "apply": true, "revision": before.Revision}, 200, "")
	if !applied.Applied || applied.Draft == nil || applied.Draft.Revision != before.Revision+1 {
		t.Fatalf("apply should return the new target draft: %+v", applied)
	}
	source, target := test.draft(), prod.draft()
	if target.Paranoia != 2 || target.AnomalyThreshold != 5 || !slices.Equal(promoteRouteIDs(target.Routes), promoteRouteIDs(source.Routes)) {
		t.Fatalf("target draft should equal the source policy: %+v", target)
	}
	for index := range source.Routes {
		want, _ := json.Marshal(source.Routes[index])
		got, _ := json.Marshal(target.Routes[index])
		if string(want) != string(got) {
			t.Fatalf("route %s not copied exactly:\n%s\n%s", source.Routes[index].ID, want, got)
		}
	}
	var versions int
	h.scalar(prod.tenant, "SELECT count(*) FROM waf.policy_versions WHERE site_id = $1", &versions, prod.site.SiteID)
	if versions != 0 {
		t.Fatalf("promotion must never build or publish a version, found %d", versions)
	}
	var rollouts int
	h.scalar(prod.tenant, "SELECT count(*) FROM waf.policy_rollout WHERE site_id = $1", &rollouts, prod.site.SiteID)
	if rollouts != 0 {
		t.Fatalf("promotion must not touch publication, found %d rollout rows", rollouts)
	}
	found := false
	for _, row := range actions(h.audit(test.tenant), "policy.draft_update") {
		if row.TargetID == prod.site.SiteID && strings.Contains(row.Summary, `"change": "promote"`) && strings.Contains(row.Summary, test.site.SiteID) {
			found = true
		}
	}
	if !found {
		t.Fatal("promotion should leave an audit record on the target site naming the source")
	}
	test.promote(map[string]any{"target_site_id": prod.site.SiteID, "apply": true, "revision": applied.Draft.Revision}, 409, "PROMOTE_NO_CHANGES")
}

func TestPromoteCopiesAPublishedVersionNotTheNewerDraft(t *testing.T) {
	h := setup(t)
	test := h.tenant("test")
	prod := test.sibling("production")
	test.seed()
	built := test.build()
	test.put(starterRoute(t, "catalog-v1"))
	preview := test.promote(map[string]any{"source": built.ID, "target_site_id": prod.site.SiteID}, 200, "")
	if preview.Source.Version == nil || *preview.Source.Version != built.Label || !slices.Equal(promoteViewIDs(preview.Diff.Added), []string{"search-v1"}) {
		t.Fatalf("version source should be named and contain only the built routes: %+v", preview)
	}
	test.promote(map[string]any{"source": built.ID, "target_site_id": prod.site.SiteID, "apply": true, "revision": *preview.Target.Revision}, 200, "")
	if ids := promoteRouteIDs(prod.draft().Routes); !slices.Equal(ids, []string{"search-v1"}) {
		t.Fatalf("target should hold the version's routes only: %v", ids)
	}
	test.promote(map[string]any{"source": unknownID, "target_site_id": prod.site.SiteID}, 404, "VERSION_UNKNOWN")
	test.promote(map[string]any{"source": "latest", "target_site_id": prod.site.SiteID}, 400, "PROMOTE_SOURCE_INVALID")
	elsewhere := prod.build()
	test.promote(map[string]any{"source": elsewhere.ID, "target_site_id": prod.site.SiteID}, 404, "VERSION_UNKNOWN")
}

func TestPromoteRefusesOtherOrganisationsScopesAndRoles(t *testing.T) {
	h := setup(t)
	test := h.tenant("test")
	prod := test.sibling("production")
	stranger := h.tenant("production")
	stranger.put(starterRoute(t, "catalog-v1"))
	strangerBefore := stranger.draft()
	test.promote(map[string]any{"target_site_id": prod.site.SiteID}, 409, "PROMOTE_SOURCE_EMPTY")
	test.seed()
	test.promote(map[string]any{"target_site_id": stranger.site.SiteID}, 404, "PROMOTE_TARGET_UNKNOWN")
	test.promote(map[string]any{"target_environment_id": stranger.site.EnvironmentID}, 404, "PROMOTE_TARGET_UNKNOWN")
	test.promote(map[string]any{"target_site_id": stranger.site.SiteID, "apply": true, "revision": strangerBefore.Revision}, 404, "PROMOTE_TARGET_UNKNOWN")
	if after := stranger.draft(); after.Revision != strangerBefore.Revision {
		t.Fatalf("another organisation's draft changed: %+v", after)
	}
	test.promote(map[string]any{"target_site_id": test.site.SiteID}, 409, "PROMOTE_SAME_ENVIRONMENT")
	other := h.place(test.tenant, "production", "other.example.com")
	test.promote(map[string]any{"target_environment_id": other.EnvironmentID}, 404, "PROMOTE_TARGET_UNKNOWN")
	test.promote(map[string]any{}, 400, "PROMOTE_TARGET_REQUIRED")
	test.promote(map[string]any{"target_site_id": prod.site.SiteID, "target_environment_id": prod.site.EnvironmentID}, 400, "PROMOTE_TARGET_REQUIRED")
	test.promote(map[string]any{"target_site_id": "not-a-uuid"}, 404, "PROMOTE_TARGET_UNKNOWN")
	reader, _ := test.member(core.RoleReadOnly)
	expect(t, reader.Do("POST", test.base+"/promote", map[string]any{"target_site_id": prod.site.SiteID}), 403, "PERMISSION_DENIED", "read-only member")
	scoped := h.apiKey(test.tenant, test.site.EnvironmentID, core.PolicyRead, core.PolicyWrite)
	before := prod.draft()
	expect(t, scoped.Do("POST", test.base+"/promote", map[string]any{"target_site_id": prod.site.SiteID, "apply": true, "revision": before.Revision}), 404, "PROMOTE_TARGET_UNKNOWN", "environment-scoped key into another environment")
	expect(t, scoped.Do("POST", test.base+"/promote", map[string]any{"target_environment_id": prod.site.EnvironmentID}), 404, "PROMOTE_TARGET_UNKNOWN", "environment-scoped key by hostname")
	var targets struct {
		Items []struct {
			SiteID string `json:"site_id"`
		} `json:"items"`
	}
	expect(t, scoped.Do("GET", test.base+"/promote/targets", nil), 200, "", "targets for a scoped key").JSON(t, &targets)
	if len(targets.Items) != 0 {
		t.Fatalf("a scoped key must not see targets in other environments: %+v", targets.Items)
	}
	if after := prod.draft(); after.Revision != before.Revision {
		t.Fatalf("scoped key changed another environment: %+v", after)
	}
	wide := h.apiKey(test.tenant, "", core.PolicyRead, core.PolicyWrite)
	expect(t, wide.Do("POST", test.base+"/promote", map[string]any{"target_site_id": prod.site.SiteID, "apply": true, "revision": before.Revision}), 200, "", "unscoped key")
}

func TestPromoteTargetsListOtherEnvironmentsWithTheSameHostnameFirst(t *testing.T) {
	h := setup(t)
	test := h.tenant("test")
	other := h.place(test.tenant, "staging", "api.example.com")
	prod := test.sibling("production")
	h.tenant("production")
	var targets struct {
		Items []struct {
			SiteID       string `json:"site_id"`
			SameHostname bool   `json:"same_hostname"`
		} `json:"items"`
	}
	expect(t, test.owner.Do("GET", test.base+"/promote/targets", nil), 200, "", "targets").JSON(t, &targets)
	if len(targets.Items) != 2 || targets.Items[0].SiteID != prod.site.SiteID || !targets.Items[0].SameHostname || targets.Items[1].SiteID != other.SiteID || targets.Items[1].SameHostname {
		t.Fatalf("expected the matching site first and no foreign or same-environment sites: %+v", targets.Items)
	}
}
