package policies_test

import (
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

type learningDraft struct {
	Revision int64 `json:"revision"`
	Learning *bool `json:"learning"`
}

func (k *kit) learningDraft() learningDraft {
	k.h.t.Helper()
	var out learningDraft
	expect(k.h.t, k.owner.Do("GET", k.base+"/draft", nil), 200, "", "draft read").JSON(k.h.t, &out)
	return out
}

func (k *kit) bundleOf(id string) *policy.Bundle {
	k.h.t.Helper()
	var envelope []byte
	k.h.scalar(k.tenant, "SELECT envelope FROM waf.policy_versions WHERE id = $1", &envelope, id)
	bundle, err := policy.Open(envelope, k.h.public, policy.Scope{Tenant: k.tenant.OrgID, Environment: k.site.EnvironmentID, Site: k.site.SiteID})
	if err != nil {
		k.h.t.Fatalf("the published envelope does not open: %v", err)
	}
	return bundle
}

func TestLearningIsOffForEverySiteUntilItIsSwitchedOn(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	first := k.learningDraft()
	if first.Learning == nil || *first.Learning {
		t.Fatalf("a new site must report learning off: %+v", first)
	}
	k.seed()
	if k.bundleOf(k.tested().ID).Site.Learning {
		t.Fatal("a version built from a draft without learning carries learning")
	}
}

func TestLearningNeedsThePermissionToPublishAndAValidRequest(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	path := k.base + "/draft/learning"
	developer, _ := k.member(core.RoleDeveloper)
	reader, _ := k.member(core.RoleReadOnly)
	expect(t, developer.Do("PATCH", path, map[string]any{"revision": 0, "learning": true}), 403, "PERMISSION_DENIED", "a role that writes drafts but does not publish")
	expect(t, reader.Do("PATCH", path, map[string]any{"revision": 0, "learning": true}), 403, "PERMISSION_DENIED", "a read-only role")
	if got := k.learningDraft(); *got.Learning || got.Revision != 0 {
		t.Fatalf("a refused change touched the draft: %+v", got)
	}
	expect(t, k.owner.Do("PATCH", path, map[string]any{"revision": 0}), 400, "LEARNING_INVALID", "missing value")
	expect(t, k.owner.Do("PATCH", path, map[string]any{"learning": true}), 400, "REVISION_INVALID", "missing revision")
	expect(t, k.owner.Do("PATCH", path, map[string]any{"revision": 9, "learning": true}), 409, "DRAFT_CHANGED", "stale revision")
	publisher, _ := k.member(core.RolePublisher)
	expect(t, publisher.Do("PATCH", path, map[string]any{"revision": 0, "learning": true}), 200, "", "a role that publishes")
	if got := k.learningDraft(); !*got.Learning || got.Revision != 1 {
		t.Fatalf("the accepted change is not in the draft: %+v", got)
	}
}

func TestLearningIsAuditedAndPublishedThroughTheSignedVersion(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.seed()
	before := k.tested()
	path := k.base + "/draft/learning"
	expect(t, k.owner.Do("PATCH", path, map[string]any{"revision": k.draft().Revision, "learning": true}), 200, "", "learning on with an enforced route in the draft")
	if k.bundleOf(before.ID).Site.Learning {
		t.Fatal("switching learning on changed a version that was already built")
	}
	on := k.tested()
	bundle := k.bundleOf(on.ID)
	if !bundle.Site.Learning || len(bundle.Routes) != 1 || bundle.Routes[0].Mode != "enforce" {
		t.Fatalf("the version built after the switch must carry learning and leave the routes alone: %+v", bundle.Site)
	}
	if kept := k.put(searchRoute(t, 50)); len(kept.Routes) != 1 {
		t.Fatalf("route write: %+v", kept)
	}
	if got := k.learningDraft(); !*got.Learning {
		t.Fatal("a route change switched learning off")
	}
	expect(t, k.owner.Do("PATCH", path, map[string]any{"revision": k.draft().Revision, "learning": false}), 200, "", "learning off")
	if k.bundleOf(k.tested().ID).Site.Learning {
		t.Fatal("the version built after switching learning off still carries it")
	}
	rows := actions(h.audit(k.tenant), "policy.learning_update")
	if len(rows) != 2 || !strings.Contains(rows[0].Summary, `"learning": true`) || !strings.Contains(rows[1].Summary, `"learning": false`) {
		t.Fatalf("every change of learning must leave its own audit entry: %+v", rows)
	}
	for _, row := range rows {
		if row.TargetID != k.site.SiteID || row.ActorID != k.tenant.UserID {
			t.Fatalf("audit entry does not name the site and the actor: %+v", row)
		}
	}
}

func TestANewSiteCanPublishLearningBeforeItHasARoute(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	expect(t, k.owner.Do("POST", k.base+"/versions", nil), 409, "DRAFT_EMPTY", "version from an empty draft without learning")
	expect(t, k.owner.Do("PATCH", k.base+"/draft/learning", map[string]any{"revision": 0, "learning": true}), 200, "", "learning on for a site without routes")
	tested := k.tested()
	bundle := k.bundleOf(tested.ID)
	if !bundle.Site.Learning || len(bundle.Routes) != 0 {
		t.Fatalf("the learning-only version: %+v", bundle)
	}
	active := k.full(tested.ID)
	if active.State != "active" {
		t.Fatalf("the learning-only version did not become active: %+v", active)
	}
}

func TestVersionListTellsWhichVersionsCarryLearning(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	expect(t, k.owner.Do("PATCH", k.base+"/draft/learning", map[string]any{"revision": 0, "learning": true}), 200, "", "learning on")
	learning := k.full(k.tested().ID)
	k.put(searchRoute(t, 50))
	expect(t, k.owner.Do("PATCH", k.base+"/draft/learning", map[string]any{"revision": k.draft().Revision, "learning": false}), 200, "", "learning off")
	enforcing := k.build()
	var listed []struct {
		ID       string `json:"id"`
		State    string `json:"state"`
		Learning *bool  `json:"learning"`
	}
	expect(t, k.owner.Do("GET", k.base+"/versions", nil), 200, "", "version list").JSON(t, &listed)
	seen := map[string]bool{}
	for _, item := range listed {
		if item.Learning == nil {
			t.Fatalf("version %s does not say whether it carries learning", item.ID)
		}
		seen[item.ID] = *item.Learning
	}
	if value, ok := seen[learning.ID]; !ok || !value {
		t.Fatalf("the active learning version is not listed as learning: %+v", listed)
	}
	if value, ok := seen[enforcing.ID]; !ok || value {
		t.Fatalf("the version built after learning was switched off is listed as learning: %+v", listed)
	}
}
