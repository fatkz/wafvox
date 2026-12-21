package policies_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/policy"
)

func TestConcurrentBuildsGetConsecutiveSerialsAndSignedEnvelopes(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.put(searchRoute(t, 100))
	const builders = 8
	clients := make([]*coretest.Client, builders)
	for index := range clients {
		clients[index] = k.login(k.tenant.UserID)
	}
	results := make([]coretest.Result, builders)
	var wg sync.WaitGroup
	for index := range builders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[index] = clients[index].Do("POST", k.base+"/versions", map[string]string{"note": "Concurrent build"})
		}()
	}
	wg.Wait()
	serials := []int64{}
	built := map[int64]versionView{}
	for _, got := range results {
		var out versionView
		expect(t, got, 201, "", "concurrent version creation").JSON(t, &out)
		if out.State != "built" || out.Source != "draft" || out.Note != "Concurrent build" || out.CreatedBy != k.tenant.UserID || out.Routes != 1 || !core.UUID.MatchString(out.ID) || out.CreatedAt != h.clock.Now().Format(time.RFC3339) {
			t.Fatalf("unexpected version summary: %s", got.Body)
		}
		if out.RollbackOf != nil || out.TestedAt != nil || out.ApprovedBy != nil || out.ApprovedAt != nil || out.ActivatedAt != nil {
			t.Fatalf("new version should not carry later-stage fields: %s", got.Body)
		}
		if strings.Contains(string(got.Body), "envelope") || strings.Contains(string(got.Body), "signature") {
			t.Fatalf("version summary should not carry the signed envelope: %s", got.Body)
		}
		serials = append(serials, out.Serial)
		built[out.Serial] = out
	}
	slices.Sort(serials)
	if !slices.Equal(serials, []int64{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("concurrent builds should receive consecutive and distinct sequence numbers: %v", serials)
	}
	scope := policy.Scope{Tenant: k.tenant.OrgID, Environment: k.site.EnvironmentID, Site: k.site.SiteID}
	for serial, item := range built {
		if item.Label != "rev-"+strconv.FormatInt(serial, 10) {
			t.Fatalf("label should derive from the sequence number: %+v", item)
		}
		var envelope []byte
		h.scalar(k.tenant, "SELECT envelope FROM waf.policy_versions WHERE id = $1", &envelope, item.ID)
		sum := sha256.Sum256(envelope)
		if item.Checksum != hex.EncodeToString(sum[:]) {
			t.Fatalf("checksum should be the SHA-256 digest of the envelope: %+v", item)
		}
		bundle, err := policy.Open(envelope, h.public, scope)
		if err != nil {
			t.Fatalf("envelope should open with the public key and scope: %v", err)
		}
		if bundle.Serial != serial || bundle.Version != item.Label || bundle.Tenant != k.tenant.OrgID || bundle.Environment != k.site.EnvironmentID || bundle.Site.ID != k.site.SiteID {
			t.Fatalf("unexpected bundle ID: %+v", bundle)
		}
		if !slices.Equal(bundle.Site.Hosts, []string{"shop.example.com"}) || bundle.Site.Origin.URL != "https://origin.internal:8443" || bundle.Site.Origin.ServerName != "origin.internal" {
			t.Fatalf("unexpected bundle site info: %+v", bundle.Site)
		}
		if bundle.Security != (policy.Security{CRSVersion: policy.CRSVersion, Paranoia: 1, AnomalyThreshold: 5}) || !bundle.IssuedAt.Equal(h.clock.Now()) || len(bundle.Routes) != 1 || bundle.Routes[0].ID != "search-v1" {
			t.Fatalf("unexpected bundle content: %+v", bundle)
		}
		for name, foreign := range map[string]policy.Scope{
			"another site":         {Tenant: scope.Tenant, Environment: scope.Environment, Site: unknownID},
			"another environment":  {Tenant: scope.Tenant, Environment: unknownID, Site: scope.Site},
			"another organization": {Tenant: unknownID, Environment: scope.Environment, Site: scope.Site},
		} {
			if _, err := policy.Open(envelope, h.public, foreign); err == nil {
				t.Fatalf("envelope should not open with the %s scope", name)
			}
		}
		other, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Open(envelope, other, scope); err == nil {
			t.Fatal("envelope should not open with another key")
		}
	}
	var listed []versionView
	expect(t, k.owner.Do("GET", k.base+"/versions?limit=3", nil), 200, "", "version list").JSON(t, &listed)
	if len(listed) != 3 || listed[0].Serial != 8 || listed[1].Serial != 7 || listed[2].Serial != 6 || listed[0].Bundle != nil {
		t.Fatalf("version list should start from the newest and not carry the bundle: %+v", listed)
	}
	expect(t, k.owner.Do("GET", k.base+"/versions?limit=3&after="+listed[2].ID, nil), 200, "", "version list continuation").JSON(t, &listed)
	if len(listed) != 3 || listed[0].Serial != 5 || listed[2].Serial != 3 {
		t.Fatalf("unexpected page after the cursor: %+v", listed)
	}
	expect(t, k.owner.Do("GET", k.base+"/versions", nil), 200, "", "full version list").JSON(t, &listed)
	if len(listed) != 8 {
		t.Fatalf("default limit should return all eight versions: %d", len(listed))
	}
	expect(t, k.owner.Do("GET", k.base+"/versions?after="+unknownID, nil), 200, "", "unknown cursor").JSON(t, &listed)
	if len(listed) != 0 {
		t.Fatalf("unknown cursor should return an empty list: %+v", listed)
	}
	expect(t, k.owner.Do("GET", k.base+"/versions?limit=0", nil), 400, "LIMIT_INVALID", "invalid limit")
	expect(t, k.owner.Do("GET", k.base+"/versions?after=abc", nil), 400, "CURSOR_INVALID", "invalid cursor")
	got := expect(t, k.owner.Do("GET", k.base+"/versions/"+built[3].ID, nil), 200, "", "version detail")
	var detail versionView
	got.JSON(t, &detail)
	if detail.Serial != 3 || !strings.Contains(string(detail.Bundle), `"search-v1"`) || detail.TestSummary == nil || detail.TestSummary.Total != 0 {
		t.Fatalf("version detail should carry the bundle and the test summary: %s", got.Body)
	}
	if strings.Contains(string(got.Body), "envelope") || strings.Contains(string(got.Body), "signature") || strings.Contains(string(got.Body), "payload") {
		t.Fatalf("version detail should not carry the signed envelope: %s", got.Body)
	}
	expect(t, k.owner.Do("GET", k.base+"/versions/"+unknownID, nil), 404, "VERSION_UNKNOWN", "unknown version")
	expect(t, k.owner.Do("GET", k.base+"/versions/invalid", nil), 404, "VERSION_UNKNOWN", "invalid version ID")
	expect(t, k.owner.Do("POST", k.base+"/versions", map[string]string{"note": strings.Repeat("a", 251)}), 400, "NOTE_INVALID", "long note")
	expect(t, k.owner.Do("POST", k.base+"/versions", map[string]string{"note": "line\nbreak"}), 400, "NOTE_INVALID", "note with control character")
	rows := actions(h.audit(k.tenant), "policy.build")
	if len(rows) != builders {
		t.Fatalf("every build should leave an audit row: %d", len(rows))
	}
	for _, row := range rows {
		if !strings.Contains(row.Summary, `"routes": 1`) || !strings.Contains(row.Summary, `"label": "rev-`) || strings.Contains(row.Summary, "max_length") {
			t.Fatalf("build audit row should carry only IDs and counts: %+v", row)
		}
	}
}

func TestPipelineInTestEnvironment(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	k.put(searchRoute(t, 100))
	first := k.build()
	if first.Serial != 1 || first.State != "built" {
		t.Fatalf("first version: %+v", first)
	}
	path := k.base + "/versions/" + first.ID
	expect(t, k.owner.Do("POST", path+"/test", nil), 409, "NO_TESTS", "testing without tests")
	if seen := k.version(first.ID); seen.State != "built" || seen.TestedAt != nil {
		t.Fatalf("version should stay built when there are no tests: %+v", seen)
	}
	k.record("script", probe("q", "<script>alert(1)</script>"), "block", "SECURITY_XSS")
	k.record("page", probe("q", "book", "page", "0"), "block", "PAGE_TYPE")
	k.record("wrong expectation", probe("q", "book"), "block", "")
	refused := expect(t, k.owner.Do("POST", path+"/test", nil), 409, "TESTS_FAILED", "failing test")
	summary := problemOf(t, refused).TestSummary
	if summary == nil || summary.Total != 3 || summary.Passed != 1 || len(summary.Failed) != 2 {
		t.Fatalf("failed test summary: %s", refused.Body)
	}
	if got := summary.Failed[0]; got != (failureView{Name: "page", Expected: "block", ExpectedReason: "PAGE_TYPE", GotAction: "block", GotReason: "PAGE_RANGE"}) {
		t.Fatalf("reason mismatch report: %+v", got)
	}
	if got := summary.Failed[1]; got != (failureView{Name: "wrong expectation", Expected: "block", GotAction: "allow", GotReason: "POLICY_OK"}) {
		t.Fatalf("action mismatch report: %+v", got)
	}
	if strings.Contains(string(refused.Body), "alert(1)") {
		t.Fatalf("test summary should not carry request values: %s", refused.Body)
	}
	if seen := k.version(first.ID); seen.State != "built" || seen.TestedAt == nil || seen.TestSummary == nil || seen.TestSummary.Total != 3 || len(seen.TestSummary.Failed) != 2 {
		t.Fatalf("failed test summary should be stored and the version should stay built: %+v", seen)
	}
	expect(t, k.owner.Do("POST", path+"/observe", nil), 409, "STATE_INVALID", "shadowing an untested version")
	expect(t, k.owner.Do("POST", path+"/approve", nil), 409, "STATE_INVALID", "approving an untested version")
	expect(t, k.owner.Do("POST", path+"/rollout", map[string]string{"step": "full"}), 409, "STATE_INVALID", "rolling out an untested version")
	expect(t, k.owner.Do("POST", path+"/cancel", nil), 409, "NOT_CANCELLABLE", "cancelling an untested version")
	k.record("page", probe("q", "book", "page", "0"), "block", "PAGE_RANGE")
	k.record("wrong expectation", probe("q", "book"), "allow", "")
	var tested versionView
	expect(t, k.owner.Do("POST", path+"/test", nil), 200, "", "passing test").JSON(t, &tested)
	if tested.State != "tested" || tested.TestedAt == nil || tested.TestSummary == nil || tested.TestSummary.Total != 3 || tested.TestSummary.Passed != 3 || len(tested.TestSummary.Failed) != 0 {
		t.Fatalf("version after passing test: %+v", tested)
	}
	if observing := k.act(first.ID, "observe", nil); observing.State != "observing" {
		t.Fatalf("shadow status: %+v", observing)
	}
	if status := k.rollout(); status.Shadow == nil || *status.Shadow != (pointerView{ID: first.ID, Label: "rev-1", Serial: 1}) || status.Active != nil || status.Canary != nil || len(status.Agents) != 0 {
		t.Fatalf("rollout status after shadow: %+v", status)
	}
	approved := k.act(first.ID, "approve", nil)
	if approved.State != "approved" || approved.ApprovedBy == nil || *approved.ApprovedBy != k.tenant.UserID || approved.ApprovedAt == nil {
		t.Fatalf("creator should be able to approve in the test environment: %+v", approved)
	}
	if status := k.rollout(); status.Shadow != nil {
		t.Fatalf("approval should end the shadow: %+v", status)
	}
	expect(t, k.owner.Do("POST", path+"/approve", nil), 409, "STATE_INVALID", "second approval")
	expect(t, k.owner.Do("POST", path+"/rollout", map[string]string{"step": "canary"}), 409, "NO_AGENTS", "canary without agents")
	expect(t, k.owner.Do("POST", path+"/rollout", map[string]string{"step": "half"}), 400, "STEP_INVALID", "unknown step")
	expect(t, k.owner.Do("POST", path+"/rollout", map[string]string{}), 400, "STEP_INVALID", "rollout without step")
	if seen := k.version(first.ID); seen.State != "approved" {
		t.Fatalf("rejected rollout should not change the state: %+v", seen)
	}
	h.clock.Advance(time.Minute)
	active := k.full(first.ID)
	if active.State != "active" || active.ActivatedAt == nil || *active.ActivatedAt != h.clock.Now().Format(time.RFC3339) {
		t.Fatalf("version after full rollout: %+v", active)
	}
	if status := k.rollout(); status.Active == nil || status.Active.ID != first.ID || status.Canary != nil || status.Shadow != nil {
		t.Fatalf("rollout status after full rollout: %+v", status)
	}
	expect(t, k.owner.Do("POST", path+"/rollout", map[string]string{"step": "full"}), 409, "STATE_INVALID", "rolling out the active version again")
	expect(t, k.owner.Do("POST", path+"/test", nil), 409, "STATE_INVALID", "testing the active version again")
	second := k.tested()
	if second.Serial != 2 {
		t.Fatalf("second version sequence number: %+v", second)
	}
	if promoted := k.full(second.ID); promoted.State != "active" || promoted.ApprovedBy != nil {
		t.Fatalf("rollout without approval should be possible in the test environment: %+v", promoted)
	}
	if seen := k.version(first.ID); seen.State != "superseded" {
		t.Fatalf("previous active version should be superseded: %+v", seen)
	}
	older, newer := k.tested(), k.tested()
	k.full(newer.ID)
	for _, step := range []string{"canary", "full"} {
		expect(t, k.owner.Do("POST", k.base+"/versions/"+older.ID+"/rollout", map[string]string{"step": step}), 409, "VERSION_STALE", "rolling out a sequence number older than the active version "+step)
	}
	if status := k.rollout(); status.Active == nil || status.Active.ID != newer.ID {
		t.Fatalf("rejected old version should not change the active version: %+v", status)
	}
	if watched := k.act(older.ID, "observe", nil); watched.State != "observing" {
		t.Fatalf("version with an old sequence number should be shadowable: %+v", watched)
	}
	rows := h.audit(k.tenant)
	counts := map[string]int{}
	for _, row := range rows {
		counts[row.Action]++
		if strings.HasPrefix(row.Action, "policy.") && (strings.Contains(row.Summary, "alert(1)") || strings.Contains(row.Summary, "max_length")) {
			t.Fatalf("audit row carries request or route content: %+v", row)
		}
	}
	want := map[string]int{"policy.build": 4, "policy.test": 5, "policy.observe": 2, "policy.approve": 1, "policy.rollout": 3}
	for action, total := range want {
		if counts[action] != total {
			t.Fatalf("for %s expected %d audit rows but saw %d: %+v", action, total, counts[action], rows)
		}
	}
	for _, row := range actions(rows, "policy.rollout") {
		if !strings.Contains(row.Summary, `"step": "full"`) {
			t.Fatalf("rollout audit row should carry the step: %+v", row)
		}
	}
	if failed := actions(rows, "policy.test")[0]; !strings.Contains(failed.Summary, `"failed": 2`) || !strings.Contains(failed.Summary, `"total": 3`) || failed.TargetID != first.ID {
		t.Fatalf("test audit row should carry the counts: %+v", failed)
	}
}

func TestPipelineInProductionNeedsSecondApprover(t *testing.T) {
	h := setup(t)
	k := h.tenant("production")
	developerClient, developer := k.member(core.RoleDeveloper)
	publisher, _ := k.member(core.RolePublisher)
	adminClient, admin := k.member(core.RoleAdmin)
	dev := k.with(developerClient)
	dev.seed()
	unready := dev.build()
	first := dev.tested()
	if first.CreatedBy != developer.UserID {
		t.Fatalf("person who created the version should be recorded: %+v", first)
	}
	path := k.base + "/versions/" + first.ID
	for _, step := range []string{"canary", "full"} {
		expect(t, publisher.Do("POST", path+"/rollout", map[string]string{"step": step}), 409, "APPROVAL_REQUIRED", "without approval in production "+step)
		expect(t, publisher.Do("POST", k.base+"/versions/"+unready.ID+"/rollout", map[string]string{"step": step}), 409, "APPROVAL_REQUIRED", "untested in production "+step)
	}
	observing := k.with(publisher).act(first.ID, "observe", nil)
	if observing.State != "observing" {
		t.Fatalf("publisher should be able to start shadow: %+v", observing)
	}
	expect(t, publisher.Do("POST", path+"/rollout", map[string]string{"step": "full"}), 409, "APPROVAL_REQUIRED", "rolling out a version in shadow in production")
	expect(t, developerClient.Do("POST", path+"/approve", nil), 403, "PERMISSION_DENIED", "developer approval")
	expect(t, publisher.Do("POST", path+"/approve", nil), 403, "PERMISSION_DENIED", "publisher approval")
	own := k.with(adminClient).tested()
	expect(t, adminClient.Do("POST", k.base+"/versions/"+own.ID+"/approve", nil), 403, "SECOND_APPROVER_REQUIRED", "approving one's own version in production")
	if seen := k.version(own.ID); seen.State != "tested" || seen.ApprovedBy != nil {
		t.Fatalf("rejected approval should not change the state: %+v", seen)
	}
	h.clock.Advance(11 * time.Minute)
	expect(t, adminClient.Do("POST", path+"/approve", nil), 403, "REAUTH_REQUIRED", "approval without re-verification")
	if seen := k.with(publisher).version(first.ID); seen.State != "observing" {
		t.Fatalf("re-verification rejection should not change the state: %+v", seen)
	}
	key := h.apiKey(k.tenant, "", core.PolicyApprove, core.PolicyPublish)
	expect(t, key.Do("POST", path+"/approve", nil), 403, "SESSION_REQUIRED", "approval with an API key")
	fresh := k.with(k.login(admin.UserID))
	approved := fresh.act(first.ID, "approve", nil)
	if approved.State != "approved" || approved.ApprovedBy == nil || *approved.ApprovedBy != admin.UserID || approved.ApprovedAt == nil || *approved.ApprovedAt != h.clock.Now().Format(time.RFC3339) {
		t.Fatalf("second person's approval should be recorded: %+v", approved)
	}
	owner := k.with(k.login(k.tenant.UserID))
	if status := owner.rollout(); status.Shadow != nil {
		t.Fatalf("approval should end the shadow: %+v", status)
	}
	if other := owner.act(own.ID, "approve", nil); other.State != "approved" || *other.ApprovedBy != k.tenant.UserID {
		t.Fatalf("another person should be able to approve the admin's version: %+v", other)
	}
	expect(t, publisher.Do("POST", path+"/rollout", map[string]string{"step": "full"}), 409, "SITE_NOT_READY", "enforcement before a green connection test in production")
	readied := false
	h.scalar(k.tenant, "UPDATE waf.sites SET enforcement_ready = true WHERE id = $1 RETURNING enforcement_ready", &readied, k.site.SiteID)
	expect(t, publisher.Do("POST", path+"/rollout", map[string]string{"step": "canary"}), 409, "NO_AGENTS", "canary without agents in production")
	var active versionView
	expect(t, publisher.Do("POST", path+"/rollout", map[string]string{"step": "full"}), 200, "", "rolling out an approved version").JSON(t, &active)
	if active.State != "active" || active.ActivatedAt == nil {
		t.Fatalf("approved version should be rollable: %+v", active)
	}
	rows := actions(h.audit(k.tenant), "policy.approve")
	if len(rows) != 2 || rows[0].ActorID != admin.UserID || rows[0].TargetID != first.ID || rows[1].ActorID != k.tenant.UserID || !strings.Contains(rows[0].Summary, `"label": "rev-2"`) {
		t.Fatalf("approval audit rows: %+v", rows)
	}
}
