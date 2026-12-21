package awswaf

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/awswaf/awswaffake"
)

func discoverSettings(extra map[string]string) map[string]string {
	out := map[string]string{"role_ref": roleRef, "scope": "REGIONAL", "region": awswaffake.Region}
	for key, value := range extra {
		out[key] = value
	}
	return out
}

func discoverKinds(found waf.Discovery) map[string][]waf.Resource {
	out := map[string][]waf.Resource{}
	for _, resource := range found.Resources {
		out[resource.Kind] = append(out[resource.Kind], resource)
	}
	return out
}

func discoverCodes(found waf.Discovery) []string {
	out := []string{}
	for _, issue := range found.Issues {
		out = append(out, issue.Code)
	}
	slices.Sort(out)
	return out
}

func TestDiscoverListsIPSetsAndWebACLsReadOnly(t *testing.T) {
	r := newRig(t)
	r.fake.AddIPSet("partner-allow", "0a1b2c3d-3333-4aaa-8bbb-000000000003")
	r.fake.AddWebACL("api-acl", "0a1b2c3d-4444-4aaa-8bbb-000000000004")
	r.fake.ResetCalls()
	found, err := waf.Discover(context.Background(), Provider, discoverSettings(nil), r.deps(keys("")))
	if err != nil {
		t.Fatal(err)
	}
	kinds := discoverKinds(found)
	if len(kinds[KindIPSet]) != 2 || len(kinds[KindWebACL]) != 2 || len(kinds[KindRule]) != 0 {
		t.Fatalf("IP sets and web ACLs must be listed: %+v", found.Resources)
	}
	for _, set := range kinds[KindIPSet] {
		if !set.Selectable || set.Settings["ip_set_id"] != set.ID || set.Settings["ip_set_name"] != set.Name || len(set.Settings) != 2 {
			t.Fatalf("an IP set must fill both its name and id: %+v", set)
		}
	}
	for _, acl := range kinds[KindWebACL] {
		if !acl.Selectable || acl.Settings["web_acl_id"] != acl.Name+"/"+acl.ID {
			t.Fatalf("a web ACL must fill the <name>/<id> form the connector requires: %+v", acl)
		}
	}
	if !slices.Equal(discoverCodes(found), []string{"WEB_ACL_ID_REQUIRED"}) {
		t.Fatalf("the missing web ACL must be stated: %+v", found.Issues)
	}
	wantOperations(t, r.operations(), "ListIPSets", "ListWebACLs")
	if r.fake.Updates() != 0 {
		t.Fatal("discovery must not write to the provider")
	}
}

func TestDiscoverListsRulesOfTheChosenWebACL(t *testing.T) {
	r := newRig(t)
	r.fake.ResetCalls()
	settings := discoverSettings(map[string]string{"web_acl_id": awswaffake.WebACLName + "/" + awswaffake.WebACLID})
	found, err := waf.Discover(context.Background(), Provider, settings, r.deps(keys("")))
	if err != nil {
		t.Fatal(err)
	}
	rules := discoverKinds(found)[KindRule]
	if len(rules) != 2 {
		t.Fatalf("every rule of the web ACL must be listed: %+v", rules)
	}
	for _, rule := range rules {
		if rule.Settings["rule_id"] != rule.Name || rule.Selectable != (rule.Name == awswaffake.RuleName) {
			t.Fatalf("only a block rule may be selectable: %+v", rule)
		}
	}
	if len(found.Issues) != 0 {
		t.Fatalf("a full listing must report no issue: %+v", found.Issues)
	}
	wantOperations(t, r.operations(), "ListIPSets", "ListWebACLs", "GetWebACL")
	arn := discoverSettings(map[string]string{"web_acl_id": r.fake.WebACLARN()})
	if again, err := waf.Discover(context.Background(), Provider, arn, r.deps(keys(""))); err != nil || len(discoverKinds(again)[KindRule]) != 2 {
		t.Fatalf("a full web ACL ARN must be accepted: %+v %v", again, err)
	}
}

func TestDiscoverReportsPartialPermissionsAndRefusesBadInput(t *testing.T) {
	r := newRig(t)
	r.fake.Deny("ListWebACLs")
	found, err := waf.Discover(context.Background(), Provider, discoverSettings(nil), r.deps(keys("")))
	if err != nil {
		t.Fatal(err)
	}
	if kinds := discoverKinds(found); len(kinds[KindIPSet]) != 1 || len(kinds[KindWebACL]) != 0 {
		t.Fatalf("a denied listing must not hide the readable one: %+v", found.Resources)
	}
	if !slices.Equal(discoverCodes(found), []string{"WEB_ACLS_NOT_READABLE", "WEB_ACL_ID_REQUIRED"}) {
		t.Fatalf("the denied listing must be explained: %+v", found.Issues)
	}
	r.fake.Deny("ListIPSets")
	if _, err := waf.Discover(context.Background(), Provider, discoverSettings(nil), r.deps(keys(""))); waf.KindOf(err) != waf.Auth {
		t.Fatalf("a credential without any list permission must fail as an authorization error: %v", err)
	}
	missing := discoverSettings(map[string]string{"web_acl_id": "other-acl/0a1b2c3d-9999-4aaa-8bbb-000000000009"})
	r2 := newRig(t)
	unknown, err := waf.Discover(context.Background(), Provider, missing, r2.deps(keys("")))
	if err != nil || !slices.Contains(discoverCodes(unknown), "WEB_ACL_NOT_FOUND") {
		t.Fatalf("an unknown web ACL must be reported without failing the listing: %+v %v", unknown, err)
	}
	for name, bad := range map[string]map[string]string{
		"missing reference": {"scope": "REGIONAL", "region": awswaffake.Region},
		"missing scope":     {"role_ref": roleRef, "region": awswaffake.Region},
		"malformed region":  {"role_ref": roleRef, "scope": "REGIONAL", "region": "evil.example.com"},
		"global mismatch":   {"role_ref": roleRef, "scope": "CLOUDFRONT", "region": awswaffake.Region},
		"bare web ACL id":   discoverSettings(map[string]string{"web_acl_id": awswaffake.WebACLID}),
	} {
		r3 := newRig(t)
		r3.fake.ResetCalls()
		if _, err := waf.Discover(context.Background(), Provider, bad, r3.deps(keys(""))); waf.KindOf(err) != waf.Rejected {
			t.Fatalf("%s: expected a refusal, got %v", name, err)
		}
		if len(r3.fake.Calls()) != 0 {
			t.Fatalf("%s: refused input must not reach the provider", name)
		}
	}
}

func TestDiscoverFollowsMarkersAndCapsLongListings(t *testing.T) {
	r := newRig(t)
	for index := range 250 {
		r.fake.AddIPSet(fmt.Sprintf("set-%03d", index), fmt.Sprintf("0a1b2c3d-5555-4aaa-8bbb-%012d", index))
	}
	r.fake.Deny("ListWebACLs")
	found, err := waf.Discover(context.Background(), Provider, discoverSettings(nil), r.deps(keys("")))
	if err != nil {
		t.Fatal(err)
	}
	if !found.Truncated || len(found.Resources) != 200 {
		t.Fatalf("a long listing must follow the marker and be capped: %d %v", len(found.Resources), found.Truncated)
	}
}
