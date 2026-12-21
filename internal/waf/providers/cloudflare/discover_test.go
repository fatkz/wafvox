package cloudflare

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/cloudflare/cloudflarefake"
)

const (
	discoverSpareList = "5c0fc9fa937b11eaa1b71c4d701ab86f"
	discoverHostList  = "6c0fc9fa937b11eaa1b71c4d701ab870"
)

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

func TestDiscoverListsAccountsBeforeAnAccountIsChosen(t *testing.T) {
	r := newRig(t)
	r.fake.ResetCalls()
	found, err := waf.Discover(context.Background(), Provider, map[string]string{"token_ref": vaultRef}, r.deps(r.web.URL))
	if err != nil {
		t.Fatal(err)
	}
	if len(found.Resources) != 1 || found.Resources[0].Kind != KindAccount || found.Resources[0].ID != cloudflarefake.AccountID || found.Resources[0].Name != cloudflarefake.AccountName ||
		!found.Resources[0].Selectable || found.Resources[0].Settings["account_id"] != cloudflarefake.AccountID {
		t.Fatalf("the reachable account must be offered as a choice: %+v", found.Resources)
	}
	if !slices.Equal(discoverCodes(found), []string{"ACCOUNT_ID_REQUIRED", "ZONE_ID_REQUIRED"}) {
		t.Fatalf("missing prerequisites must be stated: %+v", found.Issues)
	}
	for _, call := range r.fake.Calls() {
		if call.Method != http.MethodGet {
			t.Fatalf("discovery must be read-only, saw %s %s", call.Method, call.Path)
		}
	}
}

func TestDiscoverListsZonesListsAndRulesReadOnly(t *testing.T) {
	r := newRig(t)
	r.fake.AddList(discoverSpareList, "wafvox_spare", "ip")
	r.fake.AddList(discoverHostList, "partner_hosts", "hostname")
	r.fake.SetRules(
		cloudflarefake.Rule{ID: "4a03d665bac047339bb530ecb439a90e", Action: "skip", Enabled: true, Expression: `(http.host eq "status.example.com")`, Description: "status bypass"},
		cloudflarefake.Rule{ID: cloudflarefake.RuleID, Action: "block", Enabled: true, Expression: cloudflarefake.Expression(cloudflarefake.Host, cloudflarefake.Method, cloudflarefake.Path, cloudflarefake.ListName), Description: "search block"},
		cloudflarefake.Rule{ID: "5a03d665bac047339bb530ecb439a90f", Action: "block", Enabled: false, Expression: `(ip.src in $wafvox_spare)`, Description: ""},
	)
	r.fake.ResetCalls()
	settings := map[string]string{"token_ref": vaultRef, "account_id": cloudflarefake.AccountID, "zone_id": cloudflarefake.ZoneID}
	found, err := waf.Discover(context.Background(), Provider, settings, r.deps(r.web.URL))
	if err != nil {
		t.Fatal(err)
	}
	kinds := discoverKinds(found)
	if len(kinds[KindZone]) != 1 || kinds[KindZone][0].Settings["zone_id"] != cloudflarefake.ZoneID || kinds[KindZone][0].Name != cloudflarefake.Host {
		t.Fatalf("the zone must be listed with the setting it fills: %+v", kinds[KindZone])
	}
	if len(kinds[KindList]) != 3 {
		t.Fatalf("all lists of the account must be listed: %+v", kinds[KindList])
	}
	for _, list := range kinds[KindList] {
		if list.Settings["list_id"] != list.ID || list.Selectable != (list.ID != discoverHostList) {
			t.Fatalf("only IP lists may be selectable: %+v", list)
		}
	}
	if len(kinds[KindRule]) != 3 {
		t.Fatalf("all custom rules must be listed: %+v", kinds[KindRule])
	}
	for _, rule := range kinds[KindRule] {
		if rule.Settings["rule_id"] != rule.ID || rule.Selectable != (rule.ID == cloudflarefake.RuleID) {
			t.Fatalf("only an enabled block rule may be selectable: %+v", rule)
		}
		if rule.Name == "" || !strings.Contains(rule.Detail, ": ") {
			t.Fatalf("a rule must carry a name and its expression: %+v", rule)
		}
	}
	if len(found.Issues) != 0 || found.Truncated {
		t.Fatalf("a full listing must report no issue: %+v", found)
	}
	calls := r.fake.Calls()
	if len(calls) != 3 {
		t.Fatalf("expected three read calls, saw %d", len(calls))
	}
	for _, call := range calls {
		if call.Method != http.MethodGet || call.Body != "" || call.Header.Get("Authorization") != "Bearer "+cloudflarefake.Token {
			t.Fatalf("discovery must use authenticated GET requests without a body: %s %s", call.Method, call.Path)
		}
	}
	if items := r.fake.Items(); len(items) != 0 || r.fake.Writes() != 0 {
		t.Fatalf("discovery must not write to the provider")
	}
}

func TestDiscoverReportsPartialPermissionsAndRefusesBadInput(t *testing.T) {
	r := newRig(t)
	r.fake.Deny("lists")
	settings := map[string]string{"token_ref": vaultRef, "account_id": cloudflarefake.AccountID, "zone_id": cloudflarefake.ZoneID}
	found, err := waf.Discover(context.Background(), Provider, settings, r.deps(r.web.URL))
	if err != nil {
		t.Fatal(err)
	}
	if kinds := discoverKinds(found); len(kinds[KindList]) != 0 || len(kinds[KindZone]) != 1 || len(kinds[KindRule]) != 1 {
		t.Fatalf("a denied listing must not hide the readable ones: %+v", found.Resources)
	}
	if !slices.Equal(discoverCodes(found), []string{"LISTS_NOT_READABLE"}) || found.Issues[0].Detail == "" {
		t.Fatalf("the denied listing must be explained: %+v", found.Issues)
	}
	r.fake.Revoke()
	if _, err := waf.Discover(context.Background(), Provider, settings, r.deps(r.web.URL)); waf.KindOf(err) != waf.Auth {
		t.Fatalf("a revoked token must fail discovery as an authorization error: %v", err)
	}
	other := map[string]string{"token_ref": vaultRef, "account_id": cloudflarefake.AccountID, "zone_id": strings.Repeat("a", 32)}
	r2 := newRig(t)
	unknown, err := waf.Discover(context.Background(), Provider, other, r2.deps(r2.web.URL))
	if err != nil || !slices.Contains(discoverCodes(unknown), "RULES_NOT_FOUND") {
		t.Fatalf("an unknown zone must be reported without failing the listing: %+v %v", unknown, err)
	}
	for name, bad := range map[string]map[string]string{
		"missing reference": {"account_id": cloudflarefake.AccountID},
		"malformed account": {"token_ref": vaultRef, "account_id": "../zones"},
		"malformed zone":    {"token_ref": vaultRef, "zone_id": "abc"},
	} {
		r2.fake.ResetCalls()
		if _, err := waf.Discover(context.Background(), Provider, bad, r2.deps(r2.web.URL)); waf.KindOf(err) != waf.Rejected {
			t.Fatalf("%s: expected a refusal, got %v", name, err)
		}
		if len(r2.fake.Calls()) != 0 {
			t.Fatalf("%s: refused input must not reach the provider", name)
		}
	}
}

func TestDiscoverCapsLongZoneListings(t *testing.T) {
	r := newRig(t)
	for index := range 230 {
		r.fake.AddZone(fmt.Sprintf("%032x", index+1), fmt.Sprintf("site-%03d.example.com", index))
	}
	found, err := waf.Discover(context.Background(), Provider, map[string]string{"token_ref": vaultRef, "account_id": cloudflarefake.AccountID}, r.deps(r.web.URL))
	if err != nil {
		t.Fatal(err)
	}
	if !found.Truncated || len(found.Resources) != 200 {
		t.Fatalf("a long listing must be capped and marked truncated: %d %v", len(found.Resources), found.Truncated)
	}
}
