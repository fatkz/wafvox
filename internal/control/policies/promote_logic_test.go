package policies

import (
	"slices"
	"testing"

	"wafcore/internal/policy"
)

func TestDiffPolicyNamesEveryRouteAndSetting(t *testing.T) {
	longest := 10
	base := policy.Route{ID: "search", Method: "GET", Path: "/search", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{{Name: "q", Type: "string", MaxLength: &longest}}}
	tighter := base
	tighter.Mode = "observe"
	tighter.Query = []policy.Param{{Name: "q", Type: "string"}}
	same := policy.Route{ID: "home", Method: "GET", Path: "/", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}}
	fresh := policy.Route{ID: "orders", Method: "POST", Path: "/orders", Mode: "observe", AdditionalQuery: "reject", Query: []policy.Param{}}
	gone := policy.Route{ID: "legacy", Method: "GET", Path: "/legacy", Mode: "enforce", AdditionalQuery: "allow", Query: []policy.Param{}}
	source := draft{Routes: []policy.Route{tighter, same, fresh}, Paranoia: 2, AnomalyThreshold: 5}
	target := draft{Routes: []policy.Route{gone, base, same}, Paranoia: 1, AnomalyThreshold: 5}
	diff := diffPolicy(source, target)
	if len(diff.Added) != 1 || diff.Added[0].ID != "orders" || diff.Added[0].Method != "POST" {
		t.Fatalf("added routes: %+v", diff.Added)
	}
	if len(diff.Removed) != 1 || diff.Removed[0].ID != "legacy" {
		t.Fatalf("removed routes: %+v", diff.Removed)
	}
	if len(diff.Changed) != 1 || diff.Changed[0].ID != "search" || !slices.Equal(diff.Changed[0].Changes, []string{"mode", "query"}) {
		t.Fatalf("changed routes should name the changed parts: %+v", diff.Changed)
	}
	if diff.Unchanged != 1 {
		t.Fatalf("unchanged count: %d", diff.Unchanged)
	}
	if len(diff.Settings) != 1 || diff.Settings[0] != (promoteSetting{Name: "paranoia", From: 1, To: 2}) {
		t.Fatalf("settings: %+v", diff.Settings)
	}
	if diff.empty() {
		t.Fatal("a diff with changes is not empty")
	}
	if !diffPolicy(source, source).empty() {
		t.Fatal("identical policies must give an empty diff")
	}
}
