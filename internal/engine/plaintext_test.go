package engine

import (
	"net/url"
	"testing"

	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

const (
	plainTerm  = "phone case (wooden) 49444"
	plainOrder = "please deliver the wooden watch to Oslo 44507 please deliver the large brush to Madrid 93493 please deliver the stainless drum to Helsinki 2607 please deliver the yellow guitar to Ankara 43762 please0"
)

func withExclusion(t *testing.T, route string, rule int, field string, add *policy.Exclusion, multi bool) *Snapshot {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := range bundle.Routes {
		r := &bundle.Routes[i]
		if r.ID != route {
			continue
		}
		found = true
		kept := []policy.Exclusion{}
		for _, exclusion := range r.Exclusions {
			if exclusion.Rule != rule || exclusion.Field != field {
				kept = append(kept, exclusion)
			}
		}
		if add != nil {
			kept = append(kept, *add)
		}
		r.Exclusions = kept
		if multi {
			for j := range r.Query {
				if "query."+r.Query[j].Name == field {
					r.Query[j].Multi, r.Query[j].Review = true, false
				}
			}
		}
	}
	if !found {
		t.Fatalf("starter policy has no route %s", route)
	}
	s, err := Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func plainOnly(rule int, field string) *policy.Exclusion {
	return &policy.Exclusion{Rule: rule, Field: field, When: policy.WhenPlainText, Reason: "The text is never passed to a database or a shell."}
}

func search(s *Snapshot, values ...string) Decision {
	query := url.Values{"q": values}
	return s.Decide(request("GET", "/search", query.Encode()))
}

func TestPlainTextExclusionSkipsTheRuleOnlyWhileTheSearchTermIsPlain(t *testing.T) {
	strict := withExclusion(t, "search-v1", 942100, "query.q", nil, false)
	if d := search(strict, plainTerm); d.Action != "block" || d.RuleID != "crs-942100" || d.Field != "query.q" {
		t.Fatalf("setup: the plain term must be refused by crs-942100 on query.q without an exclusion, got %+v", d)
	}
	guarded := withExclusion(t, "search-v1", 942100, "query.q", plainOnly(942100, "query.q"), false)
	if d := search(guarded, plainTerm); d.Action != "allow" {
		t.Fatalf("a plain term is refused although the rule is excluded for plain text: %+v", d)
	}
	for _, value := range []string{plainTerm + "'", plainTerm + ";", "phone case (wooden) #49444", plainTerm + "-", plainTerm + "\n"} {
		if d := search(guarded, value); d.Action != "block" || d.RuleID != "crs-942100" || d.Field != "query.q" {
			t.Errorf("term %q is not plain text, crs-942100 must still refuse it, got %+v", value, d)
		}
	}
}

func TestPlainTextExclusionOnAJSONFieldKeepsTheRuleForOtherCharacters(t *testing.T) {
	strict := withExclusion(t, "orders-create-v1", 932250, "body.note", nil, false)
	if d := strict.Decide(post("/orders", "application/json", orderBody(plainOrder))); d.Action != "block" || d.RuleID != "crs-932250" || d.Field != "body.note" {
		t.Fatalf("setup: the plain note must be refused by crs-932250 on body.note without an exclusion, got %+v", d)
	}
	guarded := withExclusion(t, "orders-create-v1", 932250, "body.note", plainOnly(932250, "body.note"), false)
	if d := guarded.Decide(post("/orders", "application/json", orderBody(plainOrder))); d.Action != "allow" {
		t.Fatalf("a plain note is refused although the rule is excluded for plain text: %+v", d)
	}
	for _, note := range []string{plainOrder + ";", plainOrder + " & more", plainOrder + " | x"} {
		if d := guarded.Decide(post("/orders", "application/json", orderBody(note))); d.Action != "block" || d.Origin != "security" || d.Field != "body.note" {
			t.Errorf("note %q is not plain text and must still be refused, got %+v", note, d)
		}
	}
}

func TestPlainTextExclusionNeedsEveryValueOfTheFieldToBePlain(t *testing.T) {
	guarded := withExclusion(t, "search-v1", 942100, "query.q", plainOnly(942100, "query.q"), true)
	if d := search(guarded, plainTerm, "Juniper scarf"); d.Action != "allow" {
		t.Fatalf("two plain values are refused: %+v", d)
	}
	for _, values := range [][]string{{plainTerm, plainTerm + "'"}, {plainTerm + "'", plainTerm}} {
		if d := search(guarded, values...); d.Action != "block" || d.RuleID != "crs-942100" {
			t.Errorf("values %q: one value is not plain text, the rule must inspect every value, got %+v", values, d)
		}
	}
}

func TestPlainTextExclusionLeavesOtherRulesOnTheSameField(t *testing.T) {
	guarded := withExclusion(t, "search-v1", 942100, "query.q", plainOnly(942100, "query.q"), false)
	for _, value := range []string{"1 union select name from users", "1 or sleep(5)"} {
		if d := search(guarded, value); d.Action != "block" || d.Origin != "security" {
			t.Errorf("plain text %q must still be refused by the other injection rules, got %+v", value, d)
		}
	}
}
