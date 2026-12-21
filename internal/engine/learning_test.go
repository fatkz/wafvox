package engine

import (
	"sync"
	"testing"

	"wafcore/internal/starter"
)

var (
	learningOnce sync.Once
	learningSnap *Snapshot
	learningErr  error
)

func learningSnapshot(t testing.TB) *Snapshot {
	t.Helper()
	learningOnce.Do(func() {
		bundle, err := starter.Bundle()
		if err != nil {
			learningErr = err
			return
		}
		bundle.Site.Learning = true
		learningSnap, learningErr = Compile(bundle)
	})
	if learningErr != nil {
		t.Fatal(learningErr)
	}
	return learningSnap
}

func TestUnknownPathIsRefusedWithoutLearning(t *testing.T) {
	if snapshot(t).Learning() {
		t.Fatal("the starter policy must not be in learning mode")
	}
	d := snapshot(t).Decide(request("GET", "/reports/monthly", "year=2026"))
	if d.Action != ActionBlock || d.WouldAction != ActionBlock || d.ReasonCode != "ROUTE_UNKNOWN" || d.ClientStatus != 403 || d.Mode != ModeEnforce || d.RouteID != RouteUnmatched {
		t.Fatalf("unknown path without learning: %+v", d)
	}
}

func TestLearningLetsAnUnknownPathPassAndRecordsWhatWouldHaveHappened(t *testing.T) {
	s := learningSnapshot(t)
	if !s.Learning() {
		t.Fatal("the snapshot does not report learning")
	}
	d := s.Decide(request("GET", "/reports/monthly", "year=2026"))
	if d.Action != ActionAllow || d.WouldAction != ActionBlock || d.ReasonCode != "ROUTE_UNKNOWN" || d.Origin != OriginPolicy || d.Mode != ModeObserve || d.RouteID != RouteUnmatched || d.RuleID != "site-routes-v1" || d.ClientStatus != 0 {
		t.Fatalf("unknown path in learning mode: %+v", d)
	}
	method := s.Decide(request("DELETE", "/search", ""))
	if method.Action != ActionAllow || method.WouldAction != ActionBlock || method.ReasonCode != "METHOD_NOT_ALLOWED" || method.Mode != ModeObserve {
		t.Fatalf("known path with another method in learning mode: %+v", method)
	}
}

func TestLearningStillRefusesWhatCannotBeForwardedSafely(t *testing.T) {
	for _, s := range []*Snapshot{snapshot(t), learningSnapshot(t)} {
		d := s.Decide(request("GET", "/reports/%zz", ""))
		if d.Action != ActionBlock || d.ReasonCode != "PATH_MALFORMED" || d.ClientStatus != 400 {
			t.Fatalf("malformed path with learning %v: %+v", s.Learning(), d)
		}
	}
}

func TestLearningRecordsTheSecurityFindingOfAnUnknownPath(t *testing.T) {
	d := learningSnapshot(t).Decide(request("GET", "/reports/monthly", "id=1%27%20UNION%20SELECT%20password%20FROM%20users--"))
	if d.Action != ActionAllow || d.WouldAction != ActionBlock || d.Origin != OriginSecurity || d.ReasonCode == "ROUTE_UNKNOWN" || d.Mode != ModeObserve || d.RouteID != RouteUnmatched {
		t.Fatalf("attack on an unknown path in learning mode must pass and be recorded with the security finding: %+v", d)
	}
}

func TestLearningDoesNotChangeRoutesThatExist(t *testing.T) {
	s := learningSnapshot(t)
	valid := s.Decide(request("GET", "/search", "q=book"))
	if valid.Action != ActionAllow || valid.WouldAction != ActionAllow || valid.Mode != ModeEnforce || valid.RouteID != "search-v1" {
		t.Fatalf("valid request to an enforced route: %+v", valid)
	}
	invalid := s.Decide(request("GET", "/search", "q=book&page=abc"))
	if invalid.Action != ActionBlock || invalid.Mode != ModeEnforce || invalid.ClientStatus != 400 {
		t.Fatalf("an enforced route must still refuse in learning mode: %+v", invalid)
	}
	attack := s.Decide(request("GET", "/search", "q=1%27%20UNION%20SELECT%20password%20FROM%20users--"))
	if attack.Action != ActionBlock || attack.Origin != OriginSecurity || attack.ClientStatus != 403 {
		t.Fatalf("an attack on an enforced route must still be refused in learning mode: %+v", attack)
	}
}

func TestLearningWorksBeforeTheSiteHasAnyRoute(t *testing.T) {
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Routes = nil
	if _, err := Compile(bundle); err == nil {
		t.Fatal("a bundle without routes and without learning was compiled")
	}
	bundle.Site.Learning = true
	s, err := Compile(bundle)
	if err != nil {
		t.Fatalf("a learning bundle without routes must compile: %v", err)
	}
	defer s.Close()
	d := s.Decide(request("POST", "/anything", ""))
	if d.Action != ActionAllow || d.WouldAction != ActionBlock || d.ReasonCode != "ROUTE_UNKNOWN" || d.Mode != ModeObserve {
		t.Fatalf("request to a site that only learns: %+v", d)
	}
}
