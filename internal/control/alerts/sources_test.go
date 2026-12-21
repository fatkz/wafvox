package alerts

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func findingFor(t *testing.T, feed Feed, org, key string, at time.Time) (Finding, bool) {
	t.Helper()
	found, err := feed.Source.Findings(context.Background(), org, at)
	if err != nil {
		t.Fatalf("source %s failed: %v", feed.Name, err)
	}
	for _, item := range found {
		if item.Key == key {
			return item, true
		}
	}
	return Finding{}, false
}

func TestSilentAgentIsReportedAfterTheConfiguredMinutes(t *testing.T) {
	h := newHarness(t)
	far := base.Add(400 * 24 * time.Hour)
	h.fleet.Set(orgA,
		AgentRecord{AgentID: agentOne, SiteID: siteA, EnrolledAt: base.Add(-72 * time.Hour), LastSeen: base.Add(-4 * time.Minute), CertificateNotAfter: far},
		AgentRecord{AgentID: agentTwo, SiteID: siteA, EnrolledAt: base.Add(-30 * time.Minute), CertificateNotAfter: far},
	)
	h.fleet.Set(orgB, AgentRecord{AgentID: agentOne, SiteID: siteB, EnrolledAt: base.Add(-72 * time.Hour), LastSeen: base, CertificateNotAfter: far})
	feed := AgentSilent(h.fleet)
	if len(feed.Kinds) != 1 || feed.Kinds[0] != KindAgentSilent {
		t.Fatalf("the source should declare its kind: %+v", feed.Kinds)
	}
	never, ok := findingFor(t, feed, orgA, "agent_silent:"+agentTwo, base)
	if !ok || never.Kind != KindAgentSilent || never.AgentID != agentTwo || never.SiteID != siteA || never.Numbers["silent_minutes"] != 30 || never.Codes["heartbeat"] != "never" {
		t.Fatalf("an agent that never reported counts from its enrolment: %+v", never)
	}
	if _, ok := findingFor(t, feed, orgA, "agent_silent:"+agentOne, base); !ok {
		t.Fatal("an agent silent for four minutes is above the lowest permitted threshold and should be offered to the rules")
	}
	if _, ok := findingFor(t, feed, orgB, "agent_silent:"+agentOne, base); ok {
		t.Fatal("an agent that just reported is not silent")
	}
	h.tick()
	first := h.only(orgA)
	if first.Kind != KindAgentSilent || first.AgentID == nil || *first.AgentID != agentTwo || first.Numbers["silent_minutes"] != 31 {
		t.Fatalf("only the agent above the default of ten minutes should alert: %+v", first)
	}
	h.ticks(5)
	if got := len(h.alerts(orgA)); got != 2 {
		t.Fatalf("after ten silent minutes the first agent should alert as well, got %d alerts", got)
	}
	if got := len(h.alerts(orgB)); got != 0 {
		t.Fatalf("the same agent identifier in another organisation is a different agent, got %d alerts", got)
	}
	h.patch(orgA, KindAgentSilent, RulePatch{ResolveAfter: ptr(1)})
	h.fleet.Set(orgA,
		AgentRecord{AgentID: agentOne, SiteID: siteA, EnrolledAt: base.Add(-72 * time.Hour), LastSeen: h.clock.Now(), CertificateNotAfter: far},
		AgentRecord{AgentID: agentTwo, SiteID: siteA, EnrolledAt: base.Add(-30 * time.Minute), LastSeen: h.clock.Now(), CertificateNotAfter: far},
	)
	h.tick()
	for _, alert := range h.alerts(orgA) {
		if alert.State != ViewRecovered {
			t.Fatalf("a heartbeat should resolve the alert: %+v", alert)
		}
	}
}

func TestCertificateCloseToExpiryIsReported(t *testing.T) {
	h := newHarness(t)
	seen := base
	h.fleet.Set(orgA,
		AgentRecord{AgentID: agentOne, SiteID: siteA, EnrolledAt: base.Add(-72 * time.Hour), LastSeen: seen, CertificateNotAfter: base.Add(10*24*time.Hour + time.Hour)},
		AgentRecord{AgentID: agentTwo, SiteID: siteA, EnrolledAt: base.Add(-72 * time.Hour), LastSeen: seen, CertificateNotAfter: base.Add(40 * 24 * time.Hour)},
	)
	feed := CertificateExpiry(h.fleet)
	near, ok := findingFor(t, feed, orgA, "agent_certificate:"+agentOne, base)
	if !ok || near.Kind != KindAgentCertificate || near.Numbers["days_left"] != 10 || near.Codes["state"] != "expiring" || near.AgentID != agentOne {
		t.Fatalf("ten days and one hour count as ten whole days: %+v", near)
	}
	h.tick()
	h.fleet.Set(orgA,
		AgentRecord{AgentID: agentOne, SiteID: siteA, EnrolledAt: base.Add(-72 * time.Hour), LastSeen: h.clock.Now(), CertificateNotAfter: base.Add(10*24*time.Hour + time.Hour)},
		AgentRecord{AgentID: agentTwo, SiteID: siteA, EnrolledAt: base.Add(-72 * time.Hour), LastSeen: h.clock.Now(), CertificateNotAfter: base.Add(40 * 24 * time.Hour)},
	)
	open := []AlertView{}
	for _, alert := range h.alerts(orgA) {
		if alert.Kind == KindAgentCertificate {
			open = append(open, alert)
		}
	}
	if len(open) != 1 || *open[0].AgentID != agentOne {
		t.Fatalf("only the certificate inside the default of fourteen days should alert: %+v", open)
	}
	expired, ok := findingFor(t, feed, orgA, "agent_certificate:"+agentOne, base.Add(11*24*time.Hour))
	if !ok || expired.Numbers["days_left"] >= 0 || expired.Codes["state"] != "expired" {
		t.Fatalf("an expired certificate should be reported as expired with a negative number of days: %+v", expired)
	}
	h.fleet.Set(orgB, AgentRecord{AgentID: agentOne, SiteID: siteB, EnrolledAt: base, LastSeen: base})
	if _, ok := findingFor(t, feed, orgB, "agent_certificate:"+agentOne, base); ok {
		t.Fatal("an agent without a certificate on record has no expiry to report")
	}
}

type ledgerSignal struct {
	Key     string
	Kind    string
	Site    string
	Numbers map[string]int64
	At      time.Time
}

func TestAdapterTurnsForeignSignalsIntoFindings(t *testing.T) {
	failure := errors.New("ledger is closed")
	var asked []string
	var guard sync.Mutex
	feed := Adapt("usage", []string{KindTrafficSurge, KindUsageGap}, func(_ context.Context, org string, at time.Time) ([]ledgerSignal, error) {
		guard.Lock()
		asked = append(asked, org)
		guard.Unlock()
		if org == orgB {
			return nil, failure
		}
		return []ledgerSignal{{Key: "traffic_surge:" + siteA, Kind: KindTrafficSurge, Site: siteA, Numbers: map[string]int64{"ratio_percent": 420, "window_requests": 9000}, At: at}}, nil
	}, func(in ledgerSignal) Finding {
		return Finding{Key: in.Key, Kind: in.Kind, SiteID: in.Site, Numbers: Whole(in.Numbers), FirstSeen: in.At, LastSeen: in.At}
	})
	if feed.Name != "usage" || len(feed.Kinds) != 2 {
		t.Fatalf("the adapter should keep its name and kinds: %+v", feed)
	}
	found, err := feed.Source.Findings(context.Background(), orgA, base)
	if err != nil || len(found) != 1 || found[0].Numbers["ratio_percent"] != 420 || found[0].Numbers["window_requests"] != 9000 || found[0].SiteID != siteA || !found[0].LastSeen.Equal(base) {
		t.Fatalf("the signal should be converted field by field: %+v %v", found, err)
	}
	if _, err := feed.Source.Findings(context.Background(), orgB, base); !errors.Is(err, failure) {
		t.Fatalf("a failure of the foreign source should be passed on: %v", err)
	}
	if len(asked) != 2 || asked[0] != orgA || asked[1] != orgB {
		t.Fatalf("the adapter should ask with the organisation it was given: %v", asked)
	}
	h := newHarness(t, func(s *setup) {
		s.deps = func(d *Deps) { d.Feeds = []Feed{feed} }
	})
	h.tick()
	if got := h.only(orgA); got.Kind != KindTrafficSurge || got.Numbers["ratio_percent"] != 420 {
		t.Fatalf("a plugged-in source should feed the rules: %+v", got)
	}
	if got := len(h.alerts(orgB)); got != 0 {
		t.Fatalf("a failing source produces no alert, got %d", got)
	}
}
