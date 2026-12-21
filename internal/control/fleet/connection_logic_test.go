package fleet

import (
	"slices"
	"testing"

	"wafcore/internal/agentcmd/probe"
)

func connectionGreen() (probe.Report, map[string]*arrived) {
	report := probe.Report{Entry: "shop.example.com:443", Dialed: "resolved", Counter: "read",
		Allow:  probe.Seen{Status: 201, CounterBefore: new(int64(4)), CounterAfter: new(int64(5)), Markers: []string{}},
		Refuse: probe.Seen{Status: 403, Code: probe.ReasonRefused, CounterBefore: new(int64(5)), CounterAfter: new(int64(5)), Markers: []string{}}}
	found := map[string]*arrived{
		probe.KindAllow:  {agentID: "a", agentName: "edge-1", arrival: probe.Arrival{Entry: probe.EntryNginx, BodyIntact: true, Applied: "allow", Status: 201, Forwarded: true}},
		probe.KindRefuse: {agentID: "a", agentName: "edge-1", arrival: probe.Arrival{Entry: probe.EntryNginx, BodyIntact: true, Applied: "block", ReasonCode: probe.ReasonRefused, Status: 403}},
	}
	return report, found
}

func TestConnectionVerdictNeedsArrivalDecisionAndOriginCounter(t *testing.T) {
	report, found := connectionGreen()
	result, passed, code := evaluate(report, found, true)
	if !passed || code != "" || !result.Requests[0].Passed || !result.Requests[1].Passed || result.Requests[0].Origin.Kind != originCounter {
		t.Fatalf("a complete proof must pass: %+v %q", result, code)
	}
	cases := map[string]struct {
		change func(*probe.Report, map[string]*arrived)
		want   string
	}{
		"heartbeat only, nothing arrived": {func(_ *probe.Report, f map[string]*arrived) { delete(f, probe.KindAllow); delete(f, probe.KindRefuse) }, problemNotArrived},
		"origin counter unchanged":        {func(r *probe.Report, _ map[string]*arrived) { r.Allow.CounterAfter = new(int64(4)) }, problemCounterSame},
		"refused request reached origin":  {func(r *probe.Report, _ map[string]*arrived) { r.Refuse.CounterAfter = new(int64(6)) }, problemCounterMoved},
		"body changed on the way":         {func(_ *probe.Report, f map[string]*arrived) { f[probe.KindAllow].arrival.BodyIntact = false }, problemBodyAltered},
		"policy refused the allowed one":  {func(_ *probe.Report, f map[string]*arrived) { f[probe.KindAllow].arrival.Applied = "block" }, problemNotAllowed},
		"client saw another status":       {func(r *probe.Report, _ map[string]*arrived) { r.Allow.Status = 200 }, problemClientMismatch},
		"counter unreadable":              {func(r *probe.Report, _ map[string]*arrived) { r.Counter = "COUNTER_UNREADABLE" }, problemCounterUnread},
		"entry unreachable":               {func(r *probe.Report, _ map[string]*arrived) { r.Allow.Error = "ENTRY_UNREACHABLE" }, "ENTRY_UNREACHABLE"},
	}
	for name, item := range cases {
		report, found := connectionGreen()
		item.change(&report, found)
		_, passed, code := evaluate(report, found, true)
		if passed || code != item.want {
			t.Errorf("%s: passed %v, code %q, want %q", name, passed, code, item.want)
		}
	}
}

func TestConnectionVerdictWithoutCounterUsesTheWeakerForwardRecord(t *testing.T) {
	report, found := connectionGreen()
	report.Counter = ""
	result, passed, _ := evaluate(report, found, false)
	if !passed || result.Requests[0].Origin.Kind != originForward || result.Counter != "none" {
		t.Fatalf("forward record evidence: %+v", result)
	}
	found[probe.KindAllow].arrival.Forwarded = false
	if _, passed, code := evaluate(report, found, false); passed || code != problemOriginUnreached {
		t.Fatalf("an allowed request that never reached the origin passed: %q", code)
	}
}

func TestConnectionVerdictMeasuresUnseenTrafficSigns(t *testing.T) {
	report, found := connectionGreen()
	report.Allow.Markers = []string{"Cf-Ray", "Age"}
	delete(found, probe.KindRefuse)
	report.Refuse.Code = ""
	result, _, _ := evaluate(report, found, true)
	if !result.Measured[reasonCDN] || !result.Measured[reasonEdgeCache] || !result.Measured[reasonProxyRefusals] {
		t.Fatalf("measured reasons: %+v", result.Measured)
	}
	if !slices.Contains(result.Evidence[reasonProxyRefusals].([]string), "refuse:403") {
		t.Fatalf("proxy refusal evidence: %+v", result.Evidence)
	}
}
