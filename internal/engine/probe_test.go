package engine

import (
	"reflect"
	"testing"

	"wafcore/internal/policy"
)

func TestExamineDecidesLikeDecideButNeverTouchesTheRateLimit(t *testing.T) {
	snap, _, spy := rateSnapshot(t, map[string]policy.RateLimit{"search-v1": {Requests: 2, WindowSeconds: 30, Key: policy.RateKeyAddress}})
	cases := []*Request{
		request("GET", "/search", "q=pen"),
		request("GET", "/search", "q=pen&page=0"),
		request("GET", "/search", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
		request("GET", "/nowhere", ""),
	}
	for round := range 10 {
		for index, req := range cases {
			copied := *req
			copied.RemoteAddr = ""
			d := snap.Examine(&copied)
			if d.Action == ActionRateLimit || d.WouldAction == ActionRateLimit || d.Origin == OriginQuota {
				t.Fatalf("round %d, case %d: an examined request was rate limited: %+v", round, index, d)
			}
		}
	}
	spy.mu.Lock()
	taken := len(spy.keys)
	spy.mu.Unlock()
	if taken != 0 {
		t.Fatalf("examined requests took %d rate limit slots", taken)
	}
	for index, req := range cases {
		examined, lived := *req, *req
		lived.RemoteAddr = "198.51.100.9"
		want, got := snap.Decide(&lived), snap.Examine(&examined)
		want.DecisionID, got.DecisionID = "", ""
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("case %d: examine and decide disagree\n got %+v\nwant %+v", index, got, want)
		}
	}
	for index := range 2 {
		if d := snap.Decide(rateFrom("192.0.2.25", "")); d.Action != ActionAllow {
			t.Fatalf("request %d of a real client lost its slot to examined requests: %+v", index+1, d)
		}
	}
	if d := snap.Decide(rateFrom("192.0.2.25", "")); d.Action != ActionRateLimit {
		t.Fatalf("the limit of real clients must still hold: %+v", d)
	}
	again := *cases[0]
	if d := snap.Examine(&again); d.Action != ActionAllow {
		t.Fatalf("an examined request must not see the limit of real clients: %+v", d)
	}
}

func TestHostsListsTheNamesTheSnapshotServes(t *testing.T) {
	hosts := snapshot(t).Hosts()
	if len(hosts) == 0 || hosts[0] != "shop.example.com" {
		t.Fatalf("hosts = %v", hosts)
	}
	for _, host := range hosts {
		if !snapshot(t).Serves(host) {
			t.Fatalf("a listed host is not served: %s", host)
		}
	}
	hosts[0] = "changed.example.net"
	if again := snapshot(t).Hosts(); again[0] != "shop.example.com" {
		t.Fatalf("the list must be a copy: %v", again)
	}
}
