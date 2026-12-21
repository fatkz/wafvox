package gateway

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"wafcore/internal/engine"
	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

func variant(t testing.TB, version string, pageMax int64, edit func(*policy.Bundle)) *engine.Snapshot {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Version = version
	for r := range bundle.Routes {
		if bundle.Routes[r].ID != "search-v1" {
			continue
		}
		for p := range bundle.Routes[r].Query {
			if bundle.Routes[r].Query[p].Name == "page" {
				bundle.Routes[r].Query[p].Maximum = &pageMax
			}
		}
	}
	if edit != nil {
		edit(bundle)
	}
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	return snap
}

func TestEveryRequestIsDecidedByExactlyOnePolicyVersionDuringSwaps(t *testing.T) {
	const workers, each = 8, 400
	o := newOrigin(t, nil)
	g := buildWith(t, o, 4*workers*each)
	wide := variant(t, "rev-10", 100, nil)
	narrow := variant(t, "rev-11", 50, nil)
	g.Swap(wide)
	stop := make(chan struct{})
	var swaps atomic.Int64
	var swapper sync.WaitGroup
	swapper.Add(1)
	go func() {
		defer swapper.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			g.Swap(narrow)
			swaps.Add(1)
			g.Swap(wide)
			swaps.Add(1)
		}
	}()
	problems := make(chan string, workers*each)
	var seen [2]atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range each {
				resp := send(g, "GET", "/search?q=book&page=75", nil)
				rec, ok := g.records.get(resp.Header().Get("X-Request-Id"))
				if !ok {
					problems <- "record not found"
					continue
				}
				switch rec.PolicyVersion {
				case "rev-10":
					seen[0].Add(1)
					if resp.Code != http.StatusOK || rec.Action != "allow" || rec.ReasonCode != "POLICY_OK" {
						problems <- fmt.Sprintf("rev-10 decision is mixed up: status %d record %+v", resp.Code, rec)
					}
				case "rev-11":
					seen[1].Add(1)
					if resp.Code != http.StatusBadRequest || rec.Action != "block" || rec.ReasonCode != "PAGE_RANGE" {
						problems <- fmt.Sprintf("rev-11 decision is mixed up: status %d record %+v", resp.Code, rec)
					}
				default:
					problems <- "unknown version " + rec.PolicyVersion
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	swapper.Wait()
	close(problems)
	for problem := range problems {
		t.Error(problem)
	}
	if seen[0].Load() == 0 || seen[1].Load() == 0 || swaps.Load() < 10 {
		t.Fatalf("both versions were not observed: rev-10 %d, rev-11 %d, swaps %d", seen[0].Load(), seen[1].Load(), swaps.Load())
	}
	if total := seen[0].Load() + seen[1].Load(); total != workers*each {
		t.Fatalf("record count %d, want %d", total, workers*each)
	}
	if hits := o.hits.Load(); hits != seen[0].Load() {
		t.Fatalf("%d requests reached the origin, %d were allowed", hits, seen[0].Load())
	}
}

func metric(t *testing.T, g *Gateway, line string) bool {
	t.Helper()
	rec := send(g.Admin(), "GET", "/metrics", nil)
	return strings.Contains(rec.Body.String(), line+"\n")
}

func TestShadowPolicyRecordsWouldBeOutcomeWithoutEnforcing(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	g.Swap(variant(t, "rev-10", 100, nil))
	if old := g.SetShadow(variant(t, "rev-11", 50, nil)); old != nil {
		t.Fatal("first shadow assignment returned a previous version")
	}
	resp := send(g, "GET", "/search?q=book&page=75", nil)
	if resp.Code != http.StatusOK || o.hits.Load() != 1 {
		t.Fatalf("shadow version affected the request: status %d, origin %d", resp.Code, o.hits.Load())
	}
	rec := record(t, g, resp.Header().Get("X-Request-Id"))
	if rec.PolicyVersion != "rev-10" || rec.Action != "allow" || rec.ShadowVersion != "rev-11" || rec.ShadowAction != "block" || rec.ShadowReason != "PAGE_RANGE" || rec.ShadowRoute != "search-v1" {
		t.Fatalf("unexpected shadow record: %+v", rec)
	}
	same := send(g, "GET", "/search?q=book&page=5", nil)
	rec = record(t, g, same.Header().Get("X-Request-Id"))
	if rec.ShadowAction != "allow" || rec.ShadowReason != "POLICY_OK" {
		t.Fatalf("unexpected same-result record: %+v", rec)
	}
	blocked := send(g, "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", nil)
	rec = record(t, g, blocked.Header().Get("X-Request-Id"))
	if blocked.Code != http.StatusForbidden || rec.ShadowAction != "block" || o.hits.Load() != 2 {
		t.Fatalf("unexpected shadow record for blocked request: %d %+v", blocked.Code, rec)
	}
	for _, line := range []string{`waf_shadow_decisions_total{result="same"} 2`, `waf_shadow_decisions_total{result="differs"} 1`, `waf_shadow_decisions_total{result="skipped"} 0`, `waf_shadow_policy_info{version="rev-11"} 1`, `waf_policy_info{version="rev-10"} 1`} {
		if !metric(t, g, line) {
			t.Errorf("metric line is missing: %s", line)
		}
	}
	if old := g.SetShadow(nil); old == nil || old.Version() != "rev-11" {
		t.Fatal("removing the shadow did not return the previous version")
	}
	resp = send(g, "GET", "/search?q=book&page=75", nil)
	rec = record(t, g, resp.Header().Get("X-Request-Id"))
	if rec.ShadowVersion != "" || rec.ShadowAction != "" {
		t.Fatalf("record still carries the shadow after removal: %+v", rec)
	}
}

func TestShadowNeverReadsABodyTheActivePolicyDidNotRead(t *testing.T) {
	o := newOrigin(t, nil)
	g := build(t, o)
	withBody := variant(t, "rev-12", 100, func(b *policy.Bundle) {
		limit := 40
		b.Routes = append(b.Routes, policy.Route{ID: "notes-v1", Method: "POST", Path: "/notes", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
			Body: &policy.Body{Kind: "json", MaxBytes: 256, Required: true, Additional: "reject", Fields: []policy.Param{{Name: "text", Type: "string", Required: true, MaxLength: &limit}}}})
	})
	g.SetShadow(withBody)
	resp := sendBody(g, "POST", "/notes", "application/json", strings.NewReader(`{"text":"hello!!"}`), 18, nil)
	rec := record(t, g, resp.Header().Get("X-Request-Id"))
	if resp.Code != http.StatusForbidden || rec.ReasonCode != "ROUTE_UNKNOWN" || rec.ShadowAction != "skipped" || rec.ShadowReason != "SHADOW_BODY_UNAVAILABLE" {
		t.Fatalf("a shadow decision was produced for an unread body: %d %+v", resp.Code, rec)
	}
	if !metric(t, g, `waf_shadow_decisions_total{result="skipped"} 1`) {
		t.Error("skipped shadow decision was not counted")
	}
	g.Swap(withBody)
	tight := variant(t, "rev-13", 100, func(b *policy.Bundle) {
		limit := 40
		b.Routes = append(b.Routes, policy.Route{ID: "notes-v1", Method: "POST", Path: "/notes", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
			Body: &policy.Body{Kind: "json", MaxBytes: 16, Required: true, Additional: "reject", Fields: []policy.Param{{Name: "text", Type: "string", Required: true, MaxLength: &limit}}}})
	})
	g.SetShadow(tight)
	resp = sendBody(g, "POST", "/notes", "application/json", strings.NewReader(`{"text":"hello!!"}`), 18, nil)
	rec = record(t, g, resp.Header().Get("X-Request-Id"))
	if resp.Code != http.StatusOK || rec.ShadowAction != "block" || rec.ShadowReason != "BODY_TOO_LARGE" {
		t.Fatalf("tighter body limit was not seen in shadow: %d %+v", resp.Code, rec)
	}
}
