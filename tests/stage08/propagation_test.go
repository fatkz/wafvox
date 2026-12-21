package stage08

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"wafcore/internal/enforce"
	"wafcore/internal/telemetry"
	"wafcore/tests/kit"
)

func propagationHistogram(t *testing.T, metricName string) telemetry.Snapshot {
	t.Helper()
	client := kit.Client(kit.TLS(t, "agent", true))
	var merged telemetry.Snapshot
	first := true
	for _, base := range strings.Split(kit.Env(t, "AGENT_ADMIN_URLS"), ",") {
		req := kit.Request(t, "GET", base+"/metrics", nil)
		reply := kit.Do(t, client, req)
		if reply.Status != 200 {
			t.Fatalf("metrics endpoint returned %d", reply.Status)
		}
		snap, err := telemetry.ParsePrometheus(string(reply.Body), metricName)
		if err != nil {
			t.Fatalf("could not parse propagation histogram %s: %v", metricName, err)
		}
		if first {
			merged = snap
			first = false
		} else {
			merged, err = merged.Merge(snap)
			if err != nil {
				t.Fatalf("could not merge propagation histograms: %v", err)
			}
		}
	}
	return merged
}

func demoRestrictions(t *testing.T, ref string) []restriction {
	t.Helper()
	var out []restriction
	for _, item := range listed(t, kit.Admin(t, 0, "GET", "/internal/v1/enforcement/restrictions?limit=500", nil)) {
		if item.Subject == ref && item.State == "active" {
			out = append(out, item)
		}
	}
	return out
}

func TestRestrictionPropagationP99IsWithinOneSecond(t *testing.T) {
	nginx := kit.Env(t, "NGINX_URL")
	gateway := kit.Env(t, "GATEWAY_URL")
	other := strings.Replace(gateway, "//agent:", "//agent2:", 1)
	bases := []string{gateway, other}
	const samples = 50

	resBefore := propagationHistogram(t, enforce.PropagationRestrictionMetric)

	type subject struct {
		headers map[string]string
		ref     string
		id      string
	}
	subjects := make([]subject, samples)

	for i := range subjects {
		v := &kit.Visitor{}
		first := front(t, nginx, "/search?q=book", v.Headers(true))
		v.Cookie = kit.SessionCookie(first)
		if v.Cookie == "" {
			t.Fatalf("sample %d did not open a session", i)
		}
		subjects[i].headers = v.Headers(false)
		subjects[i].ref = kit.AgentRecord(t, first.Header.Get("X-Request-Id")).SessionRef
	}

	for i := range subjects {
		for a := range 5 {
			path := "/search?q=" + url.QueryEscape(fmt.Sprintf("<script>alert(%d)</script>", i*1000+a))
			reply := front(t, nginx, path, subjects[i].headers)
			rec := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
			if reply.Status != 403 || rec.Origin != "security" || rec.Enforcement != "counted" {
				t.Fatalf("sample %d attack %d was not counted: status=%d origin=%s enforcement=%s", i, a, reply.Status, rec.Origin, rec.Enforcement)
			}
		}
		found := demoRestrictions(t, subjects[i].ref)
		if len(found) != 1 {
			t.Fatalf("sample %d: expected 1 restriction, got %d", i, len(found))
		}
		subjects[i].id = found[0].ID
	}

	deadline := time.Now().Add(10 * time.Second)
	remaining := map[int]bool{}
	for i := range subjects {
		remaining[i] = true
	}
	for len(remaining) > 0 && time.Now().Before(deadline) {
		for i := range remaining {
			applied := true
			for _, base := range bases {
				reply := front(t, base, "/search?q=book", subjects[i].headers)
				rec := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
				if reply.Status != 403 || rec.Origin != "active_restriction" {
					applied = false
					break
				}
			}
			if applied {
				delete(remaining, i)
			}
		}
		if len(remaining) > 0 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if len(remaining) > 0 {
		t.Fatalf("%d restrictions were not propagated within 10 seconds", len(remaining))
	}

	resAfter := propagationHistogram(t, enforce.PropagationRestrictionMetric)
	delta := resAfter.Sub(resBefore)
	if delta.Count < uint64(samples) {
		t.Fatalf("propagation histogram recorded %d samples, want at least %d", delta.Count, samples)
	}
	p50 := delta.Quantile(0.50)
	p95 := delta.Quantile(0.95)
	p99 := delta.Quantile(0.99)
	t.Logf("restriction propagation: p50=%.3fs p95=%.3fs p99=%.3fs (count=%d)", p50, p95, p99, delta.Count)
	if p99 > 1.0 {
		t.Fatalf("restriction propagation p99 is %.3f seconds, exceeding the 1 second target", p99)
	}
}

func TestRevocationPropagationP99IsWithinOneSecond(t *testing.T) {
	nginx := kit.Env(t, "NGINX_URL")
	gateway := kit.Env(t, "GATEWAY_URL")
	other := strings.Replace(gateway, "//agent:", "//agent2:", 1)
	bases := []string{gateway, other}
	const samples = 50

	revBefore := propagationHistogram(t, enforce.PropagationRevocationMetric)

	type subject struct {
		headers map[string]string
		ref     string
		id      string
	}
	subjects := make([]subject, samples)

	for i := range subjects {
		v := &kit.Visitor{}
		first := front(t, nginx, "/search?q=book", v.Headers(true))
		v.Cookie = kit.SessionCookie(first)
		if v.Cookie == "" {
			t.Fatalf("sample %d did not open a session", i)
		}
		subjects[i].headers = v.Headers(false)
		subjects[i].ref = kit.AgentRecord(t, first.Header.Get("X-Request-Id")).SessionRef
	}

	for i := range subjects {
		for a := range 5 {
			path := "/search?q=" + url.QueryEscape(fmt.Sprintf("<script>alert(%d)</script>", 50000+i*1000+a))
			reply := front(t, nginx, path, subjects[i].headers)
			rec := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
			if reply.Status != 403 || rec.Origin != "security" || rec.Enforcement != "counted" {
				t.Fatalf("sample %d attack %d was not counted: status=%d origin=%s enforcement=%s", i, a, reply.Status, rec.Origin, rec.Enforcement)
			}
		}
		found := demoRestrictions(t, subjects[i].ref)
		if len(found) != 1 {
			t.Fatalf("sample %d: expected 1 restriction, got %d", i, len(found))
		}
		subjects[i].id = found[0].ID
	}

	deadline := time.Now().Add(10 * time.Second)
	remaining := map[int]bool{}
	for i := range subjects {
		remaining[i] = true
	}
	for len(remaining) > 0 && time.Now().Before(deadline) {
		for i := range remaining {
			applied := true
			for _, base := range bases {
				reply := front(t, base, "/search?q=book", subjects[i].headers)
				if reply.Status != 403 {
					applied = false
					break
				}
			}
			if applied {
				delete(remaining, i)
			}
		}
		if len(remaining) > 0 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if len(remaining) > 0 {
		t.Fatalf("%d restrictions were not applied by both agents before revocation", len(remaining))
	}

	for i := range subjects {
		body, _ := json.Marshal(map[string]string{"reason": "propagation test revocation sample"})
		revoked := kit.Admin(t, 0, "POST", "/internal/v1/enforcement/restrictions/"+subjects[i].id+"/revoke", body)
		if revoked.Status != 200 {
			t.Fatalf("sample %d revoke failed: %d %s", i, revoked.Status, revoked.Body)
		}
	}

	for i := range subjects {
		remaining[i] = true
	}
	deadline = time.Now().Add(10 * time.Second)
	for len(remaining) > 0 && time.Now().Before(deadline) {
		for i := range remaining {
			lifted := true
			for _, base := range bases {
				reply := front(t, base, "/search?q=book", subjects[i].headers)
				if reply.Status != 200 {
					lifted = false
					break
				}
			}
			if lifted {
				delete(remaining, i)
			}
		}
		if len(remaining) > 0 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if len(remaining) > 0 {
		t.Fatalf("%d revocations were not propagated within 10 seconds", len(remaining))
	}

	revAfter := propagationHistogram(t, enforce.PropagationRevocationMetric)
	delta := revAfter.Sub(revBefore)
	if delta.Count < uint64(samples) {
		t.Fatalf("revocation propagation histogram recorded %d samples, want at least %d", delta.Count, samples)
	}
	p50 := delta.Quantile(0.50)
	p95 := delta.Quantile(0.95)
	p99 := delta.Quantile(0.99)
	t.Logf("revocation propagation: p50=%.3fs p95=%.3fs p99=%.3fs (count=%d)", p50, p95, p99, delta.Count)
	if p99 > 1.0 {
		t.Fatalf("revocation propagation p99 is %.3f seconds, exceeding the 1 second target", p99)
	}
}
