package stage09

import (
	"errors"
	"fmt"
	"net/url"
	"sync"
	"testing"
	"time"

	"wafcore/tests/kit"
)

var (
	shareOnce sync.Once
	shareLab  *kit.Lab
)

func route(id, method, path, mode string) map[string]any {
	return map[string]any{"id": id, "method": method, "path": path, "mode": mode, "additional_query": "reject", "query": []any{}}
}

func searchRoute() map[string]any {
	out := route("search-v1", "GET", "/search", "enforce")
	out["query"] = []map[string]any{
		{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}},
		{"name": "page", "type": "integer", "minimum": 1, "maximum": 100},
	}
	return out
}

func publish(t *testing.T, lab *kit.Lab, routes ...map[string]any) {
	t.Helper()
	for _, item := range routes {
		var draft struct {
			Revision int64 `json:"revision"`
		}
		kit.JSON(t, lab.Panel.Do("GET", lab.Policy("/draft"), nil), &draft)
		if saved := lab.Panel.Do("PUT", lab.Policy("/draft/routes/"+item["id"].(string)), map[string]any{"revision": draft.Revision, "route": item}); saved.Status != 200 {
			t.Fatalf("route was not saved: %d %s", saved.Status, saved.Body)
		}
	}
	sample := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	if reply := lab.Panel.Do("PUT", lab.Policy("/tests/product"), sample); reply.Status != 200 {
		t.Fatalf("policy test was not saved: %d %s", reply.Status, reply.Body)
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "stage 09 lab policy"})
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	kit.JSON(t, built, &version)
	if built.Status != 201 {
		t.Fatalf("version was not built: %d %s", built.Status, built.Body)
	}
	for _, step := range []struct {
		name string
		body any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		if reply := lab.Panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.name), step.body); reply.Status != 200 {
			t.Fatalf("%s failed: %d %s", step.name, reply.Status, reply.Body)
		}
	}
	lab.Running(version.Label)
}

func lab(t *testing.T) *kit.Lab {
	t.Helper()
	shareOnce.Do(func() {
		created := kit.NewLab(t, "test").Attach()
		publish(t, created, searchRoute(), route("catalog-v1", "GET", "/catalog.json", "enforce"))
		shareLab = created
	})
	if shareLab == nil {
		kit.Infra(t, errors.New("an earlier test could not prepare it"), "shared lab")
	}
	return shareLab.For(t)
}

func fresh(t *testing.T, providers ...string) *kit.Lab {
	t.Helper()
	bound := lab(t)
	bound.ResetEnforcement()
	kit.WafReset(t)
	for _, provider := range providers {
		kit.SimReset(t, provider)
	}
	t.Cleanup(func() {
		kit.WafReset(t)
		bound.ResetEnforcement()
	})
	return bound
}

func connector(provider string) string {
	return "c" + kit.Token(4) + "_" + provider[:min(len(provider), 12)]
}

func connect(t *testing.T, provider, mode string, automation map[string]any) string {
	t.Helper()
	id := connector(provider)
	kit.WafConnect(t, id, provider, mode, automation)
	return id
}

var addressSeq struct {
	sync.Mutex
	next int
}

func address() string {
	addressSeq.Lock()
	defer addressSeq.Unlock()
	addressSeq.next++
	return fmt.Sprintf("203.0.113.%d", 1+addressSeq.next%250)
}

func single(t *testing.T, applied kit.WafApplied) string {
	t.Helper()
	if len(applied.Actions) != 1 || len(applied.Rejected) != 0 {
		t.Fatalf("expected exactly one planned action: %+v", applied)
	}
	return applied.Actions[0].ActionID
}

func members(t *testing.T, provider, ip string, want int) []kit.SimMember {
	t.Helper()
	found := kit.SimMembers(t, provider, ip)
	if len(found) != want {
		t.Fatalf("%s holds %d entries for %s, want %d: %+v", provider, len(found), ip, want, found)
	}
	return found
}

func settle(t *testing.T, provider, ip string, want int, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		found := kit.SimMembers(t, provider, ip)
		if len(found) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s still holds %d entries for %s, want %d: %+v", provider, len(found), ip, want, found)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func attack(n int) string {
	return "/search?q=" + url.QueryEscape(fmt.Sprintf("<script>alert(%d)</script>", n))
}

func strike(t *testing.T, bound *kit.Lab, count int) {
	t.Helper()
	for i := range count {
		reply := bound.Visit(&kit.Visitor{}, attack(i), false)
		rec := bound.Record(reply.Header.Get("X-Request-Id"))
		if reply.Status != 403 || rec.Origin != "security" {
			t.Fatalf("attack %d was not a security block: %d %+v", i+1, reply.Status, rec)
		}
	}
}

func own(t *testing.T, bound *kit.Lab) string {
	t.Helper()
	reply := bound.Visit(&kit.Visitor{}, "/search?q=book", false)
	rec := bound.Record(reply.Header.Get("X-Request-Id"))
	if reply.Status != 200 || rec.ClientAddress == "" {
		t.Fatalf("could not learn the tester address: %d %+v", reply.Status, rec)
	}
	return rec.ClientAddress
}

func alert(stats kit.WafStats, kind string) (kit.WafAlert, bool) {
	for _, item := range stats.Alerts {
		if item.Kind == kind {
			return item, true
		}
	}
	return kit.WafAlert{}, false
}
