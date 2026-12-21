package stage12

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/ids"
	"wafcore/internal/usagewire"
	"wafcore/tests/kit"
)

type world struct {
	t   *testing.T
	lab *kit.Lab
}

func routes() []map[string]any {
	search := map[string]any{"id": "search-v1", "method": "GET", "path": "/search", "mode": "enforce", "additional_query": "reject", "query": []map[string]any{
		{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}},
		{"name": "page", "type": "integer", "minimum": 1, "maximum": 100},
	}}
	feedback := map[string]any{"id": "feedback-v1", "method": "POST", "path": "/feedback", "mode": "observe", "additional_query": "reject", "query": []any{},
		"body": map[string]any{"kind": "json", "max_bytes": 4096, "required": true, "additional": "reject", "fields": []map[string]any{
			{"name": "rating", "type": "integer", "required": true, "minimum": 1, "maximum": 5},
			{"name": "comment", "type": "string", "max_length": 200},
		}}}
	return []map[string]any{search, feedback}
}

func publish(t *testing.T, lab *kit.Lab, list []map[string]any) {
	t.Helper()
	for _, item := range list {
		reply := lab.Panel.Do("GET", lab.Policy("/draft"), nil)
		var draft struct {
			Revision int64 `json:"revision"`
		}
		kit.JSON(t, reply, &draft)
		if saved := lab.Panel.Do("PUT", lab.Policy("/draft/routes/"+item["id"].(string)), map[string]any{"revision": draft.Revision, "route": item}); saved.Status != 200 {
			t.Fatalf("could not save route %s: %d %s", item["id"], saved.Status, saved.Body)
		}
	}
	probe := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	if reply := lab.Panel.Do("PUT", lab.Policy("/tests/product"), probe); reply.Status != 200 {
		t.Fatalf("saving the policy test: %d %s", reply.Status, reply.Body)
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "usage test"})
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	kit.JSON(t, built, &version)
	if built.Status != 201 {
		t.Fatalf("version: %d %s", built.Status, built.Body)
	}
	for _, step := range []struct {
		name string
		body any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		if reply := lab.Panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.name), step.body); reply.Status != 200 {
			t.Fatalf("%s: %d %s", step.name, reply.Status, reply.Body)
		}
	}
	lab.Running(version.Label)
}

func start(t *testing.T) *world {
	t.Helper()
	lab := kit.NewLab(t, "test").Attach()
	lab.ResetEnforcement()
	t.Cleanup(lab.ResetEnforcement)
	publish(t, lab, routes())
	w := &world{t: t, lab: lab}
	w.cut()
	w.drained()
	return w
}

func (w *world) drained() {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	last := ""
	for time.Now().Before(deadline) {
		reply := w.lab.Admin("GET", "/internal/v1/usage", nil)
		var stats struct {
			Pending *int `json:"pending"`
		}
		last = string(reply.Body)
		if reply.Status == http.StatusOK && json.Unmarshal(reply.Body, &stats) == nil && stats.Pending != nil && *stats.Pending == 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	w.t.Fatalf("the agent still holds undelivered usage records: %s", last)
}

func (w *world) cut() {
	w.t.Helper()
	if reply := w.lab.Admin("POST", "/__test/usage/cut", nil); reply.Status != http.StatusNoContent {
		w.t.Fatalf("could not cut the usage minute: %d %s", reply.Status, reply.Body)
	}
}

func earlyInMinute() time.Time {
	now := time.Now().UTC()
	if now.Second() > 35 {
		time.Sleep(time.Duration(61-now.Second()) * time.Second)
		now = time.Now().UTC()
	}
	return now.Truncate(time.Minute)
}

func closed(minute time.Time) {
	until := minute.Add(time.Minute + 6*time.Second)
	if wait := time.Until(until); wait > 0 {
		time.Sleep(wait)
	}
}

type latency struct {
	Count uint64  `json:"count"`
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	P99MS float64 `json:"p99_ms"`
}

type totals struct {
	usagewire.Counts
	Requests       uint64  `json:"requests"`
	Blocked        uint64  `json:"blocked"`
	OriginAttempts uint64  `json:"origin_attempts"`
	Decisions      uint64  `json:"decisions"`
	DroppedEvents  uint64  `json:"dropped_events"`
	Records        uint64  `json:"records"`
	Engine         latency `json:"engine"`
	Total          latency `json:"total"`
	Upstream       latency `json:"upstream"`
}

type summary struct {
	Totals   totals `json:"totals"`
	OpenGaps int    `json:"open_gaps"`
	Settled  bool   `json:"settled"`
	Complete bool   `json:"complete"`
}

func usageSummary(t *testing.T, p *kit.Panel, site string) summary {
	t.Helper()
	reply := p.Do("GET", p.Org("/usage/summary?period=hour&site="+url.QueryEscape(site)), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("usage summary: %d %s", reply.Status, reply.Body)
	}
	var out summary
	kit.JSON(t, reply, &out)
	return out
}

func awaitRequests(t *testing.T, p *kit.Panel, site string, want uint64) summary {
	t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	var last summary
	for time.Now().Before(deadline) {
		last = usageSummary(t, p, site)
		if last.Totals.Requests >= want {
			return last
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("the ledger shows %d requests, want %d: %+v", last.Totals.Requests, want, last.Totals)
	return last
}

type check struct {
	Class      string `json:"class"`
	Source     string `json:"source"`
	Ledger     uint64 `json:"ledger"`
	Reference  uint64 `json:"reference"`
	Difference int64  `json:"difference"`
	Accounted  bool   `json:"accounted"`
}

type verdict struct {
	Verdict     string  `json:"verdict"`
	Ledger      totals  `json:"ledger"`
	Checks      []check `json:"checks"`
	Differences []check `json:"differences"`
	Causes      []struct {
		Code     string `json:"code"`
		Count    uint64 `json:"count"`
		Blocking bool   `json:"blocking"`
	} `json:"causes"`
}

func reconcile(t *testing.T, p *kit.Panel, site string, from, to time.Time, origin *uint64) verdict {
	t.Helper()
	body := map[string]any{"site_id": site, "from": from.UTC().Format(time.RFC3339), "to": to.UTC().Format(time.RFC3339)}
	if origin != nil {
		body["origin"] = map[string]uint64{"requests": *origin}
	}
	reply := p.Do("POST", p.Org("/usage/reconcile"), body)
	if reply.Status != http.StatusOK {
		t.Fatalf("reconcile: %d %s", reply.Status, reply.Body)
	}
	var out verdict
	kit.JSON(t, reply, &out)
	return out
}

func (v verdict) cause(code string) bool {
	for _, item := range v.Causes {
		if item.Code == code {
			return true
		}
	}
	return false
}

type tenant struct {
	panel   *kit.Panel
	site    string
	project string
	agent   *agentlink.Identity
}

func field(t *testing.T, reply kit.Reply, want int, name string) string {
	t.Helper()
	if reply.Status != want {
		t.Fatalf("status %d, want %d: %s", reply.Status, want, reply.Body)
	}
	var body map[string]any
	kit.JSON(t, reply, &body)
	value, _ := body[name].(string)
	if value == "" {
		t.Fatalf("response has no %s field: %s", name, reply.Body)
	}
	return value
}

func link(t *testing.T) agentlink.Link {
	t.Helper()
	cfg := kit.TLS(t, "control", false)
	return agentlink.Link{Base: kit.Env(t, "CONTROL_AGENT_URL"), ServerName: "control", Roots: cfg.RootCAs, Timeout: 15 * time.Second}
}

func newTenant(t *testing.T, organisation, _ string) *tenant {
	t.Helper()
	hostname := "lab.example.com"
	p := kit.SignUp(t, organisation)
	out := &tenant{panel: p}
	out.project = field(t, p.Do("POST", p.Org("/projects"), map[string]string{"name": "web"}), 201, "id")
	environment := field(t, p.Do("POST", p.Org("/projects/"+out.project+"/environments"), map[string]string{"name": "test", "kind": "test"}), 201, "id")
	out.site = field(t, p.Do("POST", p.Org("/environments/"+environment+"/sites"), map[string]string{"name": "shop", "hostname": hostname, "profile": "inline", "origin_url": "https://shop:8443", "origin_server_name": "shop"}), 201, "id")
	if reply := p.Do("POST", p.Org("/sites/"+out.site+"/verify"), map[string]string{"method": "local_demo"}); reply.Status != http.StatusOK {
		t.Fatalf("site verification: %d %s", reply.Status, reply.Body)
	}
	code := field(t, p.Do("POST", p.Org("/sites/"+out.site+"/enrollment-codes"), map[string]string{}), 201, "code")
	id, err := link(t).Enroll(context.Background(), code, "edge-1", "1.0.0-test")
	if err != nil {
		t.Fatalf("agent enrollment: %v", err)
	}
	out.agent = id
	return out
}

func cells(counts ...uint64) []uint64 {
	out := make([]uint64, usagewire.LatencyCells)
	copy(out, counts)
	return out
}

func minuteRecord(epoch string, seq uint64, at time.Time, route usagewire.Counts) usagewire.Minute {
	record := usagewire.Minute{
		Epoch: epoch, Seq: seq, Minute: at.UTC().Truncate(time.Minute), PolicyVersion: "rev-1",
		Totals: route, Routes: []usagewire.Route{{RouteID: "search-v1", Counts: route}},
		Total: usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cells(0, 0, 0, route.Requests()), SumNS: route.Requests() * 90_000},
	}
	if route.Forwarded > 0 {
		record.Upstream = usagewire.Histogram{Layout: usagewire.LatencyLayout, Cells: cells(0, 0, route.Forwarded), SumNS: route.Forwarded * 60_000}
	}
	return record
}

func newEpoch() string {
	return ids.New("ep_")
}

func (x *tenant) send(t *testing.T, minutes ...usagewire.Minute) (usagewire.Reply, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return link(t).SendUsage(ctx, x.agent, usagewire.Batch{Minutes: minutes})
}

func postJSON(lab *kit.Lab, target string, value any) kit.Reply {
	data, _ := json.Marshal(value)
	return lab.Send("POST", target, bytes.NewReader(data), map[string]string{"Content-Type": "application/json"})
}
