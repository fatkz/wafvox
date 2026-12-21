package manage_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/coretest"
	"wafcore/internal/control/manage"
)

func statusPath(k *kit) string {
	return api + "/enforcement/status?site_id=" + k.site.SiteID
}

func TestSyncLongPollReturnsAsSoonAsCommandIsQueued(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.agent()
	started := time.Now()
	waiting := make(chan coretest.Result, 1)
	go func() { waiting <- agent.raw(nil, 20, 5) }()
	time.Sleep(200 * time.Millisecond)
	select {
	case early := <-waiting:
		t.Fatalf("a long poll must not return at once without a command: %d %s", early.Status, early.Body)
	default:
	}
	id := h.enqueue(k, "enforcement.stats", map[string]any{"probe": "one"}, time.Minute)
	got := await(t, waiting, 5*time.Second)
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("a long poll must return once a command is queued: %s", elapsed)
	}
	var view syncView
	expect(t, got, 200, "", "long poll").JSON(t, &view)
	if len(view.Commands) != 1 || view.Commands[0].ID != id || view.Commands[0].Kind != "enforcement.stats" || view.Commands[0].fields(t)["probe"] != "one" {
		t.Fatalf("the queued command must be delivered: %s", got.Body)
	}
	if expires, err := time.Parse(time.RFC3339, view.Commands[0].ExpiresAt); err != nil || !expires.Equal(h.clock.Now().Add(time.Minute)) {
		t.Fatalf("command must carry its expiry time: %q", view.Commands[0].ExpiresAt)
	}
	if row := h.command(k.tenant, id); row.State != "delivered" || row.AgentID != agent.identity.AgentID {
		t.Fatalf("a delivered command must be assigned to the agent: %+v", row)
	}
	if again := agent.sync(nil, 0, 5); len(again.Commands) != 0 {
		t.Fatalf("a delivered command must not be handed out twice: %+v", again.Commands)
	}
}

func TestSyncWaitsThenAnswersEmptyAndBoundsBatch(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.agent()
	started := time.Now()
	got := expect(t, agent.raw(nil, 1, 1), 200, "", "empty long poll")
	if elapsed := time.Since(started); elapsed < 900*time.Millisecond || elapsed > 15*time.Second {
		t.Fatalf("an empty poll must wait for the requested time: %s", elapsed)
	}
	if !strings.Contains(string(got.Body), `"commands":[]`) {
		t.Fatalf("an empty answer must carry an empty list: %s", got.Body)
	}
	var queued []string
	for range 4 {
		queued = append(queued, h.enqueue(k, "enforcement.stats", map[string]any{}, time.Minute))
		h.clock.Advance(time.Second)
	}
	first := agent.sync(nil, 0, 3)
	if len(first.Commands) != 3 || first.Commands[0].ID != queued[0] || first.Commands[1].ID != queued[1] || first.Commands[2].ID != queued[2] {
		t.Fatalf("at most the requested number of commands must be delivered in order: %+v", first.Commands)
	}
	if rest := agent.sync(nil, 0, 10); len(rest.Commands) != 1 || rest.Commands[0].ID != queued[3] {
		t.Fatalf("the remaining command must be delivered on the next poll: %+v", rest.Commands)
	}
	cases := []struct {
		name   string
		body   any
		status int
		code   string
	}{
		{"long wait", map[string]any{"results": []any{}, "wait_seconds": 26, "max": 1}, 400, "WAIT_INVALID"},
		{"negative wait", map[string]any{"results": []any{}, "wait_seconds": -1, "max": 1}, 400, "WAIT_INVALID"},
		{"zero commands", map[string]any{"results": []any{}, "wait_seconds": 0, "max": 0}, 400, "MAX_INVALID"},
		{"too many commands", map[string]any{"results": []any{}, "wait_seconds": 0, "max": 11}, 400, "MAX_INVALID"},
		{"unknown field", map[string]any{"results": []any{}, "site_id": k.site.SiteID}, 400, "JSON_INVALID"},
		{"broken body", `{"results":`, 400, "JSON_INVALID"},
		{"result without outcome", map[string]any{"results": []any{map[string]any{"id": unknownID}}}, 400, "RESULT_INVALID"},
	}
	for _, c := range cases {
		expect(t, agent.client.Do("POST", syncPath, c.body), c.status, c.code, c.name)
	}
	anonymous := &coretest.Client{T: t, Handler: h.handler}
	expect(t, anonymous.Do("POST", syncPath, map[string]any{}), 401, "AGENT_CERTIFICATE_REQUIRED", "sync without a certificate")
	stranger := &coretest.Client{T: t, Handler: h.handler, Serial: strings.Repeat("ab", 16)}
	expect(t, stranger.Do("POST", syncPath, map[string]any{}), 403, "AGENT_CERTIFICATE_REJECTED", "sync with an unknown certificate")
	if defaults := expect(t, agent.client.Do("POST", syncPath, map[string]any{}), 200, "", "sync with defaults"); !strings.Contains(string(defaults.Body), `"commands":[]`) {
		t.Fatalf("a default sync must return an empty list: %s", defaults.Body)
	}
}

func TestResultsAreStoredOnce(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.agent()
	agent.sync(nil, 0, 1)
	call := async(k.owner, "GET", statusPath(k), nil)
	orders := agent.take(1)
	if orders[0].Kind != "enforcement.stats" || string(orders[0].Payload) != "{}" {
		t.Fatalf("status command must carry an empty payload: %+v", orders[0])
	}
	id := orders[0].ID
	agent.sync([]answer{{ID: id, OK: true, Result: stats("adds")}}, 0, 1)
	var passed map[string]any
	expect(t, await(t, call, 5*time.Second), 200, "", "status request").JSON(t, &passed)
	alerts, _ := passed["alerts"].([]any)
	if passed["halt"] != "adds" || passed["oldest_age_seconds"] != float64(4) || passed["overdue_removals"] != float64(0) || len(alerts) != 1 || passed["depth"].(map[string]any)["cloudflare:acc-0001"] != float64(2) {
		t.Fatalf("agent answer must be passed through unchanged: %+v", passed)
	}
	agent.sync([]answer{{ID: id, OK: true, Result: stats("all")}}, 0, 1)
	agent.sync([]answer{{ID: id, OK: false, Code: "LATE_FAILURE"}}, 0, 1)
	row := h.command(k.tenant, id)
	if row.State != "done" || row.ErrorCode != "" || !strings.Contains(row.Result, `"adds"`) || strings.Contains(row.Result, `"all"`) {
		t.Fatalf("a result must be stored only once: %+v", row)
	}
	if total := len(h.commands(k.tenant)); total != 1 {
		t.Fatalf("expected a single command: %d", total)
	}
}

func TestRedeliveryAfterSilenceThenAgentTimeout(t *testing.T) {
	h := setupWith(t, manage.Deps{Wait: 10 * time.Minute, Poll: 5 * time.Millisecond})
	k := h.tenant()
	first, second := k.agent(), k.agent()
	first.sync(nil, 0, 1)
	second.sync(nil, 0, 1)
	call := async(k.owner, "GET", statusPath(k), nil)
	id := first.take(1)[0].ID
	h.clock.Advance(59 * time.Second)
	time.Sleep(60 * time.Millisecond)
	if early := second.sync(nil, 0, 5); len(early.Commands) != 0 {
		t.Fatalf("a command must not be redelivered before 60 seconds have passed: %+v", early.Commands)
	}
	h.clock.Advance(2 * time.Second)
	again := second.take(1)
	if again[0].ID != id || again[0].Kind != "enforcement.stats" {
		t.Fatalf("an unanswered command must be redelivered: %+v", again)
	}
	first.sync([]answer{{ID: id, OK: true, Result: stats("all")}}, 0, 1)
	if row := h.command(k.tenant, id); row.State != "delivered" || row.AgentID != second.identity.AgentID || row.Result != "" {
		t.Fatalf("the late answer of the first agent must be ignored: %+v", row)
	}
	h.clock.Advance(59 * time.Second)
	time.Sleep(60 * time.Millisecond)
	if row := h.command(k.tenant, id); row.State != "delivered" {
		t.Fatalf("the second delivery must wait 60 seconds: %+v", row)
	}
	h.clock.Advance(2 * time.Second)
	expect(t, await(t, call, 5*time.Second), 504, "AGENT_TIMEOUT", "both deliveries left unanswered")
	if row := h.command(k.tenant, id); row.State != "failed" || row.ErrorCode != "AGENT_TIMEOUT" {
		t.Fatalf("command must end with AGENT_TIMEOUT: %+v", row)
	}
	second.sync([]answer{{ID: id, OK: true, Result: stats("")}}, 0, 1)
	if third := first.sync(nil, 0, 5); len(third.Commands) != 0 {
		t.Fatalf("a timed-out command must not be handed out a third time: %+v", third.Commands)
	}
	if row := h.command(k.tenant, id); row.State != "failed" || row.Result != "" {
		t.Fatalf("a finished command must not change afterwards: %+v", row)
	}
}

func TestExpiredCommandIsNeverDelivered(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.agent()
	stale := h.enqueue(k, "enforcement.stats", map[string]any{}, 30*time.Second)
	h.clock.Advance(30 * time.Second)
	fresh := h.enqueue(k, "enforcement.stats", map[string]any{}, 30*time.Second)
	got := agent.sync(nil, 0, 10)
	if len(got.Commands) != 1 || got.Commands[0].ID != fresh {
		t.Fatalf("an expired command must not be delivered: %+v", got.Commands)
	}
	if row := h.command(k.tenant, stale); row.State != "expired" || row.AgentID != "" {
		t.Fatalf("a command past its expiry must be expired: %+v", row)
	}
	h.clock.Advance(31 * time.Second)
	agent.sync([]answer{{ID: fresh, OK: true, Result: stats("")}}, 0, 1)
	if row := h.command(k.tenant, fresh); row.State == "done" || row.Result != "" {
		t.Fatalf("a result arriving after expiry must not be stored: %+v", row)
	}
}

func TestAgentUnavailableFailsFast(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	started := time.Now()
	expect(t, k.owner.Do("GET", statusPath(k), nil), 503, "AGENT_UNAVAILABLE", "no agent at all")
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("request must not wait without an agent: %s", elapsed)
	}
	elsewhere := k.sibling("api.example.com")
	elsewhere.agent().sync(nil, 0, 1)
	expect(t, k.owner.Do("GET", statusPath(k), nil), 503, "AGENT_UNAVAILABLE", "only the agent of another site is connected")
	agent := k.agent()
	agent.sync(nil, 0, 1)
	h.clock.Advance(91 * time.Second)
	started = time.Now()
	expect(t, k.owner.Do("GET", statusPath(k), nil), 503, "AGENT_UNAVAILABLE", "agent not seen for 90 seconds")
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("request must not wait while no agent is connected: %s", elapsed)
	}
	if total := h.count(k.tenant, "agent_commands"); total != 0 {
		t.Fatalf("no command may be queued without an agent: %d", total)
	}
	created := k.create(k.cloudflare("cf-main"))
	expect(t, k.owner.Do("POST", api+"/connectors/"+created.ID+"/test", nil), 503, "AGENT_UNAVAILABLE", "test without an agent")
	expect(t, k.owner.Do("POST", api+"/restrictions/preview", k.previewBody()), 503, "AGENT_UNAVAILABLE", "preview without an agent")
	expect(t, k.owner.Do("POST", api+"/enforcement/halt", map[string]string{"site_id": k.site.SiteID, "level": "all", "reason": "Halt without an agent"}), 503, "AGENT_UNAVAILABLE", "halt without an agent")
	if h.count(k.tenant, "agent_commands") != 0 || len(actions(h.audit(k.tenant), "connector.test")) != 0 {
		t.Fatalf("requests made without an agent must leave no trace")
	}
}

func TestOperatorTimeoutExpiresCommand(t *testing.T) {
	h := setupWith(t, manage.Deps{Wait: 2 * time.Second, Poll: 5 * time.Millisecond})
	k := h.tenant()
	agent := k.agent()
	agent.sync(nil, 0, 1)
	started := time.Now()
	expect(t, k.owner.Do("GET", statusPath(k), nil), 504, "AGENT_TIMEOUT", "agent never takes the command")
	if elapsed := time.Since(started); elapsed < 1900*time.Millisecond || elapsed > 20*time.Second {
		t.Fatalf("request must wait for the configured time: %s", elapsed)
	}
	rows := h.commands(k.tenant)
	if len(rows) != 1 || rows[0].State != "expired" || rows[0].AgentID != "" {
		t.Fatalf("the timeout must expire the command: %+v", rows)
	}
	if late := agent.sync(nil, 0, 5); len(late.Commands) != 0 {
		t.Fatalf("a late agent must not receive the expired command: %+v", late.Commands)
	}
	call := async(k.owner, "GET", statusPath(k), nil)
	id := agent.take(1)[0].ID
	expect(t, await(t, call, 5*time.Second), 504, "AGENT_TIMEOUT", "agent takes the command and never answers")
	agent.sync([]answer{{ID: id, OK: true, Result: stats("all")}}, 0, 1)
	if row := h.command(k.tenant, id); row.State != "expired" || row.Result != "" {
		t.Fatalf("a result arriving after the timeout must not be applied: %+v", row)
	}
}

func TestLogicalClockAlsoEndsTheWait(t *testing.T) {
	h := setupWith(t, manage.Deps{Wait: 5 * time.Minute, Poll: 5 * time.Millisecond})
	k := h.tenant()
	agent := k.agent()
	agent.sync(nil, 0, 1)
	call := async(k.owner, "GET", statusPath(k), nil)
	for deadline := time.Now().Add(5 * time.Second); len(h.commands(k.tenant)) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the request did not queue its command")
		}
	}
	h.clock.Advance(5 * time.Minute)
	expect(t, await(t, call, 5*time.Second), 504, "AGENT_TIMEOUT", "clock passes the wait time")
	if rows := h.commands(k.tenant); len(rows) != 1 || rows[0].State != "expired" {
		t.Fatalf("command must be expired: %+v", rows)
	}
}

func TestOversizedResultIsRejected(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.agent()
	agent.sync(nil, 0, 1)
	call := async(k.owner, "GET", statusPath(k), nil)
	id := agent.take(1)[0].ID
	view := agent.sync([]answer{{ID: id, OK: true, Result: map[string]string{"alerts": strings.Repeat("a", 256<<10)}}}, 0, 1)
	if len(view.Rejected) != 1 || view.Rejected[0].ID != id || view.Rejected[0].Code != "RESULT_TOO_LARGE" {
		t.Fatalf("an oversized result must be rejected: %+v", view)
	}
	expect(t, await(t, call, 5*time.Second), 502, "RESULT_TOO_LARGE", "command with an oversized result")
	if row := h.command(k.tenant, id); row.State != "failed" || row.ErrorCode != "RESULT_TOO_LARGE" || row.Result != "" {
		t.Fatalf("an oversized result must not be stored: %+v", row)
	}
	call = async(k.owner, "GET", statusPath(k), nil)
	id = agent.take(1)[0].ID
	edge := map[string]string{"alerts": strings.Repeat("a", 256<<10-len(`{"alerts":""}`))}
	if encoded, _ := json.Marshal(edge); len(encoded) != 256<<10 {
		t.Fatalf("boundary value was built wrongly: %d", len(encoded))
	}
	if ok := agent.sync([]answer{{ID: id, OK: true, Result: edge}}, 0, 1); len(ok.Rejected) != 0 {
		t.Fatalf("a result at the limit must be accepted: %+v", ok.Rejected)
	}
	expect(t, await(t, call, 5*time.Second), 200, "", "result at the limit")
	call = async(k.owner, "GET", statusPath(k), nil)
	id = agent.take(1)[0].ID
	for _, wrong := range []any{[]int{1}, "text", 5} {
		view = agent.sync([]answer{{ID: id, OK: true, Result: wrong}}, 0, 1)
		if len(view.Rejected) != 1 || view.Rejected[0].Code != "RESULT_INVALID" {
			t.Fatalf("a non-object result must be rejected: %+v", view)
		}
	}
	expect(t, await(t, call, 5*time.Second), 502, "RESULT_INVALID", "non-object result")
	huge := `{"results":[{"id":"` + unknownID + `","ok":true,"result":{"a":"` + strings.Repeat("a", 4<<20) + `"}}]}`
	expect(t, agent.client.Do("POST", syncPath, huge), 413, "BODY_TOO_LARGE", "unbounded body")
	many := make([]answer, 11)
	for index := range many {
		many[index] = answer{ID: unknownID, OK: true}
	}
	expect(t, agent.raw(many, 0, 1), 400, "RESULTS_INVALID", "too many results")
}

func TestAgentFailureMapsToBadGateway(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	agent := k.serving()
	agent.failing("enforcement.stats", "PROVIDER_UNAVAILABLE")
	expect(t, k.owner.Do("GET", statusPath(k), nil), 502, "PROVIDER_UNAVAILABLE", "agent error code")
	agent.failing("enforcement.stats", "bad code "+canary)
	got := expect(t, k.owner.Do("GET", statusPath(k), nil), 502, "AGENT_FAILED", "malformed agent error code")
	leaks(t, "error response", string(got.Body))
	agent.failing("enforcement.stats", "")
	expect(t, k.owner.Do("GET", statusPath(k), nil), 502, "AGENT_FAILED", "agent failure without a code")
	agent.on("enforcement.stats", func(o order) answer { return answer{ID: o.ID, OK: true} })
	var empty map[string]any
	expect(t, k.owner.Do("GET", statusPath(k), nil), 200, "", "success without a result").JSON(t, &empty)
	if len(empty) != 0 {
		t.Fatalf("success without a result must be an empty object: %+v", empty)
	}
	for _, row := range h.commands(k.tenant) {
		leaks(t, "command row", row.ErrorCode+row.Result)
	}
}

func TestSyncIsIsolatedBetweenTenantsAndSites(t *testing.T) {
	h := setup(t)
	a, b := h.tenant(), h.tenant()
	sibling := a.sibling("api.example.com")
	own, foreign, neighbour := a.agent(), b.agent(), sibling.agent()
	id := h.enqueue(a, "enforcement.stats", map[string]any{}, 5*time.Minute)
	if got := foreign.sync(nil, 0, 10); len(got.Commands) != 0 {
		t.Fatalf("the agent of another organization must not see the command: %+v", got.Commands)
	}
	if got := neighbour.sync(nil, 0, 10); len(got.Commands) != 0 {
		t.Fatalf("the agent of another site must not see the command: %+v", got.Commands)
	}
	theft := []answer{{ID: id, OK: true, Result: stats("all")}}
	absent := []answer{{ID: unknownID, OK: true, Result: stats("all")}}
	for name, agent := range map[string]*fakeAgent{"another organization": foreign, "another site": neighbour} {
		got, missing := agent.raw(theft, 0, 1), agent.raw(absent, 0, 1)
		if got.Status != 200 || got.Status != missing.Status || string(got.Body) != string(missing.Body) {
			t.Fatalf("%s: foreign and unknown commands are distinguishable: %s / %s", name, got.Body, missing.Body)
		}
	}
	if row := h.command(a.tenant, id); row.State != "queued" || row.Result != "" {
		t.Fatalf("a foreign agent must not answer a queued command: %+v", row)
	}
	delivered := own.sync(nil, 0, 10)
	if len(delivered.Commands) != 1 || delivered.Commands[0].ID != id {
		t.Fatalf("command must go to the agent of its own site: %+v", delivered.Commands)
	}
	second := a.agent()
	for name, agent := range map[string]*fakeAgent{"another organization": foreign, "another site": neighbour, "another agent of the same site": second} {
		got, missing := agent.raw(theft, 0, 1), agent.raw(absent, 0, 1)
		if got.Status != 200 || string(got.Body) != string(missing.Body) {
			t.Fatalf("%s: a delivered foreign command is distinguishable: %s / %s", name, got.Body, missing.Body)
		}
	}
	if row := h.command(a.tenant, id); row.State != "delivered" || row.AgentID != own.identity.AgentID || row.Result != "" {
		t.Fatalf("only the agent that took the command may answer: %+v", row)
	}
	own.sync([]answer{{ID: id, OK: true, Result: stats("adds")}}, 0, 1)
	if row := h.command(a.tenant, id); row.State != "done" || !strings.Contains(row.Result, `"adds"`) {
		t.Fatalf("the result of the agent that took the command must be stored: %+v", row)
	}
	if h.count(b.tenant, "agent_commands") != 0 {
		t.Fatalf("another organization must not see command rows")
	}
}
