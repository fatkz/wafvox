package stage17

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"wafcore/tests/kit"
)

type impactTally struct {
	Evaluated int `json:"evaluated"`
	Reliable  int `json:"reliable"`
	Masked    int `json:"masked"`
}

type impactRoute struct {
	RouteID          string `json:"route_id"`
	Evaluated        int    `json:"evaluated"`
	Reliable         int    `json:"reliable"`
	Masked           int    `json:"masked"`
	AllowedToRefused int    `json:"allowed_to_refused"`
	RefusedToAllowed int    `json:"refused_to_allowed"`
	ObservedOnly     int    `json:"observed_only"`
}

type impactStack struct {
	State     string `json:"state"`
	Candidate struct {
		Kind     string  `json:"kind"`
		ID       *string `json:"id"`
		Label    *string `json:"label"`
		Revision *int64  `json:"revision"`
	} `json:"candidate"`
	Baseline *struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	} `json:"baseline"`
	Window struct {
		Hours int `json:"hours"`
	} `json:"window"`
	Samples struct {
		impactTally
		Events  impactTally    `json:"events"`
		Fields  impactTally    `json:"field_samples"`
		Reasons map[string]int `json:"masked_reasons"`
	} `json:"samples"`
	Decisions struct {
		Changed          int           `json:"changed"`
		AllowedToRefused int           `json:"allowed_to_refused"`
		RefusedToAllowed int           `json:"refused_to_allowed"`
		Routes           []impactRoute `json:"routes"`
	} `json:"decisions"`
	Sessions struct {
		Affected     int `json:"affected"`
		NewlyRefused int `json:"newly_refused"`
	} `json:"sessions"`
	Tasks struct {
		Estimate       bool `json:"estimate"`
		TemporaryTasks int  `json:"temporary_tasks"`
	} `json:"tasks"`
	Limits struct {
		MaxEvents int `json:"max_events"`
	} `json:"limits"`
	Partial struct {
		EventsCapped     bool `json:"events_capped"`
		SamplesCapped    bool `json:"samples_capped"`
		TimeLimitReached bool `json:"time_limit_reached"`
	} `json:"partial"`
}

func impactExpect(t *testing.T, what string, reply kit.Reply, status int, code string) {
	t.Helper()
	if reply.Status != status {
		t.Fatalf("%s: expected %d %q, got %d %s", what, status, code, reply.Status, reply.Body)
	}
	if code != "" && reply.Code() != code {
		t.Fatalf("%s: expected code %q, got %s", what, code, reply.Body)
	}
}

func impactSendTraffic(t *testing.T, lab *kit.Lab) {
	t.Helper()
	v := &kit.Visitor{}
	lab.Visit(v, "/search?q=pen", true)
	if v.Cookie == "" {
		t.Fatalf("the first navigation must establish a session cookie")
	}
	headers := v.Headers(false)
	for range 2 {
		impactExpect(t, "valid search", lab.Send("GET", "/search?q=pen", nil, headers), http.StatusOK, "")
	}
	for range 2 {
		impactExpect(t, "xss attack", lab.Send("GET", "/search?q="+url.QueryEscape("<script>alert(1)</script>"), nil, headers), http.StatusForbidden, "")
	}
	for range 2 {
		impactExpect(t, "sqli attack", lab.Send("GET", "/search?q="+url.QueryEscape("1' UNION SELECT password FROM users--"), nil, headers), http.StatusForbidden, "")
	}
}

func TestImpactShowsChangedDecisionsBeforePublishingThroughTheStack(t *testing.T) {
	lab := kit.NewLab(t, "test").Attach()
	lab.ResetEnforcement()
	t.Cleanup(lab.ResetEnforcement)

	search := map[string]any{
		"id": "search-v1", "method": "GET", "path": "/search", "mode": "enforce", "additional_query": "reject",
		"query": []map[string]any{{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}}},
	}
	var draft struct {
		Revision int64 `json:"revision"`
	}
	kit.JSON(t, lab.Panel.Do("GET", lab.Policy("/draft"), nil), &draft)
	impactExpect(t, "save route", lab.Panel.Do("PUT", lab.Policy("/draft/routes/search-v1"), map[string]any{"revision": draft.Revision, "route": search}), http.StatusOK, "")
	probe := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	impactExpect(t, "save test", lab.Panel.Do("PUT", lab.Policy("/tests/product"), probe), http.StatusOK, "")
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "impact test"})
	kit.JSON(t, built, &version)
	if built.Status != http.StatusCreated {
		t.Fatalf("version: %d %s", built.Status, built.Body)
	}
	for _, step := range []struct {
		name string
		body any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		impactExpect(t, step.name, lab.Panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.name), step.body), http.StatusOK, "")
	}
	lab.Running(version.Label)

	impactSendTraffic(t, lab)
	time.Sleep(2 * time.Second)

	var before impactStack
	impactExpect(t, "impact before draft change", lab.Panel.Do("GET", lab.Policy("/impact"), nil), http.StatusOK, "")
	kit.JSON(t, lab.Panel.Do("GET", lab.Policy("/impact"), nil), &before)
	if before.State != "ready" || before.Baseline == nil || before.Baseline.Label != version.Label || before.Candidate.Kind != "draft" || before.Decisions.Changed != 0 || before.Sessions.Affected != 0 || !before.Tasks.Estimate {
		t.Fatalf("impact of an unchanged draft should report zero changes: %s", toJSON(before))
	}

	observeSearch := map[string]any{
		"id": "search-v1", "method": "GET", "path": "/search", "mode": "observe", "additional_query": "reject",
		"query": []map[string]any{{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}}},
	}
	kit.JSON(t, lab.Panel.Do("GET", lab.Policy("/draft"), nil), &draft)
	impactExpect(t, "save observe route", lab.Panel.Do("PUT", lab.Policy("/draft/routes/search-v1"), map[string]any{"revision": draft.Revision, "route": observeSearch}), http.StatusOK, "")

	versionsBody := lab.Panel.Do("GET", lab.Policy("/versions"), nil)
	impactExpect(t, "versions snapshot", versionsBody, http.StatusOK, "")
	auditBody := lab.Panel.Do("GET", lab.Panel.Org("/audit?limit=200"), nil)
	impactExpect(t, "audit snapshot", auditBody, http.StatusOK, "")

	var after impactStack
	kit.JSON(t, lab.Panel.Do("GET", lab.Policy("/impact"), nil), &after)
	if after.State != "ready" || after.Decisions.Changed < 1 || after.Decisions.RefusedToAllowed < 1 || after.Sessions.Affected < 1 || after.Tasks.TemporaryTasks != 0 {
		t.Fatalf("changing enforce to observe should turn refusals into allowances: %s", toJSON(after))
	}
	if after.Samples.Reliable < 1 {
		t.Fatalf("at least one event should be replayed reliably: %s", toJSON(after))
	}
	if after.Decisions.AllowedToRefused != 0 {
		t.Fatalf("no allowed-to-refused transitions when switching to observe mode: %s", toJSON(after))
	}

	versionsAfter := lab.Panel.Do("GET", lab.Policy("/versions"), nil)
	impactExpect(t, "versions after", versionsAfter, http.StatusOK, "")
	if string(versionsAfter.Body) != string(versionsBody.Body) {
		t.Fatalf("looking at the impact changed the version list")
	}
	auditAfter := lab.Panel.Do("GET", lab.Panel.Org("/audit?limit=200"), nil)
	impactExpect(t, "audit after", auditAfter, http.StatusOK, "")
	if len(auditAfter.Body) != len(auditBody.Body) {
		t.Fatalf("looking at the impact wrote an audit entry")
	}

	impactExpect(t, "version impact", lab.Panel.Do("GET", lab.Policy("/impact?version="+version.ID), nil), http.StatusOK, "")
	impactExpect(t, "unknown version impact", lab.Panel.Do("GET", lab.Policy("/impact?version=00000000-0000-4000-8000-000000000000"), nil), http.StatusNotFound, "VERSION_UNKNOWN")
	impactExpect(t, "bad window", lab.Panel.Do("GET", lab.Policy("/impact?hours=0"), nil), http.StatusBadRequest, "WINDOW_INVALID")

	other := kit.NewLab(t, "test").Attach()
	impactExpect(t, "another lab", other.Panel.Do("GET", other.Policy("/impact"), nil), http.StatusOK, "")
	var otherImpact impactStack
	kit.JSON(t, other.Panel.Do("GET", other.Policy("/impact"), nil), &otherImpact)
	if otherImpact.Samples.Evaluated != 0 || otherImpact.Decisions.Changed != 0 {
		t.Fatalf("another lab should see zero events from the first: %s", toJSON(otherImpact))
	}
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	if len(b) > 2000 {
		return string(b[:2000]) + "..."
	}
	return string(b)
}

func TestImpactDoesNotLeakRequestValuesOrSecretMarkersInTheResponse(t *testing.T) {
	lab := kit.NewLab(t, "test").Attach()
	lab.ResetEnforcement()
	t.Cleanup(lab.ResetEnforcement)

	search := map[string]any{
		"id": "search-v1", "method": "GET", "path": "/search", "mode": "enforce", "additional_query": "reject",
		"query": []map[string]any{{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}}},
	}
	var draft struct {
		Revision int64 `json:"revision"`
	}
	kit.JSON(t, lab.Panel.Do("GET", lab.Policy("/draft"), nil), &draft)
	impactExpect(t, "save route", lab.Panel.Do("PUT", lab.Policy("/draft/routes/search-v1"), map[string]any{"revision": draft.Revision, "route": search}), http.StatusOK, "")
	probe := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	impactExpect(t, "save test", lab.Panel.Do("PUT", lab.Policy("/tests/product"), probe), http.StatusOK, "")
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "leak test"})
	kit.JSON(t, built, &version)
	if built.Status != http.StatusCreated {
		t.Fatalf("version: %d %s", built.Status, built.Body)
	}
	for _, step := range []struct {
		name string
		body any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		impactExpect(t, step.name, lab.Panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.name), step.body), http.StatusOK, "")
	}
	lab.Running(version.Label)

	v := &kit.Visitor{}
	lab.Visit(v, "/search?q=pen", true)
	impactExpect(t, "xss", lab.Send("GET", "/search?q="+url.QueryEscape("<script>alert(1)</script>"), nil, v.Headers(false)), http.StatusForbidden, "")
	time.Sleep(2 * time.Second)

	reply := lab.Panel.Do("GET", lab.Policy("/impact"), nil)
	impactExpect(t, "impact", reply, http.StatusOK, "")
	body := string(reply.Body)
	for _, secret := range []string{"<script>", "alert(1)", "203.0.113"} {
		if strings.Contains(body, secret) {
			t.Fatalf("impact response leaks %q: %s", secret, body)
		}
	}
}
