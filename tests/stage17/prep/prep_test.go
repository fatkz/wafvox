package prep

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"wafcore/tests/kit"
)

const (
	routeID     = "search-v1"
	allowedPath = "/search?q=book&page=2"
	invalidPath = "/search?q=book&page=0"
	attackPath  = "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
)

func emit(t *testing.T, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("result could not be encoded: %v", err)
	}
	fmt.Printf("STAGE17_JSON %s\n", data)
}

func created(t *testing.T, reply kit.Reply) string {
	t.Helper()
	if reply.Status != http.StatusCreated {
		t.Fatalf("creation failed: %d %s", reply.Status, reply.Body)
	}
	var body struct {
		ID string `json:"id"`
	}
	kit.JSON(t, reply, &body)
	return body.ID
}

func owner(t *testing.T, email, password string) *kit.Panel {
	t.Helper()
	p := kit.NewPanel(t)
	reply := p.Do("POST", "/api/v1/auth/signup", map[string]string{"email": email, "name": "Stage Seventeen Owner", "password": password, "organization_name": "Stage Seventeen Team"})
	if reply.Status != http.StatusAccepted {
		t.Fatalf("signup: %d %s", reply.Status, reply.Body)
	}
	verify := p.Do("POST", "/api/v1/auth/verify-email", map[string]string{"token": kit.MailToken(t, email, "verify"), "password": password})
	if verify.Status != http.StatusOK {
		t.Fatalf("email verification: %d %s", verify.Status, verify.Body)
	}
	if login := p.Login(email, password); login.Status != http.StatusOK {
		t.Fatalf("login: %d %s", login.Status, login.Body)
	}
	p.Refresh()
	return p
}

func publish(t *testing.T, lab *kit.Lab) string {
	t.Helper()
	route := map[string]any{"id": routeID, "method": "GET", "path": "/search", "mode": "enforce", "additional_query": "reject", "query": []map[string]any{
		{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}},
		{"name": "page", "type": "integer", "minimum": 1, "maximum": 100},
	}}
	var draft struct {
		Revision int64 `json:"revision"`
	}
	kit.JSON(t, lab.Panel.Do("GET", lab.Policy("/draft"), nil), &draft)
	if saved := lab.Panel.Do("PUT", lab.Policy("/draft/routes/"+routeID), map[string]any{"revision": draft.Revision, "route": route}); saved.Status != http.StatusOK {
		t.Fatalf("saving the route: %d %s", saved.Status, saved.Body)
	}
	probe := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	if reply := lab.Panel.Do("PUT", lab.Policy("/tests/product"), probe); reply.Status != http.StatusOK {
		t.Fatalf("saving the policy test: %d %s", reply.Status, reply.Body)
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "stage 17 seed"})
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	kit.JSON(t, built, &version)
	if built.Status != http.StatusCreated {
		t.Fatalf("building the version: %d %s", built.Status, built.Body)
	}
	for _, step := range []struct {
		name string
		body any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		if reply := lab.Panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.name), step.body); reply.Status != http.StatusOK {
			t.Fatalf("%s: %d %s", step.name, reply.Status, reply.Body)
		}
	}
	lab.Running(version.Label)
	return version.Label
}

func cut(t *testing.T, lab *kit.Lab) {
	t.Helper()
	if reply := lab.Admin("POST", "/__test/usage/cut", nil); reply.Status != http.StatusNoContent {
		t.Fatalf("cutting the usage minute: %d %s", reply.Status, reply.Body)
	}
	deadline := time.Now().Add(30 * time.Second)
	last := ""
	for time.Now().Before(deadline) {
		reply := lab.Admin("GET", "/internal/v1/usage", nil)
		var stats struct {
			Pending *int `json:"pending"`
		}
		last = string(reply.Body)
		if reply.Status == http.StatusOK && json.Unmarshal(reply.Body, &stats) == nil && stats.Pending != nil && *stats.Pending == 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("the lab agent still holds undelivered usage records: %s", last)
}

func events(t *testing.T, p *kit.Panel, want int) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	seen := 0
	for time.Now().Before(deadline) {
		var page struct {
			Items []json.RawMessage `json:"items"`
		}
		reply := p.Do("GET", p.Org("/events?limit=200"), nil)
		if reply.Status == http.StatusOK {
			kit.JSON(t, reply, &page)
			if seen = len(page.Items); seen >= want {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("the control service shows %d refusal events, %d were sent", seen, want)
}

func seed(t *testing.T) {
	p := owner(t, kit.Env(t, "STAGE17_EMAIL"), kit.Env(t, "STAGE17_PASSWORD"))
	project := created(t, p.Do("POST", p.Org("/projects"), map[string]string{"name": "web"}))
	testEnv := created(t, p.Do("POST", p.Org("/projects/"+project+"/environments"), map[string]string{"name": "test", "kind": "test"}))
	staging := created(t, p.Do("POST", p.Org("/projects/"+project+"/environments"), map[string]string{"name": "staging", "kind": "staging"}))
	labSite := created(t, p.Do("POST", p.Org("/environments/"+testEnv+"/sites"), map[string]string{"name": "lab", "hostname": "lab.example.com", "profile": "inline", "origin_url": "https://shop:8443", "origin_server_name": "shop"}))
	shopSite := created(t, p.Do("POST", p.Org("/environments/"+staging+"/sites"), map[string]string{"name": "shop", "hostname": "shop.example.com", "profile": "inline", "origin_url": "https://shop:8443", "origin_server_name": "shop"}))
	if reply := p.Do("POST", p.Org("/sites/"+shopSite+"/verify"), map[string]string{"method": "local_demo"}); reply.Status != http.StatusOK {
		t.Fatalf("verifying the staging site: %d %s", reply.Status, reply.Body)
	}
	lab := (&kit.Lab{Panel: p, Project: project, Environment: testEnv, Site: labSite, Hostname: "lab.example.com"}).For(t).Attach()
	label := publish(t, lab)
	now := time.Now().UTC()
	if now.Second() > 35 {
		time.Sleep(time.Duration(61-now.Second()) * time.Second)
	}
	from := time.Now().UTC()
	counts := map[string]int{"allowed": 0, "validation": 0, "security": 0}
	plan := []struct {
		outcome string
		path    string
		status  int
		times   int
	}{{"allowed", allowedPath, http.StatusOK, 5}, {"validation", invalidPath, http.StatusBadRequest, 3}, {"security", attackPath, http.StatusForbidden, 2}}
	for _, item := range plan {
		for range item.times {
			reply := lab.Send("GET", item.path, nil, nil)
			if reply.Status != item.status {
				t.Fatalf("%s request %s: %d, want %d", item.outcome, item.path, reply.Status, item.status)
			}
			counts[item.outcome]++
		}
	}
	to := time.Now().UTC()
	cut(t, lab)
	events(t, p, counts["validation"]+counts["security"])
	emit(t, map[string]any{
		"org_id": p.OrgID, "owner_email": p.Email, "project_id": project,
		"environment_id": testEnv, "environment_name": "test", "site_id": labSite, "hostname": "lab.example.com",
		"other_environment_id": staging, "other_environment_name": "staging", "other_site_id": shopSite, "other_hostname": "shop.example.com",
		"agent_id": lab.AgentID, "version_label": label, "route_id": routeID,
		"sent_from": from.Format(time.RFC3339), "sent_to": to.Format(time.RFC3339), "minute": from.Truncate(time.Minute).Format(time.RFC3339),
		"allowed": counts["allowed"], "validation": counts["validation"], "security": counts["security"],
		"refused": counts["validation"] + counts["security"], "requests": counts["allowed"] + counts["validation"] + counts["security"],
	})
}

func TestStage17Step(t *testing.T) {
	switch os.Getenv("STAGE17_STEP") {
	case "":
		return
	case "seed":
		seed(t)
	case "mail":
		emit(t, map[string]string{"token": kit.MailToken(t, kit.Env(t, "STAGE17_EMAIL"), kit.Env(t, "STAGE17_KIND"))})
	default:
		t.Fatalf("unknown step: %s", os.Getenv("STAGE17_STEP"))
	}
}
