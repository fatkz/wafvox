package prep

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"wafcore/tests/kit"
)

func admin(t *testing.T, method, path string, body []byte) kit.Reply {
	t.Helper()
	req := kit.Request(t, method, kit.Env(t, "LAB_AGENT_ADMIN_URL")+path, bytes.NewReader(body))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return kit.Do(t, kit.Client(kit.TLS(t, "agent", true)), req)
}

func await(t *testing.T, what string, done func(kit.PolicyStatus) bool) kit.PolicyStatus {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var last kit.PolicyStatus
	for time.Now().Before(deadline) {
		reply := admin(t, http.MethodGet, "/internal/v1/policy", nil)
		if reply.Status == http.StatusOK {
			kit.JSON(t, reply, &last)
			if done(last) {
				return last
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("expected state was not reached (%s): %+v", what, last)
	return last
}

func emit(t *testing.T, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("result could not be encoded: %v", err)
	}
	fmt.Printf("STAGE14_JSON %s\n", data)
}

func visit(t *testing.T, target string) kit.Reply {
	t.Helper()
	req := kit.Request(t, http.MethodGet, kit.Env(t, "LAB_AGENT_URL")+target, nil)
	req.Host = kit.Env(t, "STAGE14_HOSTNAME")
	return kit.Do(t, kit.Client(kit.TLS(t, kit.Env(t, "GATEWAY_HOST"), false)), req)
}

func TestStage14Step(t *testing.T) {
	switch os.Getenv("STAGE14_STEP") {
	case "":
		return
	case "mail":
		emit(t, map[string]string{"token": kit.MailToken(t, kit.Env(t, "STAGE14_EMAIL"), kit.Env(t, "STAGE14_KIND"))})
	case "staff":
		kit.AssignStaff(t, kit.Env(t, "STAGE14_EMAIL"), kit.Env(t, "STAGE14_ROLE"))
		emit(t, map[string]string{"role": kit.Env(t, "STAGE14_ROLE")})
	case "enroll":
		body, _ := json.Marshal(map[string]string{"code": kit.Env(t, "STAGE14_CODE")})
		reply := admin(t, http.MethodPost, "/__test/enroll", body)
		if reply.Status != http.StatusOK {
			t.Fatalf("the lab agent could not enroll: %d %s", reply.Status, reply.Body)
		}
		var out struct {
			AgentID string `json:"agent_id"`
		}
		kit.JSON(t, reply, &out)
		status := await(t, "agent attached to the new site", func(s kit.PolicyStatus) bool { return s.AgentID == out.AgentID && s.SiteID != "" })
		emit(t, map[string]string{"agent_id": out.AgentID, "site_id": status.SiteID})
	case "refuse":
		label := kit.Env(t, "STAGE14_LABEL")
		await(t, "running version "+label, func(s kit.PolicyStatus) bool { return s.Running == label })
		allowed := visit(t, kit.Env(t, "STAGE14_ALLOWED_PATH"))
		if allowed.Status >= 400 {
			t.Fatalf("the valid request was not let through: %d %s", allowed.Status, allowed.Body)
		}
		refused := visit(t, kit.Env(t, "STAGE14_REFUSED_PATH"))
		if refused.Status < 400 || refused.Status >= 500 {
			t.Fatalf("the invalid request was not refused: %d %s", refused.Status, refused.Body)
		}
		emit(t, map[string]any{"status": refused.Status, "request_id": refused.Header.Get("X-Request-Id"), "allowed_status": allowed.Status})
	default:
		t.Fatalf("unknown step: %s", os.Getenv("STAGE14_STEP"))
	}
}
