package kit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

type WafRef struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

type WafAction struct {
	ActionID          string           `json:"action_id"`
	ParentID          string           `json:"parent_id"`
	ConnectorID       string           `json:"connector_id"`
	ConnectorVersion  int              `json:"connector_version"`
	Provider          string           `json:"provider"`
	Mode              string           `json:"mode"`
	Account           string           `json:"account"`
	Address           string           `json:"address"`
	RouteID           string           `json:"route_id"`
	State             string           `json:"state"`
	VerificationLevel string           `json:"verification_level"`
	RemoteRef         string           `json:"remote_ref"`
	ErrorCode         string           `json:"error_code"`
	ReasonCode        string           `json:"reason_code"`
	ExpiresAt         time.Time        `json:"expires_at"`
	RequestedAt       time.Time        `json:"requested_at"`
	CheckedAt         *time.Time       `json:"checked_at"`
	Attempts          int              `json:"attempts"`
	Owned             bool             `json:"owned"`
	Foreign           bool             `json:"foreign"`
	Overdue           bool             `json:"overdue"`
	RevokeReason      string           `json:"revoke_reason"`
	Steps             []map[string]any `json:"steps"`
}

type WafAlert struct {
	ID          string    `json:"ID"`
	Kind        string    `json:"Kind"`
	Severity    string    `json:"Severity"`
	ActionID    string    `json:"ActionID"`
	ConnectorID string    `json:"ConnectorID"`
	Code        string    `json:"Code"`
	At          time.Time `json:"At"`
	Open        bool      `json:"Open"`
}

type WafStats struct {
	Halt             string         `json:"halt"`
	Depth            map[string]int `json:"depth"`
	Adds             int            `json:"adds"`
	Removals         int            `json:"removals"`
	Verifications    int            `json:"verifications"`
	OldestAgeSeconds int            `json:"oldest_age_seconds"`
	OverdueRemovals  int            `json:"overdue_removals"`
	PausedConnectors []string       `json:"paused_connectors"`
	Alerts           []WafAlert     `json:"alerts"`
}

type WafApplied struct {
	LocalID string `json:"local_id"`
	Actions []struct {
		ActionID    string `json:"action_id"`
		ConnectorID string `json:"connector_id"`
	} `json:"actions"`
	Rejected []struct {
		ConnectorID string `json:"connector_id"`
		Code        string `json:"code"`
	} `json:"rejected"`
}

func Token(bytes int) string {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return hex.EncodeToString(raw)
}

func WafScope() map[string]string {
	return map[string]string{"environment": "lab", "host": "lab.example.com", "method": "GET", "path": "/search"}
}

func WafCommand(t testing.TB, kind string, payload any) (json.RawMessage, string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"kind": kind, "payload": payload})
	Infra(t, err, "command body")
	reply := labAdmin(t, "POST", "/__test/waf/command", body)
	if reply.Status != http.StatusOK {
		t.Fatalf("%s lab agent did not accept the command (%s): %d %s", marker, kind, reply.Status, reply.Body)
	}
	var out struct {
		OK     bool            `json:"ok"`
		Code   string          `json:"code"`
		Result json.RawMessage `json:"result"`
	}
	JSON(t, reply, &out)
	return out.Result, out.Code
}

func WafReset(t testing.TB) {
	t.Helper()
	if reply := labAdmin(t, "POST", "/__test/waf/reset", nil); reply.Status != http.StatusNoContent {
		t.Fatalf("%s could not reset the external restriction state: %d %s", marker, reply.Status, reply.Body)
	}
}

func WafConfig(t testing.TB, id, provider, mode string) map[string]any {
	t.Helper()
	entry, ok := SimManifest(t)[provider]
	if !ok {
		t.Fatalf("%s simulator does not know provider %s", marker, provider)
	}
	config := map[string]any{"id": id, "version": 1, "provider": provider, "name": "Test " + provider, "mode": mode, "scope": WafScope(), "settings": entry.Settings}
	if config["settings"] == nil {
		config["settings"] = map[string]string{}
	}
	if len(entry.Template) > 0 && string(entry.Template) != "null" {
		template := string(entry.Template)
		template = strings.Replace(template, `"mode":"dry_run"`, `"mode":"`+mode+`"`, 1)
		config["template"] = []byte(template)
	}
	return config
}

func WafConnect(t testing.TB, id, provider, mode string, automation map[string]any) {
	t.Helper()
	if automation == nil {
		automation = map[string]any{"enabled": false}
	}
	if _, code := WafCommand(t, "connector.put", map[string]any{"config": WafConfig(t, id, provider, mode), "automation": automation}); code != "" {
		t.Fatalf("could not enable the connector (%s): %s", provider, code)
	}
}

func WafApply(t testing.TB, address string, ttl time.Duration, connectors ...string) (string, WafApplied) {
	t.Helper()
	id := Token(8)
	refs := []WafRef{}
	for _, connector := range connectors {
		refs = append(refs, WafRef{ID: connector, Version: 1})
	}
	result, code := WafCommand(t, "restriction.apply", map[string]any{
		"restriction_id": id, "address": address, "scope": WafScope(), "route_id": "search-v1", "reason_code": "OPERATOR_REQUEST",
		"expires_at": time.Now().Add(ttl).UTC().Format(time.RFC3339Nano), "connectors": refs, "actor": "test",
	})
	if code != "" {
		t.Fatalf("could not apply the restriction: %s", code)
	}
	var out WafApplied
	if err := json.Unmarshal(result, &out); err != nil {
		t.Fatalf("could not decode the restriction reply: %v %s", err, result)
	}
	return id, out
}

func WafRevoke(t testing.TB, restrictionID, reason string) string {
	t.Helper()
	_, code := WafCommand(t, "restriction.revoke", map[string]any{"restriction_id": restrictionID, "operation_id": "op_" + Token(8), "reason": reason, "actor": "test"})
	return code
}

func WafActions(t testing.TB, parent string) []WafAction {
	t.Helper()
	path := "/internal/v1/waf/actions"
	if parent != "" {
		path += "?parent=" + parent
	}
	reply := labAdmin(t, "GET", path, nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("%s could not read the external action list: %d %s", marker, reply.Status, reply.Body)
	}
	var out struct {
		Actions []WafAction `json:"actions"`
	}
	JSON(t, reply, &out)
	return out.Actions
}

func WafAction1(t testing.TB, actionID string) WafAction {
	t.Helper()
	for _, action := range WafActions(t, "") {
		if action.ActionID == actionID {
			return action
		}
	}
	t.Fatalf("external action not found: %s", actionID)
	return WafAction{}
}

func WafAwait(t testing.TB, actionID, what string, limit time.Duration, done func(WafAction) bool) WafAction {
	t.Helper()
	deadline := time.Now().Add(limit)
	var last WafAction
	for {
		last = WafAction1(t, actionID)
		if done(last) {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected external action state was not reached (%s): state %s, evidence %s, error %q, attempts %d", what, last.State, last.VerificationLevel, last.ErrorCode, last.Attempts)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func WafState(t testing.TB, actionID, state string, limit time.Duration) WafAction {
	t.Helper()
	return WafAwait(t, actionID, "state "+state, limit, func(a WafAction) bool { return a.State == state })
}

func WafStatus(t testing.TB) WafStats {
	t.Helper()
	reply := labAdmin(t, "GET", "/internal/v1/waf/stats", nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("%s could not read the external action stats: %d %s", marker, reply.Status, reply.Body)
	}
	var out WafStats
	JSON(t, reply, &out)
	return out
}

func WorkerURLs(t testing.TB) []string {
	t.Helper()
	return strings.Split(Env(t, "LAB_WORKER_ADMIN_URLS"), ",")
}

func WorkerCall(t testing.TB, index int, method, path string) Reply {
	t.Helper()
	return Do(t, Client(TLS(t, "worker", true)), Request(t, method, WorkerURLs(t)[index]+path, nil))
}

func WorkerRestart(t testing.TB, index int) {
	t.Helper()
	if reply := WorkerCall(t, index, "POST", "/__test/restart"); reply.Status != http.StatusAccepted {
		t.Fatalf("%s could not restart the worker: %d %s", marker, reply.Status, reply.Body)
	}
	deadline := time.Now().Add(40 * time.Second)
	time.Sleep(400 * time.Millisecond)
	client := Client(TLS(t, "worker", true))
	for time.Now().Before(deadline) {
		req, err := http.NewRequest("GET", WorkerURLs(t)[index]+"/metrics", nil)
		if err == nil {
			if res, err := client.Do(req); err == nil {
				res.Body.Close()
				if res.StatusCode == http.StatusOK {
					return
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("%s worker did not come back after restart", marker)
}

func SimMembers(t testing.TB, provider, address string) []SimMember {
	t.Helper()
	found := []SimMember{}
	for _, member := range SimState(t, provider).Members {
		if member.Address == address || member.Address == address+"/32" || member.Address == address+"/128" {
			found = append(found, member)
		}
	}
	return found
}
