package stage11

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wafcore/tests/cmd/aisim/sim"
	"wafcore/tests/kit"
)

const (
	compatible        = "openai_compatible"
	compatibleAddress = "https://aisim/compatible/v1"
)

type connectionView struct {
	Kind          string  `json:"kind"`
	Configured    bool    `json:"configured"`
	Active        bool    `json:"active"`
	Source        string  `json:"source"`
	Address       string  `json:"address"`
	DecisionModel string  `json:"decision_model"`
	KeyStored     bool    `json:"key_stored"`
	KeyUpdatedAt  *string `json:"key_updated_at"`
	Revision      int64   `json:"revision"`
}

type testResult struct {
	Provider   string             `json:"provider"`
	Model      string             `json:"model"`
	Outcome    string             `json:"outcome"`
	Connection string             `json:"connection"`
	Scores     map[string]float64 `json:"scores"`
}

func simulatorKey(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(kit.Env(t, "SECRETS_DIR"), "aisim", "api_key"))
	key := strings.TrimSpace(string(data))
	if err != nil || len(key) < 24 {
		t.Fatalf("INFRA-ERROR simulator key could not be read: %v", err)
	}
	return key
}

func (w *world) connect(kind string, fields map[string]string) kit.Reply {
	w.t.Helper()
	return w.lab.Panel.Do("PUT", w.ai("/connections/"+kind), fields)
}

func (w *world) connected(kind string) connectionView {
	w.t.Helper()
	var out struct {
		Items []connectionView `json:"items"`
	}
	kit.JSON(w.t, w.lab.Panel.Do("GET", w.ai("/connections"), nil), &out)
	for _, item := range out.Items {
		if item.Kind == kind {
			return item
		}
	}
	w.t.Fatalf("no %s entry in the connection list", kind)
	return connectionView{}
}

func (w *world) probe() testResult {
	w.t.Helper()
	reply := w.lab.Panel.Do("POST", w.ai("/test"), map[string]any{})
	if reply.Status != http.StatusOK {
		w.t.Fatalf("provider test: %d %s", reply.Status, reply.Body)
	}
	var out testResult
	kit.JSON(w.t, reply, &out)
	return out
}

func (w *world) custom(limit string) {
	w.t.Helper()
	w.must(map[string]any{
		"provider": compatible, "external_calls": true, "acknowledgement": acknowledgement, "privacy_confirmed": true,
		"monthly_cap": limit, "traffic_review": true, "sampling": sampling(1_000_000, 1_000_000),
	})
	w.active(true)
}

func TestCustomEndpointIsSetInThePanelAndUsedForReviewAndTest(t *testing.T) {
	w := start(t)
	key := simulatorKey(t)
	t.Cleanup(func() {
		w.put(map[string]any{"provider": "local"})
		w.lab.Panel.Do("DELETE", w.ai("/connections/"+compatible), nil)
	})
	if reply := w.put(map[string]any{"provider": compatible, "external_calls": true, "acknowledgement": acknowledgement, "privacy_confirmed": true, "monthly_cap": "1.00"}); reply.Code() != "PROVIDER_CONNECTION_MISSING" {
		t.Fatalf("the custom provider was selectable without a connection: %d %s", reply.Status, reply.Body)
	}
	refused := map[string][2]string{
		"http://aisim/compatible/v1":                {"ENDPOINT_URL_INVALID", "scheme"},
		"https://user:pass@aisim/compatible/v1":     {"ENDPOINT_URL_INVALID", "userinfo"},
		"https://169.254.169.254/latest/meta-data":  {"ENDPOINT_TARGET_FORBIDDEN", "forbidden"},
		"https://127.0.0.1:8443/v1":                 {"ENDPOINT_TARGET_FORBIDDEN", "forbidden"},
		"https://postgres:5432/v1":                  {"ENDPOINT_TARGET_FORBIDDEN", "forbidden"},
		"https://control:8444/agent/v1/ai/samples":  {"ENDPOINT_TARGET_FORBIDDEN", "forbidden"},
		"https://aisim:8443/compatible/v1":          {"ENDPOINT_TARGET_FORBIDDEN", "forbidden"},
		"https://no-such-host.example.invalid/v1":   {"ENDPOINT_TARGET_FORBIDDEN", "forbidden"},
		"https://aisim/compatible/v1?api-version=1": {"ENDPOINT_URL_INVALID", "syntax"},
	}
	for address, want := range refused {
		reply := w.connect(compatible, map[string]string{"address": address, "decision_model": sim.ModelCompatible, "api_key": key})
		var body struct {
			Refusal string `json:"refusal"`
		}
		kit.JSON(t, reply, &body)
		if reply.Status != http.StatusBadRequest || reply.Code() != want[0] || body.Refusal != want[1] {
			t.Errorf("%s: want %v, got %d %s", address, want, reply.Status, reply.Body)
		}
	}
	if w.connected(compatible).Configured {
		t.Fatal("a refused address was stored")
	}
	created := w.connect(compatible, map[string]string{"address": compatibleAddress, "decision_model": sim.ModelCompatible, "api_key": key})
	if created.Status != http.StatusOK || strings.Contains(string(created.Body), key) {
		t.Fatalf("connection: %d %s", created.Status, created.Body)
	}
	view := w.connected(compatible)
	if !view.Configured || view.Source != "panel" || !view.KeyStored || view.KeyUpdatedAt == nil || view.Address != compatibleAddress || view.DecisionModel != sim.ModelCompatible {
		t.Fatalf("stored connection: %+v", view)
	}
	w.custom("1.00")
	if result := w.probe(); result.Outcome != "ok" || result.Provider != compatible || result.Model != sim.ModelCompatible || len(result.Scores) != 1 {
		t.Fatalf("provider test through the custom endpoint: %+v", result)
	}
	if got := w.search(sim.MarkerHostile + " garden hose").Status; got != http.StatusOK {
		t.Fatalf("search: status %d", got)
	}
	items := w.settled(1)
	if items[0].State != "reviewed" || items[0].Provider != compatible || items[0].Model != sim.ModelCompatible {
		t.Fatalf("the review did not go through the custom endpoint: %+v", items[0])
	}
	for _, score := range items[0].Scores {
		if score != sim.ScoreHostile {
			t.Fatalf("the score was not taken from the endpoint's answer: %v", items[0].Scores)
		}
	}
	state := kit.ModelSimState(t, 20)
	if state.Calls[sim.EndpointCompatible] != 2 || decisionCalls(state) != 0 || state.Unauthorized != 0 || state.KeyLeaks != 0 {
		t.Fatalf("simulator traffic: calls %v unauthorized %d leaks %d", state.Calls, state.Unauthorized, state.KeyLeaks)
	}
	for _, call := range state.Requests {
		if call.Path != sim.PathCompatible || call.Host != "aisim" || !call.KeyMatched || call.KeyInBody {
			t.Fatalf("a call to the custom endpoint: %+v", call)
		}
	}
	kit.ModelSimKnob(t, "malformed", map[string]any{"endpoint": sim.EndpointCompatible, "kind": sim.KindNotJSON, "count": 1})
	if result := w.probe(); result.Outcome != "invalid_response" || len(result.Scores) != 0 {
		t.Fatalf("an unparseable answer must be a fault, never a score: %+v", result)
	}
	if reply := w.connect(compatible, map[string]string{"decision_model": "no-such-model"}); reply.Status != http.StatusOK {
		t.Fatalf("model change: %d %s", reply.Status, reply.Body)
	}
	if result := w.probe(); result.Outcome != "model_not_found" {
		t.Fatalf("an unknown model should be named: %+v", result)
	}
	wrong := "sk-" + strings.Repeat("w", 30)
	if reply := w.connect(compatible, map[string]string{"decision_model": sim.ModelCompatible, "api_key": wrong}); reply.Status != http.StatusOK || strings.Contains(string(reply.Body), wrong) {
		t.Fatalf("key replacement: %d %s", reply.Status, reply.Body)
	}
	if result := w.probe(); result.Outcome != "unauthorized" || result.Connection != "unauthorized" {
		t.Fatalf("a wrong key should be reported: %+v", result)
	}
	if reply := w.connect(compatible, map[string]string{"api_key": key}); reply.Status != http.StatusOK {
		t.Fatalf("key replacement: %d %s", reply.Status, reply.Body)
	}
	if result := w.probe(); result.Outcome != "ok" {
		t.Fatalf("the replaced key should be used at once: %+v", result)
	}
	analyst := w.lab.Panel.Invite("security_analyst")
	read := analyst.Do("GET", w.ai("/connections"), nil)
	if read.Status != http.StatusOK || strings.Contains(string(read.Body), key) || !strings.Contains(string(read.Body), `"key_stored":true`) {
		t.Fatalf("a reader should see the state without the key: %d %s", read.Status, read.Body)
	}
	if reply := analyst.Do("PUT", w.ai("/connections/"+compatible), map[string]string{"api_key": wrong}); reply.Status != http.StatusForbidden {
		t.Fatalf("an analyst changed the connection: %d %s", reply.Status, reply.Body)
	}
	if reply := w.lab.Panel.Do("DELETE", w.ai("/connections/"+compatible+"/key"), nil); reply.Status != http.StatusOK {
		t.Fatalf("key removal: %d %s", reply.Status, reply.Body)
	}
	if view := w.connected(compatible); view.KeyStored || !view.Configured {
		t.Fatalf("after the removal: %+v", view)
	}
	if result := w.probe(); result.Outcome != "unauthorized" {
		t.Fatalf("without a key the simulator refuses: %+v", result)
	}
	if reply := w.lab.Panel.Do("DELETE", w.ai("/connections/"+compatible), nil); reply.Status != http.StatusOK {
		t.Fatalf("connection removal: %d %s", reply.Status, reply.Body)
	}
	if reply := w.lab.Panel.Do("POST", w.ai("/test"), map[string]any{}); reply.Status != http.StatusConflict || reply.Code() != "PROVIDER_CONNECTION_MISSING" {
		t.Fatalf("without a connection no call may be made: %d %s", reply.Status, reply.Body)
	}
	trail := w.lab.Panel.Do("GET", w.lab.Panel.Org("/audit?limit=200"), nil)
	if trail.Status != http.StatusOK || !strings.Contains(string(trail.Body), "ai.connection_update") || !strings.Contains(string(trail.Body), "ai.connection_delete") || strings.Contains(string(trail.Body), key) || strings.Contains(string(trail.Body), wrong) {
		t.Fatalf("the audit trail should name the changes without a key: %d", trail.Status)
	}
}

func TestPanelKeyForTheBuiltInServiceWinsOverTheInstallationKey(t *testing.T) {
	w := start(t)
	t.Cleanup(func() {
		w.put(map[string]any{"provider": "local"})
		w.lab.Panel.Do("DELETE", w.ai("/connections/celeris"), nil)
	})
	w.external("1.00")
	if view := w.connected("celeris"); !view.Configured || view.Source != "installation" || view.KeyStored {
		t.Fatalf("with nothing set in the panel the installation key is in use: %+v", view)
	}
	if result := w.probe(); result.Outcome != "ok" || result.Model != sim.ModelDecision {
		t.Fatalf("the installation key should keep working unchanged: %+v", result)
	}
	wrong := "ck_" + strings.Repeat("w", 24)
	if reply := w.connect("celeris", map[string]string{"api_key": wrong}); reply.Status != http.StatusOK || strings.Contains(string(reply.Body), wrong) {
		t.Fatalf("panel key: %d %s", reply.Status, reply.Body)
	}
	if view := w.connected("celeris"); view.Source != "panel" || !view.KeyStored {
		t.Fatalf("panel key state: %+v", view)
	}
	if reply := w.lab.Panel.Do("POST", w.ai("/test"), map[string]any{}); reply.Status != http.StatusConflict || reply.Code() != "PRIVACY_CONFIRMATION_REQUIRED" {
		t.Fatalf("calls move to the key of the organisation, the declaration must be made again first: %d %s", reply.Status, reply.Body)
	}
	w.must(map[string]any{"privacy_confirmed": true})
	if result := w.probe(); result.Outcome != "unauthorized" {
		t.Fatalf("the key set in the panel must take precedence over the installation key: %+v", result)
	}
	state := kit.ModelSimState(t, 5)
	if state.Unauthorized != 1 || state.Authorized != 1 {
		t.Fatalf("the simulator should have seen one call with each key: %+v", state.Calls)
	}
	if reply := w.connect("celeris", map[string]string{"address": compatibleAddress, "api_key": wrong}); reply.Code() != "CONNECTION_FIELD_FIXED" {
		t.Fatalf("the address of the built-in service is fixed: %d %s", reply.Status, reply.Body)
	}
	if reply := w.lab.Panel.Do("DELETE", w.ai("/connections/celeris/key"), nil); reply.Status != http.StatusOK {
		t.Fatalf("key removal: %d %s", reply.Status, reply.Body)
	}
	if reply := w.lab.Panel.Do("POST", w.ai("/test"), map[string]any{}); reply.Status != http.StatusConflict || reply.Code() != "PRIVACY_CONFIRMATION_REQUIRED" {
		t.Fatalf("calls move to the key of the installation, the declaration must be made again first: %d %s", reply.Status, reply.Body)
	}
	w.must(map[string]any{"privacy_confirmed": true})
	if result := w.probe(); result.Outcome != "ok" {
		t.Fatalf("after the removal the installation key is the fallback: %+v", result)
	}
	other := kit.NewLab(t, "test")
	var listed struct {
		Items []connectionView `json:"items"`
	}
	kit.JSON(t, other.Panel.Do("GET", other.Panel.Org("/ai/connections"), nil), &listed)
	for _, item := range listed.Items {
		if item.Source == "panel" || item.KeyStored {
			t.Fatalf("another organisation sees a panel connection it never stored: %+v", item)
		}
	}
	if reply := other.Panel.Do("GET", w.ai("/connections"), nil); reply.Status == http.StatusOK {
		t.Fatalf("another organisation read the connections of this one: %d", reply.Status)
	}
}
