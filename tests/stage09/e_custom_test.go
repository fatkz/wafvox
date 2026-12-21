package stage09

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/internal/waf/providers/cloudflare/cloudflarefake"
	"wafcore/tests/kit"
)

func customConfig(t *testing.T, id, provider, variant string) map[string]any {
	t.Helper()
	entry := kit.SimManifest(t)[provider]
	template := entry.Template
	if variant != "" {
		found, ok := entry.Variants[variant]
		if !ok {
			t.Fatalf("simulator has no %s variant for %s", variant, provider)
		}
		template = found.Template
	}
	return map[string]any{"id": id, "version": 1, "provider": provider, "name": "Custom target " + id, "mode": "live", "scope": kit.WafScope(), "settings": map[string]string{}, "template": []byte(template)}
}

func retarget(t *testing.T, config map[string]any, change func(template map[string]any)) map[string]any {
	t.Helper()
	var template map[string]any
	if err := json.Unmarshal(config["template"].([]byte), &template); err != nil {
		t.Fatalf("simulator template is not valid JSON: %v", err)
	}
	change(template)
	encoded, err := json.Marshal(template)
	if err != nil {
		t.Fatalf("template could not be encoded: %v", err)
	}
	out := map[string]any{}
	for key, value := range config {
		out[key] = value
	}
	out["template"] = encoded
	return out
}

func TestCustomRestCompletesTheCycleWithEveryIdentityKind(t *testing.T) {
	for _, item := range []struct{ name, id, variant string }{
		{"bearer", "sim_custom_rest", ""},
		{"oauth2 client credentials", "sim_custom_rest_oauth2", "oauth2"},
		{"hmac signature", "sim_custom_rest_hmac", "hmac"},
	} {
		t.Run(item.name, func(t *testing.T) {
			fresh(t, "custom_rest")
			cycleWith(t, "custom_rest", item.id, customConfig(t, item.id, "custom_rest", item.variant), false)
		})
	}
}

func TestCustomRestAcceptedIsNotCompletion(t *testing.T) {
	fresh(t, "custom_rest")
	id := "sim_custom_rest"
	kit.WafCommand(t, "connector.put", map[string]any{"config": customConfig(t, id, "custom_rest", ""), "automation": map[string]any{"enabled": false}})
	kit.SimKnob(t, "custom_rest", "delay", map[string]int{"polls": 4})
	ip := address()
	_, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	action := single(t, applied)
	waiting := kit.WafState(t, action, "submitted", 20*time.Second)
	if waiting.VerificationLevel == "membership_checked" || waiting.CheckedAt != nil {
		t.Fatalf("an accepted request was counted as an active restriction: %+v", waiting)
	}
	done := kit.WafState(t, action, "confirmed", 40*time.Second)
	if done.VerificationLevel != "membership_checked" || done.RemoteRef == "" {
		t.Fatalf("completion was not read back from the target: %+v", done)
	}
}

func TestCustomRestMissingAnswerIsReadBeforeAnyRepeat(t *testing.T) {
	fresh(t, "custom_rest")
	id := "sim_custom_rest"
	kit.WafCommand(t, "connector.put", map[string]any{"config": customConfig(t, id, "custom_rest", ""), "automation": map[string]any{"enabled": false}})
	kit.SimKnob(t, "custom_rest", "drop", nil)
	ip := address()
	_, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	kit.WafState(t, single(t, applied), "confirmed", 60*time.Second)
	members(t, "custom_rest", ip, 1)
	if writes := kit.SimState(t, "custom_rest").Writes; writes != 1 {
		t.Fatalf("the create request was applied %d times after a lost answer", writes)
	}
}

func TestSignedWebhookAcceptanceNeverConfirmsABlock(t *testing.T) {
	fresh(t, "custom_webhook")
	id := "sim_custom_webhook"
	config := customConfig(t, id, "custom_webhook", "")
	if _, code := kit.WafCommand(t, "connector.put", map[string]any{"config": config, "automation": map[string]any{"enabled": true, "max_new_per_minute": 10}}); code != "" {
		t.Fatalf("webhook connector was not stored: %s", code)
	}
	result, code := kit.WafCommand(t, "connector.test", map[string]any{"config": config})
	var out report
	if code == "" {
		json.Unmarshal(result, &out)
	}
	if code != "" || !out.Report.Capabilities.NotifyOnly || out.Report.Capabilities.Block || out.Report.Capabilities.ReadMembership || out.Report.Capabilities.RouteScope {
		t.Fatalf("a notification-only target claims blocking abilities: %q %+v", code, out.Report)
	}
	ip := address()
	restriction, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	action := single(t, applied)
	sent := kit.WafAwait(t, action, "a delivered notification", 30*time.Second, func(a kit.WafAction) bool { return a.VerificationLevel == "accepted" })
	time.Sleep(3 * time.Second)
	still := kit.WafAction1(t, action)
	if still.State == "confirmed" || still.VerificationLevel != "accepted" || still.CheckedAt != nil {
		t.Fatalf("webhook acceptance was reported as an applied block: first %+v, later %+v", sent, still)
	}
	if delivered := kit.SimState(t, "custom_webhook"); delivered.Writes != 1 || len(delivered.Members) != 1 || delivered.Members[0].Address != ip {
		t.Fatalf("the receiver does not hold exactly one open notification for the address: %+v", delivered)
	}
	if code := kit.WafRevoke(t, restriction, "Operator ended the restriction"); code != "" {
		t.Fatalf("revoke failed: %s", code)
	}
	ended := kit.WafState(t, action, "revoked", 30*time.Second)
	if ended.VerificationLevel == "removal_checked" {
		t.Fatalf("a webhook cannot prove removal: %+v", ended)
	}
}

func TestWebhookRetryAfterALostAnswerLeavesOneOpenNotification(t *testing.T) {
	fresh(t, "custom_webhook")
	id := "sim_custom_webhook"
	kit.WafCommand(t, "connector.put", map[string]any{"config": customConfig(t, id, "custom_webhook", ""), "automation": map[string]any{"enabled": false}})
	kit.SimKnob(t, "custom_webhook", "drop", nil)
	ip := address()
	_, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	kit.WafAwait(t, single(t, applied), "a delivered notification", 60*time.Second, func(a kit.WafAction) bool { return a.VerificationLevel == "accepted" })
	time.Sleep(2 * time.Second)
	state := kit.SimState(t, "custom_webhook")
	if len(state.Members) != 1 || state.Members[0].Address != ip || state.Members[0].Marker != single(t, applied) {
		t.Fatalf("the receiver does not hold exactly one open notification keyed by the action: %+v", state)
	}
	if state.Writes < 1 || state.Writes > 2 {
		t.Fatalf("a lost answer caused %d accepted deliveries", state.Writes)
	}
	later := kit.SimState(t, "custom_webhook")
	time.Sleep(3 * time.Second)
	if again := kit.SimState(t, "custom_webhook"); again.Writes != later.Writes || again.Calls != later.Calls {
		t.Fatalf("the notification keeps being sent after it was accepted: %+v -> %+v", later, again)
	}
}

func TestCustomFeedNeedsAuthorisationAndADownloadBeforeItCounts(t *testing.T) {
	fresh(t, "custom_feed")
	id := connect(t, "custom_feed", "live", nil)
	feed := kit.SimManifest(t)["custom_feed"].Settings["feed_id"]
	base := strings.TrimSuffix(strings.Split(kit.Env(t, "LAB_WORKER_ADMIN_URLS"), ",")[0], ":9447") + ":8447"
	client := kit.Client(kit.TLS(t, "worker", false))
	for name, header := range map[string]string{"no credential": "", "wrong bearer": "Bearer not-the-consumer-secret", "wrong basic": "Basic bm9ib2R5Om5vdGhpbmc="} {
		req := kit.Request(t, "GET", base+"/feeds/"+feed+".txt", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		reply := kit.Do(t, client, req)
		if reply.Status != http.StatusUnauthorized || strings.Contains(string(reply.Body), "203.0.113.") {
			t.Fatalf("%s: feed answered %d %q", name, reply.Status, reply.Body)
		}
	}
	if reply := kit.Do(t, client, kit.Request(t, "GET", base+"/feeds/not_a_feed.txt", nil)); reply.Status != http.StatusUnauthorized && reply.Status != http.StatusNotFound {
		t.Fatalf("unknown feed answered %d", reply.Status)
	}
	ip := address()
	restriction, applied := kit.WafApply(t, ip, 20*time.Minute, id)
	action := single(t, applied)
	published := kit.WafAwait(t, action, "a published list", 30*time.Second, func(a kit.WafAction) bool { return a.VerificationLevel == "feed_published" })
	if published.State != "submitted" {
		t.Fatalf("publishing was counted as enforcement: %+v", published)
	}
	kit.SimKnob(t, "custom_feed", "refresh", nil)
	kit.WafState(t, action, "confirmed", 30*time.Second)
	members(t, "custom_feed", ip, 1)
	version := kit.SimState(t, "custom_feed").FeedVersion
	if version == nil || *version < 1 {
		t.Fatalf("the consumer did not record a list version: %+v", kit.SimState(t, "custom_feed"))
	}
	if code := kit.WafRevoke(t, restriction, "Operator ended the restriction"); code != "" {
		t.Fatalf("revoke failed: %s", code)
	}
	kit.WafAwait(t, action, "a verified removal", 40*time.Second, func(a kit.WafAction) bool {
		kit.SimTry(t, "custom_feed", "refresh", nil)
		return a.VerificationLevel == "removal_checked"
	})
	members(t, "custom_feed", ip, 0)
	if later := kit.SimState(t, "custom_feed").FeedVersion; later == nil || *later <= *version {
		t.Fatalf("the list version did not advance on removal: %v -> %v", *version, later)
	}
}

func TestCustomTargetsOutsideTheAllowListAreRefused(t *testing.T) {
	fresh(t, "custom_rest")
	listed := func(id string) bool {
		var page struct {
			Connectors []struct {
				ID string `json:"id"`
			} `json:"connectors"`
		}
		kit.JSON(t, lab(t).Admin("GET", "/internal/v1/waf/connectors", nil), &page)
		for _, item := range page.Connectors {
			if item.ID == id {
				return true
			}
		}
		return false
	}
	for name, target := range map[string]string{
		"host that is not on the allow list": "https://example.org",
		"cloud metadata address":             "https://169.254.169.254",
		"loopback address":                   "https://127.0.0.1:8443",
		"private address":                    "https://10.0.0.5",
		"plain http":                         "http://wafsim.test:8443",
		"credentials in the address":         "https://user:secret@wafsim.test:8443",
		"decimal encoded address":            "https://2130706433",
		"port that is not allowed":           "https://wafsim.test:9991",
		"path in the fixed root":             "https://wafsim.test:8443/custom_rest/bearer",
	} {
		t.Run(name, func(t *testing.T) {
			id := connector("custom_rest")
			config := retarget(t, customConfig(t, id, "custom_rest", ""), func(template map[string]any) { template["base_url"] = target })
			_, putCode := kit.WafCommand(t, "connector.put", map[string]any{"config": config, "automation": map[string]any{"enabled": false}})
			_, testCode := kit.WafCommand(t, "connector.test", map[string]any{"config": config})
			if putCode == "" || testCode == "" {
				t.Fatalf("target %s was accepted: put %q test %q", target, putCode, testCode)
			}
			if listed(id) {
				t.Fatalf("a refused target was activated")
			}
		})
	}
	id := connector("custom_rest")
	if _, code := kit.WafCommand(t, "connector.put", map[string]any{"config": customConfig(t, id, "custom_rest", ""), "automation": map[string]any{"enabled": false}}); code != "" {
		t.Fatalf("the allowed target was refused: %s", code)
	}
	calls := kit.SimState(t, "custom_rest").Calls
	for name, change := range map[string]func(map[string]any){
		"variable in the fixed root": func(tpl map[string]any) { tpl["base_url"] = "https://{host}:8443" },
		"redirects enabled":          func(tpl map[string]any) { tpl["follow_redirects"] = true },
		"unknown template field":     func(tpl map[string]any) { tpl["script"] = "id" },
		"secret value instead of a ref": func(tpl map[string]any) {
			tpl["auth"] = map[string]any{"type": "bearer", "secret_ref": "plain-secret-value"}
		},
		"text where a number is expected": func(tpl map[string]any) { tpl["max_ttl_seconds"] = "3600" },
		"no operations":                   func(tpl map[string]any) { delete(tpl, "operations") },
	} {
		t.Run(name, func(t *testing.T) {
			bad := connector("custom_rest")
			config := retarget(t, customConfig(t, bad, "custom_rest", ""), change)
			if _, code := kit.WafCommand(t, "connector.put", map[string]any{"config": config, "automation": map[string]any{"enabled": false}}); code == "" {
				t.Fatal("an unsafe or malformed template was activated")
			}
			if listed(bad) {
				t.Fatal("a refused template was activated")
			}
		})
	}
	if later := kit.SimState(t, "custom_rest").Calls; later != calls {
		t.Fatalf("validating templates caused %d network calls", later-calls)
	}
}

func TestOtherTenantsCannotSeeOrRevokeActions(t *testing.T) {
	fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	ip := address()
	_, applied := kit.WafApply(t, ip, 5*time.Minute, id)
	action := single(t, applied)
	kit.WafState(t, action, "confirmed", 30*time.Second)
	for index := range 2 {
		reply := kit.Admin(t, index, "GET", "/internal/v1/waf/actions", nil)
		if reply.Status != http.StatusOK || strings.Contains(string(reply.Body), action) || strings.Contains(string(reply.Body), ip) {
			t.Fatalf("agent %d of another tenant lists the action: %d %s", index+1, reply.Status, reply.Body)
		}
		connectors := kit.Admin(t, index, "GET", "/internal/v1/waf/connectors", nil)
		if strings.Contains(string(connectors.Body), id) {
			t.Fatalf("agent %d of another tenant lists the connector: %s", index+1, connectors.Body)
		}
	}
	for _, base := range kit.APIURLs(t) {
		if reply := kit.API(t, "manager", base, "GET", "/v1/actions/"+action, nil); reply.Status != http.StatusNotFound {
			t.Fatalf("another tenant's decision API returned the action: %d %s", reply.Status, reply.Body)
		}
		body, _ := json.Marshal(map[string]string{"operation_id": "op_" + kit.Token(8), "reason": "Cross tenant attempt"})
		if reply := kit.API(t, "manager", base, "POST", "/v1/actions/"+action+"/revoke", body); reply.Status != http.StatusNotFound {
			t.Fatalf("another tenant's decision API accepted a revoke: %d %s", reply.Status, reply.Body)
		}
	}
	time.Sleep(time.Second)
	if still := kit.WafAction1(t, action); still.State != "confirmed" {
		t.Fatalf("the action was changed from another tenant: %+v", still)
	}
	members(t, "cloudflare", ip, 1)
}

func TestSecretValuesNeverLeaveTheWorker(t *testing.T) {
	bound := fresh(t, "cloudflare")
	id := connect(t, "cloudflare", "live", nil)
	ip := address()
	config := kit.WafConfig(t, id, "cloudflare", "live")
	tested, _ := kit.WafCommand(t, "connector.test", map[string]any{"config": config})
	seen := previewFor(t, ip, 600, id)
	encoded, _ := json.Marshal(seen)
	_, applied := kit.WafApply(t, ip, 5*time.Minute, id)
	kit.WafState(t, single(t, applied), "confirmed", 30*time.Second)
	surfaces := map[string]string{
		"connection test":  string(tested),
		"preview":          string(encoded),
		"agent connectors": string(bound.Admin("GET", "/internal/v1/waf/connectors", nil).Body),
		"agent actions":    string(bound.Admin("GET", "/internal/v1/waf/actions", nil).Body),
		"agent statistics": string(bound.Admin("GET", "/internal/v1/waf/stats", nil).Body),
		"agent metrics":    bound.Metrics(),
		"worker one":       string(kit.WorkerCall(t, 0, "GET", "/metrics").Body),
		"worker two":       string(kit.WorkerCall(t, 1, "GET", "/metrics").Body),
	}
	for name, body := range surfaces {
		if body == "" {
			t.Fatalf("%s is empty", name)
		}
		if strings.Contains(body, cloudflarefake.Token) {
			t.Fatalf("%s exposes the provider credential", name)
		}
	}
	if !strings.Contains(string(encoded), "[REDACTED]") {
		t.Fatalf("preview shows neither a reference nor a mask for the credential: %s", encoded)
	}
	raw := kit.WafConfig(t, connector("cloudflare"), "cloudflare", "live")
	settings := map[string]string{}
	for key, value := range raw["settings"].(map[string]string) {
		settings[key] = value
	}
	settings["token_ref"] = cloudflarefake.Token
	raw["settings"] = settings
	if _, code := kit.WafCommand(t, "connector.put", map[string]any{"config": raw, "automation": map[string]any{"enabled": false}}); code != "CONNECTOR_INVALID" {
		t.Fatalf("a raw credential was accepted where only a vault reference is allowed: %q", code)
	}
}
