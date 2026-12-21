package alerts

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"wafcore/internal/control/core"
)

type routeCase struct {
	method string
	path   string
	body   string
	change bool
	status int
}

func routesFor(rule, alert, endpoint, address string) []routeCase {
	return []routeCase{
		{http.MethodGet, "/alert-rules", "", false, http.StatusOK},
		{http.MethodPost, "/alert-rules", `{"kind":"usage_gap"}`, true, http.StatusCreated},
		{http.MethodPatch, "/alert-rules/" + rule, `{"cooldown_seconds":120}`, true, http.StatusOK},
		{http.MethodGet, "/alerts", "", false, http.StatusOK},
		{http.MethodPost, "/alerts/" + alert + "/mute", `{"minutes":5}`, true, http.StatusOK},
		{http.MethodPost, "/alerts/" + alert + "/unmute", "", true, http.StatusOK},
		{http.MethodGet, "/alert-webhooks", "", false, http.StatusOK},
		{http.MethodPost, "/alert-webhooks", `{"url":"` + address + `"}`, true, http.StatusCreated},
		{http.MethodPatch, "/alert-webhooks/" + endpoint, `{"enabled":true}`, true, http.StatusOK},
		{http.MethodPost, "/alert-webhooks/" + endpoint + "/test", "", true, http.StatusOK},
		{http.MethodPost, "/alert-webhooks/" + endpoint + "/secret", "", true, http.StatusOK},
		{http.MethodGet, "/alert-deliveries", "", false, http.StatusOK},
		{http.MethodDelete, "/alert-webhooks/" + endpoint, "", true, http.StatusNoContent},
		{http.MethodDelete, "/alert-rules/" + rule, "", true, http.StatusNoContent},
	}
}

func TestEveryRouteChecksTheRole(t *testing.T) {
	for _, role := range core.Roles {
		h := newHarness(t, receivers(1))
		web := h.serve()
		created := h.endpoint(orgA, h.rcv[0])
		fire(h, orgA, "checkout")
		rule := h.rule(orgA, KindTaskBacklog)
		alert := h.only(orgA)
		reads := role == core.RoleOwner || role == core.RoleAdmin || role == core.RoleAnalyst
		changes := role == core.RoleOwner || role == core.RoleAdmin
		for _, route := range routesFor(rule.ID, alert.ID, created.ID, h.rcv[0].url+"/second") {
			answer := web.call(route.method, api(orgA, route.path), orgA, role, route.body)
			allowed := reads && !route.change || changes
			if allowed && answer.status != route.status {
				t.Fatalf("role %s: %s %s should answer %d, got %d %s", role, route.method, route.path, route.status, answer.status, answer.body)
			}
			if !allowed && (answer.status != http.StatusForbidden || answer.code() != "PERMISSION_DENIED") {
				t.Fatalf("role %s: %s %s should be forbidden, got %d %s", role, route.method, route.path, answer.status, answer.body)
			}
			foreign := web.call(route.method, api(orgB, route.path), orgA, role, route.body)
			if foreign.status != http.StatusNotFound || foreign.code() != "ORGANIZATION_UNKNOWN" {
				t.Fatalf("role %s: %s %s for another organisation should be unknown, got %d %s", role, route.method, route.path, foreign.status, foreign.body)
			}
		}
		if !changes {
			if got := h.rule(orgA, KindTaskBacklog); got.CooldownSeconds != rule.CooldownSeconds {
				t.Fatalf("role %s must not have changed the rule", role)
			}
			if got := h.only(orgA); got.State != ViewOpen {
				t.Fatalf("role %s must not have muted the alert", role)
			}
		}
	}
}

func TestRoutesServeTheShapesThePanelExpects(t *testing.T) {
	h := newHarness(t)
	web := h.serve()
	fire(h, orgA, "checkout")
	var rules []map[string]any
	web.call(http.MethodGet, api(orgA, "/alert-rules"), orgA, core.RoleAnalyst, "").into(t, &rules)
	if len(rules) < 11 {
		t.Fatalf("the rule list should be a plain array of the default rules, got %d", len(rules))
	}
	for _, name := range []string{"id", "kind", "threshold", "window_seconds", "cooldown_seconds", "enabled", "muted_until"} {
		if _, present := rules[0][name]; !present {
			t.Fatalf("a rule should carry the field %q the panel reads: %v", name, rules[0])
		}
	}
	if _, isNumber := rules[0]["threshold"].(float64); !isNumber || rules[0]["muted_until"] != nil {
		t.Fatalf("threshold should be a number and muted_until null: %v", rules[0])
	}
	var alerts []map[string]any
	web.call(http.MethodGet, api(orgA, "/alerts"), orgA, core.RoleAnalyst, "").into(t, &alerts)
	if len(alerts) != 1 {
		t.Fatalf("the alert list should be a plain array, got %d items", len(alerts))
	}
	for _, name := range []string{"id", "rule_id", "kind", "severity", "state", "opened_at", "recovered_at", "occurrences"} {
		if _, present := alerts[0][name]; !present {
			t.Fatalf("an alert should carry the field %q the panel reads: %v", name, alerts[0])
		}
	}
	if alerts[0]["state"] != "open" || alerts[0]["recovered_at"] != nil || alerts[0]["occurrences"] != float64(1) {
		t.Fatalf("an open alert should be shown in the words of the panel: %v", alerts[0])
	}
	id, _ := alerts[0]["id"].(string)
	var muted map[string]any
	answer := web.call(http.MethodPost, api(orgA, "/alerts/"+id+"/mute"), orgA, core.RoleAdmin, `{"minutes":30}`)
	answer.into(t, &muted)
	if answer.status != http.StatusOK || muted["state"] != "muted" || muted["id"] != id || muted["muted_until"] == nil {
		t.Fatalf("mute with minutes should answer with the muted alert: %d %v", answer.status, muted)
	}
	var lifted map[string]any
	web.call(http.MethodPost, api(orgA, "/alerts/"+id+"/unmute"), orgA, core.RoleAdmin, "").into(t, &lifted)
	if lifted["state"] != "open" {
		t.Fatalf("unmute should answer with the open alert: %v", lifted)
	}
	malformed := []struct {
		method string
		path   string
		body   string
		status int
		code   string
	}{
		{http.MethodPost, "/alert-rules", `{"kind":"usage_gap","window_seconds":60}`, http.StatusBadRequest, "JSON_INVALID"},
		{http.MethodPost, "/alert-rules", `{"kind":"usage_gap"} {}`, http.StatusBadRequest, "JSON_INVALID"},
		{http.MethodPost, "/alert-rules", `not json`, http.StatusBadRequest, "JSON_INVALID"},
		{http.MethodPost, "/alert-rules", `{"kind":"usage_gap","thresholds":{"missing":0}}`, http.StatusBadRequest, "THRESHOLD_OUT_OF_RANGE"},
		{http.MethodPatch, "/alert-rules/rul_0000000000000000000000000Z", `{"enabled":false}`, http.StatusNotFound, "RULE_UNKNOWN"},
		{http.MethodDelete, "/alert-rules/rul_0000000000000000000000000Z", "", http.StatusNotFound, "RULE_UNKNOWN"},
		{http.MethodPost, "/alerts/" + id + "/mute", `{"minutes":0}`, http.StatusBadRequest, "MUTE_INVALID"},
		{http.MethodPost, "/alerts/" + id + "/mute", "", http.StatusUnsupportedMediaType, "CONTENT_TYPE_INVALID"},
		{http.MethodPost, "/alerts/alt_0000000000000000000000000Z/unmute", "", http.StatusNotFound, "ALERT_UNKNOWN"},
		{http.MethodPost, "/alert-webhooks", `{"url":"http://hooks.example.com/"}`, http.StatusBadRequest, "WEBHOOK_URL_INVALID"},
		{http.MethodPost, "/alert-webhooks", `{"url":"https://10.0.0.1/"}`, http.StatusBadRequest, "WEBHOOK_TARGET_FORBIDDEN"},
		{http.MethodPost, "/alert-webhooks/whk_0000000000000000000000000Z/test", "", http.StatusNotFound, "WEBHOOK_UNKNOWN"},
		{http.MethodDelete, "/alert-webhooks/whk_0000000000000000000000000Z", "", http.StatusNotFound, "WEBHOOK_UNKNOWN"},
	}
	for _, tc := range malformed {
		got := web.call(tc.method, api(orgA, tc.path), orgA, core.RoleOwner, tc.body)
		if got.status != tc.status || got.code() != tc.code {
			t.Fatalf("%s %s with %q should answer %d %s, got %d %s", tc.method, tc.path, tc.body, tc.status, tc.code, got.status, got.body)
		}
	}
}

func TestAlertListFiltersAndPagination(t *testing.T) {
	h := newHarness(t, receivers(1))
	web := h.serve()
	h.endpoint(orgA, h.rcv[0])
	h.patch(orgA, KindRestrictionStuck, RulePatch{ResolveAfter: ptr(1)})
	stuck := Finding{Key: "restriction_stuck:block-7", Kind: KindRestrictionStuck, SiteID: siteB}
	spend := Finding{Key: "spend_cap:ai", Kind: KindSpendCap, Numbers: map[string]float64{"percent": 85}}
	h.feed.set(orgA, refusal("a", 60), refusal("b", 60), refusal("c", 60), spend, stuck)
	h.tick()
	h.feed.set(orgA, refusal("a", 60), refusal("b", 60), refusal("c", 60), spend)
	h.tick()
	list := func(query string) []AlertView {
		t.Helper()
		answer := web.call(http.MethodGet, api(orgA, "/alerts"+query), orgA, core.RoleAnalyst, "")
		if answer.status != http.StatusOK {
			t.Fatalf("list with %q failed: %d %s", query, answer.status, answer.body)
		}
		var out []AlertView
		answer.into(t, &out)
		return out
	}
	all := list("")
	if len(all) != 5 {
		t.Fatalf("five alerts were expected, got %d", len(all))
	}
	var target string
	for _, alert := range all {
		if alert.Key == "refusal_series:b" {
			target = alert.ID
		}
	}
	if got := web.call(http.MethodPost, api(orgA, "/alerts/"+target+"/mute"), orgA, core.RoleOwner, `{"minutes":60,"reason":"known"}`); got.status != http.StatusOK {
		t.Fatalf("mute failed: %d %s", got.status, got.body)
	}
	counts := map[string]int{
		"?state=open": 3, "?state=muted": 1, "?state=recovered": 1, "?state=firing": 4, "?state=resolved": 1,
		"?kind=" + KindRefusalSeries: 3, "?kind=" + KindSpendCap: 1, "?severity=critical": 4, "?severity=warning": 1, "?severity=info": 0,
		"?site_id=" + siteA: 3, "?site_id=" + siteB: 1, "?rule_id=" + h.rule(orgA, KindRefusalSeries).ID: 3,
		"?kind=" + KindRefusalSeries + "&state=open": 2, "?state=open&severity=warning": 1, "?limit=200": 5, "?limit=5000": 5,
	}
	for query, want := range counts {
		if got := len(list(query)); got != want {
			t.Fatalf("list with %q should hold %d alerts, got %d", query, want, got)
		}
	}
	seen := []string{}
	after := ""
	for page := 0; page < 5; page++ {
		query := "?limit=2"
		if after != "" {
			query += "&after=" + after
		}
		items := list(query)
		for _, item := range items {
			seen = append(seen, item.ID)
		}
		if len(items) < 2 {
			break
		}
		after = items[len(items)-1].ID
	}
	if len(seen) != 5 {
		t.Fatalf("pages of two should walk all five alerts once, got %v", seen)
	}
	for index, alert := range all {
		if seen[index] != alert.ID {
			t.Fatalf("pages should keep the order of the full list, newest first: %v", seen)
		}
	}
	invalid := map[string]string{
		"?limit=0": "LIMIT_INVALID", "?limit=many": "LIMIT_INVALID", "?state=sleeping": "FILTER_INVALID", "?severity=fatal": "FILTER_INVALID",
		"?kind=invoice_overdue": "FILTER_INVALID", "?site_id=shop": "FILTER_INVALID", "?rule_id=1": "FILTER_INVALID", "?after=last": "CURSOR_INVALID",
	}
	for query, code := range invalid {
		answer := web.call(http.MethodGet, api(orgA, "/alerts"+query), orgA, core.RoleAnalyst, "")
		if answer.status != http.StatusBadRequest || answer.code() != code {
			t.Fatalf("list with %q should be refused with %s, got %d %s", query, code, answer.status, answer.body)
		}
	}
	h.drain()
	deliveries := func(query string) []DeliveryView {
		t.Helper()
		answer := web.call(http.MethodGet, api(orgA, "/alert-deliveries"+query), orgA, core.RoleAnalyst, "")
		if answer.status != http.StatusOK {
			t.Fatalf("delivery log with %q failed: %d %s", query, answer.status, answer.body)
		}
		var out []DeliveryView
		answer.into(t, &out)
		return out
	}
	total := deliveries("")
	if len(total) != 12 {
		t.Fatalf("six notices on two channels were expected in the log, got %d", len(total))
	}
	logCounts := map[string]int{
		"?channel=webhook": 6, "?channel=email": 6, "?state=delivered": 12, "?state=failed": 0, "?alert_id=" + target: 2,
		"?endpoint_id=" + *deliveries("?channel=webhook")[0].EndpointID: 6, "?channel=webhook&limit=4": 4,
		"?limit=5&after=" + total[4].ID: 5, "?limit=5&after=" + total[9].ID: 2,
	}
	for query, want := range logCounts {
		if got := len(deliveries(query)); got != want {
			t.Fatalf("delivery log with %q should hold %d rows, got %d", query, want, got)
		}
	}
	for query, code := range map[string]string{"?channel=pager": "FILTER_INVALID", "?state=lost": "FILTER_INVALID", "?alert_id=1": "FILTER_INVALID", "?endpoint_id=x": "FILTER_INVALID", "?after=x": "CURSOR_INVALID", "?limit=-1": "LIMIT_INVALID"} {
		answer := web.call(http.MethodGet, api(orgA, "/alert-deliveries"+query), orgA, core.RoleAnalyst, "")
		if answer.status != http.StatusBadRequest || answer.code() != code {
			t.Fatalf("delivery log with %q should be refused with %s, got %d %s", query, code, answer.status, answer.body)
		}
	}
	if !strings.Contains(string(web.call(http.MethodGet, api(orgA, "/alerts?limit="+strconv.Itoa(1)), orgA, core.RoleAnalyst, "").body), all[0].ID) {
		t.Fatal("the first page should start with the newest alert")
	}
}

func TestWebhookRoutesManageEndpoints(t *testing.T) {
	h := newHarness(t, receivers(2), limited(func(l *Limits) { l.Endpoints = 2 }))
	web := h.serve()
	answer := web.call(http.MethodPost, api(orgA, "/alert-webhooks"), orgA, core.RoleAdmin, `{"url":"`+h.rcv[0].url+`","enabled":false}`)
	var created EndpointCreated
	answer.into(t, &created)
	if answer.status != http.StatusCreated || created.Enabled || created.SecretVersion != 1 || !strings.HasPrefix(created.ID, "whk_") {
		t.Fatalf("endpoint should be created as requested: %d %+v", answer.status, created.EndpointView)
	}
	fire(h, orgA, "checkout")
	if got := len(webhookLog(h, orgA)); got != 0 {
		t.Fatalf("a disabled endpoint must not receive deliveries, got %d", got)
	}
	var changed EndpointView
	web.call(http.MethodPatch, api(orgA, "/alert-webhooks/"+created.ID), orgA, core.RoleAdmin, `{"enabled":true,"url":"`+h.rcv[1].url+`"}`).into(t, &changed)
	if !changed.Enabled || !strings.Contains(changed.URL, h.rcv[1].hostport) || changed.SecretVersion != 1 {
		t.Fatalf("change should move the endpoint and keep its signing value: %+v", changed)
	}
	if err := h.rcv[1].sim.SetSecret(created.Secret); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout", "login")
	h.drain()
	if got := h.rcv[1].state().Accepted; got != 1 {
		t.Fatalf("the moved endpoint should receive the next alert signed with the same value, accepted %d", got)
	}
	if refused := web.call(http.MethodPatch, api(orgA, "/alert-webhooks/"+created.ID), orgA, core.RoleAdmin, `{"url":"https://192.168.0.1/"}`); refused.code() != "WEBHOOK_TARGET_FORBIDDEN" {
		t.Fatalf("a change to a forbidden target should be refused: %s", refused.body)
	}
	if second := web.call(http.MethodPost, api(orgA, "/alert-webhooks"), orgA, core.RoleAdmin, `{"url":"`+h.rcv[0].url+`"}`); second.status != http.StatusCreated {
		t.Fatalf("a second endpoint should fit: %s", second.body)
	}
	third := web.call(http.MethodPost, api(orgA, "/alert-webhooks"), orgA, core.RoleAdmin, `{"url":"`+h.rcv[0].url+`"}`)
	if third.status != http.StatusConflict || third.code() != "WEBHOOK_LIMIT_REACHED" {
		t.Fatalf("the endpoint count is bounded: %d %s", third.status, third.body)
	}
	if other := web.call(http.MethodPost, api(orgB, "/alert-webhooks"), orgB, core.RoleOwner, `{"url":"`+h.rcv[0].url+`"}`); other.status != http.StatusCreated {
		t.Fatalf("the bound of one organisation must not block another: %s", other.body)
	}
	var tested TestResult
	web.call(http.MethodPost, api(orgA, "/alert-webhooks/"+created.ID+"/test"), orgA, core.RoleAdmin, "").into(t, &tested)
	if tested.State != DeliveryDelivered || tested.StatusClass != "2xx" {
		t.Fatalf("test over HTTP should report the outcome: %+v", tested)
	}
	var rotated EndpointCreated
	web.call(http.MethodPost, api(orgA, "/alert-webhooks/"+created.ID+"/secret"), orgA, core.RoleAdmin, "").into(t, &rotated)
	if rotated.Secret == "" || rotated.Secret == created.Secret || rotated.SecretVersion != 2 {
		t.Fatal("rotation over HTTP should show a new signing value")
	}
	gone := web.call(http.MethodDelete, api(orgA, "/alert-webhooks/"+created.ID), orgA, core.RoleAdmin, "")
	if gone.status != http.StatusNoContent || len(gone.body) != 0 {
		t.Fatalf("removal should answer without a body: %d %s", gone.status, gone.body)
	}
	var left []EndpointView
	web.call(http.MethodGet, api(orgA, "/alert-webhooks"), orgA, core.RoleAnalyst, "").into(t, &left)
	if len(left) != 1 || left[0].ID == created.ID {
		t.Fatalf("the removed endpoint must not be listed: %+v", left)
	}
	actions := map[string]int{}
	for _, record := range h.store.AuditTrail(orgA) {
		if record.TargetID == created.ID {
			actions[record.Action]++
		}
	}
	for _, action := range []string{"alert.webhook_create", "alert.webhook_update", "alert.webhook_test", "alert.webhook_secret_rotate", "alert.webhook_delete"} {
		if actions[action] != 1 {
			t.Fatalf("action %s should be audited once: %v", action, actions)
		}
	}
}
