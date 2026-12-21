package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"wafcore/internal/control/core"
	"wafcore/tests/cmd/hooksim/sim"
)

const chatOrg = "Acme <!channel> & Shop"

func chatSample() Alert {
	return Alert{
		ID: "alt_01JD0000000000000000000000", RuleID: "rul_01JD0000000000000000000000", Kind: KindRefusalSeries, Severity: SeverityCritical, State: StateFiring,
		Key: "refusal_series:checkout", SiteID: siteA, Numbers: map[string]float64{"blocked_security": 60}, Codes: map[string]string{"reason": "POLICY_BLOCK"},
		Occurrences: 3, OpenedAt: base, LastSeen: base.Add(interval),
	}
}

func collect(value any, out *[]string) {
	switch typed := value.(type) {
	case string:
		*out = append(*out, typed)
	case []any:
		for _, item := range typed {
			collect(item, out)
		}
	case map[string]any:
		for _, item := range typed {
			collect(item, out)
		}
	}
}

func texts(t *testing.T, raw []byte) (map[string]any, string) {
	t.Helper()
	document := map[string]any{}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("message is not a JSON object: %s", raw)
	}
	found := []string{}
	collect(document, &found)
	return document, strings.Join(found, "\n")
}

func blocksOf(t *testing.T, document map[string]any, kind string) []map[string]any {
	t.Helper()
	out := []map[string]any{}
	list, _ := document["blocks"].([]any)
	for _, item := range list {
		block, _ := item.(map[string]any)
		if block["type"] == kind {
			out = append(out, block)
		}
	}
	return out
}

func buttons(t *testing.T, document map[string]any) []string {
	t.Helper()
	out := []string{}
	for _, block := range blocksOf(t, document, "actions") {
		elements, _ := block["elements"].([]any)
		for _, item := range elements {
			element, _ := item.(map[string]any)
			if element["type"] == "button" {
				out = append(out, element["url"].(string))
			}
		}
	}
	return out
}

func card(t *testing.T, document map[string]any) map[string]any {
	t.Helper()
	attachments, _ := document["attachments"].([]any)
	if document["type"] != "message" || len(attachments) != 1 {
		t.Fatalf("a Teams message should carry exactly one attachment: %v", document)
	}
	attachment, _ := attachments[0].(map[string]any)
	content, _ := attachment["content"].(map[string]any)
	if attachment["contentType"] != "application/vnd.microsoft.card.adaptive" || content["type"] != "AdaptiveCard" || content["version"] != "1.4" {
		t.Fatalf("the attachment should be an Adaptive Card 1.4: %v", attachment)
	}
	return content
}

func unescaped(text string) string {
	var out strings.Builder
	for index := 0; index < len(text); index++ {
		if text[index] == '\\' && index+1 < len(text) {
			index++
		}
		out.WriteByte(text[index])
	}
	return out.String()
}

func facts(content map[string]any) map[string]string {
	out := map[string]string{}
	body, _ := content["body"].([]any)
	for _, item := range body {
		element, _ := item.(map[string]any)
		if element["type"] != "FactSet" {
			continue
		}
		list, _ := element["facts"].([]any)
		for _, entry := range list {
			fact, _ := entry.(map[string]any)
			out[unescaped(fact["title"].(string))] = fact["value"].(string)
		}
	}
	return out
}

func openings(content map[string]any) []string {
	out := []string{}
	actions, _ := content["actions"].([]any)
	for _, item := range actions {
		action, _ := item.(map[string]any)
		if action["type"] == "Action.OpenUrl" {
			out = append(out, action["url"].(string))
		}
	}
	return out
}

func TestSlackMessageCarriesTheAlertWithoutMentionsOrSecrets(t *testing.T) {
	h := newHarness(t)
	raw, err := h.svc.render(ChannelSlack, chatOrg, payload(chatSample(), EventFiring, 2))
	if err != nil {
		t.Fatalf("Slack message could not be built: %v", err)
	}
	document, all := texts(t, raw)
	text, _ := document["text"].(string)
	for _, part := range []string{"wafvox", "critical", "firing", "A series of critical refusals was recorded", "Acme &lt;!channel&gt; &amp; Shop"} {
		if !strings.Contains(text, part) {
			t.Fatalf("the notification text should name %q: %q", part, text)
		}
	}
	if strings.Contains(all, "<!") || strings.Contains(all, "<http") {
		t.Fatalf("an organisation name must never become a mention or a link in Slack: %s", all)
	}
	header := blocksOf(t, document, "header")
	if len(header) != 1 || header[0]["text"].(map[string]any)["text"] != "A series of critical refusals was recorded" || header[0]["text"].(map[string]any)["type"] != "plain_text" {
		t.Fatalf("the header should be the plain title of the alert kind: %v", header)
	}
	for _, part := range []string{"Critical", "Firing", siteA, "blocked_security", "60", "POLICY_BLOCK", "alt_01JD0000000000000000000000", "2027-03-01T10:00:00Z", "2027-03-01T10:01:00Z"} {
		if !strings.Contains(all, part) {
			t.Fatalf("the message should show %q like the webhook does: %s", part, all)
		}
	}
	want := []string{"https://panel.test.invalid/app/alerts?kind=refusal_series", "https://panel.test.invalid/app/alerts?channel=slack&tab=deliveries"}
	if got := buttons(t, document); !slices.Equal(got, want) {
		t.Fatalf("the message should link to the alert list and the delivery log of the panel, got %v", got)
	}
	if strings.Contains(all, "whsec_") || strings.Contains(all, "hooks.slack.com") {
		t.Fatalf("the message must not carry a signing value or the receiver address: %s", all)
	}
}

func TestTeamsMessageIsAnAdaptiveCardWithTheSameContent(t *testing.T) {
	h := newHarness(t)
	resolved := chatSample()
	resolved.State, resolved.ResolvedAt = StateResolved, base.Add(5*interval)
	linked := "Acme [Shop](https://evil.example) **now** _x_ `y`"
	raw, err := h.svc.render(ChannelTeams, linked, payload(resolved, EventResolved, 3))
	if err != nil {
		t.Fatalf("Teams message could not be built: %v", err)
	}
	document, all := texts(t, raw)
	content := card(t, document)
	listed := facts(content)
	organisation := listed["Organisation"]
	if unescaped(organisation) != linked || strings.Contains(organisation, "](") || strings.Contains(organisation, "**") || strings.Contains(organisation, " _x") || strings.Contains(organisation, " `y") {
		t.Fatalf("an organisation name must be shown as text and never as a link or formatting: %q", organisation)
	}
	if unescaped(listed["Severity"]) != "Critical" || unescaped(listed["Notice"]) != "Resolved" || unescaped(listed["Site"]) != siteA || unescaped(listed["blocked_security"]) != "60" ||
		unescaped(listed["reason"]) != "POLICY_BLOCK" || unescaped(listed["Resolved"]) != "2027-03-01T10:05:00Z" {
		t.Fatalf("the card should list the alert facts: %v", listed)
	}
	if !strings.Contains(all, "A series of critical refusals was recorded") {
		t.Fatalf("the card should show the title of the alert kind: %s", all)
	}
	want := []string{"https://panel.test.invalid/app/alerts?kind=refusal_series", "https://panel.test.invalid/app/alerts?channel=teams&tab=deliveries"}
	if got := openings(content); !slices.Equal(got, want) {
		t.Fatalf("the card should open the alert list and the delivery log, got %v", got)
	}
	sample, err := h.svc.render(ChannelTeams, "", payload(chatSample(), EventTest, 0))
	if err != nil {
		t.Fatal(err)
	}
	_, every := texts(t, sample)
	if !strings.Contains(every, "Test message") || strings.Contains(every, "Organisation") {
		t.Fatalf("a test card should say that it is a test and leave out an unknown organisation: %s", every)
	}
}

func TestChatMessagesHaveNoLinksWithoutAPanelAddress(t *testing.T) {
	h := newHarness(t, func(s *setup) { s.deps = func(d *Deps) { d.PublicURL = "" } })
	for _, channel := range []string{ChannelSlack, ChannelTeams} {
		raw, err := h.svc.render(channel, chatOrg, payload(chatSample(), EventFiring, 1))
		if err != nil {
			t.Fatal(err)
		}
		document, all := texts(t, raw)
		if strings.Contains(all, "/app/alerts") || len(buttons(t, document)) != 0 || channel == ChannelTeams && len(openings(card(t, document))) != 0 {
			t.Fatalf("%s: without a panel address there is nothing to link to: %s", channel, all)
		}
	}
	if _, err := h.svc.render(ChannelWebhook, chatOrg, payload(chatSample(), EventFiring, 1)); err == nil {
		t.Fatal("only chat channels are rendered")
	}
	if _, err := h.svc.render(ChannelSlack, chatOrg, []byte("{")); err == nil {
		t.Fatal("a body that is not a notice must not be rendered")
	}
}

func TestChatAddressMustBelongToTheProvider(t *testing.T) {
	h := newHarness(t, func(s *setup) {
		s.deps = func(d *Deps) { d.Allow = append(d.Allow, "chat.test.invalid:8443") }
	}, limited(func(l *Limits) { l.Endpoints = 50 }))
	ctx := context.Background()
	cases := []struct {
		kind string
		url  string
		code string
	}{
		{ChannelSlack, "https://hooks.slack.com/services/T000/B000/XXXX", ""},
		{ChannelSlack, "https://HOOKS.slack.com/services/T001/B001/YYYY", ""},
		{ChannelSlack, "https://hooks.slack.com.example.net/services/T000/B000/XXXX", "WEBHOOK_PROVIDER_MISMATCH"},
		{ChannelSlack, "https://evil.example.com/services/T000/B000/XXXX", "WEBHOOK_PROVIDER_MISMATCH"},
		{ChannelSlack, "https://hooks.slack.com/triggers/T000/1/abc", "WEBHOOK_PROVIDER_MISMATCH"},
		{ChannelSlack, "https://hooks.slack.com:8443/services/T000/B000/XXXX", "WEBHOOK_PROVIDER_MISMATCH"},
		{ChannelSlack, "http://hooks.slack.com/services/T000/B000/XXXX", "WEBHOOK_URL_INVALID"},
		{ChannelTeams, "https://acme.webhook.office.com/webhookb2/abc@def/IncomingWebhook/1/2", "WEBHOOK_PROVIDER_MISMATCH"},
		{ChannelTeams, "https://prod-12.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=x", ""},
		{ChannelTeams, "https://default1.02.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke", ""},
		{ChannelTeams, "https://webhook.office.com/webhookb2/abc", "WEBHOOK_PROVIDER_MISMATCH"},
		{ChannelTeams, "https://acme.webhook.office.com.example.net/webhookb2/abc", "WEBHOOK_PROVIDER_MISMATCH"},
		{ChannelTeams, "https://hooks.slack.com/services/T000/B000/ZZZZ", "WEBHOOK_PROVIDER_MISMATCH"},
		{ChannelTeams, "https://prod-1.logic.azure.com:8443/workflows/abc", "WEBHOOK_PROVIDER_MISMATCH"},
		{ChannelSlack, "https://chat.test.invalid:8443/chat/slack/T0", ""},
		{ChannelTeams, "https://chat.test.invalid:8443/chat/teams/one", ""},
		{"pager", "https://hooks.slack.com/services/T002/B002/ZZZZ", "WEBHOOK_KIND_INVALID"},
		{ChannelEmail, "https://hooks.slack.com/services/T003/B003/ZZZZ", "WEBHOOK_KIND_INVALID"},
	}
	for _, tc := range cases {
		created, err := h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: tc.url, Kind: tc.kind})
		if tc.code != "" {
			wantCode(t, err, tc.code)
			continue
		}
		if err != nil {
			t.Fatalf("%s %s should be accepted: %v", tc.kind, tc.url, err)
		}
		if created.Kind != tc.kind || created.Secret != "" || !strings.HasSuffix(created.URL, "/***") || strings.Contains(created.URL, "services") || strings.Contains(created.URL, "workflows") {
			t.Fatalf("a chat endpoint should be shown masked, with its kind and without a signing value: %+v", created)
		}
	}
	plain, err := h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: "https://receiver.example.com/hook"})
	if err != nil || plain.Kind != ChannelWebhook || !strings.HasPrefix(plain.Secret, SecretPrefix) {
		t.Fatalf("an endpoint without a kind stays a signed webhook: %+v %v", plain, err)
	}
	slack, err := h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: "https://hooks.slack.com/services/T009/B009/MOVE", Kind: ChannelSlack})
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.svc.UpdateEndpoint(ctx, owner(orgA), slack.ID, EndpointPatch{URL: ptr("https://receiver.example.com/other")})
	wantCode(t, err, "WEBHOOK_PROVIDER_MISMATCH")
	moved, err := h.svc.UpdateEndpoint(ctx, owner(orgA), slack.ID, EndpointPatch{URL: ptr("https://hooks.slack.com/services/T009/B009/MOVED")})
	if err != nil || moved.Kind != ChannelSlack {
		t.Fatalf("a Slack endpoint may move to another Slack address: %+v %v", moved, err)
	}
	_, err = h.svc.RotateSecret(ctx, owner(orgA), slack.ID)
	wantCode(t, err, "WEBHOOK_SECRET_NOT_USED")
	web := h.serve()
	answer := web.call(http.MethodPost, api(orgA, "/alert-webhooks"), orgA, core.RoleOwner, `{"url":"https://hooks.slack.com/services/T010/B010/HTTP","kind":"slack"}`)
	if answer.status != http.StatusCreated || strings.Contains(string(answer.body), `"secret"`) || !strings.Contains(string(answer.body), `"kind":"slack"`) || strings.Contains(string(answer.body), "HTTP") {
		t.Fatalf("the API should create a Slack endpoint without a secret and with a masked address: %d %s", answer.status, answer.body)
	}
	listed := web.call(http.MethodGet, api(orgA, "/alert-webhooks"), orgA, core.RoleAnalyst, "")
	if listed.status != http.StatusOK || strings.Contains(string(listed.body), "T010") || strings.Contains(string(listed.body), "/services/") {
		t.Fatalf("lists must never show the secret path of a chat address: %s", listed.body)
	}
}

func chatReceiver(t *testing.T, h *harness, org, channel string, target *receiver) EndpointCreated {
	t.Helper()
	path := map[string]string{ChannelSlack: sim.PathSlack + "T0/B0/secret-path", ChannelTeams: sim.PathTeams + "workflows/secret-path"}[channel]
	created, err := h.svc.CreateEndpoint(context.Background(), owner(org), EndpointInput{URL: target.server.URL + path, Kind: channel})
	if err != nil {
		t.Fatalf("%s endpoint at the local receiver was refused: %v", channel, err)
	}
	return created
}

func chatLog(h *harness, org, channel string) []DeliveryView {
	h.t.Helper()
	return h.deliveries(org, DeliveryQuery{Channel: channel, Limit: 200})
}

func TestChatNoticesUseTheQueueRetriesAndLogOfWebhooks(t *testing.T) {
	h := newHarness(t, receivers(3))
	h.store.SetName(orgA, "Acme Shop")
	slack := chatReceiver(t, h, orgA, ChannelSlack, h.rcv[0])
	teams := chatReceiver(t, h, orgA, ChannelTeams, h.rcv[1])
	hook := h.endpoint(orgA, h.rcv[2])
	fire(h, orgA, "checkout")
	h.drain()
	posted := h.rcv[0].accepted()
	if len(posted) != 1 || posted[0].Provider != sim.ProviderSlack || posted[0].Signed || posted[0].IdempotencyKey != "" || posted[0].Event != "" {
		t.Fatalf("Slack should receive one unsigned message without webhook headers: %+v", h.rcv[0].state())
	}
	for _, name := range posted[0].HeaderNames {
		if strings.HasPrefix(name, "X-Waf-") {
			t.Fatalf("no webhook header may reach a chat provider: %v", posted[0].HeaderNames)
		}
	}
	if !strings.Contains(posted[0].Body, "Acme Shop") || !strings.Contains(posted[0].Body, `"blocks"`) || strings.Contains(posted[0].Body, `"version":1`) {
		t.Fatalf("Slack should receive the Slack format with the organisation name: %s", posted[0].Body)
	}
	if carded := h.rcv[1].accepted(); len(carded) != 1 || carded[0].Provider != sim.ProviderTeams || !strings.Contains(carded[0].Body, "AdaptiveCard") {
		t.Fatalf("Teams should receive one Adaptive Card: %+v", h.rcv[1].state())
	}
	if signed := h.rcv[2].accepted(); len(signed) != 1 || !signed[0].Verified {
		t.Fatalf("the signed webhook keeps working next to the chat channels: %+v", h.rcv[2].state())
	}
	for channel, id := range map[string]string{ChannelSlack: slack.ID, ChannelTeams: teams.ID, ChannelWebhook: hook.ID} {
		logged := chatLog(h, orgA, channel)
		if len(logged) != 1 || logged[0].EndpointID == nil || *logged[0].EndpointID != id || logged[0].State != DeliveryDelivered || logged[0].StatusClass != "2xx" {
			t.Fatalf("%s: the delivery log should show one delivered notice of its own channel: %+v", channel, logged)
		}
	}
	h.patch(orgA, KindRefusalSeries, RulePatch{Channels: []string{ChannelInApp, ChannelTeams}})
	if err := h.rcv[1].sim.Fail(503, 1); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout", "cart")
	settle(h)
	if got := len(h.rcv[0].accepted()); got != 1 {
		t.Fatalf("a rule without the Slack channel must not reach Slack, got %d messages", got)
	}
	if got := len(h.rcv[2].accepted()); got != 1 {
		t.Fatalf("a rule without the webhook channel must not reach the webhook, got %d deliveries", got)
	}
	retried := false
	for _, item := range chatLog(h, orgA, ChannelTeams) {
		retried = retried || item.Attempts == 2 && item.State == DeliveryDelivered
	}
	if !retried || len(h.rcv[1].accepted()) != 2 || h.rcv[1].state().Failed != 1 {
		t.Fatalf("a refused Teams message should be retried by the queue: %+v %+v", chatLog(h, orgA, ChannelTeams), h.rcv[1].state())
	}
	if err := h.rcv[0].sim.Fail(404, 1); err != nil {
		t.Fatal(err)
	}
	failed, err := h.svc.TestEndpoint(context.Background(), owner(orgA), slack.ID)
	if err != nil || failed.State != DeliveryFailed || failed.StatusClass != "4xx" {
		t.Fatalf("a refused test should be reported once: %+v %v", failed, err)
	}
	result, err := h.svc.TestEndpoint(context.Background(), owner(orgA), slack.ID)
	if err != nil || result.State != DeliveryDelivered {
		t.Fatalf("the test action should reach Slack: %+v %v", result, err)
	}
	last := h.rcv[0].accepted()
	if len(last) != 2 || !strings.Contains(last[1].Body, "Test message") {
		t.Fatalf("the test message should be a Slack message that says it is a test: %+v", last)
	}
	tests := 0
	for _, item := range chatLog(h, orgA, ChannelSlack) {
		if item.Event == EventTest {
			tests++
		}
	}
	if tests != 2 {
		t.Fatalf("test sends should be logged under the Slack channel, got %d", tests)
	}
}
