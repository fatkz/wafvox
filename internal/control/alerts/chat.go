package alerts

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	slackHost      = "hooks.slack.com"
	slackPath      = "/services/"
	cardType       = "application/vnd.microsoft.card.adaptive"
	cardVersion    = "1.4"
	cardSchema     = "http://adaptivecards.io/schemas/adaptive-card.json"
	headerRunes    = 150
	valueRunes     = 300
	fieldsPerBlock = 10
)

var (
	endpointKinds = []string{ChannelWebhook, ChannelSlack, ChannelTeams}
	teamsSuffixes = []string{".logic.azure.com", ".environment.api.powerplatform.com"}
	severityNames = map[string]string{SeverityInfo: "Info", SeverityWarning: "Warning", SeverityCritical: "Critical"}
	eventNames    = map[string]string{EventFiring: "Firing", EventResolved: "Resolved", EventTest: "Test"}
	cardMarks     = "\\*_[]()`~<>|{}!"
)

func provided(kind string, target Target) bool {
	if kind == ChannelWebhook || target.Allowed {
		return true
	}
	if target.Port != 443 || target.URL == nil {
		return false
	}
	switch kind {
	case ChannelSlack:
		return target.Host == slackHost && strings.HasPrefix(target.URL.Path, slackPath)
	case ChannelTeams:
		for _, suffix := range teamsSuffixes {
			if strings.HasSuffix(target.Host, suffix) && len(target.Host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

type fact struct {
	label string
	value string
}

type link struct {
	label string
	url   string
}

func clip(text string, longest int) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, "?"))
	if utf8.RuneCountInString(text) <= longest {
		return text
	}
	runes := []rune(text)
	return string(runes[:longest-1]) + "…"
}

func titleOf(notice Payload) string {
	title := titles[notice.Alert.Kind]
	if title == "" {
		title = notice.Alert.Kind
	}
	if notice.Event == EventTest {
		return "Test message: " + title
	}
	return title
}

func named(names map[string]string, key string) string {
	if name := names[key]; name != "" {
		return name
	}
	return key
}

func noticeFacts(org string, notice Payload) []fact {
	alert := notice.Alert
	out := []fact{}
	if org != "" {
		out = append(out, fact{"Organisation", org})
	}
	out = append(out, fact{"Severity", named(severityNames, alert.Severity)}, fact{"Notice", named(eventNames, notice.Event)}, fact{"Kind", alert.Kind})
	if alert.SiteID != nil {
		out = append(out, fact{"Site", *alert.SiteID})
	}
	if alert.AgentID != nil {
		out = append(out, fact{"Agent", *alert.AgentID})
	}
	for _, name := range sortedKeys(alert.Numbers) {
		out = append(out, fact{name, number(alert.Numbers[name])})
	}
	for _, name := range sortedKeys(alert.Codes) {
		out = append(out, fact{name, alert.Codes[name]})
	}
	out = append(out, fact{"Evaluations", strconv.FormatInt(alert.Occurrences, 10)}, fact{"Opened", alert.OpenedAt}, fact{"Last seen", alert.LastSeenAt})
	if alert.ResolvedAt != nil {
		out = append(out, fact{"Resolved", *alert.ResolvedAt})
	}
	out = append(out, fact{"Alert", alert.ID})
	for index := range out {
		out[index] = fact{clip(out[index].label, valueRunes), clip(out[index].value, valueRunes)}
	}
	return out
}

func (s *Service) panelLinks(channel, kind string) []link {
	if s.publicURL == "" {
		return nil
	}
	return []link{
		{"Open alerts", s.publicURL + "/app/alerts?" + url.Values{"kind": {kind}}.Encode()},
		{"Delivery log", s.publicURL + "/app/alerts?" + url.Values{"tab": {"deliveries"}, "channel": {channel}}.Encode()},
	}
}

func (s *Service) render(channel, org string, body []byte) ([]byte, error) {
	var notice Payload
	if err := json.Unmarshal(body, &notice); err != nil || notice.Alert.Kind == "" || notice.Event == "" {
		return nil, errors.New("stored notice could not be read")
	}
	org = clip(strings.TrimSpace(org), valueRunes)
	facts, links := noticeFacts(org, notice), s.panelLinks(channel, notice.Alert.Kind)
	switch channel {
	case ChannelSlack:
		return json.Marshal(s.slackMessage(org, notice, facts, links))
	case ChannelTeams:
		return json.Marshal(s.teamsMessage(notice, facts, links))
	}
	return nil, errors.New("channel has no chat format")
}

func slackEscape(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type slackElement struct {
	Type string    `json:"type"`
	Text slackText `json:"text"`
	URL  string    `json:"url"`
}

type slackBlock struct {
	Type     string      `json:"type"`
	Text     *slackText  `json:"text,omitempty"`
	Fields   []slackText `json:"fields,omitempty"`
	Elements []any       `json:"elements,omitempty"`
}

type slackMessage struct {
	Text   string       `json:"text"`
	Blocks []slackBlock `json:"blocks"`
}

func (s *Service) slackMessage(org string, notice Payload, facts []fact, links []link) slackMessage {
	title := titleOf(notice)
	summary := s.product + ": " + notice.Alert.Severity + " alert " + notice.Event
	if notice.Event == EventTest {
		summary = s.product + ": test message"
	}
	if org != "" {
		summary += " in " + org
	}
	message := slackMessage{Text: slackEscape(summary + ": " + title)}
	message.Blocks = append(message.Blocks, slackBlock{Type: "header", Text: &slackText{Type: "plain_text", Text: clip(title, headerRunes)}})
	for start := 0; start < len(facts); start += fieldsPerBlock {
		block := slackBlock{Type: "section"}
		for _, item := range facts[start:min(start+fieldsPerBlock, len(facts))] {
			block.Fields = append(block.Fields, slackText{Type: "mrkdwn", Text: "*" + slackEscape(item.label) + "*\n" + slackEscape(item.value)})
		}
		message.Blocks = append(message.Blocks, block)
	}
	message.Blocks = append(message.Blocks, slackBlock{Type: "context", Elements: []any{slackText{Type: "plain_text", Text: s.product + " alert notice"}}})
	if len(links) > 0 {
		block := slackBlock{Type: "actions"}
		for _, item := range links {
			block.Elements = append(block.Elements, slackElement{Type: "button", Text: slackText{Type: "plain_text", Text: item.label}, URL: item.url})
		}
		message.Blocks = append(message.Blocks, block)
	}
	return message
}

func cardEscape(text string) string {
	var out strings.Builder
	for index, r := range text {
		if strings.ContainsRune(cardMarks, r) || index == 0 && strings.ContainsRune("-+#", r) {
			out.WriteByte('\\')
		}
		out.WriteRune(r)
	}
	return out.String()
}

type cardFact struct {
	Title string `json:"title"`
	Value string `json:"value"`
}

type cardElement struct {
	Type     string     `json:"type"`
	Text     string     `json:"text,omitempty"`
	Weight   string     `json:"weight,omitempty"`
	Size     string     `json:"size,omitempty"`
	Color    string     `json:"color,omitempty"`
	Subtle   bool       `json:"isSubtle,omitempty"`
	Wrap     bool       `json:"wrap,omitempty"`
	Facts    []cardFact `json:"facts,omitempty"`
	Spacing  string     `json:"spacing,omitempty"`
	Title    string     `json:"title,omitempty"`
	URL      string     `json:"url,omitempty"`
	Separate bool       `json:"separator,omitempty"`
}

type cardContent struct {
	Schema  string        `json:"$schema"`
	Type    string        `json:"type"`
	Version string        `json:"version"`
	Body    []cardElement `json:"body"`
	Actions []cardElement `json:"actions,omitempty"`
}

type cardAttachment struct {
	ContentType string      `json:"contentType"`
	ContentURL  *string     `json:"contentUrl"`
	Content     cardContent `json:"content"`
}

type teamsMessage struct {
	Type        string           `json:"type"`
	Attachments []cardAttachment `json:"attachments"`
}

func cardColor(notice Payload) string {
	switch {
	case notice.Event == EventResolved:
		return "Good"
	case notice.Alert.Severity == SeverityCritical:
		return "Attention"
	case notice.Alert.Severity == SeverityWarning:
		return "Warning"
	}
	return "Default"
}

func (s *Service) teamsMessage(notice Payload, facts []fact, links []link) teamsMessage {
	content := cardContent{Schema: cardSchema, Type: "AdaptiveCard", Version: cardVersion}
	content.Body = append(content.Body,
		cardElement{Type: "TextBlock", Text: cardEscape(clip(titleOf(notice), headerRunes)), Weight: "Bolder", Size: "Medium", Color: cardColor(notice), Wrap: true},
		cardElement{Type: "TextBlock", Text: cardEscape(s.product + " alert notice"), Subtle: true, Spacing: "None", Wrap: true},
	)
	listed := cardElement{Type: "FactSet", Separate: true}
	for _, item := range facts {
		listed.Facts = append(listed.Facts, cardFact{Title: cardEscape(item.label), Value: cardEscape(item.value)})
	}
	content.Body = append(content.Body, listed)
	for _, item := range links {
		content.Actions = append(content.Actions, cardElement{Type: "Action.OpenUrl", Title: item.label, URL: item.url})
	}
	return teamsMessage{Type: "message", Attachments: []cardAttachment{{ContentType: cardType, Content: content}}}
}
