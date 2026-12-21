package cloudflare

import (
	"context"
	"net/http"
	"strings"

	"wafcore/internal/waf"
)

type token struct {
	kind byte
	text string
}

type term struct {
	field string
	op    string
	value string
}

func word(ch byte) bool {
	return ch == '_' || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
}

func lex(expression string) ([]token, bool) {
	var out []token
	for i := 0; i < len(expression); {
		ch := expression[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			i++
		case ch == '(' || ch == ')':
			out = append(out, token{kind: ch, text: string(ch)})
			i++
		case ch == '"':
			var text strings.Builder
			closed := false
			for i++; i < len(expression) && !closed; i++ {
				switch expression[i] {
				case '"':
					closed = true
				case '\\':
					if i+1 >= len(expression) || (expression[i+1] != '"' && expression[i+1] != '\\') {
						return nil, false
					}
					i++
					text.WriteByte(expression[i])
				default:
					text.WriteByte(expression[i])
				}
			}
			if !closed {
				return nil, false
			}
			out = append(out, token{kind: 's', text: text.String()})
		case ch == '$':
			end := i + 1
			for end < len(expression) && (word(expression[end]) || expression[end] == '.') {
				end++
			}
			if end == i+1 {
				return nil, false
			}
			out = append(out, token{kind: '$', text: expression[i+1 : end]})
			i = end
		case word(ch) && (ch < '0' || ch > '9'):
			end := i
			for end < len(expression) && (word(expression[end]) || expression[end] == '.') {
				end++
			}
			out = append(out, token{kind: 'w', text: expression[i:end]})
			i = end
		case strings.HasPrefix(expression[i:], "==") || strings.HasPrefix(expression[i:], "&&"):
			out = append(out, token{kind: 'o', text: expression[i : i+2]})
			i += 2
		default:
			return nil, false
		}
	}
	return out, true
}

func conjunction(tokens []token, at *int, out *[]term) bool {
	if !primary(tokens, at, out) {
		return false
	}
	for *at < len(tokens) && ((tokens[*at].kind == 'w' && tokens[*at].text == "and") || (tokens[*at].kind == 'o' && tokens[*at].text == "&&")) {
		*at++
		if !primary(tokens, at, out) {
			return false
		}
	}
	return true
}

func primary(tokens []token, at *int, out *[]term) bool {
	if *at < len(tokens) && tokens[*at].kind == '(' {
		*at++
		if !conjunction(tokens, at, out) || *at >= len(tokens) || tokens[*at].kind != ')' {
			return false
		}
		*at++
		return true
	}
	if *at+2 >= len(tokens) || tokens[*at].kind != 'w' {
		return false
	}
	field, op, value := tokens[*at], tokens[*at+1], tokens[*at+2]
	switch {
	case value.kind == 's' && ((op.kind == 'w' && op.text == "eq") || (op.kind == 'o' && op.text == "==")):
		*out = append(*out, term{field: field.text, op: "eq", value: value.text})
	case value.kind == '$' && op.kind == 'w' && op.text == "in":
		*out = append(*out, term{field: field.text, op: "in", value: value.text})
	default:
		return false
	}
	*at += 3
	return true
}

func bound(expression, list string, scope waf.Scope) []string {
	inexact := []string{"RULE_EXPRESSION_NOT_EXACT"}
	tokens, ok := lex(expression)
	var terms []term
	at := 0
	if !ok || len(tokens) == 0 || !conjunction(tokens, &at, &terms) || at != len(tokens) {
		return inexact
	}
	operators := map[string]string{"http.host": "eq", "http.request.method": "eq", "http.request.uri.path": "eq", "ip.src": "in"}
	values := map[string]string{}
	for _, one := range terms {
		if _, twice := values[one.field]; twice || operators[one.field] != one.op {
			return inexact
		}
		values[one.field] = one.value
	}
	var codes []string
	check := func(field, want, code string) {
		if got, ok := values[field]; !ok || got != want {
			codes = append(codes, code)
		}
	}
	check("http.host", scope.Host, "RULE_HOST_MISMATCH")
	check("http.request.method", scope.Method, "RULE_METHOD_MISMATCH")
	check("http.request.uri.path", scope.Path, "RULE_PATH_MISMATCH")
	check("ip.src", list, "RULE_LIST_NOT_REFERENCED")
	return codes
}

func uses(expression, list string) bool {
	tokens, ok := lex(expression)
	if !ok {
		return strings.Contains(expression, "$"+list)
	}
	for _, one := range tokens {
		if one.kind == '$' && one.text == list {
			return true
		}
	}
	return false
}

var issueDetails = map[string]string{
	"LIST_NOT_READABLE":          "The list metadata could not be read; the token lacks the account filter lists permission.",
	"LIST_NOT_FOUND":             "The configured list was not found in this account.",
	"LIST_KIND_NOT_IP":           "The list kind is not ip; it cannot be used for address membership.",
	"LIST_SHARED":                "Rules other than the configured rule also reference the list; membership does not affect only this scope.",
	"RULESET_NOT_READABLE":       "The zone's custom ruleset could not be read; the token lacks the zone WAF read permission.",
	"RULESET_NOT_FOUND":          "No custom ruleset was found in the zone.",
	"RULE_NOT_FOUND":             "The configured rule is not in the zone's custom ruleset.",
	"RULE_DISABLED":              "The rule is disabled; an address added to the list is not blocked.",
	"RULE_NOT_BLOCKING":          "The rule's action is not block.",
	"RULE_EXPRESSION_NOT_EXACT":  "The rule expression could not be proven to be an and-conjunction of only the hostname, method, path and list conditions.",
	"RULE_HOST_MISMATCH":         "The rule expression is not bound to the connection's hostname by exact equality.",
	"RULE_METHOD_MISMATCH":       "The rule expression is not bound to the connection's method by exact equality.",
	"RULE_PATH_MISMATCH":         "The rule expression is not bound to the connection's path by exact equality.",
	"RULE_LIST_NOT_REFERENCED":   "The rule expression does not test the source address against this list.",
	"SKIP_RULE_BEFORE":           "An enabled skip rule runs before this rule; blocking may be skipped.",
	"PATH_TEMPLATE_NOT_PROVABLE": "A templated path cannot be expressed as an exact match; it cannot be proven that the rule is bound to this path template.",
}

func unreachable(err error) bool {
	switch waf.CodeOf(err) {
	case "CONNECT_FAILED", "TRANSPORT_FAILED", "RESPONSE_LOST", "SECRET_UNAVAILABLE", "SECRET_INVALID":
		return true
	}
	return false
}

func (c *connector) verify(ctx context.Context) (bool, error) {
	var out struct {
		Status string `json:"status"`
	}
	_, err := c.call(ctx, http.MethodGet, "/user/tokens/verify", nil, nil, false, &out)
	if err != nil && waf.CodeOf(err) == "AUTH_REJECTED" {
		_, err = c.call(ctx, http.MethodGet, "/accounts/"+c.account+"/tokens/verify", nil, nil, false, &out)
	}
	if err != nil {
		return false, err
	}
	return out.Status == "active", nil
}

func (c *connector) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	report := waf.Report{Granted: []string{}, Missing: []string{}, ScopeIssues: []waf.Limit{}, Capabilities: c.Capabilities(), CheckedAt: c.deps.Now()}
	raised := map[string]bool{}
	raise := func(code string) {
		if !raised[code] {
			raised[code] = true
			report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: code, Detail: issueDetails[code]})
		}
	}
	active, err := c.verify(ctx)
	if err != nil {
		report.Reachable = !unreachable(err)
		if waf.CodeOf(err) == "AUTH_REJECTED" {
			return report, nil
		}
		return report, err
	}
	report.Reachable = true
	if !active {
		return report, nil
	}
	report.Authorized = true
	if strings.ContainsAny(scope.Path, "{}") {
		raise("PATH_TEMPLATE_NOT_PROVABLE")
	}
	var list struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Kind       string `json:"kind"`
		Items      *int   `json:"num_items"`
		References *int   `json:"num_referencing_filters"`
	}
	_, err = c.call(ctx, http.MethodGet, "/accounts/"+c.account+"/rules/lists/"+c.list, nil, nil, false, &list)
	switch waf.CodeOf(err) {
	case "":
		if list.ID != c.list || list.Name == "" || list.Items == nil || list.References == nil || *list.Items < 0 {
			return report, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		report.Granted = append(report.Granted, permissionListsRead)
		report.Quota = &waf.Quota{Used: *list.Items, Limit: itemQuota}
		if list.Kind != "ip" {
			raise("LIST_KIND_NOT_IP")
		}
	case "AUTH_REJECTED":
		report.Missing = append(report.Missing, permissionLists)
		raise("LIST_NOT_READABLE")
	case "NOT_FOUND":
		raise("LIST_NOT_FOUND")
	default:
		return report, err
	}
	var ruleset struct {
		Rules []struct {
			ID         string `json:"id"`
			Action     string `json:"action"`
			Enabled    *bool  `json:"enabled"`
			Expression string `json:"expression"`
		} `json:"rules"`
	}
	_, err = c.call(ctx, http.MethodGet, "/zones/"+c.zone+"/rulesets/phases/"+phase+"/entrypoint", nil, nil, false, &ruleset)
	switch waf.CodeOf(err) {
	case "":
		report.Granted = append(report.Granted, permissionRules)
		found := false
		skipped := false
		for _, rule := range ruleset.Rules {
			enabled := rule.Enabled == nil || *rule.Enabled
			if rule.ID != c.rule {
				skipped = skipped || (!found && enabled && rule.Action == "skip")
				if list.Name != "" && uses(rule.Expression, list.Name) {
					raise("LIST_SHARED")
				}
				continue
			}
			found = true
			if skipped {
				raise("SKIP_RULE_BEFORE")
			}
			if !enabled {
				raise("RULE_DISABLED")
			}
			if rule.Action != "block" {
				raise("RULE_NOT_BLOCKING")
			}
			if list.Name != "" {
				for _, code := range bound(rule.Expression, list.Name, scope) {
					raise(code)
				}
			}
		}
		if !found {
			raise("RULE_NOT_FOUND")
		}
	case "AUTH_REJECTED":
		report.Missing = append(report.Missing, permissionRules)
		raise("RULESET_NOT_READABLE")
	case "NOT_FOUND":
		raise("RULESET_NOT_FOUND")
	default:
		return report, err
	}
	if list.References != nil && *list.References > 1 {
		raise("LIST_SHARED")
	}
	report.ScopeOK = len(report.ScopeIssues) == 0 && len(report.Granted) == 2
	return report, nil
}
