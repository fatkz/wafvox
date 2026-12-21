package awswaf

import (
	"context"
	"encoding/json"
	"strings"

	"wafcore/internal/waf"
)

type statement map[string]json.RawMessage

type aclRule struct {
	Name      string                     `json:"Name"`
	Statement json.RawMessage            `json:"Statement"`
	Action    map[string]json.RawMessage `json:"Action"`
}

type managedGroup struct {
	Statement json.RawMessage `json:"FirewallManagerStatement"`
}

type usage struct {
	references int
	groups     bool
	opaque     bool
}

var issueDetails = map[string]string{
	"IP_SET_NOT_READABLE":        "The IP set could not be read; the credential lacks the wafv2:GetIPSet permission.",
	"IP_SET_NOT_FOUND":           "The configured IP set was not found in this region and scope.",
	"IP_SET_SHARED":              "Rules other than the configured rule also reference the IP set; membership does not affect only this scope.",
	"WEB_ACL_NOT_READABLE":       "The web ACL could not be read; the credential lacks the wafv2:GetWebACL permission.",
	"WEB_ACL_NOT_FOUND":          "The configured web ACL was not found in this region and scope.",
	"WEB_ACL_NOT_UNDERSTOOD":     "A rule statement in the web ACL could not be parsed; it cannot be proven that nothing else references the set.",
	"RULE_NOT_FOUND":             "No rule with the configured name exists in the web ACL.",
	"RULE_NOT_BLOCKING":          "The rule's action is not Block; AWS WAF has no disabled rules, and Count or any other action does not block.",
	"RULE_STATEMENT_NOT_EXACT":   "The rule statement could not be proven to be an AndStatement combining only the IP set, hostname, method and path conditions.",
	"RULE_IP_SET_NOT_REFERENCED": "The rule does not reference this IP set.",
	"RULE_HOST_MISMATCH":         "The rule does not bind the host header to the connection's hostname with EXACTLY.",
	"RULE_METHOD_MISMATCH":       "The rule does not bind the method to the connection's method with EXACTLY.",
	"RULE_PATH_MISMATCH":         "The rule does not bind the path to the connection's path with EXACTLY and no transformation.",
	"RULE_GROUP_NOT_INSPECTED":   "The web ACL references a customer rule group; because the group's contents cannot be read with the minimum permission set, it cannot be proven that nothing else references the set.",
	"PATH_TEMPLATE_NOT_PROVABLE": "A templated path cannot be expressed as an exact match; it cannot be proven that the rule is bound to this path template.",
}

func parts(raw json.RawMessage) (statement, bool) {
	var all statement
	if len(raw) == 0 || json.Unmarshal(raw, &all) != nil {
		return nil, false
	}
	for key, value := range all {
		if string(value) == "null" {
			delete(all, key)
		}
	}
	return all, true
}

func (c *connector) sameSet(arn, known string) bool {
	if known != "" {
		return arn == known
	}
	area := "regional"
	if c.scope == scopeCloudFront {
		area = "global"
	}
	return strings.HasSuffix(arn, ":"+area+"/ipset/"+c.setName+"/"+c.setID)
}

func (c *connector) walk(raw json.RawMessage, known string, seen *usage) {
	all, ok := parts(raw)
	if !ok {
		seen.opaque = true
		return
	}
	for key, value := range all {
		switch key {
		case "IPSetReferenceStatement":
			var ref struct {
				ARN string `json:"ARN"`
			}
			if json.Unmarshal(value, &ref) != nil || ref.ARN == "" {
				seen.opaque = true
			} else if c.sameSet(ref.ARN, known) {
				seen.references++
			}
		case "RuleGroupReferenceStatement":
			seen.groups = true
		case "AndStatement", "OrStatement":
			var many struct {
				Statements []json.RawMessage `json:"Statements"`
			}
			if json.Unmarshal(value, &many) != nil {
				seen.opaque = true
				continue
			}
			for _, one := range many.Statements {
				c.walk(one, known, seen)
			}
		case "NotStatement":
			var not struct {
				Statement json.RawMessage `json:"Statement"`
			}
			if json.Unmarshal(value, &not) != nil {
				seen.opaque = true
				continue
			}
			c.walk(not.Statement, known, seen)
		case "RateBasedStatement", "ManagedRuleGroupStatement":
			var scoped struct {
				ScopeDown json.RawMessage `json:"ScopeDownStatement"`
			}
			if json.Unmarshal(value, &scoped) != nil {
				seen.opaque = true
				continue
			}
			if len(scoped.ScopeDown) > 0 && string(scoped.ScopeDown) != "null" {
				c.walk(scoped.ScopeDown, known, seen)
			}
		}
	}
}

func leaves(raw json.RawMessage, out *[]statement) bool {
	all, ok := parts(raw)
	if !ok || len(all) != 1 {
		return false
	}
	nested, isAnd := all["AndStatement"]
	if !isAnd {
		*out = append(*out, all)
		return true
	}
	var many struct {
		Statements []json.RawMessage `json:"Statements"`
	}
	if json.Unmarshal(nested, &many) != nil || len(many.Statements) == 0 {
		return false
	}
	for _, one := range many.Statements {
		if !leaves(one, out) {
			return false
		}
	}
	return true
}

func (c *connector) binding(raw json.RawMessage, known string, scope waf.Scope) []string {
	inexact := []string{"RULE_STATEMENT_NOT_EXACT"}
	var flat []statement
	if !leaves(raw, &flat) {
		return inexact
	}
	matched := map[string]bool{}
	seen := map[string]bool{}
	for _, leaf := range flat {
		field := ""
		ok := false
		if value, isRef := leaf["IPSetReferenceStatement"]; isRef {
			var ref struct {
				ARN       string          `json:"ARN"`
				Forwarded json.RawMessage `json:"IPSetForwardedIPConfig"`
			}
			if json.Unmarshal(value, &ref) != nil || (len(ref.Forwarded) > 0 && string(ref.Forwarded) != "null") {
				return inexact
			}
			field, ok = "set", c.sameSet(ref.ARN, known)
		} else if value, isMatch := leaf["ByteMatchStatement"]; isMatch {
			var match struct {
				Search     []byte                     `json:"SearchString"`
				Field      map[string]json.RawMessage `json:"FieldToMatch"`
				Constraint string                     `json:"PositionalConstraint"`
				Transforms []struct {
					Type string `json:"Type"`
				} `json:"TextTransformations"`
			}
			if json.Unmarshal(value, &match) != nil || len(match.Field) != 1 {
				return inexact
			}
			plain, gentle, lower := true, true, false
			for _, one := range match.Transforms {
				plain = plain && one.Type == "NONE"
				gentle = gentle && (one.Type == "NONE" || one.Type == "LOWERCASE")
				lower = lower || one.Type == "LOWERCASE"
			}
			exactly := match.Constraint == "EXACTLY"
			text := string(match.Search)
			switch {
			case match.Field["SingleHeader"] != nil:
				var header struct {
					Name string `json:"Name"`
				}
				if json.Unmarshal(match.Field["SingleHeader"], &header) != nil || !strings.EqualFold(header.Name, "host") {
					return inexact
				}
				if lower {
					text = strings.ToLower(text)
				}
				field, ok = "host", exactly && gentle && text == scope.Host
			case match.Field["Method"] != nil:
				field, ok = "method", exactly && plain && text == scope.Method
			case match.Field["UriPath"] != nil:
				field, ok = "path", exactly && plain && text == scope.Path
			default:
				return inexact
			}
		} else {
			return inexact
		}
		if seen[field] {
			return inexact
		}
		seen[field] = true
		matched[field] = ok
	}
	var codes []string
	for _, one := range []struct{ field, code string }{
		{"set", "RULE_IP_SET_NOT_REFERENCED"},
		{"host", "RULE_HOST_MISMATCH"},
		{"method", "RULE_METHOD_MISMATCH"},
		{"path", "RULE_PATH_MISMATCH"},
	} {
		if !matched[one.field] {
			codes = append(codes, one.code)
		}
	}
	return codes
}

func unreachable(err error) bool {
	switch waf.CodeOf(err) {
	case "CONNECT_FAILED", "TRANSPORT_FAILED", "RESPONSE_LOST", "SECRET_UNAVAILABLE", "SECRET_INVALID":
		return true
	}
	return false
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
	set, err := c.readSet(ctx)
	report.Reachable = err == nil || !unreachable(err)
	switch waf.CodeOf(err) {
	case "":
		report.Granted = append(report.Granted, permissionGetSet)
		report.Quota = &waf.Quota{Used: len(set.raw), Limit: setQuota}
		report.Capabilities.IPv4 = set.version == "IPV4"
		report.Capabilities.IPv6 = set.version == "IPV6"
	case "AUTH_REJECTED":
		return report, nil
	case "ACCESS_DENIED":
		report.Missing = append(report.Missing, permissionGetSet)
		raise("IP_SET_NOT_READABLE")
	case "NOT_FOUND":
		raise("IP_SET_NOT_FOUND")
	default:
		return report, err
	}
	report.Authorized = true
	if strings.ContainsAny(scope.Path, "{}") {
		raise("PATH_TEMPLATE_NOT_PROVABLE")
	}
	var out struct {
		WebACL *struct {
			ID    string         `json:"Id"`
			Name  string         `json:"Name"`
			Rules []aclRule      `json:"Rules"`
			Pre   []managedGroup `json:"PreProcessFirewallManagerRuleGroups"`
			Post  []managedGroup `json:"PostProcessFirewallManagerRuleGroups"`
		} `json:"WebACL"`
	}
	err = c.call(ctx, "GetWebACL", setRef{Name: c.aclName, Scope: c.scope, ID: c.aclID}, &out, false)
	switch waf.CodeOf(err) {
	case "":
		if out.WebACL == nil || out.WebACL.ID != c.aclID || out.WebACL.Name != c.aclName {
			return report, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		report.Granted = append(report.Granted, permissionGetACL)
		found := false
		var others usage
		for _, rule := range out.WebACL.Rules {
			if rule.Name != c.rule || found {
				c.walk(rule.Statement, set.arn, &others)
				continue
			}
			found = true
			blocking := len(rule.Action) == 1 && rule.Action["Block"] != nil && string(rule.Action["Block"]) != "null"
			if !blocking {
				raise("RULE_NOT_BLOCKING")
			}
			for _, code := range c.binding(rule.Statement, set.arn, scope) {
				raise(code)
			}
		}
		for _, group := range append(out.WebACL.Pre, out.WebACL.Post...) {
			c.walk(group.Statement, set.arn, &others)
		}
		if !found {
			raise("RULE_NOT_FOUND")
		}
		if others.references > 0 {
			raise("IP_SET_SHARED")
		}
		if others.groups {
			raise("RULE_GROUP_NOT_INSPECTED")
		}
		if others.opaque {
			raise("WEB_ACL_NOT_UNDERSTOOD")
		}
	case "AUTH_REJECTED":
		report.Authorized = false
		return report, nil
	case "ACCESS_DENIED":
		report.Missing = append(report.Missing, permissionGetACL)
		raise("WEB_ACL_NOT_READABLE")
	case "NOT_FOUND":
		raise("WEB_ACL_NOT_FOUND")
	default:
		return report, err
	}
	report.ScopeOK = len(report.ScopeIssues) == 0 && len(report.Granted) == 2
	return report, nil
}
