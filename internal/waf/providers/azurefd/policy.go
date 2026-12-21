package azurefd

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"

	"wafcore/internal/waf"
)

type findings struct {
	list []waf.Limit
}

func (f *findings) add(code, detail string) {
	for _, existing := range f.list {
		if existing.Code == code {
			return
		}
	}
	f.list = append(f.list, waf.Limit{Code: code, Detail: detail})
}

type document struct {
	raw  map[string]any
	etag string
}

type binding struct {
	condition map[string]any
	variable  string
	hard      findings
	soft      findings
}

func object(value any) map[string]any {
	out, _ := value.(map[string]any)
	return out
}

func items(value any) []any {
	out, _ := value.([]any)
	return out
}

func text(value any) string {
	out, _ := value.(string)
	return out
}

func parseDocument(data []byte) (map[string]any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var raw map[string]any
	if err := decoder.Decode(&raw); err != nil || raw == nil {
		return nil, false
	}
	if decoder.More() {
		return nil, false
	}
	return raw, true
}

func (d document) properties() map[string]any {
	return object(d.raw["properties"])
}

func (d document) state() string {
	return text(d.properties()["provisioningState"])
}

func busy(state string) bool {
	switch state {
	case "", "Succeeded", "Failed", "Canceled":
		return false
	}
	return true
}

func (d document) rule(name string) map[string]any {
	var found map[string]any
	for _, entry := range items(object(d.properties()["customRules"])["rules"]) {
		rule := object(entry)
		if text(rule["name"]) != name {
			continue
		}
		if found != nil {
			return nil
		}
		found = rule
	}
	return found
}

func ipConditions(rule map[string]any) []map[string]any {
	var out []map[string]any
	for _, entry := range items(rule["matchConditions"]) {
		if condition := object(entry); text(condition["operator"]) == "IPMatch" {
			out = append(out, condition)
		}
	}
	return out
}

func values(condition map[string]any) ([]string, bool) {
	list, ok := condition["matchValue"].([]any)
	if !ok {
		return nil, condition["matchValue"] == nil
	}
	out := make([]string, 0, len(list))
	for _, entry := range list {
		value, ok := entry.(string)
		if !ok {
			return nil, false
		}
		out = append(out, value)
	}
	return out, true
}

func negated(condition map[string]any) bool {
	flag, ok := condition["negateCondition"].(bool)
	return flag || !ok && condition["negateCondition"] != nil
}

func transforms(condition map[string]any) ([]string, bool) {
	out, ok := values(map[string]any{"matchValue": condition["transforms"]})
	return out, ok
}

func parseValue(value string) (netip.Prefix, bool) {
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return netip.Prefix{}, false
		}
		return prefix.Masked(), true
	}
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address, address.BitLen()), true
}

type sighting struct {
	holder map[string]any
	index  int
	shared bool
	wider  bool
}

func locate(rule map[string]any, ip netip.Addr) (sighting, error) {
	ip = ip.Unmap()
	single := netip.PrefixFrom(ip, ip.BitLen())
	seen := sighting{index: -1}
	for _, condition := range ipConditions(rule) {
		list, ok := values(condition)
		if !ok {
			return sighting{}, waf.Fail(waf.Rejected, "MEMBERSHIP_UNREADABLE")
		}
		for i, value := range list {
			prefix, ok := parseValue(value)
			if !ok {
				return sighting{}, waf.Fail(waf.Rejected, "MEMBERSHIP_UNREADABLE")
			}
			switch {
			case prefix == single && seen.holder == nil:
				seen.holder, seen.index = condition, i
			case prefix == single:
				seen.shared = true
			case prefix.Contains(ip):
				seen.wider = true
			}
		}
	}
	return seen, nil
}

func single(condition map[string]any, want string, fold bool) bool {
	list, ok := values(condition)
	if !ok || len(list) != 1 {
		return false
	}
	if fold {
		return strings.EqualFold(list[0], want)
	}
	return list[0] == want
}

func inspect(rule map[string]any, scope waf.Scope) binding {
	var bound binding
	if rule == nil {
		bound.hard.add("RULE_NOT_FOUND", "The policy has no single custom rule with the configured name.")
		return bound
	}
	if text(rule["ruleType"]) != "MatchRule" {
		bound.hard.add("RULE_TYPE_UNSUPPORTED", "The rule is not a match rule; addresses are not added to rate limit rules.")
	}
	if text(rule["action"]) != "Block" {
		bound.hard.add("RULE_NOT_BLOCK", "The rule's action is not Block.")
	}
	if state := text(rule["enabledState"]); state != "" && state != "Enabled" {
		bound.soft.add("RULE_DISABLED", "The rule is disabled; added addresses are not blocked.")
	}
	var host, method, path int
	var hostOK, methodOK, pathOK bool
	var addresses []map[string]any
	for _, entry := range items(rule["matchConditions"]) {
		condition := object(entry)
		variable, operator := text(condition["matchVariable"]), text(condition["operator"])
		changes, readable := transforms(condition)
		switch {
		case operator == "IPMatch":
			addresses = append(addresses, condition)
		case variable == "RequestHeader" && strings.EqualFold(text(condition["selector"]), "Host"):
			host++
			lower := len(changes) == 1 && changes[0] == "Lowercase"
			hostOK = readable && (len(changes) == 0 || lower) && operator == "Equal" && !negated(condition) && single(condition, scope.Host, lower)
		case variable == "RequestMethod":
			method++
			methodOK = readable && len(changes) == 0 && operator == "Equal" && !negated(condition) && single(condition, scope.Method, false)
		case variable == "RequestUri":
			path++
			exact := operator == "Equal" && single(condition, scope.Path, false)
			pattern := operator == "RegEx" && single(condition, "^"+regexp.QuoteMeta(scope.Path)+`(\?.*)?$`, false)
			pathOK = readable && len(changes) == 0 && !negated(condition) && (exact || pattern)
		default:
			bound.soft.add("RULE_CONDITION_EXTRA", "The rule has an extra out-of-scope condition; the rule does not cover the whole endpoint.")
		}
	}
	switch {
	case len(addresses) == 0:
		bound.hard.add("IP_CONDITION_MISSING", "The rule has no IPMatch condition.")
	case len(addresses) > 1:
		bound.hard.add("IP_CONDITION_AMBIGUOUS", "The rule has more than one IPMatch condition; it is ambiguous which one to manage.")
	default:
		condition := addresses[0]
		variable := text(condition["matchVariable"])
		changes, readable := transforms(condition)
		switch {
		case variable != "RemoteAddr" && variable != "SocketAddr":
			bound.hard.add("IP_CONDITION_UNSUPPORTED", "The IPMatch condition does not use the RemoteAddr or SocketAddr variable.")
		case negated(condition):
			bound.hard.add("IP_CONDITION_NEGATED", "The IPMatch condition is negated; an address added to the list would be allowed instead of blocked.")
		case !readable || len(changes) != 0:
			bound.hard.add("IP_CONDITION_UNSUPPORTED", "The IPMatch condition has a transform defined.")
		default:
			bound.condition, bound.variable = condition, variable
		}
	}
	if host != 1 || !hostOK {
		bound.hard.add("HOST_NOT_BOUND", "The rule is not limited to this hostname by the Host header.")
	}
	if method != 1 || !methodOK {
		bound.hard.add("METHOD_NOT_BOUND", "The rule is not limited to this HTTP method.")
	}
	if path != 1 || !pathOK {
		bound.hard.add("PATH_NOT_BOUND", "The rule is not limited to this path.")
	}
	return bound
}

func writable(raw map[string]any) ([]byte, error) {
	body := make(map[string]any, len(raw))
	for name, value := range raw {
		switch name {
		case "id", "name", "type", "systemData":
		case "properties":
			kept := map[string]any{}
			for key, inner := range object(value) {
				switch key {
				case "provisioningState", "resourceState", "frontendEndpointLinks", "routingRuleLinks", "securityPolicyLinks":
				default:
					kept[key] = inner
				}
			}
			body[name] = kept
		default:
			body[name] = value
		}
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(body); err != nil {
		return nil, waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	return bytes.TrimRight(buffer.Bytes(), "\n"), nil
}

func covers(patterns []string, path string) bool {
	for _, pattern := range patterns {
		prefix, wild := strings.CutSuffix(pattern, "*")
		if wild && strings.HasPrefix(path, prefix) || !wild && pattern == path {
			return true
		}
	}
	return false
}
