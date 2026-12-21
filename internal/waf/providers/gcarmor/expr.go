package gcarmor

import (
	"regexp"
	"strings"

	"wafcore/internal/waf"
)

var (
	groupTerm    = regexp.MustCompile(`^evaluateAddressGroup\(\s*['"]([^'"]+)['"]\s*,\s*origin\.ip\s*\)$`)
	userTerm     = regexp.MustCompile(`^evaluateAddressGroup\(\s*['"][^'"]+['"]\s*,\s*origin\.user_ip\b`)
	hostTerm     = regexp.MustCompile(`^request\.headers\[\s*['"]host['"]\s*\](\.lower\(\))?\s*==\s*['"]([^'"]+)['"]$`)
	methodTerm   = regexp.MustCompile(`^request\.method\s*==\s*['"]([^'"]+)['"]$`)
	pathTerm     = regexp.MustCompile(`^request\.path\s*==\s*['"]([^'"]+)['"]$`)
	groupMention = regexp.MustCompile(`evaluate(Organization)?AddressGroup\(\s*['"]([^'"]+)['"]`)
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

func conjunction(text string) ([]string, bool) {
	var terms []string
	depth, begin := 0, 0
	var quote byte
	for i := 0; i < len(text); i++ {
		ch := text[i]
		switch {
		case quote != 0:
			if ch == '\\' {
				i++
			} else if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == '(' || ch == '[':
			depth++
		case ch == ')' || ch == ']':
			if depth--; depth < 0 {
				return nil, false
			}
		case depth == 0 && ch == '&' && i+1 < len(text) && text[i+1] == '&':
			terms = append(terms, text[begin:i])
			i++
			begin = i + 1
		}
	}
	if quote != 0 || depth != 0 {
		return nil, false
	}
	terms = append(terms, text[begin:])
	for i, term := range terms {
		term = unwrap(strings.TrimSpace(term))
		if term == "" {
			return nil, false
		}
		terms[i] = term
	}
	return terms, true
}

func unwrap(term string) string {
	for len(term) >= 2 && term[0] == '(' && term[len(term)-1] == ')' {
		depth := 0
		var quote byte
		closed := -1
		for i := 0; i < len(term) && closed < 0; i++ {
			ch := term[i]
			switch {
			case quote != 0:
				if ch == '\\' {
					i++
				} else if ch == quote {
					quote = 0
				}
			case ch == '\'' || ch == '"':
				quote = ch
			case ch == '(':
				depth++
			case ch == ')':
				if depth--; depth == 0 {
					closed = i
				}
			}
		}
		if closed != len(term)-1 {
			break
		}
		term = strings.TrimSpace(term[1 : len(term)-1])
	}
	return term
}

func inspect(expression, group string, scope waf.Scope, issues *findings) {
	terms, ok := conjunction(expression)
	if !ok {
		issues.add("RULE_EXPRESSION_NOT_PROVABLE", "The rule expression could not be parsed; the scope cannot be proven.")
		return
	}
	var grouped, host, method, path bool
	for _, term := range terms {
		switch {
		case groupTerm.MatchString(term):
			if grouped || groupTerm.FindStringSubmatch(term)[1] != group {
				issues.add("GROUP_NOT_REFERENCED", "The rule does not use the configured address group on its own.")
			}
			grouped = true
		case strings.HasPrefix(term, "evaluateOrganizationAddressGroup("):
			issues.add("ORGANIZATION_GROUP_MIXED", "The rule uses the organization-scoped address group function; it cannot be mixed with a project-scoped group.")
		case userTerm.MatchString(term):
			issues.add("ADDRESS_SOURCE_NOT_PROVEN", "The rule uses origin.user_ip; it cannot be proven because the address depends on a header sent by the client.")
			grouped = true
		case hostTerm.MatchString(term):
			found := hostTerm.FindStringSubmatch(term)
			if host || found[2] != scope.Host {
				issues.add("HOST_NOT_BOUND", "The rule is not limited to this hostname.")
			}
			host = true
		case methodTerm.MatchString(term):
			if method || methodTerm.FindStringSubmatch(term)[1] != scope.Method {
				issues.add("METHOD_NOT_BOUND", "The rule is not limited to this HTTP method.")
			}
			method = true
		case pathTerm.MatchString(term):
			if path || pathTerm.FindStringSubmatch(term)[1] != scope.Path {
				issues.add("PATH_NOT_BOUND", "The rule is not limited to this path.")
			}
			path = true
		default:
			issues.add("RULE_EXPRESSION_NOT_PROVABLE", "The rule expression contains an unrecognized or scope-changing condition.")
		}
	}
	if !grouped {
		issues.add("GROUP_NOT_REFERENCED", "The rule does not use the configured address group on its own.")
	}
	if !host {
		issues.add("HOST_NOT_BOUND", "The rule is not limited to this hostname.")
	}
	if !method {
		issues.add("METHOD_NOT_BOUND", "The rule is not limited to this HTTP method.")
	}
	if !path {
		issues.add("PATH_NOT_BOUND", "The rule is not limited to this path.")
	}
}

func mentions(expression, group string) bool {
	for _, found := range groupMention.FindAllStringSubmatch(expression, -1) {
		if found[2] == group {
			return true
		}
	}
	return false
}
