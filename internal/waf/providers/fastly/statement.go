package fastly

import (
	"regexp"
	"strings"

	"wafcore/internal/waf"
)

var (
	aclTerm    = regexp.MustCompile(`^client\.ip\s*~\s*([A-Za-z0-9_]+)$`)
	hostTerm   = regexp.MustCompile(`^req\.http\.[Hh]ost\s*==\s*"([^"]+)"$`)
	methodTerm = regexp.MustCompile(`^req\.(?:method|request)\s*==\s*"([^"]+)"$`)
	pathTerm   = regexp.MustCompile(`^req\.url\.path\s*==\s*"([^"]+)"$`)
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
	quoted := false
	for i := 0; i < len(text); i++ {
		ch := text[i]
		switch {
		case quoted:
			quoted = ch != '"'
		case ch == '"':
			quoted = true
		case ch == '(':
			depth++
		case ch == ')':
			if depth--; depth < 0 {
				return nil, false
			}
		case depth == 0 && ch == '&' && i+1 < len(text) && text[i+1] == '&':
			terms = append(terms, text[begin:i])
			i++
			begin = i + 1
		}
	}
	if quoted || depth != 0 {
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
		depth, closed := 0, -1
		quoted := false
		for i := range len(term) {
			ch := term[i]
			switch {
			case quoted:
				quoted = ch != '"'
			case ch == '"':
				quoted = true
			case ch == '(':
				depth++
			case ch == ')':
				if depth--; depth == 0 && closed < 0 {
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

func inspect(statement, acl string, scope waf.Scope, issues *findings) {
	terms, ok := conjunction(statement)
	if !ok {
		issues.add("CONDITION_NOT_PROVABLE", "The condition statement could not be parsed; the scope cannot be proven.")
		return
	}
	var listed, host, method, path bool
	for _, term := range terms {
		switch {
		case aclTerm.MatchString(term):
			if listed || acl == "" || aclTerm.FindStringSubmatch(term)[1] != acl {
				issues.add("ACL_NOT_REFERENCED", "The condition does not use the configured access list on its own.")
			}
			listed = true
		case hostTerm.MatchString(term):
			if host || hostTerm.FindStringSubmatch(term)[1] != scope.Host {
				issues.add("HOST_NOT_BOUND", "The condition is not limited to this hostname.")
			}
			host = true
		case methodTerm.MatchString(term):
			if method || methodTerm.FindStringSubmatch(term)[1] != scope.Method {
				issues.add("METHOD_NOT_BOUND", "The condition is not limited to this HTTP method.")
			}
			method = true
		case pathTerm.MatchString(term):
			if path || pathTerm.FindStringSubmatch(term)[1] != scope.Path {
				issues.add("PATH_NOT_BOUND", "The condition is not limited to this path.")
			}
			path = true
		default:
			issues.add("CONDITION_NOT_PROVABLE", "The condition contains an unrecognized or scope-changing expression.")
		}
	}
	if !listed {
		issues.add("ACL_NOT_REFERENCED", "The condition does not use the configured access list on its own.")
	}
	if !host {
		issues.add("HOST_NOT_BOUND", "The condition is not limited to this hostname.")
	}
	if !method {
		issues.add("METHOD_NOT_BOUND", "The condition is not limited to this HTTP method.")
	}
	if !path {
		issues.add("PATH_NOT_BOUND", "The condition is not limited to this path.")
	}
}

func mentions(text, acl string) bool {
	if acl == "" {
		return false
	}
	found, err := regexp.MatchString(`(^|[^A-Za-z0-9_])`+regexp.QuoteMeta(acl)+`([^A-Za-z0-9_]|$)`, text)
	return err == nil && found
}
