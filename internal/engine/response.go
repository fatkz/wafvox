package engine

import (
	"strings"

	"wafcore/internal/policy"
)

type ResponseVerdict struct {
	OK     bool
	Reason string
	Field  string
}

const (
	ResponseOK           = "RESPONSE_OK"
	ResponseNotInspected = "RESPONSE_NOT_INSPECTED"
	ResponseUnexpected   = "RESPONSE_FIELD_UNEXPECTED"
	ResponseMalformed    = "RESPONSE_MALFORMED"
	ResponseLeak         = "RESPONSE_LEAK"
)

func responseSet(fields []string) map[string]bool {
	set := make(map[string]bool, len(fields)*2)
	for _, field := range fields {
		set[field] = true
		for index := range len(field) {
			if field[index] == '.' {
				set[field[:index]+"\x00"] = true
			}
		}
		if strings.HasSuffix(field, "[]") {
			set[strings.TrimSuffix(field, "[]")+"\x00"] = true
		}
	}
	return set
}

func (s *Snapshot) RouteMode(routeID string) (string, bool) {
	r := s.byID[routeID]
	if r == nil {
		return "", false
	}
	return r.mode, true
}

func (s *Snapshot) ResponsePlan(routeID string) (policy.Response, string, bool) {
	r := s.byID[routeID]
	if r == nil || r.reply == nil {
		return policy.Response{}, "", false
	}
	return r.answer, r.mode, true
}

func (s *Snapshot) CheckResponse(routeID string, body []byte) ResponseVerdict {
	r := s.byID[routeID]
	if r == nil || r.reply == nil {
		return ResponseVerdict{OK: true, Reason: ResponseNotInspected}
	}
	root, ok := parseJSONObject(body)
	if !ok {
		return ResponseVerdict{Reason: ResponseMalformed}
	}
	if field, leaked := r.leaks.walk("", root); leaked {
		return ResponseVerdict{Reason: ResponseLeak, Field: field}
	}
	if field, bad := walkResponse(r.reply, "", root); bad {
		return ResponseVerdict{Reason: ResponseUnexpected, Field: field}
	}
	return ResponseVerdict{OK: true, Reason: ResponseOK}
}

func walkResponse(allowed map[string]bool, path string, value any) (string, bool) {
	switch typed := value.(type) {
	case map[string]any:
		if path != "" && !allowed[path+"\x00"] {
			for name := range typed {
				return path + "." + name, true
			}
			return path, !allowed[path]
		}
		for name, child := range typed {
			next := name
			if path != "" {
				next = path + "." + name
			}
			if field, bad := walkResponse(allowed, next, child); bad {
				return field, true
			}
		}
		return "", false
	case []any:
		next := path + "[]"
		if !allowed[next] && !allowed[next+"\x00"] {
			return next, true
		}
		for _, child := range typed {
			if field, bad := walkResponse(allowed, next, child); bad {
				return field, true
			}
		}
		return "", false
	default:
		if allowed[path] {
			return "", false
		}
		return path, true
	}
}
