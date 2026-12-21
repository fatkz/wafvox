package engine

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"wafcore/internal/policy"
)

type scanner struct {
	waf      coraza.WAF
	paranoia int
	memo     atomic.Pointer[scanMemo]
}

const plainText = `^[\p{L}\p{M}\p{N} (),.]*$`

func exclusionDirectives(routes []policy.Route, now time.Time) string {
	var out strings.Builder
	id := 1000000
	marker := 0
	for _, route := range routes {
		actions := []string{}
		guarded := map[string][]string{}
		order := []string{}
		for _, exclusion := range route.Exclusions {
			if exclusion.ExpiresAt != nil && !now.Before(*exclusion.ExpiresAt) {
				continue
			}
			target := exclusion.Target(route.Body)
			action := fmt.Sprintf("ctl:ruleRemoveTargetById=%d;ARGS:%s", exclusion.Rule, target)
			if exclusion.When != policy.WhenPlainText {
				actions = append(actions, action)
				continue
			}
			if _, ok := guarded[target]; !ok {
				order = append(order, target)
			}
			guarded[target] = append(guarded[target], action)
		}
		if len(actions) > 0 {
			fmt.Fprintf(&out, "SecRule REQUEST_METHOD \"@streq %s\" \"id:%d,phase:1,pass,nolog,t:none,chain\"\n", route.Method, id)
			fmt.Fprintf(&out, "  SecRule REQUEST_FILENAME \"@streq %s\" \"t:none,%s\"\n", route.Path, strings.Join(actions, ","))
			id++
		}
		for _, target := range order {
			marker++
			fmt.Fprintf(&out, "SecRule REQUEST_METHOD \"@streq %s\" \"id:%d,phase:2,pass,nolog,t:none,chain\"\n", route.Method, id)
			fmt.Fprintf(&out, "  SecRule REQUEST_FILENAME \"@streq %s\" \"t:none,chain\"\n", route.Path)
			fmt.Fprintf(&out, "    SecRule ARGS:%s \"!@rx %s\" \"t:none,setvar:tx.wafvox_mixed_%d=1\"\n", target, plainText, marker)
			id++
			fmt.Fprintf(&out, "SecRule REQUEST_METHOD \"@streq %s\" \"id:%d,phase:2,pass,nolog,t:none,chain\"\n", route.Method, id)
			fmt.Fprintf(&out, "  SecRule REQUEST_FILENAME \"@streq %s\" \"t:none,chain\"\n", route.Path)
			fmt.Fprintf(&out, "    SecRule &TX:wafvox_mixed_%d \"@eq 0\" \"t:none,%s\"\n", marker, strings.Join(guarded[target], ","))
			id++
		}
	}
	return out.String()
}

func scanDirectives(security policy.Security, routes []policy.Route, now time.Time) string {
	return fmt.Sprintf(`
Include @coraza.conf-recommended
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecAuditEngine Off
SecRxPreFilter On
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"
SecAction "id:900001,phase:1,pass,t:none,nolog,setvar:tx.detection_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d"
SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=GET HEAD POST PUT DELETE PATCH OPTIONS'"
Include @crs-setup.conf.example
%s
Include @owasp_crs/REQUEST-*.conf
`, security.Paranoia, security.Paranoia, security.AnomalyThreshold, exclusionDirectives(routes, now))
}

func newScanner(security policy.Security, routes []policy.Route, now time.Time) (*scanner, error) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithErrorCallback(func(types.MatchedRule) {}).
		WithDirectives(scanDirectives(security, routes, now)))
	if err != nil {
		return nil, fmt.Errorf("rule set could not be loaded: %w", err)
	}
	return &scanner{waf: waf, paranoia: security.Paranoia}, nil
}

func (s *scanner) close() {
	if closer, ok := s.waf.(interface{ Close() error }); ok {
		closer.Close()
	}
}

func severityOf(level types.RuleSeverity) (string, int) {
	switch level {
	case types.RuleSeverityEmergency, types.RuleSeverityAlert, types.RuleSeverityCritical:
		return SeverityHigh, 3
	case types.RuleSeverityError:
		return SeverityMedium, 2
	case types.RuleSeverityWarning, types.RuleSeverityNotice:
		return SeverityLow, 1
	}
	return "", 0
}

func familyOf(tags []string) string {
	for _, tag := range tags {
		if strings.HasPrefix(tag, "attack-") {
			family := strings.TrimPrefix(tag, "attack-")
			if family == "reputation-scanner" {
				return "scanner"
			}
			return family
		}
	}
	return ""
}

func named(pairs []Pair, name string) bool {
	for _, pair := range pairs {
		if pair.Name == name {
			return true
		}
	}
	return false
}

func locate(matched types.MatchedRule, query, body []Pair) string {
	datas := matched.MatchedDatas()
	if len(datas) == 0 {
		return "request"
	}
	general := ""
	for _, data := range datas {
		field := locateData(data, query, body)
		if strings.Contains(field, ".") {
			return field
		}
		if general == "" {
			general = field
		}
		if field != "path" {
			continue
		}
		needle := data.Data()
		if needle == "" {
			needle = data.Value()
		}
		for _, pair := range query {
			if needle != "" && pair.Value != "" && (strings.Contains(pair.Value, needle) || strings.Contains(needle, pair.Value)) {
				return fieldName("query", pair.Name)
			}
		}
		if len(query) > 0 {
			general = "query"
		}
	}
	return general
}

func locateData(data types.MatchData, query, body []Pair) string {
	key := data.Key()
	switch data.Variable().Name() {
	case "ARGS":
		if name := strings.TrimPrefix(key, "json."); name != key || !named(query, key) && named(body, key) {
			return fieldName("body", name)
		}
		return fieldName("query", key)
	case "ARGS_GET":
		return fieldName("query", key)
	case "ARGS_NAMES", "ARGS_GET_NAMES":
		return "query"
	case "ARGS_POST":
		return fieldName("body", strings.TrimPrefix(key, "json."))
	case "ARGS_POST_NAMES", "REQUEST_BODY", "XML", "JSON":
		return "body"
	case "REQUEST_HEADERS":
		return fieldName("header", strings.ToLower(key))
	case "REQUEST_HEADERS_NAMES":
		return "header"
	case "REQUEST_COOKIES":
		return fieldName("cookie", key)
	case "REQUEST_COOKIES_NAMES":
		return "cookie"
	case "REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_FILENAME", "REQUEST_BASENAME", "REQUEST_LINE", "PATH_INFO":
		return "path"
	}
	return "request"
}

func (s *scanner) scan(req *Request, query, body []Pair) (finding, bool) {
	in := canonicalInput(req)
	memo := s.memo.Load()
	remember := memo != nil && in.memoable()
	var key memoKey
	if remember {
		key = memo.digest(&in)
		if memo.lookup(key) {
			return finding{}, false
		}
	}
	tx := s.waf.NewTransactionWithID(req.ID)
	defer func() {
		tx.ProcessLogging()
		tx.Close()
	}()
	if !in.feed(tx) {
		if remember {
			memo.store(key)
		}
		return finding{}, false
	}
	best := finding{origin: OriginSecurity, severity: SeverityHigh, reason: "SECURITY_GENERIC", rule: "crs-949110", field: "request", family: "generic", status: 403}
	rank := 0
	for _, matched := range tx.MatchedRules() {
		rule := matched.Rule()
		severity, level := severityOf(rule.Severity())
		family := familyOf(rule.Tags())
		if level <= rank || family == "" {
			continue
		}
		rank = level
		best.severity = severity
		best.family = family
		best.reason = "SECURITY_" + strings.ToUpper(strings.ReplaceAll(family, "-", "_"))
		best.rule = "crs-" + strconv.Itoa(rule.ID())
		best.field = locate(matched, query, body)
	}
	return best, true
}
