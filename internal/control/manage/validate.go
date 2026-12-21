package manage

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"wafcore/internal/control/core"
	"wafcore/internal/waf"
	"wafcore/internal/waf/custom"
)

const (
	maxSettings        = 32
	maxSettingLength   = 512
	maxTemplateSize    = 16 << 10
	maxTemplateDepth   = 12
	maxExceptions      = 100
	floorWindow        = 120
	floorThreshold     = 5
	floorDistinct      = 1
	floorTTL           = 600
	maxAutomationTTL   = 3600
	minAutomationTTL   = 60
	minWindow          = 10
	maxThreshold       = 1000
	maxDistinct        = 20
	defaultNewPerMin   = 10
	maxNewPerMin       = 60
	secretDetail       = "secret values are not accepted, only agent vault references of the form agent://secret/..."
	settingsDetail     = "setting keys must be exactly the keys of the provider profile"
	settingValueDetail = "setting values must be single-line text of 1 to 512 characters"
)

var (
	slugShape    = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,63}$`)
	settingShape = regexp.MustCompile(`^[a-z][a-z0-9_]{1,40}$`)
	labelShape   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	placeholder  = regexp.MustCompile(`^\{[a-z][a-z0-9_]{0,40}\}$`)
	routeShape   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$`)
	eventShape   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)
	operationID  = regexp.MustCompile(`^[a-zA-Z0-9_-]{12,80}$`)
	reserved     = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("240.0.0.0/4")}
	severities   = map[string]int{"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
	secretWords  = []string{"token", "secret", "password", "passwd", "credential", "apikey", "authorization", "cookie"}
	secretPrefix = []string{"Bearer ", "Basic ", "Token "}
)

func worded(key string) bool {
	name := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	for _, word := range secretWords {
		if strings.Contains(name, word) {
			return true
		}
	}
	return false
}

func secretLike(key string) bool {
	if worded(key) {
		return true
	}
	name := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	for _, part := range strings.Split(name, "_") {
		if part == "key" || part == "keys" {
			return true
		}
	}
	return false
}

func reference(key string) bool {
	return strings.HasSuffix(strings.ToLower(strings.ReplaceAll(key, "-", "_")), "_ref")
}

func secretValue(value string) bool {
	for _, mark := range secretPrefix {
		if strings.HasPrefix(value, mark) {
			return true
		}
	}
	return strings.Contains(value, "-----BEGIN")
}

func checkSettings(profile Profile, raw map[string]any) (map[string]string, error) {
	out := make(map[string]string, len(raw))
	for key, value := range raw {
		text, isText := value.(string)
		if reference(key) {
			if !isText || !waf.SecretRef(text) {
				return nil, detailed("SECRET_NOT_ALLOWED", secretDetail)
			}
			continue
		}
		if secretLike(key) || isText && secretValue(text) {
			return nil, detailed("SECRET_NOT_ALLOWED", secretDetail)
		}
	}
	if raw == nil {
		return nil, detailed("CONNECTOR_INVALID", "settings are required")
	}
	if len(raw) > maxSettings {
		return nil, detailed("CONNECTOR_INVALID", "too many connector settings")
	}
	if !profile.Custom {
		if len(raw) != len(profile.Config) {
			return nil, detailed("CONNECTOR_INVALID", settingsDetail)
		}
		for _, key := range profile.Config {
			if _, present := raw[key]; !present {
				return nil, detailed("CONNECTOR_INVALID", settingsDetail)
			}
		}
	}
	for key, value := range raw {
		text, isText := value.(string)
		if !settingShape.MatchString(key) {
			return nil, detailed("CONNECTOR_INVALID", "setting keys must consist of lowercase letters, digits and underscores")
		}
		if !isText || len(text) == 0 || len(text) > maxSettingLength || strings.ContainsAny(text, "\r\n\x00") {
			return nil, detailed("CONNECTOR_INVALID", settingValueDetail)
		}
		out[key] = text
	}
	return out, nil
}

func scanTemplate(value any, depth int) error {
	if depth > maxTemplateDepth {
		return detailed("CONNECTOR_INVALID", "template is nested too deeply")
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			text, isText := item.(string)
			switch {
			case reference(key):
				if !isText || !waf.SecretRef(text) {
					return detailed("SECRET_NOT_ALLOWED", secretDetail)
				}
				continue
			case secretLike(key):
				if !isText || !placeholder.MatchString(text) {
					return detailed("SECRET_NOT_ALLOWED", secretDetail)
				}
				continue
			case isText && secretValue(text):
				return detailed("SECRET_NOT_ALLOWED", secretDetail)
			}
			if err := scanTemplate(item, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range typed {
			if err := scanTemplate(item, depth+1); err != nil {
				return err
			}
		}
	case string:
		if secretValue(typed) {
			return detailed("SECRET_NOT_ALLOWED", secretDetail)
		}
	}
	return nil
}

func checkTemplate(profile Profile, raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if !profile.Custom {
		return nil, detailed("CONNECTOR_INVALID", "template is allowed only for custom connector kinds")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, detailed("CONNECTOR_INVALID", "template must be valid JSON")
	}
	object, isObject := decoded.(map[string]any)
	if !isObject {
		return nil, detailed("CONNECTOR_INVALID", "template must be a JSON object")
	}
	if err := scanTemplate(object, 0); err != nil {
		return nil, err
	}
	compact, err := json.Marshal(object)
	if err != nil || len(compact) > maxTemplateSize {
		return nil, detailed("CONNECTOR_INVALID", "template may be at most 16 KiB")
	}
	if profile.Custom && (profile.ID == "custom_rest" || profile.ID == "custom_webhook") {
		if design, loadErr := custom.Load(profile.ID, compact); loadErr != nil {
			return nil, detailed("CONNECTOR_INVALID", loadErr.Error())
		} else {
			recompact, _ := design.Compact()
			return recompact, nil
		}
	}
	return compact, nil
}

type automation struct {
	Enabled         bool     `json:"enabled"`
	Severity        string   `json:"severity"`
	WindowSeconds   int      `json:"window_seconds"`
	Threshold       int      `json:"threshold"`
	DistinctSignals int      `json:"distinct_signals"`
	TTLSeconds      int      `json:"ttl_seconds"`
	MaxNewPerMinute int      `json:"max_new_per_minute"`
	Exceptions      []string `json:"exceptions"`
}

type automationInput struct {
	Enabled         *bool    `json:"enabled"`
	Severity        *string  `json:"severity"`
	WindowSeconds   *int     `json:"window_seconds"`
	Threshold       *int     `json:"threshold"`
	DistinctSignals *int     `json:"distinct_signals"`
	TTLSeconds      *int     `json:"ttl_seconds"`
	MaxNewPerMinute *int     `json:"max_new_per_minute"`
	Exceptions      []string `json:"exceptions"`
}

func defaultAutomation() automation {
	return automation{Severity: "HIGH", WindowSeconds: floorWindow, Threshold: floorThreshold, DistinctSignals: floorDistinct, TTLSeconds: floorTTL, MaxNewPerMinute: defaultNewPerMin, Exceptions: []string{}}
}

func pick(value *int, fallback int) int {
	if value == nil {
		return fallback
	}
	return *value
}

func checkAutomation(actor *core.Actor, in *automationInput) (automation, error) {
	out := defaultAutomation()
	if in == nil {
		return out, nil
	}
	if in.Enabled != nil {
		out.Enabled = *in.Enabled
	}
	if in.Severity != nil {
		out.Severity = *in.Severity
	}
	out.WindowSeconds, out.Threshold, out.DistinctSignals = pick(in.WindowSeconds, out.WindowSeconds), pick(in.Threshold, out.Threshold), pick(in.DistinctSignals, out.DistinctSignals)
	out.TTLSeconds, out.MaxNewPerMinute = pick(in.TTLSeconds, out.TTLSeconds), pick(in.MaxNewPerMinute, out.MaxNewPerMinute)
	rank, known := severities[out.Severity]
	if !known {
		return out, detailed("AUTOMATION_INVALID", "severity must be HIGH or CRITICAL")
	}
	elevated := actor.Role == core.RoleOwner || actor.Role == core.RoleAdmin
	switch {
	case rank < severities["HIGH"]:
		return out, detailed("AUTOMATION_BELOW_FLOOR", "automation cannot run on signals below HIGH severity")
	case out.Threshold < floorThreshold:
		return out, detailed("AUTOMATION_BELOW_FLOOR", "threshold must be at least 5 verified signals")
	case out.WindowSeconds > floorWindow:
		return out, detailed("AUTOMATION_BELOW_FLOOR", "window may be at most 120 seconds")
	case out.DistinctSignals < floorDistinct:
		return out, detailed("AUTOMATION_BELOW_FLOOR", "at least one distinct signal is required")
	case out.TTLSeconds > maxAutomationTTL || out.TTLSeconds < minAutomationTTL:
		return out, detailed("AUTOMATION_INVALID", "restriction duration must be between 60 and 3600 seconds")
	case out.TTLSeconds > floorTTL && !elevated:
		return out, detailed("AUTOMATION_BELOW_FLOOR", "only an owner or admin may set a restriction duration above 600 seconds")
	case out.WindowSeconds < minWindow:
		return out, detailed("AUTOMATION_INVALID", "window must be at least 10 seconds")
	case out.Threshold > maxThreshold || out.DistinctSignals > maxDistinct || out.DistinctSignals > out.Threshold:
		return out, detailed("AUTOMATION_INVALID", "threshold or distinct signal count is out of range")
	case out.MaxNewPerMinute < 1 || out.MaxNewPerMinute > maxNewPerMin:
		return out, detailed("AUTOMATION_INVALID", "new restrictions per minute must be between 1 and 60")
	case len(in.Exceptions) > maxExceptions:
		return out, detailed("AUTOMATION_INVALID", "at most 100 exception networks are allowed")
	}
	seen := map[string]bool{}
	for _, item := range in.Exceptions {
		prefix, err := netip.ParsePrefix(item)
		if err != nil || prefix.Masked() != prefix || prefix.String() != item || prefix.Addr().Is4In6() || seen[item] {
			return out, detailed("AUTOMATION_INVALID", "exceptions must be network prefixes in canonical form")
		}
		seen[item] = true
		out.Exceptions = append(out.Exceptions, item)
	}
	sort.Strings(out.Exceptions)
	return out, nil
}

func routable(text string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.String() != text {
		return addr, false
	}
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return addr, false
	}
	for _, block := range reserved {
		if block.Contains(addr) {
			return addr, false
		}
	}
	return addr, true
}
