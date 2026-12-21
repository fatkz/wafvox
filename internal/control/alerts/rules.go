package alerts

import (
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/ids"
)

var (
	ruleShape     = regexp.MustCompile(`^rul_[0-9A-HJKMNP-TV-Z]{26}$`)
	alertShape    = regexp.MustCompile(`^alt_[0-9A-HJKMNP-TV-Z]{26}$`)
	endpointShape = regexp.MustCompile(`^whk_[0-9A-HJKMNP-TV-Z]{26}$`)
	deliveryShape = regexp.MustCompile(`^dlv_[0-9A-HJKMNP-TV-Z]{26}$`)
	keyShape      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/\-]{0,159}$`)
	nameShape     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	codeShape     = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)
)

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func defaultRule(spec KindSpec, now time.Time) Rule {
	thresholds := map[string]float64{}
	for _, bound := range spec.Bounds {
		thresholds[bound.Name] = bound.Default
	}
	return Rule{
		ID: ids.NewAt("rul_", now), Kind: spec.Kind, Enabled: true, Severity: spec.Severity, Thresholds: thresholds,
		CooldownSeconds: spec.CooldownSeconds, ResolveAfter: spec.ResolveAfter, Channels: append([]string(nil), channels...),
		Default: true, Revision: 1, CreatedAt: now, UpdatedAt: now,
	}
}

func DefaultRules(now time.Time) []Rule {
	out := make([]Rule, 0, len(kindSpecs)+1)
	for _, spec := range kindSpecs {
		out = append(out, defaultRule(spec, now))
		if spec.Kind == KindSpendCap {
			full := defaultRule(spec, now)
			full.Severity, full.Thresholds["percent"] = SeverityCritical, 100
			out = append(out, full)
		}
	}
	return out
}

func checkThresholds(spec KindSpec, current, given map[string]float64) (map[string]float64, error) {
	out := map[string]float64{}
	for _, bound := range spec.Bounds {
		out[bound.Name] = bound.Default
		if value, held := current[bound.Name]; held {
			out[bound.Name] = value
		}
	}
	for name, value := range given {
		var bound *Bound
		for index := range spec.Bounds {
			if spec.Bounds[index].Name == name {
				bound = &spec.Bounds[index]
			}
		}
		switch {
		case bound == nil:
			return nil, invalid("THRESHOLD_UNKNOWN")
		case math.IsNaN(value) || math.IsInf(value, 0) || value != math.Trunc(value):
			return nil, invalid("THRESHOLD_INVALID")
		case value < bound.Min || value > bound.Max:
			return nil, invalid("THRESHOLD_OUT_OF_RANGE")
		}
		out[name] = value
	}
	return out, nil
}

func checkChannels(given []string) ([]string, error) {
	if len(given) == 0 || len(given) > len(channels) {
		return nil, invalid("CHANNELS_INVALID")
	}
	chosen := map[string]bool{}
	for _, name := range given {
		if !contains(channels, name) || chosen[name] {
			return nil, invalid("CHANNELS_INVALID")
		}
		chosen[name] = true
	}
	out := []string{}
	for _, name := range channels {
		if chosen[name] {
			out = append(out, name)
		}
	}
	return out, nil
}

func checkTiming(cooldown, resolveAfter int) error {
	if cooldown < MinCooldownSeconds || cooldown > MaxCooldownSeconds {
		return invalid("COOLDOWN_INVALID")
	}
	if resolveAfter < MinResolveAfter || resolveAfter > MaxResolveAfter {
		return invalid("RESOLVE_AFTER_INVALID")
	}
	return nil
}

func matches(rule Rule, spec KindSpec, finding Finding) bool {
	for _, bound := range spec.Bounds {
		limit, set := rule.Thresholds[bound.Name]
		value, measured := finding.Numbers[bound.Number]
		if !set || !measured {
			continue
		}
		if bound.AtLeast && value < limit || !bound.AtLeast && value > limit {
			return false
		}
	}
	return true
}

func primary(rule Rule) float64 {
	spec, _ := specOf(rule.Kind)
	if len(spec.Bounds) == 0 {
		return 0
	}
	return rule.Thresholds[spec.Bounds[0].Name]
}

func addressLike(text string) bool {
	if _, err := netip.ParsePrefix(text); err == nil {
		return true
	}
	for _, piece := range strings.Split(text, "/") {
		if addressSpan(piece) {
			return true
		}
	}
	return false
}

func addressSpan(text string) bool {
	if _, err := netip.ParseAddr(text); err == nil {
		return true
	}
	parts := strings.Split(text, ":")
	if len(parts) == 1 {
		return false
	}
	for from := range parts {
		for to := from; to < len(parts); to++ {
			span := strings.Join(parts[from:to+1], ":")
			if !strings.ContainsAny(span, ".:") {
				continue
			}
			if _, err := netip.ParseAddr(span); err == nil {
				return true
			}
		}
	}
	return false
}

func checkFinding(in Finding, declared []string) (Finding, bool) {
	if _, known := specOf(in.Kind); !known || !contains(declared, in.Kind) {
		return in, false
	}
	if !keyShape.MatchString(in.Key) || addressLike(in.Key) {
		return in, false
	}
	if in.SiteID != "" && !core.UUID.MatchString(in.SiteID) || in.AgentID != "" && !core.UUID.MatchString(in.AgentID) {
		return in, false
	}
	if len(in.Numbers) > MaxNumbers || len(in.Codes) > MaxCodes {
		return in, false
	}
	out := in
	out.Numbers, out.Codes = map[string]float64{}, map[string]string{}
	for name, value := range in.Numbers {
		if !nameShape.MatchString(name) || math.IsNaN(value) || math.IsInf(value, 0) {
			return in, false
		}
		out.Numbers[name] = value
	}
	for name, value := range in.Codes {
		if !nameShape.MatchString(name) || !codeShape.MatchString(value) || addressLike(value) {
			return in, false
		}
		out.Codes[name] = value
	}
	return out, true
}

func sortedKeys[V any](items map[string]V) []string {
	out := make([]string, 0, len(items))
	for key := range items {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func cloneNumbers(in map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(in))
	for name, value := range in {
		out[name] = value
	}
	return out
}

func cloneCodes(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for name, value := range in {
		out[name] = value
	}
	return out
}

func cloneRule(in Rule) Rule {
	out := in
	out.Thresholds = cloneNumbers(in.Thresholds)
	out.Channels = append([]string(nil), in.Channels...)
	return out
}

func cloneAlert(in Alert) Alert {
	out := in
	out.Numbers, out.Codes = cloneNumbers(in.Numbers), cloneCodes(in.Codes)
	return out
}

func cloneEndpoint(in Endpoint) Endpoint {
	out := in
	out.Sealed = append([]byte(nil), in.Sealed...)
	out.SealedURL = append([]byte(nil), in.SealedURL...)
	out.URLDigest = append([]byte(nil), in.URLDigest...)
	return out
}
