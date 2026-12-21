package entryconf

import (
	"slices"
	"strings"

	"wafcore/internal/policy"
)

const (
	StreamWebSocket = policy.StreamWebSocket
	StreamSSE       = policy.StreamSSE

	MatchExact  = "exact"
	MatchPrefix = "prefix"

	MaxStreamPaths       = 32
	MaxStreamPathLength  = 128
	MinStreamTimeout     = 10
	MaxStreamTimeout     = 86400
	DefaultStreamTimeout = 3600

	ApacheUpgradeVersion = "2.4.47"
	ApacheTLSLibrary     = "OpenSSL 1.1.1"
)

var ApacheStreamModules = []string{"mod_proxy", "mod_proxy_http", "mod_proxy_balancer", "mod_lbmethod_byrequests"}

type StreamPath struct {
	Path  string `json:"path"`
	Kind  string `json:"kind"`
	Match string `json:"match"`
}

func streamPath(value, match string) bool {
	if len(value) < 2 || len(value) > MaxStreamPathLength || value[0] != '/' {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' && c != '~' && c != '/' {
			return false
		}
	}
	parts := strings.Split(value[1:], "/")
	for index, part := range parts {
		if part == "." || part == ".." || (part == "" && index < len(parts)-1) {
			return false
		}
	}
	switch match {
	case MatchExact:
		return true
	case MatchPrefix:
		return value[len(value)-1] == '/'
	}
	return false
}

func normalizeStreams(in []StreamPath) ([]StreamPath, bool) {
	if len(in) > MaxStreamPaths {
		return nil, false
	}
	out := make([]StreamPath, 0, len(in))
	for _, item := range in {
		if (item.Kind != StreamWebSocket && item.Kind != StreamSSE) || !streamPath(item.Path, item.Match) {
			return nil, false
		}
		if slices.ContainsFunc(out, func(seen StreamPath) bool { return seen.Path == item.Path }) {
			return nil, false
		}
		out = append(out, StreamPath{Path: item.Path, Kind: item.Kind, Match: item.Match})
	}
	return out, true
}

func hasStream(paths []StreamPath, kind string) bool {
	return slices.ContainsFunc(paths, func(item StreamPath) bool { return item.Kind == kind })
}

func streamRoutes(routes []policy.Route) []policy.Route {
	out := []policy.Route{}
	for _, route := range routes {
		if route.Stream != StreamWebSocket && route.Stream != StreamSSE {
			continue
		}
		if !slices.ContainsFunc(out, func(seen policy.Route) bool { return seen.Path == route.Path && seen.Stream == route.Stream }) {
			out = append(out, route)
		}
	}
	return out
}

func StreamDefaults(routes []policy.Route) ([]StreamPath, []string) {
	paths, left := []StreamPath{}, []string{}
	for _, route := range streamRoutes(routes) {
		item := StreamPath{Path: route.Path, Kind: route.Stream, Match: MatchExact}
		if cut := strings.IndexByte(route.Path, '{'); cut >= 0 {
			item.Path, item.Match = route.Path[:cut], MatchPrefix
		}
		if slices.ContainsFunc(paths, func(seen StreamPath) bool { return seen.Path == item.Path }) {
			continue
		}
		if !streamPath(item.Path, item.Match) || len(paths) == MaxStreamPaths {
			if !slices.Contains(left, route.Path) && len(left) < MaxStreamPaths {
				left = append(left, route.Path)
			}
			continue
		}
		paths = append(paths, item)
	}
	return paths, left
}

func StreamCoverage(settings Settings, routes []policy.Route) (Check, bool) {
	declared := streamRoutes(routes)
	if len(declared) == 0 {
		return Check{}, false
	}
	out := Check{ID: "stream_routes", State: StatePass, Total: len(declared)}
	for _, route := range declared {
		covered := slices.ContainsFunc(settings.StreamPaths, func(item StreamPath) bool {
			if item.Kind != route.Stream {
				return false
			}
			if item.Match == MatchPrefix {
				return strings.HasPrefix(route.Path, item.Path)
			}
			return item.Match == MatchExact && item.Path == route.Path
		})
		if covered {
			out.Count++
			continue
		}
		out.State = StateManual
		if len(out.Items) < MaxStreamPaths && !slices.Contains(out.Items, route.Path) {
			out.Items = append(out.Items, route.Path)
		}
	}
	return out, true
}

func streamChecks(kind string, settings Settings) []Check {
	if kind != KindApache || len(settings.StreamPaths) == 0 {
		return nil
	}
	out := []Check{{ID: "stream_modules", State: StateManual, Command: "httpd -M", Items: ApacheStreamModules}}
	if hasStream(settings.StreamPaths, StreamWebSocket) {
		out = append(out, Check{ID: "stream_version", State: StateManual, Command: "httpd -v", Items: []string{ApacheUpgradeVersion}})
	}
	return out
}

func StreamRollback(steps []Step, settings Settings) []Step {
	if len(settings.StreamPaths) == 0 {
		return steps
	}
	return append(slices.Clone(steps), Step{ID: "streams"})
}
