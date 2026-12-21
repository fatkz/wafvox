package entryconf

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"wafcore/internal/policy"
)

func sampleStreams() []StreamPath {
	return []StreamPath{
		{Path: "/ws/", Kind: StreamWebSocket, Match: MatchPrefix},
		{Path: "/events", Kind: StreamSSE, Match: MatchExact},
	}
}

func withStreams(s *Settings) {
	s.StreamPaths = sampleStreams()
	s.StreamTimeoutSeconds = 1800
}

func block(t *testing.T, draft, opening string) []string {
	t.Helper()
	lines := strings.Split(draft, "\n")
	start := slices.Index(lines, opening)
	if start < 0 {
		t.Fatalf("the draft has no line %q:\n%s", opening, draft)
	}
	out := []string{}
	for _, line := range lines[start+1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "}" || strings.HasPrefix(trimmed, "</") {
			return out
		}
		out = append(out, trimmed)
	}
	t.Fatalf("the block %q is not closed", opening)
	return nil
}

func TestNormalizeAcceptsStreamPathsAndFillsTheStreamTimeout(t *testing.T) {
	in := sampleSettings(KindNginx)
	out, err := Normalize(KindNginx, in)
	if err != nil {
		t.Fatalf("settings without stream fields were refused: %v", err)
	}
	if out.StreamPaths == nil || len(out.StreamPaths) != 0 || out.StreamTimeoutSeconds != DefaultStreamTimeout || DefaultStreamTimeout != 3600 {
		t.Fatalf("settings without stream fields must get an empty list and the default timeout: %+v", out)
	}
	in.StreamPaths = []StreamPath{
		{Path: "/ws/", Kind: StreamWebSocket, Match: MatchPrefix},
		{Path: "/socket.io/", Kind: StreamWebSocket, Match: MatchPrefix},
		{Path: "/api/v1/events", Kind: StreamSSE, Match: MatchExact},
		{Path: "/~user/feed_1-a/", Kind: StreamSSE, Match: MatchExact},
	}
	in.StreamTimeoutSeconds = 900
	for _, kind := range Kinds {
		settings := sampleSettings(kind)
		settings.StreamPaths, settings.StreamTimeoutSeconds = in.StreamPaths, in.StreamTimeoutSeconds
		out, err := Normalize(kind, settings)
		if err != nil {
			t.Fatalf("%s: approved stream paths were refused: %v", kind, err)
		}
		if !reflect.DeepEqual(out.StreamPaths, in.StreamPaths) || out.StreamTimeoutSeconds != 900 {
			t.Fatalf("%s: stream settings changed: %+v", kind, out)
		}
		again, err := Normalize(kind, out)
		if err != nil || !reflect.DeepEqual(again, out) {
			t.Fatalf("%s: normal form is not stable: %+v %v", kind, again, err)
		}
	}
	defaults := Defaults(KindNginx, []string{sampleAgent})
	if defaults.StreamPaths == nil || len(defaults.StreamPaths) != 0 || defaults.StreamTimeoutSeconds != 3600 {
		t.Fatalf("defaults must carry an empty list and one hour: %+v", defaults)
	}
}

func TestNormalizeRefusesStreamSettingsOutsideTheApprovedSet(t *testing.T) {
	many := make([]StreamPath, MaxStreamPaths+1)
	for index := range many {
		many[index] = StreamPath{Path: "/s" + strings.Repeat("a", index+1), Kind: StreamSSE, Match: MatchExact}
	}
	one := func(path, kind, match string) func(*Settings) {
		return func(s *Settings) { s.StreamPaths = []StreamPath{{Path: path, Kind: kind, Match: match}} }
	}
	cases := []struct {
		field  string
		mutate func(s *Settings)
	}{
		{"stream_paths", func(s *Settings) { s.StreamPaths = many }},
		{"stream_paths", one("", StreamSSE, MatchExact)},
		{"stream_paths", one("/", StreamSSE, MatchExact)},
		{"stream_paths", one("/", StreamWebSocket, MatchPrefix)},
		{"stream_paths", one("ws/", StreamWebSocket, MatchPrefix)},
		{"stream_paths", one("/ws", StreamWebSocket, MatchPrefix)},
		{"stream_paths", one("/"+strings.Repeat("a", MaxStreamPathLength), StreamSSE, MatchExact)},
		{"stream_paths", one("/a/../b", StreamSSE, MatchExact)},
		{"stream_paths", one("/a/..", StreamSSE, MatchExact)},
		{"stream_paths", one("/a/./b", StreamSSE, MatchExact)},
		{"stream_paths", one("/a//b", StreamSSE, MatchExact)},
		{"stream_paths", one("//", StreamWebSocket, MatchPrefix)},
		{"stream_paths", one("/ws/ {} location /", StreamWebSocket, MatchPrefix)},
		{"stream_paths", one("/ws/;proxy_pass http://203.0.113.9;", StreamWebSocket, MatchPrefix)},
		{"stream_paths", one("/ws/\n  proxy_ssl_verify off", StreamWebSocket, MatchPrefix)},
		{"stream_paths", one("/ws/{room}", StreamWebSocket, MatchExact)},
		{"stream_paths", one("/ev\"ents", StreamSSE, MatchExact)},
		{"stream_paths", one("/ev'ents", StreamSSE, MatchExact)},
		{"stream_paths", one("/ev$ents", StreamSSE, MatchExact)},
		{"stream_paths", one("/ev%2Fents", StreamSSE, MatchExact)},
		{"stream_paths", one("/ev\\ents", StreamSSE, MatchExact)},
		{"stream_paths", one("/ev#ents", StreamSSE, MatchExact)},
		{"stream_paths", one("/ev*", StreamSSE, MatchExact)},
		{"stream_paths", one("/ev?x=1", StreamSSE, MatchExact)},
		{"stream_paths", one("/évents", StreamSSE, MatchExact)},
		{"stream_paths", one("/events", "grpc", MatchExact)},
		{"stream_paths", one("/events", "", MatchExact)},
		{"stream_paths", one("/events", StreamSSE, "regex")},
		{"stream_paths", one("/events", StreamSSE, "")},
		{"stream_paths", func(s *Settings) {
			s.StreamPaths = []StreamPath{{Path: "/events", Kind: StreamSSE, Match: MatchExact}, {Path: "/events", Kind: StreamWebSocket, Match: MatchExact}}
		}},
		{"stream_timeout_seconds", func(s *Settings) { s.StreamTimeoutSeconds = -1 }},
		{"stream_timeout_seconds", func(s *Settings) { s.StreamTimeoutSeconds = MinStreamTimeout - 1 }},
		{"stream_timeout_seconds", func(s *Settings) { s.StreamTimeoutSeconds = MaxStreamTimeout + 1 }},
	}
	for _, kind := range Kinds {
		for index, item := range cases {
			settings := sampleSettings(kind)
			item.mutate(&settings)
			_, err := Normalize(kind, settings)
			var field *FieldError
			if !errors.As(err, &field) || field.Field != item.field {
				t.Errorf("%s case %d: expected %s to be refused, saw %v", kind, index, item.field, err)
			}
			if text, err := Render(kind, Site{ID: sampleSite, Hostname: "shop.example.com"}, settings); err == nil || text != "" {
				t.Errorf("%s case %d: a refused stream setting reached a draft", kind, index)
			}
		}
	}
}

func TestNginxDraftGivesEveryStreamPathItsOwnLocation(t *testing.T) {
	plain := sampleDraft(t, KindNginx, nil)
	draft := sampleDraft(t, KindNginx, withStreams)
	pool := "waf_agents_333333333333"
	socket := block(t, draft, "  location /ws/ {")
	for _, want := range []string{
		"proxy_http_version 1.1;",
		"proxy_set_header Upgrade $http_upgrade;",
		`proxy_set_header Connection "upgrade";`,
		"proxy_buffering off;",
		"proxy_read_timeout 1800s;",
		"proxy_send_timeout 1800s;",
		"proxy_pass https://" + pool + ";",
		"error_page 502 504 =503 @waf_unavailable;",
	} {
		if !slices.Contains(socket, want) {
			t.Errorf("the WebSocket location lacks %q:\n%s", want, strings.Join(socket, "\n"))
		}
	}
	inherited := 0
	for _, line := range draftLines(plain) {
		if strings.HasPrefix(line, "proxy_set_header ") && !strings.HasPrefix(line, "proxy_set_header Connection ") {
			inherited++
			if !slices.Contains(socket, line) {
				t.Errorf("the WebSocket location sets headers but does not repeat %q", line)
			}
		}
	}
	if inherited != 7 || count(socket, "proxy_set_header ") != inherited+2 {
		t.Fatalf("the WebSocket location must repeat %d forwarded headers and add two: %v", inherited, socket)
	}
	events := block(t, draft, "  location = /events {")
	want := []string{"proxy_buffering off;", "proxy_cache off;", "proxy_read_timeout 1800s;", "proxy_send_timeout 1800s;", "chunked_transfer_encoding off;", "proxy_pass https://" + pool + ";", "error_page 502 504 =503 @waf_unavailable;"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("unexpected event stream location:\n%s", strings.Join(events, "\n"))
	}
	main := block(t, draft, "  location / {")
	if !reflect.DeepEqual(main, []string{"proxy_pass https://" + pool + ";", "error_page 502 504 =503 @waf_unavailable;"}) {
		t.Fatalf("the main location changed: %v", main)
	}
	if strings.Count(draft, "  location ") != strings.Count(plain, "  location ")+2 {
		t.Fatalf("two stream paths must add exactly two locations:\n%s", draft)
	}
	if !strings.Contains(draft, "  proxy_read_timeout 30s;\n") || !strings.Contains(draft, "  proxy_buffering on;\n") {
		t.Fatal("the stream timeout or the missing buffering leaked into the settings of all traffic")
	}
	swapped := sampleDraft(t, KindNginx, func(s *Settings) {
		s.StreamPaths = []StreamPath{{Path: "/live/feed/", Kind: StreamSSE, Match: MatchPrefix}, {Path: "/socket.io/", Kind: StreamWebSocket, Match: MatchExact}}
	})
	if len(block(t, swapped, "  location /live/feed/ {")) != 7 || len(block(t, swapped, "  location = /socket.io/ {")) != 15 {
		t.Fatalf("kind and match must be independent of each other:\n%s", swapped)
	}
	if !strings.Contains(swapped, "    proxy_read_timeout 3600s;\n") {
		t.Fatal("a draft without a stream timeout must use one hour")
	}
}

func TestApacheDraftRoutesStreamPathsToPoolsOfTheirOwn(t *testing.T) {
	plain := sampleDraft(t, KindApache, nil)
	draft := sampleDraft(t, KindApache, withStreams)
	sockets := block(t, draft, `  <Proxy "balancer://waf_sockets_333333333333">`)
	wantSockets := []string{
		`BalancerMember "https://agent:8444" connectiontimeout=1 retry=3 timeout=1800 upgrade=websocket`,
		`BalancerMember "https://10.20.0.12:8444" connectiontimeout=1 retry=3 timeout=1800 upgrade=websocket`,
		"ProxySet lbmethod=byrequests maxattempts=1",
		"Require all granted",
	}
	if !reflect.DeepEqual(sockets, wantSockets) {
		t.Fatalf("unexpected WebSocket pool:\n%s", strings.Join(sockets, "\n"))
	}
	events := block(t, draft, `  <Proxy "balancer://waf_events_333333333333">`)
	wantEvents := []string{
		`BalancerMember "https://agent:8444" connectiontimeout=1 retry=3 timeout=1800 flushpackets=on`,
		`BalancerMember "https://10.20.0.12:8444" connectiontimeout=1 retry=3 timeout=1800 flushpackets=on`,
		"ProxySet lbmethod=byrequests maxattempts=1",
		"Require all granted",
	}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("unexpected event stream pool:\n%s", strings.Join(events, "\n"))
	}
	routes := `  ProxyPass "/ws/" "balancer://waf_sockets_333333333333/ws/" nocanon` + "\n" +
		`  ProxyPass "/events" "balancer://waf_events_333333333333/events" nocanon` + "\n" +
		`  ProxyPass "/" "balancer://waf_agents_333333333333/" nocanon` + "\n"
	if !strings.Contains(draft, routes) {
		t.Fatalf("stream paths must be routed before the catch-all:\n%s", draft)
	}
	main := block(t, draft, `  <Proxy "balancer://waf_agents_333333333333">`)
	if !reflect.DeepEqual(main, block(t, plain, `  <Proxy "balancer://waf_agents_333333333333">`)) || strings.Contains(strings.Join(main, "\n"), "upgrade") || !strings.Contains(draft, "  ProxyTimeout 30\n") {
		t.Fatalf("the pool of all other traffic changed: %v", main)
	}
	only := sampleDraft(t, KindApache, func(s *Settings) {
		s.StreamPaths = []StreamPath{{Path: "/events", Kind: StreamSSE, Match: MatchExact}}
	})
	if strings.Contains(only, "upgrade") || strings.Contains(only, "waf_sockets_") || !strings.Contains(only, "timeout=3600 flushpackets=on") {
		t.Fatalf("a draft without a WebSocket path must not open a protocol upgrade:\n%s", only)
	}
}

func TestStreamDraftsUseOnlyDirectivesOfTheStockEntries(t *testing.T) {
	stock := directiveNames(t, nginxDirective, stockFile(t, "deploy/nginx/conf.d/waf.conf")+stockFile(t, "deploy/nginx/nginx.conf"))
	for _, name := range directiveNames(t, nginxDirective, sampleDraft(t, KindNginx, withStreams)) {
		if !slices.Contains(stock, name) {
			t.Errorf("nginx draft uses %q, which the pinned entry does not use", name)
		}
	}
	stock = directiveNames(t, apacheDirective, stockFile(t, "deploy/apache/httpd.conf"))
	for _, name := range directiveNames(t, apacheDirective, sampleDraft(t, KindApache, withStreams)) {
		if !slices.Contains(stock, name) {
			t.Errorf("apache draft uses %q, which the pinned entry does not use", name)
		}
	}
}

func TestStreamPathsAddAFixedNumberOfLines(t *testing.T) {
	for kind, want := range map[string]int{KindNginx: 17 + 9, KindApache: 2*(1+2+2+1) + 2} {
		base := len(draftLines(sampleDraft(t, kind, nil)))
		grown := len(draftLines(sampleDraft(t, kind, withStreams)))
		if grown-base != want {
			t.Errorf("%s: one WebSocket and one event stream path added %d lines, want %d", kind, grown-base, want)
		}
	}
}

func TestStreamDefaultsComeFromRoutesThatDeclareAStream(t *testing.T) {
	routes := []policy.Route{
		{ID: "home", Method: "GET", Path: "/"},
		{ID: "chat", Method: "GET", Path: "/ws/{room}", Stream: policy.StreamWebSocket},
		{ID: "chat-admin", Method: "GET", Path: "/ws/{room}/admin", Stream: policy.StreamWebSocket},
		{ID: "feed", Method: "GET", Path: "/events", Stream: policy.StreamSSE},
		{ID: "feed-post", Method: "POST", Path: "/events", Stream: policy.StreamSSE},
		{ID: "tenant", Method: "GET", Path: "/{tenant}/live", Stream: policy.StreamSSE},
		{ID: "root", Method: "GET", Path: "/", Stream: policy.StreamSSE},
		{ID: "dots", Method: "GET", Path: "/a/../live", Stream: policy.StreamSSE},
		{ID: "long", Method: "GET", Path: "/" + strings.Repeat("a", MaxStreamPathLength), Stream: policy.StreamSSE},
		{ID: "socket", Method: "GET", Path: "/socket.io/~v4", Stream: policy.StreamWebSocket},
		{ID: "plain", Method: "POST", Path: "/checkout"},
	}
	paths, left := StreamDefaults(routes)
	want := []StreamPath{
		{Path: "/ws/", Kind: StreamWebSocket, Match: MatchPrefix},
		{Path: "/events", Kind: StreamSSE, Match: MatchExact},
		{Path: "/socket.io/~v4", Kind: StreamWebSocket, Match: MatchExact},
	}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("unexpected stream defaults: %+v", paths)
	}
	if !reflect.DeepEqual(left, []string{"/{tenant}/live", "/", "/a/../live", "/" + strings.Repeat("a", MaxStreamPathLength)}) {
		t.Fatalf("routes that cannot be written must be named: %q", left)
	}
	settings := sampleSettings(KindNginx)
	settings.StreamPaths = paths
	if _, err := Normalize(KindNginx, settings); err != nil {
		t.Fatalf("defaults were refused by the validator: %v", err)
	}
	if paths, left := StreamDefaults(routes[:1]); paths == nil || len(paths) != 0 || len(left) != 0 {
		t.Fatalf("a policy without stream routes gives an empty list: %+v %q", paths, left)
	}
	crowd := []policy.Route{}
	for index := range MaxStreamPaths + 3 {
		crowd = append(crowd, policy.Route{Path: "/s" + strings.Repeat("a", index+1), Stream: policy.StreamSSE})
	}
	if paths, left := StreamDefaults(crowd); len(paths) != MaxStreamPaths || len(left) != 3 {
		t.Fatalf("defaults must stay within the bound: %d paths, %d left out", len(paths), len(left))
	}
}

func TestApacheChecksNameTheTLSLibraryNextToTheUpgradeVersion(t *testing.T) {
	agents := []Agent{{ID: sampleAgent, Connected: true}, {ID: sampleAgent2, Connected: true}}
	index := func(checks []Check, id string) int {
		return slices.IndexFunc(checks, func(check Check) bool { return check.ID == id })
	}
	plain := Checks(KindApache, true, sampleSettings(KindApache), agents)
	at := index(plain, "tls_library")
	if at < 0 || at != len(plain)-2 {
		t.Fatalf("every apache draft must name the TLS library right before the syntax check: %+v", plain)
	}
	if got := plain[at]; got.State != StateManual || !reflect.DeepEqual(got.Items, []string{"OpenSSL 1.1.1"}) {
		t.Fatalf("the TLS library check must ask for mod_ssl with OpenSSL 1.1.1 or later: %+v", got)
	}
	apache := sampleSettings(KindApache)
	withStreams(&apache)
	streams := Checks(KindApache, true, apache, agents)
	if index(streams, "tls_library") != index(streams, "stream_version")+1 {
		t.Fatalf("the TLS library must stand next to the minimum Apache version: %+v", streams)
	}
	if index(Checks(KindNginx, true, sampleSettings(KindNginx), agents), "tls_library") >= 0 {
		t.Fatal("the nginx draft has no Apache TLS library requirement")
	}
}

func TestStreamChecksNameUncoveredRoutesAndWhatApacheNeeds(t *testing.T) {
	routes := []policy.Route{
		{Path: "/ws/{room}", Stream: policy.StreamWebSocket},
		{Path: "/events", Stream: policy.StreamSSE},
		{Path: "/events", Method: "POST", Stream: policy.StreamSSE},
		{Path: "/{tenant}/live", Stream: policy.StreamSSE},
		{Path: "/checkout"},
	}
	settings := sampleSettings(KindNginx)
	if _, listed := StreamCoverage(settings, routes[4:]); listed {
		t.Fatal("a policy without stream routes needs no coverage check")
	}
	none, listed := StreamCoverage(settings, routes)
	if !listed || none.ID != "stream_routes" || none.State != StateManual || none.Count != 0 || none.Total != 3 || !reflect.DeepEqual(none.Items, []string{"/ws/{room}", "/events", "/{tenant}/live"}) {
		t.Fatalf("a draft without stream paths must name every stream route: %+v", none)
	}
	withStreams(&settings)
	partial, _ := StreamCoverage(settings, routes)
	if partial.State != StateManual || partial.Count != 2 || partial.Total != 3 || !reflect.DeepEqual(partial.Items, []string{"/{tenant}/live"}) {
		t.Fatalf("the route that was left out must be named: %+v", partial)
	}
	settings.StreamPaths[1].Kind = StreamWebSocket
	if wrong, _ := StreamCoverage(settings, routes); wrong.Count != 1 || !slices.Contains(wrong.Items, "/events") {
		t.Fatalf("a path of the other kind does not cover a route: %+v", wrong)
	}
	settings.StreamPaths[1].Kind = StreamSSE
	full, _ := StreamCoverage(settings, routes[:3])
	if full.State != StatePass || full.Count != 2 || full.Total != 2 || len(full.Items) != 0 {
		t.Fatalf("covered routes must pass: %+v", full)
	}

	byID := func(checks []Check) map[string]Check {
		out := map[string]Check{}
		for _, check := range checks {
			out[check.ID] = check
		}
		return out
	}
	agents := []Agent{{ID: sampleAgent, Connected: true}, {ID: sampleAgent2, Connected: true}}
	plain := Checks(KindApache, true, sampleSettings(KindApache), agents)
	apache := sampleSettings(KindApache)
	withStreams(&apache)
	checks := Checks(KindApache, true, apache, agents)
	got := byID(checks)
	if len(checks) != len(plain)+2 || checks[len(checks)-1].ID != "syntax" || got["fields"].State != StatePass {
		t.Fatalf("stream paths add two checks before the syntax check: %+v", checks)
	}
	if got["stream_modules"].State != StateManual || got["stream_modules"].Command != "httpd -M" || !reflect.DeepEqual(got["stream_modules"].Items, []string{"mod_proxy", "mod_proxy_http", "mod_proxy_balancer", "mod_lbmethod_byrequests"}) {
		t.Fatalf("the modules the stream lines need must be named: %+v", got["stream_modules"])
	}
	if got["stream_version"].State != StateManual || got["stream_version"].Command != "httpd -v" || !reflect.DeepEqual(got["stream_version"].Items, []string{"2.4.47"}) {
		t.Fatalf("the minimum version for the upgrade parameter must be named: %+v", got["stream_version"])
	}
	apache.StreamPaths = apache.StreamPaths[1:]
	if sse := byID(Checks(KindApache, true, apache, agents)); sse["stream_modules"].ID == "" || sse["stream_version"].ID != "" {
		t.Fatalf("event streams alone need the modules but no newer version: %+v", sse)
	}
	nginx := sampleSettings(KindNginx)
	withStreams(&nginx)
	if got := Checks(KindNginx, true, nginx, agents); len(got) != len(Checks(KindNginx, true, sampleSettings(KindNginx), agents)) {
		t.Fatalf("nginx stream lines need nothing beyond the base draft: %+v", got)
	}
	steps := Rollback(KindNginx, 3)
	if with := StreamRollback(steps, nginx); len(with) != 4 || with[3].ID != "streams" || with[3].Command != "" {
		t.Fatalf("a draft with stream paths must say what happens to open streams: %+v", with)
	}
	if without := StreamRollback(steps, sampleSettings(KindNginx)); len(without) != 3 {
		t.Fatalf("a draft without stream paths keeps three steps: %+v", without)
	}
}

func TestUnifiedDiffCoversStreamLines(t *testing.T) {
	for _, kind := range Kinds {
		before := sampleDraft(t, kind, nil)
		after := sampleDraft(t, kind, withStreams)
		later := sampleDraft(t, kind, func(s *Settings) {
			withStreams(s)
			s.StreamTimeoutSeconds = 600
			s.StreamPaths = s.StreamPaths[:1]
		})
		for index, pair := range [][2]string{{before, after}, {after, later}, {later, before}} {
			patch := Unified("version 1", "version 2", pair[0], pair[1])
			if patch == "" || applyUnified(t, pair[0], patch) != pair[1] {
				t.Fatalf("%s step %d: the diff does not lead from one version to the next:\n%s", kind, index, patch)
			}
		}
	}
	patch := Unified("version 1", "version 2", sampleDraft(t, KindNginx, nil), sampleDraft(t, KindNginx, withStreams))
	for _, want := range []string{"\n+  location /ws/ {\n", "\n+    proxy_set_header Upgrade $http_upgrade;\n", "\n+  location = /events {\n", "\n+    proxy_cache off;\n"} {
		if !strings.Contains(patch, want) {
			t.Fatalf("the diff lacks %q:\n%s", want, patch)
		}
	}
	if strings.Contains(patch, "\n-") {
		t.Fatalf("adding stream paths must not remove a line:\n%s", patch)
	}
	patch = Unified("version 1", "version 2", sampleDraft(t, KindApache, nil), sampleDraft(t, KindApache, withStreams))
	if !strings.Contains(patch, "\n+  ProxyPass \"/ws/\" \"balancer://waf_sockets_333333333333/ws/\" nocanon\n") || !strings.Contains(patch, "upgrade=websocket\n") || strings.Contains(patch, "\n-") {
		t.Fatalf("unexpected apache diff:\n%s", patch)
	}
}
