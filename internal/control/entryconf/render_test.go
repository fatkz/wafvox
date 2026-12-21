package entryconf

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	sampleSite   = "33333333-3333-4333-8333-333333333333"
	sampleAgent  = "44444444-4444-4444-8444-444444444441"
	sampleAgent2 = "44444444-4444-4444-8444-444444444442"
)

func sampleSettings(kind string) Settings {
	out := Settings{
		ListenPort:            8443,
		Agents:                []AgentAddress{{AgentID: sampleAgent, Address: "agent:8444"}, {AgentID: sampleAgent2, Address: "10.20.0.12:8444"}},
		CertificateFile:       "/run/secrets/waf/front/tls.crt",
		CertificateKeyFile:    "/run/secrets/waf/front/tls.key",
		AgentCAFile:           "/run/secrets/waf/upstream/ca.crt",
		ClientCertificateFile: "/run/secrets/waf/upstream/client.pem",
		BodyLimitBytes:        1 << 20,
		ConnectTimeoutSeconds: 1,
		ReadTimeoutSeconds:    30,
		TrustedProxies:        []string{"172.31.250.0/24"},
	}
	if kind == KindNginx {
		out.AgentServerName = "agent"
		out.ClientCertificateFile = "/run/secrets/waf/upstream/tls.crt"
		out.ClientCertificateKeyFile = "/run/secrets/waf/upstream/tls.key"
	}
	return out
}

func sampleDraft(t *testing.T, kind string, change func(*Settings)) string {
	t.Helper()
	settings := sampleSettings(kind)
	if change != nil {
		change(&settings)
	}
	text, err := Render(kind, Site{ID: sampleSite, Hostname: "shop.example.com"}, settings)
	if err != nil {
		t.Fatalf("draft for %s was refused: %v", kind, err)
	}
	return text
}

func draftLines(text string) []string {
	out := []string{}
	for _, line := range strings.Split(text, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func count(lines []string, prefix string) int {
	total := 0
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			total++
		}
	}
	return total
}

func TestNginxDraftKeepsTheSafetyPropertiesOfTheStockEntry(t *testing.T) {
	lines := draftLines(sampleDraft(t, KindNginx, nil))
	for _, want := range []string{
		"upstream waf_agents_333333333333 {",
		"server agent:8444 max_fails=1 fail_timeout=3s;",
		"server 10.20.0.12:8444 max_fails=1 fail_timeout=3s;",
		"listen 8443 ssl;",
		"server_name shop.example.com;",
		`ssl_certificate "/run/secrets/waf/front/tls.crt";`,
		`ssl_certificate_key "/run/secrets/waf/front/tls.key";`,
		"set_real_ip_from 172.31.250.0/24;",
		"client_max_body_size 1048576;",
		"proxy_set_header X-Forwarded-For $remote_addr;",
		"proxy_set_header X-Forwarded-Proto $scheme;",
		"proxy_set_header X-Forwarded-Host $host;",
		`proxy_set_header X-Real-IP "";`,
		`proxy_set_header Forwarded "";`,
		`proxy_set_header X-Request-Id "";`,
		`proxy_ssl_certificate "/run/secrets/waf/upstream/tls.crt";`,
		`proxy_ssl_certificate_key "/run/secrets/waf/upstream/tls.key";`,
		`proxy_ssl_trusted_certificate "/run/secrets/waf/upstream/ca.crt";`,
		"proxy_ssl_verify on;",
		"proxy_ssl_name agent;",
		"proxy_connect_timeout 1s;",
		"proxy_read_timeout 30s;",
		"proxy_next_upstream_timeout 3s;",
		"proxy_pass https://waf_agents_333333333333;",
		"error_page 502 504 =503 @waf_unavailable;",
		`return 503 '{"error":"unavailable"}\n';`,
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("draft lacks the line %q", want)
		}
	}
	if got := count(lines, "proxy_pass "); got != 1 {
		t.Fatalf("draft must forward to the agent pool only, proxy_pass lines: %d", got)
	}
	if got := count(lines, "server "); got != 3 {
		t.Fatalf("draft must hold one server block and one upstream member per agent, saw %d", got)
	}
	if got := count(lines, "location "); got != 2 {
		t.Fatalf("draft must hold the catch-all location and the unavailable answer only, saw %d", got)
	}
	for _, line := range lines {
		if strings.Contains(line, "$http_") || strings.Contains(line, "$proxy_add_x_forwarded_for") {
			t.Fatalf("draft forwards a header chosen by the client: %q", line)
		}
		if !strings.HasSuffix(line, ";") && !strings.HasSuffix(line, "{") && line != "}" {
			t.Fatalf("line does not end a directive or a block: %q", line)
		}
	}
}

func TestApacheDraftKeepsTheSafetyPropertiesOfTheStockEntry(t *testing.T) {
	lines := draftLines(sampleDraft(t, KindApache, nil))
	for _, want := range []string{
		"<VirtualHost *:8443>",
		"ServerName shop.example.com",
		`SSLCertificateFile "/run/secrets/waf/front/tls.crt"`,
		`SSLCertificateKeyFile "/run/secrets/waf/front/tls.key"`,
		"RemoteIPHeader X-Forwarded-For",
		"RemoteIPTrustedProxy 172.31.250.0/24",
		"LimitRequestBody 1048576",
		"SSLProxyVerify require",
		"SSLProxyVerifyDepth 1",
		`SSLProxyCACertificateFile "/run/secrets/waf/upstream/ca.crt"`,
		"SSLProxyCheckPeerName Off",
		"SSLProxyCheckPeerCN Off",
		"SSLProxyCheckPeerExpire On",
		"ProxyPreserveHost On",
		`SSLProxyMachineCertificateFile "/run/secrets/waf/upstream/client.pem"`,
		"ProxyRequests Off",
		"ProxyAddHeaders Off",
		"RequestHeader unset Forwarded",
		"RequestHeader unset X-Real-IP",
		"RequestHeader unset X-Request-Id",
		`RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"`,
		`<Proxy "balancer://waf_agents_333333333333">`,
		`BalancerMember "https://agent:8444" connectiontimeout=1 retry=3 timeout=30 keepalive=On ttl=60`,
		`BalancerMember "https://10.20.0.12:8444" connectiontimeout=1 retry=3 timeout=30 keepalive=On ttl=60`,
		`RewriteCond expr "%{HTTP:Content-Length} -gt 1048576"`,
		`ProxyPass "/" "balancer://waf_agents_333333333333/" nocanon`,
		`ErrorDocument 503 "{\"error\":\"unavailable\"}"`,
		"</VirtualHost>",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("draft lacks the line %q", want)
		}
	}
	if got := count(lines, "ProxyPass "); got != 1 {
		t.Fatalf("draft must forward to the agent pool only, ProxyPass lines: %d", got)
	}
	if got := count(lines, "BalancerMember "); got != 2 {
		t.Fatalf("one balancer member per agent expected, saw %d", got)
	}
	if got := count(lines, "<VirtualHost "); got != 1 {
		t.Fatalf("one virtual host expected, saw %d", got)
	}
}

func TestListenerAndAddressFormsAreWrittenForTheirDirective(t *testing.T) {
	nginx := draftLines(sampleDraft(t, KindNginx, func(s *Settings) {
		s.ListenAddress = "2001:db8::10"
		s.Agents = []AgentAddress{{AgentID: sampleAgent, Address: "[2001:DB8::7]:8444"}}
		s.TrustedProxies = []string{"2001:db8:1::1/48", "192.0.2.7"}
	}))
	for _, want := range []string{"listen [2001:db8::10]:8443 ssl;", "server [2001:db8::7]:8444 max_fails=1 fail_timeout=3s;", "set_real_ip_from 2001:db8:1::/48;", "set_real_ip_from 192.0.2.7/32;"} {
		if !slices.Contains(nginx, want) {
			t.Errorf("nginx draft lacks %q", want)
		}
	}
	apache := draftLines(sampleDraft(t, KindApache, func(s *Settings) {
		s.ListenAddress = "192.0.2.10"
		s.TrustedProxies = nil
	}))
	if !slices.Contains(apache, "<VirtualHost 192.0.2.10:8443>") {
		t.Errorf("apache draft lacks the bound virtual host: %v", apache[0])
	}
	if count(apache, "RemoteIP") != 0 {
		t.Error("apache draft trusts a forwarded address although no proxy is trusted")
	}
	direct := draftLines(sampleDraft(t, KindNginx, func(s *Settings) { s.TrustedProxies = nil }))
	if count(direct, "set_real_ip_from") != 0 || count(direct, "real_ip_header") != 0 {
		t.Error("nginx draft trusts a forwarded address although no proxy is trusted")
	}
}

var hostile = []string{
	"shop.example.com; return 200 ok",
	"shop.example.com;\n  location /open { proxy_pass http://203.0.113.9; }",
	"shop.example.com\nLoadModule cgi_module modules/mod_cgi.so",
	"shop.example.com}\nserver { listen 80",
	"shop.example.com>\n</VirtualHost>\n<VirtualHost *:80",
	"shop.example.com #",
	"shop.example.com\t*",
	"$host",
	"${SERVER_ADMIN}",
	"shop.example.com\\",
	"\"shop.example.com\"",
	"'shop.example.com'",
	"shop.example.com\r",
	"shop.example.com\x00",
	"sh\u00f6p.example.com",
	"*.example.com",
	"~^(.+)$",
	"",
}

func TestHostileHostnamesNeverReachADraft(t *testing.T) {
	for _, kind := range Kinds {
		for _, name := range hostile {
			text, err := Render(kind, Site{ID: sampleSite, Hostname: name}, sampleSettings(kind))
			var field *FieldError
			if !errors.As(err, &field) || field.Field != "hostname" || text != "" {
				t.Errorf("%s: hostname %q was not refused: %v %q", kind, name, err, text)
			}
		}
		if text, err := Render(kind, Site{ID: sampleSite + "\n", Hostname: "shop.example.com"}, sampleSettings(kind)); err == nil || text != "" {
			t.Errorf("%s: a malformed site identifier produced a draft", kind)
		}
	}
}

func TestHostileSettingsNeverReachADraft(t *testing.T) {
	breakers := []string{"; include /etc/passwd", "\n  proxy_pass http://203.0.113.9;", "\"\nLoadModule cgi_module modules/mod_cgi.so", " /etc/shadow", "${HOME}", "$document_root", "#", "}", "{", "'", "`id`", "\\", "%{ENV:x}", "\x00", "\r", "\u00e9"}
	cases := map[string]func(s *Settings, bad string){
		"listen_address":          func(s *Settings, bad string) { s.ListenAddress = "192.0.2.1" + bad },
		"agents":                  func(s *Settings, bad string) { s.Agents[0].Address = "agent:8444" + bad },
		"certificate_file":        func(s *Settings, bad string) { s.CertificateFile += bad },
		"certificate_key_file":    func(s *Settings, bad string) { s.CertificateKeyFile += bad },
		"agent_ca_file":           func(s *Settings, bad string) { s.AgentCAFile += bad },
		"client_certificate_file": func(s *Settings, bad string) { s.ClientCertificateFile += bad },
		"trusted_proxies":         func(s *Settings, bad string) { s.TrustedProxies[0] += bad },
	}
	for _, kind := range Kinds {
		for name, mutate := range cases {
			for _, bad := range breakers {
				settings := sampleSettings(kind)
				mutate(&settings, bad)
				text, err := Render(kind, Site{ID: sampleSite, Hostname: "shop.example.com"}, settings)
				var field *FieldError
				if !errors.As(err, &field) || field.Field != name || text != "" {
					t.Errorf("%s %s with %q was not refused: %v", kind, name, bad, err)
				}
			}
		}
	}
	for _, bad := range breakers {
		settings := sampleSettings(KindNginx)
		settings.AgentServerName += bad
		if text, err := Render(KindNginx, Site{ID: sampleSite, Hostname: "shop.example.com"}, settings); err == nil || text != "" {
			t.Errorf("agent server name with %q was not refused", bad)
		}
		settings = sampleSettings(KindNginx)
		settings.ClientCertificateKeyFile += bad
		if text, err := Render(KindNginx, Site{ID: sampleSite, Hostname: "shop.example.com"}, settings); err == nil || text != "" {
			t.Errorf("client key path with %q was not refused", bad)
		}
	}
}

func TestEncodersRefuseOrNeutraliseWhatTheValidatorWouldMiss(t *testing.T) {
	for _, value := range []string{"", "a;b", "a b", "a\nb", "a{b", "a}b", "a\"b", "a'b", "a$b", "a#b", "a\\b", "a>b", "a*b", "a\tb"} {
		if text, err := bare(value); err == nil {
			t.Errorf("bare token %q was written as %q", value, text)
		}
	}
	for _, value := range []string{"", "/a\nb", "/a\rb", "/a\x00b", "/a$b", "/a${b}", "/a`b", "/a%{b}", "/a\x7fb", "/a\u00e9b"} {
		if text, err := quoted(value); err == nil {
			t.Errorf("quoted value %q was written as %q", value, text)
		}
	}
	for value, want := range map[string]string{
		"/etc/tls.crt":           `"/etc/tls.crt"`,
		`/etc/a"; include "/b`:   `"/etc/a\"; include \"/b"`,
		`/etc/a\`:                `"/etc/a\\"`,
		"/etc/a; b { c } # d 'e": `"/etc/a; b { c } # d 'e"`,
	} {
		text, err := quoted(value)
		if err != nil || text != want {
			t.Errorf("quoted(%q) = %q, %v; want %q", value, text, err, want)
		}
		inner := text[1 : len(text)-1]
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' {
				i++
				continue
			}
			if inner[i] == '"' {
				t.Errorf("quoted(%q) leaves an unescaped quote: %q", value, text)
			}
		}
	}
	w := &writer{}
	w.line("server_name ", w.token("a; b"), ";")
	if text, err := w.result(); err == nil || text != "" {
		t.Fatalf("writer returned a draft after an encoding failure: %q", text)
	}
}

func TestDraftShapeDependsOnlyOnTheNumberOfAgentsAndProxies(t *testing.T) {
	for _, kind := range Kinds {
		base := len(draftLines(sampleDraft(t, kind, nil)))
		other := len(draftLines(sampleDraft(t, kind, func(s *Settings) {
			s.ListenAddress = "192.0.2.44"
			s.ListenPort = 443
			s.Agents = []AgentAddress{{AgentID: sampleAgent2, Address: "edge-a.internal.example:9000"}, {AgentID: sampleAgent, Address: "[2001:db8::9]:9000"}}
			s.CertificateFile = "/srv/tls/site_1/full-chain.pem"
			s.CertificateKeyFile = "/srv/tls/site_1/key.pem"
			s.AgentCAFile = "/srv/tls/agents/ca.pem"
			s.BodyLimitBytes = 64 << 20
			s.ConnectTimeoutSeconds = 5
			s.ReadTimeoutSeconds = 120
			s.TrustedProxies = []string{"10.0.0.0/8"}
		})))
		if base != other {
			t.Errorf("%s: other values changed the number of directives: %d and %d", kind, base, other)
		}
		grown := len(draftLines(sampleDraft(t, kind, func(s *Settings) {
			s.Agents = append(s.Agents, AgentAddress{AgentID: "44444444-4444-4444-8444-444444444443", Address: "agent3:8444"})
			s.TrustedProxies = append(s.TrustedProxies, "198.51.100.0/24")
		})))
		if grown != base+2 {
			t.Errorf("%s: one more agent and one more proxy must add exactly two lines, saw %d", kind, grown-base)
		}
	}
}

var (
	nginxDirective  = regexp.MustCompile(`^([a-z_0-9]+)[ ;]`)
	apacheDirective = regexp.MustCompile(`^<?/?([A-Za-z0-9]+)`)
)

func directiveNames(t *testing.T, pattern *regexp.Regexp, text string) []string {
	t.Helper()
	out := []string{}
	for _, line := range draftLines(text) {
		if match := pattern.FindStringSubmatch(line); match != nil && !slices.Contains(out, match[1]) {
			out = append(out, match[1])
		}
	}
	return out
}

func stockFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile("../../../" + path)
	if err != nil {
		t.Fatalf("stock configuration could not be read: %v", err)
	}
	return string(data)
}

func TestDraftsUseOnlyDirectivesOfTheStockEntries(t *testing.T) {
	stock := directiveNames(t, nginxDirective, stockFile(t, "deploy/nginx/conf.d/waf.conf")+stockFile(t, "deploy/nginx/nginx.conf"))
	for _, name := range directiveNames(t, nginxDirective, sampleDraft(t, KindNginx, nil)) {
		if !slices.Contains(stock, name) {
			t.Errorf("nginx draft uses %q, which the pinned entry does not use", name)
		}
	}
	stock = directiveNames(t, apacheDirective, stockFile(t, "deploy/apache/httpd.conf"))
	for _, name := range directiveNames(t, apacheDirective, sampleDraft(t, KindApache, nil)) {
		if !slices.Contains(stock, name) {
			t.Errorf("apache draft uses %q, which the pinned entry does not use", name)
		}
	}
}

func outsideLocations(lines []string) []string {
	out := []string{}
	inside := false
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "location ") || strings.HasPrefix(line, "<Location"):
			inside = true
		case inside && (line == "}" || strings.HasPrefix(line, "</Location")):
			inside = false
		case !inside:
			out = append(out, line)
		}
	}
	return out
}

func TestStockIdentityHeaderRulesAreAllPresentInTheDrafts(t *testing.T) {
	nginx := draftLines(sampleDraft(t, KindNginx, nil))
	seen := 0
	for _, line := range outsideLocations(draftLines(stockFile(t, "deploy/nginx/conf.d/waf.conf"))) {
		if strings.HasPrefix(line, "proxy_set_header ") {
			seen++
			if !slices.Contains(nginx, line) {
				t.Errorf("nginx draft dropped the stock rule %q", line)
			}
		}
	}
	apache := draftLines(sampleDraft(t, KindApache, nil))
	for _, line := range outsideLocations(draftLines(stockFile(t, "deploy/apache/httpd.conf"))) {
		if strings.HasPrefix(line, "RequestHeader ") {
			seen++
			if !slices.Contains(apache, line) {
				t.Errorf("apache draft dropped the stock rule %q", line)
			}
		}
	}
	if seen < 10 {
		t.Fatalf("too few stock identity rules were compared: %d", seen)
	}
	for _, line := range append(nginx, apache...) {
		if strings.Contains(line, "Upgrade") || strings.Contains(line, "upgrade") {
			t.Errorf("a draft opens a protocol upgrade although no stream route was declared: %q", line)
		}
	}
}

func TestNginxZoneIsLargeEnoughForServersWithLargeMemoryPages(t *testing.T) {
	draft := sampleDraft(t, KindNginx, nil)
	found := regexp.MustCompile(`(?m)^  zone \S+ (\d+)([km]);$`).FindStringSubmatch(draft)
	if found == nil {
		t.Fatalf("the draft declares no shared zone for the agent pool:\n%s", draft)
	}
	size, err := strconv.Atoi(found[1])
	if err != nil {
		t.Fatal(err)
	}
	if found[2] == "m" {
		size *= 1024
	}
	const pages, largestPageKiB = 8, 64
	if size < pages*largestPageKiB {
		t.Fatalf("the zone holds %d KiB; NGINX needs %d memory pages and refuses to start on a server with %d KiB pages", size, pages, largestPageKiB)
	}
}
