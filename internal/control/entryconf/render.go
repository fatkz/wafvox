package entryconf

import (
	"errors"
	"strconv"
	"strings"
)

type Site struct {
	ID       string
	Hostname string
}

var errEncoding = errors.New("value cannot be written into a configuration directive")

func bare(value string) (string, error) {
	if value == "" {
		return "", errEncoding
	}
	for i := range len(value) {
		c := value[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("._:/[]-", rune(c)) {
			return "", errEncoding
		}
	}
	return value, nil
}

func quoted(value string) (string, error) {
	if value == "" {
		return "", errEncoding
	}
	var out strings.Builder
	out.Grow(len(value) + 2)
	out.WriteByte('"')
	for i := range len(value) {
		c := value[i]
		if c < 0x20 || c >= 0x7f || c == '$' || c == '`' || c == '%' {
			return "", errEncoding
		}
		if c == '"' || c == '\\' {
			out.WriteByte('\\')
		}
		out.WriteByte(c)
	}
	out.WriteByte('"')
	return out.String(), nil
}

type writer struct {
	out strings.Builder
	err error
}

func (w *writer) line(parts ...string) {
	w.out.WriteString(strings.Join(parts, ""))
	w.out.WriteByte('\n')
}

func (w *writer) token(value string) string {
	encoded, err := bare(value)
	if err != nil && w.err == nil {
		w.err = err
	}
	return encoded
}

func (w *writer) text(value string) string {
	encoded, err := quoted(value)
	if err != nil && w.err == nil {
		w.err = err
	}
	return encoded
}

func (w *writer) path(item StreamPath) string {
	if !streamPath(item.Path, item.Match) && w.err == nil {
		w.err = errEncoding
	}
	return item.Path
}

func (w *writer) result() (string, error) {
	if w.err != nil {
		return "", w.err
	}
	return w.out.String(), nil
}

func namedPool(site Site, role string) string {
	return "waf_" + role + "_" + strings.ReplaceAll(site.ID, "-", "")[:12]
}

func poolName(site Site) string {
	return namedPool(site, "agents")
}

var nginxForwarded = []string{
	"proxy_set_header Host $host;",
	"proxy_set_header X-Forwarded-For $remote_addr;",
	"proxy_set_header X-Forwarded-Proto $scheme;",
	"proxy_set_header X-Forwarded-Host $host;",
	`proxy_set_header X-Real-IP "";`,
	`proxy_set_header Forwarded "";`,
	`proxy_set_header X-Request-Id "";`,
}

func listener(settings Settings) string {
	number := strconv.Itoa(settings.ListenPort)
	if settings.ListenAddress == "" {
		return number
	}
	if strings.Contains(settings.ListenAddress, ":") {
		return "[" + settings.ListenAddress + "]:" + number
	}
	return settings.ListenAddress + ":" + number
}

func FileName(site Site) string {
	return "entry-" + site.Hostname + ".conf"
}

func Render(kind string, site Site, raw Settings) (string, error) {
	settings, err := Normalize(kind, raw)
	if err != nil {
		return "", err
	}
	if _, ok := HostName(site.Hostname); !ok {
		return "", invalid("hostname")
	}
	if !identifier.MatchString(site.ID) {
		return "", invalid("site")
	}
	if kind == KindApache {
		return renderApache(site, settings)
	}
	return renderNginx(site, settings)
}

func renderNginx(site Site, settings Settings) (string, error) {
	w := &writer{}
	pool := w.token(poolName(site))
	connect := strconv.Itoa(settings.ConnectTimeoutSeconds)
	read := strconv.Itoa(settings.ReadTimeoutSeconds)
	w.line("upstream ", pool, " {")
	w.line("  zone ", pool, " 1m;")
	for _, agent := range settings.Agents {
		w.line("  server ", w.token(agent.Address), " max_fails=1 fail_timeout=3s;")
	}
	w.line("  keepalive 64;")
	w.line("  keepalive_requests 10000;")
	w.line("  keepalive_timeout 60s;")
	w.line("}")
	w.line()
	w.line("server {")
	w.line("  listen ", w.token(listener(settings)), " ssl;")
	w.line("  http2 on;")
	w.line("  server_name ", w.token(site.Hostname), ";")
	w.line()
	w.line("  ssl_certificate ", w.text(settings.CertificateFile), ";")
	w.line("  ssl_certificate_key ", w.text(settings.CertificateKeyFile), ";")
	w.line("  ssl_protocols TLSv1.2 TLSv1.3;")
	w.line("  ssl_session_cache shared:waf_tls:10m;")
	w.line("  ssl_session_timeout 1h;")
	w.line()
	if len(settings.TrustedProxies) > 0 {
		for _, prefix := range settings.TrustedProxies {
			w.line("  set_real_ip_from ", w.token(prefix), ";")
		}
		w.line("  real_ip_header X-Forwarded-For;")
		w.line("  real_ip_recursive on;")
		w.line()
	}
	w.line("  client_max_body_size ", strconv.FormatInt(settings.BodyLimitBytes, 10), ";")
	w.line()
	w.line("  proxy_http_version 1.1;")
	w.line(`  proxy_set_header Connection "";`)
	for _, header := range nginxForwarded {
		w.line("  ", header)
	}
	w.line()
	w.line("  proxy_pass_request_body on;")
	w.line("  proxy_request_buffering on;")
	w.line("  proxy_buffering on;")
	w.line("  proxy_buffer_size 8k;")
	w.line("  proxy_buffers 16 8k;")
	w.line("  proxy_max_temp_file_size 16m;")
	w.line()
	w.line("  proxy_ssl_certificate ", w.text(settings.ClientCertificateFile), ";")
	w.line("  proxy_ssl_certificate_key ", w.text(settings.ClientCertificateKeyFile), ";")
	w.line("  proxy_ssl_trusted_certificate ", w.text(settings.AgentCAFile), ";")
	w.line("  proxy_ssl_verify on;")
	w.line("  proxy_ssl_verify_depth 1;")
	w.line("  proxy_ssl_server_name on;")
	w.line("  proxy_ssl_name ", w.token(settings.AgentServerName), ";")
	w.line("  proxy_ssl_protocols TLSv1.3;")
	w.line("  proxy_ssl_session_reuse on;")
	w.line()
	w.line("  proxy_connect_timeout ", connect, "s;")
	w.line("  proxy_send_timeout ", read, "s;")
	w.line("  proxy_read_timeout ", read, "s;")
	w.line("  proxy_next_upstream error timeout;")
	w.line("  proxy_next_upstream_tries 2;")
	w.line("  proxy_next_upstream_timeout ", strconv.Itoa(2*settings.ConnectTimeoutSeconds+1), "s;")
	w.line()
	w.line("  location / {")
	w.line("    proxy_pass https://", pool, ";")
	w.line("    error_page 502 504 =503 @waf_unavailable;")
	w.line("  }")
	w.line()
	stream := strconv.Itoa(settings.StreamTimeoutSeconds)
	for _, item := range settings.StreamPaths {
		if item.Match == MatchExact {
			w.line("  location = ", w.path(item), " {")
		} else {
			w.line("  location ", w.path(item), " {")
		}
		if item.Kind == StreamWebSocket {
			w.line("    proxy_http_version 1.1;")
			w.line("    proxy_set_header Upgrade $http_upgrade;")
			w.line(`    proxy_set_header Connection "upgrade";`)
			for _, header := range nginxForwarded {
				w.line("    ", header)
			}
			w.line("    proxy_buffering off;")
			w.line("    proxy_read_timeout ", stream, "s;")
			w.line("    proxy_send_timeout ", stream, "s;")
		} else {
			w.line("    proxy_buffering off;")
			w.line("    proxy_cache off;")
			w.line("    proxy_read_timeout ", stream, "s;")
			w.line("    proxy_send_timeout ", stream, "s;")
			w.line("    chunked_transfer_encoding off;")
		}
		w.line("    proxy_pass https://", pool, ";")
		w.line("    error_page 502 504 =503 @waf_unavailable;")
		w.line("  }")
		w.line()
	}
	w.line("  location @waf_unavailable {")
	w.line("    default_type application/json;")
	w.line(`    add_header Cache-Control "no-store" always;`)
	w.line(`    add_header Retry-After "5" always;`)
	w.line(`    return 503 '{"error":"unavailable"}\n';`)
	w.line("  }")
	w.line("}")
	return w.result()
}

func renderApache(site Site, settings Settings) (string, error) {
	w := &writer{}
	pool := w.token(poolName(site))
	connect := strconv.Itoa(settings.ConnectTimeoutSeconds)
	read := strconv.Itoa(settings.ReadTimeoutSeconds)
	body := strconv.FormatInt(settings.BodyLimitBytes, 10)
	bind := "*:" + strconv.Itoa(settings.ListenPort)
	if settings.ListenAddress != "" {
		bind = w.token(listener(settings))
	}
	w.line("<VirtualHost ", bind, ">")
	w.line("  ServerName ", w.token(site.Hostname))
	w.line("  Protocols h2 http/1.1")
	w.line("  SSLEngine on")
	w.line("  SSLCertificateFile ", w.text(settings.CertificateFile))
	w.line("  SSLCertificateKeyFile ", w.text(settings.CertificateKeyFile))
	w.line("  SSLProtocol -all +TLSv1.2 +TLSv1.3")
	w.line()
	if len(settings.TrustedProxies) > 0 {
		w.line("  RemoteIPHeader X-Forwarded-For")
		for _, prefix := range settings.TrustedProxies {
			w.line("  RemoteIPTrustedProxy ", w.token(prefix))
		}
		w.line()
	}
	w.line("  LimitRequestBody ", body)
	w.line("  RequestReadTimeout handshake=10 header=10-20,MinRate=500 body=10,MinRate=500")
	w.line()
	w.line("  SSLProxyEngine On")
	w.line("  SSLProxyProtocol -all +TLSv1.3")
	w.line("  SSLProxyVerify require")
	w.line("  SSLProxyVerifyDepth 1")
	w.line("  SSLProxyCACertificateFile ", w.text(settings.AgentCAFile))
	w.line("  SSLProxyCheckPeerName Off")
	w.line("  SSLProxyCheckPeerCN Off")
	w.line("  SSLProxyCheckPeerExpire On")
	w.line("  SSLProxyMachineCertificateFile ", w.text(settings.ClientCertificateFile))
	w.line()
	w.line("  ProxyRequests Off")
	w.line("  ProxyPreserveHost On")
	w.line("  ProxyVia Off")
	w.line("  ProxyAddHeaders Off")
	w.line("  ProxyTimeout ", read)
	w.line("  ProxyErrorOverride Off")
	w.line("  ProxyBadHeader IsError")
	w.line()
	w.line("  RequestHeader unset Forwarded")
	w.line("  RequestHeader unset X-Real-IP")
	w.line("  RequestHeader unset X-Request-Id")
	w.line("  RequestHeader unset X-Forwarded-Server")
	w.line(`  RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"`)
	w.line(`  RequestHeader set X-Forwarded-Proto "https"`)
	w.line(`  RequestHeader set X-Forwarded-Host "expr=%{SERVER_NAME}"`)
	w.line()
	w.line(`  <Proxy "balancer://`, pool, `">`)
	for _, agent := range settings.Agents {
		w.line(`    BalancerMember "https://`, w.token(agent.Address), `" connectiontimeout=`, connect, " retry=3 timeout=", read, " keepalive=On ttl=60")
	}
	w.line("    ProxySet lbmethod=byrequests maxattempts=1")
	w.line("    Require all granted")
	w.line("  </Proxy>")
	w.line()
	stream := strconv.Itoa(settings.StreamTimeoutSeconds)
	streamPools := map[string]string{}
	for _, role := range []struct{ kind, name, parameter string }{{StreamWebSocket, "sockets", "upgrade=websocket"}, {StreamSSE, "events", "flushpackets=on"}} {
		if !hasStream(settings.StreamPaths, role.kind) {
			continue
		}
		streamPools[role.kind] = w.token(namedPool(site, role.name))
		w.line(`  <Proxy "balancer://`, streamPools[role.kind], `">`)
		for _, agent := range settings.Agents {
			w.line(`    BalancerMember "https://`, w.token(agent.Address), `" connectiontimeout=`, connect, " retry=3 timeout=", stream, " ", role.parameter)
		}
		w.line("    ProxySet lbmethod=byrequests maxattempts=1")
		w.line("    Require all granted")
		w.line("  </Proxy>")
		w.line()
	}
	w.line("  RewriteEngine On")
	w.line(`  RewriteCond expr "%{HTTP:Content-Length} -gt `, body, `"`)
	w.line(`  RewriteRule "^" "-" [R=413,L]`)
	w.line()
	for _, item := range settings.StreamPaths {
		w.line(`  ProxyPass "`, w.path(item), `" "balancer://`, streamPools[item.Kind], w.path(item), `" nocanon`)
	}
	w.line(`  ProxyPass "/" "balancer://`, pool, `/" nocanon`)
	w.line(`  ProxyPassReverse "/" "balancer://`, pool, `/"`)
	w.line()
	w.line(`  ErrorDocument 502 "{\"error\":\"unavailable\"}"`)
	w.line(`  ErrorDocument 503 "{\"error\":\"unavailable\"}"`)
	w.line(`  Header always set Cache-Control "no-store" "expr=%{REQUEST_STATUS} -in {'502','503'}"`)
	w.line(`  Header always set Retry-After "2" "expr=%{REQUEST_STATUS} -in {'502','503'}"`)
	w.line(`  Header always set Content-Type "application/json" "expr=%{REQUEST_STATUS} -in {'502','503'}"`)
	w.line("</VirtualHost>")
	return w.result()
}
