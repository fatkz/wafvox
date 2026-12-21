package custom_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"wafcore/internal/waf/custom"
)

const pasted = "sk_live_PASTED_9d2c44"

func exampleBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "custom-waf.json"))
	if err != nil {
		t.Fatalf("sample template could not be read: %v", err)
	}
	return raw
}

func refused(t *testing.T, name string, data []byte, pointer string) {
	t.Helper()
	parsed, err := custom.Parse(data)
	if err == nil || parsed != nil {
		t.Fatalf("%s: invalid template was accepted", name)
	}
	var failure *custom.TemplateError
	if !errors.As(err, &failure) {
		t.Fatalf("%s: a template error was expected: %v", name, err)
	}
	if prefix, ok := strings.CutSuffix(pointer, "*"); ok {
		if !strings.HasPrefix(failure.Pointer, prefix) {
			t.Fatalf("%s: error path must start with %q: %q (%s)", name, prefix, failure.Pointer, failure.Reason)
		}
	} else if failure.Pointer != pointer {
		t.Fatalf("%s: error path %q was expected: %q (%s)", name, pointer, failure.Pointer, failure.Reason)
	}
	if failure.Reason == "" || !strings.Contains(err.Error(), failure.Reason) || !strings.Contains(err.Error(), "template") {
		t.Fatalf("%s: error message is not descriptive: %q", name, err.Error())
	}
	if leaks(err.Error(), pasted, bearerSecret) {
		t.Fatalf("%s: error message leaks the pasted value: %q", name, err.Error())
	}
	if _, err := custom.Import(data); err == nil {
		t.Fatalf("%s: import must apply the same validation", name)
	}
}

type mutation struct {
	name    string
	pointer string
	edit    func(m map[string]any)
}

func set(value any, keys ...string) func(map[string]any) {
	return func(m map[string]any) {
		at(m, keys[:len(keys)-1]...)[keys[len(keys)-1]] = value
	}
}

func unset(keys ...string) func(map[string]any) {
	return func(m map[string]any) {
		delete(at(m, keys[:len(keys)-1]...), keys[len(keys)-1])
	}
}

func deep(levels int) any {
	var value any = "x"
	for range levels {
		value = map[string]any{"a": value}
	}
	return value
}

func wide(count int) any {
	out := map[string]any{}
	for i := range count {
		out["k"+strings.Repeat("a", i%7)+string(rune('a'+i%26))+strings.Repeat("b", i/26)] = i
	}
	return out
}

func TestParseAcceptsTheExampleTemplate(t *testing.T) {
	parsed, err := custom.Parse(exampleBytes(t))
	if err != nil || parsed == nil {
		t.Fatalf("sample template was rejected: %v", err)
	}
	for _, auth := range []map[string]any{
		{"type": "bearer", "secret_ref": "agent://secret/a"},
		{"type": "api_key_header", "header": "X-API-Key", "secret_ref": "agent://secret/a"},
		{"type": "api_key_header", "header": "x-auth-token", "secret_ref": "agent://secret/a"},
		{"type": "mtls", "cert_ref": "agent://secret/cert", "key_ref": "agent://secret/key"},
		{"type": "oauth2_client_credentials", "token_url": "https://idp.example.invalid/oauth/token", "client_id": "wafvox-agent", "client_secret_ref": "agent://secret/a"},
		{"type": "oauth2_client_credentials", "token_url": "https://idp.example.invalid:8443/oauth/token", "client_id": "wafvox-agent", "client_secret_ref": "agent://secret/a", "scope": "waf.write waf.read"},
		{"type": "hmac", "secret_ref": "agent://secret/a", "signature_header": "X-Signature", "timestamp_header": "X-Timestamp"},
		{"type": "hmac", "secret_ref": "agent://secret/a", "signature_header": "X-Signature", "timestamp_header": "X-Timestamp", "key_id": "agent-1", "key_id_header": "X-Key-Id"},
	} {
		m := example(t)
		m["auth"] = auth
		if _, err := custom.Parse(encode(t, m)); err != nil {
			t.Fatalf("valid auth scheme was rejected: %v %v", auth["type"], err)
		}
	}
	rich := example(t)
	body := at(rich, "operations", "ban", "body")
	body["note"] = "constant text"
	body["priority"] = json.Number("5")
	body["ratio"] = json.Number("1.5")
	body["enabled"] = true
	body["nothing"] = nil
	body["meta"] = map[string]any{"op": "{operation_id}", "inner": map[string]any{"when": "{expires_at}"}}
	rich["operations"].(map[string]any)["probe"] = map[string]any{"method": "GET", "path": "/api/v1/ping", "accept": []any{200}}
	at(rich, "operations", "status")["absent_on_404"] = true
	at(rich, "operations", "ban")["method"] = "PUT"
	at(rich, "operations", "unban")["method"] = "POST"
	at(rich, "operations", "unban")["body"] = map[string]any{"id": "{remote_id}", "why": "{reason_code}"}
	rich["base_url"] = "https://waf.example.invalid:8443"
	if _, err := custom.Parse(encode(t, rich)); err != nil {
		t.Fatalf("typed body and probe operation were rejected: %v", err)
	}
}

func TestParseRejectsInjectionAndInvalidTypes(t *testing.T) {
	ban := []string{"operations", "ban"}
	address := []string{"operations", "ban", "body", "address"}
	key := []string{"operations", "ban", "headers", "Idempotency-Key"}
	cases := []mutation{
		{"concatenation prefix", "/operations/ban/body/address", set("ip-{ip}", address...)},
		{"concatenation two variables", "/operations/ban/body/address", set("{ip}{host}", address...)},
		{"concatenation space", "/operations/ban/body/address", set("{ip} ", address...)},
		{"nested brace", "/operations/ban/body/address", set("{{ip}}", address...)},
		{"nested variable", "/operations/ban/body/address", set("{ip{host}}", address...)},
		{"open brace", "/operations/ban/body/address", set("{ip", address...)},
		{"closed brace", "/operations/ban/body/address", set("ip}", address...)},
		{"upper-case variable", "/operations/ban/body/address", set("{IP}", address...)},
		{"unknown variable", "/operations/ban/body/address", set("{client_ip}", address...)},
		{"environment variable", "/operations/ban/body/address", set("{env}", address...)},
		{"expression", "/operations/ban/body/address", set("{ip|upper}", address...)},
		{"field access", "/operations/ban/body/address", set("{ip.version}", address...)},
		{"shell expression", "/operations/ban/body/address", set("$(id){ip}", address...)},
		{"template language", "/operations/ban/body/address", set("{% raw %}", address...)},
		{"record id in ban", "/operations/ban/body/address", set("{remote_id}", address...)},
		{"vault reference in body", "/operations/ban/body/address", set("agent://secret/custom-waf-demo", address...)},
		{"array in body", "/operations/ban/body/address", set([]any{"{ip}"}, address...)},
		{"overlong constant", "/operations/ban/body/note", set(strings.Repeat("a", 257), "operations", "ban", "body", "note")},
		{"constant with control character", "/operations/ban/body/note", set("a\nb", "operations", "ban", "body", "note")},
		{"constant with zero byte", "/operations/ban/body/note", set("a\x00b", "operations", "ban", "body", "note")},
		{"password field in body", "/operations/ban/body/password", set(pasted, "operations", "ban", "body", "password")},
		{"token field in body", "/operations/ban/body/api_token", set(pasted, "operations", "ban", "body", "api_token")},
		{"secret field in body", "/operations/ban/body/meta/client_secret", set(pasted, "operations", "ban", "body", "meta", "client_secret")},
		{"variable in body field name", "/operations/ban/body", set("x", "operations", "ban", "body", "{ip}")},
		{"empty body field name", "/operations/ban/body", set("x", "operations", "ban", "body", "")},
		{"overly deep body", "/operations/ban/body/deep*", set(deep(9), "operations", "ban", "body", "deep")},
		{"overly wide body", "/operations/ban/body*", set(wide(200), "operations", "ban", "body", "wide")},
		{"overly large number", "/operations/ban/body/n", set(json.Number("1"+strings.Repeat("0", 40)), "operations", "ban", "body", "n")},
		{"body is not an object", "/operations/ban/body", set("{ip}", "operations", "ban", "body")},
		{"body missing", "/operations/ban/body", unset("operations", "ban", "body")},
		{"required address variable missing", "/operations/ban/body", unset(address...)},
		{"required scope variable missing", "/operations/ban/body", unset("operations", "ban", "body", "path")},
		{"required expiry variable missing", "/operations/ban/body", unset("operations", "ban", "body", "expires_at")},
		{"status body", "/operations/status/body", set(map[string]any{"a": "{ip}"}, "operations", "status", "body")},
		{"delete body", "/operations/unban/body", set(map[string]any{"a": "{remote_id}"}, "operations", "unban", "body")},

		{"variable in root", "/base_url", set("https://{host}", "base_url")},
		{"path variable in root", "/base_url", set("https://waf.example.invalid/{path}", "base_url")},
		{"path in root", "/base_url", set("https://waf.example.invalid/api", "base_url")},
		{"slash in root", "/base_url", set("https://waf.example.invalid/", "base_url")},
		{"query in root", "/base_url", set("https://waf.example.invalid?x=1", "base_url")},
		{"fragment in root", "/base_url", set("https://waf.example.invalid#x", "base_url")},
		{"user in root", "/base_url", set("https://admin:"+pasted+"@waf.example.invalid", "base_url")},
		{"root http", "/base_url", set("http://waf.example.invalid", "base_url")},
		{"root upper case", "/base_url", set("https://WAF.example.invalid", "base_url")},
		{"root decimal address", "/base_url", set("https://2130706433", "base_url")},
		{"root hexadecimal address", "/base_url", set("https://0x7f.0.0.1", "base_url")},
		{"root trailing dot", "/base_url", set("https://waf.example.invalid.", "base_url")},
		{"root backslash", "/base_url", set(`https://waf.example.invalid\@evil.test`, "base_url")},
		{"root line break", "/base_url", set("https://waf.example.invalid\n", "base_url")},
		{"root number", "/base_url", set(json.Number("1"), "base_url")},
		{"root missing", "/base_url", unset("base_url")},

		{"action variable in path", "/operations/ban/path", set("/api/v1/{action_id}", append(ban, "path")...)},
		{"record path in ban", "/operations/ban/path", set("/api/v1/restrictions/{remote_id}", append(ban, "path")...)},
		{"parent directory in path", "/operations/ban/path", set("/api/../admin", append(ban, "path")...)},
		{"query in path", "/operations/ban/path", set("/api/v1/restrictions?force=1", append(ban, "path")...)},
		{"double slash in path", "/operations/ban/path", set("/api//restrictions", append(ban, "path")...)},
		{"trailing slash in path", "/operations/ban/path", set("/api/v1/restrictions/", append(ban, "path")...)},
		{"percent in path", "/operations/ban/path", set("/api/v1/%2e%2e/admin", append(ban, "path")...)},
		{"relative path", "/operations/ban/path", set("api/v1/restrictions", append(ban, "path")...)},
		{"full address path", "/operations/ban/path", set("https://evil.test/api", append(ban, "path")...)},
		{"fragment in path", "/operations/ban/path", set("/api/v1/restrictions#x", append(ban, "path")...)},
		{"no record in status", "/operations/status/path", set("/api/v1/restrictions", "operations", "status", "path")},
		{"record in the middle in status", "/operations/status/path", set("/api/{remote_id}/state", "operations", "status", "path")},
		{"two records in status", "/operations/status/path", set("/api/{remote_id}/{remote_id}", "operations", "status", "path")},
		{"concatenated record in status", "/operations/status/path", set("/api/v1/restrictions/id-{remote_id}", "operations", "status", "path")},
		{"no record in delete", "/operations/unban/path", set("/api/v1/restrictions", "operations", "unban", "path")},

		{"ban method", "/operations/ban/method", set("PATCH", append(ban, "method")...)},
		{"ban method lower case", "/operations/ban/method", set("post", append(ban, "method")...)},
		{"status method", "/operations/status/method", set("POST", "operations", "status", "method")},
		{"delete method", "/operations/unban/method", set("GET", "operations", "unban", "method")},

		{"variable in header name", "/operations/ban/headers", set("x", "operations", "ban", "headers", "{operation_id}")},
		{"disallowed header", "/operations/ban/headers/X-Custom", set("x", "operations", "ban", "headers", "X-Custom")},
		{"credential header", "/operations/ban/headers/Authorization", set("Bearer "+pasted, "operations", "ban", "headers", "Authorization")},
		{"host header", "/operations/ban/headers/Host", set("evil.test", "operations", "ban", "headers", "Host")},
		{"cookie header", "/operations/ban/headers/Cookie", set("a=b", "operations", "ban", "headers", "Cookie")},
		{"line break in header name", "/operations/ban/headers", set("x", "operations", "ban", "headers", "X-Request-Id\r\nX-Evil")},
		{"duplicate header", "/operations/ban/headers*", set("{operation_id}", "operations", "ban", "headers", "idempotency-key")},
		{"concatenation in header", "/operations/ban/headers/Idempotency-Key", set("op-{operation_id}", key...)},
		{"nested in header", "/operations/ban/headers/Idempotency-Key", set("{{operation_id}}", key...)},
		{"unknown in header", "/operations/ban/headers/Idempotency-Key", set("{secret}", key...)},
		{"disallowed type in header", "/operations/ban/headers/Idempotency-Key", set("{remaining_seconds}", key...)},
		{"line break in header", "/operations/ban/headers/Idempotency-Key", set("a\r\nX-Evil: 1", key...)},
		{"number in header", "/operations/ban/headers/Idempotency-Key", set(json.Number("5"), key...)},
		{"long constant in header", "/operations/ban/headers/Idempotency-Key", set(strings.Repeat("a", 129), key...)},
		{"ban without idempotency header", "/operations/ban/headers", unset("operations", "ban", "headers")},
		{"ban idempotency constant", "/operations/ban/headers", set("constant", key...)},

		{"auth type", "/auth/type", set("basic", "auth", "type")},
		{"auth type number", "/auth/type", set(json.Number("1"), "auth", "type")},
		{"plain key", "/auth/secret_ref", set(pasted, "auth", "secret_ref")},
		{"parent directory in reference", "/auth/secret_ref", set("agent://secret/../etc", "auth", "secret_ref")},
		{"variable in reference", "/auth/secret_ref", set("agent://secret/{action_id}", "auth", "secret_ref")},
		{"reference variable", "/auth/secret_ref", set("{ip}", "auth", "secret_ref")},
		{"reference file", "/auth/secret_ref", set("file:///etc/passwd", "auth", "secret_ref")},
		{"extra field in auth", "/auth/token", set(pasted, "auth", "token")},
		{"auth is not an object", "/auth", set("bearer "+pasted, "auth")},
		{"auth missing", "/auth", unset("auth")},
		{"key header disallowed", "/auth/header", set(map[string]any{"type": "api_key_header", "header": "Authorization", "secret_ref": "agent://secret/a"}, "auth")},
		{"key header free-form", "/auth/header", set(map[string]any{"type": "api_key_header", "header": "X-Evil", "secret_ref": "agent://secret/a"}, "auth")},
		{"key header variable", "/auth/header", set(map[string]any{"type": "api_key_header", "header": "{host}", "secret_ref": "agent://secret/a"}, "auth")},
		{"key header missing", "/auth/header", set(map[string]any{"type": "api_key_header", "secret_ref": "agent://secret/a"}, "auth")},
		{"mtls key missing", "/auth/key_ref", set(map[string]any{"type": "mtls", "cert_ref": "agent://secret/a"}, "auth")},
		{"mtls plain key", "/auth/key_ref", set(map[string]any{"type": "mtls", "cert_ref": "agent://secret/a", "key_ref": "-----BEGIN " + "PRIVATE KEY-----" + pasted}, "auth")},
		{"oauth http", "/auth/token_url", set(map[string]any{"type": "oauth2_client_credentials", "token_url": "http://idp.example.invalid/token", "client_id": "a", "client_secret_ref": "agent://secret/a"}, "auth")},
		{"oauth query", "/auth/token_url", set(map[string]any{"type": "oauth2_client_credentials", "token_url": "https://idp.example.invalid/token?x=1", "client_id": "a", "client_secret_ref": "agent://secret/a"}, "auth")},
		{"oauth user", "/auth/token_url", set(map[string]any{"type": "oauth2_client_credentials", "token_url": "https://a:" + pasted + "@idp.example.invalid/token", "client_id": "a", "client_secret_ref": "agent://secret/a"}, "auth")},
		{"oauth variable", "/auth/token_url", set(map[string]any{"type": "oauth2_client_credentials", "token_url": "https://idp.example.invalid/{host}", "client_id": "a", "client_secret_ref": "agent://secret/a"}, "auth")},
		{"oauth plain secret", "/auth/client_secret_ref", set(map[string]any{"type": "oauth2_client_credentials", "token_url": "https://idp.example.invalid/token", "client_id": "a", "client_secret_ref": pasted}, "auth")},
		{"oauth extra field", "/auth/client_secret", set(map[string]any{"type": "oauth2_client_credentials", "token_url": "https://idp.example.invalid/token", "client_id": "a", "client_secret_ref": "agent://secret/a", "client_secret": pasted}, "auth")},
		{"oauth client id", "/auth/client_id", set(map[string]any{"type": "oauth2_client_credentials", "token_url": "https://idp.example.invalid/token", "client_id": "a b\n", "client_secret_ref": "agent://secret/a"}, "auth")},
		{"oauth scope", "/auth/scope", set(map[string]any{"type": "oauth2_client_credentials", "token_url": "https://idp.example.invalid/token", "client_id": "a", "client_secret_ref": "agent://secret/a", "scope": "a&client_secret=x"}, "auth")},
		{"hmac signature header", "/auth/signature_header", set(map[string]any{"type": "hmac", "secret_ref": "agent://secret/a", "signature_header": "Authorization", "timestamp_header": "X-Timestamp"}, "auth")},
		{"hmac time header", "/auth/timestamp_header", set(map[string]any{"type": "hmac", "secret_ref": "agent://secret/a", "signature_header": "X-Signature", "timestamp_header": "Date"}, "auth")},
		{"hmac without key id", "/auth/key_id_header", set(map[string]any{"type": "hmac", "secret_ref": "agent://secret/a", "signature_header": "X-Signature", "timestamp_header": "X-Timestamp", "key_id": "a"}, "auth")},

		{"version text", "/version", set("1", "version")},
		{"version two", "/version", set(json.Number("2"), "version")},
		{"version fractional", "/version", set(json.Number("1.0"), "version")},
		{"connector type", "/connector", set("custom_webhook", "connector")},
		{"mode", "/mode", set("prod", "mode")},
		{"name line break", "/name", set("a\nb", "name")},
		{"name long", "/name", set(strings.Repeat("a", 121), "name")},
		{"name empty", "/name", set("", "name")},
		{"timeout fractional", "/timeout_ms", set(json.Number("2000.5"), "timeout_ms")},
		{"timeout text", "/timeout_ms", set("2000", "timeout_ms")},
		{"timeout zero", "/timeout_ms", set(json.Number("0"), "timeout_ms")},
		{"timeout negative", "/timeout_ms", set(json.Number("-5"), "timeout_ms")},
		{"timeout exponent", "/timeout_ms", set(json.Number("2e3"), "timeout_ms")},
		{"timeout large", "/timeout_ms", set(json.Number("10001"), "timeout_ms")},
		{"attempts zero", "/max_attempts", set(json.Number("0"), "max_attempts")},
		{"attempts six", "/max_attempts", set(json.Number("6"), "max_attempts")},
		{"attempts boolean", "/max_attempts", set(true, "max_attempts")},
		{"lifetime large", "/max_ttl_seconds", set(json.Number("3601"), "max_ttl_seconds")},
		{"lifetime zero", "/max_ttl_seconds", set(json.Number("0"), "max_ttl_seconds")},
		{"lifetime empty", "/max_ttl_seconds", set(nil, "max_ttl_seconds")},
		{"redirect enabled", "/follow_redirects", set(true, "follow_redirects")},
		{"redirect text", "/follow_redirects", set("false", "follow_redirects")},
		{"redirect missing", "/follow_redirects", unset("follow_redirects")},
		{"scope domain", "/scope/host", set("shop_example", "scope", "host")},
		{"scope method", "/scope/method", set("TRACE", "scope", "method")},
		{"extra field in scope", "/scope/tenant", set("x", "scope", "tenant")},
		{"unknown top-level field", "/script", set("rm -rf /", "script")},
		{"unknown unsafe field", "", set("x", "a b\n")},

		{"accept empty", "/operations/ban/accept", set([]any{}, append(ban, "accept")...)},
		{"accept text", "/operations/ban/accept", set([]any{json.Number("201"), "202"}, append(ban, "accept")...)},
		{"accept 404", "/operations/ban/accept", set([]any{json.Number("201"), json.Number("404")}, append(ban, "accept")...)},
		{"accept redirect", "/operations/ban/accept", set([]any{json.Number("302")}, append(ban, "accept")...)},
		{"accept duplicate", "/operations/ban/accept", set([]any{json.Number("201"), json.Number("201")}, append(ban, "accept")...)},
		{"accept fractional", "/operations/ban/accept", set([]any{json.Number("201.5")}, append(ban, "accept")...)},
		{"accept is not an array", "/operations/ban/accept", set(json.Number("201"), append(ban, "accept")...)},
		{"status accept 404", "/operations/status/accept", set([]any{json.Number("200"), json.Number("404")}, "operations", "status", "accept")},
		{"id path missing", "/operations/ban/remote_id_pointer", unset(append(ban, "remote_id_pointer")...)},
		{"id path without slash", "/operations/ban/remote_id_pointer", set("data/id", append(ban, "remote_id_pointer")...)},
		{"id path empty", "/operations/ban/remote_id_pointer", set("", append(ban, "remote_id_pointer")...)},
		{"id path escape", "/operations/ban/remote_id_pointer", set("/data/~2", append(ban, "remote_id_pointer")...)},
		{"id path variable", "/operations/ban/remote_id_pointer", set("/data/{ip}", append(ban, "remote_id_pointer")...)},
		{"id path number", "/operations/ban/remote_id_pointer", set(json.Number("1"), append(ban, "remote_id_pointer")...)},
		{"state path in ban", "/operations/ban/state_pointer", set("/data/state", append(ban, "state_pointer")...)},
		{"state path missing", "/operations/status/state_pointer", unset("operations", "status", "state_pointer")},
		{"active empty", "/operations/status/active", set([]any{}, "operations", "status", "active")},
		{"active number", "/operations/status/active", set([]any{json.Number("1")}, "operations", "status", "active")},
		{"active missing", "/operations/status/active", unset("operations", "status", "active")},
		{"removed missing", "/operations/status/removed", unset("operations", "status", "removed")},
		{"states overlap", "/operations/status/removed", set([]any{"active", "expired"}, "operations", "status", "removed")},
		{"state name control", "/operations/status/removed", set([]any{"a\nb"}, "operations", "status", "removed")},
		{"404 flag text", "/operations/status/absent_on_404", set("true", "operations", "status", "absent_on_404")},
		{"404 flag in ban", "/operations/ban/absent_on_404", set(true, append(ban, "absent_on_404")...)},
		{"delete operation missing", "/operations/unban", unset("operations", "unban")},
		{"unknown operation", "/operations/exec", set(map[string]any{"method": "POST", "path": "/run", "accept": []any{json.Number("200")}}, "operations", "exec")},
		{"extra field in operation", "/operations/ban/script", set("x", append(ban, "script")...)},
		{"operation is not an object", "/operations/ban", set("POST /api", ban...)},
		{"operations missing", "/operations", unset("operations")},
		{"probe with body", "/operations/probe/body", set(map[string]any{"method": "GET", "path": "/ping", "accept": []any{json.Number("200")}, "body": map[string]any{}}, "operations", "probe")},
		{"probe with record path", "/operations/probe/path", set(map[string]any{"method": "GET", "path": "/ping/{remote_id}", "accept": []any{json.Number("200")}}, "operations", "probe")},
		{"probe method", "/operations/probe/method", set(map[string]any{"method": "POST", "path": "/ping", "accept": []any{json.Number("200")}}, "operations", "probe")},
	}
	for _, c := range cases {
		m := example(t)
		c.edit(m)
		refused(t, c.name, encode(t, m), c.pointer)
	}
}

func TestParseRejectsMalformedDocuments(t *testing.T) {
	raw := exampleBytes(t)
	text := string(raw)
	refused(t, "empty", nil, "")
	refused(t, "not an object", []byte(`["custom_rest"]`), "")
	refused(t, "text", []byte(`"custom_rest"`), "")
	refused(t, "corrupt", []byte(text[:len(text)-10]), "")
	refused(t, "trailing data", []byte(text+`{"version":1}`), "")
	refused(t, "trailing garbage", []byte(text+"x"), "")
	refused(t, "duplicate field", []byte(strings.Replace(text, `"version": 1,`, `"version": 1, "version": 1,`, 1)), "/version")
	refused(t, "duplicate inner field", []byte(strings.Replace(text, `"address": "{ip}",`, `"address": "{ip}", "address": "{host}",`, 1)), "/operations/ban/body/address")
	refused(t, "duplicate id", []byte(strings.Replace(text, `"type": "bearer",`, `"type": "bearer", "secret_ref": "`+pasted+`",`, 1)), "/auth/secret_ref")
	refused(t, "invalid UTF-8", bytes.Replace(raw, []byte("WAF"), []byte{0xff, 0xfe}, 1), "")
	refused(t, "overly large", append(append([]byte(nil), raw...), bytes.Repeat([]byte(" "), 64<<10)...), "")
	nested := strings.Repeat(`{"a":`, 200) + "1" + strings.Repeat("}", 200)
	refused(t, "overly deep", []byte(nested), "*")
}

func TestExportIsCanonicalAndRoundTrips(t *testing.T) {
	parsed, err := custom.Parse(exampleBytes(t))
	if err != nil {
		t.Fatalf("sample template was rejected: %v", err)
	}
	first, err := parsed.Export()
	if err != nil {
		t.Fatalf("export failed: %v", err)
	}
	again, err := custom.Import(first)
	if err != nil {
		t.Fatalf("exported template could not be imported: %v", err)
	}
	second, err := again.Export()
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("export is not stable:\n%s\n%s", first, second)
	}
	var original, exported any
	if err := json.Unmarshal(exampleBytes(t), &original); err != nil {
		t.Fatalf("sample could not be decoded: %v", err)
	}
	if err := json.Unmarshal(first, &exported); err != nil {
		t.Fatalf("export is not valid JSON: %v", err)
	}
	if !reflect.DeepEqual(original, exported) {
		t.Fatalf("export must carry the same content as the sample:\n%s", first)
	}
	shuffled := example(t)
	reordered, err := custom.Import(encode(t, shuffled))
	if err != nil {
		t.Fatalf("reordered template was rejected: %v", err)
	}
	third, _ := reordered.Export()
	if !bytes.Equal(first, third) {
		t.Fatalf("field order must not change the export")
	}
	if !strings.HasPrefix(string(first), "{\n  \"version\": 1,\n  \"connector\": \"custom_rest\",") || !strings.HasSuffix(string(first), "}\n") {
		t.Fatalf("export must start with the fixed field order:\n%s", first)
	}
	if !strings.Contains(string(first), "WAF / test") || !strings.Contains(string(first), "agent://secret/custom-waf-demo") {
		t.Fatalf("export must carry the name and the vault reference")
	}
	normalised := example(t)
	normalised["auth"] = map[string]any{"type": "api_key_header", "header": "x-api-key", "secret_ref": "agent://secret/a"}
	at(normalised, "operations", "ban", "headers")["x-request-id"] = "{action_id}"
	viaLower, err := custom.Parse(encode(t, normalised))
	if err != nil {
		t.Fatalf("lower-case header name was rejected: %v", err)
	}
	out, _ := viaLower.Export()
	if !strings.Contains(string(out), `"header": "X-API-Key"`) || !strings.Contains(string(out), `"X-Request-Id": "{action_id}"`) {
		t.Fatalf("header names must be converted to canonical form:\n%s", out)
	}
}

func TestDiffReportsStructuralChangesByPointer(t *testing.T) {
	before, err := custom.Parse(exampleBytes(t))
	if err != nil {
		t.Fatalf("sample template was rejected: %v", err)
	}
	same, err := custom.Diff(before, before)
	if err != nil || len(same) != 0 {
		t.Fatalf("a difference was reported for the same template: %v %v", same, err)
	}
	m := example(t)
	m["timeout_ms"] = json.Number("3000")
	at(m, "auth")["secret_ref"] = "agent://secret/custom-waf-next"
	at(m, "operations", "ban", "body")["note"] = "new field"
	at(m, "operations", "status")["absent_on_404"] = true
	at(m, "operations", "status")["removed"] = []any{"revoked"}
	delete(at(m, "operations", "unban"), "headers")
	m["operations"].(map[string]any)["probe"] = map[string]any{"method": "GET", "path": "/api/v1/ping", "accept": []any{json.Number("200")}}
	after, err := custom.Parse(encode(t, m))
	if err != nil {
		t.Fatalf("modified template was rejected: %v", err)
	}
	changes, err := custom.Diff(before, after)
	if err != nil {
		t.Fatalf("diff could not be computed: %v", err)
	}
	wantChanges := []custom.Change{
		{Pointer: "/auth/secret_ref", Kind: "changed", Before: `"agent://secret/custom-waf-demo"`, After: `"agent://secret/custom-waf-next"`},
		{Pointer: "/operations/ban/body/note", Kind: "added", After: `"new field"`},
		{Pointer: "/operations/probe", Kind: "added", After: `{"accept":[200],"method":"GET","path":"/api/v1/ping"}`},
		{Pointer: "/operations/status/absent_on_404", Kind: "added", After: `true`},
		{Pointer: "/operations/status/removed", Kind: "changed", Before: `["revoked","expired"]`, After: `["revoked"]`},
		{Pointer: "/operations/unban/headers", Kind: "removed", Before: `{"Idempotency-Key":"{operation_id}"}`},
		{Pointer: "/timeout_ms", Kind: "changed", Before: `2000`, After: `3000`},
	}
	if !reflect.DeepEqual(changes, wantChanges) {
		t.Fatalf("unexpected diff:\n%+v\n%+v", changes, wantChanges)
	}
	reverse, _ := custom.Diff(after, before)
	if len(reverse) != len(changes) || reverse[1].Kind != "removed" || reverse[5].Kind != "added" {
		t.Fatalf("unexpected reverse diff: %+v", reverse)
	}
	hook, err := custom.ParseWebhook(webhookTemplate(t, "https://hooks.example.com/wafvox/events", nil))
	if err != nil {
		t.Fatalf("notification template was rejected: %v", err)
	}
	cross, err := custom.Diff(before, hook)
	if err != nil || len(cross) == 0 {
		t.Fatalf("a diff between different types must be possible: %v", err)
	}
	for _, change := range cross {
		if change.Pointer == "/connector" && (change.Kind != "changed" || change.Before != `"custom_rest"` || change.After != `"custom_webhook"`) {
			t.Fatalf("unexpected connector type diff: %+v", change)
		}
	}
	escaped := example(t)
	at(escaped, "operations", "ban", "body")["a.b"] = "x"
	withDot, err := custom.Parse(encode(t, escaped))
	if err != nil {
		t.Fatalf("dotted field name was rejected: %v", err)
	}
	dotted, _ := custom.Diff(before, withDot)
	if len(dotted) != 1 || dotted[0].Pointer != "/operations/ban/body/a.b" {
		t.Fatalf("unexpected field path: %+v", dotted)
	}
}
