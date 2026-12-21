package custom

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/waf"
	"wafcore/internal/waf/egress"
)

const (
	ProviderREST    = "custom_rest"
	ProviderWebhook = "custom_webhook"

	templateLimit = 64 << 10
	templateDepth = 16
	bodyDepth     = 6
	bodyNodes     = 128
)

const (
	kindLiteral = iota
	kindVariable
	kindObject
)

var (
	integerShape  = regexp.MustCompile(`\A(0|[1-9][0-9]{0,8})\z`)
	variableShape = regexp.MustCompile(`\A\{([a-z_]+)\}\z`)
	pathShape     = regexp.MustCompile(`\A(/[A-Za-z0-9_-]+)+(/\{remote_id\})?\z`)
	hookPathShape = regexp.MustCompile(`\A(/[A-Za-z0-9_-]+)*\z`)
	tokenPath     = regexp.MustCompile(`\A(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+\z`)
	pointerShape  = regexp.MustCompile(`\A(/[A-Za-z0-9_-]+)+\z`)
	stateShape    = regexp.MustCompile(`\A[A-Za-z0-9_.-]{1,40}\z`)
	headerLiteral = regexp.MustCompile(`\A[A-Za-z0-9._:/=+-]{1,128}\z`)
	clientShape   = regexp.MustCompile(`\A[A-Za-z0-9._~@:-]{1,128}\z`)
	scopeShape    = regexp.MustCompile(`\A[A-Za-z0-9._:/-]+( [A-Za-z0-9._:/-]+)*\z`)
	keyIDShape    = regexp.MustCompile(`\A[A-Za-z0-9._-]{1,64}\z`)

	variables = map[string]bool{
		"action_id": true, "operation_id": true, "ip": true, "host": true, "method": true, "path": true,
		"remaining_seconds": true, "expires_at": true, "reason_code": true, "remote_id": true,
	}
	headerVariables = map[string]bool{"action_id": true, "operation_id": true}
	banVariables    = []string{"ip", "host", "method", "path", "remaining_seconds", "expires_at", "action_id"}

	templateHeaders  = spellings("Idempotency-Key", "X-Idempotency-Key", "X-Request-Id", "X-Correlation-Id")
	keyHeaders       = spellings("X-API-Key", "X-Auth-Token", "X-Api-Token", "Api-Key", "X-Access-Token")
	signatureHeaders = spellings("X-Signature", "Signature", "X-Hmac-Signature")
	timestampHeaders = spellings("X-Timestamp", "X-Signature-Timestamp")
	keyIDHeaders     = spellings("X-Key-Id", "X-Api-Key-Id")

	secretWords = []string{"password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "credential", "private_key", "bearer"}

	operationMethods = map[string][]string{"ban": {"POST", "PUT"}, "status": {"GET"}, "unban": {"DELETE", "POST"}, "probe": {"GET"}}
	operationFields  = map[string][]string{
		"ban":    {"method", "path", "headers", "body", "accept", "remote_id_pointer"},
		"status": {"method", "path", "headers", "accept", "state_pointer", "active", "removed", "absent_on_404"},
		"unban":  {"method", "path", "headers", "body", "accept"},
		"probe":  {"method", "path", "headers", "accept"},
	}
)

type TemplateError struct {
	Pointer string
	Reason  string
}

func (e *TemplateError) Error() string {
	if e.Pointer == "" {
		return "template is invalid: " + e.Reason
	}
	return "template is invalid (" + e.Pointer + "): " + e.Reason
}

func invalid(pointer, reason string) *TemplateError {
	return &TemplateError{Pointer: pointer, Reason: reason}
}

func spellings(names ...string) map[string]string {
	out := make(map[string]string, len(names))
	for _, name := range names {
		out[strings.ToLower(name)] = name
	}
	return out
}

type Value struct {
	kind     int
	variable string
	literal  any
	fields   map[string]Value
}

type Auth struct {
	Type            string
	SecretRef       string
	Header          string
	CertRef         string
	KeyRef          string
	TokenURL        string
	ClientID        string
	ClientSecretRef string
	Scope           string
	SignatureHeader string
	TimestampHeader string
	KeyID           string
	KeyIDHeader     string
}

type Operation struct {
	Method          string
	Path            string
	RemoteID        bool
	Headers         map[string]Value
	Body            *Value
	Accept          []int
	RemoteIDPointer string
	StatePointer    string
	Active          []string
	Removed         []string
	AbsentOn404     bool
}

type Template struct {
	Version       int
	Name          string
	BaseURL       string
	Mode          string
	Auth          Auth
	Scope         waf.Scope
	TimeoutMS     int
	MaxAttempts   int
	MaxTTLSeconds int
	Ban           Operation
	Status        Operation
	Unban         Operation
	Probe         *Operation
}

type WebhookTemplate struct {
	Version     int
	Name        string
	URL         string
	Mode        string
	SecretRef   string
	Scope       waf.Scope
	TimeoutMS   int
	MaxAttempts int
	IncludeIP   bool
}

type object struct {
	pointer string
	fields  map[string]any
}

func document(data []byte) (*object, *TemplateError) {
	if len(data) > templateLimit {
		return nil, invalid("", "template exceeds the 64 KiB limit")
	}
	value, pointer, err := decodeStrict(data, templateDepth)
	if err != nil {
		return nil, invalid(pointer, err.Error())
	}
	return asObject(value, "")
}

func asObject(value any, pointer string) (*object, *TemplateError) {
	fields, ok := value.(map[string]any)
	if !ok {
		return nil, invalid(pointer, "must be a JSON object")
	}
	return &object{pointer: pointer, fields: fields}, nil
}

func (o *object) at(key string) string {
	return child(o.pointer, key)
}

func (o *object) only(allowed ...string) *TemplateError {
	keys := make([]string, 0, len(o.fields))
	for key := range o.fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		known := false
		for _, name := range allowed {
			known = known || name == key
		}
		if !known {
			return invalid(o.at(key), "unknown field; the template accepts only defined fields")
		}
	}
	return nil
}

func (o *object) text(key string) (string, *TemplateError) {
	value, ok := o.fields[key]
	if !ok {
		return "", invalid(o.at(key), "required field missing")
	}
	text, ok := value.(string)
	if !ok {
		return "", invalid(o.at(key), "must be text")
	}
	return text, nil
}

func (o *object) integer(key string, low, high int) (int, *TemplateError) {
	value, ok := o.fields[key]
	if !ok {
		return 0, invalid(o.at(key), "required field missing")
	}
	number, ok := value.(json.Number)
	if !ok || !integerShape.MatchString(number.String()) {
		return 0, invalid(o.at(key), "must be an integer")
	}
	parsed, err := strconv.Atoi(number.String())
	if err != nil || parsed < low || parsed > high {
		return 0, invalid(o.at(key), fmt.Sprintf("must be between %d and %d", low, high))
	}
	return parsed, nil
}

func (o *object) flag(key string, required bool) (bool, *TemplateError) {
	value, ok := o.fields[key]
	if !ok {
		if required {
			return false, invalid(o.at(key), "required field missing")
		}
		return false, nil
	}
	flag, ok := value.(bool)
	if !ok {
		return false, invalid(o.at(key), "must be true or false")
	}
	return flag, nil
}

func (o *object) nested(key string) (*object, *TemplateError) {
	value, ok := o.fields[key]
	if !ok {
		return nil, invalid(o.at(key), "required field missing")
	}
	return asObject(value, o.at(key))
}

func (o *object) reference(key string) (string, *TemplateError) {
	text, err := o.text(key)
	if err != nil {
		return "", err
	}
	if !waf.SecretRef(text) {
		return "", invalid(o.at(key), "may only be a vault reference of the form agent://secret/<name>; a plain key cannot be written")
	}
	return text, nil
}

func (o *object) header(key string, allowed map[string]string) (string, *TemplateError) {
	text, err := o.text(key)
	if err != nil {
		return "", err
	}
	name, ok := allowed[strings.ToLower(text)]
	if !ok {
		return "", invalid(o.at(key), "header name is not in the allowlist: "+listed(allowed))
	}
	return name, nil
}

func listed(allowed map[string]string) string {
	return strings.Join(names(allowed), ", ")
}

type shared struct {
	version     int
	name        string
	mode        string
	scope       waf.Scope
	timeoutMS   int
	maxAttempts int
}

func common(root *object, connector string) (shared, *TemplateError) {
	var out shared
	var err *TemplateError
	if out.version, err = root.integer("version", 1, 1); err != nil {
		return out, err
	}
	kind, err := root.text("connector")
	if err != nil {
		return out, err
	}
	if kind != connector {
		return out, invalid("/connector", "this template type must be "+connector)
	}
	if out.name, err = root.text("name"); err != nil {
		return out, err
	}
	if out.name == "" || utf8.RuneCountInString(out.name) > 120 || strings.IndexFunc(out.name, unicode.IsControl) >= 0 {
		return out, invalid("/name", "must be 1-120 characters and must not contain control characters")
	}
	if out.mode, err = root.text("mode"); err != nil {
		return out, err
	}
	if out.mode != waf.ModeDryRun && out.mode != waf.ModeLive {
		return out, invalid("/mode", "must be dry_run or live")
	}
	if out.scope, err = scopeOf(root); err != nil {
		return out, err
	}
	if out.timeoutMS, err = root.integer("timeout_ms", 1, 10000); err != nil {
		return out, err
	}
	if out.maxAttempts, err = root.integer("max_attempts", 1, 5); err != nil {
		return out, err
	}
	follow, err := root.flag("follow_redirects", true)
	if err != nil {
		return out, err
	}
	if follow {
		return out, invalid("/follow_redirects", "must be false; redirects are never followed")
	}
	return out, nil
}

func scopeOf(root *object) (waf.Scope, *TemplateError) {
	node, err := root.nested("scope")
	if err != nil {
		return waf.Scope{}, err
	}
	if err := node.only("environment", "host", "method", "path"); err != nil {
		return waf.Scope{}, err
	}
	var scope waf.Scope
	fields := []struct {
		key    string
		target *string
		probe  func(value string) waf.Scope
	}{
		{"environment", &scope.Environment, func(v string) waf.Scope {
			return waf.Scope{Environment: v, Host: "a.example.com", Method: "GET", Path: "/"}
		}},
		{"host", &scope.Host, func(v string) waf.Scope { return waf.Scope{Environment: "test", Host: v, Method: "GET", Path: "/"} }},
		{"method", &scope.Method, func(v string) waf.Scope {
			return waf.Scope{Environment: "test", Host: "a.example.com", Method: v, Path: "/"}
		}},
		{"path", &scope.Path, func(v string) waf.Scope {
			return waf.Scope{Environment: "test", Host: "a.example.com", Method: "GET", Path: v}
		}},
	}
	for _, field := range fields {
		value, err := node.text(field.key)
		if err != nil {
			return waf.Scope{}, err
		}
		if field.probe(value).Validate() != nil || strings.ContainsAny(value, "{}") {
			return waf.Scope{}, invalid(node.at(field.key), "scope value is invalid")
		}
		*field.target = value
	}
	return scope, nil
}

func fixedURL(root *object, key string, pathPattern *regexp.Regexp, reason string) (string, *TemplateError) {
	raw, err := root.text(key)
	if err != nil {
		return "", err
	}
	target, checkErr := egress.Check(raw)
	if checkErr != nil || target.RawQuery != "" || target.ForceQuery || !pathPattern.MatchString(target.Path) || raw != "https://"+target.Host+target.Path {
		return "", invalid(root.at(key), reason)
	}
	for _, segment := range strings.Split(target.Path, "/") {
		if segment == "." || segment == ".." {
			return "", invalid(root.at(key), reason)
		}
	}
	return raw, nil
}

func Parse(data []byte) (*Template, error) {
	template, err := parseREST(data)
	if err != nil {
		return nil, err
	}
	return template, nil
}

func Import(data []byte) (*Template, error) {
	return Parse(data)
}

func ParseWebhook(data []byte) (*WebhookTemplate, error) {
	template, err := parseWebhook(data)
	if err != nil {
		return nil, err
	}
	return template, nil
}

func ImportWebhook(data []byte) (*WebhookTemplate, error) {
	return ParseWebhook(data)
}

var rootOnly = regexp.MustCompile(`\A\z`)

func parseREST(data []byte) (*Template, *TemplateError) {
	root, err := document(data)
	if err != nil {
		return nil, err
	}
	if err := root.only("version", "connector", "name", "base_url", "mode", "auth", "scope", "timeout_ms", "max_attempts", "max_ttl_seconds", "follow_redirects", "operations"); err != nil {
		return nil, err
	}
	base, err := common(root, ProviderREST)
	if err != nil {
		return nil, err
	}
	out := &Template{Version: base.version, Name: base.name, Mode: base.mode, Scope: base.scope, TimeoutMS: base.timeoutMS, MaxAttempts: base.maxAttempts}
	if out.BaseURL, err = fixedURL(root, "base_url", rootOnly, "may only be a fixed root of the form https://domain[:port]; it cannot contain a path, query, user info or variable"); err != nil {
		return nil, err
	}
	if out.Auth, err = authOf(root); err != nil {
		return nil, err
	}
	if out.MaxTTLSeconds, err = root.integer("max_ttl_seconds", 1, 3600); err != nil {
		return nil, err
	}
	operations, err := root.nested("operations")
	if err != nil {
		return nil, err
	}
	if err := operations.only("ban", "status", "unban", "probe"); err != nil {
		return nil, err
	}
	for _, entry := range []struct {
		name   string
		target *Operation
	}{{"ban", &out.Ban}, {"status", &out.Status}, {"unban", &out.Unban}} {
		node, present := operations.fields[entry.name]
		if !present {
			return nil, invalid(operations.at(entry.name), "required operation is missing")
		}
		if *entry.target, err = operationOf(node, operations.at(entry.name), entry.name); err != nil {
			return nil, err
		}
	}
	if node, present := operations.fields["probe"]; present {
		probe, err := operationOf(node, operations.at("probe"), "probe")
		if err != nil {
			return nil, err
		}
		out.Probe = &probe
	}
	return out, nil
}

func parseWebhook(data []byte) (*WebhookTemplate, *TemplateError) {
	root, err := document(data)
	if err != nil {
		return nil, err
	}
	if err := root.only("version", "connector", "name", "url", "mode", "signing", "scope", "timeout_ms", "max_attempts", "include_ip", "follow_redirects"); err != nil {
		return nil, err
	}
	base, err := common(root, ProviderWebhook)
	if err != nil {
		return nil, err
	}
	out := &WebhookTemplate{Version: base.version, Name: base.name, Mode: base.mode, Scope: base.scope, TimeoutMS: base.timeoutMS, MaxAttempts: base.maxAttempts}
	if out.URL, err = fixedURL(root, "url", hookPathShape, "may only have the form https://domain[:port]/fixed/path; it cannot contain a query, user info or variable"); err != nil {
		return nil, err
	}
	signing, err := root.nested("signing")
	if err != nil {
		return nil, err
	}
	if err := signing.only("scheme", "secret_ref"); err != nil {
		return nil, err
	}
	scheme, err := signing.text("scheme")
	if err != nil {
		return nil, err
	}
	if scheme != "v1" {
		return nil, invalid("/signing/scheme", "only the v1 signature scheme is supported")
	}
	if out.SecretRef, err = signing.reference("secret_ref"); err != nil {
		return nil, err
	}
	if out.IncludeIP, err = root.flag("include_ip", true); err != nil {
		return nil, err
	}
	return out, nil
}

func authOf(root *object) (Auth, *TemplateError) {
	node, err := root.nested("auth")
	if err != nil {
		return Auth{}, err
	}
	kind, err := node.text("type")
	if err != nil {
		return Auth{}, err
	}
	out := Auth{Type: kind}
	switch kind {
	case "bearer":
		if err := node.only("type", "secret_ref"); err != nil {
			return out, err
		}
		out.SecretRef, err = node.reference("secret_ref")
	case "api_key_header":
		if err := node.only("type", "header", "secret_ref"); err != nil {
			return out, err
		}
		if out.Header, err = node.header("header", keyHeaders); err != nil {
			return out, err
		}
		out.SecretRef, err = node.reference("secret_ref")
	case "mtls":
		if err := node.only("type", "cert_ref", "key_ref"); err != nil {
			return out, err
		}
		if out.CertRef, err = node.reference("cert_ref"); err != nil {
			return out, err
		}
		out.KeyRef, err = node.reference("key_ref")
	case "oauth2_client_credentials":
		if err := node.only("type", "token_url", "client_id", "client_secret_ref", "scope"); err != nil {
			return out, err
		}
		if out.TokenURL, err = fixedURL(node, "token_url", tokenPath, "may only have the form https://domain[:port]/fixed/path; it cannot contain a query, user info or variable"); err != nil {
			return out, err
		}
		if out.ClientID, err = node.text("client_id"); err != nil {
			return out, err
		}
		if !clientShape.MatchString(out.ClientID) {
			return out, invalid("/auth/client_id", "client id format is invalid")
		}
		if out.ClientSecretRef, err = node.reference("client_secret_ref"); err != nil {
			return out, err
		}
		if _, present := node.fields["scope"]; present {
			if out.Scope, err = node.text("scope"); err != nil {
				return out, err
			}
			if len(out.Scope) > 256 || !scopeShape.MatchString(out.Scope) {
				return out, invalid("/auth/scope", "scope list must consist of plain names separated by spaces")
			}
		}
	case "hmac":
		if err := node.only("type", "secret_ref", "signature_header", "timestamp_header", "key_id", "key_id_header"); err != nil {
			return out, err
		}
		if out.SecretRef, err = node.reference("secret_ref"); err != nil {
			return out, err
		}
		if out.SignatureHeader, err = node.header("signature_header", signatureHeaders); err != nil {
			return out, err
		}
		if out.TimestampHeader, err = node.header("timestamp_header", timestampHeaders); err != nil {
			return out, err
		}
		_, hasID := node.fields["key_id"]
		_, hasHeader := node.fields["key_id_header"]
		if hasID || hasHeader {
			if out.KeyIDHeader, err = node.header("key_id_header", keyIDHeaders); err != nil {
				return out, err
			}
			if out.KeyID, err = node.text("key_id"); err != nil {
				return out, err
			}
			if !keyIDShape.MatchString(out.KeyID) {
				return out, invalid("/auth/key_id", "key id format is invalid")
			}
		}
	default:
		return out, invalid("/auth/type", "must be bearer, api_key_header, mtls, oauth2_client_credentials or hmac")
	}
	return out, err
}

func operationOf(value any, pointer, name string) (Operation, *TemplateError) {
	var out Operation
	node, err := asObject(value, pointer)
	if err != nil {
		return out, err
	}
	methods := operationMethods[name]
	if err := node.only(operationFields[name]...); err != nil {
		return out, err
	}
	if out.Method, err = node.text("method"); err != nil {
		return out, err
	}
	known := false
	for _, method := range methods {
		known = known || method == out.Method
	}
	if !known {
		return out, invalid(node.at("method"), "the method for this operation must be "+strings.Join(methods, " or "))
	}
	path, err := node.text("path")
	if err != nil {
		return out, err
	}
	literal, withID := strings.CutSuffix(path, "/{remote_id}")
	needsID := name == "status" || name == "unban"
	if len(path) > 200 || !pathShape.MatchString(path) {
		return out, invalid(node.at("path"), "path must have the form /fixed/segments; the only variable is the trailing /{remote_id} segment")
	}
	if withID != needsID {
		if needsID {
			return out, invalid(node.at("path"), "path must end with /{remote_id}")
		}
		return out, invalid(node.at("path"), "the path of this operation cannot contain {remote_id}")
	}
	out.Path, out.RemoteID = literal, withID
	if out.Headers, err = headersOf(node, name); err != nil {
		return out, err
	}
	if raw, present := node.fields["body"]; present {
		if out.Method == "DELETE" {
			return out, invalid(node.at("body"), "a DELETE request cannot carry a body")
		}
		count := 0
		body, err := valueOf(raw, node.at("body"), name, 0, &count)
		if err != nil {
			return out, err
		}
		if body.kind != kindObject {
			return out, invalid(node.at("body"), "body must be a JSON object")
		}
		out.Body = &body
	}
	if name == "ban" {
		if out.Body == nil {
			return out, invalid(node.at("body"), "ban operation must carry a body")
		}
		used := map[string]bool{}
		collect(*out.Body, used)
		for _, required := range banVariables {
			if !used[required] {
				return out, invalid(node.at("body"), "ban body must carry the {"+required+"} variable")
			}
		}
		idempotent := false
		for _, header := range []string{"Idempotency-Key", "X-Idempotency-Key"} {
			value, present := out.Headers[header]
			idempotent = idempotent || (present && value.kind == kindVariable && value.variable == "operation_id")
		}
		if !idempotent {
			return out, invalid(node.at("headers"), "ban request must include an Idempotency-Key header carrying {operation_id}; only then can a request whose response was lost be retried safely")
		}
	}
	if out.Accept, err = acceptOf(node); err != nil {
		return out, err
	}
	if name == "ban" {
		if out.RemoteIDPointer, err = pointerOf(node, "remote_id_pointer"); err != nil {
			return out, err
		}
	}
	if name == "status" {
		if out.StatePointer, err = pointerOf(node, "state_pointer"); err != nil {
			return out, err
		}
		if out.Active, err = statesOf(node, "active"); err != nil {
			return out, err
		}
		if out.Removed, err = statesOf(node, "removed"); err != nil {
			return out, err
		}
		for _, removed := range out.Removed {
			for _, active := range out.Active {
				if removed == active {
					return out, invalid(node.at("removed"), "the same state cannot count as both active and removed")
				}
			}
		}
		if out.AbsentOn404, err = node.flag("absent_on_404", false); err != nil {
			return out, err
		}
	}
	return out, nil
}

func headersOf(node *object, operation string) (map[string]Value, *TemplateError) {
	raw, present := node.fields["headers"]
	if !present {
		return nil, nil
	}
	headers, err := asObject(raw, node.at("headers"))
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(headers.fields))
	for key := range headers.fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := map[string]Value{}
	for _, key := range keys {
		if !safeKey.MatchString(key) {
			return nil, invalid(headers.pointer, "header name is invalid; it cannot contain a variable or control character")
		}
		name, ok := templateHeaders[strings.ToLower(key)]
		if !ok {
			return nil, invalid(headers.at(key), "this header cannot be used in a template; allowed headers: "+listed(templateHeaders))
		}
		if _, duplicate := out[name]; duplicate {
			return nil, invalid(headers.pointer, "the same header is written twice")
		}
		text, ok := headers.fields[key].(string)
		if !ok {
			return nil, invalid(headers.at(key), "header value must be text")
		}
		if strings.ContainsAny(text, "{}") {
			match := variableShape.FindStringSubmatch(text)
			if match == nil {
				return nil, invalid(headers.at(key), "value must be either a constant or a single {variable}; concatenation and expressions are not supported")
			}
			if !headerVariables[match[1]] {
				return nil, invalid(headers.at(key), "only {operation_id} and {action_id} may be used in a header")
			}
			if operation == "probe" {
				return nil, invalid(headers.at(key), "probe header must be constant")
			}
			out[name] = Value{kind: kindVariable, variable: match[1]}
			continue
		}
		if !headerLiteral.MatchString(text) {
			return nil, invalid(headers.at(key), "constant header value must be 1-128 plain characters")
		}
		out[name] = Value{kind: kindLiteral, literal: text}
	}
	return out, nil
}

func secretLike(key string) bool {
	lower := strings.ToLower(key)
	for _, word := range secretWords {
		if strings.Contains(lower, word) {
			return true
		}
	}
	return false
}

func valueOf(raw any, pointer, operation string, depth int, count *int) (Value, *TemplateError) {
	if *count++; *count > bodyNodes {
		return Value{}, invalid(pointer, "body contains too many fields")
	}
	switch typed := raw.(type) {
	case map[string]any:
		if depth > bodyDepth {
			return Value{}, invalid(pointer, "body is too deep")
		}
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out := Value{kind: kindObject, fields: map[string]Value{}}
		for _, key := range keys {
			if !safeKey.MatchString(key) {
				return Value{}, invalid(pointer, "body field name is invalid; it cannot contain a variable or control character")
			}
			if secretLike(key) {
				return Value{}, invalid(child(pointer, key), "credentials cannot be written to the body; secret values are used only under auth through a vault reference")
			}
			value, err := valueOf(typed[key], child(pointer, key), operation, depth+1, count)
			if err != nil {
				return Value{}, err
			}
			out.fields[key] = value
		}
		return out, nil
	case []any:
		return Value{}, invalid(pointer, "arrays are not supported; the body consists of objects, numbers, booleans, null and text")
	case string:
		if strings.ContainsAny(typed, "{}") {
			match := variableShape.FindStringSubmatch(typed)
			if match == nil {
				return Value{}, invalid(pointer, "text must be either a constant or a single {variable}; concatenation and expressions are not supported")
			}
			if !variables[match[1]] {
				return Value{}, invalid(pointer, "unknown variable; the allowed set is closed")
			}
			if match[1] == "remote_id" && operation == "ban" {
				return Value{}, invalid(pointer, "{remote_id} cannot be used in the ban operation")
			}
			return Value{kind: kindVariable, variable: match[1]}, nil
		}
		if len(typed) > 256 || strings.IndexFunc(typed, unicode.IsControl) >= 0 {
			return Value{}, invalid(pointer, "constant text must be at most 256 bytes and must not contain control characters")
		}
		if strings.HasPrefix(typed, "agent://") {
			return Value{}, invalid(pointer, "a vault reference may only be used under auth")
		}
		return Value{kind: kindLiteral, literal: typed}, nil
	case json.Number:
		if len(typed.String()) > 32 {
			return Value{}, invalid(pointer, "number is too long")
		}
		return Value{kind: kindLiteral, literal: typed}, nil
	case bool, nil:
		return Value{kind: kindLiteral, literal: typed}, nil
	}
	return Value{}, invalid(pointer, "unsupported JSON type")
}

func collect(value Value, used map[string]bool) {
	if value.kind == kindVariable {
		used[value.variable] = true
	}
	for _, field := range value.fields {
		collect(field, used)
	}
}

func acceptOf(node *object) ([]int, *TemplateError) {
	raw, present := node.fields["accept"]
	if !present {
		return nil, invalid(node.at("accept"), "required field missing")
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 || len(list) > 8 {
		return nil, invalid(node.at("accept"), "must be an array of 1-8 success codes")
	}
	out := make([]int, 0, len(list))
	for _, entry := range list {
		number, ok := entry.(json.Number)
		if !ok || !integerShape.MatchString(number.String()) {
			return nil, invalid(node.at("accept"), "success codes must be integers")
		}
		code, _ := strconv.Atoi(number.String())
		if code < 200 || code > 299 {
			return nil, invalid(node.at("accept"), "only 2xx codes may count as success; 404 and redirects cannot be success")
		}
		for _, seen := range out {
			if seen == code {
				return nil, invalid(node.at("accept"), "the same code is written twice")
			}
		}
		out = append(out, code)
	}
	return out, nil
}

func pointerOf(node *object, key string) (string, *TemplateError) {
	text, err := node.text(key)
	if err != nil {
		return "", err
	}
	if len(text) > 128 || !pointerShape.MatchString(text) {
		return "", invalid(node.at(key), "response path must be a JSON Pointer of the form /field/sub_field")
	}
	return text, nil
}

func statesOf(node *object, key string) ([]string, *TemplateError) {
	raw, present := node.fields[key]
	if !present {
		return nil, invalid(node.at(key), "required field missing")
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 || len(list) > 8 {
		return nil, invalid(node.at(key), "must be an array of 1-8 state names")
	}
	out := make([]string, 0, len(list))
	for _, entry := range list {
		text, ok := entry.(string)
		if !ok || !stateShape.MatchString(text) {
			return nil, invalid(node.at(key), "state names must be plain text of 1-40 characters")
		}
		for _, seen := range out {
			if seen == text {
				return nil, invalid(node.at(key), "the same state is written twice")
			}
		}
		out = append(out, text)
	}
	return out, nil
}
