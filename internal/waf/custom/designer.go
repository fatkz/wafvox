package custom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"time"

	"wafcore/internal/waf"
)

const (
	Format = "connector-template/v1"

	VerdictConfirmed = "confirmed"
	VerdictPending   = "pending"
	VerdictUnproven  = "unproven"
	VerdictRefused   = "refused"

	SampleAddress = "192.0.2.25"
	SampleReason  = "MANUAL_OPERATOR"
	sampleAction  = "act_preview_000000"
	sampleTTL     = 600
	mockLimit     = 16 << 10
)

var digestShape = regexp.MustCompile(`\A[0-9a-f]{64}\z`)

type Variable struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Example    string   `json:"example"`
	Header     bool     `json:"header"`
	Required   bool     `json:"required"`
	Operations []string `json:"operations"`
}

type AuthField struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Optional bool     `json:"optional"`
	Choices  []string `json:"choices"`
}

type AuthKind struct {
	Type   string      `json:"type"`
	Fields []AuthField `json:"fields"`
}

type Bounds struct {
	TimeoutMS     int `json:"timeout_ms"`
	MaxAttempts   int `json:"max_attempts"`
	MaxTTLSeconds int `json:"max_ttl_seconds"`
	AcceptCodes   int `json:"accept_codes"`
	States        int `json:"states"`
	BodyFields    int `json:"body_fields"`
	BodyDepth     int `json:"body_depth"`
	TemplateBytes int `json:"template_bytes"`
}

type Rules struct {
	Format    string              `json:"format"`
	Variables []Variable          `json:"variables"`
	Headers   []string            `json:"headers"`
	Auth      []AuthKind          `json:"auth"`
	Methods   map[string][]string `json:"methods"`
	Fields    map[string][]string `json:"fields"`
	Bounds    Bounds              `json:"bounds"`
}

func names(allowed map[string]string) []string {
	out := make([]string, 0, len(allowed))
	for _, name := range allowed {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func Catalogue() Rules {
	types := []struct {
		name    string
		kind    string
		example string
	}{
		{"ip", "address", SampleAddress},
		{"host", "hostname", "shop.example.com"},
		{"method", "http_method", "GET"},
		{"path", "path", "/search"},
		{"remaining_seconds", "integer", "600"},
		{"expires_at", "timestamp", "2027-01-01T00:10:00Z"},
		{"reason_code", "code", SampleReason},
		{"action_id", "identifier", sampleAction},
		{"operation_id", "identifier", sampleAction + "-ban"},
		{"remote_id", "identifier", "{remote_id}"},
	}
	out := Rules{Format: Format, Headers: names(templateHeaders), Methods: map[string][]string{}, Fields: map[string][]string{},
		Bounds: Bounds{TimeoutMS: 10000, MaxAttempts: 5, MaxTTLSeconds: 3600, AcceptCodes: 8, States: 8, BodyFields: bodyNodes, BodyDepth: bodyDepth, TemplateBytes: templateLimit}}
	for _, item := range types {
		required := false
		for _, name := range banVariables {
			required = required || name == item.name
		}
		operations := []string{"ban", "unban"}
		if item.name == "remote_id" {
			operations = []string{"unban"}
		}
		out.Variables = append(out.Variables, Variable{Name: item.name, Type: item.kind, Example: item.example, Header: headerVariables[item.name], Required: required, Operations: operations})
	}
	for name, methods := range operationMethods {
		out.Methods[name] = append([]string{}, methods...)
		out.Fields[name] = append([]string{}, operationFields[name]...)
	}
	reference := func(name string) AuthField { return AuthField{Name: name, Kind: "reference", Choices: []string{}} }
	choice := func(name string, allowed map[string]string, optional bool) AuthField {
		return AuthField{Name: name, Kind: "choice", Optional: optional, Choices: names(allowed)}
	}
	out.Auth = []AuthKind{
		{Type: "bearer", Fields: []AuthField{reference("secret_ref")}},
		{Type: "api_key_header", Fields: []AuthField{choice("header", keyHeaders, false), reference("secret_ref")}},
		{Type: "mtls", Fields: []AuthField{reference("cert_ref"), reference("key_ref")}},
		{Type: "oauth2_client_credentials", Fields: []AuthField{
			{Name: "token_url", Kind: "url", Choices: []string{}}, {Name: "client_id", Kind: "text", Choices: []string{}}, reference("client_secret_ref"),
			{Name: "scope", Kind: "text", Optional: true, Choices: []string{}},
		}},
		{Type: "hmac", Fields: []AuthField{
			reference("secret_ref"), choice("signature_header", signatureHeaders, false), choice("timestamp_header", timestampHeaders, false),
			{Name: "key_id", Kind: "text", Optional: true, Choices: []string{}}, choice("key_id_header", keyIDHeaders, true),
		}},
	}
	return out
}

func Starter(name, mode string, scope waf.Scope) *Template {
	variable := func(name string) Value { return Value{kind: kindVariable, variable: name} }
	idempotency := map[string]Value{"Idempotency-Key": variable("operation_id")}
	body := Value{kind: kindObject, fields: map[string]Value{
		"address": variable("ip"), "host": variable("host"), "method": variable("method"), "path": variable("path"),
		"ttl_seconds": variable("remaining_seconds"), "expires_at": variable("expires_at"), "reason_code": variable("reason_code"), "external_id": variable("action_id"),
	}}
	return &Template{
		Version: 1, Name: name, BaseURL: "https://waf.example.invalid", Mode: mode, Auth: Auth{Type: "bearer", SecretRef: "agent://secret/custom-waf"}, Scope: scope,
		TimeoutMS: 2000, MaxAttempts: 3, MaxTTLSeconds: sampleTTL,
		Ban:    Operation{Method: http.MethodPost, Path: "/api/v1/restrictions", Headers: idempotency, Body: &body, Accept: []int{201, 202}, RemoteIDPointer: "/data/id"},
		Status: Operation{Method: http.MethodGet, Path: "/api/v1/restrictions", RemoteID: true, Accept: []int{200}, StatePointer: "/data/state", Active: []string{"active"}, Removed: []string{"revoked", "expired"}},
		Unban:  Operation{Method: http.MethodDelete, Path: "/api/v1/restrictions", RemoteID: true, Headers: idempotency, Accept: []int{200, 202, 204}},
	}
}

type Design struct {
	Provider string
	REST     *Template
	Webhook  *WebhookTemplate
}

func Load(provider string, data []byte) (*Design, error) {
	switch provider {
	case ProviderREST:
		template, err := Parse(data)
		if err != nil {
			return nil, err
		}
		return &Design{Provider: provider, REST: template}, nil
	case ProviderWebhook:
		template, err := ParseWebhook(data)
		if err != nil {
			return nil, err
		}
		return &Design{Provider: provider, Webhook: template}, nil
	}
	return nil, invalid("/connector", "must be "+ProviderREST+" or "+ProviderWebhook)
}

func (d *Design) Export() ([]byte, error) {
	if d.REST != nil {
		return d.REST.Export()
	}
	return d.Webhook.Export()
}

func (d *Design) Mode() string {
	if d.REST != nil {
		return d.REST.Mode
	}
	return d.Webhook.Mode
}

func (d *Design) Scope() waf.Scope {
	if d.REST != nil {
		return d.REST.Scope
	}
	return d.Webhook.Scope
}

func (d *Design) Bind(mode string, scope waf.Scope) {
	if d.REST != nil {
		d.REST.Mode, d.REST.Scope = mode, scope
		return
	}
	d.Webhook.Mode, d.Webhook.Scope = mode, scope
}

func (d *Design) Compact() ([]byte, error) {
	exported, err := d.Export()
	if err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	if err := json.Compact(&buffer, exported); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func (d *Design) Digest() (string, error) {
	exported, err := d.Export()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(exported)
	return hex.EncodeToString(sum[:]), nil
}

func (d *Design) Pack() ([]byte, error) {
	compact, err := d.Compact()
	if err != nil {
		return nil, err
	}
	digest, err := d.Digest()
	if err != nil {
		return nil, err
	}
	return canonical(ordered{{"format", Format}, {"connector", d.Provider}, {"sha256", digest}, {"template", json.RawMessage(compact)}})
}

func Unpack(data []byte) (*Design, bool, error) {
	root, failure := document(data)
	if failure != nil {
		return nil, false, failure
	}
	if _, wrapped := root.fields["format"]; !wrapped {
		provider, err := root.text("connector")
		if err != nil {
			return nil, false, err
		}
		design, loadErr := Load(provider, data)
		return design, false, loadErr
	}
	if err := root.only("format", "connector", "sha256", "template"); err != nil {
		return nil, false, err
	}
	format, err := root.text("format")
	if err != nil {
		return nil, false, err
	}
	if format != Format {
		return nil, false, invalid("/format", "must be "+Format)
	}
	provider, err := root.text("connector")
	if err != nil {
		return nil, false, err
	}
	if provider != ProviderREST && provider != ProviderWebhook {
		return nil, false, invalid("/connector", "must be "+ProviderREST+" or "+ProviderWebhook)
	}
	claimed, err := root.text("sha256")
	if err != nil {
		return nil, false, err
	}
	if !digestShape.MatchString(claimed) {
		return nil, false, invalid("/sha256", "must be a lowercase SHA-256 digest of 64 hexadecimal digits")
	}
	inner, err := root.nested("template")
	if err != nil {
		return nil, false, err
	}
	raw, encodeErr := marshal(inner.fields)
	if encodeErr != nil {
		return nil, false, invalid("/template", "could not be read")
	}
	design, loadErr := Load(provider, raw)
	if loadErr != nil {
		var nested *TemplateError
		if errors.As(loadErr, &nested) {
			return nil, false, invalid("/template"+nested.Pointer, nested.Reason)
		}
		return nil, false, loadErr
	}
	digest, digestErr := design.Digest()
	if digestErr != nil {
		return nil, false, digestErr
	}
	if digest != claimed {
		return nil, false, invalid("/sha256", "digest does not match the template; the document was changed after export")
	}
	return design, true, nil
}

type Sample struct {
	IP         string `json:"ip"`
	ReasonCode string `json:"reason_code"`
	TTLSeconds int    `json:"ttl_seconds"`
	RemoteID   string `json:"remote_id"`
}

type Mock struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

type Simulation struct {
	Operation       string     `json:"operation"`
	Requests        []waf.Step `json:"requests"`
	Verdict         string     `json:"verdict"`
	Code            string     `json:"code"`
	Kind            string     `json:"kind,omitempty"`
	RemoteID        string     `json:"remote_id,omitempty"`
	State           string     `json:"state,omitempty"`
	Evidence        string     `json:"evidence"`
	FollowUp        string     `json:"follow_up,omitempty"`
	NetworkRequests int        `json:"network_requests"`
}

func (t *Template) sketch(now time.Time) *REST {
	clock := func() time.Time { return now }
	c := &REST{cfg: waf.Config{Mode: t.Mode, Scope: t.Scope}, deps: waf.Deps{Now: clock}, template: t, root: t.BaseURL}
	auth := t.Auth
	switch auth.Type {
	case "bearer":
		c.auth = &bearerAuth{ref: auth.SecretRef}
	case "api_key_header":
		c.auth = &keyAuth{ref: auth.SecretRef, header: auth.Header}
	case "hmac":
		c.auth = &hmacAuth{now: clock, ref: auth.SecretRef, signature: auth.SignatureHeader, timestamp: auth.TimestampHeader, keyID: auth.KeyID, keyHeader: auth.KeyIDHeader}
	case "oauth2_client_credentials":
		c.auth = &oauthAuth{now: clock, tokenURL: auth.TokenURL, clientID: auth.ClientID, ref: auth.ClientSecretRef, scope: auth.Scope}
	default:
		c.auth = mutualAuth{}
	}
	return c
}

func (s *Simulation) refuse(verdict string, err error) {
	s.Verdict, s.Code, s.Kind = verdict, waf.CodeOf(err), string(waf.KindOf(err))
}

func (t *Template) Simulate(operation string, sample Sample, mock Mock, now time.Time) (Simulation, error) {
	out := Simulation{Operation: operation, Requests: []waf.Step{}, Evidence: waf.EvidenceNone}
	target := map[string]*Operation{"ban": &t.Ban, "status": &t.Status, "unban": &t.Unban, "probe": t.Probe}[operation]
	if _, known := operationMethods[operation]; !known {
		return out, waf.Fail(waf.Unsupported, "OPERATION_UNKNOWN")
	}
	if target == nil {
		return out, waf.Fail(waf.Unsupported, "PROBE_NOT_CONFIGURED")
	}
	if mock.Status < 100 || mock.Status > 599 || len(mock.Body) > mockLimit {
		return out, waf.Fail(waf.Rejected, "MOCK_INVALID")
	}
	if sample.IP == "" {
		sample.IP = SampleAddress
	}
	if sample.ReasonCode == "" {
		sample.ReasonCode = SampleReason
	}
	if sample.TTLSeconds == 0 {
		sample.TTLSeconds = min(sampleTTL, t.MaxTTLSeconds)
	}
	address, err := netip.ParseAddr(sample.IP)
	switch {
	case err != nil || address.Zone() != "":
		return out, waf.Fail(waf.Rejected, "ADDRESS_INVALID")
	case !reasonShape.MatchString(sample.ReasonCode):
		return out, waf.Fail(waf.Rejected, "REASON_INVALID")
	case sample.TTLSeconds < 1 || sample.TTLSeconds > t.MaxTTLSeconds:
		return out, waf.Fail(waf.Rejected, "TTL_EXCEEDS_LIMIT")
	case sample.RemoteID != "" && !remoteShape.MatchString(sample.RemoteID):
		return out, waf.Fail(waf.Rejected, "REMOTE_REF_INVALID")
	}
	c := t.sketch(now)
	member := waf.Member{ActionID: sampleAction, OperationID: sampleAction + "-" + operation, IP: address.Unmap(), Scope: t.Scope, ReasonCode: sample.ReasonCode,
		RequestedAt: now, ExpiresAt: now.Add(time.Duration(sample.TTLSeconds) * time.Second)}
	step, err := c.step(operation, target, &values{member: member, now: now, ref: sample.RemoteID, placeholder: true})
	if err != nil {
		return out, err
	}
	out.Requests = append(c.auth.prelude(), step)
	for index := range out.Requests {
		out.Requests[index].Headers = waf.Mask(out.Requests[index].Headers)
	}
	body := bytes.TrimSpace(mock.Body)
	if string(body) == "null" {
		body = nil
	}
	answer := reply{status: mock.Status, body: body}
	accepted := accepts(target.Accept, mock.Status)
	missing := mock.Status == http.StatusNotFound && t.Status.AbsentOn404
	switch {
	case operation == "probe" && accepted:
		out.Verdict, out.Code = VerdictConfirmed, "PROBE_OK"
	case operation == "ban" && accepted:
		id, err := c.remoteID(answer)
		if err != nil {
			out.refuse(VerdictUnproven, err)
			break
		}
		out.Verdict, out.Code, out.RemoteID, out.Evidence, out.FollowUp = VerdictPending, "ACCEPTED_UNCONFIRMED", id, waf.EvidenceAccepted, "status"
		if mock.Status == http.StatusAccepted {
			out.Code = "ACCEPTED_ASYNC"
		}
	case operation == "status" && accepted:
		presence, err := c.state(answer)
		if err != nil {
			out.refuse(VerdictUnproven, err)
			break
		}
		if parsed, err := answer.document(); err == nil {
			if value, found := lookup(parsed, t.Status.StatePointer); found {
				out.State, _ = value.(string)
			}
		}
		switch presence {
		case waf.Present:
			out.Verdict, out.Code, out.Evidence = VerdictConfirmed, "MEMBERSHIP_ACTIVE", waf.EvidenceMembership
		case waf.Absent:
			out.Verdict, out.Code, out.Evidence = VerdictConfirmed, "MEMBERSHIP_REMOVED", waf.EvidenceRemoval
		default:
			out.Verdict, out.Code, out.Evidence, out.FollowUp = VerdictPending, "STATE_PENDING", waf.EvidenceAccepted, "status"
		}
	case operation == "unban" && accepted:
		out.Verdict, out.Code, out.Evidence, out.FollowUp = VerdictPending, "REMOVAL_ACCEPTED", waf.EvidenceAccepted, "status"
	case operation == "status" && missing, operation == "unban" && missing:
		out.Verdict, out.Code, out.Kind = VerdictUnproven, "NOT_FOUND_UNPROVEN", string(waf.Unknown)
		if t.Probe != nil {
			out.Code, out.FollowUp = "NOT_FOUND_NEEDS_PROOF", "probe"
		}
	default:
		out.refuse(VerdictRefused, c.failure(answer))
	}
	return out, nil
}
