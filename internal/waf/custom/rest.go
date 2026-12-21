package custom

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/egress"
)

var (
	endpointPath = regexp.MustCompile(`\A(/[A-Za-z0-9_-]+)*/?\z`)
	reasonShape  = regexp.MustCompile(`\A[A-Za-z0-9_-]{1,80}\z`)
)

type REST struct {
	cfg      waf.Config
	deps     waf.Deps
	template *Template
	root     string
	lane     string
	wire     wire
	auth     authenticator
}

type session struct {
	proven bool
}

type values struct {
	member      waf.Member
	now         time.Time
	ref         string
	placeholder bool
}

func init() {
	waf.Register(ProviderREST, New)
	waf.Register(ProviderWebhook, New)
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("connector requires a network client, a vault and a clock")
	}
	if len(cfg.Settings) != 0 {
		return nil, errors.New("custom connector accepts no settings; all configuration lives in the template")
	}
	if len(cfg.Template) == 0 {
		return nil, errors.New("custom connector requires a template")
	}
	switch cfg.Provider {
	case ProviderREST:
		connector, err := newREST(cfg, deps)
		if err != nil {
			return nil, err
		}
		return connector, nil
	case ProviderWebhook:
		connector, err := newWebhook(cfg, deps)
		if err != nil {
			return nil, err
		}
		return connector, nil
	}
	return nil, errors.New("custom connector does not recognise this provider")
}

func rootOf(fixed, endpoint string, client *http.Client) (string, string, error) {
	target, err := url.Parse(fixed)
	if err != nil {
		return "", "", errors.New("template address could not be resolved")
	}
	root := "https://" + target.Host
	if endpoint != "" {
		local, err := egress.Check(endpoint)
		if err != nil || local.RawQuery != "" || local.ForceQuery || !endpointPath.MatchString(local.Path) {
			return "", "", errors.New("local endpoint must have the form https://domain[:port][/prefix]")
		}
		root = "https://" + local.Host + strings.TrimRight(local.Path, "/")
	}
	if covered, guarded := egress.Covers(client, root); guarded && !covered {
		return "", "", errors.New("target address is not in this tenant's egress allowlist")
	}
	return root, target.Hostname(), nil
}

func agrees(cfg waf.Config, mode string, scope waf.Scope) error {
	if mode != cfg.Mode {
		return errors.New("template mode must match the connection mode")
	}
	if scope != cfg.Scope {
		return errors.New("template scope must match the connection scope")
	}
	return nil
}

func newREST(cfg waf.Config, deps waf.Deps) (*REST, error) {
	template, err := Parse(cfg.Template)
	if err != nil {
		return nil, err
	}
	if err := agrees(cfg, template.Mode, template.Scope); err != nil {
		return nil, err
	}
	root, host, err := rootOf(template.BaseURL, deps.Endpoint, deps.HTTP)
	if err != nil {
		return nil, err
	}
	c := &REST{cfg: cfg, deps: deps, template: template, root: root, lane: ProviderREST + ":" + host}
	c.wire = wire{client: deps.HTTP, timeout: time.Duration(template.TimeoutMS) * time.Millisecond}
	auth := template.Auth
	switch auth.Type {
	case "bearer":
		c.auth = &bearerAuth{secrets: deps.Secrets, ref: auth.SecretRef}
	case "api_key_header":
		c.auth = &keyAuth{secrets: deps.Secrets, ref: auth.SecretRef, header: auth.Header}
	case "hmac":
		c.auth = &hmacAuth{secrets: deps.Secrets, now: deps.Now, ref: auth.SecretRef, signature: auth.SignatureHeader, timestamp: auth.TimestampHeader, keyID: auth.KeyID, keyHeader: auth.KeyIDHeader}
	case "oauth2_client_credentials":
		if covered, guarded := egress.Covers(deps.HTTP, auth.TokenURL); guarded && !covered {
			return nil, errors.New("token address is not in this tenant's egress allowlist")
		}
		c.auth = &oauthAuth{secrets: deps.Secrets, now: deps.Now, client: deps.HTTP, tokenURL: auth.TokenURL, clientID: auth.ClientID, ref: auth.ClientSecretRef, scope: auth.Scope}
	case "mtls":
		client, err := mutualClient(deps.HTTP, deps.Secrets, auth.CertRef, auth.KeyRef)
		if err != nil {
			return nil, err
		}
		c.wire.client = client
		c.auth = mutualAuth{}
	}
	return c, nil
}

func (c *REST) Provider() string { return ProviderREST }

func (c *REST) Account() string { return c.lane }

func (c *REST) MaxAttempts() int { return c.template.MaxAttempts }

func (c *REST) Timeout() time.Duration { return c.wire.timeout }

func (c *REST) Capabilities() waf.Capabilities {
	return waf.Capabilities{
		ReadMembership: true,
		Block:          true,
		Remove:         true,
		LocalExpiry:    true,
		RouteScope:     false,
		IPv4:           true,
		IPv6:           true,
		Limits: []waf.Limit{
			{Code: "MEMBER_LISTING_NOT_SUPPORTED", Detail: "The custom REST product does not list records; it is queried only by the record id we created ourselves."},
			{Code: "SCOPE_NOT_VERIFIABLE", Detail: "The scope (domain, method, path) is written to the request, but it cannot be proven that the remote product enforces this scope."},
			{Code: "ENFORCEMENT_NOT_VERIFIABLE", Detail: "The active state only shows that the record exists; whether blocking is really enforced cannot be measured."},
			{Code: "PROVIDER_EXPIRY_NOT_TRUSTED", Detail: "The expiry time is reported to the remote product, but removal is always performed separately when the local duration ends."},
		},
		Permissions: []string{"restriction:create", "restriction:read", "restriction:delete"},
	}
}

func (c *REST) Members(ctx context.Context) ([]waf.Remote, error) {
	return nil, waf.Fail(waf.Unsupported, "MEMBER_LISTING_NOT_SUPPORTED")
}

func (v *values) get(name string) (any, error) {
	bad := waf.Fail(waf.Rejected, "VARIABLE_INVALID")
	switch name {
	case "action_id":
		if !actionShape.MatchString(v.member.ActionID) {
			return nil, bad
		}
		return v.member.ActionID, nil
	case "operation_id":
		if !operationShape.MatchString(v.member.OperationID) {
			return nil, bad
		}
		return v.member.OperationID, nil
	case "ip":
		if !v.member.IP.IsValid() || v.member.IP.Zone() != "" {
			return nil, bad
		}
		return v.member.IP.Unmap().String(), nil
	case "host":
		return v.member.Scope.Host, nil
	case "method":
		return v.member.Scope.Method, nil
	case "path":
		return v.member.Scope.Path, nil
	case "remaining_seconds":
		if v.member.ExpiresAt.IsZero() {
			return nil, bad
		}
		return max(int64(v.member.ExpiresAt.Sub(v.now)/time.Second), 0), nil
	case "expires_at":
		if v.member.ExpiresAt.IsZero() {
			return nil, bad
		}
		return v.member.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"), nil
	case "reason_code":
		if !reasonShape.MatchString(v.member.ReasonCode) {
			return nil, bad
		}
		return v.member.ReasonCode, nil
	case "remote_id":
		if v.placeholder && v.ref == "" {
			return "{remote_id}", nil
		}
		if !remoteShape.MatchString(v.ref) {
			return nil, bad
		}
		return v.ref, nil
	}
	return nil, bad
}

func (v *values) resolve(value Value) (any, error) {
	switch value.kind {
	case kindVariable:
		return v.get(value.variable)
	case kindObject:
		out := make(map[string]any, len(value.fields))
		for key, field := range value.fields {
			resolved, err := v.resolve(field)
			if err != nil {
				return nil, err
			}
			out[key] = resolved
		}
		return out, nil
	}
	return value.literal, nil
}

type planned struct {
	name      string
	operation *Operation
}

type request struct {
	method  string
	url     string
	headers map[string]string
	body    any
	payload []byte
}

func (c *REST) build(operation *Operation, v *values) (request, error) {
	out := request{method: operation.Method, url: c.root + operation.Path, headers: map[string]string{}}
	if operation.RemoteID {
		id, err := v.get("remote_id")
		if err != nil {
			return out, err
		}
		segment := id.(string)
		if !v.placeholder || v.ref != "" {
			segment = url.PathEscape(segment)
		}
		out.url += "/" + segment
	}
	for name, value := range operation.Headers {
		resolved, err := v.resolve(value)
		if err != nil {
			return out, err
		}
		out.headers[name] = resolved.(string)
	}
	if operation.Body != nil {
		body, err := v.resolve(*operation.Body)
		if err != nil {
			return out, err
		}
		payload, err := marshal(body)
		if err != nil {
			return out, waf.Fail(waf.Rejected, "VARIABLE_INVALID")
		}
		out.body, out.payload = body, payload
		out.headers["Content-Type"] = "application/json"
	}
	return out, nil
}

func (c *REST) run(ctx context.Context, operation *Operation, v *values) (reply, error) {
	built, err := c.build(operation, v)
	if err != nil {
		return reply{}, err
	}
	return c.wire.send(ctx, built.method, built.url, built.headers, built.payload, func(ctx context.Context, req *http.Request) error {
		return c.auth.sign(ctx, req, built.payload)
	})
}

func (c *REST) failure(r reply) error {
	switch {
	case r.status >= 300 && r.status < 400:
		return waf.Fail(waf.Rejected, "REDIRECT_REFUSED")
	case r.status == http.StatusNotFound:
		return waf.Fail(waf.Rejected, "UNEXPECTED_NOT_FOUND")
	case r.status < 300:
		return waf.Fail(waf.Unknown, "UNEXPECTED_STATUS")
	}
	if r.status == http.StatusUnauthorized {
		c.auth.rejected()
	}
	if failure := waf.FromHTTP(r.status, r.retry, c.deps.Now()); failure != nil {
		return failure
	}
	return waf.Fail(waf.Unknown, "UNEXPECTED_STATUS")
}

func (c *REST) admit(member waf.Member) (*values, error) {
	if member.Validate() != nil {
		return nil, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.cfg.Scope {
		return nil, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	now := c.deps.Now()
	remaining := member.ExpiresAt.Sub(now) / time.Second
	if remaining < 1 {
		return nil, waf.Fail(waf.Rejected, "RESTRICTION_EXPIRED")
	}
	if int64(remaining) > int64(c.template.MaxTTLSeconds) {
		return nil, waf.Fail(waf.Rejected, "TTL_EXCEEDS_LIMIT")
	}
	v := &values{member: member, now: now}
	if _, err := c.build(&c.template.Ban, v); err != nil {
		return nil, err
	}
	return v, nil
}

func handle(member waf.Member) (string, bool) {
	if member.Pending != "" {
		return member.Pending, true
	}
	return member.RemoteRef, member.Claimed && member.RemoteRef != ""
}

func (c *REST) held(member waf.Member) (*values, bool, error) {
	ref, ours := handle(member)
	if ref == "" {
		return nil, false, waf.Fail(waf.Unsupported, "REMOTE_REF_REQUIRED")
	}
	if !remoteShape.MatchString(ref) {
		return nil, false, waf.Fail(waf.Rejected, "REMOTE_REF_INVALID")
	}
	return &values{member: member, now: c.deps.Now(), ref: ref}, ours, nil
}

func (c *REST) remoteID(r reply) (string, error) {
	document, err := r.document()
	if err != nil {
		return "", err
	}
	value, found := lookup(document, c.template.Ban.RemoteIDPointer)
	if !found {
		return "", waf.Fail(waf.Unknown, "REMOTE_ID_MISSING")
	}
	id, ok := value.(string)
	if !ok || !remoteShape.MatchString(id) {
		return "", waf.Fail(waf.Unknown, "REMOTE_ID_INVALID")
	}
	return id, nil
}

func (c *REST) state(r reply) (waf.Presence, error) {
	document, err := r.document()
	if err != nil {
		return "", err
	}
	value, found := lookup(document, c.template.Status.StatePointer)
	if !found {
		return "", waf.Fail(waf.Unknown, "STATE_MISSING")
	}
	state, ok := value.(string)
	if !ok || !stateShape.MatchString(state) {
		return "", waf.Fail(waf.Unknown, "STATE_INVALID")
	}
	for _, active := range c.template.Status.Active {
		if state == active {
			return waf.Present, nil
		}
	}
	for _, removed := range c.template.Status.Removed {
		if state == removed {
			return waf.Absent, nil
		}
	}
	return waf.Pending, nil
}

func (c *REST) prove(ctx context.Context, proof *session) error {
	if c.template.Probe == nil {
		return waf.Fail(waf.Unknown, "NOT_FOUND_UNPROVEN")
	}
	r, err := c.run(ctx, c.template.Probe, &values{now: c.deps.Now()})
	if err != nil {
		return err
	}
	if accepts(c.template.Probe.Accept, r.status) {
		proof.proven = true
		return nil
	}
	if r.status == http.StatusUnauthorized || r.status == http.StatusForbidden || r.status == http.StatusTooManyRequests || r.status >= 500 {
		return c.failure(r)
	}
	return waf.Fail(waf.Unknown, "NOT_FOUND_UNPROVEN")
}

func (c *REST) read(ctx context.Context, proof *session, v *values) (waf.Presence, error) {
	operation := &c.template.Status
	for attempt := range 2 {
		r, err := c.run(ctx, operation, v)
		if err != nil {
			return "", err
		}
		if accepts(operation.Accept, r.status) {
			presence, err := c.state(r)
			if err != nil {
				return "", err
			}
			proof.proven = true
			return presence, nil
		}
		if r.status != http.StatusNotFound || !operation.AbsentOn404 {
			return "", c.failure(r)
		}
		if proof.proven {
			return waf.Absent, nil
		}
		if attempt > 0 {
			break
		}
		if err := c.prove(ctx, proof); err != nil {
			return "", err
		}
	}
	return "", waf.Fail(waf.Unknown, "NOT_FOUND_UNPROVEN")
}

func (c *REST) report(presence waf.Presence, owner waf.Owner, ref string) waf.Status {
	out := waf.Status{Presence: presence, Owner: owner, RemoteRef: ref, CheckedAt: c.deps.Now()}
	switch presence {
	case waf.Present:
		out.Evidence = waf.EvidenceMembership
	case waf.Absent:
		out.Evidence = waf.EvidenceRemoval
	default:
		out.Evidence, out.Operation = waf.EvidenceAccepted, ref
	}
	return out
}

func (c *REST) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	v, err := c.admit(member)
	if err != nil {
		return waf.Status{}, err
	}
	proof := &session{}
	if ref, ours := handle(member); ours {
		if !remoteShape.MatchString(ref) {
			return waf.Status{}, waf.Fail(waf.Rejected, "REMOTE_REF_INVALID")
		}
		v.ref = ref
		presence, err := c.read(ctx, proof, v)
		if err != nil {
			return waf.Status{}, err
		}
		if presence != waf.Absent {
			return c.report(presence, waf.OwnerOurs, ref), nil
		}
		v.ref = ""
	}
	r, err := c.run(ctx, &c.template.Ban, v)
	if err != nil {
		return waf.Status{}, err
	}
	if !accepts(c.template.Ban.Accept, r.status) {
		return waf.Status{}, c.failure(r)
	}
	proof.proven = true
	id, err := c.remoteID(r)
	if err != nil {
		return waf.Status{}, err
	}
	if r.status != http.StatusAccepted {
		v.ref = id
		if presence, err := c.read(ctx, proof, v); err == nil && presence == waf.Present {
			return c.report(waf.Present, waf.OwnerOurs, id), nil
		}
	}
	return c.report(waf.Pending, waf.OwnerOurs, id), nil
}

func (c *REST) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	v, ours, err := c.held(member)
	if err != nil {
		return waf.Status{}, err
	}
	presence, err := c.read(ctx, &session{}, v)
	if err != nil {
		return waf.Status{}, err
	}
	owner := waf.OwnerUnknown
	if ours {
		owner = waf.OwnerOurs
	}
	return c.report(presence, owner, v.ref), nil
}

func (c *REST) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	v, ours, err := c.held(member)
	if err != nil {
		return waf.Status{}, err
	}
	proof := &session{}
	presence, err := c.read(ctx, proof, v)
	if !ours {
		if err != nil {
			return waf.Status{}, err
		}
		if presence == waf.Absent {
			return c.report(waf.Absent, waf.OwnerUnknown, v.ref), nil
		}
		return c.report(waf.Present, waf.OwnerForeign, v.ref), nil
	}
	if err != nil && waf.CodeOf(err) != "NOT_FOUND_UNPROVEN" {
		return waf.Status{}, err
	}
	if err == nil && presence == waf.Absent {
		return c.report(waf.Absent, waf.OwnerOurs, v.ref), nil
	}
	r, err := c.run(ctx, &c.template.Unban, v)
	if err != nil {
		return waf.Status{}, err
	}
	if !accepts(c.template.Unban.Accept, r.status) {
		if r.status != http.StatusNotFound || !c.template.Status.AbsentOn404 || !proof.proven {
			return waf.Status{}, c.failure(r)
		}
		presence, err := c.read(ctx, proof, v)
		if err != nil {
			return waf.Status{}, err
		}
		if presence != waf.Absent {
			return waf.Status{}, c.failure(r)
		}
		return c.report(waf.Absent, waf.OwnerOurs, v.ref), nil
	}
	proof.proven = true
	if presence, err := c.read(ctx, proof, v); err == nil && presence == waf.Absent {
		return c.report(waf.Absent, waf.OwnerOurs, v.ref), nil
	}
	return c.report(waf.Pending, waf.OwnerOurs, v.ref), nil
}

func (c *REST) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	report := waf.Report{Granted: []string{}, Missing: []string{}, ScopeIssues: []waf.Limit{}, Capabilities: c.Capabilities(), CheckedAt: c.deps.Now()}
	if scope != c.cfg.Scope {
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "SCOPE_MISMATCH", Detail: "The tested scope is not the same as the scope of this connection."})
	}
	report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "SCOPE_NOT_VERIFIABLE", Detail: "It cannot be proven through the API that the remote product bound the rule to this scope."})
	if c.template.Probe == nil {
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "PROBE_NOT_CONFIGURED", Detail: "The template has no read-only probe operation; reachability and credentials cannot be tested without writing."})
		return report, nil
	}
	r, err := c.run(ctx, c.template.Probe, &values{now: c.deps.Now()})
	if err != nil {
		if waf.KindOf(err) == waf.Temporary {
			return report, nil
		}
		return report, err
	}
	report.Reachable = true
	report.Authorized = accepts(c.template.Probe.Accept, r.status)
	if !report.Authorized {
		if r.status == http.StatusUnauthorized {
			c.auth.rejected()
		}
		report.Missing = append(report.Missing, c.Capabilities().Permissions...)
	}
	return report, nil
}

func (c *REST) step(name string, operation *Operation, v *values) (waf.Step, error) {
	built, err := c.build(operation, v)
	if err != nil {
		return waf.Step{}, err
	}
	headers := c.auth.preview(v.now)
	for name, value := range built.headers {
		headers[name] = value
	}
	return waf.Step{Operation: name, Method: built.method, URL: built.url, Headers: headers, Body: built.body}, nil
}

func (c *REST) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	ref, _ := handle(member)
	if ref != "" && !remoteShape.MatchString(ref) {
		return nil, waf.Fail(waf.Rejected, "REMOTE_REF_INVALID")
	}
	v := &values{member: member, now: c.deps.Now(), ref: ref, placeholder: true}
	var plan []planned
	switch operation {
	case waf.OpAdd:
		if _, err := c.admit(member); err != nil {
			return nil, err
		}
		plan = []planned{{"ban", &c.template.Ban}, {"status", &c.template.Status}}
	case waf.OpStatus:
		plan = []planned{{"status", &c.template.Status}}
	case waf.OpRemove:
		plan = []planned{{"unban", &c.template.Unban}, {"status", &c.template.Status}}
	default:
		return nil, waf.Fail(waf.Unsupported, "OPERATION_UNKNOWN")
	}
	steps := c.auth.prelude()
	for _, item := range plan {
		step, err := c.step(item.name, item.operation, v)
		if err != nil {
			return nil, err
		}
		steps = append(steps, step)
	}
	return steps, nil
}
