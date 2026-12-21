package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
)

const (
	Format        = 1
	CRSVersion    = "4.25.0"
	signatureTag  = "waf-policy-bundle-v1\n"
	maxBundleSize = 4 << 20
)

type Bundle struct {
	Format      int       `json:"format"`
	Version     string    `json:"version"`
	Tenant      string    `json:"tenant"`
	Environment string    `json:"environment"`
	IssuedAt    time.Time `json:"issued_at"`
	Site        Site      `json:"site"`
	Security    Security  `json:"security"`
	Routes      []Route   `json:"routes"`
	Serial      int64     `json:"serial,omitempty"`
}

type Site struct {
	ID       string   `json:"id"`
	Hosts    []string `json:"hosts"`
	Origin   Origin   `json:"origin"`
	Learning bool     `json:"learning,omitempty"`
}

type Origin struct {
	URL        string `json:"url"`
	ServerName string `json:"server_name"`
}

type Security struct {
	CRSVersion       string `json:"crs_version"`
	Paranoia         int    `json:"paranoia"`
	AnomalyThreshold int    `json:"anomaly_threshold"`
}

type Route struct {
	ID              string      `json:"id"`
	Method          string      `json:"method"`
	Path            string      `json:"path"`
	Mode            string      `json:"mode"`
	Description     string      `json:"description,omitempty"`
	Session         string      `json:"session,omitempty"`
	Stream          string      `json:"stream,omitempty"`
	PathParams      []Param     `json:"path_params,omitempty"`
	Query           []Param     `json:"query"`
	AdditionalQuery string      `json:"additional_query"`
	Headers         []Param     `json:"headers,omitempty"`
	Body            *Body       `json:"body,omitempty"`
	Response        *Response   `json:"response,omitempty"`
	Rules           []Rule      `json:"rules,omitempty"`
	Exclusions      []Exclusion `json:"exclusions,omitempty"`
	RateLimit       *RateLimit  `json:"rate_limit,omitempty"`
}

type Body struct {
	Kind       string  `json:"kind"`
	MaxBytes   int     `json:"max_bytes"`
	Required   bool    `json:"required"`
	Additional string  `json:"additional"`
	Fields     []Param `json:"fields"`
	Files      []File  `json:"files,omitempty"`
	Upload     *Upload `json:"upload,omitempty"`
}

const MaxInspectedBody = 64 << 10

const BodyMultipart = "multipart"

const (
	MaxUploadBody            = 16 << 20
	MaxUploadPixels          = 40_000_000
	MaxUploadSide            = 16384
	MaxInspectedResponse     = 1 << 20
	DefaultInspectedResponse = 64 << 10
	UncheckedHold            = "hold"
	UncheckedForward         = "forward"
)

var (
	FileTypes     = []string{"image/jpeg", "image/png"}
	ResponseMedia = regexp.MustCompile(`^application/([a-z0-9.-]+\+)?json$`)
	fileName      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
)

func (r Response) Limit() int {
	if r.MaxBytes > 0 {
		return r.MaxBytes
	}
	return DefaultInspectedResponse
}

func (r Response) Hold() bool {
	return r.Unchecked == UncheckedHold
}

func (r Response) Status(code int) bool {
	return len(r.Statuses) == 0 || slices.Contains(r.Statuses, code)
}

func (r Response) Media(mediaType string) bool {
	if len(r.MediaTypes) == 0 {
		return ResponseMedia.MatchString(mediaType)
	}
	return slices.Contains(r.MediaTypes, mediaType)
}

type File struct {
	Name      string   `json:"name"`
	Required  bool     `json:"required"`
	Types     []string `json:"types"`
	MaxBytes  int      `json:"max_bytes"`
	MaxPixels int64    `json:"max_pixels"`
	MaxWidth  int      `json:"max_width"`
	MaxHeight int      `json:"max_height"`
}

type Upload struct {
	AsyncOverBytes int `json:"async_over_bytes"`
	JobTTLSeconds  int `json:"job_ttl_seconds"`
}

type Response struct {
	Fields        []string `json:"fields"`
	Statuses      []int    `json:"statuses,omitempty"`
	MediaTypes    []string `json:"media_types,omitempty"`
	MaxBytes      int      `json:"max_bytes,omitempty"`
	Unchecked     string   `json:"unchecked,omitempty"`
	CanaryDigests []string `json:"canary_digests,omitempty"`
	Secrets       bool     `json:"secrets,omitempty"`
}

const WhenPlainText = "plain_text"

type Exclusion struct {
	Rule      int        `json:"rule"`
	Field     string     `json:"field"`
	When      string     `json:"when,omitempty"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type Param struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Required  bool     `json:"required"`
	Multi     bool     `json:"multi"`
	MinLength *int     `json:"min_length,omitempty"`
	MaxLength *int     `json:"max_length,omitempty"`
	Minimum   *int64   `json:"minimum,omitempty"`
	Maximum   *int64   `json:"maximum,omitempty"`
	Enum      []string `json:"enum,omitempty"`
	Pattern   string   `json:"pattern,omitempty"`
	Deny      []string `json:"deny,omitempty"`
	Revision  int      `json:"revision,omitempty"`
	Purpose   string   `json:"purpose,omitempty"`
	Review    bool     `json:"review,omitempty"`
	Automatic bool     `json:"-"`
}

type Rule struct {
	ID       string `json:"id"`
	Expr     string `json:"expr"`
	Kind     string `json:"kind"`
	Reason   string `json:"reason"`
	Field    string `json:"field,omitempty"`
	Family   string `json:"family,omitempty"`
	Severity string `json:"severity,omitempty"`
}

type Scope struct {
	Tenant      string
	Environment string
	Site        string
}

type Envelope struct {
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

var (
	identifier    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	versionID     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$`)
	hostname      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	paramName     = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,128}$`)
	reasonCode    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,99}$`)
	exclusionName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	pathShape     = regexp.MustCompile(`^(/([A-Za-z0-9._~-]+|\{[a-z][a-z0-9_]{0,31}\}))+$|^/$`)
	headerName    = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	responsePath  = regexp.MustCompile(`^[A-Za-z0-9_-]+(\[\])?(\.[A-Za-z0-9_-]+(\[\])?)*$`)
	canaryShape   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	promptCall    = regexp.MustCompile(`\bprompt_injection\s*\(`)
)

const (
	ReviewNameLength    = 64
	DenyPromptInjection = "prompt_injection"
	MaxCanaries         = 16
	CanaryPrefix        = "wvxc-"
	CanaryTokenLength   = 32
)

var (
	Methods     = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"}
	ParamTypes  = []string{"string", "integer", "number", "boolean"}
	BodyKinds   = []string{"json", "form", BodyMultipart}
	DenyClasses = []string{"html_tag", "control", DenyPromptInjection}
	Severities  = []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}

	SessionEvents    = []string{"renew", "revoke"}
	ForbiddenHeaders = []string{"cookie", "set-cookie", "authorization", "proxy-authorization", "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "x-request-id", "forwarded", "x-real-ip"}
)

var ReviewMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}

func TemplateName(segment string) (string, bool) {
	if len(segment) > 2 && segment[0] == '{' && segment[len(segment)-1] == '}' {
		return segment[1 : len(segment)-1], true
	}
	return "", false
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func (p Param) validate() error {
	if !paramName.MatchString(p.Name) {
		return fmt.Errorf("invalid parameter name: %q", p.Name)
	}
	if !contains(ParamTypes, p.Type) {
		return fmt.Errorf("%s: unsupported type: %q", p.Name, p.Type)
	}
	if p.Revision < 0 || p.Revision > 9999 {
		return fmt.Errorf("%s: invalid version", p.Name)
	}
	if utf8.RuneCountInString(p.Purpose) > 300 || strings.ContainsAny(p.Purpose, "\x00\r\n") {
		return fmt.Errorf("%s: purpose text is too long or contains a line break", p.Name)
	}
	if p.Review && (p.Type != "string" || strings.TrimSpace(p.Purpose) == "" || aisample.Sensitive(p.Name) || ai.SensitiveFieldName(p.Name)) {
		return fmt.Errorf("%s: only a string field with a purpose and a name that is not sensitive can be offered for review", p.Name)
	}
	if p.Review && len(p.Name) > ReviewNameLength {
		return fmt.Errorf("%s: a field offered for review needs a name of at most %d characters", p.Name, ReviewNameLength)
	}
	if p.Review && p.Multi {
		return fmt.Errorf("%s: a multi-valued field cannot be offered for review", p.Name)
	}
	if p.MinLength != nil && (*p.MinLength < 0 || *p.MinLength > 2048) || p.MaxLength != nil && (*p.MaxLength < 0 || *p.MaxLength > 2048) {
		return fmt.Errorf("%s: invalid length limit", p.Name)
	}
	if p.MinLength != nil && p.MaxLength != nil && *p.MinLength > *p.MaxLength {
		return fmt.Errorf("%s: length range is reversed", p.Name)
	}
	if p.Minimum != nil && p.Maximum != nil && *p.Minimum > *p.Maximum {
		return fmt.Errorf("%s: number range is reversed", p.Name)
	}
	if p.Type != "string" && (p.MinLength != nil || p.MaxLength != nil || p.Pattern != "" || len(p.Deny) > 0) {
		return fmt.Errorf("%s is not a string and cannot carry string constraints", p.Name)
	}
	if p.Type != "integer" && p.Type != "number" && (p.Minimum != nil || p.Maximum != nil) {
		return fmt.Errorf("%s is not a number and cannot carry a number range", p.Name)
	}
	if p.Type == "boolean" && len(p.Enum) > 0 {
		return fmt.Errorf("%s is a boolean and cannot carry an allowed value list", p.Name)
	}
	if len(p.Enum) > 64 {
		return fmt.Errorf("%s: allowed value list is too long", p.Name)
	}
	for _, value := range p.Enum {
		if len(value) > 256 {
			return fmt.Errorf("%s: allowed value is too long", p.Name)
		}
	}
	if len(p.Pattern) > 256 {
		return fmt.Errorf("%s: pattern is too long", p.Name)
	}
	if p.Pattern != "" {
		if _, err := regexp.Compile(p.Pattern); err != nil {
			return fmt.Errorf("%s: pattern does not compile", p.Name)
		}
	}
	for index, class := range p.Deny {
		if !contains(DenyClasses, class) {
			return fmt.Errorf("%s: unknown forbidden class: %q", p.Name, class)
		}
		if slices.Contains(p.Deny[:index], class) {
			return fmt.Errorf("%s: forbidden class %q is listed twice", p.Name, class)
		}
	}
	return nil
}

func CanaryDigest(token string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(token)))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (r Response) validateLeaks() error {
	if len(r.CanaryDigests) > MaxCanaries {
		return fmt.Errorf("at most %d canaries are accepted", MaxCanaries)
	}
	for index, canary := range r.CanaryDigests {
		if !canaryShape.MatchString(canary) {
			return fmt.Errorf("canary %d must be a sha256: digest of 64 lowercase hex characters", index+1)
		}
		if slices.Contains(r.CanaryDigests[:index], canary) {
			return fmt.Errorf("canary %d is listed twice", index+1)
		}
	}
	return nil
}

func (r Rule) validate() error {
	if !identifier.MatchString(r.ID) {
		return fmt.Errorf("invalid rule ID: %q", r.ID)
	}
	if r.Expr == "" || len(r.Expr) > 2048 {
		return fmt.Errorf("%s: expression is empty or too long", r.ID)
	}
	if promptCall.MatchString(r.Expr) {
		return fmt.Errorf("%s: prompt_injection can be used only as the forbidden class of a field, not in a rule expression", r.ID)
	}
	if !reasonCode.MatchString(r.Reason) {
		return fmt.Errorf("%s: invalid reason code", r.ID)
	}
	switch r.Kind {
	case "validation":
		if r.Family != "" || r.Severity != "" {
			return fmt.Errorf("%s is a validation rule and cannot carry a family or severity", r.ID)
		}
	case "security":
		if !identifier.MatchString(r.Family) || !contains(Severities, r.Severity) {
			return fmt.Errorf("%s: invalid family or severity", r.ID)
		}
	default:
		return fmt.Errorf("%s: unknown rule kind: %q", r.ID, r.Kind)
	}
	if len(r.Field) > 200 {
		return fmt.Errorf("%s: field name is too long", r.ID)
	}
	return nil
}

func (r Route) validate() error {
	if !identifier.MatchString(r.ID) {
		return fmt.Errorf("invalid route ID: %q", r.ID)
	}
	if !contains(Methods, r.Method) {
		return fmt.Errorf("%s: unsupported method: %q", r.ID, r.Method)
	}
	if len(r.Path) > 512 || !pathShape.MatchString(r.Path) {
		return fmt.Errorf("%s: invalid path template: %q", r.ID, r.Path)
	}
	for _, segment := range strings.Split(r.Path, "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("%s: path template contains a dot segment", r.ID)
		}
	}
	if r.Mode != "enforce" && r.Mode != "observe" {
		return fmt.Errorf("%s: invalid mode: %q", r.ID, r.Mode)
	}
	if r.AdditionalQuery != "reject" && r.AdditionalQuery != "allow" {
		return fmt.Errorf("%s: invalid additional field policy: %q", r.ID, r.AdditionalQuery)
	}
	if len(r.Query) > 64 || len(r.Rules) > 64 {
		return fmt.Errorf("%s carries too many parameters or rules", r.ID)
	}
	seen := map[string]bool{}
	for _, param := range r.Query {
		if err := param.validate(); err != nil {
			return fmt.Errorf("%s: %w", r.ID, err)
		}
		if seen[param.Name] {
			return fmt.Errorf("%s: duplicate parameter: %s", r.ID, param.Name)
		}
		seen[param.Name] = true
	}
	if utf8.RuneCountInString(r.Description) > 500 || strings.ContainsAny(r.Description, "\x00\r\n") {
		return fmt.Errorf("%s: description is too long or contains a line break", r.ID)
	}
	if r.Session != "" && !contains(SessionEvents, r.Session) {
		return fmt.Errorf("%s: invalid session event: %q", r.ID, r.Session)
	}
	if err := r.RateLimit.validate(); err != nil {
		return fmt.Errorf("%s: %w", r.ID, err)
	}
	placeholders := map[string]bool{}
	for _, segment := range strings.Split(r.Path, "/") {
		if name, ok := TemplateName(segment); ok {
			if placeholders[name] {
				return fmt.Errorf("%s: duplicate parameter in path template: %s", r.ID, name)
			}
			placeholders[name] = true
		}
	}
	if len(r.PathParams) != len(placeholders) {
		return fmt.Errorf("%s: path parameters do not match the template", r.ID)
	}
	for _, param := range r.PathParams {
		if err := param.validate(); err != nil {
			return fmt.Errorf("%s: %w", r.ID, err)
		}
		if !placeholders[param.Name] {
			return fmt.Errorf("%s: path template has no parameter %s", r.ID, param.Name)
		}
		if param.Multi {
			return fmt.Errorf("%s: path parameter %s cannot be multi-valued", r.ID, param.Name)
		}
		if seen[param.Name] {
			return fmt.Errorf("%s: duplicate parameter: %s", r.ID, param.Name)
		}
		seen[param.Name] = true
		delete(placeholders, param.Name)
	}
	if len(r.Headers) > 16 {
		return fmt.Errorf("%s carries too many header rules", r.ID)
	}
	for _, param := range r.Headers {
		if err := param.validate(); err != nil {
			return fmt.Errorf("%s: %w", r.ID, err)
		}
		if param.Review {
			return fmt.Errorf("%s: header %s cannot be offered for review", r.ID, param.Name)
		}
		lower := strings.ToLower(param.Name)
		if !headerName.MatchString(param.Name) || contains(ForbiddenHeaders, lower) || strings.HasPrefix(lower, "x-forwarded-") {
			return fmt.Errorf("%s: header name is not allowed: %q", r.ID, param.Name)
		}
		if seen[lower] || seen["\x00"+lower] {
			return fmt.Errorf("%s: duplicate header or parameter name: %s", r.ID, param.Name)
		}
		seen["\x00"+lower] = true
	}
	for _, param := range append(append([]Param{}, r.Query...), r.PathParams...) {
		if seen["\x00"+strings.ToLower(param.Name)] {
			return fmt.Errorf("%s: a header and a parameter share the same name: %s", r.ID, param.Name)
		}
	}
	if r.Response != nil {
		if len(r.Response.Fields) == 0 || len(r.Response.Fields) > 256 {
			return fmt.Errorf("%s: response field list is empty or too long", r.ID)
		}
		if len(r.Response.Statuses) > 32 {
			return fmt.Errorf("%s: too many response status codes", r.ID)
		}
		for index, code := range r.Response.Statuses {
			if code < 100 || code > 599 || slices.Contains(r.Response.Statuses[:index], code) {
				return fmt.Errorf("%s: invalid or duplicate response status: %d", r.ID, code)
			}
		}
		if len(r.Response.MediaTypes) > 8 {
			return fmt.Errorf("%s: too many response media types", r.ID)
		}
		for index, media := range r.Response.MediaTypes {
			if !ResponseMedia.MatchString(media) || slices.Contains(r.Response.MediaTypes[:index], media) {
				return fmt.Errorf("%s: invalid or duplicate response media type: %q", r.ID, media)
			}
		}
		if r.Response.MaxBytes < 0 || r.Response.MaxBytes > MaxInspectedResponse {
			return fmt.Errorf("%s: response limit must be between 1 and %d bytes", r.ID, MaxInspectedResponse)
		}
		if r.Response.Unchecked != "" && r.Response.Unchecked != UncheckedHold && r.Response.Unchecked != UncheckedForward {
			return fmt.Errorf("%s: invalid policy for responses that cannot be inspected: %q", r.ID, r.Response.Unchecked)
		}
		if err := r.Response.validateLeaks(); err != nil {
			return fmt.Errorf("%s: response %w", r.ID, err)
		}
		listed := map[string]bool{}
		for _, field := range r.Response.Fields {
			if len(field) > 200 || !responsePath.MatchString(field) {
				return fmt.Errorf("%s: invalid response field: %q", r.ID, field)
			}
			if listed[field] {
				return fmt.Errorf("%s: duplicate response field: %s", r.ID, field)
			}
			listed[field] = true
		}
	}
	if r.Body != nil {
		if !contains(BodyKinds, r.Body.Kind) {
			return fmt.Errorf("%s: unsupported body kind: %q", r.ID, r.Body.Kind)
		}
		if r.Method == "GET" || r.Method == "HEAD" || r.Method == "OPTIONS" {
			return fmt.Errorf("%s: the method cannot carry a body definition", r.ID)
		}
		limit := MaxInspectedBody
		if r.Body.Kind == BodyMultipart {
			limit = MaxUploadBody
			if len(r.Body.Files) == 0 || len(r.Body.Files) > 8 {
				return fmt.Errorf("%s: a multipart body needs between 1 and 8 file definitions", r.ID)
			}
			if r.Body.Additional != "reject" {
				return fmt.Errorf("%s: a multipart body cannot accept undeclared parts", r.ID)
			}
		} else if len(r.Body.Files) > 0 || r.Body.Upload != nil {
			return fmt.Errorf("%s: files and upload options need a multipart body", r.ID)
		}
		if r.Body.MaxBytes < 1 || r.Body.MaxBytes > limit {
			return fmt.Errorf("%s: body limit must be between 1 and %d bytes", r.ID, limit)
		}
		if r.Body.Upload != nil {
			if r.Body.Upload.AsyncOverBytes < 0 || r.Body.Upload.AsyncOverBytes > MaxUploadBody || r.Body.Upload.JobTTLSeconds < 30 || r.Body.Upload.JobTTLSeconds > 3600 {
				return fmt.Errorf("%s: invalid upload options", r.ID)
			}
		}
		for index, file := range r.Body.Files {
			if !fileName.MatchString(file.Name) {
				return fmt.Errorf("%s: invalid file field name: %q", r.ID, file.Name)
			}
			for _, earlier := range r.Body.Files[:index] {
				if earlier.Name == file.Name {
					return fmt.Errorf("%s: the same name is defined twice: %s", r.ID, file.Name)
				}
			}
			if file.MaxBytes < 1 || file.MaxBytes > r.Body.MaxBytes {
				return fmt.Errorf("%s: file %s needs a byte limit within the body limit", r.ID, file.Name)
			}
			if file.MaxPixels < 1 || file.MaxPixels > MaxUploadPixels || file.MaxWidth < 1 || file.MaxWidth > MaxUploadSide || file.MaxHeight < 1 || file.MaxHeight > MaxUploadSide {
				return fmt.Errorf("%s: file %s needs pixel, width and height limits", r.ID, file.Name)
			}
			if len(file.Types) == 0 || len(file.Types) > len(FileTypes) {
				return fmt.Errorf("%s: file %s needs accepted types", r.ID, file.Name)
			}
			for position, kind := range file.Types {
				if !contains(FileTypes, kind) || slices.Contains(file.Types[:position], kind) {
					return fmt.Errorf("%s: file %s has an unsupported or duplicate type: %q", r.ID, file.Name, kind)
				}
			}
		}
		if r.Body.Additional != "reject" && r.Body.Additional != "allow" {
			return fmt.Errorf("%s: invalid body additional field policy: %q", r.ID, r.Body.Additional)
		}
		if len(r.Body.Fields) > 128 {
			return fmt.Errorf("%s carries too many body fields", r.ID)
		}
		fields := map[string]bool{}
		for _, field := range r.Body.Fields {
			if field.Multi && (r.Body.Kind == "json" || r.Body.Kind == BodyMultipart) {
				return fmt.Errorf("%s: a JSON or multipart field cannot be multi-valued: %s", r.ID, field.Name)
			}
			if err := field.validate(); err != nil {
				return fmt.Errorf("%s: %w", r.ID, err)
			}
			if fields[field.Name] || seen[field.Name] {
				return fmt.Errorf("%s: the same name is defined twice: %s", r.ID, field.Name)
			}
			for _, file := range r.Body.Files {
				if file.Name == field.Name {
					return fmt.Errorf("%s: the same name is defined twice: %s", r.ID, field.Name)
				}
			}
			fields[field.Name] = true
		}
	}
	if !contains(ReviewMethods, r.Method) {
		for _, param := range append(append([]Param{}, r.Query...), r.PathParams...) {
			if param.Review {
				return fmt.Errorf("%s: a %s route cannot offer %s for review", r.ID, r.Method, param.Name)
			}
		}
	}
	if err := r.validateStream(); err != nil {
		return err
	}
	if len(r.Exclusions) > 32 {
		return fmt.Errorf("%s carries too many rule exclusions", r.ID)
	}
	for index, exclusion := range r.Exclusions {
		if exclusion.Rule < 900000 || exclusion.Rule > 999999 || !r.excludable(exclusion.Field, seen) {
			return fmt.Errorf("%s: rule exclusion is not bound to a defined field and a rule ID", r.ID)
		}
		if strings.TrimSpace(exclusion.Reason) == "" || len(exclusion.Reason) > 250 {
			return fmt.Errorf("%s: rule exclusion has no justification", r.ID)
		}
		if exclusion.When != "" && exclusion.When != WhenPlainText {
			return fmt.Errorf("%s: unknown rule exclusion condition %q; the only condition is %s", r.ID, exclusion.When, WhenPlainText)
		}
		for _, earlier := range r.Exclusions[:index] {
			if earlier.Rule == exclusion.Rule && earlier.Field == exclusion.Field {
				return fmt.Errorf("%s: rule exclusion is listed twice: %d %s", r.ID, exclusion.Rule, exclusion.Field)
			}
		}
	}
	rules := map[string]bool{}
	for _, rule := range r.Rules {
		if err := rule.validate(); err != nil {
			return fmt.Errorf("%s: %w", r.ID, err)
		}
		if rules[rule.ID] {
			return fmt.Errorf("%s: duplicate rule: %s", r.ID, rule.ID)
		}
		rules[rule.ID] = true
	}
	return nil
}

func (r *Route) excludable(field string, query map[string]bool) bool {
	if name, ok := strings.CutPrefix(field, "query."); ok {
		return query[name] && exclusionName.MatchString(name)
	}
	name, ok := strings.CutPrefix(field, "body.")
	if !ok || r.Body == nil || !exclusionName.MatchString(name) {
		return false
	}
	for _, defined := range r.Body.Fields {
		if defined.Name == name {
			return defined.Type == "string"
		}
	}
	return false
}

func (e Exclusion) Target(body *Body) string {
	if name, ok := strings.CutPrefix(e.Field, "body."); ok {
		if body != nil && body.Kind == "json" {
			return "json." + name
		}
		return name
	}
	return strings.TrimPrefix(e.Field, "query.")
}

func (b *Bundle) Validate() error {
	if b.Format != Format {
		return fmt.Errorf("unsupported bundle format: %d", b.Format)
	}
	if !versionID.MatchString(b.Version) || b.Serial < 0 {
		return errors.New("invalid bundle version")
	}
	if !identifier.MatchString(b.Tenant) || !identifier.MatchString(b.Environment) || !identifier.MatchString(b.Site.ID) {
		return errors.New("invalid bundle scope")
	}
	if b.IssuedAt.IsZero() {
		return errors.New("bundle timestamp is missing")
	}
	if len(b.Site.Hosts) == 0 || len(b.Site.Hosts) > 32 {
		return errors.New("site hostname list is empty or too long")
	}
	hosts := map[string]bool{}
	for _, host := range b.Site.Hosts {
		if len(host) > 253 || !hostname.MatchString(host) || hosts[host] {
			return fmt.Errorf("site hostname is invalid or duplicated: %q", host)
		}
		hosts[host] = true
	}
	origin, err := url.Parse(b.Site.Origin.URL)
	if err != nil || (origin.Scheme != "https" && origin.Scheme != "http") || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return errors.New("invalid origin URL; only an https or http base URL is accepted")
	}
	if !hostname.MatchString(b.Site.Origin.ServerName) {
		return errors.New("invalid origin server name")
	}
	if b.Security.CRSVersion != CRSVersion {
		return fmt.Errorf("rule set version %s is required, the bundle has %q", CRSVersion, b.Security.CRSVersion)
	}
	if b.Security.Paranoia < 1 || b.Security.Paranoia > 4 || b.Security.AnomalyThreshold < 1 || b.Security.AnomalyThreshold > 100 {
		return errors.New("invalid security threshold")
	}
	if (len(b.Routes) == 0 && !b.Site.Learning) || len(b.Routes) > 2000 {
		return errors.New("route list is empty or too long")
	}
	ids := map[string]bool{}
	keys := map[string]bool{}
	for _, route := range b.Routes {
		if err := route.validate(); err != nil {
			return err
		}
		key := route.Method + " " + route.Path
		if ids[route.ID] || keys[key] {
			return fmt.Errorf("duplicate route: %s", route.ID)
		}
		ids[route.ID] = true
		keys[key] = true
	}
	return nil
}

func (b *Bundle) Scope() Scope {
	return Scope{Tenant: b.Tenant, Environment: b.Environment, Site: b.Site.ID}
}

func KeyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:8])
}

func message(payload []byte) []byte {
	return append([]byte(signatureTag), payload...)
}

func Sign(private ed25519.PrivateKey, bundle *Bundle) ([]byte, error) {
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	envelope := Envelope{
		Alg:       "ed25519",
		KeyID:     KeyID(private.Public().(ed25519.PublicKey)),
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, message(payload))),
	}
	return json.Marshal(envelope)
}

func strict(data []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing data")
	}
	return nil
}

type OpenError struct {
	Code    string
	Message string
}

func (e *OpenError) Error() string {
	return e.Message
}

func refuse(code, message string) error {
	return &OpenError{Code: code, Message: message}
}

func Open(data []byte, public ed25519.PublicKey, scope Scope) (*Bundle, error) {
	if len(data) == 0 || len(data) > maxBundleSize {
		return nil, refuse("ENVELOPE_INVALID", "bundle is empty or too large")
	}
	if len(public) != ed25519.PublicKeySize {
		return nil, refuse("SIGNATURE_INVALID", "invalid verification key")
	}
	var envelope Envelope
	if err := strict(data, &envelope); err != nil {
		return nil, refuse("ENVELOPE_INVALID", "bundle envelope could not be read")
	}
	if envelope.Alg != "ed25519" || envelope.KeyID != KeyID(public) {
		return nil, refuse("SIGNATURE_INVALID", "bundle is not signed with this key")
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return nil, refuse("ENVELOPE_INVALID", "bundle payload could not be decoded")
	}
	signature, err := base64.StdEncoding.DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, refuse("SIGNATURE_INVALID", "bundle signature could not be decoded")
	}
	if !ed25519.Verify(public, message(payload), signature) {
		return nil, refuse("SIGNATURE_INVALID", "invalid bundle signature")
	}
	var bundle Bundle
	if err := strict(payload, &bundle); err != nil {
		return nil, refuse("BUNDLE_INVALID", "bundle payload does not match the contract")
	}
	if err := bundle.Validate(); err != nil {
		return nil, refuse("BUNDLE_INVALID", err.Error())
	}
	if bundle.Scope() != scope {
		return nil, refuse("SCOPE_MISMATCH", "bundle does not belong to this agent's scope")
	}
	return &bundle, nil
}

func EncodePublicKey(public ed25519.PublicKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(public) + "\n")
}

func DecodePublicKey(data []byte) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("verification key could not be read")
	}
	return ed25519.PublicKey(raw), nil
}

func EncodePrivateKey(private ed25519.PrivateKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(private.Seed()) + "\n")
}

func DecodePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, errors.New("signing key could not be read")
	}
	return ed25519.NewKeyFromSeed(raw), nil
}
