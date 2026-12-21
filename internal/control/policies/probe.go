package policies

import (
	"bytes"
	"encoding/json"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/engine"
	"wafcore/internal/ids"
	"wafcore/internal/policy"
)

const (
	maxProbePath    = 2048
	maxProbePairs   = 256
	maxProbeHeaders = 32
	maxHeaderValue  = 8192
	maxMediaLength  = 100
	jsonMedia       = "application/json"
	formMedia       = "application/x-www-form-urlencoded"
)

type pair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type probe struct {
	Name        string            `json:"name,omitempty"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	Query       []pair            `json:"query"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        json.RawMessage   `json:"body,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
}

type verdict struct {
	Action       string `json:"action"`
	WouldAction  string `json:"would_action"`
	RouteID      string `json:"route_id"`
	Origin       string `json:"origin"`
	Severity     string `json:"severity"`
	ReasonCode   string `json:"reason_code"`
	RuleID       string `json:"rule_id"`
	Field        string `json:"field"`
	ClientStatus int    `json:"client_status"`
}

var (
	probeHeader     = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	reservedHeaders = map[string]bool{"Host": true, "Content-Type": true, "Content-Length": true}
)

func isForm(media string) bool {
	parsed, _, err := mime.ParseMediaType(media)
	return err == nil && parsed == formMedia
}

func scalar(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case json.Number:
		return typed.String(), true
	case bool:
		return strconv.FormatBool(typed), true
	case nil:
		return "", true
	}
	return "", false
}

func formBody(raw []byte) ([]byte, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		return nil, false
	}
	var out []byte
	add := func(name, value string) {
		if len(out) > 0 {
			out = append(out, '&')
		}
		out = append(out, url.QueryEscape(name)...)
		out = append(out, '=')
		out = append(out, url.QueryEscape(value)...)
	}
	for _, name := range slices.Sorted(maps.Keys(object)) {
		items, many := object[name].([]any)
		if !many {
			items = []any{object[name]}
		}
		for _, item := range items {
			text, ok := scalar(item)
			if !ok {
				return nil, false
			}
			add(name, text)
		}
	}
	return out, true
}

func (p *probe) valid() bool {
	if utf8.RuneCountInString(p.Name) > maxNameLength || strings.ContainsFunc(p.Name, unicode.IsControl) {
		return false
	}
	if !slices.Contains(policy.Methods, p.Method) {
		return false
	}
	if len(p.Path) == 0 || len(p.Path) > maxProbePath || p.Path[0] != '/' || strings.ContainsAny(p.Path, "?#") || !utf8.ValidString(p.Path) {
		return false
	}
	if len(p.Query) > maxProbePairs || len(p.Headers) > maxProbeHeaders {
		return false
	}
	if p.Query == nil {
		p.Query = []pair{}
	}
	for name, value := range p.Headers {
		if !probeHeader.MatchString(name) || reservedHeaders[http.CanonicalHeaderKey(name)] || len(value) > maxHeaderValue || strings.ContainsAny(value, "\x00\r\n") {
			return false
		}
	}
	if len(p.ContentType) > maxMediaLength {
		return false
	}
	for i := range len(p.ContentType) {
		if c := p.ContentType[i]; c < 0x20 || c > 0x7e {
			return false
		}
	}
	body := bytes.TrimSpace(p.Body)
	if len(body) == 0 || string(body) == "null" {
		p.Body = nil
		return true
	}
	if body[0] != '{' {
		return false
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, body); err != nil {
		return false
	}
	p.Body = compact.Bytes()
	if isForm(p.ContentType) {
		_, ok := formBody(p.Body)
		return ok
	}
	return true
}

func rawPath(path string) string {
	const digits = "0123456789ABCDEF"
	out := make([]byte, 0, len(path)+16)
	for i := range len(path) {
		c := path[i]
		if c < 0x80 {
			out = append(out, c)
			continue
		}
		out = append(out, '%', digits[c>>4], digits[c&15])
	}
	return string(out)
}

func (p *probe) request(host string) *engine.Request {
	var query strings.Builder
	for index, item := range p.Query {
		if index > 0 {
			query.WriteByte('&')
		}
		query.WriteString(url.QueryEscape(item.Name))
		query.WriteByte('=')
		query.WriteString(url.QueryEscape(item.Value))
	}
	req := &engine.Request{ID: ids.New("req_"), Host: host, Method: p.Method, RawPath: rawPath(p.Path), RawQuery: query.String(), Proto: "HTTP/1.1", Header: http.Header{}}
	for name, value := range p.Headers {
		req.Header.Set(name, value)
	}
	media := p.ContentType
	if p.Body != nil {
		if media == "" {
			media = jsonMedia
		}
		req.HasBody, req.BodyState, req.Body = true, engine.BodyComplete, p.Body
		if isForm(media) {
			req.Body, _ = formBody(p.Body)
		}
	}
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	return req
}

func judge(snapshot *engine.Snapshot, p *probe, host string) *verdict {
	d := snapshot.Decide(p.request(host))
	return &verdict{Action: d.Action, WouldAction: d.WouldAction, RouteID: d.RouteID, Origin: d.Origin, Severity: d.Severity, ReasonCode: d.ReasonCode, RuleID: d.RuleID, Field: d.Field, ClientStatus: d.ClientStatus}
}
