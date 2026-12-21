package decisionapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"wafcore/internal/engine"
)

type fault struct {
	code string
}

func (f *fault) Error() string {
	return f.code
}

func invalid(code string) error {
	return &fault{code: code}
}

var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true, "OPTIONS": true}

func identifier(value string) bool {
	if len(value) < 12 || len(value) > 80 {
		return false
	}
	for index := range len(value) {
		c := value[index]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func hostname(value string) bool {
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for index := range len(label) {
			c := label[index]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func alias(value string) bool {
	if len(value) != 64 {
		return false
	}
	for index := range len(value) {
		c := value[index]
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func scan(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]struct{}
		expect bool
	}
	stack := make([]frame, 0, 8)
	started := false
	for {
		token, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if started && len(stack) == 0 {
			return errors.New("trailing data")
		}
		started = true
		top := len(stack) - 1
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{', '[':
				if len(stack) >= 64 {
					return errors.New("too deep")
				}
				if top >= 0 && stack[top].object {
					stack[top].expect = true
				}
				stack = append(stack, frame{object: delim == '{', keys: map[string]struct{}{}, expect: true})
			default:
				stack = stack[:top]
			}
			continue
		}
		if top < 0 {
			continue
		}
		if stack[top].object {
			if stack[top].expect {
				name, _ := token.(string)
				if _, seen := stack[top].keys[name]; seen {
					return errors.New("duplicate key")
				}
				stack[top].keys[name] = struct{}{}
				stack[top].expect = false
				continue
			}
			stack[top].expect = true
		}
	}
	if !started || len(stack) != 0 {
		return errors.New("incomplete document")
	}
	return nil
}

func strict(data []byte, into any) error {
	if err := scan(data); err != nil {
		return invalid("JSON_INVALID")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return invalid("REQUEST_INVALID")
	}
	return nil
}

func object(raw json.RawMessage, limit int) bool {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return false
	}
	return len(members) <= limit
}

type pair struct {
	Name  *string `json:"name"`
	Value *string `json:"value"`
}

type clientInfo struct {
	Source     *string `json:"source"`
	Address    *string `json:"address"`
	SessionRef *string `json:"session_ref"`
	SubjectRef *string `json:"subject_ref"`
}

type checkRequest struct {
	RequestID *string         `json:"request_id"`
	Host      *string         `json:"host"`
	Method    *string         `json:"method"`
	Path      *string         `json:"path"`
	Query     *[]pair         `json:"query"`
	Client    *clientInfo     `json:"client"`
	Coverage  *string         `json:"coverage"`
	Body      json.RawMessage `json:"body"`
}

func parseCheck(data []byte) (*checkRequest, error) {
	var req checkRequest
	if err := strict(data, &req); err != nil {
		return nil, err
	}
	if req.RequestID == nil || !identifier(*req.RequestID) {
		return nil, invalid("REQUEST_ID_INVALID")
	}
	if req.Host == nil {
		return nil, invalid("HOST_INVALID")
	}
	host := strings.ToLower(*req.Host)
	if !hostname(host) {
		return nil, invalid("HOST_INVALID")
	}
	req.Host = &host
	if req.Method == nil || !methods[*req.Method] {
		return nil, invalid("METHOD_INVALID")
	}
	if req.Path == nil || len(*req.Path) == 0 || utf8.RuneCountInString(*req.Path) > 2048 || (*req.Path)[0] != '/' || strings.ContainsAny(*req.Path, "?#") {
		return nil, invalid("PATH_INVALID")
	}
	if req.Query == nil || len(*req.Query) > 64 {
		return nil, invalid("QUERY_INVALID")
	}
	for _, item := range *req.Query {
		if item.Name == nil || item.Value == nil || len(*item.Name) == 0 || utf8.RuneCountInString(*item.Name) > 128 || utf8.RuneCountInString(*item.Value) > 2048 {
			return nil, invalid("QUERY_INVALID")
		}
	}
	c := req.Client
	if c == nil || c.Source == nil {
		return nil, invalid("CLIENT_INVALID")
	}
	switch *c.Source {
	case "socket", "trusted_proxy":
		if c.Address == nil {
			return nil, invalid("CLIENT_INVALID")
		}
		addr, err := netip.ParseAddr(*c.Address)
		if err != nil || addr.Zone() != "" {
			return nil, invalid("CLIENT_INVALID")
		}
	case "unverified":
		if c.Address != nil {
			return nil, invalid("CLIENT_INVALID")
		}
	default:
		return nil, invalid("CLIENT_INVALID")
	}
	if c.SessionRef != nil && !alias(*c.SessionRef) || c.SubjectRef != nil && !alias(*c.SubjectRef) {
		return nil, invalid("CLIENT_INVALID")
	}
	if req.Coverage == nil {
		return nil, invalid("COVERAGE_INVALID")
	}
	switch *req.Coverage {
	case "complete_json":
		if req.Body == nil || !object(req.Body, 128) {
			return nil, invalid("BODY_INVALID")
		}
	case "no_body", "incomplete":
		if req.Body != nil {
			return nil, invalid("BODY_INVALID")
		}
	default:
		return nil, invalid("COVERAGE_INVALID")
	}
	return &req, nil
}

type digest struct {
	sum [sha256.Size]byte
	buf []byte
}

func (d *digest) text(value string) {
	d.buf = binary.AppendUvarint(d.buf, uint64(len(value)))
	d.buf = append(d.buf, value...)
}

func (d *digest) optional(value *string) {
	if value == nil {
		d.buf = append(d.buf, 0)
		return
	}
	d.buf = append(d.buf, 1)
	d.text(*value)
}

func (d *digest) hex() string {
	d.sum = sha256.Sum256(d.buf)
	return hex.EncodeToString(d.sum[:])
}

func (c *checkRequest) fingerprint() string {
	d := digest{buf: make([]byte, 0, 256+len(c.Body))}
	d.text(*c.RequestID)
	d.text(*c.Host)
	d.text(*c.Method)
	d.text(*c.Path)
	d.buf = binary.AppendUvarint(d.buf, uint64(len(*c.Query)))
	for _, item := range *c.Query {
		d.text(*item.Name)
		d.text(*item.Value)
	}
	d.text(*c.Client.Source)
	d.optional(c.Client.Address)
	d.optional(c.Client.SessionRef)
	d.optional(c.Client.SubjectRef)
	d.text(*c.Coverage)
	if c.Body != nil {
		var compact bytes.Buffer
		json.Compact(&compact, c.Body)
		d.text(compact.String())
	}
	return d.hex()
}

func (c *checkRequest) engine(plan engine.BodyPlan) *engine.Request {
	var query strings.Builder
	for index, item := range *c.Query {
		if index > 0 {
			query.WriteByte('&')
		}
		query.WriteString(url.QueryEscape(*item.Name))
		query.WriteByte('=')
		query.WriteString(url.QueryEscape(*item.Value))
	}
	req := &engine.Request{ID: *c.RequestID, Host: *c.Host, Method: *c.Method, RawPath: *c.Path, RawQuery: query.String(), Proto: "HTTP/1.1", Header: http.Header{}}
	if c.Client.Address != nil {
		req.RemoteAddr = *c.Client.Address
	}
	if c.Client.SessionRef != nil {
		req.Session = *c.Client.SessionRef
	}
	switch *c.Coverage {
	case "complete_json":
		req.HasBody = true
		req.Header.Set("Content-Type", "application/json")
		if plan.Read && len(c.Body) > plan.Limit {
			req.BodyState = engine.BodyTooLarge
		} else {
			req.Body, req.BodyState = c.Body, engine.BodyComplete
		}
	case "incomplete":
		req.HasBody, req.BodyState = true, engine.BodyIncomplete
	}
	return req
}

type responseCheck struct {
	RequestID *string         `json:"request_id"`
	ParentID  *string         `json:"parent_decision_id"`
	Status    *int            `json:"status"`
	MediaType *string         `json:"media_type"`
	Body      json.RawMessage `json:"body"`
}

func parseResponseCheck(data []byte) (*responseCheck, error) {
	var req responseCheck
	if err := strict(data, &req); err != nil {
		return nil, err
	}
	if req.RequestID == nil || !identifier(*req.RequestID) {
		return nil, invalid("REQUEST_ID_INVALID")
	}
	if req.ParentID == nil || !identifier(*req.ParentID) {
		return nil, invalid("DECISION_ID_INVALID")
	}
	if req.Status == nil || *req.Status < 200 || *req.Status > 599 {
		return nil, invalid("STATUS_INVALID")
	}
	if req.MediaType == nil || *req.MediaType != "application/json" {
		return nil, invalid("MEDIA_TYPE_INVALID")
	}
	if req.Body == nil || !object(req.Body, 128) {
		return nil, invalid("BODY_INVALID")
	}
	return &req, nil
}

type outcome struct {
	EventID    *string `json:"event_id"`
	DecisionID *string `json:"decision_id"`
	RequestID  *string `json:"request_id"`
	Applied    *string `json:"applied"`
	HTTPStatus *int    `json:"http_status"`
	ObservedAt *string `json:"observed_at"`
	observed   time.Time
}

var appliedValues = map[string]bool{"allow": true, "block": true, "rate_limit": true, "forward": true, "hold": true, "failed": true}

func parseOutcome(data []byte) (*outcome, error) {
	var req outcome
	if err := strict(data, &req); err != nil {
		return nil, err
	}
	if req.EventID == nil || !identifier(*req.EventID) {
		return nil, invalid("EVENT_ID_INVALID")
	}
	if req.DecisionID == nil || !identifier(*req.DecisionID) {
		return nil, invalid("DECISION_ID_INVALID")
	}
	if req.RequestID == nil || !identifier(*req.RequestID) {
		return nil, invalid("REQUEST_ID_INVALID")
	}
	if req.Applied == nil || !appliedValues[*req.Applied] {
		return nil, invalid("APPLIED_INVALID")
	}
	if req.HTTPStatus != nil && (*req.HTTPStatus < 100 || *req.HTTPStatus > 599) {
		return nil, invalid("STATUS_INVALID")
	}
	if req.HTTPStatus == nil && *req.Applied != "failed" {
		return nil, invalid("STATUS_INVALID")
	}
	if *req.Applied == "rate_limit" && *req.HTTPStatus != http.StatusTooManyRequests {
		return nil, invalid("STATUS_INVALID")
	}
	if req.ObservedAt == nil {
		return nil, invalid("OBSERVED_AT_INVALID")
	}
	observed, err := time.Parse(time.RFC3339Nano, *req.ObservedAt)
	if err != nil {
		return nil, invalid("OBSERVED_AT_INVALID")
	}
	req.observed = observed.UTC()
	return &req, nil
}

type revoke struct {
	OperationID *string `json:"operation_id"`
	Reason      *string `json:"reason"`
}

func parseRevoke(data []byte) (*revoke, error) {
	var req revoke
	if err := strict(data, &req); err != nil {
		return nil, err
	}
	if req.OperationID == nil || !identifier(*req.OperationID) {
		return nil, invalid("OPERATION_ID_INVALID")
	}
	if req.Reason == nil || len(*req.Reason) == 0 || utf8.RuneCountInString(*req.Reason) > 250 {
		return nil, invalid("REASON_INVALID")
	}
	return &req, nil
}
