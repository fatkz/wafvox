package engine

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"wafcore/internal/policy"
)

const (
	maxParts           = 16
	maxPartHeaderBytes = 1024
	maxBoundaryBytes   = 70
	maxFilenameBytes   = 255
	maxMediaBytes      = 100

	multipartMedia    = "multipart/form-data"
	formMedia         = "application/x-www-form-urlencoded"
	fallbackMedia     = "application/octet-stream"
	uploadFramingRule = "upload-framing-v1"
	uploadFilesRule   = "upload-files-v1"
	uploadContentRule = "upload-content-v1"
	uploadFamily      = "file_upload"
)

var (
	lineBreak         = []byte("\r\n")
	blankLine         = []byte("\r\n\r\n")
	dispositionHeader = []byte("content-disposition")
	typeHeader        = []byte("content-type")
	lengthHeader      = []byte("content-length")
	formMediaHeader   = []string{formMedia}
)

type FilePart struct {
	Field    string
	Filename string
	Type     string
	Data     []byte
}

type Upload struct {
	Fields [][2]string
	Files  []FilePart
}

type part struct {
	name     string
	filename string
	media    string
	typed    string
	file     bool
	data     []byte
}

func boundaryByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("'()+_,-./:=?", c) >= 0
}

func tokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func partName(name string) bool {
	if name == "" || len(name) > maxNameBytes || !utf8.ValidString(name) {
		return false
	}
	for i := range len(name) {
		if c := name[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return false
		}
	}
	return true
}

func fileName(name string) bool {
	if name == "" || len(name) > maxFilenameBytes || name == "." || name == ".." || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || hidden(r) {
			return false
		}
	}
	return true
}

func (p *part) dispose(value string) bool {
	const kind = "form-data"
	if len(value) < len(kind) || !strings.EqualFold(value[:len(kind)], kind) {
		return false
	}
	rest := value[len(kind):]
	named := false
	for {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			return named
		}
		if rest[0] != ';' {
			return false
		}
		rest = strings.TrimLeft(rest[1:], " \t")
		equals := strings.IndexByte(rest, '=')
		if equals <= 0 {
			return false
		}
		key := rest[:equals]
		rest = rest[equals+1:]
		var text string
		if rest != "" && rest[0] == '"' {
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				return false
			}
			text, rest = rest[1:1+end], rest[end+2:]
		} else {
			end := 0
			for end < len(rest) && tokenByte(rest[end]) {
				end++
			}
			if end == 0 {
				return false
			}
			text, rest = rest[:end], rest[end:]
		}
		switch {
		case strings.EqualFold(key, "name"):
			if named || !partName(text) {
				return false
			}
			named, p.name = true, text
		case strings.EqualFold(key, "filename"):
			if p.file {
				return false
			}
			p.file, p.filename = true, text
		default:
			return false
		}
	}
}

func (p *part) describe(block []byte) (length int, ok bool) {
	length = -1
	disposed := false
	for len(block) > 0 {
		line := block
		if cut := bytes.Index(block, lineBreak); cut >= 0 {
			line, block = block[:cut], block[cut+2:]
		} else {
			block = nil
		}
		if bytes.IndexByte(line, '\r') >= 0 || bytes.IndexByte(line, '\n') >= 0 {
			return 0, false
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return 0, false
		}
		name := line[:colon]
		value := strings.Trim(string(line[colon+1:]), " \t")
		switch {
		case bytes.EqualFold(name, dispositionHeader):
			if disposed || !p.dispose(value) {
				return 0, false
			}
			disposed = true
		case bytes.EqualFold(name, typeHeader):
			media, _, _ := strings.Cut(value, ";")
			media = strings.ToLower(strings.TrimRight(media, " \t"))
			if p.media != "" || media == "" || strings.HasPrefix(media, "multipart/") {
				return 0, false
			}
			for i := range len(value) {
				if c := value[i]; c < 0x20 && c != '\t' || c == 0x7f {
					return 0, false
				}
			}
			p.media, p.typed = media, value
		case bytes.EqualFold(name, lengthHeader):
			if length >= 0 || value == "" || len(value) > 9 {
				return 0, false
			}
			length = 0
			for i := range len(value) {
				if value[i] < '0' || value[i] > '9' {
					return 0, false
				}
				length = length*10 + int(value[i]-'0')
			}
		default:
			return 0, false
		}
	}
	return length, disposed
}

func (p *part) textual() bool {
	if p.media == "" {
		return true
	}
	media, params, err := mime.ParseMediaType(p.typed)
	if err != nil || media != "text/plain" {
		return false
	}
	charset, declared := params["charset"]
	return !declared || strings.EqualFold(charset, "utf-8")
}

func readParts(body []byte, boundary string) ([]part, bool) {
	if boundary == "" || len(boundary) > maxBoundaryBytes {
		return nil, false
	}
	for i := range len(boundary) {
		if !boundaryByte(boundary[i]) {
			return nil, false
		}
	}
	if len(body) == 0 {
		return nil, true
	}
	delimiter := []byte("\r\n--" + boundary)
	if !bytes.HasPrefix(body, delimiter[2:]) {
		return nil, false
	}
	rest := body[len(delimiter)-2:]
	parts := make([]part, 0, 4)
	for {
		if len(rest) >= 2 && rest[0] == '-' && rest[1] == '-' {
			tail := rest[2:]
			return parts, len(tail) == 0 || len(tail) == 2 && tail[0] == '\r' && tail[1] == '\n'
		}
		if len(rest) < 2 || rest[0] != '\r' || rest[1] != '\n' || len(parts) == maxParts {
			return nil, false
		}
		rest = rest[2:]
		window := rest
		if len(window) > maxPartHeaderBytes+len(blankLine) {
			window = window[:maxPartHeaderBytes+len(blankLine)]
		}
		end := bytes.Index(window, blankLine)
		if end <= 0 {
			return nil, false
		}
		var item part
		length, ok := item.describe(rest[:end])
		if !ok {
			return nil, false
		}
		rest = rest[end+len(blankLine):]
		stop := bytes.Index(rest, delimiter)
		if stop < 0 || length >= 0 && length != stop || bytes.HasPrefix(rest, delimiter[2:]) {
			return nil, false
		}
		item.data = rest[:stop:stop]
		rest = rest[stop+len(delimiter):]
		parts = append(parts, item)
	}
}

func refused(reason, name string, status int) *finding {
	return &finding{origin: OriginValidation, severity: SeverityLow, reason: reason, rule: uploadFilesRule, field: fieldName("body", name), status: status}
}

func (b *bodySpec) inspect(req *Request, boundary string, vars *activation) (*finding, bool, []Pair, *Upload) {
	parts, ok := readParts(req.Body, boundary)
	if !ok {
		return structural("BODY_MULTIPART_INVALID", uploadFramingRule, "body", 400), true, nil, nil
	}
	var first *finding
	var pairs []Pair
	values := make([][]string, len(b.fields))
	sent := make([]*part, len(b.files))
	for index := range parts {
		item := &parts[index]
		slot, isFile := b.slots[item.name]
		position, isField := b.names[item.name]
		switch {
		case item.file && isFile && sent[slot] == nil:
			sent[slot] = item
		case item.file && isFile:
			if first == nil {
				first = refused("FILE_DUPLICATE", item.name, 400)
			}
		case item.file || isFile || !isField:
			if first == nil {
				first = refused("FILE_UNEXPECTED", item.name, 400)
			}
		default:
			if !item.textual() || len(item.data) > maxValueBytes || !utf8.Valid(item.data) || bytes.IndexByte(item.data, 0) >= 0 {
				return structural("BODY_MULTIPART_INVALID", uploadFramingRule, "body", 400), true, nil, nil
			}
			value := string(item.data)
			values[position] = append(values[position], value)
			pairs = append(pairs, Pair{Name: item.name, Value: value})
		}
	}
	lists := make(map[string]any, len(b.fields))
	for index, name := range b.fields {
		if values[index] == nil {
			values[index] = []string{}
		}
		lists[name] = stringList(values[index])
	}
	vars.form = queryValue(lists)
	found := run(b.checks, vars)
	if found != nil && found.origin == OriginSecurity {
		return found, true, pairs, nil
	}
	if first == nil {
		first = found
	}
	var files []FilePart
	for slot := range b.files {
		if first != nil {
			break
		}
		spec, item := &b.files[slot], sent[slot]
		switch {
		case item == nil:
			if spec.Required {
				first = refused("FILE_MISSING", spec.Name, 400)
			}
		case !fileName(item.filename):
			first = refused("FILE_NAME_INVALID", spec.Name, 400)
		case !slices.Contains(spec.Types, item.media):
			first = refused("FILE_TYPE_NOT_ALLOWED", spec.Name, 415)
		case len(item.data) == 0:
			first = refused("FILE_EMPTY", spec.Name, 400)
		case len(item.data) > spec.MaxBytes:
			first = refused("FILE_TOO_LARGE", spec.Name, 413)
		default:
			files = append(files, FilePart{Field: spec.Name, Filename: item.filename, Type: item.media, Data: item.data})
		}
	}
	if first != nil {
		return first, false, pairs, nil
	}
	upload := &Upload{Files: files}
	if len(pairs) > 0 {
		upload.Fields = make([][2]string, len(pairs))
		for index, pair := range pairs {
			upload.Fields[index] = [2]string{pair.Name, pair.Value}
		}
	}
	return nil, false, pairs, upload
}

func textRequest(req *Request, pairs []Pair) *Request {
	out := *req
	var body []byte
	for index, pair := range pairs {
		if index > 0 {
			body = append(body, '&')
		}
		body = append(body, url.QueryEscape(pair.Name)...)
		body = append(body, '=')
		body = append(body, url.QueryEscape(pair.Value)...)
	}
	out.Body = body
	out.Header = make(http.Header, len(req.Header))
	for name, values := range req.Header {
		switch http.CanonicalHeaderKey(name) {
		case "Content-Type":
			out.Header[name] = formMediaHeader
		case "Content-Length":
			out.Header[name] = []string{strconv.Itoa(len(body))}
		default:
			out.Header[name] = values
		}
	}
	return &out
}

func safeMedia(kind string) string {
	slash := strings.IndexByte(kind, '/')
	if slash <= 0 || slash == len(kind)-1 || len(kind) > maxMediaBytes {
		return fallbackMedia
	}
	for i := range len(kind) {
		if i != slash && !tokenByte(kind[i]) {
			return fallbackMedia
		}
	}
	return kind
}

func safeName(filename, kind string) string {
	base := filename
	if cut := strings.LastIndexAny(base, `/\`); cut >= 0 {
		base = base[cut+1:]
	}
	ok := base != "" && len(base) <= maxFilenameBytes && base[0] != '.'
	for i := 0; ok && i < len(base); i++ {
		c := base[i]
		ok = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
	}
	if ok {
		return base
	}
	switch kind {
	case "image/jpeg":
		return "upload.jpg"
	case "image/png":
		return "upload.png"
	}
	return "upload.bin"
}

func appendName(out []byte, name string) []byte {
	const digits = "0123456789ABCDEF"
	for i := range len(name) {
		c := name[i]
		if c < 0x20 || c == 0x7f || c == '"' || c == '\\' {
			out = append(out, '%', digits[c>>4], digits[c&15])
			continue
		}
		out = append(out, c)
	}
	return out
}

func (u *Upload) Encode(replace func(index int, part FilePart) FilePart) (contentType string, body []byte) {
	files := u.Files
	if replace != nil {
		files = make([]FilePart, len(u.Files))
		for index, file := range u.Files {
			files[index] = replace(index, file)
		}
	}
	var seed [16]byte
	rand.Read(seed[:])
	boundary := "wafvox" + hex.EncodeToString(seed[:])
	size := len(boundary) + 8
	for _, field := range u.Fields {
		size += len(boundary) + 64 + 3*len(field[0]) + len(field[1])
	}
	for _, file := range files {
		size += len(boundary) + 128 + 3*len(file.Field) + maxFilenameBytes + maxMediaBytes + len(file.Data)
	}
	body = make([]byte, 0, size)
	for _, field := range u.Fields {
		body = append(body, "--"...)
		body = append(body, boundary...)
		body = append(body, "\r\nContent-Disposition: form-data; name=\""...)
		body = appendName(body, field[0])
		body = append(body, "\"\r\n\r\n"...)
		body = append(body, field[1]...)
		body = append(body, "\r\n"...)
	}
	for _, file := range files {
		kind := safeMedia(file.Type)
		body = append(body, "--"...)
		body = append(body, boundary...)
		body = append(body, "\r\nContent-Disposition: form-data; name=\""...)
		body = appendName(body, file.Field)
		body = append(body, "\"; filename=\""...)
		body = append(body, safeName(file.Filename, kind)...)
		body = append(body, "\"\r\nContent-Type: "...)
		body = append(body, kind...)
		body = append(body, "\r\n\r\n"...)
		body = append(body, file.Data...)
		body = append(body, "\r\n"...)
	}
	body = append(body, "--"...)
	body = append(body, boundary...)
	body = append(body, "--\r\n"...)
	return multipartMedia + "; boundary=" + boundary, body
}

func (s *Snapshot) FileLimits(routeID, field string) (policy.File, bool) {
	r := s.byID[routeID]
	if r == nil || r.body == nil {
		return policy.File{}, false
	}
	slot, ok := r.body.slots[field]
	if !ok {
		return policy.File{}, false
	}
	return r.body.files[slot], true
}

func (s *Snapshot) UploadOptions(routeID string) (policy.Upload, bool) {
	r := s.byID[routeID]
	if r == nil || r.body == nil || r.body.options == nil {
		return policy.Upload{}, false
	}
	return *r.body.options, true
}

func (s *Snapshot) FileRefused(d Decision, index int, code, class string) Decision {
	found := finding{origin: OriginValidation, severity: SeverityLow, reason: code, rule: uploadContentRule, field: "body", status: 422}
	if class == OriginSecurity {
		found.origin, found.severity, found.family, found.status = OriginSecurity, SeverityHigh, uploadFamily, 403
	}
	if d.Upload != nil && index >= 0 && index < len(d.Upload.Files) {
		found.field = fieldName("body", d.Upload.Files[index].Field)
	}
	return conclude(d, &found)
}
