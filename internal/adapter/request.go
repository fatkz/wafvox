package adapter

import (
	"bytes"
	"encoding/json/jsontext"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	coverageNone       = "no_body"
	coverageComplete   = "complete_json"
	coverageIncomplete = "incomplete"
	maxPairs           = 64
	maxName            = 128
	maxValue           = 2048
	maxMembers         = 128
	degradedQuery      = 512
	degradedPairs      = 16
	hexDigits          = "0123456789abcdef"
)

type pair struct {
	name  string
	value string
}

type joined struct {
	io.Reader
	io.Closer
}

func parseQuery(raw string) ([]pair, bool) {
	if raw == "" {
		return nil, true
	}
	count := strings.Count(raw, "&") + 1
	if count > maxPairs {
		return nil, false
	}
	pairs := make([]pair, 0, count)
	for {
		segment, rest, more := strings.Cut(raw, "&")
		if segment == "" {
			return nil, false
		}
		rawName, rawValue, _ := strings.Cut(segment, "=")
		name, err := url.QueryUnescape(rawName)
		if err != nil || name == "" || len(name) > maxName || !utf8.ValidString(name) {
			return nil, false
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil || len(value) > maxValue || !utf8.ValidString(value) {
			return nil, false
		}
		pairs = append(pairs, pair{name: name, value: value})
		if !more {
			return pairs, true
		}
		raw = rest
	}
}

func risky(s string) bool {
	for i := range len(s) {
		switch c := s[i]; {
		case c < 0x20, c == 0x7f, c == '<', c == '>', c == '"', c == '\'', c == ';', c == '`', c == '\\':
			return true
		}
	}
	return false
}

func degradable(coverage, rawQuery string, pairs []pair) bool {
	if coverage != coverageNone || len(rawQuery) > degradedQuery || len(pairs) > degradedPairs {
		return false
	}
	for i := range pairs {
		if risky(pairs[i].name) || risky(pairs[i].value) {
			return false
		}
	}
	return true
}

func hostOf(raw string) string {
	host := strings.ToLower(raw)
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}

func socketAddress(remote string) string {
	port, err := netip.ParseAddrPort(remote)
	if err != nil {
		return ""
	}
	return port.Addr().WithZone("").Unmap().String()
}

func jsonMedia(values []string) bool {
	if len(values) != 1 {
		return false
	}
	if values[0] == "application/json" {
		return true
	}
	media, _, err := mime.ParseMediaType(values[0])
	return err == nil && media == "application/json"
}

func completeObject(data []byte) bool {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	token, err := dec.ReadToken()
	if err != nil || token.Kind() != '{' {
		return false
	}
	members := 0
	for dec.PeekKind() != '}' {
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		members++
		if members > maxMembers {
			return false
		}
		if err := dec.SkipValue(); err != nil {
			return false
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return false
	}
	_, err = dec.ReadToken()
	return err == io.EOF
}

func jsonObject(data []byte) bool {
	dec := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true))
	if dec.PeekKind() != '{' {
		return false
	}
	if err := dec.SkipValue(); err != nil {
		return false
	}
	_, err := dec.ReadToken()
	return err == io.EOF
}

func (a *Adapter) inspectBody(r *http.Request) (string, []byte) {
	if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		return coverageNone, nil
	}
	if r.Body == nil || len(r.Header["Content-Encoding"]) != 0 || r.ContentLength > int64(a.maxBody) || !jsonMedia(r.Header["Content-Type"]) {
		return coverageIncomplete, nil
	}
	var buf []byte
	var err error
	if r.ContentLength > 0 {
		buf = make([]byte, r.ContentLength)
		var n int
		n, err = io.ReadFull(r.Body, buf)
		buf = buf[:n]
	} else {
		buf, err = io.ReadAll(io.LimitReader(r.Body, int64(a.maxBody)+1))
	}
	if err != nil || len(buf) > a.maxBody {
		r.Body = joined{Reader: io.MultiReader(bytes.NewReader(buf), r.Body), Closer: r.Body}
		return coverageIncomplete, nil
	}
	r.Body = io.NopCloser(bytes.NewReader(buf))
	r.ContentLength = int64(len(buf))
	r.TransferEncoding = nil
	if !completeObject(buf) {
		return coverageIncomplete, nil
	}
	return coverageComplete, buf
}

func appendString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			if c == '"' || c == '\\' {
				dst = append(dst, '\\', c)
			} else {
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&15])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, s[start:i]...)
			dst = append(dst, `\ufffd`...)
			i++
			start = i
			continue
		}
		i += size
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}

func encodeCheck(id, host, method, path string, pairs []pair, address, coverage string, body []byte) []byte {
	size := 192 + len(id) + len(host) + len(path) + len(address) + len(body)
	for i := range pairs {
		size += 24 + len(pairs[i].name) + len(pairs[i].value)
	}
	buf := make([]byte, 0, size)
	buf = append(buf, `{"request_id":`...)
	buf = appendString(buf, id)
	buf = append(buf, `,"host":`...)
	buf = appendString(buf, host)
	buf = append(buf, `,"method":`...)
	buf = appendString(buf, method)
	buf = append(buf, `,"path":`...)
	buf = appendString(buf, path)
	buf = append(buf, `,"query":[`...)
	for i := range pairs {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"name":`...)
		buf = appendString(buf, pairs[i].name)
		buf = append(buf, `,"value":`...)
		buf = appendString(buf, pairs[i].value)
		buf = append(buf, '}')
	}
	if address == "" {
		buf = append(buf, `],"client":{"source":"unverified"},"coverage":`...)
	} else {
		buf = append(buf, `],"client":{"source":"socket","address":`...)
		buf = appendString(buf, address)
		buf = append(buf, `},"coverage":`...)
	}
	buf = appendString(buf, coverage)
	if coverage == coverageComplete {
		buf = append(buf, `,"body":`...)
		buf = append(buf, body...)
	}
	return append(buf, '}')
}

func encodeResponseCheck(id, decisionID string, status int, body []byte) []byte {
	buf := make([]byte, 0, 128+len(id)+len(decisionID)+len(body))
	buf = append(buf, `{"request_id":`...)
	buf = appendString(buf, id)
	buf = append(buf, `,"parent_decision_id":`...)
	buf = appendString(buf, decisionID)
	buf = append(buf, `,"status":`...)
	buf = strconv.AppendInt(buf, int64(status), 10)
	buf = append(buf, `,"media_type":"application/json","body":`...)
	buf = append(buf, body...)
	return append(buf, '}')
}
