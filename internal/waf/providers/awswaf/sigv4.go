package awswaf

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const algorithm = "AWS4-HMAC-SHA256"

type credential struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

func keyed(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(text))
	return h.Sum(nil)
}

func hashed(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func signingKey(secret, date, region, service string) []byte {
	return keyed(keyed(keyed(keyed([]byte("AWS4"+secret), date), region), service), "aws4_request")
}

func uriEncode(text string) string {
	var out strings.Builder
	for i := range len(text) {
		ch := text[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' || ch == '_' || ch == '~' {
			out.WriteByte(ch)
			continue
		}
		fmt.Fprintf(&out, "%%%02X", ch)
	}
	return out.String()
}

func canonicalPath(target *url.URL) string {
	path := target.EscapedPath()
	if path == "" {
		return "/"
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segments[i] = uriEncode(segment)
	}
	return strings.Join(segments, "/")
}

func canonicalQuery(target *url.URL) string {
	values := target.Query()
	pairs := make([]string, 0, len(values))
	for name, list := range values {
		for _, value := range list {
			pairs = append(pairs, uriEncode(name)+"="+uriEncode(value))
		}
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "&")
}

func sign(req *http.Request, body []byte, cred credential, region, service string, at time.Time) {
	stamp := at.UTC().Format("20060102T150405Z")
	date := stamp[:8]
	req.Header.Set("X-Amz-Date", stamp)
	if cred.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", cred.SessionToken)
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	values := map[string]string{"host": host}
	for name, list := range req.Header {
		lower := strings.ToLower(name)
		if lower == "content-type" || strings.HasPrefix(lower, "x-amz-") {
			values[lower] = strings.Join(strings.Fields(strings.Join(list, ",")), " ")
		}
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	var headers strings.Builder
	for _, name := range names {
		headers.WriteString(name + ":" + values[name] + "\n")
	}
	signed := strings.Join(names, ";")
	request := strings.Join([]string{req.Method, canonicalPath(req.URL), canonicalQuery(req.URL), headers.String(), signed, hashed(body)}, "\n")
	scope := date + "/" + region + "/" + service + "/aws4_request"
	text := strings.Join([]string{algorithm, stamp, scope, hashed([]byte(request))}, "\n")
	signature := hex.EncodeToString(keyed(signingKey(cred.SecretAccessKey, date, region, service), text))
	req.Header.Set("Authorization", algorithm+" Credential="+cred.AccessKeyID+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
}
