package matrix

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/tests/kit"
)

type Front struct {
	Name          string
	URL           string
	TrustedURL    string
	Host          string
	DirectSource  string
	TrustedSource string
	ClosesAfter   map[int]bool
}

//go:embed testdata/unicode_samples.json
var sampleData []byte

type sampleSet struct {
	OrderNote string `json:"order_note"`
	Search    struct {
		Raw  string `json:"raw"`
		Want string `json:"want"`
	} `json:"search"`
	Form struct {
		Body    string `json:"body"`
		Name    string `json:"name"`
		Message string `json:"message"`
	} `json:"form"`
}

func loadSamples(t *testing.T) sampleSet {
	t.Helper()
	var out sampleSet
	kit.Infra(t, json.Unmarshal(sampleData, &out), "unicode samples")
	if out.OrderNote == "" || out.Search.Raw == "" || out.Form.Body == "" {
		t.Fatalf("unicode samples are incomplete: %+v", out)
	}
	return out
}

type problem struct {
	Error     string `json:"error"`
	Code      string `json:"code"`
	Field     string `json:"field"`
	RequestID string `json:"request_id"`
}

func FromEnv(t *testing.T, name string) Front {
	t.Helper()
	front := Front{Name: name, Host: kit.Env(t, "GATEWAY_HOST")}
	switch name {
	case "inline":
		front.URL = kit.Env(t, "GATEWAY_URL")
		front.DirectSource = "socket"
	case "nginx":
		front.URL = kit.Env(t, "NGINX_URL")
		front.TrustedURL = kit.Env(t, "NGINX_TRUSTED_URL")
		front.DirectSource, front.TrustedSource = "trusted_proxy", "trusted_proxy"
	case "apache":
		front.URL = kit.Env(t, "APACHE_URL")
		front.TrustedURL = kit.Env(t, "APACHE_TRUSTED_URL")
		front.DirectSource, front.TrustedSource = "trusted_proxy", "trusted_proxy"
		front.ClosesAfter = map[int]bool{http.StatusBadRequest: true}
	default:
		t.Fatalf("unknown front: %s", name)
	}
	return front
}

func (f Front) hostPort() string {
	target, err := url.Parse(f.URL)
	if err != nil {
		return ""
	}
	return target.Host
}

func (f Front) client(t *testing.T) *http.Client {
	t.Helper()
	return kit.Client(kit.TLS(t, f.Host, false))
}

func (f Front) request(t *testing.T, base, method, target string, body io.Reader) *http.Request {
	t.Helper()
	req := kit.Request(t, method, base+target, body)
	req.Host = f.Host
	return req
}

func (f Front) do(t *testing.T, method, target string, body []byte, headers map[string]string) kit.Reply {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := f.request(t, f.URL, method, target, reader)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return kit.Do(t, f.client(t), req)
}

func (f Front) Call(t *testing.T, method, target string, body []byte, headers map[string]string) kit.Reply {
	t.Helper()
	return f.do(t, method, target, body, headers)
}

func (f Front) Settle(t *testing.T) {
	t.Helper()
	f.settle(t)
}

func LocalAddress(t *testing.T, base string) string {
	t.Helper()
	return localAddress(t, base)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func origin(t *testing.T) int64 {
	t.Helper()
	return kit.ShopCounter(t).Total
}

func expectOrigin(t *testing.T, want int64, what string) {
	t.Helper()
	if got := origin(t); got != want {
		t.Fatalf("%s: origin counter %d, want %d", what, got, want)
	}
}

func rejected(t *testing.T, reply kit.Reply, status int, code, field string) kit.Record {
	t.Helper()
	if reply.Status != status {
		t.Fatalf("want status %d, got %d: %s", status, reply.Status, reply.Body)
	}
	var body problem
	kit.JSON(t, reply, &body)
	id := reply.Header.Get("X-Request-Id")
	if id == "" || body.RequestID != id {
		t.Fatalf("request id is inconsistent in the rejection: body %q header %q", body.RequestID, id)
	}
	record := kit.AgentRecord(t, id)
	if record.Action != "block" || record.Applied != "block" || record.HTTPStatus != status || record.ReasonCode != code || record.Field != field || record.RuleID == "" {
		t.Fatalf("unexpected decision record: %+v", record)
	}
	if status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge || status == http.StatusUnsupportedMediaType {
		if body.Code != code || body.Field != field {
			t.Fatalf("rejection body does not carry the reason code: %+v", body)
		}
	} else if body.Code != "" || body.Field != "" {
		t.Fatalf("security rejection leaks details: %+v", body)
	}
	return record
}

func localAddress(t *testing.T, base string) string {
	t.Helper()
	target, err := url.Parse(base)
	kit.Infra(t, err, "address")
	conn, err := net.Dial("tcp", target.Host)
	kit.Infra(t, err, "local address")
	defer conn.Close()
	host, _, err := net.SplitHostPort(conn.LocalAddr().String())
	kit.Infra(t, err, "local address")
	return host
}

func (f Front) settle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	streak := 0
	client := f.client(t)
	for streak < 8 {
		if time.Now().After(deadline) {
			kit.Infra(t, errors.New("front did not settle"), f.Name)
		}
		resp, err := client.Do(f.request(t, f.URL, http.MethodGet, "/search?q=ready", nil))
		if err != nil {
			streak = 0
			time.Sleep(250 * time.Millisecond)
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			streak++
			continue
		}
		streak = 0
		time.Sleep(250 * time.Millisecond)
	}
}

func Run(t *testing.T, f Front) {
	f.settle(t)
	jsonHeaders := map[string]string{"Content-Type": "application/json", "X-Sample": "fixed"}
	formHeaders := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	samples := loadSamples(t)
	order, err := json.Marshal(struct {
		SKU      string `json:"sku"`
		Quantity int    `json:"quantity"`
		Note     string `json:"note"`
	}{"ABC-1234", 2, samples.OrderNote})
	kit.Infra(t, err, "order sample")

	t.Run("search-meaning-is-preserved", func(t *testing.T) {
		kit.ResetShopCounter(t)
		for raw, want := range map[string]string{"q=C%2B%2B+book&page=2": "C++ book", "q=RTX-4090+Ti": "RTX-4090 Ti", samples.Search.Raw: samples.Search.Want, "q=O%27Neill": "O'Neill"} {
			reply := f.do(t, http.MethodGet, "/search?"+raw, nil, nil)
			var body struct {
				Query string `json:"query"`
			}
			if reply.Status != http.StatusOK {
				t.Fatalf("%s: status %d: %s", raw, reply.Status, reply.Body)
			}
			kit.JSON(t, reply, &body)
			if body.Query != want {
				t.Fatalf("search meaning changed: %q -> %q", want, body.Query)
			}
			if seen := kit.ShopLast(t); seen.RawQuery != raw {
				t.Fatalf("raw query sent to the origin changed: %q -> %q", raw, seen.RawQuery)
			}
		}
		expectOrigin(t, 4, "valid searches")
	})

	t.Run("json-body-drives-the-decision", func(t *testing.T) {
		kit.ResetShopCounter(t)
		accepted := f.do(t, http.MethodPost, "/orders", order, jsonHeaders)
		if accepted.Status != http.StatusCreated {
			t.Fatalf("conforming body was rejected: %d %s", accepted.Status, accepted.Body)
		}
		expectOrigin(t, 1, "conforming body")
		seen := kit.ShopLast(t)
		if seen.BodySHA256 != digest(order) || seen.BodyLength != len(order) {
			t.Fatalf("body bytes sent to the origin changed: %d bytes", seen.BodyLength)
		}
		record := kit.AgentRecord(t, accepted.Header.Get("X-Request-Id"))
		if record.Action != "allow" || record.RouteID != "orders-create-v1" || record.Applied != "allow" || record.HTTPStatus != http.StatusCreated {
			t.Fatalf("unexpected allow record: %+v", record)
		}
		cases := []struct {
			body   string
			status int
			code   string
			field  string
		}{
			{`{"sku":"ABC-1234","quantity":0}`, 400, "QUANTITY_RANGE", "body.quantity"},
			{`{"sku":"ABC-1234","quantity":11}`, 400, "QUANTITY_RANGE", "body.quantity"},
			{`{"sku":"ABC-1234","quantity":"2"}`, 400, "QUANTITY_TYPE", "body.quantity"},
			{`{"sku":"ABC-1234","quantity":2.5}`, 400, "QUANTITY_TYPE", "body.quantity"},
			{`{"sku":"ABC-1234","quantity":null}`, 400, "QUANTITY_TYPE", "body.quantity"},
			{`{"quantity":2}`, 400, "SKU_REQUIRED", "body.sku"},
			{`{"sku":"abc-1234","quantity":2}`, 400, "SKU_PATTERN", "body.sku"},
			{`{"sku":"ABC-1234","quantity":2,"admin":true}`, 400, "BODY_UNEXPECTED", "body.admin"},
			{`{"sku":"ABC-1234","quantity":2,"gift":"yes"}`, 400, "GIFT_TYPE", "body.gift"},
			{`{"sku":"ABC-1234","quantity":2,"quantity":3}`, 400, "BODY_MALFORMED", "body"},
			{`{"sku":"ABC-1234","quantity":2`, 400, "BODY_MALFORMED", "body"},
			{`[{"sku":"ABC-1234","quantity":2}]`, 400, "BODY_MALFORMED", "body"},
			{`{"sku":"ABC-1234","quantity":2} {"x":1}`, 400, "BODY_MALFORMED", "body"},
			{`{"sku":"ABC-1234","quantity":2,"note":"<script>alert(1)</script>"}`, 403, "SECURITY_XSS", "body.note"},
			{`{"sku":"ABC-1234","quantity":2,"note":"1' UNION SELECT password FROM users--"}`, 403, "SECURITY_SQLI", "body.note"},
		}
		for _, tc := range cases {
			rejected(t, f.do(t, http.MethodPost, "/orders", []byte(tc.body), jsonHeaders), tc.status, tc.code, tc.field)
		}
		expectOrigin(t, 1, "non-conforming bodies")
	})

	t.Run("form-rules", func(t *testing.T) {
		kit.ResetShopCounter(t)
		valid := samples.Form.Body
		accepted := f.do(t, http.MethodPost, "/contact", []byte(valid), formHeaders)
		if accepted.Status != http.StatusOK {
			t.Fatalf("valid form was rejected: %d %s", accepted.Status, accepted.Body)
		}
		var body struct {
			Received [][2]string `json:"received"`
		}
		kit.JSON(t, accepted, &body)
		if len(body.Received) != 3 || body.Received[0] != [2]string{"name", samples.Form.Name} || body.Received[2][1] != samples.Form.Message {
			t.Fatalf("form meaning changed: %v", body.Received)
		}
		expectOrigin(t, 1, "valid form")
		cases := []struct {
			body   string
			status int
			code   string
			field  string
		}{
			{"name=Alice&name=Carol&email=a%40example.com&message=Hello", 400, "NAME_SINGLE", "body.name"},
			{"name=&email=a%40example.com&message=Hello", 400, "NAME_LENGTH", "body.name"},
			{"name=Alice&message=Hello", 400, "EMAIL_REQUIRED", "body.email"},
			{"name=Alice&email=invalid&message=Hello", 400, "EMAIL_PATTERN", "body.email"},
			{"name=Alice&email=a%40example.com&message=", 400, "MESSAGE_LENGTH", "body.message"},
			{"name=Alice&email=a%40example.com&message=Hello&role=admin", 400, "BODY_UNEXPECTED", "body.role"},
			{"name=Alice&email=a%40example.com&message=%zz", 400, "BODY_MALFORMED", "body"},
			{"name=Alice&email=a%40example.com&message=%3Cscript%3Ealert(1)%3C%2Fscript%3E", 403, "SECURITY_XSS", "body.message"},
		}
		for _, tc := range cases {
			rejected(t, f.do(t, http.MethodPost, "/contact", []byte(tc.body), formHeaders), tc.status, tc.code, tc.field)
		}
		expectOrigin(t, 1, "invalid forms")
	})

	t.Run("unexpected-method-and-route", func(t *testing.T) {
		kit.ResetShopCounter(t)
		rejected(t, f.do(t, http.MethodPut, "/contact", []byte("name=a"), formHeaders), 403, "METHOD_NOT_ALLOWED", "")
		rejected(t, f.do(t, http.MethodGet, "/orders", nil, nil), 403, "METHOD_NOT_ALLOWED", "")
		rejected(t, f.do(t, http.MethodGet, "/management", nil, nil), 403, "ROUTE_UNKNOWN", "")
		rejected(t, f.do(t, http.MethodPost, "/orders/1", order, jsonHeaders), 403, "ROUTE_UNKNOWN", "")
		expectOrigin(t, 0, "unexpected method and route")
	})

	t.Run("content-type-and-encoding", func(t *testing.T) {
		kit.ResetShopCounter(t)
		rejected(t, f.do(t, http.MethodPost, "/orders", order, map[string]string{"Content-Type": "text/plain"}), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
		rejected(t, f.do(t, http.MethodPost, "/orders", order, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
		rejected(t, f.do(t, http.MethodPost, "/contact", []byte(`{"name":"a"}`), jsonHeaders), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
		rejected(t, f.do(t, http.MethodPost, "/orders", order, map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip"}), 415, "CONTENT_ENCODING_UNSUPPORTED", "header.content-encoding")
		withCharset := f.do(t, http.MethodPost, "/orders", order, map[string]string{"Content-Type": "application/json; charset=utf-8"})
		if withCharset.Status != http.StatusCreated {
			t.Fatalf("content type with a charset was rejected: %d %s", withCharset.Status, withCharset.Body)
		}
		expectOrigin(t, 1, "content type")
	})

	t.Run("transfer-sizes", func(t *testing.T) {
		kit.ResetShopCounter(t)
		chunked := f.request(t, f.URL, http.MethodPost, "/orders", io.NopCloser(bytes.NewReader(order)))
		chunked.ContentLength = -1
		chunked.Header.Set("Content-Type", "application/json")
		reply := kit.Do(t, f.client(t), chunked)
		if reply.Status != http.StatusCreated {
			t.Fatalf("chunked transfer was rejected: %d %s", reply.Status, reply.Body)
		}
		seen := kit.ShopLast(t)
		if seen.BodySHA256 != digest(order) || seen.BodyLength != len(order) {
			t.Fatalf("body changed in chunked transfer: %d bytes", seen.BodyLength)
		}
		expectOrigin(t, 1, "chunked transfer")
		large := []byte(`{"sku":"ABC-1234","quantity":2,"note":"` + strings.Repeat("a", 5000) + `"}`)
		rejected(t, f.do(t, http.MethodPost, "/orders", large, jsonHeaders), 413, "BODY_TOO_LARGE", "body")
		oversized := f.request(t, f.URL, http.MethodPost, "/orders", io.NopCloser(bytes.NewReader(large)))
		oversized.ContentLength = -1
		oversized.Header.Set("Content-Type", "application/json")
		rejected(t, kit.Do(t, f.client(t), oversized), 413, "BODY_TOO_LARGE", "body")
		rejected(t, f.do(t, http.MethodPost, "/orders", []byte{}, jsonHeaders), 400, "BODY_REQUIRED", "body")
		rejected(t, f.do(t, http.MethodGet, "/search?q=book", []byte(`{"hidden":"body"}`), jsonHeaders), 400, "BODY_UNEXPECTED", "body")
		expectOrigin(t, 1, "size and unexpected body")
	})

	t.Run("untrusted-forwarding-header", func(t *testing.T) {
		kit.ResetShopCounter(t)
		own := localAddress(t, f.URL)
		reply := f.do(t, http.MethodGet, "/search?q=pen", nil, map[string]string{"X-Forwarded-For": "203.0.113.77", "X-Real-Ip": "203.0.113.77", "Forwarded": "for=203.0.113.77", "X-Forwarded-Host": "evil.example.net", "X-Forwarded-Proto": "http"})
		if reply.Status != http.StatusOK {
			t.Fatalf("status %d", reply.Status)
		}
		record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
		if record.ClientAddress != own || record.ClientSource != f.DirectSource {
			t.Fatalf("client address %q (%s), want %q (%s)", record.ClientAddress, record.ClientSource, own, f.DirectSource)
		}
		seen := kit.ShopLast(t)
		if got := seen.Headers["X-Forwarded-For"]; len(got) != 1 || got[0] != own {
			t.Fatalf("address forwarded to the origin %v, want %s", got, own)
		}
		if got := seen.Headers["X-Forwarded-Host"]; len(got) != 1 || got[0] != f.Host {
			t.Fatalf("host forwarded to the origin %v", got)
		}
		if got := seen.Headers["X-Forwarded-Proto"]; len(got) != 1 || got[0] != "https" {
			t.Fatalf("scheme forwarded to the origin %v", got)
		}
		if _, present := seen.Headers["X-Real-Ip"]; present {
			t.Fatalf("client-supplied X-Real-Ip reached the origin")
		}
		if _, present := seen.Headers["Forwarded"]; present {
			t.Fatalf("client-supplied Forwarded reached the origin")
		}
		if seen.Host != f.Host {
			t.Fatalf("host seen by the origin %q", seen.Host)
		}
	})

	if f.TrustedURL != "" {
		t.Run("verified-intermediate-proxy", func(t *testing.T) {
			kit.ResetShopCounter(t)
			send := func(chain string) kit.Record {
				req := f.request(t, f.TrustedURL, http.MethodGet, "/search?q=pen", nil)
				if chain != "" {
					req.Header.Set("X-Forwarded-For", chain)
				}
				reply := kit.Do(t, f.client(t), req)
				if reply.Status != http.StatusOK {
					t.Fatalf("status %d: %s", reply.Status, reply.Body)
				}
				return kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
			}
			if record := send("198.51.100.7"); record.ClientAddress != "198.51.100.7" || record.ClientSource != f.TrustedSource {
				t.Fatalf("address reported by the verified proxy was not used: %+v", record)
			}
			if seen := kit.ShopLast(t); len(seen.Headers["X-Forwarded-For"]) != 1 || seen.Headers["X-Forwarded-For"][0] != "198.51.100.7" {
				t.Fatalf("address forwarded to the origin %v", seen.Headers["X-Forwarded-For"])
			}
			if record := send("203.0.113.5, 198.51.100.7"); record.ClientAddress != "198.51.100.7" {
				t.Fatalf("client-supplied first address in the chain was chosen: %q", record.ClientAddress)
			}
			if record := send("2001:db8::c"); record.ClientAddress != "2001:db8::c" {
				t.Fatalf("IPv6 client address was not preserved: %q", record.ClientAddress)
			}
			own := localAddress(t, f.TrustedURL)
			for _, chain := range []string{"", "unknown", "198.51.100.7:1234abc", "999.1.1.1"} {
				record := send(chain)
				if record.ClientAddress != own {
					t.Fatalf("invalid chain %q gave address %q, want the proxy's own address %q", chain, record.ClientAddress, own)
				}
			}
		})
	}

	t.Run("redirect-hides-internal-address", func(t *testing.T) {
		internal := f.do(t, http.MethodGet, "/redirect?kind=internal", nil, nil)
		if internal.Status != http.StatusFound {
			t.Fatalf("status %d: %s", internal.Status, internal.Body)
		}
		location := internal.Header.Get("Location")
		if strings.Contains(location, "shop:8443") || !strings.HasPrefix(location, "https://"+f.Host) || !strings.HasSuffix(location, "/search?q=new") {
			t.Fatalf("redirect exposes the internal address or is broken: %q", location)
		}
		relative := f.do(t, http.MethodGet, "/redirect?kind=relative", nil, nil)
		if relative.Header.Get("Location") != "/search?q=new" {
			t.Fatalf("relative redirect changed: %q", relative.Header.Get("Location"))
		}
		rejected(t, f.do(t, http.MethodGet, "/redirect?kind=external", nil, nil), 400, "KIND_ENUM", "query.kind")
	})

	t.Run("caching-does-not-bypass-inspection", func(t *testing.T) {
		kit.ResetShopCounter(t)
		before := kit.AgentCounts(t)["total"]
		for range 3 {
			reply := f.do(t, http.MethodGet, "/catalog.json", nil, nil)
			if reply.Status != http.StatusOK || reply.Header.Get("Cache-Control") != "public, max-age=300" || reply.Header.Get("Vary") != "Accept-Encoding" {
				t.Fatalf("unexpected catalog reply: %d %v", reply.Status, reply.Header)
			}
			if reply.Header.Get("X-Request-Id") == "" {
				t.Fatalf("reply did not pass through the agent")
			}
		}
		expectOrigin(t, 3, "cacheable reply")
		if delta := kit.AgentCounts(t)["total"] - before; delta != 3 {
			t.Fatalf("agent saw %v requests, want 3", delta)
		}
	})

	t.Run("cookies-are-preserved", func(t *testing.T) {
		reply := f.do(t, http.MethodGet, "/cookies", nil, map[string]string{"Cookie": "theme=dark; lang=en"})
		if reply.Status != http.StatusOK {
			t.Fatalf("status %d", reply.Status)
		}
		set := reply.Header.Values("Set-Cookie")
		if len(set) != 2 || set[0] != "cart=3; Path=/; Secure; HttpOnly; SameSite=Lax" || set[1] != "preference=list; Path=/; Secure; Max-Age=3600" {
			t.Fatalf("cookies were merged or changed: %v", set)
		}
		if reply.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatalf("cache header changed: %q", reply.Header.Get("Cache-Control"))
		}
		var body struct {
			Cookie string `json:"cookie"`
		}
		kit.JSON(t, reply, &body)
		if body.Cookie != "theme=dark; lang=en" {
			t.Fatalf("cookie seen by the origin %q", body.Cookie)
		}
	})

	t.Run("rejection-does-not-affect-others-on-the-same-connection", func(t *testing.T) {
		kit.ResetShopCounter(t)
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: kit.TLS(t, f.Host, false), MaxConnsPerHost: 1, ForceAttemptHTTP2: false}}
		defer client.CloseIdleConnections()
		reused := []bool{}
		statuses := []int{}
		closing := []bool{}
		for _, target := range []string{"/search?q=pen", "/search?q=pen&page=0", "/search?q=%3Cscript%3E", "/search?q=notebook", "/cookies"} {
			req := f.request(t, f.URL, http.MethodGet, target, nil)
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = append(reused, info.Reused) }}
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("request %s got no response: %v", target, err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			statuses = append(statuses, resp.StatusCode)
			closing = append(closing, resp.Close)
		}
		if fmt.Sprint(statuses) != "[200 400 403 200 200]" {
			t.Fatalf("unexpected status sequence: %v", statuses)
		}
		wantReused, wantClosing := []bool{false}, []bool{}
		for i, status := range statuses {
			wantClosing = append(wantClosing, f.ClosesAfter[status])
			if i > 0 {
				wantReused = append(wantReused, !f.ClosesAfter[statuses[i-1]])
			}
		}
		if fmt.Sprint(closing) != fmt.Sprint(wantClosing) {
			t.Fatalf("connection close signal %v, want %v", closing, wantClosing)
		}
		if fmt.Sprint(reused) != fmt.Sprint(wantReused) {
			t.Fatalf("connection reuse %v, want %v", reused, wantReused)
		}
		expectOrigin(t, 3, "same connection")
	})

	t.Run("http2-multiplexed-stream-isolation", func(t *testing.T) {
		kit.ResetShopCounter(t)
		cfg := kit.TLS(t, f.Host, false)
		cfg.NextProtos = []string{"h2"}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, MaxConnsPerHost: 1}}
		defer client.CloseIdleConnections()
		warm := kit.Do(t, client, f.request(t, f.URL, http.MethodGet, "/search?q=pen", nil))
		if warm.Proto != "HTTP/2.0" {
			t.Fatalf("HTTP/2 was not used: %s", warm.Proto)
		}
		var wg sync.WaitGroup
		failures := make(chan string, 64)
		for i := range 24 {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				switch i % 3 {
				case 0:
					req := f.request(t, f.URL, http.MethodGet, "/cookies", nil)
					cookie := fmt.Sprintf("stream=%d", i)
					req.Header.Set("Cookie", cookie)
					resp, err := client.Do(req)
					if err != nil {
						failures <- "connection: " + err.Error()
						return
					}
					body, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if resp.StatusCode != 200 || !strings.Contains(string(body), `"`+cookie+`"`) {
						failures <- fmt.Sprintf("stream %d saw another stream's cookie: %s", i, body)
					}
				case 1:
					resp, err := client.Do(f.request(t, f.URL, http.MethodGet, "/search?q=%3Cscript%3E", nil))
					if err != nil {
						failures <- "connection: " + err.Error()
						return
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if resp.StatusCode != 403 {
						failures <- fmt.Sprintf("stream %d: status %d", i, resp.StatusCode)
					}
				default:
					query := fmt.Sprintf("product-%d", i)
					resp, err := client.Do(f.request(t, f.URL, http.MethodGet, "/search?q="+query, nil))
					if err != nil {
						failures <- "connection: " + err.Error()
						return
					}
					body, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if resp.StatusCode != 200 || !strings.Contains(string(body), `"query":"`+query+`"`) {
						failures <- fmt.Sprintf("stream %d received another stream's reply: %s", i, body)
					}
				}
			}(i)
		}
		wg.Wait()
		close(failures)
		for failure := range failures {
			t.Error(failure)
		}
		expectOrigin(t, 17, "multiplexed streams")
	})

	t.Run("websocket-echo-through-proxy", func(t *testing.T) {
		kit.ResetShopCounter(t)
		cfg := kit.TLS(t, f.Host, false)
		conn, err := tls.Dial("tcp", f.hostPort(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		key := "dGhlIHNhbXBsZSBub25jZQ=="
		fmt.Fprintf(conn, "GET /ws/echo HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", f.Host, key)
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, nil)
		if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("websocket handshake failed: %v status %d", err, resp.StatusCode)
		}
		if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
			t.Fatalf("missing upgrade header in the answer: %v", resp.Header)
		}
		payload := []byte("matrix-echo")
		wsMaskedWrite(t, conn, 0x81, payload)
		opcode, got := wsReadFrame(t, reader)
		if opcode != 0x81 || string(got) != string(payload) {
			t.Fatalf("echo mismatch: opcode %x got %q want %q", opcode, got, payload)
		}
		conn.Close()
		expectOrigin(t, 1, "websocket echo")
	})

	t.Run("websocket-refused-opening-request-does-not-reach-origin", func(t *testing.T) {
		kit.ResetShopCounter(t)
		reply := f.do(t, http.MethodGet, "/ws/echo?room=UPPER", nil, map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13"})
		if reply.Status != http.StatusBadRequest {
			t.Fatalf("bad room parameter accepted: %d %s", reply.Status, reply.Body)
		}
		expectOrigin(t, 0, "refused websocket")
	})

	t.Run("event-stream-arrives-without-buffering", func(t *testing.T) {
		kit.ResetShopCounter(t)
		client := f.client(t)
		client.Timeout = 15 * time.Second
		req := f.request(t, f.URL, http.MethodGet, "/events?count=2&gap=100", nil)
		req.Header.Set("Accept", "text/event-stream")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("event stream status %d: %s", resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
			t.Fatalf("content type %q", ct)
		}
		reader := bufio.NewReader(resp.Body)
		first, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(first, "id: ") {
			t.Fatalf("first line of the event stream: %q %v", first, err)
		}
		rest, _ := io.ReadAll(reader)
		if !strings.Contains(string(rest), "\"n\":2") {
			t.Fatalf("second event did not arrive: %q", rest)
		}
		expectOrigin(t, 1, "event stream")
	})

	t.Run("event-stream-refused-opening-request-does-not-reach-origin", func(t *testing.T) {
		kit.ResetShopCounter(t)
		reply := f.do(t, http.MethodGet, "/events?count=0", nil, nil)
		if reply.Status != http.StatusBadRequest {
			t.Fatalf("bad count parameter accepted: %d %s", reply.Status, reply.Body)
		}
		expectOrigin(t, 0, "refused event stream")
	})

	t.Run("legacy-tls-is-rejected", func(t *testing.T) {
		cfg := kit.TLS(t, f.Host, false)
		cfg.MinVersion = tls.VersionTLS10
		cfg.MaxVersion = tls.VersionTLS11
		resp, err := kit.Client(cfg).Do(f.request(t, f.URL, http.MethodGet, "/search?q=pen", nil))
		if err == nil {
			resp.Body.Close()
			t.Fatal("legacy TLS version was accepted")
		}
	})
}

func wsMaskedWrite(t *testing.T, conn net.Conn, first byte, payload []byte) {
	t.Helper()
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	head := []byte{first}
	size := len(payload)
	switch {
	case size < 126:
		head = append(head, byte(size)|0x80)
	case size <= 0xffff:
		head = binary.BigEndian.AppendUint16(append(head, 126|0x80), uint16(size))
	default:
		head = binary.BigEndian.AppendUint64(append(head, 127|0x80), uint64(size))
	}
	head = append(head, mask[:]...)
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	head = append(head, masked...)
	if _, err := conn.Write(head); err != nil {
		t.Fatal(err)
	}
}

func wsReadFrame(t *testing.T, reader *bufio.Reader) (byte, []byte) {
	t.Helper()
	head := make([]byte, 2)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("reading frame header: %v", err)
	}
	size := uint64(head[1] & 0x7f)
	switch size {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(reader, ext); err != nil {
			t.Fatal(err)
		}
		size = uint64(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(reader, ext); err != nil {
			t.Fatal(err)
		}
		size = binary.BigEndian.Uint64(ext)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(reader, data); err != nil {
		t.Fatalf("reading frame payload (%d bytes): %v", size, err)
	}
	return head[0], data
}
