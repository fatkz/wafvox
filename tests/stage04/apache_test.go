package stage04

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/tests/kit"
	"wafcore/tests/matrix"
)

func apache(t *testing.T) matrix.Front {
	t.Helper()
	return matrix.FromEnv(t, "apache")
}

func nginx(t *testing.T) matrix.Front {
	t.Helper()
	return matrix.FromEnv(t, "nginx")
}

func TestMatrixSingleAgent(t *testing.T) {
	matrix.Run(t, apache(t))
}

func TestMatrixTwoAgents(t *testing.T) {
	matrix.Run(t, apache(t))
}

func TestBalancerSpreadsTrafficAcrossAgents(t *testing.T) {
	f := apache(t)
	f.Settle(t)
	client := kit.Client(kit.TLS(t, "agent", true))
	bases := strings.Split(kit.Env(t, "AGENT_ADMIN_URLS"), ",")
	if len(bases) != 2 {
		t.Fatalf("expected two agent admin addresses: %v", bases)
	}
	count := func(base string) string {
		reply := kit.Do(t, client, kit.Request(t, http.MethodGet, base+"/metrics", nil))
		for _, line := range strings.Split(string(reply.Body), "\n") {
			if strings.HasPrefix(line, "waf_request_duration_seconds_count ") {
				return strings.TrimPrefix(line, "waf_request_duration_seconds_count ")
			}
		}
		t.Fatalf("metric not found: %s", base)
		return ""
	}
	before := []string{count(bases[0]), count(bases[1])}
	deadline := time.Now().Add(20 * time.Second)
	for {
		for range 20 {
			if reply := f.Call(t, http.MethodGet, "/search?q=pen", nil, nil); reply.Status != http.StatusOK {
				t.Fatalf("status %d", reply.Status)
			}
		}
		after := []string{count(bases[0]), count(bases[1])}
		if before[0] != after[0] && before[1] != after[1] {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("traffic was not spread across both agents: before %v after %v", before, after)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func TestApacheRejectsUnknownHostAndServerName(t *testing.T) {
	f := apache(t)
	f.Settle(t)
	kit.ResetShopCounter(t)
	req := kit.Request(t, http.MethodGet, f.URL+"/search?q=pen", nil)
	req.Host = "other.example.net"
	reply := kit.Do(t, kit.Client(kit.TLS(t, f.Host, false)), req)
	if reply.Status != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host status %d", reply.Status)
	}
	cfg := kit.TLS(t, "other.example.net", false)
	cfg.InsecureSkipVerify = true
	resp, err := kit.Client(cfg).Do(kit.Request(t, http.MethodGet, f.URL+"/search?q=pen", nil))
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("status %d for an unknown server name", resp.StatusCode)
		}
	}
	if got := kit.ShopCounter(t).Total; got != 0 {
		t.Fatalf("unknown host reached the origin: %d", got)
	}
}

func TestApacheBodyLimitStopsOversizedRequestBeforeAgent(t *testing.T) {
	f := apache(t)
	f.Settle(t)
	kit.ResetShopCounter(t)
	before := kit.AgentCounts(t)["total"]
	req := kit.Request(t, http.MethodPost, f.URL+"/orders", bytes.NewReader(bytes.Repeat([]byte("a"), 2<<20)))
	req.Host = f.Host
	req.Header.Set("Content-Type", "application/json")
	resp, err := kit.Client(kit.TLS(t, f.Host, false)).Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status %d for a body over the ingress limit", resp.StatusCode)
		}
	}
	if delta := kit.AgentCounts(t)["total"] - before; delta != 0 {
		t.Fatalf("body over the ingress limit reached the agent: %v", delta)
	}
	if got := kit.ShopCounter(t).Total; got != 0 {
		t.Fatalf("body over the ingress limit reached the origin: %d", got)
	}
}

func TestApacheHidesVersionAndKeepsRequestIdentity(t *testing.T) {
	f := apache(t)
	f.Settle(t)
	reply := f.Call(t, http.MethodGet, "/search?q=pen", nil, map[string]string{"X-Request-Id": "req_client_choice_0001"})
	if server := reply.Header.Get("Server"); server != "Apache" {
		t.Fatalf("server header carries a version or is missing: %q", server)
	}
	id := reply.Header.Get("X-Request-Id")
	if id == "" || id == "req_client_choice_0001" {
		t.Fatalf("unexpected request id: %q", id)
	}
	if seen := kit.ShopLast(t); len(seen.Headers["X-Request-Id"]) != 1 || seen.Headers["X-Request-Id"][0] != id {
		t.Fatalf("id forwarded to the origin %v, in the response %s", seen.Headers["X-Request-Id"], id)
	}
	for _, name := range []string{"Via", "X-Forwarded-Server", "X-Powered-By"} {
		if value := reply.Header.Get(name); value != "" {
			t.Fatalf("response carries header %s: %q", name, value)
		}
	}
}

type view struct {
	Status       int
	Problem      map[string]string
	Reason       string
	Rule         string
	Field        string
	Route        string
	Origin       string
	Source       string
	OwnAddress   bool
	Location     string
	Cookies      []string
	CacheControl string
	Vary         string
	OriginDelta  int64
	SeenMethod   string
	SeenPath     string
	SeenQuery    string
	SeenHost     string
	SeenBody     string
	SeenForward  map[string][]string
	ForwardedOwn bool
}

type sample struct {
	name    string
	method  string
	target  string
	body    []byte
	chunked bool
	headers map[string]string
}

func observe(t *testing.T, f matrix.Front, c sample) view {
	t.Helper()
	kit.ResetShopCounter(t)
	own := matrix.LocalAddress(t, f.URL)
	var reader io.Reader
	if c.body != nil {
		reader = bytes.NewReader(c.body)
		if c.chunked {
			reader = io.MultiReader(bytes.NewReader(c.body))
		}
	}
	req := kit.Request(t, c.method, f.URL+c.target, reader)
	req.Host = f.Host
	for name, value := range c.headers {
		req.Header.Set(name, value)
	}
	reply := kit.Do(t, kit.Client(kit.TLS(t, f.Host, false)), req)
	v := view{Status: reply.Status, Location: reply.Header.Get("Location"), CacheControl: reply.Header.Get("Cache-Control"), Vary: reply.Header.Get("Vary")}
	v.Cookies = append(v.Cookies, reply.Header.Values("Set-Cookie")...)
	sort.Strings(v.Cookies)
	if reply.Status >= 400 {
		var body map[string]string
		if err := json.Unmarshal(reply.Body, &body); err != nil {
			t.Fatalf("%s %s error body is not JSON: %q", f.Name, c.name, reply.Body)
		}
		delete(body, "request_id")
		v.Problem = body
	}
	id := reply.Header.Get("X-Request-Id")
	if id == "" {
		t.Fatalf("%s %s response has no request id (status %d)", f.Name, c.name, reply.Status)
	}
	rec := kit.AgentRecord(t, id)
	v.Reason, v.Rule, v.Field, v.Route, v.Origin, v.Source = rec.ReasonCode, rec.RuleID, rec.Field, rec.RouteID, rec.Origin, rec.ClientSource
	v.OwnAddress = rec.ClientAddress == own
	v.OriginDelta = kit.ShopCounter(t).Total
	if v.OriginDelta > 0 {
		seen := kit.ShopLast(t)
		v.SeenMethod, v.SeenPath, v.SeenQuery, v.SeenHost, v.SeenBody = seen.Method, seen.Path, seen.RawQuery, seen.Host, seen.BodySHA256
		v.SeenForward = map[string][]string{}
		for _, name := range []string{"X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Real-Ip", "Via", "X-Forwarded-Server", "Content-Type", "Cookie", "Accept-Language"} {
			if values := seen.Headers[name]; len(values) > 0 {
				v.SeenForward[name] = values
			}
		}
		v.ForwardedOwn = reflect.DeepEqual(seen.Headers["X-Forwarded-For"], []string{own})
	}
	return v
}

func TestFrontsReachTheSameOutcome(t *testing.T) {
	a, n := apache(t), nginx(t)
	a.Settle(t)
	n.Settle(t)
	jsonType := map[string]string{"Content-Type": "application/json"}
	formType := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	var unicode struct {
		SearchTarget string `json:"search_target"`
		OrderBody    string `json:"order_body"`
		FormBody     string `json:"form_body"`
	}
	kit.Samples(t, "unicode_samples.json", &unicode)
	if unicode.SearchTarget == "" || unicode.OrderBody == "" || unicode.FormBody == "" {
		t.Fatalf("unicode samples are incomplete: %+v", unicode)
	}
	samples := []sample{
		{name: "unicode search", method: "GET", target: unicode.SearchTarget, headers: map[string]string{"Accept-Language": "tr-TR", "Cookie": "cart=3; theme=dark"}},
		{name: "forged forwarding headers", method: "GET", target: "/search?q=pen", headers: map[string]string{"X-Forwarded-For": "203.0.113.77", "Forwarded": "for=203.0.113.78", "X-Real-IP": "203.0.113.79", "X-Forwarded-Host": "evil.example.net", "X-Forwarded-Proto": "http"}},
		{name: "xss query", method: "GET", target: "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"},
		{name: "page range", method: "GET", target: "/search?q=pen&page=0"},
		{name: "undefined parameter", method: "GET", target: "/search?q=pen&debug=1"},
		{name: "unknown route", method: "GET", target: "/management"},
		{name: "wrong method", method: "DELETE", target: "/search?q=pen"},
		{name: "conforming order", method: "POST", target: "/orders", body: []byte(unicode.OrderBody), headers: jsonType},
		{name: "chunked order", method: "POST", target: "/orders", body: []byte(`{"sku":"ABC-1234","quantity":3}`), chunked: true, headers: jsonType},
		{name: "quantity range", method: "POST", target: "/orders", body: []byte(`{"sku":"ABC-1234","quantity":0}`), headers: jsonType},
		{name: "sqli note", method: "POST", target: "/orders", body: []byte(`{"sku":"ABC-1234","quantity":1,"note":"1' OR '1'='1' -- "}`), headers: jsonType},
		{name: "duplicate key", method: "POST", target: "/orders", body: []byte(`{"sku":"ABC-1234","quantity":1,"quantity":2}`), headers: jsonType},
		{name: "wrong content type", method: "POST", target: "/orders", body: []byte(`{"sku":"ABC-1234","quantity":1}`), headers: map[string]string{"Content-Type": "text/plain"}},
		{name: "body over the route limit", method: "POST", target: "/orders", body: []byte(`{"sku":"ABC-1234","quantity":1,"note":"` + strings.Repeat("a", 5000) + `"}`), headers: jsonType},
		{name: "conforming form", method: "POST", target: "/contact", body: []byte(unicode.FormBody), headers: formType},
		{name: "repeated form key", method: "POST", target: "/contact", body: []byte("name=a&name=b&email=a%40b.co&message=m"), headers: formType},
		{name: "redirect to internal address", method: "GET", target: "/redirect?kind=internal"},
		{name: "relative redirect", method: "GET", target: "/redirect?kind=relative"},
		{name: "cacheable reply", method: "GET", target: "/catalog.json"},
		{name: "cookies", method: "GET", target: "/cookies"},
	}
	for _, c := range samples {
		t.Run(c.name, func(t *testing.T) {
			left, right := observe(t, n, c), observe(t, a, c)
			if !reflect.DeepEqual(left, right) {
				t.Fatalf("the two fronts gave different results\nnginx  %+v\napache %+v", left, right)
			}
			if left.Source != "trusted_proxy" || !left.OwnAddress {
				t.Fatalf("client address did not come from the verified proxy: %+v", left)
			}
		})
	}
}

func TestLargeDeclaredBodyGetsAgentVerdictOnBothFronts(t *testing.T) {
	body := []byte(`{"sku":"ABC-1234","quantity":1,"note":"` + strings.Repeat("a", 600<<10) + `"}`)
	for _, f := range []matrix.Front{nginx(t), apache(t)} {
		f.Settle(t)
		kit.ResetShopCounter(t)
		for i := range 4 {
			reply := f.Call(t, http.MethodPost, "/orders", body, map[string]string{"Content-Type": "application/json"})
			if reply.Status != http.StatusRequestEntityTooLarge {
				t.Fatalf("%s attempt %d: status %d for a 600 KiB body: %.120s", f.Name, i, reply.Status, reply.Body)
			}
			var problem map[string]string
			if err := json.Unmarshal(reply.Body, &problem); err != nil || problem["code"] != "BODY_TOO_LARGE" {
				t.Fatalf("%s attempt %d: agent verdict did not reach the client: %.120s", f.Name, i, reply.Body)
			}
			if ok := f.Call(t, http.MethodGet, "/search?q=pen", nil, nil); ok.Status != http.StatusOK {
				t.Fatalf("%s attempt %d: next request status %d", f.Name, i, ok.Status)
			}
		}
		if got := kit.ShopCounter(t).Routes["POST /orders"]; got != 0 {
			t.Fatalf("%s: oversized body reached the origin: %d", f.Name, got)
		}
	}
}

func stalled(t *testing.T, f matrix.Front) (string, time.Duration) {
	t.Helper()
	target, err := url.Parse(f.URL)
	kit.Infra(t, err, "address")
	cfg := kit.TLS(t, f.Host, false)
	cfg.NextProtos = []string{"http/1.1"}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", target.Host, cfg)
	kit.Infra(t, err, f.Name+" connection")
	defer conn.Close()
	started := time.Now()
	fmt.Fprintf(conn, "POST /orders HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{\"sku\":\"ABC-1234\",", f.Host)
	conn.SetReadDeadline(time.Now().Add(40 * time.Second))
	data, err := io.ReadAll(conn)
	elapsed := time.Since(started)
	if len(data) == 0 {
		if err != nil && !strings.Contains(err.Error(), "EOF") && !strings.Contains(err.Error(), "reset") && !strings.Contains(err.Error(), "closed") {
			return "no timeout: " + err.Error(), elapsed
		}
		return "closed", elapsed
	}
	line, _, _ := strings.Cut(string(data), "\r\n")
	return line, elapsed
}

func TestStalledBodyIsCutOffOnBothFronts(t *testing.T) {
	fronts := []matrix.Front{nginx(t), apache(t)}
	for _, f := range fronts {
		f.Settle(t)
	}
	kit.ResetShopCounter(t)
	results := make([]string, len(fronts))
	spent := make([]time.Duration, len(fronts))
	var group sync.WaitGroup
	for i, f := range fronts {
		group.Add(1)
		go func() {
			defer group.Done()
			results[i], spent[i] = stalled(t, f)
		}()
	}
	group.Wait()
	for i, f := range fronts {
		if results[i] != "closed" && !strings.Contains(results[i], " 408") {
			t.Fatalf("%s did not cut off the partial body: %q", f.Name, results[i])
		}
		if spent[i] < 3*time.Second || spent[i] > 25*time.Second {
			t.Fatalf("%s cut off the partial body after %s", f.Name, spent[i].Round(time.Millisecond))
		}
	}
	if got := kit.ShopCounter(t).Total; got != 0 {
		t.Fatalf("partial body reached the origin: %d", got)
	}
	for _, f := range fronts {
		if reply := f.Call(t, http.MethodGet, "/search?q=pen", nil, nil); reply.Status != http.StatusOK {
			t.Fatalf("%s does not serve after the cut-off: %d", f.Name, reply.Status)
		}
	}
}
