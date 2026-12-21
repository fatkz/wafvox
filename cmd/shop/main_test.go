package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type searchReply struct {
	Query string `json:"query"`
	Page  int    `json:"page"`
	Items []struct {
		ID    string  `json:"id"`
		Name  string  `json:"name"`
		Price float64 `json:"price"`
	} `json:"items"`
}

type counterReply struct {
	Total  int64            `json:"total"`
	Routes map[string]int64 `json:"routes"`
}

func call(t *testing.T, handler http.Handler, method, target string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder, into any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, rec.Body.String())
	}
}

func readCounter(t *testing.T, hits *counter) counterReply {
	t.Helper()
	rec := call(t, hooks(hits), "GET", "/__test/counter", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("counter could not be read: %d", rec.Code)
	}
	var reply counterReply
	decode(t, rec, &reply)
	return reply
}

func TestSearchEchoesDecodedQueryAndPage(t *testing.T) {
	app := application(newCounter())
	rec := call(t, app, "GET", "/search?q=C%2B%2B+book&page=2", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var reply searchReply
	decode(t, rec, &reply)
	if reply.Query != "C++ book" || reply.Page != 2 {
		t.Fatalf("unexpected response: %+v", reply)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("content type %q", got)
	}
}

func TestSearchFindsCatalogItemsWithTurkishCaseFolding(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "unicode_samples.json"))
	if err != nil {
		t.Fatal(err)
	}
	var samples struct {
		Products []product `json:"products"`
		Searches []struct {
			Target   string `json:"target"`
			Fragment string `json:"fragment"`
		} `json:"searches"`
	}
	if err := json.Unmarshal(raw, &samples); err != nil || len(samples.Products) == 0 || len(samples.Searches) == 0 {
		t.Fatalf("unicode samples could not be loaded: %v", err)
	}
	original := catalog
	catalog = append(append([]product{}, original...), samples.Products...)
	t.Cleanup(func() { catalog = original })
	app := application(newCounter())
	cases := map[string]string{
		"/search?q=C%2B%2B+book": "C++ book",
		"/search?q=O%27Neill":    "O'Neill",
		"/search?q=ISTANBUL":     "Istanbul",
		"/search?q=rtx-4090":     "RTX-4090",
	}
	for _, sample := range samples.Searches {
		cases[sample.Target] = sample.Fragment
	}
	for target, fragment := range cases {
		rec := call(t, app, "GET", target, nil, nil)
		var reply searchReply
		decode(t, rec, &reply)
		if len(reply.Items) == 0 {
			t.Errorf("no results for %s", target)
			continue
		}
		for _, item := range reply.Items {
			if item.ID == "" || item.Price <= 0 || !strings.Contains(strings.ToLower(item.Name), strings.ToLower(fragment)) && !strings.Contains(item.Name, fragment) {
				t.Errorf("unexpected product for %s: %+v", target, item)
			}
		}
	}
	rec := call(t, app, "GET", "/search?q=missing-product-zzz", nil, nil)
	var empty searchReply
	decode(t, rec, &empty)
	if rec.Code != http.StatusOK || len(empty.Items) != 0 || empty.Page != 1 {
		t.Fatalf("unexpected empty search: %d %+v", rec.Code, empty)
	}
}

func TestSearchItemsExposeOnlyPublicFields(t *testing.T) {
	rec := call(t, application(newCounter()), "GET", "/search?q=book", nil, nil)
	var raw struct {
		Items []map[string]any `json:"items"`
	}
	decode(t, rec, &raw)
	if len(raw.Items) == 0 {
		t.Fatal("no results")
	}
	for _, item := range raw.Items {
		if len(item) != 3 || item["id"] == nil || item["name"] == nil || item["price"] == nil {
			t.Fatalf("unexpected product fields: %v", item)
		}
	}
}

func TestEveryApplicationRequestIsCountedOnce(t *testing.T) {
	hits := newCounter()
	app := application(hits)
	call(t, app, "GET", "/search?q=a", nil, nil)
	call(t, app, "GET", "/search?q=b&page=x", nil, nil)
	call(t, app, "POST", "/echo", []byte("{}"), nil)
	call(t, app, "GET", "/unknown", nil, nil)
	reply := readCounter(t, hits)
	if reply.Total != 4 || reply.Routes["GET /search"] != 2 || reply.Routes["POST /echo"] != 1 || reply.Routes["GET /unknown"] != 1 {
		t.Fatalf("unexpected counter: %+v", reply)
	}
}

func TestHealthCheckIsNotCounted(t *testing.T) {
	hits := newCounter()
	rec := call(t, application(hits), "GET", "/healthz", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if reply := readCounter(t, hits); reply.Total != 0 {
		t.Fatalf("health request was counted: %+v", reply)
	}
}

func TestEchoReportsBodyDigestAndRequestDetails(t *testing.T) {
	body := []byte(`{"name":"Zoë","count":3}`)
	rec := call(t, application(newCounter()), "POST", "/echo?a=1&a=2&b=", body, map[string]string{"Content-Type": "application/json", "X-Sample": "value"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var reply struct {
		Method      string              `json:"method"`
		Path        string              `json:"path"`
		RawQuery    string              `json:"raw_query"`
		ContentType string              `json:"content_type"`
		BodyLength  int                 `json:"body_length"`
		BodySHA256  string              `json:"body_sha256"`
		Headers     map[string][]string `json:"headers"`
	}
	decode(t, rec, &reply)
	sum := sha256.Sum256(body)
	if reply.Method != "POST" || reply.Path != "/echo" || reply.RawQuery != "a=1&a=2&b=" || reply.ContentType != "application/json" {
		t.Fatalf("unexpected request detail: %+v", reply)
	}
	if reply.BodyLength != len(body) || reply.BodySHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("unexpected body digest: %+v", reply)
	}
	if got := reply.Headers["X-Sample"]; len(got) != 1 || got[0] != "value" {
		t.Fatalf("header was not echoed: %v", reply.Headers)
	}
}

func TestEchoRejectsOversizedBody(t *testing.T) {
	hits := newCounter()
	rec := call(t, application(hits), "POST", "/echo", bytes.Repeat([]byte("a"), maxEchoBody+1), nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestHooksReportAndResetCounter(t *testing.T) {
	hits := newCounter()
	call(t, application(hits), "GET", "/search?q=a", nil, nil)
	if reply := readCounter(t, hits); reply.Total != 1 {
		t.Fatalf("counter %+v", reply)
	}
	rec := call(t, hooks(hits), "POST", "/__test/reset", nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("reset status %d", rec.Code)
	}
	if reply := readCounter(t, hits); reply.Total != 0 || len(reply.Routes) != 0 {
		t.Fatalf("counter was not reset: %+v", reply)
	}
}

func TestApplicationDoesNotExposeTestHooks(t *testing.T) {
	hits := newCounter()
	rec := call(t, application(hits), "GET", "/__test/counter", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("test endpoint is exposed on the application listener: %d", rec.Code)
	}
}

func TestHooksExposeLastApplicationRequest(t *testing.T) {
	hits := newCounter()
	if rec := call(t, hooks(hits), "GET", "/__test/last", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("status with no request %d", rec.Code)
	}
	call(t, application(hits), "GET", "/healthz", nil, nil)
	call(t, application(hits), "GET", "/search?q=pen", nil, map[string]string{"X-Request-Id": "req_sample", "X-Forwarded-For": "192.0.2.25"})
	rec := call(t, hooks(hits), "GET", "/__test/last", nil, nil)
	var seen struct {
		Method   string              `json:"method"`
		Path     string              `json:"path"`
		RawQuery string              `json:"raw_query"`
		Headers  map[string][]string `json:"headers"`
	}
	decode(t, rec, &seen)
	if seen.Method != "GET" || seen.Path != "/search" || seen.RawQuery != "q=pen" || seen.Headers["X-Request-Id"][0] != "req_sample" {
		t.Fatalf("unexpected last request: %+v", seen)
	}
	call(t, hooks(hits), "POST", "/__test/reset", nil, nil)
	if rec := call(t, hooks(hits), "GET", "/__test/last", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("status after reset %d", rec.Code)
	}
}

func TestOrderEndpointEchoesParsedJSON(t *testing.T) {
	hits := newCounter()
	app := application(hits)
	body := []byte(`{"sku":"ABC-1234","quantity":2,"note":"gift wrap"}`)
	rec := call(t, app, "POST", "/orders", body, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var reply struct {
		OrderID  string `json:"order_id"`
		SKU      string `json:"sku"`
		Quantity int    `json:"quantity"`
		Note     string `json:"note"`
	}
	decode(t, rec, &reply)
	if reply.OrderID == "" || reply.SKU != "ABC-1234" || reply.Quantity != 2 || reply.Note != "gift wrap" {
		t.Fatalf("unexpected order response: %+v", reply)
	}
	lenient := call(t, app, "POST", "/orders", []byte(`{"sku":"x","quantity":0,"admin":true}`), map[string]string{"Content-Type": "application/json"})
	if lenient.Code != http.StatusCreated {
		t.Fatalf("the sample shop must not validate, status %d", lenient.Code)
	}
	seen := hits.lastSeen()
	sum := sha256.Sum256([]byte(`{"sku":"x","quantity":0,"admin":true}`))
	if seen["body_sha256"] != hex.EncodeToString(sum[:]) || seen["body_length"] != 37 {
		t.Fatalf("last request body was not recorded: %v %v", seen["body_sha256"], seen["body_length"])
	}
}

func TestContactEndpointEchoesFormPairsInOrder(t *testing.T) {
	app := application(newCounter())
	rec := call(t, app, "POST", "/contact", []byte("name=Zo%C3%AB+Miller&email=zoe%40example.com&message=Hello&message="), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var reply struct {
		Received [][2]string `json:"received"`
	}
	decode(t, rec, &reply)
	want := [][2]string{{"name", "Zoë Miller"}, {"email", "zoe@example.com"}, {"message", "Hello"}, {"message", ""}}
	if len(reply.Received) != len(want) {
		t.Fatalf("unexpected form fields: %v", reply.Received)
	}
	for i := range want {
		if reply.Received[i] != want[i] {
			t.Fatalf("unexpected form field %d: %v", i, reply.Received[i])
		}
	}
}

func TestRedirectCacheAndCookieEndpoints(t *testing.T) {
	app := application(newCounter())
	internal := call(t, app, "GET", "/redirect?kind=internal", nil, nil)
	if internal.Code != http.StatusFound || internal.Header().Get("Location") != "https://shop:8443/search?q=new" {
		t.Fatalf("unexpected internal redirect: %d %q", internal.Code, internal.Header().Get("Location"))
	}
	relative := call(t, app, "GET", "/redirect?kind=relative", nil, nil)
	if relative.Code != http.StatusFound || relative.Header().Get("Location") != "/search?q=new" {
		t.Fatalf("unexpected relative redirect: %q", relative.Header().Get("Location"))
	}
	catalog := call(t, app, "GET", "/catalog.json", nil, nil)
	if catalog.Code != http.StatusOK || catalog.Header().Get("Cache-Control") != "public, max-age=300" || catalog.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("unexpected catalog headers: %v", catalog.Header())
	}
	cookies := call(t, app, "GET", "/cookies", nil, map[string]string{"Cookie": "theme=dark; lang=en"})
	set := cookies.Header().Values("Set-Cookie")
	if len(set) != 2 || !strings.HasPrefix(set[0], "cart=") || !strings.HasPrefix(set[1], "preference=") {
		t.Fatalf("unexpected cookies: %v", set)
	}
	var reply struct {
		Cookie string `json:"cookie"`
	}
	decode(t, cookies, &reply)
	if reply.Cookie != "theme=dark; lang=en" || cookies.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("unexpected cookie echo: %q %q", reply.Cookie, cookies.Header().Get("Cache-Control"))
	}
}
