package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func unseenField(t *testing.T, shape UnseenShape, name string) UnseenField {
	t.Helper()
	for _, field := range shape.Query {
		if field.Name == name {
			return field
		}
	}
	t.Fatalf("field %s missing from %+v", name, shape.Query)
	return UnseenField{}
}

func onlyShape(t *testing.T, batch UnseenBatch) UnseenShape {
	t.Helper()
	if len(batch.Shapes) != 1 {
		t.Fatalf("expected one shape, got %+v", batch.Shapes)
	}
	return batch.Shapes[0]
}

func repeat(u *Unseen, times int, item unseenItem) {
	for range times {
		u.add(item)
	}
}

func TestUnseenShapesCarryNoValues(t *testing.T) {
	u := NewUnseen(8, 500)
	key := strings.Join([]string{"sk", "live0123456789abcdefABCDEF"}, "-")
	query := "email=jane.doe%40example.com&page=2&sort=asc&q=hello+world+jane&api_" + "key=" + key + "&sort=desc&host=192.0.2.44&ref=7f1c2e4a-8b9d-4c3e-a1f2-0d9e8c7b6a51&price=12.50&flag=true&blank=&name=Ahmet"
	repeat(u, 6, unseenItem{method: "POST", path: "/orders/123456/items/7f1c2e4a-8b9d-4c3e-a1f2-0d9e8c7b6a51", query: query, media: "application/json; charset=utf-8", size: 700})
	batch := u.Take()
	encoded, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"123456", "7f1c2e4a", "jane", "example.com", "hello", "world", "sk-live", "0123456789", "192.0.2", "12.50", "Ahmet"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("shape leaked a request value %q: %s", secret, encoded)
		}
	}
	shape := onlyShape(t, batch)
	if shape.Method != "POST" || shape.Path != "/orders/{int}/items/{uuid}" || shape.Hits != 6 || shape.Body != "json" || shape.BodyBytes != 1024 {
		t.Fatalf("unexpected shape: %+v", shape)
	}
	want := map[string]string{"email": "email", "page": "integer", "sort": "word", "q": "text", "api_key": "token", "host": "token", "ref": "uuid", "price": "number", "flag": "boolean", "blank": "empty", "name": "text"}
	for name, kind := range want {
		if got := unseenField(t, shape, name); got.Kind != kind || got.Seen != 6 {
			t.Fatalf("%s: expected kind %s in six requests, got %+v", name, kind, got)
		}
	}
	sort := unseenField(t, shape, "sort")
	if !sort.Multi || !slices.Equal(sort.Values, []string{"asc", "desc"}) {
		t.Fatalf("words repeated in enough requests should be kept and the field marked multi: %+v", sort)
	}
	if q := unseenField(t, shape, "q"); len(q.Values) != 0 || q.Length != 16 {
		t.Fatalf("free text keeps only a length bucket: %+v", q)
	}
	if again := u.Take(); len(again.Shapes) != 0 || again.Dropped != 0 {
		t.Fatalf("take must reset the table: %+v", again)
	}
}

func TestUnseenKeepsWordsOnlyWithEnoughEvidence(t *testing.T) {
	u := NewUnseen(8, 500)
	repeat(u, 6, unseenItem{method: "GET", path: "/login", query: "password=sunshine&session=abc&mode=dark"})
	shape := onlyShape(t, u.Take())
	for _, name := range []string{"password", "session"} {
		if field := unseenField(t, shape, name); len(field.Values) != 0 {
			t.Fatalf("%s is a sensitive name and must not keep words: %+v", name, field)
		}
	}
	if mode := unseenField(t, shape, "mode"); !slices.Equal(mode.Values, []string{"dark"}) {
		t.Fatalf("a word seen in five or more requests is kept: %+v", mode)
	}
	search := NewUnseen(8, 500)
	repeat(search, 5, unseenItem{method: "GET", path: "/search", query: "q=diabetes"})
	search.add(unseenItem{method: "GET", path: "/search", query: "q=asthma"})
	if q := unseenField(t, onlyShape(t, search.Take()), "q"); len(q.Values) != 0 || q.Kind != "word" {
		t.Fatalf("a field with any rare word looks like free text and keeps no word: %+v", q)
	}
	rare := NewUnseen(8, 500)
	repeat(rare, 4, unseenItem{method: "GET", path: "/search", query: "q=diabetes"})
	if q := unseenField(t, onlyShape(t, rare.Take()), "q"); len(q.Values) != 0 {
		t.Fatalf("a word seen in fewer than five requests is never kept: %+v", q)
	}
	words := NewUnseen(8, 50)
	for index := range 9 {
		repeat(words, 5, unseenItem{method: "GET", path: "/list", query: "color=" + strings.Repeat(string(rune('a'+index)), 3)})
	}
	color := unseenField(t, onlyShape(t, words.Take()), "color")
	if !color.Many || len(color.Values) != 0 || color.Seen != 45 {
		t.Fatalf("more than eight distinct words must drop the word list: %+v", color)
	}
}

func TestUnseenPathTemplates(t *testing.T) {
	cases := map[string]string{
		"/":                                  "/",
		"":                                   "/",
		"/v2/api/":                           "/v2/api",
		"/users/jane.doe@example.com/avatar": "/users/{email}/avatar",
		"/files/0a1b2c3d4e5f6a7b8c9d0e1f":    "/files/{token}",
		"/report/inv-000123":                 "/report/{str}",
		"/a%2Fb/c":                           "/{str}/c",
		"/docs//guide":                       "/docs/guide",
		"/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx.c2lnbmF0dXJlZ29lc2hlcmU": "/t/{token}",
		"/x/" + strings.Repeat("a", 70):                                "/x/{str}",
		"/x/..":                                                        "/x/{str}",
		"/reset/Xk_PqzRtLmWvBnYc":                                      "/reset/{token}",
		"/invite/a8f3k2m9q1w7":                                         "/invite/{token}",
		"/share/qwkzvjxplmrtbnhg":                                      "/share/{token}",
		"/docs/internationalization":                                   "/docs/internationalization",
		"/account/user-profile-settings":                               "/account/user-profile-settings",
		"/api/v2/orders":                                               "/api/v2/orders",
		"/api/getUserProfile":                                          "/api/getUserProfile",
		"/api/getUserProfile2024":                                      "/api/{str}",
	}
	u := NewUnseen(1, 1)
	for raw, want := range cases {
		got, ok := u.shape.Template(raw)
		if !ok || got != want {
			t.Fatalf("%q: expected %q, got %q %v", raw, want, got, ok)
		}
	}
	if _, ok := u.shape.Template("/" + strings.Repeat("a/", 40)); ok {
		t.Fatal("very deep paths must be skipped")
	}
}

func TestUnseenQueryNamesThatLookLikeValuesAreDropped(t *testing.T) {
	u := NewUnseen(8, 500)
	token := "Zx9" + strings.Repeat("Qw7", 20)
	repeat(u, 3, unseenItem{method: "GET", path: "/callback", query: token + "&2024=x&jane.doe%40example.com=1&page%5Bsize%5D=10&state=ok&includeDeleted=true&Xk_PqzRtLmWvBnYc=1"})
	shape := onlyShape(t, u.Take())
	names := []string{}
	for _, field := range shape.Query {
		names = append(names, field.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"includeDeleted", "page[size]", "state"}) {
		t.Fatalf("only names that are not values may be kept, got %v", names)
	}
}

func TestUnseenShipsTemplatesOnlyAfterRepeatedRequests(t *testing.T) {
	u := NewUnseen(8, 500)
	u.add(unseenItem{method: "GET", path: "/orders/1"})
	u.add(unseenItem{method: "GET", path: "/orders/2"})
	if batch := u.Take(); len(batch.Shapes) != 0 {
		t.Fatalf("a template seen in fewer than three requests stays on the agent: %+v", batch.Shapes)
	}
	u.add(unseenItem{method: "GET", path: "/orders/3"})
	shape := onlyShape(t, u.Take())
	if shape.Path != "/orders/{int}" || shape.Hits != 3 {
		t.Fatalf("evidence should add up across rounds: %+v", shape)
	}
	once := NewUnseen(8, 500)
	once.add(unseenItem{method: "GET", path: "/reset/abcdefgh"})
	var skipped uint64
	for range maxUnseenRounds {
		batch := once.Take()
		skipped += batch.Skipped
		if len(batch.Shapes) != 0 {
			t.Fatalf("a single request must never be shipped: %+v", batch.Shapes)
		}
	}
	if skipped != 1 || len(once.order) != 0 {
		t.Fatalf("a rare template should be forgotten and counted after %d rounds: skipped %d, kept %v", maxUnseenRounds, skipped, once.order)
	}
}

func TestUnseenCapsTemplatesAndPrefersEvidence(t *testing.T) {
	u := NewUnseen(8, 50)
	repeat(u, 3, unseenItem{method: "GET", path: "/orders/1"})
	u.add(unseenItem{method: "BREW", path: "/pot"})
	for index := range 200 {
		u.add(unseenItem{method: "GET", path: "/scan/" + string(rune('a'+index%26)) + string(rune('a'+index/26))})
	}
	repeat(u, 3, unseenItem{method: "GET", path: "/catalog"})
	batch := u.Take()
	paths := []string{}
	for _, shape := range batch.Shapes {
		paths = append(paths, shape.Path)
	}
	slices.Sort(paths)
	if !slices.Equal(paths, []string{"/catalog", "/orders/{int}"}) {
		t.Fatalf("only repeated templates are shipped and a full table makes room for them: %v", paths)
	}
	if batch.Overflow != 0 || batch.Skipped != 153 {
		t.Fatalf("one-off scanner paths should be evicted and counted: overflow %d, skipped %d", batch.Overflow, batch.Skipped)
	}
	full := NewUnseen(8, 2)
	repeat(full, 2, unseenItem{method: "GET", path: "/a"})
	repeat(full, 2, unseenItem{method: "GET", path: "/b"})
	full.add(unseenItem{method: "GET", path: "/c"})
	if got := full.Take(); got.Overflow != 1 {
		t.Fatalf("with no single-hit template to evict the new one overflows: %+v", got)
	}
	fields := NewUnseen(8, 50)
	var many []string
	for index := range 40 {
		many = append(many, "f"+strconv.Itoa(index)+"=1")
	}
	repeat(fields, 3, unseenItem{method: "GET", path: "/wide", query: strings.Join(many, "&")})
	if got := len(onlyShape(t, fields.Take()).Query); got != maxUnseenFields {
		t.Fatalf("field list must be capped at %d, got %d", maxUnseenFields, got)
	}
}

func TestUnseenOfferNeverBlocks(t *testing.T) {
	u := NewUnseen(1, 10)
	if !u.Offer("GET", "/a", "", "", 0) {
		t.Fatal("first offer should be queued")
	}
	done := make(chan bool, 1)
	go func() { done <- u.Offer("GET", "/b", "", "", 0) }()
	select {
	case queued := <-done:
		if queued {
			t.Fatal("a full queue must refuse the offer")
		}
	case <-time.After(time.Second):
		t.Fatal("offer blocked on a full queue")
	}
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		u.Run(ctx)
		close(finished)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(u.queue) > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-finished
	batch := u.Take()
	if batch.Dropped != 1 || len(u.order) != 1 || u.order[0] != "GET /a" {
		t.Fatalf("expected the queued request to be kept and one drop: %+v %v", batch, u.order)
	}
	if u.Take().Dropped != 0 {
		t.Fatal("drop counter must reset on take")
	}
}

type fixedTransport struct{}

func (fixedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"items":[]}`)), Request: r, ContentLength: 12}, nil
}

func unseenGateway(tb testing.TB, u *Unseen) *Gateway {
	tb.Helper()
	target, _ := url.Parse("https://origin.internal:8443")
	g, err := New(Options{Target: target, Transport: fixedTransport{}, RecordCapacity: 64, Unseen: u})
	if err != nil {
		tb.Fatal(err)
	}
	g.Swap(snapshot(tb))
	return g
}

func unseenRequest(target string) *http.Request {
	req := httptest.NewRequest("GET", target, nil)
	req.Host = "shop.example.com"
	req.TLS = &tls.ConnectionState{}
	req.RemoteAddr = "192.0.2.25:44321"
	return req
}

func TestGatewayOffersOnlyUnmatchedRequests(t *testing.T) {
	u := NewUnseen(16, 10)
	g := unseenGateway(t, u)
	matched := httptest.NewRecorder()
	g.ServeHTTP(matched, unseenRequest("/search?q=book&page=1"))
	if matched.Code != http.StatusOK || len(u.queue) != 0 {
		t.Fatalf("a matched request must not be offered: %d queued=%d", matched.Code, len(u.queue))
	}
	refused := httptest.NewRecorder()
	g.ServeHTTP(refused, unseenRequest("/nothing/42?x=1"))
	if refused.Code < 400 || len(u.queue) != 1 {
		t.Fatalf("an unmatched request should be refused as before and offered once: %d queued=%d", refused.Code, len(u.queue))
	}
	item := <-u.queue
	if item.method != "GET" || item.path != "/nothing/42" || item.query != "x=1" {
		t.Fatalf("unexpected offered item: %+v", item)
	}
	metrics := httptest.NewRecorder()
	g.Admin().ServeHTTP(metrics, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(metrics.Body.String(), "waf_unseen_dropped_total 0\n") {
		t.Fatalf("drop counter should be exported: %s", metrics.Body.String())
	}
}

func BenchmarkUnseenOffer(b *testing.B) {
	u := NewUnseen(1, 1)
	b.ReportAllocs()
	for b.Loop() {
		u.Offer("GET", "/nothing/42", "x=1", "", 0)
	}
}

func benchmarkServe(b *testing.B, u *Unseen, target string) {
	g := unseenGateway(b, u)
	req := unseenRequest(target)
	if u != nil {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go u.Run(ctx)
	}
	b.ReportAllocs()
	for b.Loop() {
		g.ServeHTTP(httptest.NewRecorder(), req)
	}
}

func BenchmarkServeMatchedWithoutUnseen(b *testing.B) {
	benchmarkServe(b, nil, "/search?q=book&page=1")
}

func BenchmarkServeMatchedWithUnseen(b *testing.B) {
	benchmarkServe(b, NewUnseen(1024, 500), "/search?q=book&page=1")
}

func BenchmarkServeUnmatchedWithoutUnseen(b *testing.B) {
	benchmarkServe(b, nil, "/nothing/42?x=1")
}

func BenchmarkServeUnmatchedWithUnseen(b *testing.B) {
	benchmarkServe(b, NewUnseen(1024, 500), "/nothing/42?x=1")
}
