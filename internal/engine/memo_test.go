package engine

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/starter"
)

func memoScanner(t testing.TB, paranoia int) *scanner {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	security := bundle.Security
	security.Paranoia = paranoia
	s, err := newScanner(security, bundle.Routes, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	return s
}

func cleanRequest() *Request {
	return request("GET", "/search", "q=pencil&page=2")
}

func hostileRequest() *Request {
	return request("GET", "/search", "q=admin%27%20or%201%3D1--")
}

func bodyRequest() *Request {
	req := request("POST", "/orders", "")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "theme=dark; lang=en")
	req.Header.Set("Referer", "https://shop.example.com/cart")
	req.Body, req.BodyState, req.HasBody = []byte(`{"sku":"ABC-1234","quantity":2,"note":"leave at the door"}`), BodyComplete, true
	return req
}

func expectStats(t *testing.T, s *scanner, want ScanMemoStats) {
	t.Helper()
	if got := s.memoStats(); got != want {
		t.Fatalf("memo counters %+v, expected %+v", got, want)
	}
}

func TestCleanScanIsRememberedAndAnsweredFromMemory(t *testing.T) {
	s := memoScanner(t, 1)
	s.useMemo(true)
	for range 3 {
		if f, hit := s.scan(cleanRequest(), nil, nil); hit {
			t.Fatalf("clean request refused: %+v", f)
		}
	}
	expectStats(t, s, ScanMemoStats{Hits: 2, Misses: 1, Stored: 1})
}

func TestHostileRequestIsScannedEveryTime(t *testing.T) {
	s := memoScanner(t, 1)
	s.useMemo(true)
	var first finding
	for i := range 3 {
		f, hit := s.scan(hostileRequest(), nil, nil)
		if !hit || f.reason != "SECURITY_SQLI" {
			t.Fatalf("scan %d: hostile request was not refused: %v %+v", i+1, hit, f)
		}
		if i == 0 {
			first = f
		} else if f != first {
			t.Fatalf("scan %d gave %+v, the first gave %+v", i+1, f, first)
		}
	}
	expectStats(t, s, ScanMemoStats{Misses: 3})
}

func TestMemoOffStoresNothingAndMovesNoCounter(t *testing.T) {
	s := memoScanner(t, 1)
	for _, req := range []*Request{cleanRequest(), cleanRequest(), hostileRequest(), bodyRequest(), bodyRequest()} {
		s.scan(req, nil, nil)
	}
	expectStats(t, s, ScanMemoStats{})
	s.useMemo(true)
	s.scan(cleanRequest(), nil, nil)
	s.scan(cleanRequest(), nil, nil)
	expectStats(t, s, ScanMemoStats{Hits: 1, Misses: 1, Stored: 1})
	s.useMemo(false)
	for _, req := range []*Request{cleanRequest(), cleanRequest(), hostileRequest()} {
		s.scan(req, nil, nil)
	}
	expectStats(t, s, ScanMemoStats{})
	s.useMemo(true)
	s.scan(cleanRequest(), nil, nil)
	expectStats(t, s, ScanMemoStats{Misses: 1, Stored: 1})
}

func TestMemoStaysOffAboveParanoiaLevelOne(t *testing.T) {
	for _, level := range []int{2, 3, 4} {
		s := memoScanner(t, level)
		s.useMemo(true)
		for range 3 {
			s.scan(cleanRequest(), nil, nil)
			s.scan(bodyRequest(), nil, nil)
		}
		expectStats(t, s, ScanMemoStats{})
	}
}

func TestSnapshotSwitchesTheMemoAndReportsItsCounters(t *testing.T) {
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	snap.Decide(cleanRequest())
	if got := snap.ScanMemoStats(); got != (ScanMemoStats{}) {
		t.Fatalf("a compiled snapshot must start with the memo off: %+v", got)
	}
	snap.ScanMemo(true)
	first, second := snap.Decide(cleanRequest()), snap.Decide(cleanRequest())
	first.DecisionID, second.DecisionID = "", ""
	if first != second || first.Action != ActionAllow {
		t.Fatalf("decisions differ: %+v %+v", first, second)
	}
	if got := snap.ScanMemoStats(); got != (ScanMemoStats{Hits: 1, Misses: 1, Stored: 1}) {
		t.Fatalf("memo counters %+v", got)
	}
	var none *Snapshot
	none.ScanMemo(true)
	if got := none.ScanMemoStats(); got != (ScanMemoStats{}) {
		t.Fatalf("an absent snapshot reports %+v", got)
	}
}

func TestCanonicalInputHoldsWhatCorazaReceivesInAFixedOrder(t *testing.T) {
	req := bodyRequest()
	req.Header["Host"] = []string{"other.example.com"}
	req.Header["x-trace"] = []string{"b", "a"}
	in := canonicalInput(req)
	var names []string
	for _, h := range in.headers {
		names = append(names, h.name+"="+h.value)
	}
	want := []string{"Accept=application/json", "Content-Type=application/json", "Cookie=theme=dark; lang=en", "Referer=https://shop.example.com/cart", "User-Agent=Mozilla/5.0 (X11; Linux x86_64)", "x-trace=b", "x-trace=a"}
	if !slices.Equal(names, want) {
		t.Fatalf("headers %q, expected %q", names, want)
	}
	if in.host != "shop.example.com" || in.remoteAddr != "192.0.2.25" || in.method != "POST" || in.rawPath != "/orders" || in.proto != "HTTP/1.1" || in.state != BodyComplete || string(in.body) != string(req.Body) {
		t.Fatalf("canonical input %+v", in)
	}
	for range 20 {
		again := canonicalInput(req)
		if !slices.Equal(again.headers, in.headers) {
			t.Fatalf("header order changed between two builds: %+v %+v", again.headers, in.headers)
		}
	}
	for _, state := range []BodyState{BodyAbsent, BodyTooLarge, BodyIncomplete} {
		req.BodyState = state
		if got := canonicalInput(req); got.body != nil || got.state != state {
			t.Fatalf("a body in state %d must not reach the scan: %+v", state, got)
		}
	}
}

func separationInputs() map[string]scanInput {
	base := canonicalInput(bodyRequest())
	variant := func(change func(in *scanInput)) scanInput {
		in := base
		in.headers = slices.Clone(base.headers)
		in.body = slices.Clone(base.body)
		change(&in)
		return in
	}
	header := func(name string) int {
		for i, h := range base.headers {
			if h.name == name {
				return i
			}
		}
		panic(name)
	}
	return map[string]scanInput{
		"base":                       base,
		"remote address":             variant(func(in *scanInput) { in.remoteAddr = "192.0.2.26" }),
		"method":                     variant(func(in *scanInput) { in.method = "PUT" }),
		"raw path":                   variant(func(in *scanInput) { in.rawPath = "/orderz" }),
		"raw query":                  variant(func(in *scanInput) { in.rawQuery = "a=1" }),
		"path and query boundary":    variant(func(in *scanInput) { in.rawPath, in.rawQuery = "/order", "s" }),
		"protocol":                   variant(func(in *scanInput) { in.proto = "HTTP/2.0" }),
		"host":                       variant(func(in *scanInput) { in.host = "shop.example.org" }),
		"header name case":           variant(func(in *scanInput) { in.headers[header("Referer")].name = "referer" }),
		"single header value":        variant(func(in *scanInput) { in.headers[header("Referer")].value = "https://shop.example.com/carts" }),
		"header added":               variant(func(in *scanInput) { in.headers = append(in.headers, scanHeader{"X-Extra", "1"}) }),
		"empty header added":         variant(func(in *scanInput) { in.headers = append(in.headers, scanHeader{"", ""}) }),
		"header removed":             variant(func(in *scanInput) { in.headers = in.headers[1:] }),
		"header name value boundary": variant(func(in *scanInput) { in.headers[header("Accept")] = scanHeader{"Accep", "tapplication/json"} }),
		"single body byte":           variant(func(in *scanInput) { in.body[len(in.body)-2] = 'x' }),
		"body byte appended":         variant(func(in *scanInput) { in.body = append(in.body, ' ') }),
		"body state":                 variant(func(in *scanInput) { in.state = BodyIncomplete }),
		"body absent":                variant(func(in *scanInput) { in.body, in.state = nil, BodyAbsent }),
		"body moved into header":     variant(func(in *scanInput) { in.headers[len(in.headers)-1].value += string(in.body); in.body = nil }),
	}
}

func TestInputsThatDifferInOneFieldNeverShareAnEntry(t *testing.T) {
	m := newScanMemo(1 << 4)
	if m == nil {
		t.Fatal("memo could not be created")
	}
	seen := map[memoKey]string{}
	for name, in := range separationInputs() {
		key := m.digest(&in)
		if other, ok := seen[key]; ok {
			t.Fatalf("%s and %s share the key %x", name, other, key)
		}
		seen[key] = name
		if again := m.digest(&in); again != key {
			t.Fatalf("%s: the key is not stable: %x %x", name, key, again)
		}
	}
	base := separationInputs()["base"]
	m.store(m.digest(&base))
	for name, in := range separationInputs() {
		if m.lookup(m.digest(&in)) != (name == "base") {
			t.Fatalf("%s: lookup answered %v", name, !(name == "base"))
		}
	}
	if other := newScanMemo(1 << 4); other.digest(&base) == m.digest(&base) {
		t.Fatal("two memos derived the same key: the HMAC key is not per memo")
	}
}

func TestRequestsThatDifferInOneFieldAreScannedAgain(t *testing.T) {
	s := memoScanner(t, 1)
	s.useMemo(true)
	base := bodyRequest()
	variants := map[string]func(*Request){
		"remote address":      func(r *Request) { r.RemoteAddr = "192.0.2.26" },
		"method":              func(r *Request) { r.Method = "PUT" },
		"raw path":            func(r *Request) { r.RawPath = "/orderz" },
		"raw query":           func(r *Request) { r.RawQuery = "a=1" },
		"protocol":            func(r *Request) { r.Proto = "HTTP/2.0" },
		"host":                func(r *Request) { r.Host = "shop.example.org" },
		"single header value": func(r *Request) { r.Header.Set("Referer", "https://shop.example.com/carts") },
		"header added":        func(r *Request) { r.Header.Set("X-Extra", "1") },
		"single body byte":    func(r *Request) { r.Body = []byte(strings.Replace(string(r.Body), "door", "doer", 1)) },
		"body state":          func(r *Request) { r.BodyState = BodyIncomplete },
	}
	if _, hit := s.scan(base, nil, nil); hit {
		t.Fatal("base request refused")
	}
	misses := uint64(1)
	for name, change := range variants {
		req := bodyRequest()
		change(req)
		if _, hit := s.scan(req, nil, nil); hit {
			t.Fatalf("%s: variant refused", name)
		}
		misses++
		if got := s.memoStats(); got.Hits != 0 || got.Misses != misses {
			t.Fatalf("%s: the variant was answered from the entry of another input: %+v", name, got)
		}
	}
	if _, hit := s.scan(base, nil, nil); hit || s.memoStats().Hits != 1 {
		t.Fatalf("base request was not answered from memory: %+v", s.memoStats())
	}
}

func TestRequestsWhoseScanCouldDependOnOrderBypassTheMemo(t *testing.T) {
	s := memoScanner(t, 1)
	s.useMemo(true)
	repeated := cleanRequest()
	repeated.Header["Accept"] = []string{"application/json", "text/html"}
	folded := cleanRequest()
	folded.Header["accept"] = []string{"text/html"}
	kelvin := cleanRequest()
	kelvin.Header["X-\u212Aey"] = []string{"1"}
	kelvin.Header["X-key"] = []string{"2"}
	host := cleanRequest()
	host.Header["HOST\u0130"] = []string{"x"}
	host.Header["host\u0130"] = []string{"y"}
	multipart := request("POST", "/upload", "")
	multipart.Header.Set("Content-Type", " Multipart/Form-Data; boundary=x")
	multipart.Body, multipart.BodyState = []byte("--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--x--\r\n"), BodyComplete
	large := request("POST", "/orders", "")
	large.Header.Set("Content-Type", "text/plain")
	large.Body, large.BodyState = []byte(strings.Repeat("a", memoBodyLimit+1)), BodyComplete
	for name, req := range map[string]*Request{"repeated header": repeated, "header names that differ in case": folded, "header names that fold together": kelvin, "non-ASCII header names that fold together": host, "multipart body": multipart, "large body": large} {
		in := canonicalInput(req)
		if in.memoable() {
			t.Fatalf("%s: input may use the memo", name)
		}
		first, firstHit := s.scan(req, nil, nil)
		second, secondHit := s.scan(req, nil, nil)
		if first != second || firstHit != secondHit {
			t.Fatalf("%s: verdicts differ: %+v %+v", name, first, second)
		}
		expectStats(t, s, ScanMemoStats{})
	}
	small := request("POST", "/orders", "")
	small.Header.Set("Content-Type", "text/plain")
	small.Body, small.BodyState = []byte(strings.Repeat("a", memoBodyLimit)), BodyComplete
	for _, req := range []*Request{cleanRequest(), bodyRequest(), small} {
		if in := canonicalInput(req); !in.memoable() {
			t.Fatalf("ordinary request bypasses the memo: %+v", in)
		}
	}
}

func TestTransactionIDDecidesNoRuleOutcome(t *testing.T) {
	s := memoScanner(t, 1)
	requests := []*Request{cleanRequest(), hostileRequest(), bodyRequest(), request("GET", "/search", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"), request("GET", "/search", "q=..%2F..%2Fetc%2Fpasswd")}
	for index, req := range requests {
		in := canonicalInput(req)
		var reference []int
		for i := range 24 {
			id := fmt.Sprintf("req_%026d", i*7919)
			if i%3 == 1 {
				id = fmt.Sprintf("%x", i*104729)
			}
			tx := s.waf.NewTransactionWithID(id)
			in.feed(tx)
			var rules []int
			for _, matched := range tx.MatchedRules() {
				rules = append(rules, matched.Rule().ID())
			}
			tx.ProcessLogging()
			tx.Close()
			if i == 0 {
				reference = rules
				if index == 1 && !slices.Contains(rules, 949110) {
					t.Fatalf("the hostile request was not refused by the rule set: %v", rules)
				}
				continue
			}
			if !slices.Equal(rules, reference) {
				t.Fatalf("request %d: transaction id %s matched %v, the first id matched %v", index, id, rules, reference)
			}
		}
	}
}

func TestConcurrentScansGiveTheSerialVerdicts(t *testing.T) {
	s := memoScanner(t, 1)
	s.useMemo(true)
	requests := []*Request{cleanRequest(), hostileRequest(), bodyRequest(), request("GET", "/search", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"), request("GET", "/search", "q=notebook&page=3"), request("GET", "/search", "q=..%2F..%2Fetc%2Fpasswd"), request("GET", "/search", "q=blue%20pen")}
	reference := memoScanner(t, 1)
	type verdict struct {
		found finding
		hit   bool
	}
	serial := make([]verdict, len(requests))
	for i, req := range requests {
		serial[i].found, serial[i].hit = reference.scan(req, nil, nil)
	}
	rounds := 150
	if raceDetector {
		rounds = 25
	}
	var wg sync.WaitGroup
	errs := make(chan string, 32)
	for worker := range 16 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for round := range rounds {
				i := (worker + round) % len(requests)
				found, hit := s.scan(requests[i], nil, nil)
				if hit != serial[i].hit || found != serial[i].found {
					errs <- fmt.Sprintf("request %d: %v %+v, serial %v %+v", i, hit, found, serial[i].hit, serial[i].found)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
	if got := s.memoStats(); got.Hits == 0 || got.Stored == 0 || got.Stored > got.Misses {
		t.Fatalf("memo counters after the concurrent run: %+v", got)
	}
}

func TestRacingWritersNeverProduceAFalseHit(t *testing.T) {
	m := newScanMemo(1)
	keys := make([]memoKey, 64)
	for i := range keys {
		keys[i] = memoKey{uint64(i) << 1, ^uint64(i)}
	}
	probe := memoKey{keys[0][0], keys[1][1]}
	rounds := 20000
	if raceDetector {
		rounds = 2000
	}
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range rounds {
				m.store(keys[(worker+i)%len(keys)])
			}
		}(worker)
	}
	hits := make(chan int, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			found := 0
			for range rounds {
				if m.lookup(probe) {
					found++
				}
			}
			hits <- found
		}()
	}
	wg.Wait()
	close(hits)
	for found := range hits {
		if found != 0 {
			t.Fatalf("a mix of two stored entries was taken for a third key %d times", found)
		}
	}
	m.store(keys[5])
	if !m.lookup(keys[5]) || m.lookup(keys[4]) {
		t.Fatal("a stored key is not found or a replaced key is still found")
	}
	empty := newScanMemo(1 << 4)
	if empty.lookup(memoKey{}) {
		t.Fatal("an empty slot answered the zero key")
	}
}

func benchRequest(b *testing.B) *Request {
	b.Helper()
	req := request("GET", "/search", "q=blue+fountain+pen&page=2")
	req.Header.Set("Accept-Language", "en-GB,en;q=0.9")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("Cookie", "session=4f1d2c3b; theme=dark")
	req.Header.Set("Referer", "https://shop.example.com/")
	return req
}

func benchmarkScan(b *testing.B, s *scanner, req *Request, vary bool) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		if vary {
			req.RawQuery = fmt.Sprintf("q=blue+fountain+pen&page=%d", i)
		}
		if _, hit := s.scan(req, nil, nil); hit {
			b.Fatal("clean request refused")
		}
	}
}

func BenchmarkScanWithoutMemo(b *testing.B) {
	benchmarkScan(b, memoScanner(b, 1), benchRequest(b), false)
}

func BenchmarkScanMemoMiss(b *testing.B) {
	s := memoScanner(b, 1)
	s.useMemo(true)
	benchmarkScan(b, s, benchRequest(b), true)
}

func BenchmarkScanMemoHit(b *testing.B) {
	s := memoScanner(b, 1)
	s.useMemo(true)
	req := benchRequest(b)
	s.scan(req, nil, nil)
	benchmarkScan(b, s, req, false)
}

func benchBody(size int) *Request {
	req := request("POST", "/orders", "")
	req.Header.Set("Content-Type", "text/plain")
	req.Body, req.BodyState = []byte(strings.Repeat("pencil case ", size/12+1)[:size]), BodyComplete
	return req
}

func BenchmarkScanBody(b *testing.B) {
	for _, size := range []int{1 << 10, 16 << 10, 64 << 10} {
		b.Run(fmt.Sprintf("scan-%dKiB", size>>10), func(b *testing.B) {
			s := memoScanner(b, 1)
			req := benchBody(size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for range b.N {
				s.scan(req, nil, nil)
			}
		})
		b.Run(fmt.Sprintf("digest-%dKiB", size>>10), func(b *testing.B) {
			m := newScanMemo(1 << 4)
			in := canonicalInput(benchBody(size))
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for range b.N {
				m.digest(&in)
			}
		})
	}
}
