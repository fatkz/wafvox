package egress

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/waf"
)

type stubResolver struct {
	mu      sync.Mutex
	answers map[string][][]netip.Addr
	calls   map[string]int
	fail    bool
}

func newResolver() *stubResolver {
	return &stubResolver{answers: map[string][][]netip.Addr{}, calls: map[string]int{}}
}

func (r *stubResolver) set(host string, answers ...[]netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[host] = answers
	r.calls[host] = 0
}

func (r *stubResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	call := r.calls[host]
	r.calls[host] = call + 1
	if r.fail {
		return nil, errors.New("name could not be resolved")
	}
	answers := r.answers[host]
	if len(answers) == 0 {
		return nil, nil
	}
	if call >= len(answers) {
		call = len(answers) - 1
	}
	return answers[call], nil
}

func (r *stubResolver) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	sum := 0
	for _, n := range r.calls {
		sum += n
	}
	return sum
}

type target struct {
	server *httptest.Server
	hits   atomic.Int64
	port   string
	roots  *x509.CertPool
}

func serve(t *testing.T, handler http.HandlerFunc) *target {
	t.Helper()
	out := &target{}
	out.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out.hits.Add(1)
		if handler != nil {
			handler(w, r)
			return
		}
		io.WriteString(w, "done")
	}))
	t.Cleanup(out.server.Close)
	out.port = strconv.Itoa(out.server.Listener.Addr().(*net.TCPAddr).Port)
	out.roots = x509.NewCertPool()
	out.roots.AddCert(out.server.Certificate())
	return out
}

func addrs(values ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParseAddr(value))
	}
	return out
}

func loopback() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
}

func build(t *testing.T, policy Policy) *http.Client {
	t.Helper()
	client, err := Client(policy)
	if err != nil {
		t.Fatalf("client could not be built: %v", err)
	}
	return client
}

type dials struct {
	mu   sync.Mutex
	seen []string
}

func (d *dials) hook(client *http.Client) {
	client.Transport.(*guard).dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.seen = append(d.seen, address)
		return nil, errors.New("test: real network closed")
	}
}

func (d *dials) list() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.seen...)
}

func get(client *http.Client, raw string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

func TestClientReachesAllowedHostThroughCheckedAddress(t *testing.T) {
	api := serve(t, nil)
	resolver := newResolver()
	resolver.set("api.example.com", addrs("127.0.0.1"))
	client := build(t, Policy{Allow: []string{"api.example.com:" + api.port}, AllowPrivate: loopback(), Roots: api.roots, Resolver: resolver})
	res, err := get(client, "https://api.example.com:"+api.port+"/v1/ping")
	if err != nil {
		t.Fatalf("allowed target could not be reached: %v", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(body) != "done" || res.TLS == nil || res.TLS.ServerName != "api.example.com" {
		t.Fatalf("unexpected response or TLS server name: %d %q", res.StatusCode, body)
	}
	if resolver.total() != 1 || api.hits.Load() != 1 {
		t.Fatalf("name must be resolved once and a single request sent: %d %d", resolver.total(), api.hits.Load())
	}
	if client.Timeout <= 0 || client.Timeout > 30*time.Second || client.Jar != nil {
		t.Fatalf("unexpected client timeout or cookie jar: %v", client.Timeout)
	}
}

func TestTLSVerifiesOriginalNameNotTheAddress(t *testing.T) {
	api := serve(t, nil)
	resolver := newResolver()
	resolver.set("api.other-name.test", addrs("127.0.0.1"))
	client := build(t, Policy{Allow: []string{"api.other-name.test:" + api.port}, AllowPrivate: loopback(), Roots: api.roots, Resolver: resolver})
	res, err := get(client, "https://api.other-name.test:"+api.port+"/")
	if err == nil {
		res.Body.Close()
		t.Fatalf("connection was established although the certificate name does not match")
	}
	if api.hits.Load() != 0 {
		t.Fatalf("request was sent without verifying the name")
	}
	untrusted := build(t, Policy{Allow: []string{"api.example.com:" + api.port}, AllowPrivate: loopback(), Resolver: stubFor("api.example.com", "127.0.0.1")})
	if res, err := get(untrusted, "https://api.example.com:"+api.port+"/"); err == nil {
		res.Body.Close()
		t.Fatalf("connection was established with an untrusted root")
	}
}

func stubFor(host string, values ...string) *stubResolver {
	resolver := newResolver()
	resolver.set(host, addrs(values...))
	return resolver
}

func TestForbiddenURLsAreRefusedBeforeAnyIO(t *testing.T) {
	resolver := stubFor("api.example.com", "93.184.216.34")
	client := build(t, Policy{Allow: []string{"api.example.com"}, Resolver: resolver})
	seen := &dials{}
	seen.hook(client)
	cases := map[string]*url.URL{
		"http":                    {Scheme: "http", Host: "api.example.com", Path: "/"},
		"ws":                      {Scheme: "wss", Host: "api.example.com", Path: "/"},
		"ftp":                     {Scheme: "ftp", Host: "api.example.com", Path: "/"},
		"file":                    {Scheme: "file", Path: "/etc/passwd"},
		"upper-case scheme":       {Scheme: "HTTPS", Host: "api.example.com", Path: "/"},
		"empty scheme":            {Host: "api.example.com", Path: "/"},
		"user":                    {Scheme: "https", User: url.User("admin"), Host: "api.example.com", Path: "/"},
		"user password":           {Scheme: "https", User: url.UserPassword("a", "b"), Host: "api.example.com", Path: "/"},
		"empty user":              {Scheme: "https", User: url.User(""), Host: "api.example.com", Path: "/"},
		"fragment":                {Scheme: "https", Host: "api.example.com", Path: "/", Fragment: "x"},
		"opaque":                  {Scheme: "https", Opaque: "api.example.com/x"},
		"backslash path":          {Scheme: "https", Host: "api.example.com", Path: `/a\b`},
		"backslash query":         {Scheme: "https", Host: "api.example.com", Path: "/", RawQuery: `a=\b`},
		"backslash name":          {Scheme: "https", Host: `api.example.com\@evil.example.net`, Path: "/"},
		"line break path":         {Scheme: "https", Host: "api.example.com", Path: "/a\r\nX-Injected: 1"},
		"zero byte path":          {Scheme: "https", Host: "api.example.com", Path: "/a\x00b"},
		"tab query":               {Scheme: "https", Host: "api.example.com", Path: "/", RawQuery: "a=\tb"},
		"del query":               {Scheme: "https", Host: "api.example.com", Path: "/", RawQuery: "a=\x7f"},
		"line break name":         {Scheme: "https", Host: "api.example.com\n", Path: "/"},
		"space name":              {Scheme: "https", Host: "api.example.com ", Path: "/"},
		"decimal address":         {Scheme: "https", Host: "2130706433", Path: "/"},
		"hexadecimal address":     {Scheme: "https", Host: "0x7f000001", Path: "/"},
		"hexadecimal part":        {Scheme: "https", Host: "0x7f.0.0.1", Path: "/"},
		"octal address":           {Scheme: "https", Host: "0177.0.0.1", Path: "/"},
		"short address":           {Scheme: "https", Host: "127.1", Path: "/"},
		"zero-padded address":     {Scheme: "https", Host: "127.000.000.001", Path: "/"},
		"name ending in a number": {Scheme: "https", Host: "api.example.123", Path: "/"},
		"trailing dot":            {Scheme: "https", Host: "api.example.com.", Path: "/"},
		"address and dot":         {Scheme: "https", Host: "127.0.0.1.", Path: "/"},
		"double dot":              {Scheme: "https", Host: "api..example.com", Path: "/"},
		"upper-case name":         {Scheme: "https", Host: "API.example.com", Path: "/"},
		"single label":            {Scheme: "https", Host: "localhost", Path: "/"},
		"underscore":              {Scheme: "https", Host: "api_x.example.com", Path: "/"},
		"unicode name":            {Scheme: "https", Host: "apí.example.com", Path: "/"},
		"empty name":              {Scheme: "https", Host: "", Path: "/"},
		"empty port":              {Scheme: "https", Host: "api.example.com:", Path: "/"},
		"zero port":               {Scheme: "https", Host: "api.example.com:0", Path: "/"},
		"zero-padded port":        {Scheme: "https", Host: "api.example.com:0443", Path: "/"},
		"large port":              {Scheme: "https", Host: "api.example.com:65536", Path: "/"},
		"port with letters":       {Scheme: "https", Host: "api.example.com:https", Path: "/"},
		"zoned address":           {Scheme: "https", Host: "[fe80::1%en0]", Path: "/"},
		"upper-case v6":           {Scheme: "https", Host: "[::FFFF:127.0.0.1]", Path: "/"},
		"long v6":                 {Scheme: "https", Host: "[0:0:0:0:0:0:0:1]", Path: "/"},
		"v6 without brackets":     {Scheme: "https", Host: "::1", Path: "/"},
	}
	for name, target := range cases {
		res, err := client.Do(&http.Request{Method: http.MethodGet, URL: target, Header: http.Header{}})
		if err == nil {
			res.Body.Close()
			t.Fatalf("%s: forbidden address was accepted", name)
		}
		if code := waf.CodeOf(err); !strings.HasPrefix(code, "EGRESS_") || waf.KindOf(err) != waf.Rejected {
			t.Fatalf("%s: an egress protection code was expected: %v", name, err)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/", nil)
	req.Host = "internal.example.com"
	if _, err := client.Do(req); waf.CodeOf(err) != "EGRESS_HOST_HEADER_FORBIDDEN" {
		t.Fatalf("a different Host header was accepted: %v", err)
	}
	if resolver.total() != 0 || len(seen.list()) != 0 {
		t.Fatalf("a network operation was performed for a forbidden address: resolutions %d, connections %v", resolver.total(), seen.list())
	}
	for _, raw := range []string{"https://user:pw@api.example.com/", "https://api.example.com/#frag", "http://api.example.com/", "https://2130706433/", "https://0x7f.1/", "https://api.example.com./x"} {
		res, err := get(client, raw)
		if err == nil {
			res.Body.Close()
			t.Fatalf("forbidden address was accepted: %s", raw)
		}
		if !strings.HasPrefix(waf.CodeOf(err), "EGRESS_") {
			t.Fatalf("an egress protection code was expected: %s %v", raw, err)
		}
	}
	if resolver.total() != 0 || len(seen.list()) != 0 {
		t.Fatalf("a network operation was performed for a forbidden address")
	}
}

func TestCheckRefusesRawTricks(t *testing.T) {
	for _, raw := range []string{
		"", "api.example.com", "//api.example.com/", "http://api.example.com/", "https://user@api.example.com/",
		"https://api.example.com/#", "https://api.example.com/#x", "https://api.example.com/a\\b", "https://api.example.com\\.evil.test/",
		"https://api.example.com/\n", "https://api.example.com/ a", " https://api.example.com/", "https://api.example.com/\x00",
		"https://2130706433/", "https://0x7f000001/", "https://017700000001/", "https://127.1/", "https://api.example.com./",
		"https://API.example.com/", "https://localhost/", "https://api.example.com:/", "https://api.example.com:99999/",
		"https://[fe80::1%25en0]/", "https://[::ffff:7f00:1]/", "HTTPS://api.example.com/", "https:///path", "https://api.example.com@evil.test/",
		"https://api.example.com%2f@evil.test/", "https://api.example.com/%00", "https://api.example.com/%0d%0a", "https://api.example.com/a%5cb",
	} {
		if u, err := Check(raw); err == nil {
			t.Fatalf("forbidden address was accepted: %q → %v", raw, u)
		} else if !strings.HasPrefix(waf.CodeOf(err), "EGRESS_") {
			t.Fatalf("an egress protection code was expected: %q %v", raw, err)
		}
	}
	for _, raw := range []string{
		"https://api.example.com", "https://api.example.com/", "https://api.example.com:8443/v1/items/abc_1-2?x=1&y=a%20b",
		"https://192.0.2.10/", "https://192.0.2.10:8443/x", "https://[2001:db8::1]/", "https://[2001:db8::1]:8443/",
		"https://[::ffff:192.0.2.1]/", "https://xn--bcher-kva.example/path/%C3%A9",
	} {
		if _, err := Check(raw); err != nil {
			t.Fatalf("valid address was rejected: %q %v", raw, err)
		}
	}
}

func TestHostMustBeOnTheAllowListWithItsPort(t *testing.T) {
	resolver := newResolver()
	for _, host := range []string{"api.example.com", "other.example.com", "admin.example.com"} {
		resolver.set(host, addrs("93.184.216.34"))
	}
	client := build(t, Policy{Allow: []string{"api.example.com", "admin.example.com:8443", "192.0.2.7", "[2001:db8::7]:8443"}, Resolver: resolver})
	seen := &dials{}
	seen.hook(client)
	for _, raw := range []string{
		"https://other.example.com/", "https://api.example.com:8443/", "https://admin.example.com/", "https://admin.example.com:443/",
		"https://sub.api.example.com/", "https://example.com/", "https://192.0.2.8/", "https://192.0.2.7:8443/", "https://[2001:db8::7]/",
		"https://api.example.com.evil.test/",
	} {
		_, err := get(client, raw)
		if waf.CodeOf(err) != "EGRESS_HOST_NOT_ALLOWED" || waf.KindOf(err) != waf.Rejected {
			t.Fatalf("target outside the allowlist: %s %v", raw, err)
		}
	}
	if resolver.total() != 0 || len(seen.list()) != 0 {
		t.Fatalf("a network operation was performed for a disallowed target")
	}
	want := map[string]string{
		"https://api.example.com/x":       "93.184.216.34:443",
		"https://api.example.com:443/x":   "93.184.216.34:443",
		"https://admin.example.com:8443/": "93.184.216.34:8443",
		"https://192.0.2.7/":              "192.0.2.7:443",
		"https://[2001:db8::7]:8443/":     "[2001:db8::7]:8443",
	}
	for raw, address := range want {
		seen.seen = nil
		_, err := get(client, raw)
		if waf.CodeOf(err) != "EGRESS_CONNECT_FAILED" || waf.KindOf(err) != waf.Temporary {
			t.Fatalf("connection error must count as transient: %s %v", raw, err)
		}
		if got := seen.list(); len(got) != 1 || got[0] != address {
			t.Fatalf("unexpected connection address for %s: %v", raw, got)
		}
	}
	empty := build(t, Policy{Resolver: resolver})
	if _, err := get(empty, "https://api.example.com/"); waf.CodeOf(err) != "EGRESS_HOST_NOT_ALLOWED" {
		t.Fatalf("an empty allowlist must reject everything: %v", err)
	}
}

var forbidden = []string{
	"127.0.0.1", "127.8.9.1", "::1", "0.0.0.0", "::", "0.1.2.3",
	"10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
	"100.64.0.1", "100.127.255.254", "100.100.100.200",
	"169.254.1.1", "169.254.169.254", "169.254.170.2", "fe80::1", "fe80::a:b:c:d",
	"fc00::1", "fd12:3456:789a::1", "fd00:ec2::254",
	"224.0.0.1", "239.1.1.1", "ff02::1", "ff0e::1", "255.255.255.255", "240.0.0.1",
	"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:192.168.0.1", "::ffff:169.254.169.254", "::ffff:100.64.0.1", "::ffff:0.0.0.0",
	"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::1", "2001::1", "::7f00:1", "fec0::1",
	"198.18.0.1", "192.0.0.8",
}

func TestEveryForbiddenAddressClassIsRefused(t *testing.T) {
	for _, address := range forbidden {
		resolver := stubFor("api.example.com", address)
		client := build(t, Policy{Allow: []string{"api.example.com"}, Resolver: resolver})
		seen := &dials{}
		seen.hook(client)
		_, err := get(client, "https://api.example.com/")
		if waf.CodeOf(err) != "EGRESS_ADDRESS_FORBIDDEN" || waf.KindOf(err) != waf.Rejected {
			t.Fatalf("resolution of %s was not rejected: %v", address, err)
		}
		if len(seen.list()) != 0 {
			t.Fatalf("a connection was attempted for %s: %v", address, seen.list())
		}
		literal := address
		if strings.Contains(address, ":") {
			literal = "[" + address + "]"
		}
		direct := build(t, Policy{Allow: []string{literal}, Resolver: newResolver()})
		seen = &dials{}
		seen.hook(direct)
		_, err = get(direct, "https://"+literal+"/")
		if waf.CodeOf(err) != "EGRESS_ADDRESS_FORBIDDEN" || len(seen.list()) != 0 {
			t.Fatalf("literal address %s was not rejected: %v %v", address, err, seen.list())
		}
	}
}

func TestOneForbiddenAnswerFailsTheWholeLookup(t *testing.T) {
	for _, answer := range [][]string{
		{"93.184.216.34", "10.0.0.1"}, {"10.0.0.1", "93.184.216.34"}, {"93.184.216.34", "2606:2800:220:1::1", "::ffff:127.0.0.1"},
	} {
		client := build(t, Policy{Allow: []string{"api.example.com"}, Resolver: stubFor("api.example.com", answer...)})
		seen := &dials{}
		seen.hook(client)
		if _, err := get(client, "https://api.example.com/"); waf.CodeOf(err) != "EGRESS_ADDRESS_FORBIDDEN" || len(seen.list()) != 0 {
			t.Fatalf("a mixed answer must stay closed: %v %v %v", answer, err, seen.list())
		}
	}
	client := build(t, Policy{Allow: []string{"api.example.com"}, Resolver: stubFor("api.example.com", "93.184.216.34", "2606:2800:220:1::1")})
	seen := &dials{}
	seen.hook(client)
	_, err := get(client, "https://api.example.com/")
	if got := seen.list(); waf.CodeOf(err) != "EGRESS_CONNECT_FAILED" || len(got) != 2 || got[0] != "93.184.216.34:443" || got[1] != "[2606:2800:220:1::1]:443" {
		t.Fatalf("public addresses must be tried in order: %v %v", got, err)
	}
}

func TestAllowPrivateOpensOnlyTheListedNetworks(t *testing.T) {
	try := func(private []string, answer string) (string, []string) {
		prefixes := make([]netip.Prefix, 0, len(private))
		for _, value := range private {
			prefixes = append(prefixes, netip.MustParsePrefix(value))
		}
		client := build(t, Policy{Allow: []string{"api.example.com"}, AllowPrivate: prefixes, Resolver: stubFor("api.example.com", answer)})
		seen := &dials{}
		seen.hook(client)
		_, err := get(client, "https://api.example.com/")
		return waf.CodeOf(err), seen.list()
	}
	open := []struct {
		private []string
		answer  string
		dialed  string
	}{
		{[]string{"10.20.0.0/16"}, "10.20.3.4", "10.20.3.4:443"},
		{[]string{"10.20.0.0/16"}, "::ffff:10.20.3.4", "10.20.3.4:443"},
		{[]string{"fd12:3456::/32"}, "fd12:3456::9", "[fd12:3456::9]:443"},
		{[]string{"127.0.0.1/32"}, "127.0.0.1", "127.0.0.1:443"},
		{[]string{"169.254.0.0/16"}, "169.254.10.10", "169.254.10.10:443"},
		{[]string{"169.254.169.254/32"}, "169.254.169.254", "169.254.169.254:443"},
		{[]string{"fd00:ec2::254/128"}, "fd00:ec2::254", "[fd00:ec2::254]:443"},
		{[]string{"100.64.0.0/10"}, "100.64.9.9", "100.64.9.9:443"},
	}
	for _, c := range open {
		if code, dialed := try(c.private, c.answer); code != "EGRESS_CONNECT_FAILED" || len(dialed) != 1 || dialed[0] != c.dialed {
			t.Fatalf("explicitly allowed private network was rejected: %v %s → %s %v", c.private, c.answer, code, dialed)
		}
	}
	closed := []struct {
		private []string
		answer  string
	}{
		{nil, "10.20.3.4"},
		{[]string{"10.20.0.0/16"}, "10.21.0.1"},
		{[]string{"10.20.0.0/16"}, "127.0.0.1"},
		{[]string{"10.20.0.0/16"}, "192.168.1.1"},
		{[]string{"127.0.0.1/32"}, "127.0.0.2"},
		{[]string{"169.254.0.0/16"}, "169.254.169.254"},
		{[]string{"100.64.0.0/10"}, "100.100.100.200"},
		{[]string{"fc00::/7"}, "fd00:ec2::254"},
		{[]string{"169.254.0.0/16"}, "::ffff:169.254.169.254"},
	}
	for _, c := range closed {
		if code, dialed := try(c.private, c.answer); code != "EGRESS_ADDRESS_FORBIDDEN" || len(dialed) != 0 {
			t.Fatalf("a disallowed private address was opened: %v %s → %s %v", c.private, c.answer, code, dialed)
		}
	}
}

func TestPublicAddressesPassTheCheck(t *testing.T) {
	for _, address := range []string{"93.184.216.34", "1.1.1.1", "2606:2800:220:1::1", "203.0.113.9"} {
		client := build(t, Policy{Allow: []string{"api.example.com"}, Resolver: stubFor("api.example.com", address)})
		seen := &dials{}
		seen.hook(client)
		_, err := get(client, "https://api.example.com/")
		want := netip.AddrPortFrom(netip.MustParseAddr(address), 443).String()
		if got := seen.list(); waf.CodeOf(err) != "EGRESS_CONNECT_FAILED" || len(got) != 1 || got[0] != want {
			t.Fatalf("public address must pass the check: %s %v %v", address, got, err)
		}
	}
}

func TestSocketControlRechecksTheAddress(t *testing.T) {
	g := build(t, Policy{Allow: []string{"api.example.com"}}).Transport.(*guard)
	for _, address := range []string{"127.0.0.1:443", "[::1]:443", "10.0.0.1:443", "169.254.169.254:80", "corrupt"} {
		if err := g.control("tcp4", address, nil); waf.CodeOf(err) != "EGRESS_ADDRESS_FORBIDDEN" {
			t.Fatalf("a forbidden address was opened at socket level: %s %v", address, err)
		}
	}
	if err := g.control("tcp4", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("public address was rejected at socket level: %v", err)
	}
}

func TestRedirectsAreReturnedAndNeverFollowed(t *testing.T) {
	other := serve(t, nil)
	location := ""
	status := http.StatusFound
	api := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", location)
		w.WriteHeader(status)
	})
	resolver := newResolver()
	resolver.set("api.example.com", addrs("127.0.0.1"))
	resolver.set("other.example.com", addrs("127.0.0.1"))
	roots := x509.NewCertPool()
	roots.AddCert(api.server.Certificate())
	roots.AddCert(other.server.Certificate())
	client := build(t, Policy{
		Allow:        []string{"api.example.com:" + api.port, "other.example.com:" + other.port, "127.0.0.1:" + other.port},
		AllowPrivate: loopback(), Roots: roots, Resolver: resolver,
	})
	targets := []string{
		"https://127.0.0.1:" + other.port + "/admin",
		"https://other.example.com:" + other.port + "/steal",
		"http://127.0.0.1:" + other.port + "/plain",
		"/same-host",
	}
	for _, code := range []int{301, 302, 303, 307, 308} {
		for _, target := range targets {
			location, status = target, code
			req, _ := http.NewRequest(http.MethodPost, "https://api.example.com:"+api.port+"/v1/x", strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer top-secret")
			res, err := client.Do(req)
			if err != nil {
				t.Fatalf("redirect response must return to the caller: %d %s %v", code, target, err)
			}
			res.Body.Close()
			if res.StatusCode != code || res.Header.Get("Location") != target {
				t.Fatalf("unexpected redirect response: %d %q", res.StatusCode, res.Header.Get("Location"))
			}
		}
	}
	if other.hits.Load() != 0 || api.hits.Load() != int64(5*len(targets)) {
		t.Fatalf("redirect was followed: other %d, target %d", other.hits.Load(), api.hits.Load())
	}
}

func TestRebindingBetweenResolutionAndConnectFailsClosed(t *testing.T) {
	internal := serve(t, nil)
	resolver := newResolver()
	resolver.set("api.example.com", addrs("93.184.216.34"), addrs("127.0.0.1"))
	client := build(t, Policy{Allow: []string{"api.example.com:" + internal.port}, Roots: internal.roots, Resolver: resolver})
	seen := &dials{}
	seen.hook(client)
	_, err := get(client, "https://api.example.com:"+internal.port+"/")
	if waf.CodeOf(err) != "EGRESS_CONNECT_FAILED" {
		t.Fatalf("must stay closed when the checked address cannot be connected: %v", err)
	}
	if got := seen.list(); len(got) != 1 || got[0] != "93.184.216.34:"+internal.port {
		t.Fatalf("connection must go only to the first checked address: %v", got)
	}
	if resolver.total() != 1 || internal.hits.Load() != 0 {
		t.Fatalf("a second resolution was made or an internal address was reached: %d %d", resolver.total(), internal.hits.Load())
	}
	_, err = get(client, "https://api.example.com:"+internal.port+"/")
	if waf.CodeOf(err) != "EGRESS_ADDRESS_FORBIDDEN" || internal.hits.Load() != 0 || len(seen.list()) != 1 {
		t.Fatalf("an internal address returned on reconnect must be rejected: %v", err)
	}
}

func TestRebindingAfterASuccessfulConnectionIsRefused(t *testing.T) {
	api := serve(t, nil)
	resolver := newResolver()
	resolver.set("api.example.com", addrs("127.0.0.1"), addrs("127.0.0.2"))
	client := build(t, Policy{Allow: []string{"api.example.com:" + api.port}, AllowPrivate: loopback(), Roots: api.roots, Resolver: resolver})
	res, err := get(client, "https://api.example.com:"+api.port+"/")
	if err != nil {
		t.Fatalf("could not connect to the first checked address: %v", err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if resolver.total() != 1 || api.hits.Load() != 1 {
		t.Fatalf("a single resolution and a single request were expected: %d %d", resolver.total(), api.hits.Load())
	}
	client.CloseIdleConnections()
	if _, err := get(client, "https://api.example.com:"+api.port+"/"); waf.CodeOf(err) != "EGRESS_ADDRESS_FORBIDDEN" {
		t.Fatalf("a changed answer must be checked again: %v", err)
	}
	if api.hits.Load() != 1 {
		t.Fatalf("a request went to a disallowed address")
	}
}

func TestResolverFailuresAreTemporary(t *testing.T) {
	resolver := newResolver()
	client := build(t, Policy{Allow: []string{"api.example.com"}, Resolver: resolver})
	seen := &dials{}
	seen.hook(client)
	if _, err := get(client, "https://api.example.com/"); waf.CodeOf(err) != "EGRESS_DNS_FAILED" || waf.KindOf(err) != waf.Temporary {
		t.Fatalf("an empty resolution must be a transient error: %v", err)
	}
	resolver.fail = true
	if _, err := get(client, "https://api.example.com/"); waf.CodeOf(err) != "EGRESS_DNS_FAILED" || len(seen.list()) != 0 {
		t.Fatalf("a resolution error must be a transient error: %v", err)
	}
}

func TestProxyEnvironmentIsIgnored(t *testing.T) {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, "http://127.0.0.1:9")
	}
	t.Setenv("NO_PROXY", "")
	api := serve(t, nil)
	client := build(t, Policy{Allow: []string{"api.example.com:" + api.port}, AllowPrivate: loopback(), Roots: api.roots, Resolver: stubFor("api.example.com", "127.0.0.1")})
	res, err := get(client, "https://api.example.com:"+api.port+"/")
	if err != nil {
		t.Fatalf("proxy environment variables must be ignored: %v", err)
	}
	res.Body.Close()
	if api.hits.Load() != 1 {
		t.Fatalf("request must go directly to the target")
	}
}

func TestPolicyIsValidatedStrictly(t *testing.T) {
	bad := []Policy{
		{Allow: []string{""}},
		{Allow: []string{"https://api.example.com"}},
		{Allow: []string{"API.example.com"}},
		{Allow: []string{"*.example.com"}},
		{Allow: []string{"api.example.com/path"}},
		{Allow: []string{"api.example.com:0"}},
		{Allow: []string{"api.example.com:"}},
		{Allow: []string{"api.example.com:70000"}},
		{Allow: []string{"2130706433"}},
		{Allow: []string{"0x7f.0.0.1"}},
		{Allow: []string{"localhost"}},
		{Allow: []string{"api.example.com."}},
		{Allow: []string{"user@api.example.com"}},
		{Allow: []string{"api.example.com\n"}},
		{Allow: []string{"api.example.com"}, AllowPrivate: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
		{Allow: []string{"api.example.com"}, AllowPrivate: []netip.Prefix{netip.MustParsePrefix("::/0")}},
		{Allow: []string{"api.example.com"}, AllowPrivate: []netip.Prefix{{}}},
		{Allow: []string{"api.example.com"}, Timeout: -time.Second},
		{Allow: []string{"api.example.com"}, Timeout: time.Hour},
	}
	for i, policy := range bad {
		if client, err := Client(policy); err == nil || client != nil {
			t.Fatalf("invalid policy was accepted: %d", i)
		}
	}
	if _, err := Client(Policy{Allow: []string{"api.example.com", "api.example.com:8443", "192.0.2.1", "[2001:db8::1]:443", "2001:db8::2"}, Timeout: 3 * time.Second}); err != nil {
		t.Fatalf("valid policy was rejected: %v", err)
	}
}

func TestTenantPoliciesStaySeparate(t *testing.T) {
	a := serve(t, nil)
	b := serve(t, nil)
	resolver := newResolver()
	resolver.set("a.example.com", addrs("127.0.0.1"))
	resolver.set("b.example.com", addrs("127.0.0.1"))
	roots := x509.NewCertPool()
	roots.AddCert(a.server.Certificate())
	roots.AddCert(b.server.Certificate())
	tenantA := build(t, Policy{Allow: []string{"a.example.com:" + a.port}, AllowPrivate: loopback(), Roots: roots, Resolver: resolver})
	tenantB := build(t, Policy{Allow: []string{"b.example.com:" + b.port}, Roots: roots, Resolver: resolver})
	if _, err := get(tenantB, "https://a.example.com:"+a.port+"/"); waf.CodeOf(err) != "EGRESS_HOST_NOT_ALLOWED" {
		t.Fatalf("tenant B used allowlist A: %v", err)
	}
	if _, err := get(tenantB, "https://b.example.com:"+b.port+"/"); waf.CodeOf(err) != "EGRESS_ADDRESS_FORBIDDEN" {
		t.Fatalf("tenant B used the private network permission of A: %v", err)
	}
	res, err := get(tenantA, "https://a.example.com:"+a.port+"/")
	if err != nil {
		t.Fatalf("tenant A could not reach its own target: %v", err)
	}
	res.Body.Close()
	if a.hits.Load() != 1 || b.hits.Load() != 0 {
		t.Fatalf("tenant requests were mixed up: %d %d", a.hits.Load(), b.hits.Load())
	}
	if covered, guarded := Covers(tenantA, "https://a.example.com:"+a.port+"/x"); !covered || !guarded {
		t.Fatalf("allowed target must be covered")
	}
	if covered, guarded := Covers(tenantB, "https://a.example.com:"+a.port+"/x"); covered || !guarded {
		t.Fatalf("another tenant's target must not be covered")
	}
	if covered, guarded := Covers(tenantA, "http://a.example.com:"+a.port+"/x"); covered || !guarded {
		t.Fatalf("forbidden address must not be covered")
	}
	if covered, guarded := Covers(&http.Client{}, "https://a.example.com/"); covered || guarded {
		t.Fatalf("unprotected client was counted as protected")
	}
	if covered, guarded := Covers(nil, "https://a.example.com/"); covered || guarded {
		t.Fatalf("empty client was counted as protected")
	}
}

func identity(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key could not be generated: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "wafvox-agent-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("certificate could not be generated: %v", err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func mutual(t *testing.T, clients *x509.CertPool) *target {
	t.Helper()
	out := &target{}
	out.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out.hits.Add(1)
		io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	out.server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients}
	out.server.StartTLS()
	t.Cleanup(out.server.Close)
	out.port = strconv.Itoa(out.server.Listener.Addr().(*net.TCPAddr).Port)
	out.roots = x509.NewCertPool()
	out.roots.AddCert(out.server.Certificate())
	return out
}

func TestClientCertificateFromPolicyAndFromSource(t *testing.T) {
	cert, pool := identity(t)
	api := mutual(t, pool)
	resolver := stubFor("api.example.com", "127.0.0.1")
	policy := Policy{Allow: []string{"api.example.com:" + api.port}, AllowPrivate: loopback(), Roots: api.roots, Resolver: resolver}
	bare := build(t, policy)
	if res, err := get(bare, "https://api.example.com:"+api.port+"/"); err == nil {
		res.Body.Close()
		t.Fatalf("client without a certificate was accepted")
	}
	withCert := policy
	withCert.ClientCert = &cert
	res, err := get(build(t, withCert), "https://api.example.com:"+api.port+"/")
	if err != nil {
		t.Fatalf("could not connect with the policy certificate: %v", err)
	}
	name, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(name) != "wafvox-agent-test" {
		t.Fatalf("unexpected client identity: %q", name)
	}
	calls := 0
	derived, err := WithClientCertificate(bare, func(ctx context.Context) (*tls.Certificate, error) {
		calls++
		return &cert, nil
	})
	if err != nil {
		t.Fatalf("client with a certificate could not be derived: %v", err)
	}
	res, err = get(derived, "https://api.example.com:"+api.port+"/")
	if err != nil || calls != 1 {
		t.Fatalf("could not connect with the source certificate: %v %d", err, calls)
	}
	res.Body.Close()
	if _, err := get(derived, "https://other.example.com/"); waf.CodeOf(err) != "EGRESS_HOST_NOT_ALLOWED" {
		t.Fatalf("derived client must keep the policy: %v", err)
	}
	if derived.CheckRedirect == nil || derived.Timeout != bare.Timeout {
		t.Fatalf("derived client must keep the redirect and timeout rules")
	}
	failing, _ := WithClientCertificate(bare, func(ctx context.Context) (*tls.Certificate, error) {
		return nil, waf.Fail(waf.Auth, "SECRET_NOT_FOUND")
	})
	if _, err := get(failing, "https://api.example.com:"+api.port+"/"); waf.CodeOf(err) != "SECRET_NOT_FOUND" {
		t.Fatalf("source error code must be preserved: %v", err)
	}
	if _, err := WithClientCertificate(&http.Client{}, func(ctx context.Context) (*tls.Certificate, error) { return &cert, nil }); err == nil {
		t.Fatalf("derivation from an unprotected client must be rejected")
	}
	if _, err := WithClientCertificate(bare, nil); err == nil {
		t.Fatalf("empty certificate source must be rejected")
	}
}

func TestTransportLimitsAndTimeouts(t *testing.T) {
	api := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/large-header":
			w.Header().Set("X-Fill", strings.Repeat("a", 200<<10))
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		case "/gzip":
			if r.Header.Get("Accept-Encoding") != "" {
				w.WriteHeader(http.StatusTeapot)
			}
		}
	})
	client := build(t, Policy{
		Allow: []string{"api.example.com:" + api.port}, AllowPrivate: loopback(), Roots: api.roots,
		Resolver: stubFor("api.example.com", "127.0.0.1"), Timeout: 300 * time.Millisecond,
	})
	if res, err := get(client, "https://api.example.com:"+api.port+"/large-header"); err == nil {
		res.Body.Close()
		t.Fatalf("overly large response header was accepted")
	}
	began := time.Now()
	if res, err := get(client, "https://api.example.com:"+api.port+"/slow"); err == nil {
		res.Body.Close()
		t.Fatalf("slow response must exceed the timeout: status %d after %v, hits %d", res.StatusCode, time.Since(began), api.hits.Load())
	}
	if time.Since(began) > 2*time.Second {
		t.Fatalf("timeout was not applied: %v", time.Since(began))
	}
	res, err := get(client, "https://api.example.com:"+api.port+"/gzip")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("client must not request compression")
	}
	inner := client.Transport.(*guard).inner
	if inner.Proxy != nil || inner.MaxResponseHeaderBytes <= 0 || inner.MaxResponseHeaderBytes > 1<<20 || inner.TLSHandshakeTimeout <= 0 || inner.ResponseHeaderTimeout <= 0 || inner.TLSClientConfig.MinVersion < tls.VersionTLS12 || inner.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("unexpected transport limits")
	}
}
