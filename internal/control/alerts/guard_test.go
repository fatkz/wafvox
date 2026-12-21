package alerts

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"wafcore/tests/cmd/hooksim/sim"
)

func TestForbiddenTargetsAreRefusedBeforeAnyConnection(t *testing.T) {
	h := newHarness(t, limited(func(l *Limits) {
		l.Endpoints, l.Attempts, l.BackoffBase, l.BackoffMax = 40, 2, time.Second, time.Second
	}))
	guard, err := NewGuard(nil, h.resolver)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	literals := []struct {
		address string
		class   string
	}{
		{"https://127.0.0.1/hook", "loopback"},
		{"https://127.8.9.10:8443/hook", "loopback"},
		{"https://[::1]:8443/hook", "loopback"},
		{"https://[::ffff:127.0.0.1]/hook", "loopback"},
		{"https://[64:ff9b::7f00:1]/hook", "loopback"},
		{"https://10.0.0.5/hook", "private"},
		{"https://172.16.0.1/hook", "private"},
		{"https://172.31.255.254/hook", "private"},
		{"https://192.168.1.1/hook", "private"},
		{"https://[fd12:3456:789a::1]/hook", "private"},
		{"https://[::ffff:10.0.0.1]/hook", "private"},
		{"https://[2002:c0a8:101::1]/hook", "private"},
		{"https://169.254.10.1/hook", "link_local"},
		{"https://[fe80::1]/hook", "link_local"},
		{"https://169.254.169.254/latest/meta-data", "metadata"},
		{"https://[fd00:ec2::254]/hook", "metadata"},
		{"https://100.100.100.200/hook", "metadata"},
		{"https://224.0.0.1/hook", "multicast"},
		{"https://[ff02::1]/hook", "multicast"},
		{"https://0.0.0.0/hook", "unspecified"},
		{"https://[::]/hook", "unspecified"},
		{"https://100.64.0.1/hook", "shared"},
		{"https://192.0.2.1/hook", "reserved"},
		{"https://198.18.0.1/hook", "reserved"},
		{"https://240.0.0.1/hook", "reserved"},
		{"https://255.255.255.255/hook", "reserved"},
		{"https://localhost/hook", "name"},
		{"https://LOCALHOST:8443/hook", "name"},
		{"https://printer.local/hook", "name"},
		{"https://db.internal/hook", "name"},
		{"https://metadata.google.internal/computeMetadata/v1/", "name"},
	}
	for _, tc := range literals {
		_, err := guard.Check(ctx, tc.address)
		if err == nil || RefusalClass(err) != tc.class {
			t.Fatalf("%s should be refused as %s, got %q (%v)", tc.address, tc.class, RefusalClass(err), err)
		}
		_, err = h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: tc.address})
		wantCode(t, err, "WEBHOOK_TARGET_FORBIDDEN")
	}
	malformed := []struct {
		address string
		class   string
	}{
		{"http://hooks.example.com/hook", "scheme"},
		{"ftp://hooks.example.com/hook", "scheme"},
		{"//hooks.example.com/hook", "scheme"},
		{"hooks.example.com/hook", "scheme"},
		{"https://user:word@hooks.example.com/hook", "userinfo"},
		{"https://hooks.example.com:22/hook", "port"},
		{"https://hooks.example.com:0/hook", "port"},
		{"https://hooks.example.com/hook#part", "syntax"},
		{"https:///hook", "syntax"},
		{"https://hooks.example.com/" + strings.Repeat("p", MaxURLLength), "syntax"},
		{"https://hooks .example.com/hook", "syntax"},
		{"", "syntax"},
	}
	for _, tc := range malformed {
		_, err := guard.Check(ctx, tc.address)
		if err == nil || RefusalClass(err) != tc.class {
			t.Fatalf("%q should be refused as %s, got %q", tc.address, tc.class, RefusalClass(err))
		}
		_, err = h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: tc.address})
		wantCode(t, err, "WEBHOOK_URL_INVALID")
	}
	named := []struct {
		host  string
		addrs []string
		class string
	}{
		{"inside.example.test", []string{"10.1.2.3"}, "private"},
		{"loop.example.test", []string{"127.0.0.1"}, "loopback"},
		{"sixloop.example.test", []string{"::1"}, "loopback"},
		{"meta.example.test", []string{"169.254.169.254"}, "metadata"},
		{"link.example.test", []string{"169.254.7.7"}, "link_local"},
		{"cast.example.test", []string{"239.1.2.3"}, "multicast"},
		{"mixed.example.test", []string{"93.184.216.34", "192.168.7.7"}, "private"},
		{"mapped.example.test", []string{"::ffff:192.168.0.9"}, "private"},
		{"empty.example.test", nil, "unresolved"},
	}
	for _, tc := range named {
		h.resolver.point(tc.host, tc.addrs...)
		_, err := guard.Check(ctx, "https://"+tc.host+"/hook")
		if err == nil || RefusalClass(err) != tc.class {
			t.Fatalf("%s resolving to %v should be refused as %s, got %q", tc.host, tc.addrs, tc.class, RefusalClass(err))
		}
		h.named(orgA, "https://"+tc.host+"/hook")
	}
	if _, err := guard.Check(ctx, "https://nowhere.example.test/hook"); RefusalClass(err) != "unresolved" {
		t.Fatalf("a name that does not resolve should be refused as unresolved, got %q", RefusalClass(err))
	}
	h.named(orgA, "https://nowhere.example.test/hook")
	h.resolver.point("public.example.test", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")
	target, err := guard.Check(ctx, "https://public.example.test:8443/hook?x=1")
	if err != nil || target.Addr != netip.MustParseAddr("93.184.216.34") || target.Port != 8443 || target.Host != "public.example.test" || target.Allowed {
		t.Fatalf("a public target should pass and be pinned to its first address: %+v %v", target, err)
	}
	before := map[string]int{}
	for _, tc := range named {
		before[tc.host] = h.resolver.asked(tc.host)
	}
	fire(h, orgA, "checkout")
	settle(h)
	if dialled := h.dials.count(); dialled != 0 {
		t.Fatalf("no connection may be opened for a forbidden target, got %d: %v", dialled, h.dials.seen())
	}
	log := webhookLog(h, orgA)
	if len(log) != len(named)+1 {
		t.Fatalf("one delivery per endpoint was expected, got %d", len(log))
	}
	for _, item := range log {
		if item.State != DeliveryFailed || item.ErrorClass != ErrorTargetRefused || item.StatusClass != "" || item.Attempts != 2 {
			t.Fatalf("every forbidden target should end as refused with the same class and the same number of attempts: %+v", item)
		}
	}
	for _, tc := range named {
		if asked := h.resolver.asked(tc.host) - before[tc.host]; asked != 2 {
			t.Fatalf("%s should be resolved and checked on each of the two attempts, got %d lookups", tc.host, asked)
		}
	}
	if stats := h.svc.Stats(); stats.Refused != int64(2*(len(named)+1)) || stats.Attempts != 0 {
		t.Fatalf("refusals should be counted apart from attempts that reached the network: %+v", stats)
	}
	if text := mustJSON(t, log); strings.Contains(text, "private") || strings.Contains(text, "unresolved") || strings.Contains(text, "loopback") {
		t.Fatalf("the log must not tell an organisation what a name resolved to: %s", text)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	h := newHarness(t, receivers(2))
	h.endpoint(orgA, h.rcv[0])
	if err := h.rcv[1].sim.SetSecret(SecretPrefix + strings.Repeat("r", 43)); err != nil {
		t.Fatal(err)
	}
	if err := h.rcv[0].sim.Redirect(h.rcv[1].url, 307, 1); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout")
	h.drain()
	h.clock.Advance(h.deps.Limits.BackoffMax)
	h.drain()
	log := webhookLog(h, orgA)
	if len(log) != 1 || log[0].State != DeliveryFailed || log[0].StatusClass != "3xx" || log[0].ErrorClass != ErrorRedirectRefused || log[0].Attempts != 1 {
		t.Fatalf("a redirect should end the delivery without a retry: %+v", log)
	}
	if got := h.rcv[1].state().Received; got != 0 {
		t.Fatalf("the address named by the redirect must not be contacted, it received %d requests", got)
	}
	if dialled := h.dials.seen(); len(dialled) != 1 || dialled[0] != h.rcv[0].hostport {
		t.Fatalf("exactly one connection to the stored endpoint was expected: %v", dialled)
	}
	if err := h.rcv[0].sim.Redirect("https://10.0.0.7:8443/hook", 302, 1); err != nil {
		t.Fatal(err)
	}
	fire(h, orgA, "checkout", "login")
	h.drain()
	if dialled := h.dials.seen(); len(dialled) != 2 || dialled[1] != h.rcv[0].hostport {
		t.Fatalf("a redirect to a private address must not open a connection: %v", dialled)
	}
	if got := h.rcv[0].state(); got.Redirected != 2 || got.Accepted != 0 {
		t.Fatalf("the stored endpoint should have answered both attempts with a redirect: %+v", got)
	}
}

func TestAllowListPermitsOnlyTheListedReceiver(t *testing.T) {
	var named string
	h := newHarness(t, receivers(2), func(s *setup) {
		s.deps = func(d *Deps) {
			_, port, _ := strings.Cut(d.Allow[1], ":")
			named = "example.com:" + port
			d.Allow = []string{d.Allow[0], named}
		}
	})
	ctx := context.Background()
	outsider := newReceiver(t, h.clock.Now)
	_, err := h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: outsider.url})
	wantCode(t, err, "WEBHOOK_TARGET_FORBIDDEN")
	_, err = h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: h.rcv[1].url})
	wantCode(t, err, "WEBHOOK_TARGET_FORBIDDEN")
	_, err = h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: "https://127.0.0.1/hook"})
	wantCode(t, err, "WEBHOOK_TARGET_FORBIDDEN")
	h.endpoint(orgA, h.rcv[0])
	h.resolver.point("example.com", "127.0.0.1")
	h.resolver.point("outsider.example.test", "127.0.0.1")
	byName, err := h.svc.CreateEndpoint(ctx, owner(orgA), EndpointInput{URL: "https://" + named + sim.PathHook})
	if err != nil {
		t.Fatalf("a listed name should be accepted: %v", err)
	}
	if err := h.rcv[1].sim.SetSecret(byName.Secret); err != nil {
		t.Fatal(err)
	}
	_, outsidePort, _ := strings.Cut(outsider.hostport, ":")
	hidden := h.named(orgA, "https://outsider.example.test:"+outsidePort+sim.PathHook)
	wrongPort := h.named(orgA, "https://example.com:"+outsidePort+sim.PathHook)
	fire(h, orgA, "checkout")
	settle(h)
	if got := h.rcv[0].state().Accepted; got != 1 {
		t.Fatalf("the listed receiver should be reached, it accepted %d", got)
	}
	if got := h.rcv[1].state(); got.Accepted != 1 || got.Deliveries[0].Host != named {
		t.Fatalf("a receiver listed by name should be reached under that name: %+v", got)
	}
	if got := outsider.state().Received; got != 0 {
		t.Fatalf("a private receiver that is not listed must not be contacted, it received %d requests", got)
	}
	for _, address := range h.dials.seen() {
		if address == outsider.hostport {
			t.Fatalf("no connection may be opened to the unlisted receiver: %v", h.dials.seen())
		}
	}
	for _, item := range webhookLog(h, orgA) {
		refused := *item.EndpointID == hidden.ID || *item.EndpointID == wrongPort.ID
		if refused && (item.State != DeliveryFailed || item.ErrorClass != ErrorTargetRefused) {
			t.Fatalf("an unlisted private target should be refused: %+v", item)
		}
		if !refused && item.State != DeliveryDelivered {
			t.Fatalf("a listed target should be delivered: %+v", item)
		}
	}
	if _, err := NewGuard([]string{"no-port.example.test"}, h.resolver); err == nil {
		t.Fatal("an allow-list entry without a port must be refused at construction")
	}
	if _, err := New(Deps{Store: h.store, SecretKey: keyMaterial(), Allow: []string{"https://example.com:8443"}}); err == nil {
		t.Fatal("an allow-list entry that is not host:port must be refused at construction")
	}
}

func TestConnectionIsPinnedToTheCheckedAddress(t *testing.T) {
	h := newHarness(t, limited(func(l *Limits) { l.Attempts, l.BackoffBase, l.BackoffMax = 3, time.Second, time.Second }))
	h.dials.mu.Lock()
	h.dials.refuse = true
	h.dials.mu.Unlock()
	h.resolver.sequence("rebind.example.test", "93.184.216.34", "10.9.9.9", "93.184.216.35")
	h.named(orgA, "https://rebind.example.test/hook")
	fire(h, orgA, "checkout")
	if handled := h.drain(); handled != 1 {
		t.Fatalf("one attempt was expected, got %d", handled)
	}
	if dialled := h.dials.seen(); len(dialled) != 1 || dialled[0] != "93.184.216.34:443" {
		t.Fatalf("the connection should go to the address that was checked: %v", dialled)
	}
	if asked := h.resolver.asked("rebind.example.test"); asked != 1 {
		t.Fatalf("the name should be resolved once per attempt and never again by the transport, got %d lookups", asked)
	}
	if log := webhookLog(h, orgA); log[0].State != DeliveryQueued || log[0].ErrorClass != ErrorConnection || log[0].StatusClass != "" {
		t.Fatalf("a failed connection should be retried: %+v", log[0])
	}
	h.clock.Advance(time.Second)
	h.drain()
	if dialled := h.dials.seen(); len(dialled) != 1 {
		t.Fatalf("when the name now resolves to a private address no connection may be opened: %v", dialled)
	}
	if log := webhookLog(h, orgA); log[0].ErrorClass != ErrorTargetRefused || log[0].Attempts != 2 {
		t.Fatalf("the second attempt should be refused by the check: %+v", log[0])
	}
	h.clock.Advance(time.Second)
	h.drain()
	if dialled := h.dials.seen(); len(dialled) != 2 || dialled[1] != "93.184.216.35:443" {
		t.Fatalf("each attempt should connect to the address checked for that attempt: %v", dialled)
	}
	if log := webhookLog(h, orgA); log[0].State != DeliveryFailed || log[0].Attempts != 3 {
		t.Fatalf("the delivery should stop at the bound: %+v", log[0])
	}
}

func TestClassifyNamesEveryForbiddenRange(t *testing.T) {
	public := []string{"93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "172.32.0.1", "100.128.0.1", "169.253.255.255"}
	for _, text := range public {
		if class := Classify(netip.MustParseAddr(text)); class != "" {
			t.Fatalf("%s is a public address, got class %q", text, class)
		}
	}
	forbidden := map[string]string{
		"127.0.0.1": "loopback", "::1": "loopback", "10.255.255.255": "private", "172.20.1.1": "private", "192.168.0.0": "private", "fc00::1": "private",
		"169.254.0.1": "link_local", "fe80::abcd": "link_local", "169.254.169.254": "metadata", "169.254.170.2": "metadata", "192.0.0.192": "metadata",
		"224.0.0.251": "multicast", "ff05::2": "multicast", "0.0.0.0": "unspecified", "::": "unspecified", "100.127.255.255": "shared",
		"0.1.2.3": "reserved", "192.0.0.8": "reserved", "198.51.100.7": "reserved", "203.0.113.7": "reserved", "2001:db8::7": "reserved", "2001::1": "reserved",
		"::ffff:169.254.169.254": "metadata", "64:ff9b::a00:1": "private", "2002:7f00:1::": "loopback", "::127.0.0.1": "loopback",
	}
	for text, class := range forbidden {
		if got := Classify(netip.MustParseAddr(text)); got != class {
			t.Fatalf("%s should be classed as %s, got %q", text, class, got)
		}
	}
	if got := Classify(netip.MustParseAddr("fe80::1%eth0")); got == "" {
		t.Fatal("an address with a zone must not pass")
	}
	if got := Classify(netip.Addr{}); got == "" {
		t.Fatal("an invalid address must not pass")
	}
}
