package haproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/haproxy/haproxyfake"
)

const (
	aclName   = "/etc/haproxy/wafvox-block.acl"
	otherACL  = "/etc/haproxy/allow.acl"
	owner     = "wafvox:demo/test"
	aclRef    = "agent://secret/haproxy-acl"
	socketRef = "agent://secret/haproxy-socket"
)

var start = time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

type vault struct {
	mu     sync.Mutex
	values map[string][]byte
	calls  int
	gone   bool
}

func (v *vault) Resolve(_ context.Context, ref string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	value, ok := v.values[ref]
	if !ok || v.gone {
		return nil, errors.New("no vault entry")
	}
	return append([]byte(nil), value...), nil
}

func (v *vault) count() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

func scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: "shop.example.com", Method: "GET", Path: "/search"}
}

func config() waf.Config {
	return waf.Config{
		ID: "haproxy_demo_search", Version: 1, Provider: "haproxy", Name: "HAProxy / test", Mode: waf.ModeDryRun, Scope: scope(),
		Settings: map[string]string{"node_pool": "edge-pool", "socket_ref": socketRef, "acl_ref": aclRef, "frontend_id": "fe_main"},
	}
}

func member(ip string) waf.Member {
	return waf.Member{
		ActionID: "act_01KCA0010099", OperationID: "act_01KCA0010099-add", IP: netip.MustParseAddr(ip), Scope: scope(),
		ReasonCode: "RATE_ABUSE", RequestedAt: start, ExpiresAt: start.Add(10 * time.Minute),
	}
}

func claimed(ip string) waf.Member {
	m := member(ip)
	m.Claimed, m.RemoteRef = true, waf.Prefix(m.IP)
	return m
}

type pool struct {
	t         *testing.T
	clock     *clock
	vault     *vault
	fakes     []*haproxyfake.Server
	endpoints []string
	cfg       waf.Config
	deps      waf.Deps
	conn      waf.Connector
}

func build(t *testing.T, nodes int, mutate func(*waf.Config, *waf.Deps)) *pool {
	t.Helper()
	dir, err := os.MkdirTemp("", "hx")
	if err != nil {
		t.Fatalf("temporary directory could not be created: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := &pool{t: t, clock: &clock{at: start}, cfg: config()}
	p.vault = &vault{values: map[string][]byte{aclRef: []byte(aclName + "\n"), socketRef: []byte("socket-password")}}
	for i := range nodes {
		fake := haproxyfake.New(p.clock.Now)
		fake.Define(otherACL)
		fake.Define(aclName)
		network, address := "unix", filepath.Join(dir, fmt.Sprintf("n%d.sock", i))
		if i == 1 {
			network, address = "tcp", "127.0.0.1:0"
		}
		endpoint, err := fake.Listen(network, address)
		if err != nil {
			t.Fatalf("local socket could not be opened: %v", err)
		}
		t.Cleanup(fake.Close)
		p.fakes, p.endpoints = append(p.fakes, fake), append(p.endpoints, endpoint)
	}
	p.deps = waf.Deps{HTTP: &http.Client{}, Secrets: p.vault, Now: p.clock.Now, Endpoint: strings.Join(p.endpoints, ","), Owner: owner}
	if mutate != nil {
		mutate(&p.cfg, &p.deps)
	}
	p.conn, err = New(p.cfg, p.deps)
	if err != nil {
		t.Fatalf("connector could not be created: %v", err)
	}
	return p
}

func (p *pool) writes() int {
	total := 0
	for _, fake := range p.fakes {
		total += fake.Writes()
	}
	return total
}

func (p *pool) lines() int {
	total := 0
	for _, fake := range p.fakes {
		total += len(fake.Lines())
	}
	return total
}

func (p *pool) noClear() {
	p.t.Helper()
	for i, fake := range p.fakes {
		if fake.Clears() != 0 {
			p.t.Fatalf("node %d received a command that deletes the whole list", i)
		}
		if len(fake.Entries(otherACL)) != 0 {
			p.t.Fatalf("another ACL changed on node %d: %v", i, fake.Entries(otherACL))
		}
	}
}

func want(t *testing.T, got waf.Status, err error, presence waf.Presence, own waf.Owner, evidence string) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Presence != presence || got.Owner != own || got.Evidence != evidence {
		t.Fatalf("unexpected status: %+v", got)
	}
}

func fails(t *testing.T, err error, kind waf.Kind, code string) {
	t.Helper()
	if waf.KindOf(err) != kind || waf.CodeOf(err) != code {
		t.Fatalf("unexpected error class: %v (%s/%s), want %s/%s", err, waf.KindOf(err), waf.CodeOf(err), kind, code)
	}
}

func talk(t *testing.T, endpoint, payload string) string {
	t.Helper()
	network, address, _ := strings.Cut(endpoint, ":")
	conn, err := net.DialTimeout(network, address, 2*time.Second)
	if err != nil {
		t.Fatalf("could not connect to the socket: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	io.WriteString(conn, payload)
	if half, ok := conn.(interface{ CloseWrite() error }); ok && !strings.HasSuffix(payload, "\n") {
		half.CloseWrite()
	}
	out, _ := io.ReadAll(conn)
	return string(out)
}

func joined(fake *haproxyfake.Server) string {
	return strings.Join(fake.Lines(), " | ")
}

func TestLocalProtocolIsLineExact(t *testing.T) {
	p := build(t, 2, nil)
	for _, endpoint := range p.endpoints {
		if got := talk(t, endpoint, "show acl"); got != "" {
			t.Fatalf("a command without a line break must not be answered: %q", got)
		}
		listing := talk(t, endpoint, "show acl\n")
		if !strings.HasPrefix(listing, "# id (file) description\n0 ("+otherACL+") ") || !strings.Contains(listing, "\n1 ("+aclName+") ") || !strings.HasSuffix(listing, "entry_cnt=0\n\n") {
			t.Fatalf("unexpected ACL listing: %q", listing)
		}
		combined := talk(t, endpoint, "show acl;add acl #1 192.0.2.1;show acl #1\n")
		if !regexp.MustCompile(`entry_cnt=0\n\n\n0x[0-9a-f]+ 192\.0\.2\.1\n\n$`).MatchString(combined) {
			t.Fatalf("every command must be separated by an empty line: %q", combined)
		}
		cases := map[string]string{
			"add acl #1\n":                        "'add acl' expects two parameters: ACL identifier and pattern.\n\n",
			"add acl #9 192.0.2.2\n":              "Unknown ACL identifier. Please use #<id> or <file>.\n\n",
			"add acl #01 192.0.2.2\n":             "Unknown ACL identifier. Please use #<id> or <file>.\n\n",
			"add acl #1 sample.example\n":         "'sample.example' is not a valid IPv4 or IPv6 address.\n\n",
			"add  acl #1 192.0.2.2\n":             "Unknown command: 'add  acl #1 192.0.2.2', type 'help' for a list of commands\n\n",
			"add acl #1 192.0.2.2 192.0.2.3\n":    "'add acl' expects two parameters: ACL identifier and pattern.\n\n",
			"del acl #1 192.0.2.77\n":             "Key not found.\n\n",
			"del acl #1\n":                        "This command expects two parameters: ACL identifier and key.\n\n",
			"show acl #7\n":                       "Unknown ACL identifier. Please use #<id> or <file>.\n\n",
			"scrub\n":                             "Unknown command: 'scrub', type 'help' for a list of commands\n\n",
			"show cli level\n":                    "admin\n\n",
			"add acl #1 192.0.2.1\n":              "\n",
			"del acl " + aclName + " 192.0.2.1\n": "\n",
		}
		for command, expected := range cases {
			if got := talk(t, endpoint, command); got != expected {
				t.Errorf("%q: %q", command, got)
			}
		}
	}
	if entries := p.fakes[0].Entries(aclName); len(entries) != 1 && len(entries) != 0 {
		t.Fatalf("unexpected local server entries: %v", entries)
	}
	p.fakes[0].SetLevel("user")
	if got := talk(t, p.endpoints[0], "add acl #1 192.0.2.5\n"); got != "Permission denied\n\n" {
		t.Fatalf("low-level socket must reject the write: %q", got)
	}
	if p.fakes[0].Clears() != 0 || p.fakes[1].Clears() != 0 {
		t.Fatal("no probe command must empty the list")
	}
}

func TestSettingsAndEndpointsAreValidatedStrictly(t *testing.T) {
	p := build(t, 1, nil)
	if p.conn.Provider() != "haproxy" || p.conn.Account() != "haproxy:edge-pool" {
		t.Fatalf("unexpected provider or lane: %s %s", p.conn.Provider(), p.conn.Account())
	}
	registered := false
	for _, name := range waf.Providers() {
		registered = registered || name == "haproxy"
	}
	if !registered {
		t.Fatal("provider was not registered")
	}
	bad := map[string]func(*waf.Config, *waf.Deps){
		"missing setting":        func(cfg *waf.Config, _ *waf.Deps) { delete(cfg.Settings, "frontend_id") },
		"extra setting":          func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["command"] = "clear acl #1" },
		"plain ACL name":         func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["acl_ref"] = aclName },
		"plain socket password":  func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["socket_ref"] = "password" },
		"pool name":              func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["node_pool"] = "edge pool" },
		"frontend name":          func(cfg *waf.Config, _ *waf.Deps) { cfg.Settings["frontend_id"] = "fe main;x" },
		"another provider":       func(cfg *waf.Config, _ *waf.Deps) { cfg.Provider = "nginx_plus" },
		"clock":                  func(_ *waf.Config, deps *waf.Deps) { deps.Now = nil },
		"vault":                  func(_ *waf.Config, deps *waf.Deps) { deps.Secrets = nil },
		"relative socket path":   func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "unix:run/haproxy.sock" },
		"tcp without port":       func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "tcp:127.0.0.1" },
		"unknown transport":      func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "udp:127.0.0.1:9999" },
		"address without scheme": func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "/run/haproxy/admin.sock" },
		"empty node":             func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "unix:/run/a.sock,,unix:/run/b.sock" },
		"repeated node":          func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "unix:/run/a.sock,unix:/run/a.sock" },
		"path with space":        func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "unix:/run/a b.sock" },
		"path with line break":   func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "unix:/run/a.sock\nshow acl" },
		"zero port":              func(_ *waf.Config, deps *waf.Deps) { deps.Endpoint = "tcp:127.0.0.1:0" },
		"too many nodes": func(_ *waf.Config, deps *waf.Deps) {
			deps.Endpoint = strings.TrimSuffix(strings.Repeat("tcp:127.0.0.1:9,", 40), ",")
		},
	}
	for name, mutate := range bad {
		cfg, deps := config(), p.deps
		mutate(&cfg, &deps)
		if _, err := New(cfg, deps); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := New(config(), waf.Deps{HTTP: &http.Client{}, Secrets: p.vault, Now: p.clock.Now, Owner: owner, Endpoint: "unix:/run/haproxy/admin.sock,tcp:127.0.0.1:9999,tcp:[::1]:9999"}); err != nil {
		t.Fatalf("valid node list was rejected: %v", err)
	}
	if p.vault.count() != 0 || p.lines() != 0 {
		t.Fatalf("vault or socket was used during setup: %d %d", p.vault.count(), p.lines())
	}
}

func TestAddStatusRemoveOnOneNode(t *testing.T) {
	for _, address := range []string{"192.0.2.25", "2001:db8::25"} {
		t.Run(address, func(t *testing.T) {
			p := build(t, 1, nil)
			fake, ctx := p.fakes[0], context.Background()
			added, err := p.conn.Add(ctx, member(address))
			want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
			if added.RemoteRef != waf.Prefix(netip.MustParseAddr(address)) || !added.CheckedAt.Equal(start) || added.Operation != "" {
				t.Fatalf("unexpected add response: %+v", added)
			}
			if got := joined(fake); got != "show acl | show acl;show acl #1 | show acl;add acl #1 "+address+";show acl #1" {
				t.Fatalf("unexpected add commands: %s", got)
			}
			if entries := fake.Entries(aclName); len(entries) != 1 || entries[0] != address {
				t.Fatalf("unexpected ACL entry: %v", entries)
			}
			fake.ResetLines()
			again, err := p.conn.Add(ctx, claimed(address))
			want(t, again, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
			if fake.Writes() != 1 || joined(fake) != "show acl;show acl #1" {
				t.Fatalf("repeated add wrote again: %d %s", fake.Writes(), joined(fake))
			}
			stranger, err := p.conn.Add(ctx, member(address))
			want(t, stranger, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
			if stranger.RemoteRef != "" || fake.Writes() != 1 {
				t.Fatalf("unclaimed membership must not claim an existing entry: %+v", stranger)
			}
			seen, err := p.conn.Status(ctx, claimed(address))
			want(t, seen, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
			unknown, err := p.conn.Status(ctx, member(address))
			want(t, unknown, err, waf.Present, waf.OwnerUnknown, waf.EvidenceMembership)
			fake.ResetLines()
			removed, err := p.conn.Remove(ctx, claimed(address))
			want(t, removed, err, waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval)
			if got := joined(fake); got != "show acl;show acl #1 | show acl;del acl #1 "+address+";show acl #1" {
				t.Fatalf("unexpected removal commands: %s", got)
			}
			if len(fake.Entries(aclName)) != 0 {
				t.Fatalf("entry was not removed: %v", fake.Entries(aclName))
			}
			gone, err := p.conn.Status(ctx, claimed(address))
			want(t, gone, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
			twice, err := p.conn.Remove(ctx, claimed(address))
			want(t, twice, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)
			if fake.Writes() != 2 {
				t.Fatalf("unexpected write count: %d", fake.Writes())
			}
			p.noClear()
		})
	}
}

func TestThreeNodePoolWithOneFailedNode(t *testing.T) {
	p := build(t, 3, nil)
	ctx := context.Background()
	p.fakes[2].Close()
	partial, err := p.conn.Add(ctx, member("192.0.2.25"))
	want(t, partial, err, waf.Pending, waf.OwnerOurs, waf.EvidenceAccepted)
	if partial.Operation != "NODE_MISMATCH" || partial.RemoteRef != "192.0.2.25/32" {
		t.Fatalf("missing node must be reported with NODE_MISMATCH: %+v", partial)
	}
	if len(p.fakes[0].Entries(aclName)) != 1 || len(p.fakes[1].Entries(aclName)) != 1 {
		t.Fatal("reachable nodes must be written")
	}
	pending := claimed("192.0.2.25")
	pending.Pending = partial.Operation
	_, err = p.conn.Status(ctx, pending)
	fails(t, err, waf.Temporary, "CONNECT_FAILED")
	network, address, _ := strings.Cut(p.endpoints[2], ":")
	if _, err := p.fakes[2].Listen(network, address); err != nil {
		t.Fatalf("node could not be reopened: %v", err)
	}
	lost, err := p.conn.Status(ctx, pending)
	want(t, lost, err, waf.Absent, waf.OwnerOurs, waf.EvidenceMembership)
	if lost.Operation != "NODE_MISMATCH" || lost.RemoteRef != "192.0.2.25/32" {
		t.Fatalf("a node without the entry must be reported as absent: %+v", lost)
	}
	before := p.writes()
	repaired, err := p.conn.Add(ctx, claimed("192.0.2.25"))
	want(t, repaired, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if p.writes() != before+1 || len(p.fakes[2].Entries(aclName)) != 1 {
		t.Fatalf("only the missing node must be written: %d → %d", before, p.writes())
	}
	p.fakes[1].Close()
	_, err = p.conn.Remove(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Temporary, "CONNECT_FAILED")
	if len(p.fakes[0].Entries(aclName)) != 0 || len(p.fakes[2].Entries(aclName)) != 0 || len(p.fakes[1].Entries(aclName)) != 1 {
		t.Fatal("reachable nodes must be cleaned and the unreachable one left as is")
	}
	p.noClear()
}

func TestRestartLosesRuntimeMemoryAndStatusShowsIt(t *testing.T) {
	p := build(t, 3, nil)
	ctx := context.Background()
	added, err := p.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	p.fakes[1].Restart()
	seen, err := p.conn.Status(ctx, claimed("192.0.2.25"))
	want(t, seen, err, waf.Absent, waf.OwnerOurs, waf.EvidenceMembership)
	if seen.Operation != "NODE_MISMATCH" {
		t.Fatalf("a node that lost its memory must be visible: %+v", seen)
	}
	members, err := p.conn.Members(ctx)
	if err != nil || len(members) != 2 || members[0].RemoteRef != "n0:192.0.2.25/32" || members[1].RemoteRef != "n2:192.0.2.25/32" {
		t.Fatalf("member listing must be node by node: %+v %v", members, err)
	}
	readded, err := p.conn.Add(ctx, claimed("192.0.2.25"))
	want(t, readded, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if p.fakes[1].Writes() != 2 || p.fakes[0].Writes() != 1 {
		t.Fatalf("only the node that lost its memory must be rewritten: %d %d", p.fakes[0].Writes(), p.fakes[1].Writes())
	}
	for _, fake := range p.fakes {
		fake.Restart()
	}
	seen, err = p.conn.Status(ctx, claimed("192.0.2.25"))
	want(t, seen, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
	if seen.Operation != "" {
		t.Fatalf("no mismatch must be reported when no node has the entry: %+v", seen)
	}
}

func TestStaleACLIdentifierIsDetected(t *testing.T) {
	ctx := context.Background()
	reloaded := build(t, 1, nil)
	added, err := reloaded.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	reloaded.fakes[0].Restart()
	reloaded.fakes[0].Renumber()
	reloaded.fakes[0].ResetLines()
	seen, err := reloaded.conn.Status(ctx, claimed("192.0.2.25"))
	want(t, seen, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceMembership)
	if got := joined(reloaded.fakes[0]); got != "show acl;show acl #1 | show acl;show acl #2" {
		t.Fatalf("a stale ID must be caught by the listing on the same connection: %s", got)
	}
	readded, err := reloaded.conn.Add(ctx, claimed("192.0.2.25"))
	want(t, readded, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if entries := reloaded.fakes[0].Entries(aclName); len(entries) != 1 || len(reloaded.fakes[0].Entries(otherACL)) != 0 || len(reloaded.fakes[0].Unnamed(0)) != 0 {
		t.Fatalf("the entry must go only to our own ACL: %v", entries)
	}

	raced := build(t, 1, nil)
	if _, err := raced.conn.Status(ctx, member("192.0.2.25")); err != nil {
		t.Fatalf("pre-read: %v", err)
	}
	raced.fakes[0].ResetLines()
	raced.fakes[0].RenumberAfter(2)
	added, err = raced.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if got := joined(raced.fakes[0]); got != "show acl;show acl #1 | show acl;add acl #1 192.0.2.25;show acl #1 | show acl;del acl #1 192.0.2.25;show acl #1 | show acl;show acl #2 | show acl;add acl #2 192.0.2.25;show acl #2" {
		t.Fatalf("a write to the wrong list must be rolled back and repeated on the correct list: %s", got)
	}
	if len(raced.fakes[0].Entries(otherACL)) != 0 || len(raced.fakes[0].Entries(aclName)) != 1 {
		t.Fatalf("no trace must remain in another ACL: %v %v", raced.fakes[0].Entries(otherACL), raced.fakes[0].Entries(aclName))
	}

	shared := build(t, 1, nil)
	shared.fakes[0].Seed(otherACL, "192.0.2.25")
	if _, err := shared.conn.Add(ctx, member("192.0.2.25")); err != nil {
		t.Fatalf("add: %v", err)
	}
	shared.fakes[0].RenumberAfter(2)
	removed, err := shared.conn.Remove(ctx, claimed("192.0.2.25"))
	want(t, removed, err, waf.Absent, waf.OwnerOurs, waf.EvidenceRemoval)
	if entries := shared.fakes[0].Entries(otherACL); len(entries) != 1 || entries[0] != "192.0.2.25" || len(shared.fakes[0].Entries(aclName)) != 0 {
		t.Fatalf("a customer entry deleted from the wrong list must be put back: %v", entries)
	}
	shared.fakes[0].RenumberAfter(2)
	added, err = shared.conn.Add(ctx, claimed("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if entries := shared.fakes[0].Entries(otherACL); len(entries) < 1 || entries[0] != "192.0.2.25" {
		t.Fatalf("a customer entry must not be deleted in an ambiguous state: %v", entries)
	}
}

func TestCommandInjectionIsRejected(t *testing.T) {
	p := build(t, 1, nil)
	ctx := context.Background()
	hostile := []netip.Addr{
		netip.MustParseAddr("fe80::1").WithZone("eth0;clear acl #1"),
		netip.MustParseAddr("fe80::1").WithZone("eth0\nclear acl #1"),
		netip.MustParseAddr("2001:db8::1").WithZone("a b"),
		{},
	}
	for _, ip := range hostile {
		m := claimed("192.0.2.25")
		m.IP = ip
		if _, err := p.conn.Add(ctx, m); waf.CodeOf(err) != "MEMBER_INVALID" {
			t.Errorf("add %q: %v", ip, err)
		}
		if _, err := p.conn.Status(ctx, m); waf.CodeOf(err) != "MEMBER_INVALID" {
			t.Errorf("status %q: %v", ip, err)
		}
		if _, err := p.conn.Remove(ctx, m); waf.CodeOf(err) != "MEMBER_INVALID" {
			t.Errorf("removal %q: %v", ip, err)
		}
		if _, err := p.conn.Preview(waf.OpAdd, m); waf.CodeOf(err) != "MEMBER_INVALID" {
			t.Errorf("preview %q: %v", ip, err)
		}
		for _, verb := range []string{"add", "del"} {
			if text, err := line(command{verb: verb, id: 1, addr: ip}); err == nil {
				t.Errorf("command was produced: %q", text)
			}
		}
	}
	for _, name := range []string{aclName + ";clear acl #1", aclName + "\nclear acl #1", "/etc/haproxy/a b.acl", "#1", "", "/etc/haproxy/\\x.acl", "/etc/haproxy/a.acl <<", strings.Repeat("a", 300)} {
		p.vault.values[aclRef] = []byte(name)
		_, err := p.conn.Add(ctx, member("192.0.2.25"))
		fails(t, err, waf.Rejected, "ACL_REF_INVALID")
		_, err = p.conn.Members(ctx)
		fails(t, err, waf.Rejected, "ACL_REF_INVALID")
	}
	if p.lines() != 0 {
		t.Fatalf("invalid input reached the socket: %v", p.fakes[0].Lines())
	}
	address := netip.MustParseAddr("192.0.2.25")
	text, err := line(command{verb: "list"}, command{verb: "add", id: 1, addr: address}, command{verb: "show", id: 1})
	if err != nil || text != "show acl;add acl #1 192.0.2.25;show acl #1\n" {
		t.Fatalf("unexpected valid command line: %q %v", text, err)
	}
	if text, err := line(command{verb: "level"}); err != nil || text != "show cli level\n" {
		t.Fatalf("unexpected level query: %q %v", text, err)
	}
	refused := [][]command{
		nil,
		{{verb: "clear", id: 1}},
		{{verb: "add acl #1 192.0.2.9;clear", id: 1, addr: address}},
		{{verb: "add", id: -1, addr: address}},
		{{verb: "add", id: 1 << 31, addr: address}},
		{{verb: "add", id: 1}},
		{{verb: "show", id: -7}},
		{{verb: ""}},
		{{verb: "list"}, {verb: "list"}, {verb: "list"}, {verb: "list"}, {verb: "list"}},
	}
	for i, commands := range refused {
		if text, err := line(commands...); err == nil {
			t.Errorf("invalid command %d was produced: %q", i, text)
		}
	}
	p.noClear()
}

func TestCustomerEntryIsNeverClaimedOrRemoved(t *testing.T) {
	cases := []struct{ name, pattern, address string }{
		{"same address", "192.0.2.25", "192.0.2.25"},
		{"prefixed notation", "192.0.2.25/32", "192.0.2.25"},
		{"wide range", "192.0.2.0/24", "192.0.2.25"},
		{"dotted mask", "192.0.2.0/255.255.255.0", "192.0.2.25"},
		{"uppercase IPv6", "2001:DB8::25", "2001:db8::25"},
		{"wide IPv6 range", "2001:db8::/32", "2001:db8::25"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := build(t, 2, nil)
			ctx := context.Background()
			p.fakes[1].Seed(aclName, tc.pattern)
			added, err := p.conn.Add(ctx, member(tc.address))
			want(t, added, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
			if added.RemoteRef != "" || p.writes() != 0 {
				t.Fatalf("customer entry was claimed or written: %+v %d", added, p.writes())
			}
			seen, err := p.conn.Status(ctx, member(tc.address))
			if err != nil || seen.Presence == waf.Absent && len(p.fakes[0].Entries(aclName)) != 0 || seen.Owner == waf.OwnerOurs {
				t.Fatalf("an unclaimed entry must not count as ours: %+v %v", seen, err)
			}
			removed, err := p.conn.Remove(ctx, member(tc.address))
			want(t, removed, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
			if entries := p.fakes[1].Entries(aclName); p.writes() != 0 || len(entries) != 1 || entries[0] != tc.pattern {
				t.Fatalf("customer entry was touched: %v", entries)
			}
			p.noClear()
		})
	}
	p := build(t, 3, nil)
	ctx := context.Background()
	if _, err := p.conn.Add(ctx, member("192.0.2.25")); err != nil {
		t.Fatalf("add: %v", err)
	}
	p.fakes[0].Inject(aclName, "192.0.2.25")
	p.fakes[1].Seed(aclName, "192.0.2.0/24")
	seen, err := p.conn.Status(ctx, claimed("192.0.2.25"))
	want(t, seen, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	removed, err := p.conn.Remove(ctx, claimed("192.0.2.25"))
	want(t, removed, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	if len(p.fakes[0].Entries(aclName)) != 2 {
		t.Fatalf("with a duplicate entry, deleting by key would also take the customer entry and must not be done: %v", p.fakes[0].Entries(aclName))
	}
	if entries := p.fakes[1].Entries(aclName); len(entries) != 1 || entries[0] != "192.0.2.0/24" {
		t.Fatalf("the wide customer range must be kept and our single entry removed: %v", entries)
	}
	if len(p.fakes[2].Entries(aclName)) != 0 {
		t.Fatalf("a unique owned entry must be removed: %v", p.fakes[2].Entries(aclName))
	}
	mismatched := claimed("192.0.2.25")
	mismatched.RemoteRef = "192.0.2.26/32"
	single := build(t, 1, nil)
	if _, err := single.conn.Add(ctx, member("192.0.2.25")); err != nil {
		t.Fatalf("add: %v", err)
	}
	kept, err := single.conn.Remove(ctx, mismatched)
	want(t, kept, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	if len(single.fakes[0].Entries(aclName)) != 1 {
		t.Fatal("a membership whose remote reference does not match must not delete")
	}
}

func TestRevokedCredentialAndLowLevelSocket(t *testing.T) {
	ctx := context.Background()
	revoked := build(t, 1, nil)
	delete(revoked.vault.values, socketRef)
	_, err := revoked.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Auth, "SECRET_UNAVAILABLE")
	_, err = revoked.conn.Status(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Auth, "SECRET_UNAVAILABLE")
	if revoked.lines() != 0 {
		t.Fatal("socket was reached while the vault entry was revoked")
	}
	low := build(t, 1, nil)
	low.fakes[0].SetLevel("user")
	_, err = low.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Auth, "PERMISSION_DENIED")
	if len(low.fakes[0].Entries(aclName)) != 0 {
		t.Fatal("unauthorized socket wrote")
	}
	for _, fake := range append(revoked.fakes, low.fakes...) {
		for _, text := range fake.Lines() {
			if strings.Contains(text, "socket-password") {
				t.Fatalf("vault content was written to the socket: %q", text)
			}
		}
	}
}

func TestConnectionRefusedIsTemporaryAndLostResponseIsUnknown(t *testing.T) {
	ctx := context.Background()
	refused := build(t, 1, nil)
	refused.fakes[0].Close()
	_, err := refused.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Temporary, "CONNECT_FAILED")
	_, err = refused.conn.Status(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Temporary, "CONNECT_FAILED")

	lost := build(t, 1, nil)
	lost.fakes[0].DropWrite(2)
	_, err = lost.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Unknown, "RESPONSE_LOST")
	if len(lost.fakes[0].Entries(aclName)) != 1 || lost.fakes[0].Writes() != 1 {
		t.Fatal("the command whose response was lost must have been applied on the node")
	}
	unclaimed, err := lost.conn.Add(ctx, member("192.0.2.25"))
	want(t, unclaimed, err, waf.Present, waf.OwnerForeign, waf.EvidenceMembership)
	retried, err := lost.conn.Add(ctx, claimed("192.0.2.25"))
	want(t, retried, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if lost.fakes[0].Writes() != 1 {
		t.Fatalf("retry wrote a second time: %d", lost.fakes[0].Writes())
	}
	lost.fakes[0].DropWrite(2)
	_, err = lost.conn.Remove(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Unknown, "RESPONSE_LOST")
	removed, err := lost.conn.Remove(ctx, claimed("192.0.2.25"))
	want(t, removed, err, waf.Absent, waf.OwnerUnknown, waf.EvidenceRemoval)

	healed := build(t, 1, nil)
	healed.fakes[0].DropWrite(1)
	added, err := healed.conn.Add(ctx, member("192.0.2.25"))
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if healed.fakes[0].Writes() != 1 {
		t.Fatalf("response loss must be resolved by reading again: %d", healed.fakes[0].Writes())
	}
}

func issueCodes(report waf.Report) string {
	codes := []string{}
	for _, issue := range report.ScopeIssues {
		codes = append(codes, issue.Code)
	}
	return strings.Join(codes, ",")
}

func TestTestProvesTheACLOnEveryNodeButNotTheRule(t *testing.T) {
	ctx := context.Background()
	p := build(t, 2, nil)
	report, err := p.conn.Test(ctx, scope())
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if !report.Reachable || !report.Authorized || report.ScopeOK || issueCodes(report) != "SCOPE_NOT_VERIFIABLE" || !report.CheckedAt.Equal(start) {
		t.Fatalf("the deny rule must be reported as unprovable: %+v", report)
	}
	if strings.Join(report.Granted, ",") != "runtime:show acl,runtime:add acl,runtime:del acl" || len(report.Missing) != 0 {
		t.Fatalf("unexpected permissions: %v %v", report.Granted, report.Missing)
	}
	only := regexp.MustCompile(`^show (acl|cli level)(;show (acl|acl #\d+|cli level))*$`)
	for _, fake := range p.fakes {
		for _, text := range fake.Lines() {
			if !only.MatchString(text) {
				t.Fatalf("probe must be read-only: %q", text)
			}
		}
	}
	capabilities := p.conn.Capabilities()
	if !capabilities.Block || !capabilities.Remove || !capabilities.ReadMembership || !capabilities.LocalExpiry || capabilities.ProviderExpiry || !capabilities.IPv4 || !capabilities.IPv6 {
		t.Fatalf("unexpected capabilities: %+v", capabilities)
	}
	if capabilities.RouteScope {
		t.Fatal("a route scope that cannot be read back must not be reported as a provable capability")
	}
	codes := []string{}
	for _, limit := range capabilities.Limits {
		codes = append(codes, limit.Code)
	}
	for _, code := range []string{"SCOPE_NOT_VERIFIABLE", "RUNTIME_MEMORY_ONLY", "OWNERSHIP_BY_CLAIM"} {
		if !strings.Contains(strings.Join(codes, ","), code) {
			t.Fatalf("limit %s must be visible: %v", code, codes)
		}
	}

	p.fakes[0].Define("/etc/haproxy/only-here.acl")
	p.vault.values[aclRef] = []byte("/etc/haproxy/only-here.acl")
	report, _ = p.conn.Test(ctx, scope())
	if report.ScopeOK || !strings.Contains(issueCodes(report), "ACL_NOT_FOUND") || !report.Reachable {
		t.Fatalf("a missing ACL on one node must be reported: %+v", report)
	}
	p.vault.values[aclRef] = []byte(aclName)
	p.fakes[1].SetLevel("user")
	report, _ = p.conn.Test(ctx, scope())
	if strings.Join(report.Missing, ",") != "runtime:add acl,runtime:del acl" || strings.Join(report.Granted, ",") != "runtime:show acl" {
		t.Fatalf("low-level socket must be reported as a missing permission: %v %v", report.Granted, report.Missing)
	}
	p.fakes[1].SetLevel("operator")
	report, _ = p.conn.Test(ctx, scope())
	if len(report.Missing) != 0 || strings.Join(report.Granted, ",") != "runtime:show acl" {
		t.Fatalf("a permission not proven for the operator level must not count as granted: %v %v", report.Granted, report.Missing)
	}
	p.fakes[1].Close()
	report, _ = p.conn.Test(ctx, scope())
	if report.Reachable || report.ScopeOK || !strings.Contains(issueCodes(report), "NODE_UNREACHABLE") {
		t.Fatalf("unreachable node must be reported: %+v", report)
	}
	p.vault.gone = true
	report, _ = p.conn.Test(ctx, scope())
	if report.Authorized || report.ScopeOK {
		t.Fatalf("must not count as authorized without a vault entry: %+v", report)
	}
	if p.writes() != 0 {
		t.Fatalf("probe wrote: %d", p.writes())
	}
}

func TestPreviewUsesNoSocketAndNoSecrets(t *testing.T) {
	p := build(t, 2, nil)
	m := member("192.0.2.25")
	add, err := p.conn.Preview(waf.OpAdd, m)
	if err != nil || len(add) != 6 {
		t.Fatalf("add preview must have three steps per node: %d %v", len(add), err)
	}
	if add[0].URL != p.endpoints[0] || add[0].Method != "RUNTIME" || add[0].Body != "show acl" || add[5].URL != p.endpoints[1] {
		t.Fatalf("unexpected preview step: %+v", add[0])
	}
	if add[2].Body != "show acl;add acl #<acl-id> 192.0.2.25;show acl #<acl-id>" || add[2].Operation != waf.OpAdd {
		t.Fatalf("unexpected write step: %+v", add[2])
	}
	remove, err := p.conn.Preview(waf.OpRemove, m)
	if err != nil || len(remove) != 6 || remove[2].Body != "show acl;del acl #<acl-id> 192.0.2.25;show acl #<acl-id>" {
		t.Fatalf("unexpected removal preview: %v %v", remove, err)
	}
	status, err := p.conn.Preview(waf.OpStatus, m)
	if err != nil || len(status) != 4 {
		t.Fatalf("unexpected status preview: %v %v", status, err)
	}
	if _, err := p.conn.Preview("clear", m); waf.CodeOf(err) != "OPERATION_UNKNOWN" {
		t.Fatalf("unknown operation must be rejected: %v", err)
	}
	all, _ := json.Marshal([][]waf.Step{add, remove, status})
	if strings.Contains(string(all), "socket-password") || strings.Contains(string(all), aclName) || strings.Contains(string(all), "clear acl") {
		t.Fatalf("preview carries vault content or a forbidden command: %s", all)
	}
	if p.lines() != 0 || p.vault.count() != 0 {
		t.Fatalf("preview used the socket or the vault: %d %d", p.lines(), p.vault.count())
	}
	detached, err := New(config(), waf.Deps{HTTP: &http.Client{}, Secrets: p.vault, Now: p.clock.Now, Owner: owner})
	if err != nil {
		t.Fatalf("must be constructible without a node list: %v", err)
	}
	steps, err := detached.Preview(waf.OpAdd, m)
	if err != nil || len(steps) != 3 || !strings.Contains(steps[0].URL, "edge-pool") {
		t.Fatalf("a placeholder must be used when there is no node list: %v %v", steps, err)
	}
	_, err = detached.Add(context.Background(), m)
	fails(t, err, waf.Rejected, "ENDPOINT_NOT_CONFIGURED")
}

func TestMembersListsEntriesPerNode(t *testing.T) {
	p := build(t, 3, nil)
	ctx := context.Background()
	if _, err := p.conn.Add(ctx, member("192.0.2.25")); err != nil {
		t.Fatalf("add: %v", err)
	}
	p.fakes[1].Restart()
	p.fakes[0].Seed(aclName, "198.51.100.0/24")
	p.fakes[2].Seed(aclName, "198.51.100.9")
	members, err := p.conn.Members(ctx)
	if err != nil || len(members) != 3 {
		t.Fatalf("unexpected member listing: %+v %v", members, err)
	}
	expected := []waf.Remote{
		{IP: netip.MustParseAddr("192.0.2.25"), RemoteRef: "n0:192.0.2.25/32", Owner: waf.OwnerUnknown},
		{IP: netip.MustParseAddr("192.0.2.25"), RemoteRef: "n2:192.0.2.25/32", Owner: waf.OwnerUnknown},
		{IP: netip.MustParseAddr("198.51.100.9"), RemoteRef: "n2:198.51.100.9/32", Owner: waf.OwnerUnknown},
	}
	for i, item := range expected {
		if members[i] != item {
			t.Fatalf("unexpected member %d: %+v", i, members[i])
		}
	}
	p.fakes[2].Close()
	_, err = p.conn.Members(ctx)
	fails(t, err, waf.Temporary, "CONNECT_FAILED")
}

func TestUnreadableEntriesAreErrorsNotAbsence(t *testing.T) {
	p := build(t, 1, nil)
	ctx := context.Background()
	p.fakes[0].Seed(aclName, "edge.example.net")
	_, err := p.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Rejected, "ACL_ENTRY_UNREADABLE")
	_, err = p.conn.Status(ctx, claimed("192.0.2.25"))
	fails(t, err, waf.Rejected, "ACL_ENTRY_UNREADABLE")
	if p.writes() != 0 {
		t.Fatalf("wrote to an unreadable list: %d", p.writes())
	}
	missing := build(t, 1, nil)
	missing.vault.values[aclRef] = []byte("/etc/haproxy/missing.acl")
	_, err = missing.conn.Add(ctx, member("192.0.2.25"))
	fails(t, err, waf.Rejected, "ACL_NOT_FOUND")
}

func TestInvalidMembersNeverReachTheSocket(t *testing.T) {
	p := build(t, 1, nil)
	ctx := context.Background()
	short := member("192.0.2.25")
	short.ActionID = "short"
	expired := member("192.0.2.25")
	expired.ExpiresAt = start
	elsewhere := member("192.0.2.25")
	elsewhere.Scope.Host = "other.example.com"
	for name, m := range map[string]waf.Member{"loopback": member("127.0.0.1"), "multicast": member("224.0.0.1"), "short id": short, "expired": expired} {
		if _, err := p.conn.Add(ctx, m); waf.KindOf(err) != waf.Rejected || waf.CodeOf(err) != "MEMBER_INVALID" {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := p.conn.Add(ctx, elsewhere)
	fails(t, err, waf.Rejected, "SCOPE_MISMATCH")
	late := member("192.0.2.25")
	late.RequestedAt, late.ExpiresAt = start.Add(-20*time.Minute), start.Add(-10*time.Minute)
	_, err = p.conn.Add(ctx, late)
	fails(t, err, waf.Rejected, "MEMBER_EXPIRED")
	if p.lines() != 0 || p.vault.count() != 0 {
		t.Fatalf("invalid membership reached the socket or the vault: %d %d", p.lines(), p.vault.count())
	}
	mapped := member("192.0.2.25")
	mapped.IP = netip.MustParseAddr("::ffff:192.0.2.25")
	added, err := p.conn.Add(ctx, mapped)
	want(t, added, err, waf.Present, waf.OwnerOurs, waf.EvidenceMembership)
	if entries := p.fakes[0].Entries(aclName); len(entries) != 1 || entries[0] != "192.0.2.25" || added.RemoteRef != "192.0.2.25/32" {
		t.Fatalf("mapped address must be reduced to IPv4 form: %v", entries)
	}
}

func TestDocumentationNeverCountsUnlicensedOrLocalRunsAsLive(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "providers", "haproxy.md"))
	if err != nil {
		t.Fatalf("provider document could not be read: %v", err)
	}
	statuses := 0
	for _, text := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(text, "Status:") {
			continue
		}
		statuses++
		if text != "Status: local contract passed" {
			t.Fatalf("status line cannot claim live verification: %q", text)
		}
	}
	if statuses != 1 {
		t.Fatalf("the document must have a single status line: %d", statuses)
	}
	if !strings.Contains(string(raw), "An unlicensed product cannot be considered live-tested") {
		t.Fatal("the document must say that an unlicensed product cannot be considered live-tested")
	}
}
