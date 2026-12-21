package haproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"wafcore/internal/waf"
)

const (
	provider    = "haproxy"
	callTimeout = 10 * time.Second
	readLimit   = 1 << 20
	maxNodes    = 16
	maxCommands = 4
	maxID       = 999999
	mismatch    = "NODE_MISMATCH"
	placeholder = "#<acl-id>"
)

var (
	poolShape     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	frontendShape = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	ownerShape    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:/._-]{0,95}$`)
	actionShape   = regexp.MustCompile(`^[A-Za-z0-9_.:-]{12,80}$`)
	nameShape     = regexp.MustCompile(`^(virt@)?[A-Za-z0-9/_.-]{1,255}$`)
	socketShape   = regexp.MustCompile(`^/[A-Za-z0-9/_.@+-]{1,100}$`)
	hostShape     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	partShape     = regexp.MustCompile(`^(show acl|show cli level|show acl #[0-9]{1,6}|(add|del) acl #[0-9]{1,6} [0-9a-f:.]{2,45})$`)
	entryShape    = regexp.MustCompile(`^0x[0-9a-f]{1,16} (\S+)$`)
	errRenumbered = errors.New("the ACL ID changed on the node")
	required      = []string{"node_pool", "socket_ref", "acl_ref", "frontend_id"}
)

type command struct {
	verb string
	id   int
	addr netip.Addr
}

type node struct {
	network string
	address string
	label   string
}

type binding struct {
	name string
	id   int
}

type view struct {
	exact int
	wider bool
}

type state struct {
	read bool
	view view
	err  error
}

type connector struct {
	cfg       waf.Config
	deps      waf.Deps
	pool      string
	frontend  string
	socketRef string
	aclRef    string
	nodes     []node
	dialer    net.Dialer
	mu        sync.Mutex
	bindings  map[int]binding
}

func init() {
	waf.Register(provider, New)
}

func parseNodes(raw string) ([]node, error) {
	if raw == "" {
		return nil, nil
	}
	if strings.ContainsAny(raw, " \t\r\n\x00;") {
		return nil, errors.New("node addresses cannot contain spaces, line breaks or semicolons")
	}
	items := strings.Split(raw, ",")
	if len(items) > maxNodes {
		return nil, errors.New("too many nodes")
	}
	seen := map[string]bool{}
	out := make([]node, 0, len(items))
	for _, item := range items {
		kind, rest, _ := strings.Cut(item, ":")
		switch kind {
		case "unix":
			if !socketShape.MatchString(rest) {
				return nil, errors.New("unix socket path must be absolute and bare")
			}
		case "tcp":
			host, port, err := net.SplitHostPort(rest)
			number, bad := strconv.Atoi(port)
			if err != nil || bad != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
				return nil, errors.New("tcp node address must be in host:port format")
			}
			if _, literal := netip.ParseAddr(host); literal != nil && !hostShape.MatchString(host) {
				return nil, errors.New("tcp node name is invalid")
			}
		default:
			return nil, errors.New("node address must start with unix: or tcp:")
		}
		if seen[item] {
			return nil, errors.New("node address is repeated")
		}
		seen[item] = true
		out = append(out, node{network: kind, address: rest, label: item})
	}
	return out, nil
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if cfg.Provider != provider {
		return nil, errors.New("the connection does not belong to the HAProxy provider")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("the connector requires a vault and a clock")
	}
	if !ownerShape.MatchString(deps.Owner) {
		return nil, errors.New("owner marker is invalid")
	}
	if len(cfg.Settings) != len(required) {
		return nil, errors.New("connection settings must be exactly node_pool, socket_ref, acl_ref and frontend_id")
	}
	for _, key := range required {
		if _, ok := cfg.Settings[key]; !ok {
			return nil, fmt.Errorf("missing connection setting: %s", key)
		}
	}
	c := &connector{
		cfg: cfg, deps: deps, pool: cfg.Settings["node_pool"], frontend: cfg.Settings["frontend_id"],
		socketRef: cfg.Settings["socket_ref"], aclRef: cfg.Settings["acl_ref"], bindings: map[int]binding{},
	}
	switch {
	case !poolShape.MatchString(c.pool):
		return nil, errors.New("node_pool is invalid")
	case !frontendShape.MatchString(c.frontend):
		return nil, errors.New("frontend_id is invalid")
	case !waf.SecretRef(c.socketRef) || !waf.SecretRef(c.aclRef):
		return nil, errors.New("socket_ref and acl_ref can only be agent vault references")
	}
	nodes, err := parseNodes(deps.Endpoint)
	if err != nil {
		return nil, err
	}
	c.nodes = nodes
	return c, nil
}

func (c *connector) Provider() string { return provider }

func (c *connector) Account() string { return provider + ":" + c.pool }

func (c *connector) Capabilities() waf.Capabilities {
	return waf.Capabilities{
		ReadMembership: true, Block: true, Remove: true, LocalExpiry: true, RouteScope: false, IPv4: true, IPv6: true,
		Limits: []waf.Limit{
			{Code: "SCOPE_NOT_VERIFIABLE", Detail: c.frontend + ": the frontend's deny rule cannot be read through the Runtime API; the scope cannot be proven."},
			{Code: "RUNTIME_MEMORY_ONLY", Detail: "Runtime API entries are kept only in memory; they are lost when the node restarts and must be re-added by reconciliation."},
			{Code: "OWNERSHIP_BY_CLAIM", Detail: "ACL entries have no metadata; an entry counts as ours only if this product recorded adding it and it is unique on the node."},
			{Code: "SOCKET_NOT_AUTHENTICATED", Detail: "The Runtime API offers no password authentication; access must be protected by socket file permissions or network restriction."},
		},
		Permissions: []string{"runtime:show acl", "runtime:add acl", "runtime:del acl"},
	}
}

func first(current, next error) error {
	if current != nil {
		return current
	}
	return next
}

func usable(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == ""
}

func line(commands ...command) (string, error) {
	if len(commands) == 0 || len(commands) > maxCommands {
		return "", waf.Fail(waf.Rejected, "COMMAND_INVALID")
	}
	parts := make([]string, 0, len(commands))
	for _, item := range commands {
		var text string
		switch {
		case item.verb == "list":
			text = "show acl"
		case item.verb == "level":
			text = "show cli level"
		case item.id < 0 || item.id > maxID:
			return "", waf.Fail(waf.Rejected, "COMMAND_INVALID")
		case item.verb == "show":
			text = "show acl #" + strconv.Itoa(item.id)
		case (item.verb == "add" || item.verb == "del") && usable(item.addr):
			text = item.verb + " acl #" + strconv.Itoa(item.id) + " " + item.addr.Unmap().String()
		default:
			return "", waf.Fail(waf.Rejected, "COMMAND_INVALID")
		}
		if !partShape.MatchString(text) {
			return "", waf.Fail(waf.Rejected, "COMMAND_INVALID")
		}
		parts = append(parts, text)
	}
	return strings.Join(parts, ";") + "\n", nil
}

func refusal(block []string) error {
	text := strings.Join(block, " ")
	switch {
	case strings.Contains(text, "Permission denied"):
		return waf.Fail(waf.Auth, "PERMISSION_DENIED")
	case strings.Contains(text, "Unknown ACL identifier"):
		return waf.Fail(waf.Temporary, "ACL_ID_CHANGED")
	}
	return waf.Fail(waf.Rejected, "COMMAND_REJECTED")
}

func (c *connector) exchange(ctx context.Context, target node, commands ...command) ([][]string, error) {
	text, err := line(commands...)
	if err != nil {
		return nil, err
	}
	lost := waf.Fail(waf.Temporary, "READ_INTERRUPTED")
	for _, item := range commands {
		if item.verb == "add" || item.verb == "del" {
			lost = waf.Fail(waf.Unknown, "RESPONSE_LOST")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, target.network, target.address)
	if err != nil {
		return nil, waf.Fail(waf.Temporary, "CONNECT_FAILED")
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	if _, err := io.WriteString(conn, text); err != nil {
		return nil, lost
	}
	reader := bufio.NewReader(io.LimitReader(conn, readLimit+1))
	blocks := make([][]string, 0, len(commands))
	current, total := []string{}, 0
	for len(blocks) < len(commands) {
		raw, err := reader.ReadString('\n')
		if total += len(raw); total > readLimit {
			return nil, waf.Fail(waf.Rejected, "RESPONSE_TOO_LARGE")
		}
		if err != nil {
			return nil, lost
		}
		if raw == "\n" {
			blocks = append(blocks, current)
			current = []string{}
			continue
		}
		current = append(current, strings.TrimSuffix(raw, "\n"))
	}
	return blocks, nil
}

func listing(block []string) (map[int]string, error) {
	out := map[int]string{}
	for _, text := range block {
		if strings.HasPrefix(text, "#") {
			continue
		}
		number, rest, ok := strings.Cut(text, " ")
		id, err := strconv.Atoi(number)
		if !ok || err != nil || id < 0 || id > maxID || strconv.Itoa(id) != number || !strings.HasPrefix(rest, "(") {
			if strings.Contains(text, "Permission denied") {
				return nil, waf.Fail(waf.Auth, "PERMISSION_DENIED")
			}
			return nil, waf.Fail(waf.Temporary, "MALFORMED_RESPONSE")
		}
		out[id] = rest
	}
	return out, nil
}

func find(block []string, name string) (int, error) {
	lines, err := listing(block)
	if err != nil {
		return 0, err
	}
	found, matches := 0, 0
	for id, rest := range lines {
		if rest == "("+name+")" || strings.HasPrefix(rest, "("+name+") ") {
			found = id
			matches++
		}
	}
	switch matches {
	case 0:
		return 0, waf.Fail(waf.Rejected, "ACL_NOT_FOUND")
	case 1:
		return found, nil
	}
	return 0, waf.Fail(waf.Rejected, "ACL_AMBIGUOUS")
}

func signature(block []string, id int) string {
	lines, err := listing(block)
	if err != nil {
		return ""
	}
	text, _, _ := strings.Cut(lines[id], ". curr_ver=")
	return text
}

func parsePattern(text string) (netip.Prefix, bool) {
	if addr, err := netip.ParseAddr(text); err == nil {
		if addr.Zone() != "" {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix.Masked(), true
	}
	base, mask, ok := strings.Cut(text, "/")
	addr, err := netip.ParseAddr(base)
	dotted, bad := netip.ParseAddr(mask)
	if !ok || err != nil || bad != nil || !addr.Is4() || !dotted.Is4() {
		return netip.Prefix{}, false
	}
	bits, open := 0, false
	for _, octet := range dotted.As4() {
		for shift := 7; shift >= 0; shift-- {
			set := octet>>shift&1 == 1
			if set && open {
				return netip.Prefix{}, false
			}
			if set {
				bits++
			} else {
				open = true
			}
		}
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

func patterns(block []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(block))
	for _, text := range block {
		match := entryShape.FindStringSubmatch(text)
		if match == nil {
			return nil, refusal(block)
		}
		prefix, ok := parsePattern(match[1])
		if !ok {
			return nil, waf.Fail(waf.Rejected, "ACL_ENTRY_UNREADABLE")
		}
		out = append(out, prefix)
	}
	return out, nil
}

func literal(block []string, text string) int {
	total := 0
	for _, item := range block {
		if match := entryShape.FindStringSubmatch(item); match != nil && match[1] == text {
			total++
		}
	}
	return total
}

func look(entries []netip.Prefix, ip netip.Addr) view {
	var out view
	for _, prefix := range entries {
		switch {
		case !prefix.Contains(ip):
		case prefix.IsSingleIP():
			out.exact++
		default:
			out.wider = true
		}
	}
	return out
}

func (c *connector) bound(index int, name string) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	current, ok := c.bindings[index]
	return current.id, ok && current.name == name
}

func (c *connector) bind(index int, name string, id int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bindings[index] = binding{name: name, id: id}
}

func (c *connector) unbind(index int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.bindings, index)
}

func (c *connector) read(ctx context.Context, index int, name string) ([]netip.Prefix, error) {
	target := c.nodes[index]
	for range 2 {
		id, ok := c.bound(index, name)
		if !ok {
			blocks, err := c.exchange(ctx, target, command{verb: "list"})
			if err != nil {
				return nil, err
			}
			if id, err = find(blocks[0], name); err != nil {
				return nil, err
			}
			c.bind(index, name, id)
		}
		blocks, err := c.exchange(ctx, target, command{verb: "list"}, command{verb: "show", id: id})
		if err != nil {
			return nil, err
		}
		current, err := find(blocks[0], name)
		if err != nil {
			c.unbind(index)
			return nil, err
		}
		if current != id {
			c.bind(index, name, current)
			continue
		}
		return patterns(blocks[1])
	}
	return nil, waf.Fail(waf.Temporary, "ACL_ID_CHANGED")
}

func (c *connector) undo(ctx context.Context, target node, id int, verb string, ip netip.Addr, blocks [][]string) error {
	if len(blocks[1]) != 0 {
		return nil
	}
	reverse := "add"
	if verb == "add" {
		if literal(blocks[2], ip.String()) != 1 {
			return nil
		}
		reverse = "del"
	}
	undone, err := c.exchange(ctx, target, command{verb: "list"}, command{verb: reverse, id: id, addr: ip}, command{verb: "show", id: id})
	if err != nil || len(undone[1]) != 0 || signature(undone[0], id) != signature(blocks[0], id) {
		return waf.Fail(waf.Unknown, "ACL_ID_CHANGED")
	}
	return nil
}

func (c *connector) mutate(ctx context.Context, index int, name, verb string, ip netip.Addr) ([]netip.Prefix, error) {
	id, ok := c.bound(index, name)
	if !ok {
		return nil, errRenumbered
	}
	target := c.nodes[index]
	blocks, err := c.exchange(ctx, target, command{verb: "list"}, command{verb: verb, id: id, addr: ip}, command{verb: "show", id: id})
	if err != nil {
		return nil, err
	}
	current, missing := find(blocks[0], name)
	if missing == nil && current == id {
		if len(blocks[1]) != 0 && (verb != "del" || blocks[1][0] != "Key not found.") {
			return nil, refusal(blocks[1])
		}
		return patterns(blocks[2])
	}
	if missing != nil {
		c.unbind(index)
	} else {
		c.bind(index, name, current)
	}
	if err := c.undo(ctx, target, id, verb, ip, blocks); err != nil {
		return nil, err
	}
	return nil, first(missing, errRenumbered)
}

func (c *connector) apply(ctx context.Context, index int, name, verb string, ip netip.Addr) (view, error) {
	for range 2 {
		after, err := c.mutate(ctx, index, name, verb, ip)
		if err == nil {
			return look(after, ip), nil
		}
		if !errors.Is(err, errRenumbered) {
			return view{}, err
		}
		entries, err := c.read(ctx, index, name)
		if err != nil {
			return view{}, err
		}
		if now := look(entries, ip); (verb == "add" && now.exact != 0) || (verb == "del" && now.exact != 1) {
			return now, nil
		}
	}
	return view{}, waf.Fail(waf.Temporary, "ACL_ID_CHANGED")
}

func (c *connector) settle(ctx context.Context, index int, name, verb string, ip netip.Addr, expected int) (view, error) {
	after, err := c.apply(ctx, index, name, verb, ip)
	if waf.KindOf(err) != waf.Unknown {
		return after, err
	}
	entries, again := c.read(ctx, index, name)
	if again != nil {
		return view{}, err
	}
	if after = look(entries, ip); after.exact != expected {
		return after, err
	}
	return after, nil
}

func (c *connector) acl(ctx context.Context) (string, error) {
	var raw []byte
	for _, ref := range []string{c.socketRef, c.aclRef} {
		value, err := c.deps.Secrets.Resolve(ctx, ref)
		if err != nil {
			var failure *waf.Error
			if errors.As(err, &failure) {
				return "", failure
			}
			return "", waf.Fail(waf.Auth, "SECRET_UNAVAILABLE")
		}
		raw = value
	}
	name := strings.TrimSpace(string(raw))
	if !nameShape.MatchString(name) {
		return "", waf.Fail(waf.Rejected, "ACL_REF_INVALID")
	}
	return name, nil
}

func (c *connector) admit(member waf.Member, adding bool) (netip.Addr, error) {
	ip := member.IP
	if !usable(ip) {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if !adding {
		return ip, nil
	}
	if member.Validate() != nil || !actionShape.MatchString(member.ActionID) {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.cfg.Scope {
		return netip.Addr{}, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	if !member.ExpiresAt.After(c.deps.Now()) {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_EXPIRED")
	}
	return ip, nil
}

func (c *connector) begin(ctx context.Context, member waf.Member, adding bool) (netip.Addr, string, error) {
	ip, err := c.admit(member, adding)
	if err != nil {
		return netip.Addr{}, "", err
	}
	if len(c.nodes) == 0 {
		return netip.Addr{}, "", waf.Fail(waf.Rejected, "ENDPOINT_NOT_CONFIGURED")
	}
	name, err := c.acl(ctx)
	return ip, name, err
}

func (c *connector) survey(ctx context.Context, name string, ip netip.Addr) []state {
	states := make([]state, len(c.nodes))
	for i := range c.nodes {
		entries, err := c.read(ctx, i, name)
		if err != nil {
			states[i].err = err
			continue
		}
		states[i].read, states[i].view = true, look(entries, ip)
	}
	return states
}

type totals struct {
	having  int
	lacking int
	unread  int
	crowded int
	wider   int
	failure error
}

func tally(states []state) totals {
	var out totals
	for _, item := range states {
		out.failure = first(out.failure, item.err)
		switch {
		case !item.read:
			out.unread++
			continue
		case item.view.exact == 0:
			out.lacking++
		case item.view.exact == 1:
			out.having++
		default:
			out.crowded++
		}
		if item.view.wider {
			out.wider++
		}
	}
	return out
}

func owned(member waf.Member, ip netip.Addr) bool {
	return member.Claimed && (member.RemoteRef == "" || member.RemoteRef == waf.Prefix(ip))
}

func (c *connector) report(presence waf.Presence, owner waf.Owner, ip netip.Addr, evidence, operation string) waf.Status {
	status := waf.Status{Presence: presence, Owner: owner, Evidence: evidence, Operation: operation, CheckedAt: c.deps.Now()}
	if owner == waf.OwnerOurs && evidence != waf.EvidenceRemoval {
		status.RemoteRef = waf.Prefix(ip)
	}
	return status
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, name, err := c.begin(ctx, member, true)
	if err != nil {
		return waf.Status{}, err
	}
	states := c.survey(ctx, name, ip)
	sum := tally(states)
	if sum.crowded > 0 || sum.wider > 0 || (sum.having > 0 && !owned(member, ip)) {
		return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
	}
	if sum.unread == len(states) {
		return waf.Status{}, sum.failure
	}
	for i := range states {
		if !states[i].read || states[i].view.exact != 0 {
			continue
		}
		after, err := c.settle(ctx, i, name, "add", ip, 1)
		if err != nil {
			states[i].err = err
			continue
		}
		states[i].view = after
	}
	sum = tally(states)
	switch held := sum.having + sum.crowded; {
	case held == len(states):
		return c.report(waf.Present, waf.OwnerOurs, ip, waf.EvidenceMembership, ""), nil
	case held > 0:
		return c.report(waf.Pending, waf.OwnerOurs, ip, waf.EvidenceAccepted, mismatch), nil
	}
	return waf.Status{}, first(sum.failure, waf.Fail(waf.Temporary, "WRITE_NOT_VISIBLE"))
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, name, err := c.begin(ctx, member, false)
	if err != nil {
		return waf.Status{}, err
	}
	sum := tally(c.survey(ctx, name, ip))
	owner := waf.OwnerUnknown
	if owned(member, ip) {
		owner = waf.OwnerOurs
	}
	switch {
	case sum.crowded > 0 || sum.wider > 0:
		return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
	case sum.having == 0 && sum.unread > 0:
		return waf.Status{}, sum.failure
	case sum.having == 0:
		return c.report(waf.Absent, waf.OwnerUnknown, ip, waf.EvidenceMembership, ""), nil
	case sum.lacking > 0:
		return c.report(waf.Absent, owner, ip, waf.EvidenceMembership, mismatch), nil
	case sum.unread > 0:
		return waf.Status{}, sum.failure
	}
	return c.report(waf.Present, owner, ip, waf.EvidenceMembership, ""), nil
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, name, err := c.begin(ctx, member, false)
	if err != nil {
		return waf.Status{}, err
	}
	states := c.survey(ctx, name, ip)
	sum := tally(states)
	if sum.unread == len(states) {
		return waf.Status{}, sum.failure
	}
	if !owned(member, ip) {
		switch {
		case sum.having > 0 || sum.crowded > 0 || sum.wider > 0:
			return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
		case sum.unread > 0:
			return waf.Status{}, sum.failure
		}
		return c.report(waf.Absent, waf.OwnerUnknown, ip, waf.EvidenceRemoval, ""), nil
	}
	removed := 0
	var problem error
	for i := range states {
		if !states[i].read {
			problem = first(problem, states[i].err)
			continue
		}
		if states[i].view.exact != 1 {
			continue
		}
		after, err := c.settle(ctx, i, name, "del", ip, 0)
		if err != nil {
			problem = first(problem, err)
			continue
		}
		if states[i].view = after; after.exact != 0 {
			problem = first(problem, waf.Fail(waf.Temporary, "REMOVAL_NOT_VISIBLE"))
			continue
		}
		removed++
	}
	if problem != nil {
		return waf.Status{}, problem
	}
	sum = tally(states)
	switch {
	case sum.crowded > 0 || sum.having > 0:
		return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
	case removed > 0:
		return c.report(waf.Absent, waf.OwnerOurs, ip, waf.EvidenceRemoval, ""), nil
	case sum.wider > 0:
		return c.report(waf.Present, waf.OwnerForeign, ip, waf.EvidenceMembership, ""), nil
	}
	return c.report(waf.Absent, waf.OwnerUnknown, ip, waf.EvidenceRemoval, ""), nil
}

func (c *connector) Members(ctx context.Context) ([]waf.Remote, error) {
	if len(c.nodes) == 0 {
		return nil, waf.Fail(waf.Rejected, "ENDPOINT_NOT_CONFIGURED")
	}
	name, err := c.acl(ctx)
	if err != nil {
		return nil, err
	}
	out := []waf.Remote{}
	for i := range c.nodes {
		entries, err := c.read(ctx, i, name)
		if err != nil {
			return nil, err
		}
		seen := map[netip.Addr]bool{}
		for _, prefix := range entries {
			if !prefix.IsSingleIP() || seen[prefix.Addr()] {
				continue
			}
			seen[prefix.Addr()] = true
			out = append(out, waf.Remote{IP: prefix.Addr(), RemoteRef: "n" + strconv.Itoa(i) + ":" + prefix.String(), Owner: waf.OwnerUnknown})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return out[i].IP.Less(out[j].IP)
		}
		return out[i].RemoteRef < out[j].RemoteRef
	})
	return out, nil
}

func (c *connector) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	report := waf.Report{Granted: []string{}, Missing: []string{}, ScopeIssues: []waf.Limit{}, Capabilities: c.Capabilities(), CheckedAt: c.deps.Now()}
	noted := map[string]bool{}
	note := func(code, detail string) {
		if !noted[code] {
			noted[code] = true
			report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: code, Detail: detail})
		}
	}
	finish := func() (waf.Report, error) {
		if scope != c.cfg.Scope {
			note("SCOPE_MISMATCH", "The probed scope is not the same as this connection's scope.")
		}
		note("SCOPE_NOT_VERIFIABLE", c.frontend+": the frontend's deny rule cannot be read through the Runtime API; the scope cannot be proven.")
		return report, nil
	}
	if len(c.nodes) == 0 {
		note("ENDPOINT_NOT_CONFIGURED", "Node addresses are not defined in the worker's local configuration.")
		return finish()
	}
	name, err := c.acl(ctx)
	if err != nil {
		note(waf.CodeOf(err), "The socket or ACL reference in the vault could not be resolved.")
		return finish()
	}
	report.Reachable, report.Authorized = true, true
	readable, admin, low := true, true, false
	for i, target := range c.nodes {
		if _, err := c.read(ctx, i, name); err != nil {
			readable = false
			switch code := waf.CodeOf(err); {
			case code == "CONNECT_FAILED" || code == "READ_INTERRUPTED":
				report.Reachable = false
				note("NODE_UNREACHABLE", "At least one node could not be reached; the whole pool could not be verified.")
			case waf.KindOf(err) == waf.Auth:
				report.Authorized = false
				note("PERMISSION_DENIED", "The socket level does not permit reading ACLs.")
			case code == "ACL_NOT_FOUND" || code == "ACL_AMBIGUOUS":
				note(code, "The ACL is not unique and defined on at least one node.")
			case code == "ACL_ENTRY_UNREADABLE":
				note(code, "The ACL contains an entry that is not an address; membership cannot be proven.")
			default:
				note("NODE_CHECK_FAILED", "At least one node check could not be completed.")
			}
			continue
		}
		level := ""
		if blocks, err := c.exchange(ctx, target, command{verb: "level"}); err == nil && len(blocks[0]) == 1 {
			level = blocks[0][0]
		}
		admin = admin && level == "admin"
		low = low || level == "user"
	}
	if readable {
		report.Granted = append(report.Granted, "runtime:show acl")
	}
	if readable && admin {
		report.Granted = append(report.Granted, "runtime:add acl", "runtime:del acl")
	}
	if low {
		report.Missing = append(report.Missing, "runtime:add acl", "runtime:del acl")
	}
	return finish()
}

func (c *connector) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	if operation != waf.OpAdd && operation != waf.OpStatus && operation != waf.OpRemove {
		return nil, waf.Fail(waf.Rejected, "OPERATION_UNKNOWN")
	}
	ip, err := c.admit(member, operation == waf.OpAdd)
	if err != nil {
		return nil, err
	}
	labels, tail := make([]string, 0, len(c.nodes)), ""
	for _, target := range c.nodes {
		labels = append(labels, target.label)
	}
	if len(labels) == 0 {
		labels, tail = []string{"unix:/" + c.pool + ".invalid"}, " Node addresses come from the worker's local configuration; the steps are repeated for every node."
	}
	guarded := "show acl;show acl " + placeholder
	var steps []waf.Step
	for _, label := range labels {
		steps = append(steps,
			waf.Step{Operation: operation, Method: "RUNTIME", URL: label, Body: "show acl", Note: "The ACL ID is found from this listing; the ACL name and the socket secret in the vault are not sent to the socket." + tail},
			waf.Step{Operation: operation, Method: "RUNTIME", URL: label, Body: guarded, Note: "The ID is verified against the listing on the same connection and membership is read." + tail})
		switch operation {
		case waf.OpAdd:
			steps = append(steps, waf.Step{Operation: operation, Method: "RUNTIME", URL: label, Body: "show acl;add acl " + placeholder + " " + ip.String() + ";" + "show acl " + placeholder, Note: "Sent only if the address is not on this node; if a customer entry exists nothing is written to any node." + tail})
		case waf.OpRemove:
			steps = append(steps, waf.Step{Operation: operation, Method: "RUNTIME", URL: label, Body: "show acl;del acl " + placeholder + " " + ip.String() + ";" + "show acl " + placeholder, Note: "Only an entry added by this product and unique on the node is deleted; the list is never emptied." + tail})
		}
	}
	return steps, nil
}
