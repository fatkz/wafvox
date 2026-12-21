package tasktest

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

	"wafcore/internal/waf"
)

const Owner = "wafvox:trial/test"

type Entry struct {
	Prefix    netip.Prefix
	Ref       string
	Marker    string
	Operation string
	Mine      bool
	Staged    bool
	Leaving   bool
	settling  int
	fading    int
}

func (e Entry) Ours() bool {
	return e.Mine
}

type Gate struct {
	reached chan struct{}
	release chan struct{}
	once    sync.Once
	open    sync.Once
}

func NewGate() *Gate {
	return &Gate{reached: make(chan struct{}), release: make(chan struct{})}
}

func (g *Gate) Reached() <-chan struct{} {
	return g.reached
}

func (g *Gate) Open() {
	g.open.Do(func() { close(g.release) })
}

func (g *Gate) hold() {
	if g == nil {
		return
	}
	g.once.Do(func() { close(g.reached) })
	<-g.release
}

type Fault struct {
	Err     error
	Reply   *waf.Status
	Applied bool
	Pending int
	Staged  bool
	Gate    *Gate
}

type Call struct {
	Connector string
	Lane      string
	Operation string
	IP        string
	ActionID  string
	OpID      string
	Ref       string
	Pending   string
	Claimed   bool
	Version   int
}

type World struct {
	mu         sync.Mutex
	now        func() time.Time
	connectors map[string]*Connector
	calls      []Call
	flight     map[string]int
	overlaps   int
	duplicates int
	previews   int
	serial     int
}

func NewWorld(now func() time.Time) *World {
	return &World{now: now, connectors: map[string]*Connector{}, flight: map[string]int{}}
}

type Connector struct {
	world      *World
	id         string
	provider   string
	account    string
	entries    []Entry
	scripts    map[string][]Fault
	broken     map[string]error
	denied     bool
	listing    bool
	markerless bool
	notify     bool
	notices    map[string]bool
	writes     int
	removes    int
}

func (w *World) Connector(id, provider, account string) *Connector {
	w.mu.Lock()
	defer w.mu.Unlock()
	if found := w.connectors[id]; found != nil {
		return found
	}
	c := &Connector{world: w, id: id, provider: provider, account: account, scripts: map[string][]Fault{}, broken: map[string]error{}, listing: true}
	w.connectors[id] = c
	return c
}

func (w *World) Resolve(_ context.Context, _, _, connectorID string, version int) (waf.Connector, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	found := w.connectors[connectorID]
	if found == nil {
		return nil, fmt.Errorf("connector is not defined: %s", connectorID)
	}
	return &bound{Connector: found, version: version}, nil
}

func (w *World) Calls() []Call {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]Call(nil), w.calls...)
}

func (w *World) Count(connector, operation string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, call := range w.calls {
		if (connector == "" || call.Connector == connector) && (operation == "" || call.Operation == operation) {
			n++
		}
	}
	return n
}

func (w *World) Overlaps() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.overlaps
}

func (w *World) Duplicates() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.duplicates
}

func (w *World) Previews() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.previews
}

func (c *Connector) ID() string {
	return c.id
}

func (c *Connector) Kind() string {
	return c.provider
}

func (c *Connector) Lane() string {
	return c.account
}

func (c *Connector) Script(operation string, faults ...Fault) {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	c.scripts[operation] = append(c.scripts[operation], faults...)
}

func (c *Connector) Break(operation string, err error) {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	if err == nil {
		delete(c.broken, operation)
		return
	}
	c.broken[operation] = err
}

func (c *Connector) Calm() {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	c.scripts = map[string][]Fault{}
	c.broken = map[string]error{}
	c.denied = false
}

func (c *Connector) Deny(on bool) {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	c.denied = on
}

func (c *Connector) Listing(on bool) {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	c.listing = on
}

func (c *Connector) Markerless(on bool) {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	c.markerless = on
}

func (c *Connector) NotifyOnly(on bool) {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	c.notify = on
	c.notices = map[string]bool{}
}

func (c *Connector) Notified(ip string) bool {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	return c.notices[netip.MustParseAddr(ip).Unmap().String()]
}

func (b *bound) notice(operation string, member waf.Member) (waf.Status, bool) {
	w := b.world
	w.mu.Lock()
	defer w.mu.Unlock()
	if !b.notify {
		return waf.Status{}, false
	}
	key := member.IP.Unmap().String()
	switch operation {
	case waf.OpAdd:
		b.notices[key] = true
		b.writes++
	case waf.OpRemove:
		delete(b.notices, key)
		b.removes++
	}
	if b.notices[key] {
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted}, true
	}
	return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceAccepted}, true
}

func (c *Connector) Seed(prefix string) {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	c.world.serial++
	entry := Entry{Prefix: netip.MustParsePrefix(prefix), Ref: fmt.Sprintf("customer-%d", c.world.serial)}
	if !c.markerless {
		entry.Marker = "customer record"
	}
	c.entries = append(c.entries, entry)
}

func (c *Connector) Orphan(ip, actionID string) string {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	c.world.serial++
	ref := fmt.Sprintf("record-%d", c.world.serial)
	c.entries = append(c.entries, Entry{Prefix: single(netip.MustParseAddr(ip)), Ref: ref, Marker: Owner + " " + actionID, Mine: true})
	return ref
}

func (c *Connector) Usurp(ip string) {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	want := single(netip.MustParseAddr(ip))
	for i := range c.entries {
		if c.entries[i].Prefix == want {
			c.entries[i].Marker, c.entries[i].Mine = "customer took over", false
		}
	}
}

func (c *Connector) Drop(ip string) {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	want := single(netip.MustParseAddr(ip))
	kept := c.entries[:0]
	for _, entry := range c.entries {
		if entry.Prefix != want || !entry.Mine {
			kept = append(kept, entry)
		}
	}
	c.entries = kept
}

func (c *Connector) Restart() {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	kept := c.entries[:0]
	for _, entry := range c.entries {
		if !entry.Mine {
			kept = append(kept, entry)
		}
	}
	c.entries = kept
}

func (c *Connector) Entries() []Entry {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	return append([]Entry(nil), c.entries...)
}

func (c *Connector) Count(ip string) int {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	want := single(netip.MustParseAddr(ip))
	n := 0
	for _, entry := range c.entries {
		if entry.Prefix == want {
			n++
		}
	}
	return n
}

func (c *Connector) Ours() int {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	n := 0
	for _, entry := range c.entries {
		if entry.Mine {
			n++
		}
	}
	return n
}

func (c *Connector) Writes() int {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	return c.writes
}

func (c *Connector) Removes() int {
	c.world.mu.Lock()
	defer c.world.mu.Unlock()
	return c.removes
}

func single(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen())
}

type bound struct {
	*Connector
	version int
}

func (b *bound) Provider() string {
	return b.provider
}

func (b *bound) Account() string {
	return b.account
}

func (b *bound) Capabilities() waf.Capabilities {
	b.world.mu.Lock()
	notify := b.notify
	b.world.mu.Unlock()
	return waf.Capabilities{NotifyOnly: notify, ReadMembership: !notify, Block: !notify, Remove: !notify, LocalExpiry: true, RouteScope: true, IPv4: true, IPv6: true, Limits: []waf.Limit{}, Permissions: []string{"list:read", "list:write"}}
}

func (b *bound) Test(_ context.Context, _ waf.Scope) (waf.Report, error) {
	return waf.Report{Reachable: true, Authorized: true, Granted: []string{"list:read", "list:write"}, Missing: []string{}, ScopeOK: true, ScopeIssues: []waf.Limit{}, Capabilities: b.Capabilities(), CheckedAt: b.world.now()}, nil
}

func (b *bound) enter(operation string, member waf.Member) (Fault, error) {
	w := b.world
	w.mu.Lock()
	defer w.mu.Unlock()
	ip := ""
	if member.IP.IsValid() {
		ip = member.IP.Unmap().String()
	}
	w.calls = append(w.calls, Call{
		Connector: b.id, Lane: b.account, Operation: operation, IP: ip, ActionID: member.ActionID, OpID: member.OperationID,
		Ref: member.RemoteRef, Pending: member.Pending, Claimed: member.Claimed, Version: b.version,
	})
	w.flight[b.account]++
	if w.flight[b.account] > 1 {
		w.overlaps++
	}
	if b.denied {
		return Fault{}, waf.Fail(waf.Auth, "AUTH_REJECTED")
	}
	if err := b.broken[operation]; err != nil {
		return Fault{}, err
	}
	var fault Fault
	if queue := b.scripts[operation]; len(queue) > 0 {
		fault = queue[0]
		b.scripts[operation] = queue[1:]
	}
	if fault.Err != nil && waf.KindOf(fault.Err) != waf.Unknown {
		return fault, fault.Err
	}
	return fault, nil
}

func (b *bound) leave() {
	w := b.world
	w.mu.Lock()
	w.flight[b.account]--
	w.mu.Unlock()
}

func (b *bound) proof(entry Entry, member waf.Member) waf.Owner {
	if entry.Prefix != single(member.IP) {
		return waf.OwnerForeign
	}
	if b.markerless {
		if member.Claimed && (member.RemoteRef == "" || member.RemoteRef == entry.Ref) {
			return waf.OwnerOurs
		}
		return waf.OwnerUnknown
	}
	if strings.HasPrefix(entry.Marker, Owner+" ") {
		return waf.OwnerOurs
	}
	return waf.OwnerForeign
}

func (b *bound) find(member waf.Member) (int, waf.Owner) {
	found, owner := -1, waf.OwnerUnknown
	for i, entry := range b.entries {
		if !entry.Prefix.Contains(member.IP.Unmap()) {
			continue
		}
		proof := b.proof(entry, member)
		if proof == waf.OwnerOurs {
			return i, proof
		}
		if found < 0 || (entry.Prefix == single(member.IP) && b.entries[found].Prefix != entry.Prefix) {
			found, owner = i, proof
		}
	}
	return found, owner
}

func (b *bound) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	fault, err := b.enter(waf.OpAdd, member)
	defer b.leave()
	if err != nil {
		fault.Gate.hold()
		return waf.Status{}, err
	}
	if fault.Reply != nil && !fault.Applied {
		fault.Gate.hold()
		return *fault.Reply, nil
	}
	if out, ok := b.notice(waf.OpAdd, member); ok {
		return out, nil
	}
	w := b.world
	w.mu.Lock()
	if at, owner := b.find(member); at >= 0 {
		out := waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: w.now()}
		if owner == waf.OwnerOurs {
			entry := &b.entries[at]
			entry.Staged = false
			out.Owner, out.RemoteRef = waf.OwnerOurs, entry.Ref
			if entry.settling > 0 {
				out = waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted, Operation: entry.Operation}
			}
		}
		w.mu.Unlock()
		fault.Gate.hold()
		return out, nil
	}
	w.mu.Unlock()
	if fault.Err != nil && !fault.Applied {
		fault.Gate.hold()
		return waf.Status{}, fault.Err
	}
	runtime.Gosched()
	time.Sleep(20 * time.Microsecond)
	w.mu.Lock()
	w.serial++
	entry := Entry{Prefix: single(member.IP), Ref: fmt.Sprintf("record-%d", w.serial), Mine: true, Staged: fault.Staged}
	if !b.markerless {
		entry.Marker = Owner + " " + member.ActionID
	}
	if fault.Pending > 0 {
		entry.settling = fault.Pending
		entry.Operation = fmt.Sprintf("operation-%d", w.serial)
	}
	for _, other := range b.entries {
		if other.Prefix == entry.Prefix && other.Mine {
			w.duplicates++
		}
	}
	b.entries = append(b.entries, entry)
	b.writes++
	now := w.now()
	w.mu.Unlock()
	fault.Gate.hold()
	if fault.Err != nil {
		return waf.Status{}, fault.Err
	}
	if ctx.Err() != nil {
		return waf.Status{}, waf.Fail(waf.Unknown, "RESPONSE_LOST")
	}
	if fault.Reply != nil {
		out := *fault.Reply
		if out.RemoteRef == "" {
			out.RemoteRef = entry.Ref
		}
		return out, nil
	}
	if fault.Pending > 0 || fault.Staged {
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted, Operation: entry.Operation}, nil
	}
	return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: entry.Ref, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
}

func (b *bound) Status(_ context.Context, member waf.Member) (waf.Status, error) {
	fault, err := b.enter(waf.OpStatus, member)
	defer b.leave()
	fault.Gate.hold()
	if err != nil {
		return waf.Status{}, err
	}
	if fault.Err != nil {
		return waf.Status{}, fault.Err
	}
	if fault.Reply != nil {
		return *fault.Reply, nil
	}
	if out, ok := b.notice(waf.OpStatus, member); ok {
		return out, nil
	}
	w := b.world
	w.mu.Lock()
	defer w.mu.Unlock()
	at, owner := b.find(member)
	if at < 0 {
		return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceNone, CheckedAt: w.now()}, nil
	}
	if owner != waf.OwnerOurs {
		return waf.Status{Presence: waf.Present, Owner: owner, Evidence: waf.EvidenceMembership, CheckedAt: w.now()}, nil
	}
	entry := &b.entries[at]
	switch {
	case entry.Staged || entry.Leaving:
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: entry.Ref, Evidence: waf.EvidenceNone}, nil
	case entry.fading > 0:
		entry.fading--
		if entry.fading == 0 {
			b.entries = append(b.entries[:at], b.entries[at+1:]...)
			return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: w.now()}, nil
		}
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: entry.Ref, Evidence: waf.EvidenceAccepted, Operation: entry.Operation}, nil
	case entry.settling > 0:
		entry.settling--
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted, Operation: entry.Operation}, nil
	}
	entry.Operation = ""
	return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: entry.Ref, Evidence: waf.EvidenceMembership, CheckedAt: w.now()}, nil
}

func (b *bound) Remove(_ context.Context, member waf.Member) (waf.Status, error) {
	fault, err := b.enter(waf.OpRemove, member)
	defer b.leave()
	if err != nil {
		fault.Gate.hold()
		return waf.Status{}, err
	}
	if fault.Reply != nil {
		fault.Gate.hold()
		return *fault.Reply, nil
	}
	if out, ok := b.notice(waf.OpRemove, member); ok {
		return out, nil
	}
	w := b.world
	w.mu.Lock()
	at, owner := b.find(member)
	now := w.now()
	var out waf.Status
	lost := fault.Err
	switch {
	case at < 0:
		out, lost = waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: now}, nil
	case owner != waf.OwnerOurs:
		out, lost = waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case fault.Err != nil && !fault.Applied:
	case fault.Staged && !b.entries[at].Leaving:
		entry := &b.entries[at]
		entry.Leaving = true
		b.removes++
		out = waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: entry.Ref, Evidence: waf.EvidenceAccepted}
	case fault.Pending > 0:
		w.serial++
		entry := &b.entries[at]
		entry.fading = fault.Pending
		entry.Operation = fmt.Sprintf("operation-%d", w.serial)
		b.removes++
		out = waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: entry.Ref, Evidence: waf.EvidenceAccepted, Operation: entry.Operation}
	default:
		b.entries = append(b.entries[:at], b.entries[at+1:]...)
		b.removes++
		out = waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: now}
	}
	w.mu.Unlock()
	fault.Gate.hold()
	if lost != nil {
		return waf.Status{}, lost
	}
	return out, nil
}

func (b *bound) Members(_ context.Context) ([]waf.Remote, error) {
	fault, err := b.enter("members", waf.Member{})
	defer b.leave()
	if err != nil {
		return nil, err
	}
	if fault.Err != nil {
		return nil, fault.Err
	}
	w := b.world
	w.mu.Lock()
	defer w.mu.Unlock()
	if !b.listing || b.markerless || b.notify {
		return nil, waf.Fail(waf.Unsupported, "MEMBER_LISTING_NOT_SUPPORTED")
	}
	var out []waf.Remote
	for _, entry := range b.entries {
		if strings.HasPrefix(entry.Marker, Owner+" ") && entry.settling == 0 {
			out = append(out, waf.Remote{IP: entry.Prefix.Addr(), RemoteRef: entry.Ref, Owner: waf.OwnerOurs})
		}
	}
	return out, nil
}

func (b *bound) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	w := b.world
	w.mu.Lock()
	w.previews++
	w.mu.Unlock()
	return []waf.Step{{
		Operation: operation, Method: "POST", URL: "https://waf.invalid/lists/" + b.id + "/items",
		Headers: waf.Mask(map[string]string{"Authorization": "Bearer top-secret-key", "Content-Type": "application/json"}),
		Body:    map[string]any{"ip": waf.Prefix(member.IP), "comment": Owner + " " + member.ActionID},
		Note:    "dry run",
	}}, nil
}
