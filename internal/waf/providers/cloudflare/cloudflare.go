package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"wafcore/internal/waf"
)

const (
	Provider = "cloudflare"

	apiRoot     = "https://api.cloudflare.com/client/v4"
	phase       = "http_request_firewall_custom"
	callTimeout = 10 * time.Second
	bodyLimit   = 1 << 20
	scanPage    = "500"
	maxPages    = 400
	itemQuota   = 10000

	permissionLists     = "Account Filter Lists Edit"
	permissionListsRead = "Account Filter Lists Read"
	permissionRules     = "Zone WAF Read"
)

var (
	hexID      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	opID       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	ownerShape = regexp.MustCompile(`^[!-~]{3,80}$`)
	settings   = []string{"account_id", "zone_id", "list_id", "rule_id", "token_ref"}
	pollDelays = []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond, 1600 * time.Millisecond}
)

type flight struct {
	op      string
	ip      netip.Addr
	removal bool
}

type connector struct {
	account  string
	zone     string
	list     string
	rule     string
	tokenRef string
	base     string
	scope    waf.Scope
	deps     waf.Deps
	marker   string
	pause    func(context.Context, time.Duration) error
	mu       sync.Mutex
	flight   flight
}

type entry struct {
	id      string
	prefix  netip.Prefix
	comment string
}

type sight struct {
	own   *entry
	exact bool
	cover bool
}

func (s sight) foreign() bool {
	return s.own == nil && (s.exact || s.cover)
}

func init() {
	waf.Register(Provider, New)
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if cfg.Provider != Provider {
		return nil, errors.New("provider ID must be cloudflare")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("the connector requires a network client, vault and clock")
	}
	for key := range cfg.Settings {
		if !slices.Contains(settings, key) {
			return nil, errors.New("unknown setting for cloudflare: " + key)
		}
	}
	for _, key := range settings {
		value, ok := cfg.Settings[key]
		switch {
		case !ok:
			return nil, errors.New("missing setting for cloudflare: " + key)
		case key == "token_ref" && !waf.SecretRef(value):
			return nil, errors.New("token_ref can only be an agent vault reference")
		case key != "token_ref" && !hexID.MatchString(value):
			return nil, errors.New(key + " must be a 32-digit lowercase hexadecimal ID")
		}
	}
	if !ownerShape.MatchString(deps.Owner) {
		return nil, errors.New("owner marker must be 3-80 printable characters without spaces")
	}
	base, err := baseOf(deps.Endpoint)
	if err != nil {
		return nil, err
	}
	return &connector{
		account:  cfg.Settings["account_id"],
		zone:     cfg.Settings["zone_id"],
		list:     cfg.Settings["list_id"],
		rule:     cfg.Settings["rule_id"],
		tokenRef: cfg.Settings["token_ref"],
		base:     base,
		scope:    cfg.Scope,
		deps:     deps,
		marker:   deps.Owner + " ",
		pause:    pause,
	}, nil
}

func pause(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *connector) Provider() string {
	return Provider
}

func (c *connector) Account() string {
	return Provider + ":" + c.account
}

func (c *connector) Capabilities() waf.Capabilities {
	return waf.Capabilities{
		ReadMembership: true,
		Block:          true,
		Remove:         true,
		LocalExpiry:    true,
		RouteScope:     true,
		IPv4:           true,
		IPv6:           true,
		Limits: []waf.Limit{
			{Code: "PROVIDER_EXPIRY_NOT_SUPPORTED", Detail: "List items have no provider-side expiry; the entry is deleted by the connector when the local duration expires."},
			{Code: "BULK_OPERATION_SERIAL", Detail: "Only one bulk operation runs per account at a time; no new write is started while an operation is pending."},
			{Code: "QUOTA_ACCOUNT_WIDE", Detail: "The item quota is shared by all lists in the account and the plan cannot be read from the API; the report shows the lowest documented limit (10,000)."},
			{Code: "WRITE_PERMISSION_NOT_VERIFIABLE", Detail: "Write permission cannot be proven by a read-only probe; the first add operation proves it."},
			{Code: "ZONE_ENTRYPOINT_ONLY", Detail: "The scope check sees only the zone's http_request_firewall_custom entry point ruleset; account-level rulesets and other phases are not seen."},
			{Code: "UNCONDITIONAL_WRITE", Detail: "Adding an item is unconditional; a customer adding the same address between the read and the write cannot be distinguished on the provider side."},
		},
		Permissions: []string{permissionLists, permissionRules},
	}
}

func (c *connector) itemsPath() string {
	return "/accounts/" + c.account + "/rules/lists/" + c.list + "/items"
}

func (c *connector) operationPath(op string) string {
	return "/accounts/" + c.account + "/rules/lists/bulk_operations/" + op
}

func single(member waf.Member) (netip.Addr, error) {
	ip := member.IP.Unmap()
	if !ip.IsValid() || ip.Zone() != "" {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	return ip, nil
}

func plain(text string) bool {
	for _, r := range text {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return text != ""
}

func (c *connector) classify(entries []entry, ip netip.Addr) sight {
	var seen sight
	for i := range entries {
		one := &entries[i]
		switch {
		case one.prefix.Bits() == ip.BitLen() && one.prefix.Addr() == ip:
			if strings.HasPrefix(one.comment, c.marker) {
				seen.own = one
			} else {
				seen.exact = true
			}
		case one.prefix.Contains(ip):
			seen.cover = true
		}
	}
	return seen
}

func (c *connector) pages(ctx context.Context, query url.Values) ([]entry, error) {
	var out []entry
	visited := map[string]bool{}
	for range maxPages {
		var page []struct {
			ID      string `json:"id"`
			IP      string `json:"ip"`
			Comment string `json:"comment"`
		}
		after, err := c.call(ctx, http.MethodGet, c.itemsPath(), query, nil, false, &page)
		if err != nil {
			return nil, err
		}
		for _, raw := range page {
			prefix, ok := network(raw.IP)
			if !ok || !hexID.MatchString(raw.ID) {
				return nil, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
			}
			out = append(out, entry{id: raw.ID, prefix: prefix, comment: raw.Comment})
		}
		if after == "" {
			return out, nil
		}
		if visited[after] {
			return nil, waf.Fail(waf.Temporary, "PAGINATION_LOOP")
		}
		visited[after] = true
		next := url.Values{}
		for key, values := range query {
			next[key] = values
		}
		next.Set("cursor", after)
		query = next
	}
	return nil, waf.Fail(waf.Rejected, "LIST_TOO_LARGE")
}

func network(text string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(text); err == nil {
		addr := prefix.Addr().Unmap()
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return netip.Prefix{}, false
			}
			return netip.PrefixFrom(addr, prefix.Bits()-96).Masked(), true
		}
		return prefix.Masked(), true
	}
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

func (c *connector) look(ctx context.Context, ip netip.Addr, deep bool) (sight, error) {
	found, err := c.pages(ctx, url.Values{"search": {ip.String()}})
	if err != nil {
		return sight{}, err
	}
	seen := c.classify(found, ip)
	if seen.own != nil || seen.exact || seen.cover || !deep {
		return seen, nil
	}
	all, err := c.pages(ctx, url.Values{"per_page": {scanPage}})
	if err != nil {
		return sight{}, err
	}
	return c.classify(all, ip), nil
}

func (c *connector) checked(presence waf.Presence, who waf.Owner, ref, evidence string) waf.Status {
	return waf.Status{Presence: presence, Owner: who, RemoteRef: ref, Evidence: evidence, CheckedAt: c.deps.Now()}
}

func accepted(op string) waf.Status {
	return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted, Operation: op}
}

func (c *connector) track(op string, ip netip.Addr, removal bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flight = flight{op: op, ip: ip, removal: removal}
}

func (c *connector) forget(op string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.flight.op == op {
		c.flight = flight{}
	}
}

func (c *connector) inflight(ctx context.Context, ip netip.Addr, direction int, hint string) (string, bool, error) {
	c.mu.Lock()
	known := c.flight
	c.mu.Unlock()
	if opID.MatchString(hint) {
		state, err := c.operation(ctx, hint)
		if err != nil {
			return "", false, err
		}
		if state.running {
			return hint, true, nil
		}
		c.forget(hint)
	}
	if known.op == "" || known.op == hint {
		return "", false, nil
	}
	state, err := c.operation(ctx, known.op)
	if err != nil {
		return "", false, err
	}
	if !state.running {
		c.forget(known.op)
		return "", false, nil
	}
	mine := known.ip == ip && (direction == 0 || known.removal == (direction < 0))
	return known.op, mine, nil
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	if member.Validate() != nil || !plain(member.ActionID) {
		return waf.Status{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.scope {
		return waf.Status{}, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	ip := member.IP.Unmap()
	op, mine, err := c.inflight(ctx, ip, 1, member.Pending)
	if err != nil {
		return waf.Status{}, err
	}
	if op != "" {
		if mine {
			return accepted(op), nil
		}
		return waf.Status{}, waf.Fail(waf.Conflict, "BULK_OPERATION_PENDING")
	}
	seen, err := c.look(ctx, ip, true)
	if err != nil {
		return waf.Status{}, err
	}
	if seen.own != nil {
		return c.checked(waf.Present, waf.OwnerOurs, seen.own.id, waf.EvidenceMembership), nil
	}
	if seen.foreign() {
		return c.checked(waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership), nil
	}
	var created struct {
		Operation string `json:"operation_id"`
	}
	body := []newItem{{IP: ip.String(), Comment: c.marker + member.ActionID}}
	if _, err := c.call(ctx, http.MethodPost, c.itemsPath(), nil, body, true, &created); err != nil {
		return waf.Status{}, err
	}
	if !opID.MatchString(created.Operation) {
		return waf.Status{}, waf.Fail(waf.Unknown, "RESPONSE_LOST")
	}
	c.track(created.Operation, ip, false)
	return c.settle(ctx, created.Operation, ip, "")
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := single(member)
	if err != nil {
		return waf.Status{}, err
	}
	op, mine, err := c.inflight(ctx, ip, 0, member.Pending)
	if err != nil {
		return waf.Status{}, err
	}
	if op != "" && mine {
		return accepted(op), nil
	}
	seen, err := c.look(ctx, ip, true)
	if err != nil {
		return waf.Status{}, err
	}
	switch {
	case seen.own != nil:
		return c.checked(waf.Present, waf.OwnerOurs, seen.own.id, waf.EvidenceMembership), nil
	case seen.foreign():
		return c.checked(waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership), nil
	}
	return c.checked(waf.Absent, waf.OwnerUnknown, "", waf.EvidenceMembership), nil
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := single(member)
	if err != nil {
		return waf.Status{}, err
	}
	op, mine, err := c.inflight(ctx, ip, -1, member.Pending)
	if err != nil {
		return waf.Status{}, err
	}
	if op != "" {
		if mine {
			return accepted(op), nil
		}
		return waf.Status{}, waf.Fail(waf.Conflict, "BULK_OPERATION_PENDING")
	}
	seen, err := c.look(ctx, ip, member.Claimed)
	if err != nil {
		return waf.Status{}, err
	}
	switch {
	case seen.own == nil && seen.exact:
		return c.checked(waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership), nil
	case seen.own == nil:
		return c.checked(waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval), nil
	case !member.Claimed:
		return c.checked(waf.Present, waf.OwnerOurs, seen.own.id, waf.EvidenceMembership), nil
	}
	var deleted struct {
		Operation string `json:"operation_id"`
	}
	body := removal{Items: []itemRef{{ID: seen.own.id}}}
	if _, err := c.call(ctx, http.MethodDelete, c.itemsPath(), nil, body, true, &deleted); err != nil {
		return waf.Status{}, err
	}
	if !opID.MatchString(deleted.Operation) {
		return waf.Status{}, waf.Fail(waf.Unknown, "RESPONSE_LOST")
	}
	c.track(deleted.Operation, ip, true)
	return c.settle(ctx, deleted.Operation, ip, seen.own.id)
}

func (c *connector) settle(ctx context.Context, op string, ip netip.Addr, removed string) (waf.Status, error) {
	for attempt := 0; ; attempt++ {
		state, err := c.operation(ctx, op)
		if err != nil {
			return waf.Status{}, err
		}
		if !state.running {
			c.forget(op)
			if state.failed {
				if state.quota {
					return waf.Status{}, waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
				}
				return waf.Status{}, waf.Fail(waf.Rejected, "BULK_OPERATION_FAILED")
			}
			break
		}
		if attempt == len(pollDelays) || c.pause(ctx, pollDelays[attempt]) != nil {
			return accepted(op), nil
		}
	}
	seen, err := c.look(ctx, ip, false)
	if err != nil {
		return waf.Status{}, err
	}
	switch {
	case seen.own != nil && seen.own.id != removed:
		return c.checked(waf.Present, waf.OwnerOurs, seen.own.id, waf.EvidenceMembership), nil
	case seen.own != nil:
		return accepted(op), nil
	case seen.exact:
		return c.checked(waf.Present, waf.OwnerForeign, "", waf.EvidenceMembership), nil
	case removed != "":
		return c.checked(waf.Absent, waf.OwnerUnknown, "", waf.EvidenceRemoval), nil
	}
	return accepted(op), nil
}

func (c *connector) Members(ctx context.Context) ([]waf.Remote, error) {
	all, err := c.pages(ctx, url.Values{"per_page": {scanPage}})
	if err != nil {
		return nil, err
	}
	out := []waf.Remote{}
	for _, one := range all {
		if one.prefix.IsSingleIP() && strings.HasPrefix(one.comment, c.marker) {
			out = append(out, waf.Remote{IP: one.prefix.Addr(), RemoteRef: one.id, Owner: waf.OwnerOurs})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].IP.Compare(out[j].IP) < 0 })
	return out, nil
}

func (c *connector) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	ip, err := single(member)
	if err != nil {
		return nil, err
	}
	read := func(target, note string) waf.Step {
		return waf.Step{Operation: operation, Method: http.MethodGet, URL: target, Headers: waf.Mask(map[string]string{"Authorization": "Bearer -"}), Note: note}
	}
	write := func(method string, body any, note string) waf.Step {
		return waf.Step{Operation: operation, Method: method, URL: c.base + c.itemsPath(), Headers: waf.Mask(map[string]string{"Authorization": "Bearer -", "Content-Type": "application/json"}), Body: body, Note: note}
	}
	search := c.base + c.itemsPath() + "?" + url.Values{"search": {ip.String()}}.Encode()
	scan := c.base + c.itemsPath() + "?" + url.Values{"per_page": {scanPage}}.Encode()
	poll := c.base + c.operationPath("{operation_id}")
	exact := read(search, "An exact match is searched for; every page is read until result_info.cursors.after is exhausted.")
	cover := read(scan, "If there is no exact match, the whole list is read for a covering customer range.")
	wait := read(poll, "Polled until the status is completed or failed.")
	verify := read(search, "Membership is read again after the write.")
	switch operation {
	case waf.OpAdd:
		body := []newItem{{IP: ip.String(), Comment: c.marker + member.ActionID}}
		return []waf.Step{exact, cover, write(http.MethodPost, body, "Sent only if the address is not in the list; the owner marker is in the comment field."), wait, verify}, nil
	case waf.OpStatus:
		return []waf.Step{exact, cover}, nil
	case waf.OpRemove:
		ref := "{owned_item_id}"
		if hexID.MatchString(member.RemoteRef) {
			ref = member.RemoteRef
		}
		body := removal{Items: []itemRef{{ID: ref}}}
		cover.Note = "If the search does not show our entry, the whole list is read for the claimed member."
		return []waf.Step{exact, cover, write(http.MethodDelete, body, "Sent only for an exact match carrying our marker."), wait, verify}, nil
	}
	return nil, waf.Fail(waf.Unsupported, "OPERATION_NOT_SUPPORTED")
}
