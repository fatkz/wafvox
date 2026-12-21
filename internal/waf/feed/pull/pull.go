package pull

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
)

const (
	callTimeout = 10 * time.Second
	placeholder = "https://{feed_host}"
	staleFactor = 3
	ownerLimit  = 120

	addTag      = "add:"
	removeTag   = "remove:"
	staleNote   = " DEVICE_STALE"
	unpublished = " FEED_NOT_PUBLISHED"
)

var (
	number  = regexp.MustCompile(`^[1-9][0-9]{0,7}$`)
	binding = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,128}$`)
)

type Profile struct {
	Provider   string
	Account    string
	FeedID     string
	DevicesRef string
	BindingRef string
	Refresh    time.Duration
	Scheme     string
	Scope      waf.Scope
	Limits     []waf.Limit
}

func Exact(cfg waf.Config, provider string, keys ...string) error {
	if cfg.Provider != provider {
		return fmt.Errorf("connection does not belong to provider %s", provider)
	}
	if template := bytes.TrimSpace(cfg.Template); len(template) > 0 && !bytes.Equal(template, []byte("null")) {
		return fmt.Errorf("%s connection accepts no template", provider)
	}
	if len(cfg.Settings) != len(keys) {
		return fmt.Errorf("%s connection requires exactly these settings: %s", provider, strings.Join(keys, ", "))
	}
	for _, key := range keys {
		value, ok := cfg.Settings[key]
		if !ok || value == "" {
			return fmt.Errorf("connection setting is missing: %s", key)
		}
		if strings.HasSuffix(key, "_ref") && !waf.SecretRef(value) {
			return fmt.Errorf("%s may only be an agent vault reference", key)
		}
	}
	return nil
}

func Seconds(value string, low, high, step int) (time.Duration, bool) {
	if !number.MatchString(value) {
		return 0, false
	}
	seconds, err := strconv.Atoi(value)
	if err != nil || seconds < low || seconds > high || seconds%step != 0 {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

type connector struct {
	profile Profile
	deps    waf.Deps
	marker  string
	address string
	stale   time.Duration
	limits  []waf.Limit
}

func root(endpoint string) (string, bool) {
	if endpoint == "" {
		return placeholder, true
	}
	target, err := url.Parse(endpoint)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil || target.RawQuery != "" || target.Fragment != "" {
		return "", false
	}
	return strings.TrimRight(endpoint, "/"), true
}

func New(profile Profile, deps waf.Deps) (waf.Connector, error) {
	if deps.Feeds == nil || deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("pull connector requires a list publisher, a vault and a clock")
	}
	if deps.Owner == "" || len(deps.Owner) > ownerLimit || strings.ContainsAny(deps.Owner, "\r\n\x00") {
		return nil, errors.New("pull connector requires an owner marker")
	}
	base, ok := root(deps.Endpoint)
	if !ok {
		return nil, errors.New("list publishing address is invalid")
	}
	if !feed.ValidID(profile.FeedID) || !waf.SecretRef(profile.DevicesRef) || profile.Refresh < time.Second || profile.Scope.Validate() != nil {
		return nil, errors.New("pull connector profile is invalid")
	}
	seconds := int(profile.Refresh / time.Second)
	limits := []waf.Limit{
		{Code: "ROUTE_SCOPE_NOT_SUPPORTED", Detail: "The list is bound to a network-level policy; domain, method and path cannot be distinguished. Route-based automation is off by default in this profile."},
		{Code: "ENFORCEMENT_NOT_VERIFIABLE", Detail: "A device downloading the list is at most membership evidence; it cannot be verified from here that the policy uses the list and blocks traffic."},
		{Code: "PULL_SCHEDULE", Detail: fmt.Sprintf("The device pulls the list on its own schedule; a change reaches the device at the next refresh at the earliest (about %d seconds).", seconds)},
		{Code: "FEED_ENTRY_LIMIT", Detail: "A list carries at most 50 000 unique addresses; once the limit is reached a new address is rejected with the QUOTA_EXCEEDED code."},
		{Code: "PROVIDER_EXPIRY_NOT_SUPPORTED", Detail: "Rows have no expiry on the device side; an expired address is removed from the list by a local task."},
	}
	return &connector{
		profile: profile, deps: deps, marker: deps.Owner + " ", address: base + "/feeds/" + profile.FeedID + ".txt",
		stale: staleFactor * profile.Refresh, limits: append(limits, profile.Limits...),
	}, nil
}

func (c *connector) Provider() string {
	return c.profile.Provider
}

func (c *connector) Account() string {
	return c.profile.Account
}

func (c *connector) Capabilities() waf.Capabilities {
	return waf.Capabilities{
		PublishList: true, ReadMembership: true, Block: true, Remove: true, LocalExpiry: true, IPv4: true, IPv6: true,
		Limits: slices.Clone(c.limits), Permissions: []string{},
	}
}

func failure(err error) error {
	var known *waf.Error
	if errors.As(err, &known) {
		return known
	}
	return waf.Fail(waf.Temporary, "FEED_UNAVAILABLE")
}

func (c *connector) accept(member waf.Member) (netip.Addr, error) {
	if member.Validate() != nil {
		return netip.Addr{}, waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.profile.Scope {
		return netip.Addr{}, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	return member.IP.Unmap(), nil
}

func (c *connector) owner(entry waf.FeedEntry) waf.Owner {
	if strings.HasPrefix(entry.Marker, c.marker) {
		return waf.OwnerOurs
	}
	return waf.OwnerForeign
}

type sight struct {
	feed  waf.Feed
	entry waf.FeedEntry
	found bool
}

func (c *connector) look(ctx context.Context, ip netip.Addr) (sight, error) {
	current, entries, err := c.deps.Feeds.Entries(ctx, c.profile.FeedID)
	if err != nil {
		return sight{}, failure(err)
	}
	seen := sight{feed: current}
	for _, entry := range entries {
		if entry.IP.Unmap() == ip {
			seen.entry, seen.found = entry, true
			break
		}
	}
	return seen, nil
}

func note(tag string, version int64, stale bool) string {
	text := tag + strconv.FormatInt(version, 10)
	if stale {
		text += staleNote
	}
	return text
}

func (c *connector) held(seen sight) waf.Status {
	status := waf.Status{Presence: waf.Present, Owner: c.owner(seen.entry), RemoteRef: seen.entry.IP.Unmap().String(), Evidence: waf.EvidenceFeed, CheckedAt: c.deps.Now()}
	if status.Owner == waf.OwnerOurs {
		status.Presence, status.Operation = waf.Pending, note(addTag, seen.entry.Since, false)
	}
	return status
}

func (c *connector) devices(ctx context.Context) ([]string, error) {
	raw, err := c.deps.Secrets.Resolve(ctx, c.profile.DevicesRef)
	if err != nil {
		return nil, waf.Fail(waf.Temporary, "SECRET_UNAVAILABLE")
	}
	credentials, err := feed.ParseCredentials(raw)
	if err != nil {
		return nil, waf.Fail(waf.Rejected, "DEVICE_LIST_INVALID")
	}
	names := make([]string, len(credentials))
	for i, credential := range credentials {
		names[i] = credential.Device
	}
	return names, nil
}

type fleet struct {
	total     int
	missing   int
	late      int
	confirmed bool
}

func (c *connector) fleet(ctx context.Context, floor int64) (fleet, error) {
	names, err := c.devices(ctx)
	if err != nil {
		return fleet{}, err
	}
	fetches, err := c.deps.Feeds.Fetches(ctx, c.profile.FeedID)
	if err != nil {
		return fleet{}, failure(err)
	}
	now := c.deps.Now()
	out := fleet{total: len(names), confirmed: floor > 0}
	for _, name := range names {
		index := slices.IndexFunc(fetches, func(fetch waf.FeedFetch) bool { return fetch.Device == name })
		switch {
		case index < 0:
			out.missing++
			out.confirmed = false
		case now.Sub(fetches[index].At) > c.stale:
			out.late++
			out.confirmed = false
		case fetches[index].Version < floor:
			out.confirmed = false
		}
	}
	return out, nil
}

func (c *connector) present(ctx context.Context, seen sight, removing bool) (waf.Status, error) {
	status := c.held(seen)
	if status.Owner != waf.OwnerOurs {
		return status, nil
	}
	if removing {
		status.Evidence, status.Operation = waf.EvidenceNone, ""
		return status, nil
	}
	devices, err := c.fleet(ctx, seen.entry.Since)
	if err != nil {
		return waf.Status{}, err
	}
	status.Operation = note(addTag, seen.entry.Since, devices.late > 0)
	if devices.confirmed {
		status.Presence, status.Evidence = waf.Present, waf.EvidenceMembership
	}
	return status, nil
}

type history interface {
	Gone(ctx context.Context, feedID string, ip netip.Addr) (int64, error)
}

func (c *connector) idle() waf.Status {
	return waf.Status{Presence: waf.Pending, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceNone, CheckedAt: c.deps.Now()}
}

func (c *connector) absent(ctx context.Context, current waf.Feed, ip netip.Addr, removing bool) (waf.Status, error) {
	status := c.idle()
	if current.Version == 0 {
		if removing {
			status.Operation = removeTag + "0" + unpublished
		}
		return status, nil
	}
	floor := current.Version
	if record, ok := c.deps.Feeds.(history); ok {
		gone, err := record.Gone(ctx, c.profile.FeedID, ip)
		if err != nil {
			return waf.Status{}, failure(err)
		}
		if gone > 0 && gone < floor {
			floor = gone
		}
	}
	devices, err := c.fleet(ctx, floor)
	if err != nil {
		return waf.Status{}, err
	}
	if devices.confirmed {
		status.Presence, status.Evidence, status.Operation = waf.Absent, waf.EvidenceRemoval, note(removeTag, floor, false)
	} else if removing {
		status.Evidence, status.Operation = waf.EvidenceFeed, note(removeTag, floor, devices.late > 0)
	}
	return status, nil
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := c.accept(member)
	if err != nil {
		return waf.Status{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	seen, err := c.look(ctx, ip)
	if err != nil {
		return waf.Status{}, err
	}
	if !seen.found {
		if _, err := c.deps.Feeds.Put(ctx, c.profile.FeedID, ip, c.marker+member.ActionID); err != nil {
			return waf.Status{}, failure(err)
		}
		if seen, err = c.look(ctx, ip); err != nil {
			return waf.Status{}, err
		}
		if !seen.found {
			return waf.Status{}, waf.Fail(waf.Conflict, "FEED_CHANGED")
		}
	}
	return c.held(seen), nil
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := c.accept(member)
	if err != nil {
		return waf.Status{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	seen, err := c.look(ctx, ip)
	if err != nil {
		return waf.Status{}, err
	}
	if seen.found {
		return c.present(ctx, seen, strings.HasPrefix(member.Pending, removeTag))
	}
	if strings.HasPrefix(member.Pending, addTag) {
		return c.idle(), nil
	}
	return c.absent(ctx, seen.feed, ip, strings.HasPrefix(member.Pending, removeTag))
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	ip, err := c.accept(member)
	if err != nil {
		return waf.Status{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	seen, err := c.look(ctx, ip)
	if err != nil {
		return waf.Status{}, err
	}
	if !seen.found {
		return c.absent(ctx, seen.feed, ip, true)
	}
	status := c.held(seen)
	if status.Owner != waf.OwnerOurs {
		return status, nil
	}
	published, err := c.deps.Feeds.Drop(ctx, c.profile.FeedID, ip)
	if err != nil {
		return waf.Status{}, failure(err)
	}
	status.RemoteRef, status.Operation = "", note(removeTag, published.Version, false)
	return status, nil
}

func (c *connector) Members(ctx context.Context) ([]waf.Remote, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	_, entries, err := c.deps.Feeds.Entries(ctx, c.profile.FeedID)
	if err != nil {
		return nil, failure(err)
	}
	out := []waf.Remote{}
	for _, entry := range entries {
		if c.owner(entry) == waf.OwnerOurs {
			ip := entry.IP.Unmap()
			out = append(out, waf.Remote{IP: ip, RemoteRef: ip.String(), Owner: waf.OwnerOurs})
		}
	}
	slices.SortFunc(out, func(a, b waf.Remote) int { return a.IP.Compare(b.IP) })
	return out, nil
}

func (c *connector) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	report := waf.Report{Granted: []string{}, Missing: []string{}, Capabilities: c.Capabilities(), CheckedAt: c.deps.Now()}
	report.ScopeIssues = []waf.Limit{
		c.limits[0],
		{Code: "POLICY_BINDING_NOT_VERIFIED", Detail: "It cannot be read from here that the device policy uses this list, is active and blocks; the binding must be verified by the device administrator."},
	}
	if scope != c.profile.Scope {
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "SCOPE_MISMATCH", Detail: "The tested scope is not the same as the configured scope of this connection."})
	}
	if c.profile.BindingRef != "" {
		if raw, err := c.deps.Secrets.Resolve(ctx, c.profile.BindingRef); err != nil || !binding.MatchString(strings.TrimSpace(string(raw))) {
			report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "POLICY_REFERENCE_UNRESOLVED", Detail: "The policy or rule reference could not be read from the vault or its format is invalid."})
		}
	}
	current, _, err := c.deps.Feeds.Entries(ctx, c.profile.FeedID)
	if err == nil {
		report.Reachable = true
		report.Quota = &waf.Quota{Used: current.Members, Limit: feed.MaxEntries}
		if current.Version == 0 {
			report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "FEED_NOT_PUBLISHED", Detail: "The list has not been published yet; the device receives a 404 response from this address."})
		}
	}
	if _, err := c.devices(ctx); err == nil {
		report.Authorized = true
	}
	if !report.Reachable || !report.Authorized {
		return report, nil
	}
	devices, err := c.fleet(ctx, max(current.Version, 1))
	if err != nil {
		report.Reachable = false
		report.Quota = nil
		return report, nil
	}
	if devices.missing > 0 {
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "DEVICE_NEVER_FETCHED", Detail: fmt.Sprintf("%[2]d of the %[1]d expected devices never downloaded the list.", devices.total, devices.missing)})
	}
	if devices.late > 0 {
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: "DEVICE_STALE", Detail: fmt.Sprintf("For %[2]d of the %[1]d expected devices the last download is older than three times the refresh interval.", devices.total, devices.late)})
	}
	return report, nil
}

func (c *connector) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	ip, err := c.accept(member)
	if err != nil {
		return nil, err
	}
	seconds := int(c.profile.Refresh / time.Second)
	step := waf.Step{Operation: operation, Method: http.MethodGet, URL: c.address, Headers: waf.Mask(map[string]string{"Authorization": c.profile.Scheme + " -"})}
	switch operation {
	case waf.OpAdd:
		step.Body = map[string]string{"add": ip.String()}
		step.Note = fmt.Sprintf("No outbound request is sent. The row is published in the new version of the list; the device pulls this address on its own schedule (about every %d seconds). A download is not evidence of enforcement.", seconds)
	case waf.OpRemove:
		step.Body = map[string]string{"remove": ip.String()}
		step.Note = fmt.Sprintf("No outbound request is sent. The row is dropped from the new version only if it carries our marker alone; the device pulls the new version on its own schedule (about every %d seconds) and the removal is verified only once all expected devices have downloaded this version.", seconds)
	case waf.OpStatus:
		step.Note = fmt.Sprintf("No outbound request is sent. The published list and the download record of the devices are read; the device pulls the list on its own schedule (about every %d seconds) and the evidence is at membership level at most.", seconds)
	default:
		return nil, waf.Fail(waf.Rejected, "OPERATION_UNKNOWN")
	}
	return []waf.Step{step}, nil
}
