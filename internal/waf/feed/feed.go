package feed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"wafcore/internal/waf"
)

const markerLimit = 256

var feedShape = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,63}$`)

type Publisher struct {
	store Store
	space Space
	now   func() time.Time
}

func New(store Store, tenant, environment string, now func() time.Time) *Publisher {
	if store == nil || now == nil || tenant == "" || environment == "" {
		panic("list publisher requires a store, a clock, a tenant and an environment")
	}
	return &Publisher{store: store, space: Space{Tenant: tenant, Environment: environment}, now: now}
}

func ValidID(feedID string) bool {
	return feedShape.MatchString(feedID)
}

func unavailable() error {
	return waf.Fail(waf.Temporary, "FEED_STORE_UNAVAILABLE")
}

func named(feedID string) error {
	if !feedShape.MatchString(feedID) {
		return waf.Fail(waf.Rejected, "FEED_ID_INVALID")
	}
	return nil
}

func single(ip netip.Addr) (netip.Addr, error) {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return netip.Addr{}, waf.Fail(waf.Rejected, "FEED_ADDRESS_INVALID")
	}
	return ip, nil
}

func marked(marker string) error {
	if marker == "" || len(marker) > markerLimit || !utf8.ValidString(marker) {
		return waf.Fail(waf.Rejected, "FEED_MARKER_INVALID")
	}
	for _, r := range marker {
		if r < 0x20 || r == 0x7f {
			return waf.Fail(waf.Rejected, "FEED_MARKER_INVALID")
		}
	}
	return nil
}

func (p *Publisher) clock() time.Time {
	return p.now().UTC().Truncate(time.Millisecond)
}

type view struct {
	feed    waf.Feed
	entries []waf.FeedEntry
	body    []byte
}

func (p *Publisher) view(ctx context.Context, feedID string, floor int64) (view, error) {
	snap, err := p.store.Snapshot(ctx, p.space, feedID)
	if err != nil || snap.Version < floor {
		return view{}, unavailable()
	}
	out := view{feed: waf.Feed{ID: feedID}}
	if snap.Version == 0 {
		return out, nil
	}
	slices.SortFunc(snap.Entries, func(a, b waf.FeedEntry) int { return a.IP.Compare(b.IP) })
	out.body = make([]byte, 0, len(snap.Entries)*16)
	for i := range snap.Entries {
		out.body = snap.Entries[i].IP.AppendTo(out.body)
		out.body = append(out.body, '\n')
	}
	sum := sha256.Sum256(out.body)
	out.feed.Version, out.feed.Digest, out.feed.Members, out.feed.PublishedAt = snap.Version, hex.EncodeToString(sum[:]), len(snap.Entries), snap.PublishedAt
	out.entries = snap.Entries
	return out, nil
}

func (p *Publisher) published(ctx context.Context, feedID string, version int64, err error) (waf.Feed, error) {
	if errors.Is(err, ErrFull) {
		return waf.Feed{}, waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
	}
	if err != nil {
		return waf.Feed{}, unavailable()
	}
	current, err := p.view(ctx, feedID, version)
	return current.feed, err
}

func (p *Publisher) Create(ctx context.Context, feedID string) (waf.Feed, error) {
	if err := named(feedID); err != nil {
		return waf.Feed{}, err
	}
	version, err := p.store.Create(ctx, p.space, feedID, p.clock())
	return p.published(ctx, feedID, version, err)
}

func (p *Publisher) Put(ctx context.Context, feedID string, ip netip.Addr, marker string) (waf.Feed, error) {
	if err := named(feedID); err != nil {
		return waf.Feed{}, err
	}
	ip, err := single(ip)
	if err != nil {
		return waf.Feed{}, err
	}
	if err := marked(marker); err != nil {
		return waf.Feed{}, err
	}
	version, err := p.store.Put(ctx, p.space, feedID, ip, marker, p.clock(), MaxEntries)
	return p.published(ctx, feedID, version, err)
}

func (p *Publisher) Drop(ctx context.Context, feedID string, ip netip.Addr) (waf.Feed, error) {
	if err := named(feedID); err != nil {
		return waf.Feed{}, err
	}
	ip, err := single(ip)
	if err != nil {
		return waf.Feed{}, err
	}
	version, err := p.store.Drop(ctx, p.space, feedID, ip, p.clock())
	return p.published(ctx, feedID, version, err)
}

func (p *Publisher) Entries(ctx context.Context, feedID string) (waf.Feed, []waf.FeedEntry, error) {
	if err := named(feedID); err != nil {
		return waf.Feed{}, nil, err
	}
	current, err := p.view(ctx, feedID, 0)
	return current.feed, current.entries, err
}

func (p *Publisher) Gone(ctx context.Context, feedID string, ip netip.Addr) (int64, error) {
	if err := named(feedID); err != nil {
		return 0, err
	}
	ip, err := single(ip)
	if err != nil {
		return 0, err
	}
	version, err := p.store.Gone(ctx, p.space, feedID, ip)
	if err != nil {
		return 0, unavailable()
	}
	return version, nil
}

func (p *Publisher) Fetches(ctx context.Context, feedID string) ([]waf.FeedFetch, error) {
	if err := named(feedID); err != nil {
		return nil, err
	}
	fetches, err := p.store.Fetches(ctx, p.space, feedID)
	if err != nil {
		return nil, unavailable()
	}
	return fetches, nil
}
